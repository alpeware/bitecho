(ns bitecho.window1-ceremony-prep-test
  "Strict TDD generative and unit tests for Step 3 Ceremony Window 1 Prep (Phase 1 + Phase 4).
   Covers:
   - Phase 1: CLI/config flags (--principal-id, --sig-alg, --require-pqc-identity, --require-pqc),
     :principal-rotate failure counted :diagnose (Axiom Wave 1D L3),
     :reconfigure-membership :validator-keys propagation & checkpoint QC ML-DSA-65 attestation.
   - Phase 4 (CNDL Purge / Q5 §4): :require-pqc? fail-closed mode in sealed/negotiate-crypto-suite,
     sealed/seal-message, sealed/open-message, and light_node/core sealed DM paths."
  (:require [bitecho.config.flags :as flags]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            #?(:cljs [bitecho.full-node-main :as full-node-main])
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Phase 4 (CNDL Purge): :require-pqc? Fail-Closed Generative Properties
;; =============================================================================

(def ^:private gen-classical-suite
  (gen/elements [sealed/suite-v1-aes256gcm
                 sealed/suite-v1-chacha20poly1305]))

(def ^:private gen-pqc-suite
  (gen/elements [sealed/suite-v2-x25519-mlkem768-aes256gcm
                 sealed/suite-v2-x25519-mlkem768-chacha20poly1305]))

(defspec ^{:doc "Phase 4 Invariant: With {:require-pqc? true}, negotiate-crypto-suite NEVER selects a classical suite and ALWAYS emits counted :diagnose."}
  prop-negotiate-require-pqc-rejects-classical 30
  (prop/for-all [c-suites (gen/not-empty (gen/vector gen-classical-suite 1 3))
                 s-suites (gen/not-empty (gen/vector gen-classical-suite 1 3))]
                (let [res (sealed/negotiate-crypto-suite c-suites s-suites {:require-pqc? true})]
                  (and (false? (:ok? res))
                       (= "pqc-suite-required" (:error res))
                       (= :diagnose (get-in res [:diagnose :effect]))
                       (= :pqc-suite-required (get-in res [:diagnose :reason]))))))

(defspec ^{:doc "Phase 4 Invariant: With {:require-pqc? true}, negotiate-crypto-suite selects a hybrid v2 suite when mutually supported."}
  prop-negotiate-require-pqc-selects-hybrid 30
  (prop/for-all [c-classical (gen/vector gen-classical-suite 0 2)
                 pqc-suite gen-pqc-suite]
                (let [caller (conj c-classical pqc-suite)
                      callee [sealed/suite-v1-chacha20poly1305 pqc-suite]
                      res (sealed/negotiate-crypto-suite caller callee {:require-pqc? true})]
                  (and (true? (:ok? res))
                       (= pqc-suite (:selected-suite res))
                       (sealed/hybrid-suite? (:selected-suite res))))))

(defspec ^{:doc "Phase 4 Invariant: With {:require-pqc? true}, seal-message rejects classical/nil suites and succeeds on hybrid v2 suites."}
  prop-seal-and-open-require-pqc-fail-closed 20
  (prop/for-all [classical-suite (gen/one-of [(gen/return nil) gen-classical-suite])
                 pqc-suite gen-pqc-suite
                 seq-num (gen/choose 1 10000)
                 msg-str (gen/not-empty gen/string-ascii)]
                (let [k (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
                      pt (fressian/utf8->bytes msg-str)
                      aad (fressian/utf8->bytes "sess-pqc-test")
                      classical-seal-threw?
                      (try
                        (sealed/seal-message k seq-num pt aad classical-suite {:require-pqc? true})
                        false
                        (catch #?(:clj clojure.lang.ExceptionInfo :cljs js/Error) e
                          (= :pqc-suite-required (:reason (ex-data e)))))
                      classical-ct (:ciphertext (sealed/seal-message k seq-num pt aad
                                                                     (or classical-suite sealed/suite-v1-aes256gcm)))
                      open-classical-rejected?
                      (nil? (sealed/open-message k seq-num classical-ct aad
                                                 classical-suite classical-suite {:require-pqc? true}))
                      open-nil-rejected?
                      (nil? (sealed/open-message k seq-num classical-ct aad
                                                 nil nil {:require-pqc? true}))
                      pqc-sealed (sealed/seal-message k seq-num pt aad pqc-suite {:require-pqc? true})
                      pqc-opened (sealed/open-message k seq-num (:ciphertext pqc-sealed) aad
                                                      pqc-suite pqc-suite {:require-pqc? true})]
                  (and classical-seal-threw?
                       open-classical-rejected?
                       open-nil-rejected?
                       (= pqc-suite (:suite pqc-sealed))
                       (= msg-str (fressian/bytes->utf8 pqc-opened))))))

;; =============================================================================
;; 2. Phase 1 Prep: CLI & Config Flag Inventory + Light State Wiring
;; =============================================================================

(deftest test-window1-pqc-cli-flags-registered-and-parsed
  (testing "Window 1 flags are registered in config/flags and cli/known-command-flags"
    (let [reg-set (set flags/registry-flag-names)
          cli-set (set cli/known-command-flags)]
      (doseq [f ["--principal-id" "--sig-alg" "--require-pqc-identity" "--require-pqc"]]
        (is (contains? reg-set f) (str f " must be in bitecho.config.flags/flag-registry"))
        (is (contains? cli-set f) (str f " must be in bitecho.light-node.cli/known-command-flags")))))

  (testing "args/parse-light-node-args parses Window 1 flags cleanly"
    (let [parsed (args/parse-light-node-args
                  ["serve"
                   "--principal-id" "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
                   "--sig-alg" "mldsa65"
                   "--require-pqc-identity"
                   "--require-pqc"]
                  {:default-state-dir "/tmp/st"})]
      (is (= "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
             (:principal-id parsed)))
      (is (= "mldsa65" (:sig-alg parsed)))
      (is (true? (:require-pqc-identity? parsed)))
      (is (true? (:require-pqc? parsed)))))

  (testing "hub-pers/init-light-state stores Window 1 PQC policy flags"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          st (hub-pers/init-light-state
              {:pubkey-hex pub-hex}
              {:principal-id "echp1test"
               :sig-alg "mldsa65"
               :require-pqc-identity? true
               :require-pqc? true})]
      (is (= "echp1test" (:principal-id st)))
      (is (= "mldsa65" (:sig-alg st)))
      (is (true? (:require-pqc-identity? st)))
      (is (true? (:require-pqc? st))))))

;; =============================================================================
;; 3. Phase 1 Prep: :principal-rotate Failure Counted :diagnose (Axiom Wave 1D L3)
;; =============================================================================

(deftest test-principal-rotate-failure-emits-counted-diagnose
  (testing "Malformed :principal-rotate event increments diagnostics and emits non-nil :diagnose command"
    (let [st (sm/init-state "n1" {:validators ["n1"]})
          res (sm/handle-event st {:type :principal-rotate
                                   :record {:prev-principal-id "not-valid"}})
          cmd (first (:commands res))]
      (is (= 1 (get-in res [:state :diagnostics :principal-rotation-rejected])))
      (is (some? cmd))
      (is (= :diagnose (:effect cmd)))
      (is (keyword? (:reason cmd))))))

;; =============================================================================
;; 4. Phase 1 Prep: Epoch :validator-keys Producer & Checkpoint QC Verification
;; =============================================================================

(deftest test-reconfigure-membership-propagates-validator-keys
  (testing "merge-validator-keys updates state [:validator-keys] and [:config :validator-keys]"
    (let [prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa)}
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          st (sm/init-state pid {:validators [pid]})
          st2 (sm/merge-validator-keys st {pid kdesc})]
      (is (= kdesc (get-in st2 [:validator-keys pid])))
      (is (= kdesc (get-in st2 [:config :validator-keys pid]))))
    (testing "sm/init-state seeds top-level :validator-keys from startup :config"
      (let [prov (pqc/default-mldsa65-provider)
            dsa (pqc/mldsa65-keygen prov)
            kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa)}
            pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
            st-init (sm/init-state [pid] pid {:basalt-max-view-size 4 :validator-keys {pid kdesc}})]
        (is (= kdesc (get-in st-init [:validator-keys pid])))))))

;; =============================================================================
;; 5. Phase 4 Prep: Light Node Core :require-pqc? on Sealed DM Paths
;; =============================================================================

(deftest test-light-node-directory-and-dm-require-pqc
  (testing "check-directory-suite-compatibility rejects classical-only descriptor when :require-pqc? true"
    (let [desc {:nickname "alice"
                :crypto-suites [sealed/suite-v1-chacha20poly1305]}
          res (hub-identity/check-directory-suite-compatibility
               desc sealed/default-crypto-suites {:require-pqc? true})]
      (is (false? (:ok? res)))
      (is (false? (:compatible? res)))
      (is (= "pqc-suite-required" (:error res)))))

  (testing "hub-dispatch/handle-command :send rejects classical session when :require-pqc? true"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          peer-kp (crypto/generate-keypair)
          peer-hex (fressian/bytes->hex (:public peer-kp))
          st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:require-pqc? true})
                 (assoc-in [:sessions "sess-classical"]
                           {:state "open"
                            :peer peer-hex
                            :suite sealed/suite-v1-chacha20poly1305
                            :tx-key (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
                            :rx-key (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
                            :tx-seq 0
                            :outbox {}}))
          res (hub-dispatch/handle-command st
                                         {"cmd" "send"
                                          "session_id" "sess-classical"
                                          "text" "must-not-seal-classical"}
                                         (:private kp))]
      (is (false? (get-in res [:response "ok"])))
      (is (= "pqc-suite-required" (get-in res [:response "error"])))
      (is (= 1 (get-in res [:state :diagnostics :pqc-suite-required-rejected])))))

  (testing "Lumen H2: direct offer accept fails closed when :require-pqc? true and offer is classical-only"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          peer-kp (crypto/generate-keypair)
          peer-hex (fressian/bytes->hex (:public peer-kp))
          eph-kp (sealed/generate-x25519-keypair)
          st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:require-pqc? true})
                 (assoc-in [:pending-offers "sess-cls"]
                           {:session-id "sess-cls"
                            :caller peer-hex
                            :caller-ephemeral-pub (fressian/bytes->hex (:public eph-kp))
                            :crypto-suites [sealed/suite-v1-chacha20poly1305]
                            :epoch 10
                            :burn 500
                            :price 10}))
          res (hub-dispatch/handle-command st
                                         {"cmd" "accept"
                                          "session_id" "sess-cls"}
                                         (:private kp))]
      (is (false? (get-in res [:response "ok"])))
      (is (= "pqc-suite-required" (get-in res [:response "error"])))
      (is (= 1 (get-in res [:state :diagnostics :pqc-suite-required-rejected])))
      (is (some #(= :pqc-suite-required (:reason %)) (:effects res))))))

(deftest test-runtime-hydrate-startup-state-and-security-flags-echo
  (testing "Lumen H1 + L1: runtime/hydrate-startup-state propagates all 4 Window 1 flags (fresh & loaded) and echoes them in security_flags"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          ident {:pubkey-hex pub-hex}
          parsed (args/parse-light-node-args
                  ["serve"
                   "--principal-id" "echp1test"
                   "--sig-alg" "mldsa65"
                   "--require-pqc-identity"
                   "--require-pqc"]
                  {:default-state-dir "/tmp/st"})
          hyd-fresh (light-rt/hydrate-startup-state nil ident {} parsed)
          st-fresh (:state hyd-fresh)
          sf-fresh (get-in hyd-fresh [:security-flags-event "security_flags"])
          prior-loaded (hub-pers/init-light-state ident {:subnet-id "devnet.bitecho.org"})
          hyd-loaded (light-rt/hydrate-startup-state prior-loaded ident {} parsed)
          st-loaded (:state hyd-loaded)]
      (doseq [st [st-fresh st-loaded]]
        (is (= "echp1test" (:principal-id st)))
        (is (= "mldsa65" (:sig-alg st)))
        (is (true? (:require-pqc-identity? st)))
        (is (true? (:require-pqc? st))))
      (is (= "echp1test" (get sf-fresh "principal_id")))
      (is (= "mldsa65" (get sf-fresh "sig_alg")))
      (is (true? (get sf-fresh "require_pqc_identity")))
      (is (true? (get sf-fresh "require_pqc")))
      ;; Axiom M1: ctl status / /statusz (status-core/render-status) must also echo all 4 flags from state
      (let [rendered (status-core/render-status st-fresh {:runtime :nodejs})
            sf-status (get rendered "security_flags")]
        (is (= "echp1test" (get sf-status "principal_id")))
        (is (= "mldsa65" (get sf-status "sig_alg")))
        (is (true? (get sf-status "require_pqc_identity")))
        (is (true? (get sf-status "require_pqc")))
        (is (true? (get sf-status "env2_read")))
        (is (false? (get sf-status "env2_emit")))
        (is (false? (get sf-status "env2_pin_enforce")))
        (is (false? (get sf-status "env2_pin_persist"))))))

  (testing "Vector M1: non-default --envelope-v2-* flags propagate end-to-end (fresh & loaded) into startup-security-flags and ctl status"
    (let [kp (crypto/generate-keypair)
          ident {:pubkey-hex (fressian/bytes->hex (:public kp))}
          parsed (args/parse-light-node-args
                  ["serve"
                   "--envelope-v2-read=false"
                   "--envelope-v2-emit=true"
                   "--envelope-v2-pin-enforce=true"
                   "--envelope-v2-pin-persist=true"]
                  {:default-state-dir "/tmp/st"})
          hyd-fresh (light-rt/hydrate-startup-state nil ident {} parsed)
          st-fresh (:state hyd-fresh)
          sf-fresh (get-in hyd-fresh [:security-flags-event "security_flags"])
          prior-loaded (hub-pers/init-light-state ident {:subnet-id "devnet.bitecho.org"})
          hyd-loaded (light-rt/hydrate-startup-state prior-loaded ident {} parsed)
          st-loaded (:state hyd-loaded)
          sf-loaded (get-in hyd-loaded [:security-flags-event "security_flags"])]
      (doseq [st [st-fresh st-loaded]]
        (is (false? (:envelope-v2-read? st)))
        (is (true? (:envelope-v2-emit? st)))
        (is (true? (:envelope-v2-pin-enforce? st)))
        (is (true? (:envelope-v2-pin-persist? st))))
      (doseq [sf [sf-fresh sf-loaded
                  (get (status-core/render-status st-fresh {:runtime :nodejs}) "security_flags")
                  (get (status-core/render-status st-loaded {:runtime :nodejs}) "security_flags")]]
        (is (false? (get sf "env2_read")))
        (is (true? (get sf "env2_emit")))
        ;; Wave 31B (Risk 3 / Rule 6): unwired pin flags never echo true as no-op security controls
        (is (false? (get sf "env2_pin_enforce")))
        (is (false? (get sf "env2_pin_persist")))
        (is (= "unwired-disabled" (get sf "env2_pin_status")))))))

(defspec ^{:doc "Phase 4 Invariant: hydrate-startup-state refreshes stale persisted classical-only :crypto-suites to sealed/default-crypto-suites."}
  prop-hydrate-refreshes-stale-persisted-crypto-suites 20
  (prop/for-all [stale-suites (gen/elements [[sealed/suite-v1-aes256gcm]
                                             [sealed/suite-v1-chacha20poly1305]
                                             [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305]
                                             []
                                             nil])]
                (let [kp (crypto/generate-keypair)
                      ident {:pubkey-hex (fressian/bytes->hex (:public kp))}
                      prior (assoc (hub-pers/init-light-state ident {:subnet-id "devnet.bitecho.org"})
                                   :crypto-suites stale-suites)
                      hyd (light-rt/hydrate-startup-state prior ident {} {:require-pqc? true})
                      suites (get-in hyd [:state :crypto-suites])]
                  (and (= sealed/default-crypto-suites suites)
                       (boolean (some sealed/hybrid-suite? suites))))))

(deftest test-stale-persisted-suites-live-hybrid-offer-and-fail-closed-wire-offer
  (testing "Hydrated strict node sends hybrid-only offer that roundtrips through handle-wire-payload"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (fressian/bytes->hex (:public kp-a))
          pub-b (fressian/bytes->hex (:public kp-b))
          stale-a (assoc (hub-pers/init-light-state {:pubkey-hex pub-a} {:subnet-id "devnet.bitecho.org"})
                         :crypto-suites [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305]
                         :epoch 240100 :epoch-initialized? true :balance 100000)
          stale-b (assoc (hub-pers/init-light-state {:pubkey-hex pub-b} {:subnet-id "devnet.bitecho.org"})
                         :crypto-suites [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305]
                         :epoch 240100 :epoch-initialized? true :balance 100000)
          st-a (:state (light-rt/hydrate-startup-state stale-a {:pubkey-hex pub-a} {} {:require-pqc? true}))
          st-b (:state (light-rt/hydrate-startup-state stale-b {:pubkey-hex pub-b} {} {:require-pqc? true}))
          offer-res (hub-dispatch/handle-command st-a {"cmd" "offer" "to" pub-b} (:private kp-a))
          gossip-env (second (:net-envelopes offer-res))
          inner-msg (fressian/decode-wire (get-in gossip-env [:event :message :payload]))
          wire-bytes (fressian/encode-wire {:type :receive-gossip
                                            :subnet-id (get-in gossip-env [:event :subnet-id])
                                            :message (get-in gossip-env [:event :message])})
          recv-res (hub-dispatch/handle-wire-payload st-b wire-bytes (:private kp-b))
          sid (get-in offer-res [:response "session_id"])]
      (is (true? (get-in offer-res [:response "ok"])))
      (is (every? sealed/hybrid-suite? (:crypto-suites inner-msg)))
      (is (string? (:caller-mlkem-ek inner-msg)))
      (is (contains? (get-in recv-res [:state :pending-offers]) sid))))

  (testing "Rule 5: handle-wire-offer with :require-pqc? true counts & diagnoses rejected classical-only offer"
    (let [kp-a (crypto/generate-keypair)
          kp-b (crypto/generate-keypair)
          pub-a (fressian/bytes->hex (:public kp-a))
          pub-b (fressian/bytes->hex (:public kp-b))
          st-cls (assoc (hub-pers/init-light-state {:pubkey-hex pub-a} {:subnet-id "devnet.bitecho.org"})
                        :crypto-suites [sealed/suite-v1-aes256gcm]
                        :epoch 240100 :epoch-initialized? true :balance 100000)
          st-strict (assoc (hub-pers/init-light-state {:pubkey-hex pub-b} {:subnet-id "devnet.bitecho.org" :require-pqc? true})
                           :epoch 240100 :epoch-initialized? true :balance 100000)
          offer-res (hub-dispatch/handle-command st-cls {"cmd" "offer" "to" pub-b} (:private kp-a))
          gossip-env (second (:net-envelopes offer-res))
          inner-msg (fressian/decode-wire (get-in gossip-env [:event :message :payload]))
          recv-res (hub-session/handle-wire-offer st-strict inner-msg (:private kp-b))]
      (is (empty? (get-in recv-res [:state :pending-offers])))
      (is (= 1 (get-in recv-res [:state :diagnostics :pqc-suite-required-rejected])))
      (is (some #(= :pqc-suite-required (:reason %)) (:effects recv-res))))))

#?(:cljs
   (deftest test-full-node-parse-window1-pqc-cli-flags-m1
     (testing "Axiom seq 1983 M1: full_node_main/parse-window1-pqc-cli-flags parses all 4 Window 1 flags for run & infra-node"
       (let [parsed (full-node-main/parse-window1-pqc-cli-flags
                     ["infra-node" "cfg.edn"
                      "--principal-id" "echp1validator"
                      "--sig-alg" "mldsa65"
                      "--require-pqc-identity"
                      "--require-pqc"])]
         (is (= "echp1validator" (:principal-id parsed)))
         (is (= "mldsa65" (:sig-alg parsed)))
         (is (true? (:require-pqc-identity? parsed)))
         (is (true? (:require-pqc? parsed)))))))
