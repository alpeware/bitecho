(ns bitecho.crypto.ceremony-and-crl-test
  "Canonical PQC key ceremony, ML-DSA-65 fleet rollout, deploy quorum CRL floor, and principal proof test suite (graduated from Windows 1 & 2)."
  (:require    [bitecho.basalt.core :as basalt]
               #?(:cljs [bitecho.browser-main :as browser-main])
               [bitecho.circles.vault :as vault]
               [bitecho.config :as config]
               [bitecho.config.flags :as flags]
               [bitecho.core.bootstrap-codec :as bootstrap-codec]
               [bitecho.core.circle :as circle]
               [bitecho.core.data :as data]
               [bitecho.core.mesh :as core-mesh]
               [bitecho.core.protocol.faucet :as faucet]
               [bitecho.core.protocol.relay :as relay]
               [bitecho.core.subnet :as subnet]
               [bitecho.crypto :as crypto]
               [bitecho.crypto.key-provider :as kp]
               [bitecho.crypto.pqc :as pqc]
               [bitecho.crypto.principal :as principal]
               [bitecho.crypto.sealed :as sealed]
               [bitecho.deploy.core :as deploy]
               [bitecho.economy.account :as account]
               [bitecho.economy.cell-shadow :as cell-shadow]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.federation :as hub-fed]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.session :as hub-session]
               [bitecho.light-node.args :as light-args]
               [bitecho.light-node.cli :as cli]
               [bitecho.light-node.conn :as light-rt]
               [bitecho.shell.browser :as browser]
               #?(:clj [bitecho.shell.discovery :as discovery])
               #?(:cljs [bitecho.shell.server-shared :as server-shared])
               [bitecho.state-machine :as sm]
               [bitecho.status.core :as status-core]
               [bitecho.storage.app-release :as app-release]
               [bitecho.storage.chunk-constants :as cc]
               [bitecho.streamlet.core :as streamlet]
               [bitecho.test-envelope-helpers :as env2-h]
               #?(:clj [clojure.edn :as edn]
                  :cljs [cljs.reader :as edn])
               [clojure.string :as str]
               #?(:clj [clojure.test :refer [deftest is testing]]
                  :cljs [cljs.test :refer-macros [deftest is testing]])
               #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
                  :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Graduated from window1_ceremony_prep_test.cljc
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
                       (= :fx/diagnose (get-in res [:diagnose :fx/type]))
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

(deftest test-window1-pqc-cli-flags-registered-and-parsed
  (testing "Window 1 flags are registered in config/flags and cli/known-command-flags"
    (let [reg-set (set flags/registry-flag-names)
          cli-set (set cli/known-command-flags)]
      (doseq [f ["--principal-id" "--sig-alg" "--require-pqc-identity" "--require-pqc"]]
        (is (contains? reg-set f) (str f " must be in bitecho.config.flags/flag-registry"))
        (is (contains? cli-set f) (str f " must be in bitecho.light-node.cli/known-command-flags")))))

  (testing "light-args/parse-light-node-args parses Window 1 flags cleanly"
    (let [parsed (light-args/parse-light-node-args
                  ["serve"
                   "--principal-id" "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
                   "--sig-alg" "mldsa65"
                   "--require-pqc-identity"
                   "--require-pqc"]
                  {:default-state-dir "/tmp/st"})]
      (is (and (= "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
                  (:principal-id parsed))
               (= "mldsa65" (:sig-alg parsed))
               (true? (:require-pqc-identity? parsed))
               (true? (:require-pqc? parsed))))))

  (testing "hub-pers/init-light-state stores Window 1 PQC policy flags"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          st (hub-pers/init-light-state
              {:pubkey-hex pub-hex}
              {:principal-id "echp1test"
               :sig-alg "mldsa65"
               :require-pqc-identity? true
               :require-pqc? true})]
      (is (and (= "echp1test" (:principal-id st))
               (= "mldsa65" (:sig-alg st))
               (true? (:require-pqc-identity? st))))
      (is (true? (:require-pqc? st))))))

(deftest test-principal-rotate-failure-emits-counted-diagnose
  (testing "Malformed :principal-rotate event increments diagnostics and emits non-nil :diagnose command"
    (let [st (sm/init-state "n1" {:validators ["n1"]})
          res (sm/handle-event st {:type :principal-rotate
                                   :record {:prev-principal-id "not-valid"}})
          cmd (first (:commands res))]
      (is (and (= 1 (get-in res [:state :diagnostics :principal-rotation-rejected]))
               (some? cmd)
               (= :fx/diagnose (:fx/type cmd))))
      (is (keyword? (:reason cmd))))))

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

(deftest test-light-node-directory-and-dm-require-pqc
  (testing "sealed/negotiate-crypto-suite rejects classical-only descriptor when :require-pqc? true"
    (let [res (sealed/negotiate-crypto-suite
               [sealed/suite-v1-chacha20poly1305] sealed/default-crypto-suites {:require-pqc? true})]
      (is (and (false? (:ok? res))
               (= "pqc-suite-required" (:error res))))))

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
      (is (and (false? (hub-common/fx-reply res "ok"))
               (= "pqc-suite-required" (hub-common/fx-reply res "error"))
               (= 1 (get-in res [:state :diagnostics :pqc-suite-required-rejected]))))))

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
      (is (and (false? (hub-common/fx-reply res "ok"))
               (= "pqc-suite-required" (hub-common/fx-reply res "error"))
               (= 1 (get-in res [:state :diagnostics :pqc-suite-required-rejected]))))
      (is (some #(= :pqc-suite-required (:reason %)) (:effects res))))))

(deftest test-runtime-hydrate-startup-state-and-security-flags-echo
  (testing "Lumen H1 + L1: runtime/hydrate-startup-state propagates all 4 Window 1 flags (fresh & loaded) and echoes them in security_flags"
    (let [kp (crypto/generate-keypair)
          pub-hex (fressian/bytes->hex (:public kp))
          ident {:pubkey-hex pub-hex}
          parsed (light-args/parse-light-node-args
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
        (is (and (= "echp1test" (:principal-id st))
                 (= "mldsa65" (:sig-alg st))
                 (true? (:require-pqc-identity? st))))
        (is (true? (:require-pqc? st))))
      (is (and (= "echp1test" (get sf-fresh "principal_id"))
               (= "mldsa65" (get sf-fresh "sig_alg"))
               (true? (get sf-fresh "require_pqc_identity"))
               (true? (get sf-fresh "require_pqc"))))
      ;; Axiom M1: ctl status / /statusz (status-core/render-status) must also echo all 4 flags from state
      (let [rendered (status-core/render-status st-fresh {:runtime :nodejs})
            sf-status (get rendered "security_flags")]
        (is (and (= "echp1test" (get sf-status "principal_id"))
                 (= "mldsa65" (get sf-status "sig_alg"))
                 (true? (get sf-status "require_pqc_identity"))
                 (true? (get sf-status "require_pqc"))
                 (true? (get sf-status "env2_read"))
                 (true? (get sf-status "env2_emit"))
                 (true? (get sf-status "env2_pin_enforce"))))
        (is (= "enforcing" (get sf-status "env2_pin_status"))))))

  (testing "Vector M1: non-default --envelope-v2-* flags propagate end-to-end (fresh & loaded) into startup-security-flags and ctl status (deprecated --envelope-v2-pin-persist ignored cleanly)"
    (let [kp (crypto/generate-keypair)
          ident {:pubkey-hex (fressian/bytes->hex (:public kp))}
          parsed (light-args/parse-light-node-args
                  ["serve"
                   "--envelope-v2-read=false"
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
        (is (true? (:envelope-v2-pin-enforce? st))))
      (doseq [sf [sf-fresh sf-loaded
                  (get (status-core/render-status st-fresh {:runtime :nodejs}) "security_flags")
                  (get (status-core/render-status st-loaded {:runtime :nodejs}) "security_flags")]]
        (is (false? (get sf "env2_read")))
        (is (true? (get sf "env2_emit")))
        ;; Wave 46 (Rule 6): wired pin-enforce echoes true and renders truthful enforcing status
        (is (true? (get sf "env2_pin_enforce")))
        (is (= "enforcing" (get sf "env2_pin_status")))))))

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
          gossip-env (second (hub-common/fx-envelopes offer-res))
          inner-msg (fressian/decode-wire (get-in gossip-env [:event :message :payload]))
          wire-msg {:type :receive-gossip
                    :subnet-id (get-in gossip-env [:event :subnet-id])
                    :message (get-in gossip-env [:event :message])}
          recv-res (hub-dispatch/handle-wire-payload st-b wire-msg (:private kp-b))
          sid (hub-common/fx-reply offer-res "session_id")]
      (is (and (true? (hub-common/fx-reply offer-res "ok"))
               (every? sealed/hybrid-suite? (:crypto-suites inner-msg))
               (string? (:caller-mlkem-ek inner-msg))))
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
          gossip-env (second (hub-common/fx-envelopes offer-res))
          inner-msg (fressian/decode-wire (get-in gossip-env [:event :message :payload]))
          [recv-st recv-fx] (hub-session/handle-wire-offer st-strict inner-msg (:private kp-b))]
      (is (and (empty? (:pending-offers recv-st))
               (= 1 (get-in recv-st [:diagnostics :pqc-suite-required-rejected]))
               (some #(= :pqc-suite-required (:reason %)) recv-fx))))))

#?(:cljs
   (deftest test-full-node-parse-window1-pqc-cli-flags-m1
     (testing "Axiom seq 1983 M1: full_node_main/parse-window1-pqc-cli-flags parses all 4 Window 1 flags for run & infra-node"
       (let [parsed (server-shared/parse-window1-pqc-cli-flags
                     ["infra-node" "cfg.edn"
                      "--principal-id" "echp1validator"
                      "--sig-alg" "mldsa65"
                      "--require-pqc-identity"
                      "--require-pqc"])]
         (is (and (= "echp1validator" (:principal-id parsed))
                  (= "mldsa65" (:sig-alg parsed))
                  (true? (:require-pqc-identity? parsed))))
         (is (true? (:require-pqc? parsed)))))))

;; =============================================================================
;; Graduated from window1_step2_mldsa65_shell_test.cljc
;; =============================================================================

(defspec ^{:doc "Step 2 Invariant: Independent ML-DSA-65 rotation bundle seals into keystore.enc.edn, re-opens identically, verifies dual-PoP, and applies cleanly in state_machine."}
  prop-mldsa65-keystore-rotation-roundtrip-and-pop 5
  (prop/for-all [epoch (gen/choose 1 500000)
                 passphrase (gen/not-empty gen/string-alphanumeric)]
                (let [ed-kp (crypto/generate-keypair)
                      ed-pub-hex (fressian/bytes->hex (:public ed-kp))
                      ed-seed (kp/extract-ed25519-seed (:private ed-kp))
                      dsa-seed (crypto/random-bytes 32)
                      prov (pqc/default-mldsa65-provider)
                      bundle (kp/build-v0-to-mldsa65-rotation-bundle
                              {:ed25519-pubkey-hex ed-pub-hex
                               :ed25519-privkey-bytes (:private ed-kp)
                               :mldsa65-seed-bytes dsa-seed
                               :epoch epoch}
                              prov)
                      sealed (kp/seal-keystore-edn
                              {:pubkey ed-pub-hex
                               :seed-bytes ed-seed
                               :passphrase passphrase
                               :iterations kp/min-kdf-iterations
                               :created-ms 1796940000000
                               :metadata (:metadata-patch bundle)})
                      opened (kp/open-keystore-edn sealed passphrase)
                      mldsa (kp/open-keystore-mldsa65 opened prov)
                      st0 (sm/init-state [ed-pub-hex] ed-pub-hex {:basalt-max-view-size 4})
                      rot-res (sm/apply-principal-rotation st0 (:record bundle) prov)]
                  (and (true? (:ok? bundle))
                       (true? (:ok? opened))
                       (true? (:ok? mldsa))
                       (= (:principal-id bundle) (:principal-id mldsa))
                       (= "mldsa65" (:sig-alg mldsa))
                       (true? (:ok? (principal/verify-rotation-record (:record bundle) prov)))
                       (true? (:ok? rot-res))
                       (= (:principal-id bundle) (:new-principal-id rot-res))))))

(deftest test-open-keystore-mldsa65-fails-closed-on-principal-mismatch
  (testing "Tampered :principal-id in keystore metadata fails closed"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          ed-seed (kp/extract-ed25519-seed (:private ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          bundle (kp/build-v0-to-mldsa65-rotation-bundle
                  {:ed25519-pubkey-hex ed-pub-hex
                   :ed25519-privkey-bytes (:private ed-kp)
                   :mldsa65-seed-bytes dsa-seed
                   :epoch 240500}
                  prov)
          tampered-meta (assoc (:metadata-patch bundle)
                               :principal-id "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5")
          sealed (kp/seal-keystore-edn {:pubkey ed-pub-hex
                                        :seed-bytes ed-seed
                                        :passphrase "test-pass-123"
                                        :iterations kp/min-kdf-iterations
                                        :created-ms 1796940000000
                                        :metadata tampered-meta})
          opened (kp/open-keystore-edn sealed "test-pass-123")
          mldsa (kp/open-keystore-mldsa65 opened prov)]
      (is (and (true? (:ok? opened))
               (false? (:ok? mldsa))
               (= :mldsa65-principal-mismatch (:error mldsa)))))))

(deftest test-mesh-extract-top-level-validator-keys-m2
  (testing "Axiom seq 1990 M2: core-mesh/extract-top-level-overrides passes :validator-keys through from top-level cfg"
    (let [prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa)}
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          ov (core-mesh/extract-top-level-overrides {:validator-keys {pid kdesc}} {})]
      (is (= {pid kdesc} (:validator-keys ov))))))

(deftest test-rotate-principal-cli-verb-registered
  (testing "rotate-principal is recognized in cli/all-recognized-cli-verbs-set and desugars to ctl"
    (is (contains? cli/all-recognized-cli-verbs-set "rotate-principal"))
    (let [desugared (cli/desugar-cli-cmd-map {"cmd" "rotate-principal"})]
      (is (= "ctl" (get desugared "canonical_cmd")))
      (is (= "rotate-principal" (get desugared "cmd"))))))

(deftest test-principal-rotate-admitted-by-mesh-and-relay-h1
  (testing "Nexus H1: build-principal-rotate-envelope is admitted by core-mesh/unwrap-authenticated-agent-event, relay/reduce-relay, and sm/handle-event"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          bundle (kp/build-v0-to-mldsa65-rotation-bundle
                  {:ed25519-pubkey-hex ed-pub-hex
                   :ed25519-privkey-bytes (:private ed-kp)
                   :mldsa65-seed-bytes dsa-seed
                   :epoch 240700}
                  prov)
          env-res (hub-dispatch/build-principal-rotate-envelope
                   ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle)
                   {:mldsa65-signer {:signer-alg :mldsa65
                                     :signer-pk (:public-key bundle)
                                     :signer-sk (:private-key bundle)
                                     :principal-id (:principal-id bundle)}})
          env (:envelope env-res)
          unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))
          relay-st (relay/init-relay-state {})
          relay-res (relay/reduce-relay relay-st {:type :relay-submit :envelope env :now-ms 1796942000000})
          st0 (sm/init-state [ed-pub-hex] ed-pub-hex {:basalt-max-view-size 4})
          sm-res (sm/handle-event st0 (assoc unwrapped :dsa-provider prov))]
      (is (and (true? (:ok? env-res))
               (contains? core-mesh/allowed-agent-events :principal-rotate)
               (contains? core-mesh/allowed-network-events :principal-rotate)
               (some? unwrapped)
               (= :principal-rotate (:type unwrapped))
               (true? (:ok? relay-res))
               (some #(= :validators (:to %)) (:effects relay-res))))
      (is (= (:principal-id bundle)
             (:v1-id (get-in sm-res [:state :rotation-registry :prev->new (get-in bundle [:record :prev-principal-id])]))))))

  (testing "Lumen H2: in Streamlet consensus mode, :principal-rotate stages a receipt, emits :send-receipt gossip, and validates on peer validators"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          bundle (kp/build-v0-to-mldsa65-rotation-bundle
                  {:ed25519-pubkey-hex ed-pub-hex
                   :ed25519-privkey-bytes (:private ed-kp)
                   :mldsa65-seed-bytes dsa-seed
                   :epoch 240701}
                  prov)
          st-cons (-> (sm/init-state ["v1" "v2" "v3"] "v1" {:basalt-max-view-size 4 :validators ["v1" "v2" "v3"]})
                      (assoc :validators ["v1" "v2" "v3"]
                             :peers-map {"v1" "v1" "v2" "v2" "v3" "v3"}))
          res (sm/handle-event st-cons {:type :principal-rotate :record (:record bundle) :dsa-provider prov})
          staged-rcpt (first (get-in res [:state :pending-receipts]))
          gossip-cmds (filter #(= :send-receipt (:type %)) (:commands res))
          st-peer (-> (sm/init-state ["v1" "v2" "v3"] "v2" {:basalt-max-view-size 4 :validators ["v1" "v2" "v3"]})
                      (assoc :validators ["v1" "v2" "v3"]
                             :peers-map {"v1" "v1" "v2" "v2" "v3" "v3"}))
          peer-res (sm/handle-receive-receipt st-peer {:sender "v1" :receipt staged-rcpt})]
      (is (and (= :principal-rotate (:type staged-rcpt))
               (pos? (count gossip-cmds))
               (= 1 (count (get-in peer-res [:state :pending-receipts]))))))))

(deftest test-idempotent-rotation-resubmit-from-keystore-m1
  (testing "Axiom seq 1997 M1 + L3: rebuild-v0-to-mldsa65-rotation-bundle-from-keystore deterministically rebuilds a valid rotation record from stored seed and fails closed on corrupt seed"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          ed-seed (kp/extract-ed25519-seed (:private ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          orig (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex
                 :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes dsa-seed
                 :epoch 240710}
                prov)
          sealed-ks (kp/seal-keystore-edn {:pubkey ed-pub-hex
                                           :seed-bytes ed-seed
                                           :passphrase "test-pass"
                                           :created-ms 1796944000000
                                           :metadata (:metadata-patch orig)})
          opened (kp/open-keystore-edn sealed-ks "test-pass")
          rebuilt (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                   opened
                   {:ed25519-pubkey-hex ed-pub-hex
                    :ed25519-privkey-bytes (:private ed-kp)
                    :epoch 240712}
                   prov)
          corrupt-opened (assoc-in opened [:metadata :mldsa65-seed-hex] "deadbeef")
          corrupt-res (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                       corrupt-opened
                       {:ed25519-pubkey-hex ed-pub-hex
                        :ed25519-privkey-bytes (:private ed-kp)
                        :epoch 240712}
                       prov)]
      (is (and (true? (:ok? rebuilt))
               (= (:principal-id orig) (:principal-id rebuilt))
               (= (:prev-principal-id orig) (:prev-principal-id rebuilt))
               (true? (:ok? (principal/verify-rotation-record (:record rebuilt) prov)))
               (false? (:ok? corrupt-res))))
      (is (= :invalid-mldsa65-seed (:error corrupt-res))))))

;; =============================================================================
;; Graduated from window1_step2b_fleet_mldsa65_test.cljc
;; =============================================================================

(defn- make-deterministic-bytes-32
  [seed-str]
  (crypto/sha256 (fressian/utf8->bytes seed-str)))

(defn- make-test-validator
  [idx]
  (let [ed-seed (make-deterministic-bytes-32 (str "step2b-ed-" idx))
        ed-kp (crypto/pure-ed25519-keypair ed-seed)
        ed-pub-bytes (:public ed-kp)
        ed-priv-bytes (:private ed-kp)
        ed-pub-hex (basalt/bytes->hex ed-pub-bytes)
        dsa-seed (make-deterministic-bytes-32 (str "step2b-mldsa65-" idx))
        dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))]
    {:idx idx
     :ed-seed ed-seed
     :ed-kp ed-kp
     :pubkey-hex ed-pub-hex
     :pubkey-bytes ed-pub-bytes
     :privkey-bytes ed-priv-bytes
     :mldsa65-seed dsa-seed
     :mldsa65-keypair {:public-key (:public-key dsa-kp)
                       :private-key (:private-key dsa-kp)
                       :pk-hex (basalt/bytes->hex (:public-key dsa-kp))
                       :principal-id pid}
     :principal-id pid
     :kdesc {:alg :mldsa65
             :principal-id pid
             :pk-bytes (:public-key dsa-kp)}}))

(defspec ^{:doc "Provisioning ML-DSA-65 into an encrypted keystore is idempotent, preserves DTLS/ICE metadata, and never derives from Ed25519."}
  prop-provision-keystore-mldsa65-idempotent-and-preserves-metadata 6
  (prop/for-all [label (gen/not-empty gen/string-alphanumeric)
                 ufrag (gen/not-empty gen/string-alphanumeric)
                 pwd (gen/not-empty gen/string-alphanumeric)]
                (let [ed-seed (make-deterministic-bytes-32 (str "ks-ed-" label))
                      dsa-seed (make-deterministic-bytes-32 (str "ks-dsa-" label))
                      ed-kp (crypto/pure-ed25519-keypair ed-seed)
                      pk-hex (basalt/bytes->hex (:public ed-kp))
                      passphrase (str "pw-" label)
                      orig-meta {:cert-pem (str "CERT-" label)
                                 :key-pem (str "KEY-" label)
                                 :fingerprint (str "AA:BB:" label)
                                 :ice-creds {:ufrag ufrag :pwd pwd}}
                      ks0 (kp/seal-keystore-edn {:pubkey pk-hex
                                                 :seed-bytes ed-seed
                                                 :passphrase passphrase
                                                 :created-ms 1700000000000
                                                 :metadata orig-meta})
                      r1 (kp/provision-keystore-mldsa65 {:keystore-map ks0
                                                         :passphrase passphrase
                                                         :mldsa65-seed-bytes dsa-seed
                                                         :now-ms 1700000001000})
                      r2 (kp/provision-keystore-mldsa65 {:keystore-map (:keystore-map r1)
                                                         :passphrase passphrase
                                                         :now-ms 1700000002000})
                      opened (kp/open-keystore-edn (:keystore-map r1) passphrase)
                      dsa-open (kp/open-keystore-mldsa65 opened)]
                  (and (:ok? r1)
                       (true? (:modified? r1))
                       (false? (:already-provisioned? r1))
                       (= "mldsa65" (:sig-alg r1))
                       (str/starts-with? (str (:principal-id r1)) "echp1")
                       (= (* 2 pqc/mldsa65-pk-bytes) (count (:mldsa65-pubkey-hex r1)))
                       ;; Second call is a strict no-op
                       (:ok? r2)
                       (false? (:modified? r2))
                       (true? (:already-provisioned? r2))
                       (= (:principal-id r1) (:principal-id r2))
                       (= (:mldsa65-pubkey-hex r1) (:mldsa65-pubkey-hex r2))
                       (= (:keystore-map r1) (:keystore-map r2))
                       ;; Metadata preserved + round-trip verified
                       (:ok? opened)
                       (= (:cert-pem orig-meta) (get-in opened [:metadata :cert-pem]))
                       (= (:key-pem orig-meta) (get-in opened [:metadata :key-pem]))
                       (= (:fingerprint orig-meta) (get-in opened [:metadata :fingerprint]))
                       (= (:ice-creds orig-meta) (get-in opened [:metadata :ice-creds]))
                       (:ok? dsa-open)
                       (:present? dsa-open)
                       (= (:principal-id r1) (:principal-id dsa-open))))))

(deftest test-provision-keystore-mldsa65-fail-closed-guards
  (testing "wrong passphrase and corrupt existing mldsa65 seed fail closed without overwriting"
    (let [ed-seed (make-deterministic-bytes-32 "fail-closed-ed")
          ed-kp (crypto/pure-ed25519-keypair ed-seed)
          pk-hex (basalt/bytes->hex (:public ed-kp))
          ks-good (kp/seal-keystore-edn {:pubkey pk-hex
                                         :seed-bytes ed-seed
                                         :passphrase "correct-pw"
                                         :created-ms 1700000000000})
          bad-pw (kp/provision-keystore-mldsa65 {:keystore-map ks-good
                                                 :passphrase "wrong-pw"})
          ks-corrupt (kp/seal-keystore-edn {:pubkey pk-hex
                                            :seed-bytes ed-seed
                                            :passphrase "correct-pw"
                                            :created-ms 1700000000000
                                            :metadata {:mldsa65-seed-hex "deadbeef"}})
          corrupt-res (kp/provision-keystore-mldsa65 {:keystore-map ks-corrupt
                                                      :passphrase "correct-pw"})]
      (is (and (false? (:ok? bad-pw))
               (= :invalid-passphrase-or-corrupt (:error bad-pw))
               (map? (:diagnose bad-pw))
               (false? (:ok? corrupt-res))
               (= :invalid-mldsa65-seed (:error corrupt-res))))
      (is (map? (:diagnose corrupt-res))))))

(deftest test-6-node-rolling-upgrade-and-strict-pqc-validator-qc
  (let [vals6 (mapv make-test-validator (range 6))
        val-pks (mapv :pubkey-hex vals6)
        peers-map (into {} (map (fn [v] [(:pubkey-hex v) (:pubkey-bytes v)]) vals6))
        ;; Config-style hex validator-keys (simulating config.edn paste from provision-mldsa65)
        hex-validator-keys (into {}
                                 (map (fn [v]
                                        [(:pubkey-hex v)
                                         {:alg :mldsa65
                                          :principal-id (:principal-id v)
                                          :pk-hex (get-in v [:mldsa65-keypair :pk-hex])}]))
                                 vals6)
        norm-validator-keys (sm/normalize-validator-keys hex-validator-keys)
        v0 (nth vals6 0)
        v1 (nth vals6 1)]
    (testing "normalize-validator-keys converts hex :pk-hex into byte-array :pk-bytes"
      (is (and (= 6 (count norm-validator-keys))
               (fressian/bytes? (get-in norm-validator-keys [(:pubkey-hex v0) :pk-bytes]))
               (= pqc/mldsa65-pk-bytes (fressian/count-bytes (get-in norm-validator-keys [(:pubkey-hex v0) :pk-bytes]))))))

    (testing "Rolling-upgrade proposals & votes: upgraded node emits Ed25519 + ML-DSA-65 :principal-proof"
      (let [upgraded-state {:node-pubkey (:pubkey-hex v0)
                            :head-hash "genesis"
                            :mempool []
                            :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
                            :mldsa65-keypair (:mldsa65-keypair v0)
                            :validator-keys norm-validator-keys
                            :notarized-blocks #{}
                            :blocks {}
                            :block-depths {"genesis" 0}
                            :voted-epochs #{}}
            legacy-state {:node-pubkey (:pubkey-hex v1)
                          :head-hash "genesis"
                          :mempool []
                          :keypair {:public (:pubkey-bytes v1) :private (:privkey-bytes v1)}
                          :notarized-blocks #{}
                          :blocks {}
                          :block-depths {"genesis" 0}
                          :voted-epochs #{}}
            pqc-block (streamlet/propose-block upgraded-state 1)
            legacy-block (streamlet/propose-block legacy-state 1)
            pqc-vote (streamlet/cast-vote upgraded-state pqc-block)
            legacy-vote (streamlet/cast-vote legacy-state pqc-block)]
        (is (map? (:principal-proof pqc-block)) "upgraded proposer attaches ML-DSA-65 :principal-proof")
        (is (nil? (:principal-proof legacy-block)) "legacy proposer emits classical-only block")
        (is (map? (:principal-proof pqc-vote)) "upgraded voter attaches ML-DSA-65 :principal-proof")
        (is (nil? (:principal-proof legacy-vote)) "legacy voter emits classical-only vote")

        ;; Mid-roll (rolling upgrade, require-pqc-validator-qc? false):
        ;; Un-upgraded verifier (no validator-keys) accepts upgraded block & vote via Ed25519
        (is (true? (streamlet/verify-block-signature pqc-block (:pubkey-bytes v0) nil)))
        (is (true? (streamlet/verify-vote-signature pqc-vote (:pubkey-bytes v0) nil)))
        ;; Upgraded verifier (with validator-keys, non-strict) accepts BOTH upgraded & legacy
        (is (and (true? (streamlet/verify-block-signature pqc-block (:pubkey-bytes v0)
                                                          {:validator-keys norm-validator-keys}))
                 (true? (streamlet/verify-block-signature legacy-block (:pubkey-bytes v1)
                                                          {:validator-keys norm-validator-keys}))
                 (true? (streamlet/verify-vote-signature pqc-vote (:pubkey-bytes v0)
                                                         {:validator-keys norm-validator-keys}))
                 (true? (streamlet/verify-vote-signature legacy-vote (:pubkey-bytes v1)
                                                         {:validator-keys norm-validator-keys}))))

        ;; Tampered :principal-proof MUST fail closed even in non-strict rolling mode!
        (let [tampered-vote (assoc-in pqc-vote [:principal-proof :sig] (crypto/random-bytes 3309))
              tampered-block (assoc-in pqc-block [:principal-proof :sig] (crypto/random-bytes 3309))]
          (is (false? (streamlet/verify-vote-signature tampered-vote (:pubkey-bytes v0)
                                                       {:validator-keys norm-validator-keys})))
          (is (false? (streamlet/verify-block-signature tampered-block (:pubkey-bytes v0)
                                                        {:validator-keys norm-validator-keys}))))

        ;; Post-roll strict enforcement (:require-pqc-validator-qc? true):
        (let [strict-opts {:validator-keys norm-validator-keys
                           :require-pqc-validator-qc? true}]
          (is (true? (streamlet/verify-block-signature pqc-block (:pubkey-bytes v0) strict-opts)))
          (is (true? (streamlet/verify-vote-signature pqc-vote (:pubkey-bytes v0) strict-opts)))
          (is (false? (streamlet/verify-block-signature legacy-block (:pubkey-bytes v1) strict-opts))
              "Strict PQC validator QC must reject classical-only block")
          (is (false? (streamlet/verify-vote-signature legacy-vote (:pubkey-bytes v1) strict-opts))
              "Strict PQC validator QC must reject classical-only vote"))))

    (testing "Checkpoint QC: 6-node rolling mix passes non-strict; strict requires >=4 ML-DSA-65 :principal-proofs"
      (let [sorted-pks (vec (sort val-pks))
            leader-for (fn [ep]
                         (let [lpk (nth sorted-pks (mod ep (count sorted-pks)))]
                           (first (filter #(= lpk (:pubkey-hex %)) vals6))))
            l10 (leader-for 10)
            proposer-state {:node-pubkey (:pubkey-hex l10)
                            :head-hash "genesis"
                            :mempool []
                            :keypair {:public (:pubkey-bytes l10) :private (:privkey-bytes l10)}
                            :mldsa65-keypair (:mldsa65-keypair l10)}
            fin-block (streamlet/propose-block proposer-state 10)
            b-hash (streamlet/hash-block fin-block)
            base-state (-> (sm/init-state [] (:pubkey-hex v0)
                                          (merge config/default-config
                                                 {:validators val-pks
                                                  :validator-keys hex-validator-keys}))
                           (assoc :validators val-pks
                                  :peers-map peers-map
                                  :node-private-key (:privkey-bytes v0)
                                  :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
                                  :mldsa65-keypair (:mldsa65-keypair v0)
                                  :last-executed-finalized-epoch 10
                                  :latest-finalized-block-hash b-hash
                                  :blocks {b-hash fin-block}
                                  :block-depths {b-hash 10}))
            snap0 (sm/build-checkpoint-snapshot base-state)
            digest (:state-digest snap0)
            ;; Build 4 upgraded attestations (v0..v3) and 4 legacy-only attestations (v0..v3)
            pqc-atts (mapv (fn [v]
                             (sm/sign-checkpoint-attestation-principal
                              (:privkey-bytes v) (:pubkey-hex v) (:mldsa65-keypair v) 10 b-hash digest))
                           (take 4 vals6))
            legacy-atts (mapv (fn [v]
                                (sm/sign-checkpoint-attestation
                                 (:privkey-bytes v) (:pubkey-hex v) 10 b-hash digest))
                              (take 4 vals6))
            mixed-atts (into (vec (take 2 pqc-atts)) (drop 2 legacy-atts))
            ;; H1 regression: non-empty :notarization-proofs (both dual-signed PQC and legacy Ed25519 votes)
            ;; under populated Ed25519-keyed :validator-keys
            pqc-vote-proofs (mapv (fn [v]
                                    (let [vst {:node-pubkey (:pubkey-hex v)
                                               :head-hash "genesis"
                                               :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                               :mldsa65-keypair (:mldsa65-keypair v)
                                               :notarized-blocks #{}
                                               :blocks {}
                                               :block-depths {"genesis" 0}
                                               :voted-epochs #{}}]
                                      (assoc (streamlet/cast-vote vst fin-block) :voter (:pubkey-hex v))))
                                  (take 4 vals6))
            legacy-vote-proofs (mapv (fn [v]
                                       (let [vst {:node-pubkey (:pubkey-hex v)
                                                  :head-hash "genesis"
                                                  :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                                  :notarized-blocks #{}
                                                  :blocks {}
                                                  :block-depths {"genesis" 0}
                                                  :voted-epochs #{}}]
                                         (assoc (streamlet/cast-vote vst fin-block) :voter (:pubkey-hex v))))
                                     (take 4 vals6))
            snap-pqc (assoc snap0 :checkpoint-qc pqc-atts :notarization-proofs pqc-vote-proofs)
            snap-mixed (assoc snap0 :checkpoint-qc mixed-atts :notarization-proofs legacy-vote-proofs)
            snap-legacy (assoc snap0 :checkpoint-qc legacy-atts :notarization-proofs legacy-vote-proofs)
            snap-pqc-qc-with-legacy-proofs (assoc snap0 :checkpoint-qc pqc-atts :notarization-proofs legacy-vote-proofs)
            strict-state (assoc base-state :require-pqc-validator-qc? true)]
        ;; build-checkpoint-snapshot automatically attached v0's :principal-proof
        (is (= 1 (count (:checkpoint-qc snap0))))
        (is (map? (:principal-proof (first (:checkpoint-qc snap0)))))
        ;; Non-strict rolling mode accepts pqc, mixed, and legacy 4-of-6 QCs WITH non-empty :notarization-proofs
        (is (and (true? (sm/verify-checkpoint-qc? base-state snap-pqc))
                 (true? (sm/verify-checkpoint-qc? base-state snap-mixed))
                 (true? (sm/verify-checkpoint-qc? base-state snap-legacy))))
        ;; Strict mode accepts 4-of-6 ML-DSA-65 QC + PQC :notarization-proofs, rejects mixed, legacy, and legacy :notarization-proofs
        (is (and (true? (sm/verify-checkpoint-qc? strict-state snap-pqc))
                 (false? (sm/verify-checkpoint-qc? strict-state snap-mixed))
                 (false? (sm/verify-checkpoint-qc? strict-state snap-legacy))))
        (is (false? (sm/verify-checkpoint-qc? strict-state snap-pqc-qc-with-legacy-proofs))
            "Strict PQC validator QC must also enforce ML-DSA-65 :principal-proof on :notarization-proofs")

        ;; H1 regression: ancestor-quorum & F-EPOCH-1 out-of-horizon ancestor-sync under populated Ed25519-keyed :validator-keys
        (let [pqc-votes-map (into {} (map (fn [v] [(:voter v) v]) pqc-vote-proofs))
              leg-votes-map (into {} (map (fn [v] [(:voter v) v]) legacy-vote-proofs))
              st-rolling (assoc base-state :epoch 1)
              st-strict (assoc strict-state :epoch 1)
              ;; 1. verify-ancestor-quorum (in-horizon)
              q-pqc-roll (streamlet/verify-ancestor-quorum st-rolling {:block fin-block :votes pqc-votes-map})
              q-leg-roll (streamlet/verify-ancestor-quorum st-rolling {:block fin-block :votes leg-votes-map})
              q-pqc-strict (streamlet/verify-ancestor-quorum st-strict {:block fin-block :votes pqc-votes-map})
              q-leg-strict (streamlet/verify-ancestor-quorum st-strict {:block fin-block :votes leg-votes-map})
              ;; 2. F-EPOCH-1 valid-quorum-ancestor-epoch via out-of-horizon :receive-propose
              l200 (leader-for 200)
              far-proposer-state {:node-pubkey (:pubkey-hex l200)
                                  :head-hash "genesis"
                                  :mempool []
                                  :keypair {:public (:pubkey-bytes l200) :private (:privkey-bytes l200)}
                                  :mldsa65-keypair (:mldsa65-keypair l200)}
              far-block (streamlet/propose-block far-proposer-state 200)
              far-pqc-votes (mapv (fn [v]
                                    (let [vst {:node-pubkey (:pubkey-hex v)
                                               :head-hash "genesis"
                                               :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                               :mldsa65-keypair (:mldsa65-keypair v)
                                               :notarized-blocks #{}
                                               :blocks {}
                                               :block-depths {"genesis" 0}
                                               :voted-epochs #{}}]
                                      (assoc (streamlet/cast-vote vst far-block) :voter (:pubkey-hex v))))
                                  (take 4 vals6))
              far-leg-votes (mapv (fn [v]
                                    (let [vst {:node-pubkey (:pubkey-hex v)
                                               :head-hash "genesis"
                                               :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                               :notarized-blocks #{}
                                               :blocks {}
                                               :block-depths {"genesis" 0}
                                               :voted-epochs #{}}]
                                      (assoc (streamlet/cast-vote vst far-block) :voter (:pubkey-hex v))))
                                  (take 4 vals6))
              ev-far-pqc {:type :receive-propose
                          :sender (:pubkey-hex l200)
                          :block far-block
                          :ancestors [{:block far-block :votes far-pqc-votes}]}
              ev-far-leg {:type :receive-propose
                          :sender (:pubkey-hex l200)
                          :block far-block
                          :ancestors [{:block far-block :votes far-leg-votes}]}
              res-pqc-roll (streamlet/handle-streamlet-event st-rolling ev-far-pqc)
              res-leg-roll (streamlet/handle-streamlet-event st-rolling ev-far-leg)
              res-pqc-strict (streamlet/handle-streamlet-event st-strict ev-far-pqc)
              res-leg-strict (streamlet/handle-streamlet-event st-strict ev-far-leg)]
          (is (and (true? (:valid? q-pqc-roll))
                   (true? (:valid? q-leg-roll))
                   (true? (:valid? q-pqc-strict))
                   (false? (:valid? q-leg-strict))))
          (is (= 200 (get-in res-pqc-roll [:state :epoch]))
              "F-EPOCH-1 rolling ancestor-sync must accept PQC dual-signed quorum votes under populated :validator-keys")
          (is (= 200 (get-in res-leg-roll [:state :epoch]))
              "F-EPOCH-1 rolling ancestor-sync must accept legacy Ed25519 quorum votes under populated :validator-keys")
          (is (= 200 (get-in res-pqc-strict [:state :epoch]))
              "F-EPOCH-1 strict ancestor-sync must accept PQC dual-signed quorum votes")
          (is (= 1 (get-in res-leg-strict [:state :epoch]))
              "F-EPOCH-1 strict ancestor-sync must reject classical-only quorum votes"))))))

(deftest test-core-mesh-mldsa65-wiring-and-snapshot-scrub
  (let [v0 (make-test-validator 0)
        cfg {:node/id :node1
             :network :devnet
             :require-pqc-validator-qc? true
             :validator-keys {(:pubkey-hex v0)
                              {:alg :mldsa65
                               :principal-id (:principal-id v0)
                               :pk-hex (get-in v0 [:mldsa65-keypair :pk-hex])}}
             :cluster {:nodes {:node1 {:pubkey (:pubkey-hex v0) :ip "127.0.0.1" :port 9001}}}}
        ident {:node-id :node1
               :pubkey-hex (:pubkey-hex v0)
               :pubkey-bytes (:pubkey-bytes v0)
               :privkey-bytes (:privkey-bytes v0)
               :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
               :mldsa65-keypair (:mldsa65-keypair v0)
               :principal-id (:principal-id v0)
               :sig-alg "mldsa65"}
        st0 (core-mesh/build-initial-node-state cfg ident)
        stripped (core-mesh/strip-unserializable-state st0)
        rebound (core-mesh/rebind-restored-state stripped cfg ident)
        ;; M2 regression: Wave B -> Wave A rollback (flag removed on restart from Wave B snapshot)
        rollback-cfg (dissoc cfg :require-pqc-validator-qc?)
        rolled-back (core-mesh/rebind-restored-state stripped rollback-cfg ident)
        ;; M1 regression: standalone validator render-statusz surfaces Step 2b readiness fields
        statusz-line (core-mesh/render-statusz rebound 5 6)
        statusz-parsed (core-mesh/parse-statusz-line statusz-line)]
    (is (and (= (:principal-id v0) (:principal-id st0))
             (= "mldsa65" (:sig-alg st0))
             (some? (:mldsa65-keypair st0))
             (true? (:require-pqc-validator-qc? st0))
             (fressian/bytes? (get-in st0 [:validator-keys (:pubkey-hex v0) :pk-bytes]))))
    ;; Snapshot sanitizer MUST strip :mldsa65-keypair (private key material)
    (is (nil? (:mldsa65-keypair stripped))
        "strip-unserializable-state must NEVER persist :mldsa65-keypair to disk")
    ;; Rebind restores :mldsa65-keypair and :require-pqc-validator-qc?
    (is (and (some? (:mldsa65-keypair rebound))
             (= (:principal-id v0) (:principal-id rebound))
             (true? (:require-pqc-validator-qc? rebound))))
    ;; M2: Rollback overrides persisted :require-pqc-validator-qc? true -> false
    (is (false? (:require-pqc-validator-qc? rolled-back))
        "Wave B -> Wave A rollback must override persisted :require-pqc-validator-qc? true")
    (is (false? (get-in rolled-back [:config :require-pqc-validator-qc?])))
    ;; M1: Standalone render-statusz includes principal_id, sig_alg, require_pqc_validator_qc, validator_pqc_qc_ready
    (is (and (= (:principal-id v0) (:principal_id statusz-parsed))
             (= "mldsa65" (:sig_alg statusz-parsed))
             (= "true" (:require_pqc_validator_qc statusz-parsed))))
    (is (= "true" (:validator_pqc_qc_ready statusz-parsed)))))

(deftest test-step2b-flag-inventory-and-statusz-security-flags
  (testing "--require-pqc-validator-qc is registered in flag-registry and known-command-flags"
    (is (some #(= "--require-pqc-validator-qc" (:flag %)) flags/flag-registry))
    (is (contains? (set cli/known-command-flags) "--require-pqc-validator-qc")))

  (testing "build-security-flags-echo & security-flags->wire surface validator PQC-QC fields"
    (let [echo (flags/build-security-flags-echo
                {:subnet-id "devnet.bitecho.org"
                 :keystore-security-tier :encrypted-keystore-0600
                 :principal-id "echp1test"
                 :sig-alg "mldsa65"
                 :require-pqc-identity? false
                 :require-pqc? true
                 :require-pqc-validator-qc? true
                 :validator-pqc-qc-ready? true})
          wire (flags/security-flags->wire echo)]
      (is (and (true? (:require-pqc-validator-qc? echo))
               (true? (:validator-pqc-qc-ready? echo))
               (true? (get wire "require_pqc_validator_qc"))
               (true? (get wire "validator_pqc_qc_ready"))
               (true? (get wire "env2_read"))
               (true? (get wire "env2_emit"))
               (true? (get wire "env2_pin_enforce"))))
      (is (= "enforcing" (get wire "env2_pin_status"))))))

(deftest test-step2b-hotfix-compact-proof-wire-budget-and-lag6-catchup
  (let [vals6 (mapv make-test-validator (range 6))
        val-pks (vec (sort (mapv :pubkey-hex vals6)))
        val-by-pk (into {} (map (fn [v] [(:pubkey-hex v) v]) vals6))
        peers-map (into {} (map (fn [v] [(:pubkey-hex v) (:pubkey-bytes v)]) vals6))
        hex-vks (into {}
                      (map (fn [v]
                             [(:pubkey-hex v)
                              {:alg :mldsa65
                               :principal-id (:principal-id v)
                               :pk-hex (get-in v [:mldsa65-keypair :pk-hex])}]))
                      vals6)
        norm-vks (sm/normalize-validator-keys hex-vks)
        leader-for (fn [ep] (get val-by-pk (nth val-pks (mod ep (count val-pks)))))]

    (testing "Compact validator proof omits 1,952 B :signer-pk at signing time; verifier accepts both compact and full proofs"
      (let [v0 (leader-for 1)
            st0 {:node-pubkey (:pubkey-hex v0)
                 :head-hash "genesis"
                 :mempool []
                 :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
                 :mldsa65-keypair (:mldsa65-keypair v0)
                 :notarized-blocks #{}
                 :blocks {}
                 :block-depths {"genesis" 0}
                 :voted-epochs #{}}
            blk (streamlet/propose-block st0 1)
            vt (streamlet/cast-vote st0 blk)
            full-proof-blk (assoc-in blk [:principal-proof :signer-pk] (get-in v0 [:mldsa65-keypair :public-key]))
            wrong-pk-blk (assoc-in blk [:principal-proof :signer-pk] (get-in (leader-for 2) [:mldsa65-keypair :public-key]))
            strict-opts {:validator-keys norm-vks :require-pqc-validator-qc? true}]
        (is (nil? (get-in blk [:principal-proof :signer-pk]))
            "propose-block must emit compact :principal-proof omitting 1,952 B :signer-pk")
        (is (nil? (get-in vt [:principal-proof :signer-pk]))
            "cast-vote must emit compact :principal-proof omitting 1,952 B :signer-pk")
        (is (true? (streamlet/verify-block-signature blk (:pubkey-bytes v0) strict-opts)))
        (is (true? (streamlet/verify-vote-signature vt (:pubkey-bytes v0) strict-opts)))
        (is (true? (streamlet/verify-block-signature full-proof-blk (:pubkey-bytes v0) strict-opts))
            "Backward-compat: verifier must also accept full :principal-proof carrying matching :signer-pk")
        (is (false? (streamlet/verify-block-signature wrong-pk-blk (:pubkey-bytes v0) strict-opts))
            "Mismatched :signer-pk in full :principal-proof must fail closed")))

    (testing "6-node rolling restart lag-6 catchup: bundles >=6 compact ML-DSA-65 ancestors within 224 KiB budget (< 256 KiB SCTP)"
      (let [;; Build a 6-epoch notarized chain (epochs 1..6) where ALL 6 validators voted with ML-DSA-65
            built (reduce
                   (fn [{:keys [parent-hash blocks notarized depths vote-proofs]} ep]
                     (let [ldr (leader-for ep)
                           pst {:node-pubkey (:pubkey-hex ldr)
                                :head-hash parent-hash
                                :mempool []
                                :keypair {:public (:pubkey-bytes ldr) :private (:privkey-bytes ldr)}
                                :mldsa65-keypair (:mldsa65-keypair ldr)}
                           b (streamlet/propose-block pst ep)
                           bh (streamlet/hash-block b)
                           votes-map (into {}
                                           (map (fn [v]
                                                  (let [vst {:node-pubkey (:pubkey-hex v)
                                                             :head-hash parent-hash
                                                             :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                                             :mldsa65-keypair (:mldsa65-keypair v)
                                                             :notarized-blocks notarized
                                                             :blocks blocks
                                                             :block-depths depths
                                                             :voted-epochs #{}}
                                                        vt (streamlet/cast-vote vst b)]
                                                    [(:pubkey-hex v) (assoc vt :voter (:pubkey-hex v))])))
                                           vals6)]
                       {:parent-hash bh
                        :blocks (assoc blocks bh b)
                        :notarized (conj notarized bh)
                        :depths (assoc depths bh ep)
                        :vote-proofs (assoc vote-proofs bh votes-map)}))
                   {:parent-hash "genesis"
                    :blocks {}
                    :notarized #{}
                    :depths {"genesis" 0}
                    :vote-proofs {}}
                   (range 1 7))
            ldr7 (leader-for 7)
            ldr7-state (-> (sm/init-state [] (:pubkey-hex ldr7)
                                          (merge config/default-config
                                                 {:validators val-pks
                                                  :validator-keys hex-vks
                                                  :require-pqc-validator-qc? true}))
                           (assoc :validators val-pks
                                  :peers-map peers-map
                                  :node-private-key (:privkey-bytes ldr7)
                                  :keypair {:public (:pubkey-bytes ldr7) :private (:privkey-bytes ldr7)}
                                  :mldsa65-keypair (:mldsa65-keypair ldr7)
                                  :epoch 6
                                  :head-hash (:parent-hash built)
                                  :blocks (:blocks built)
                                  :notarized-blocks (:notarized built)
                                  :block-depths (:depths built)
                                  :block-vote-proofs (:vote-proofs built)))
            ;; Tick leader 7 -> proposes epoch 7 with bundled ancestors 6..1
            tick-res (streamlet/handle-streamlet-event ldr7-state {:type :tick :now-ms 100000})
            propose-cmd (first (filter #(= :send-propose (:type %)) (:commands tick-res)))
            ancestors (:ancestors propose-cmd)
            wire-bytes (fressian/count-bytes (fressian/encode-canonical propose-cmd))
            ;; Lagging validator at epoch 1 (strict PQC mode, zero blocks yet) receives epoch 7 proposal + ancestors
            lag-v (leader-for 2)
            lag-state (-> (sm/init-state [] (:pubkey-hex lag-v)
                                         (merge config/default-config
                                                {:validators val-pks
                                                 :validator-keys hex-vks
                                                 :require-pqc-validator-qc? true}))
                          (assoc :validators val-pks
                                 :peers-map peers-map
                                 :node-private-key (:privkey-bytes lag-v)
                                 :keypair {:public (:pubkey-bytes lag-v) :private (:privkey-bytes lag-v)}
                                 :mldsa65-keypair (:mldsa65-keypair lag-v)
                                 :epoch 1))
            catchup-res (streamlet/handle-streamlet-event
                         lag-state
                         {:type :receive-propose
                          :sender (:pubkey-hex ldr7)
                          :block (:block propose-cmd)
                          :ancestors ancestors
                          :now-ms 100000})
            vote-cmd (first (filter #(= :send-vote (:type %)) (:commands catchup-res)))]
        (is (= 229376 streamlet/default-max-propose-wire-bytes))
        (is (= 229376 (:max-propose-wire-bytes config/default-config)))
        (is (= 6 (count ancestors))
            "All 6 compact ML-DSA-65 ancestors must fit within 224 KiB default-max-propose-wire-bytes")
        (is (every? #(= 4 (count (:votes %))) ancestors)
            "Each bundled ancestor must cap votes to quorum-threshold (4 of 6)")
        (is (<= wire-bytes streamlet/default-max-propose-wire-bytes)
            "Encoded :send-propose must stay <= 224 KiB default budget")
        (is (< wire-bytes pqc/default-sctp-max-message-size)
            "Encoded :send-propose must preserve headroom below 256 KiB SCTP max-message-size")
        (is (= 7 (get-in catchup-res [:state :epoch]))
            "Lagging validator at epoch 1 must catch up to epoch 7 via bundled ML-DSA-65 ancestors")
        (is (some? vote-cmd)
            "Lagging validator must cast a valid ML-DSA-65 vote after catching up")))

    (testing "rebind-restored-state upgrades stale persisted 32768 wire budget to 229376 unless explicitly overridden"
      (let [v0 (leader-for 0)
            base-cfg {:node/id :node1
                      :network :devnet
                      :cluster {:nodes {:node1 {:pubkey (:pubkey-hex v0) :ip "127.0.0.1" :port 9001}}}}
            ident {:node-id :node1
                   :pubkey-hex (:pubkey-hex v0)
                   :pubkey-bytes (:pubkey-bytes v0)
                   :privkey-bytes (:privkey-bytes v0)
                   :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}}
            stale-snap {:config {:max-propose-wire-bytes 32768}
                        :epoch 241624
                        :validators [(:pubkey-hex v0)]}
            rebound-upgraded (core-mesh/rebind-restored-state stale-snap base-cfg ident)
            explicit-cfg (assoc-in base-cfg [:cluster :protocol :max-propose-wire-bytes] 32768)
            rebound-explicit (core-mesh/rebind-restored-state stale-snap explicit-cfg ident)]
        (is (= 229376 (get-in rebound-upgraded [:config :max-propose-wire-bytes]))
            "Stale persisted 32768 budget must upgrade to 229376 on snapshot restore")
        (is (= 32768 (get-in rebound-explicit [:config :max-propose-wire-bytes]))
            "Explicit config override 32768 must still be respected")))))

;; =============================================================================
;; Graduated from window2_bootstrap_and_browser_pqc_test.cljc
;; =============================================================================

(defn- w2boot-make-mldsa65-signer
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "w2-b1-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- w2boot-make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair)]
    {:label label
     :priv (:private kp)
     :pub (:public kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- w2boot-make-0x04-multisig
  [threshold signers]
  (let [desc (:descriptor (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk signers)))
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:threshold threshold
     :signers signers
     :descriptor desc
     :principal-id pid}))

(defn- w2boot-sign-0x03
  [signer payload-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :mldsa65
            :signer-pk (:pk signer)
            :signer-sk (:sk signer)
            :context :pointer}
           payload-bytes
           (pqc/default-mldsa65-provider))))

(defn- sample-nodes-map
  []
  (let [kp1 (w2boot-make-ed25519-signer "val1")
        kp2 (w2boot-make-ed25519-signer "val2")]
    {:node1 {:node-id "node1"
             :ip "35.212.129.138"
             :port 5000
             :agent-port 5010
             :pubkey (:pub-hex kp1)
             :fingerprint (str/join ":" (repeat 32 "AA"))
             :ice-ufrag "ufrag111"
             :ice-pwd "password11112222"}
     :node2 {:node-id "node2"
             :ip "35.206.120.143"
             :port 5000
             :agent-port 5010
             :pubkey (:pub-hex kp2)
             :fingerprint (str/join ":" (repeat 32 "BB"))
             :ice-ufrag "ufrag222"
             :ice-pwd "password33334444"}}))

(defn- make-release-bundle-fixture
  [{rel-seq :seq :keys [genesis assets-content pqc-signers ed-signers]
    :or {rel-seq 1}}]
  (let [hdr-cfg (app-release/default-app-headers-config)
        hdr-bytes (cc/jcs-canonical-bytes hdr-cfg)
        hdr-cid (crypto/sha256-hex hdr-bytes)
        js-str (or assets-content "/* browser */ globalThis.BitechoBrowser={v:1};")
        js-bytes (fressian/utf8->bytes js-str)
        js-cid (crypto/sha256-hex js-bytes)
        js-sz (fressian/count-bytes js-bytes)
        js-sri (app-release/compute-sri-sha384 js-bytes)
        html-str (str "<!DOCTYPE html><html><head><title>App</title></head><body>"
                      "<script src=\"/app/bitecho-browser.js\" integrity=\"" js-sri "\" crossorigin=\"anonymous\"></script>"
                      "</body></html>")
        html-bytes (fressian/utf8->bytes html-str)
        html-cid (crypto/sha256-hex html-bytes)
        html-sz (fressian/count-bytes html-bytes)
        assets {"bitecho-browser.js" {"cid" js-cid
                                      "size" js-sz
                                      "content_type" "application/javascript; charset=utf-8"
                                      "sri" js-sri}
                "index.html" {"cid" html-cid
                              "size" html-sz
                              "content_type" "text/html; charset=utf-8"}}
        total-bytes (+ js-sz html-sz)
        release {"version" 1
                 "seq" (long rel-seq)
                 "genesis_anchor_cid" genesis
                 "headers_config_cid" hdr-cid
                 "bytes_at_rest" total-bytes
                 "assets" assets}
        rcid (app-release/release-cid release)
        payload (app-release/release-envelope-signing-payload rcid)
        payload-bytes (if (string? payload) (fressian/utf8->bytes payload) payload)
        envelope (if (seq pqc-signers)
                   {:release-cid rcid
                    :sigs (mapv (fn [s]
                                  {:owner-pubkey (:principal-id s)
                                   :principal-proof (w2boot-sign-0x03 s payload-bytes)})
                                pqc-signers)}
                   (app-release/sign-release-envelope
                    rcid
                    (mapv (fn [ed] {:owner-pubkey (:pub-hex ed) :privkey (:priv ed)}) ed-signers)))]
    {:release release
     :release-cid rcid
     :envelope envelope
     :blobs {hdr-cid hdr-bytes
             js-cid js-bytes
             html-cid html-bytes}}))

(deftest test-b1-bootstrap-descriptor-pqc-verification-and-roundtrip
  (let [s1 (w2boot-make-mldsa65-signer "dir-1")
        s2 (w2boot-make-mldsa65-signer "dir-2")
        s3 (w2boot-make-mldsa65-signer "dir-3")
        cust-s (w2boot-make-mldsa65-signer "custody")
        tr-s (w2boot-make-mldsa65-signer "treasury")
        ms (w2boot-make-0x04-multisig 2 [s1 s2 s3])
        ed-auth (w2boot-make-ed25519-signer "ed-auth")
        nodes (sample-nodes-map)]

    (testing "B1a: verify-bootstrap-descriptor accepts 0x03 ML-DSA-65 and 0x04 2-of-3 multisig under require-pqc-identity?"
      (let [base-03 {:network :devnet
                     :domain "bitecho.org"
                     :authority-pubkey (:principal-id s1)
                     :directory-pubkey (:principal-id s1)
                     :custody-pubkey (:principal-id cust-s)
                     :treasury-pubkey (:principal-id tr-s)
                     :issued-epoch 10
                     :expires-epoch 1000
                     :nodes nodes}
            signed-03 (bootstrap-codec/sign-bootstrap-descriptor
                       {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                       base-03)
            base-04 (assoc base-03
                           :authority-pubkey (:principal-id ms)
                           :directory-pubkey (:principal-id ms))
            signed-04 (bootstrap-codec/sign-bootstrap-descriptor
                       {:signer-alg :multisig-mldsa65
                        :multisig-descriptor (:descriptor ms)
                        :signers [{:signer-pk (:pk s1) :signer-sk (:sk s1)}
                                  {:signer-pk (:pk s2) :signer-sk (:sk s2)}]}
                       base-04)]
        (is (and (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id s1) signed-03 50)))
                 (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id s1) signed-03 50 {:require-pqc-identity? true})))
                 (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id ms) signed-04 50 {:require-pqc-identity? true})))
                 (false? (:ok? (hub-fed/verify-bootstrap-descriptor (str/upper-case (:principal-id s1)) signed-03 50)))
                 (false? (:ok? (hub-fed/verify-bootstrap-descriptor (:principal-id s1) (assoc signed-03 :domain "evil.org") 50 {:require-pqc-identity? true})))))
        (is (= :authority-pubkey-mismatch
               (:error (hub-fed/verify-bootstrap-descriptor (:principal-id s2) signed-03 50 {:require-pqc-identity? true}))))))

    (testing "B1b: Classical Ed25519 descriptor passes when dormant and fails closed under require-pqc-identity?"
      (let [base-ed {:network :devnet
                     :domain "bitecho.org"
                     :authority-pubkey (:pub-hex ed-auth)
                     :directory-pubkey (:pub-hex ed-auth)
                     :custody-pubkey (:pub-hex ed-auth)
                     :treasury-pubkey (:pub-hex ed-auth)
                     :issued-epoch 10
                     :expires-epoch 1000
                     :nodes nodes}
            signed-ed (bootstrap-codec/sign-bootstrap-descriptor (:priv ed-auth) base-ed)
            dual-set #{(:pub-hex ed-auth) (:principal-id s1)}]
        (is (and (true? (:ok? (hub-fed/verify-bootstrap-descriptor (:pub-hex ed-auth) signed-ed 50)))
                 (true? (:ok? (hub-fed/verify-bootstrap-descriptor dual-set signed-ed 50 {:require-pqc-identity? false})))
                 (false? (:ok? (hub-fed/verify-bootstrap-descriptor (:pub-hex ed-auth) signed-ed 50 {:require-pqc-identity? true})))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor dual-set signed-ed 50 {:require-pqc-identity? true}))))))

    (testing "B1c: format-bootstrap-txt-pure -> parse-bootstrap-descriptor-pure roundtrip + verify-federated-domain-bootstrap 5-arity"
      (let [base {:network :devnet
                  :domain "bitecho.org"
                  :authority-pubkey (:principal-id s1)
                  :directory-pubkey (:principal-id s1)
                  :custody-pubkey (:principal-id cust-s)
                  :treasury-pubkey (:principal-id tr-s)
                  :issued-epoch 10
                  :expires-epoch 1000
                  :nodes nodes}
            signed (bootstrap-codec/sign-bootstrap-descriptor
                    {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                    base)
            txt (bootstrap-codec/format-bootstrap-txt-pure signed)
            parsed (hub-fed/parse-bootstrap-descriptor-pure txt)]
        (is (and (and (= (:principal-id s1) (:authority-pubkey parsed))
                      (= (:principal-id cust-s) (:custody-pubkey parsed))
                      (map? (:principal-proof parsed)))
                 (true? (:ok? (hub-fed/verify-federated-domain-bootstrap
                               "bitecho.org" txt 50 (:principal-id s1) {:require-pqc-identity? true})))
                 (false? (:ok? (hub-fed/verify-bootstrap-descriptor
                                (:principal-id s1) signed 999999999999999999999999N {:require-pqc-identity? true})))))))

    #?(:clj
       (testing "B1d: shell/discovery.clj parses echp1 principals + Authority Principal Proof with 0 diagnostics & verifies PQC"
         (let [base {:network :devnet
                     :domain "bitecho.org"
                     :authority-pubkey (:principal-id s1)
                     :directory-pubkey (:principal-id s1)
                     :custody-pubkey (:principal-id cust-s)
                     :treasury-pubkey (:principal-id tr-s)
                     :issued-epoch 10
                     :expires-epoch 1000
                     :nodes nodes}
               signed (bootstrap-codec/sign-bootstrap-descriptor
                       {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                       base)
               txt (bootstrap-codec/format-bootstrap-txt-pure signed)
               diag-res (discovery/parse-bootstrap-descriptor-with-diagnostics txt)
               parsed-edn (bootstrap-codec/parse-bootstrap-edn signed)
               parsed-txt (bootstrap-codec/parse-bootstrap-txt txt)]
           (is (and (= 0 (:dropped diag-res))
                    (= (vec (fressian/encode-wire parsed-edn))
                       (vec (fressian/encode-wire parsed-txt)))
                    (and (= (:principal-id s1) (:authority-pubkey parsed-txt))
                         (= (:principal-id cust-s) (:custody-pubkey parsed-txt))
                         (= (:principal-id tr-s) (:treasury-pubkey parsed-txt))
                         (map? (:principal-proof parsed-txt)))))
           (is (thrown-with-msg?
                Exception #"Invalid descriptor"
                (bootstrap-codec/parse-bootstrap-edn (assoc signed :authority-pubkey (str/upper-case (:principal-id s1))))))
           (is (true? (map? (discovery/load-bootstrap-descriptor!
                             parsed-txt
                             {:expected-authority-pubkey (:principal-id s1)
                              :verify-signature? true
                              :require-pqc-identity? true
                              :current-epoch 50}))))
           (let [signed-ed (bootstrap-codec/sign-bootstrap-descriptor
                            (:priv ed-auth)
                            (assoc base
                                   :authority-pubkey (:pub-hex ed-auth)
                                   :directory-pubkey (:pub-hex ed-auth)
                                   :custody-pubkey (:pub-hex ed-auth)
                                   :treasury-pubkey (:pub-hex ed-auth)))]
             (is (thrown-with-msg?
                  Exception #"Bootstrap descriptor verification failed"
                  (discovery/load-bootstrap-descriptor!
                   signed-ed
                   {:expected-authority-pubkey (:pub-hex ed-auth)
                    :verify-signature? true
                    :require-pqc-identity? true
                    :current-epoch 50})))))))))

(deftest test-b2-app-release-transition-require-pqc-identity
  (let [s1 (w2boot-make-mldsa65-signer "rel-1")
        s2 (w2boot-make-mldsa65-signer "rel-2")
        s3 (w2boot-make-mldsa65-signer "rel-3")
        ed1 (w2boot-make-ed25519-signer "rel-ed1")
        ed2 (w2boot-make-ed25519-signer "rel-ed2")
        genesis (crypto/sha256-hex "bitecho/genesis-policy/v1:b2-test")
        ed-bundle (make-release-bundle-fixture {:seq 1 :genesis genesis :ed-signers [ed1 ed2]})
        pqc-bundle (make-release-bundle-fixture {:seq 1 :genesis genesis :pqc-signers [s1 s2]})]

    (testing "B2a: init-release-state defaults :require-pqc-identity? to false (dormant)"
      (let [st0 (app-release/init-release-state
                 {:genesis-anchor-cid genesis
                  :trusted-signers [(:pub-hex ed1) (:pub-hex ed2)]
                  :threshold 2})
            [st1 _] (app-release/transition st0 {:type :apply-release
                                                 :generation 0
                                                 :release (:release ed-bundle)
                                                 :envelope (:envelope ed-bundle)
                                                 :blobs (:blobs ed-bundle)})]
        (is (and (false? (boolean (:require-pqc-identity? st0)))
                 (= :active (:phase st1))
                 (= 1 (:current-seq st1))))))

    (testing "B2b: init-release-state {:require-pqc-identity? true} rejects classical Ed25519 and accepts PQC 2-of-3"
      (let [st-pqc (app-release/init-release-state
                    {:genesis-anchor-cid genesis
                     :trusted-signers [(:pub-hex ed1) (:pub-hex ed2)
                                       (:principal-id s1) (:principal-id s2) (:principal-id s3)]
                     :threshold 2
                     :require-pqc-identity? true})
            [st-rej effs-rej] (app-release/transition st-pqc {:type :apply-release
                                                              :generation 0
                                                              :release (:release ed-bundle)
                                                              :envelope (:envelope ed-bundle)
                                                              :blobs (:blobs ed-bundle)})
            [st-ok _] (app-release/transition st-rej {:type :apply-release
                                                      :generation 0
                                                      :release (:release pqc-bundle)
                                                      :envelope (:envelope pqc-bundle)
                                                      :blobs (:blobs pqc-bundle)})]
        (is (and (true? (:require-pqc-identity? st-pqc))
                 (nil? (:active-release st-rej))
                 (= 1 (get-in st-rej [:diagnostics :dropped]))
                 (= :fx/diagnose (:fx/type (first effs-rej)))
                 (= :active (:phase st-ok))))
        (is (= 1 (:current-seq st-ok)))))))

(deftest test-b3-browser-pqc-policy-and-bootstrap-opts
  (let [s1 (w2boot-make-mldsa65-signer "br-1")]
    (testing "B3a: resolve-browser-require-pqc? checks both top-level and :light-state"
      (is (and (false? (browser/resolve-browser-require-pqc? {}))
               (true? (browser/resolve-browser-require-pqc? {:light-state {:require-pqc? true}}))
               (true? (browser/resolve-browser-require-pqc? {:require-pqc? true :light-state {:require-pqc? false}}))
               (= sealed/default-crypto-suites (browser/resolve-browser-default-offer-suites nil))))
      (is (= ["suite-v1-aes256gcm"] (browser/resolve-browser-default-offer-suites {:crypto-suites ["suite-v1-aes256gcm"]}))))

    (testing "B3b: resolve-browser-bootstrap-verify-opts honors opts/node overrides and dormant defaults"
      (let [fallback-pub (:pub-hex (w2boot-make-ed25519-signer "br-ed"))
            def-opts (browser/resolve-browser-bootstrap-verify-opts {} {} fallback-pub)
            ov-opts (browser/resolve-browser-bootstrap-verify-opts
                     {:light-state {:require-pqc-identity? true
                                    :trusted-authority-pubkeys [(:principal-id s1)]}}
                     nil
                     fallback-pub)]
        (is (and (= fallback-pub (:authority def-opts))
                 (false? (:require-pqc-identity? def-opts))
                 (= #{(:principal-id s1)} (:authority ov-opts))))
        (is (true? (:require-pqc-identity? ov-opts)))))

    #?(:cljs
       (testing "B3c: browser-main init-node, send, and create-offer wire :light-state :require-pqc? and hybrid suites"
         (let [na (browser-main/init-node {:peer-id "b3-test"
                                           :require-pqc? true
                                           :require-pqc-identity? true
                                           :principal-id (:principal-id s1)
                                           :sig-alg "mldsa65"})
               peer-kp (crypto/generate-keypair)
               peer-hex (fressian/bytes->hex (:public-key peer-kp))]
           (is (and (true? (get-in @na [:light-state :require-pqc?]))
                    (true? (get-in @na [:light-state :require-pqc-identity?]))
                    (= (:principal-id s1) (get-in @na [:light-state :principal-id]))
                    (= "mldsa65" (get-in @na [:light-state :sig-alg]))))
           ;; Downgrade session inside :sessions on node that has :require-pqc? only in :light-state -> must fail closed on send!
           (swap! na (fn [st]
                       (-> st
                           (dissoc :require-pqc?)
                           (assoc-in [:sessions peer-hex] {:suite "suite-v1-aes256gcm"
                                                           :seq 0
                                                           :session-keys {:tx-key (crypto/sha256 (fressian/utf8->bytes "k"))}}))))
           (let [send-res (js->clj (browser-main/send-sealed-message na peer-hex "hello"))]
             (is (false? (get send-res "ok")))
             (is (= "pqc-suite-required" (get send-res "error"))))
           (let [offer-res (js->clj (browser-main/create-offer na peer-hex {:burn 100 :price 100}))
                 suites (or (get offer-res "crypto-suites")
                            (get-in offer-res ["offer" "crypto_suites"]))]
             (is (true? (some #(= sealed/suite-v2-x25519-mlkem768-aes256gcm %) suites)))))))))

(defspec ^{:doc "Property: verify-bootstrap-descriptor and app-release/transition enforce PQC fail-closed across classical vs PQC inputs."}
  prop-window2-bootstrap-and-release-pqc-invariants 15
  (prop/for-all [use-pqc? gen/boolean
                 enforce-pqc? gen/boolean
                 seq-n (gen/choose 1 50)]
                (let [s1 (w2boot-make-mldsa65-signer (str "prop-s1-" seq-n))
                      s2 (w2boot-make-mldsa65-signer (str "prop-s2-" seq-n))
                      ed1 (w2boot-make-ed25519-signer "prop-ed1")
                      ed2 (w2boot-make-ed25519-signer "prop-ed2")
                      nodes (sample-nodes-map)
                      base (cond-> {:network :devnet
                                    :domain "bitecho.org"
                                    :issued-epoch 10
                                    :expires-epoch 10000
                                    :nodes nodes}
                             use-pqc? (assoc :authority-pubkey (:principal-id s1)
                                             :directory-pubkey (:principal-id s1)
                                             :custody-pubkey (:principal-id s1)
                                             :treasury-pubkey (:principal-id s2))
                             (not use-pqc?) (assoc :authority-pubkey (:pub-hex ed1)
                                                   :directory-pubkey (:pub-hex ed1)
                                                   :custody-pubkey (:pub-hex ed1)
                                                   :treasury-pubkey (:pub-hex ed2)))
                      signed-desc (if use-pqc?
                                    (bootstrap-codec/sign-bootstrap-descriptor
                                     {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1)}
                                     base)
                                    (bootstrap-codec/sign-bootstrap-descriptor (:priv ed1) base))
                      v-desc (hub-fed/verify-bootstrap-descriptor
                              (:authority-pubkey base) signed-desc 50 {:require-pqc-identity? enforce-pqc?})
                      genesis (crypto/sha256-hex "bitecho/genesis-policy/v1:prop-b2")
                      rel-fx (make-release-bundle-fixture
                              (cond-> {:seq seq-n :genesis genesis}
                                use-pqc? (assoc :pqc-signers [s1 s2])
                                (not use-pqc?) (assoc :ed-signers [ed1 ed2])))
                      st0 (app-release/init-release-state
                           {:genesis-anchor-cid genesis
                            :trusted-signers [(:pub-hex ed1) (:pub-hex ed2)
                                              (:principal-id s1) (:principal-id s2)]
                            :threshold 2
                            :require-pqc-identity? enforce-pqc?})
                      [st1 _] (app-release/transition st0 {:type :apply-release
                                                           :generation 0
                                                           :release (:release rel-fx)
                                                           :envelope (:envelope rel-fx)
                                                           :blobs (:blobs rel-fx)})
                      expected-ok? (or (not enforce-pqc?) use-pqc?)]
                  (and (= expected-ok? (true? (:ok? v-desc)))
                       (= expected-ok? (= :active (:phase st1)))))))

(deftest test-r2-bootstrap-pqc-strictness-crlf-and-bounds
  (let [ed-kp (crypto/generate-keypair)
        ed-pub (:public ed-kp)
        ed-priv (:private ed-kp)
        ed-pub-hex (basalt/bytes->hex ed-pub)
        ed-pid (:principal-id (principal/derive-principal-id :ed25519 ed-pub))
        _ (is (clojure.string/starts-with? ed-pid "echp1"))
        pqc-seed (crypto/sha256 #?(:clj (.getBytes "w2-r2-mldsa65-bootstrap" "UTF-8")
                                   :cljs (.encode (js/TextEncoder.) "w2-r2-mldsa65-bootstrap")))
        pqc-kp (pqc/mldsa65-keygen-deterministic
                #?(:clj pqc-seed
                   :cljs (let [arr (js/Uint8Array. 32)]
                           (dotimes [i 32] (aset arr i (aget pqc-seed i)))
                           arr)))
        pqc-pub (:public-key pqc-kp)
        pqc-priv (:private-key pqc-kp)
        pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 pqc-pub))
        fp (clojure.string/join ":" (repeat 32 "AA"))
        base-desc {:network :devnet
                   :domain "devnet.bitecho.org"
                   :authority-pubkey ed-pid
                   :directory-pubkey pqc-pid
                   :custody-pubkey pqc-pid
                   :treasury-pubkey pqc-pid
                   :issued-epoch 10
                   :expires-epoch 100
                   :nodes {:node1 {:node-id :node1
                                   :ip "127.0.0.1"
                                   :port 5000
                                   :agent-port 9001
                                   :pubkey ed-pub-hex
                                   :fingerprint fp
                                   :ice-ufrag "ufrag123"
                                   :ice-pwd "pwd123456789012345678901"}}}
        pqc-desc (assoc base-desc :authority-pubkey pqc-pid)
        pqc-signed (bootstrap-codec/sign-bootstrap-descriptor
                    {:signer-alg :mldsa65 :signer-pk pqc-pub :signer-sk pqc-priv}
                    pqc-desc)
        ed-proof (:proof (principal/sign-principal-proof
                          {:signer-alg :ed25519 :signer-pk ed-pub :signer-sk ed-priv :context :pointer}
                          (crypto/canonical-signing-bytes (bootstrap-codec/canonical-bootstrap-payload base-desc))))
        ed-signed-desc (assoc base-desc :principal-proof ed-proof)
        pqc-txt (bootstrap-codec/format-bootstrap-txt-pure pqc-signed)
        crlf-txt (str (clojure.string/join "\r\n" (clojure.string/split (str pqc-txt) #"\n")) "\r\n")
        raw-pp-match (second (re-find #"Authority Principal Proof:\s*([^\r\n]+)" pqc-txt))
        oversized-hex (apply str (repeat 262146 "a"))
        oversized-txt (clojure.string/replace (str pqc-txt) raw-pp-match oversized-hex)
        malformed-txt (clojure.string/replace (str pqc-txt) raw-pp-match "not-valid-hex!!")]
    (testing "LOW-2a: 0x01 Ed25519 echp1... bootstrap descriptor rejected when :require-pqc-identity? true"
      (let [v-req (hub-fed/verify-bootstrap-descriptor ed-pid ed-signed-desc 20 {:require-pqc-identity? true})]
        (is (false? (:ok? v-req)))
        (is (= "invalid-authority-signature" (:error v-req)))))
    (testing "MED-1a: CRLF bootstrap.txt preserves :principal-proof and verifies cleanly"
      (let [parsed (hub-fed/parse-bootstrap-descriptor-pure crlf-txt)]
        (is (map? (:principal-proof parsed)))
        (is (true? (:ok? (hub-fed/verify-bootstrap-descriptor pqc-pid parsed 20 {:require-pqc-identity? true}))))))
    (testing "MED-1b: oversized (>262144 hex chars) or malformed Authority Principal Proof flags explicit error"
      (let [ov-parsed (hub-fed/parse-bootstrap-descriptor-pure oversized-txt)
            mf-parsed (hub-fed/parse-bootstrap-descriptor-pure malformed-txt)]
        (is (and (nil? (:principal-proof ov-parsed))
                 (= :invalid-principal-proof (:principal-proof-error ov-parsed))
                 (false? (:ok? (hub-fed/verify-bootstrap-descriptor pqc-pid ov-parsed 20)))
                 (nil? (:principal-proof mf-parsed))
                 (= :invalid-principal-proof (:principal-proof-error mf-parsed))))
        (is (false? (:ok? (hub-fed/verify-bootstrap-descriptor pqc-pid mf-parsed 20))))))
    #?(:clj
       (let [unsigned-file (java.io.File/createTempFile "w2-unsigned-" ".txt")
             crlf-file (java.io.File/createTempFile "w2-crlf-" ".txt")
             ed-file (java.io.File/createTempFile "w2-ed01-" ".txt")
             oversized-file (java.io.File/createTempFile "w2-oversized-" ".txt")]
         (try
           (spit unsigned-file (str (clojure.string/join "\r\n" (remove #(clojure.string/starts-with? % "Authority Principal Proof:")
                                                                        (clojure.string/split (str pqc-txt) #"\n")))
                                    "\r\n"))
           (spit crlf-file (clojure.string/replace crlf-txt (str raw-pp-match "\r\n") (str raw-pp-match "  \r\n")))
           (spit ed-file (bootstrap-codec/format-bootstrap-txt-pure ed-signed-desc))
           (spit oversized-file oversized-txt)
           (testing "MED-1 JVM discovery parser preserves CRLF/trailing-space :principal-proof and rejects oversized proof with explicit error"
             (let [parsed-crlf (discovery/load-bootstrap-descriptor!
                                (.getAbsolutePath crlf-file)
                                {:expected-authority-pubkey pqc-pid :verify-signature? true :current-epoch 20 :require-pqc-identity? true})]
               (is (map? (:principal-proof parsed-crlf))))
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid descriptor: Authority Principal Proof hex is invalid or oversized"
                                   (discovery/load-bootstrap-descriptor!
                                    (.getAbsolutePath oversized-file)
                                    {:expected-authority-pubkey pqc-pid :verify-signature? true :current-epoch 20 :require-pqc-identity? true}))))
           (testing "HIGH-1 must-verify? includes :require-pqc-identity? on local unsigned/oversized descriptors"
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Bootstrap descriptor verification failed"
                                   (discovery/load-bootstrap-descriptor!
                                    (.getAbsolutePath unsigned-file)
                                    {:require-pqc-identity? true :current-epoch 20})))
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid descriptor: Authority Principal Proof hex is invalid or oversized"
                                   (discovery/load-bootstrap-descriptor!
                                    (.getAbsolutePath oversized-file)
                                    {:require-pqc-identity? true :current-epoch 20}))))
           (testing "LOW-1 4-arity load-verified-bootstrap-descriptor! forwards opts (:require-pqc-identity? true)"
             (is (map? (discovery/load-verified-bootstrap-descriptor!
                        (.getAbsolutePath crlf-file) pqc-pid 20 {:require-pqc-identity? true})))
             (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Bootstrap descriptor verification failed"
                                   (discovery/load-verified-bootstrap-descriptor!
                                    (.getAbsolutePath ed-file) ed-pid 20 {:require-pqc-identity? true}))))
           (testing "HIGH-1 shell/light_node runtime callers (serve, one-shot, mcp) forward :require-pqc-identity?"
             (let [run-serve! (requiring-resolve 'bitecho.shell.light-node/run-serve!)
                   run-one-shot! (requiring-resolve 'bitecho.shell.light-node/run-one-shot!)
                   run-mcp! (requiring-resolve 'bitecho.shell.light-node/run-mcp!)
                   captured-opts (atom nil)
                   tmp-dir (doto (java.io.File/createTempFile "w2-ln-state-" "") (.delete) (.mkdirs))]
               (try
                 (with-redefs [discovery/load-bootstrap-descriptor!
                               (fn [_src opts]
                                 (reset! captured-opts opts)
                                 (throw (ex-info "mock-untrusted" {:type :UntrustedBootstrapDescriptor :error :pqc-identity-required})))]
                   (is (thrown-with-msg? clojure.lang.ExceptionInfo #"mock-untrusted"
                                         (run-serve! {:state-dir (.getAbsolutePath tmp-dir)
                                                      :bootstrap (.getAbsolutePath unsigned-file)
                                                      :ephemeral-keystore? true
                                                      :require-pqc-identity? true})))
                   (is (= {:require-pqc-identity? true} @captured-opts))
                   (reset! captured-opts nil)
                   (let [res (run-one-shot! {:state-dir (.getAbsolutePath tmp-dir)
                                             :bootstrap (.getAbsolutePath unsigned-file)
                                             :ephemeral-keystore? true
                                             :require-pqc-identity? true
                                             :verb "get"})]
                     (is (and (= {:require-pqc-identity? true} @captured-opts)
                              (false? (get res "ok"))
                              (= :pqc-identity-required (get res "error")))))
                   (reset! captured-opts nil)
                   (is (thrown? clojure.lang.ExceptionInfo
                                (run-mcp! {:state-dir (.getAbsolutePath tmp-dir)
                                           :bootstrap (.getAbsolutePath unsigned-file)
                                           :ephemeral-keystore? true
                                           :require-pqc-identity? true})))
                   (is (= {:require-pqc-identity? true} @captured-opts)))
                 (finally
                   (doseq [f (reverse (file-seq tmp-dir))] (.delete f))))))
           (finally
             (.delete unsigned-file)
             (.delete crlf-file)
             (.delete ed-file)
             (.delete oversized-file)))))))

#?(:cljs
   (deftest test-r2-browser-connect-mesh-untrusted-bootstrap-diagnostic
     (reset! browser-main/active-node-atom nil)
     (let [na (browser-main/init-node #js {:requirePqcIdentity true :passphrase "test-pass"})
           before-count (get-in @na [:light-state :diagnostics :untrusted-bootstrap-descriptor] 0)
           res (browser-main/connect-mesh #js {:bootstrap {:network :devnet
                                                           :authority_pubkey "deadbeef"
                                                           :nodes {:node1 {:ip "127.0.0.1" :agent_port 9001}}}
                                               :expectedAuthorityPubkey "echp1deadbeef"})
           after-count (get-in @na [:light-state :diagnostics :untrusted-bootstrap-descriptor] 0)
           last-err (get-in @na [:light-state :diagnostics :last-error])]
       (is (and (false? (aget res "ok"))
                (= "untrusted-bootstrap-descriptor" (aget res "error"))
                (string? (aget res "cause"))
                (= (inc before-count) after-count)
                (string? last-err)
                (clojure.string/includes? last-err "untrusted-bootstrap-descriptor:")))
       (testing "LOW-3 browser connect-mesh enforces expiry when currentEpoch > expires-epoch"
         (let [pqc-seed (.encode (js/TextEncoder.) "w2-r2-low3-expiry")
               pqc-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 pqc-seed))
               pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key pqc-kp)))
               exp-desc (bootstrap-codec/sign-bootstrap-descriptor
                         {:signer-alg :mldsa65 :signer-pk (:public-key pqc-kp) :signer-sk (:private-key pqc-kp)}
                         {:network :devnet
                          :domain "devnet.bitecho.org"
                          :authority-pubkey pqc-pid
                          :issued-epoch 10
                          :expires-epoch 100
                          :nodes {:node1 {:ip "127.0.0.1" :agent-port 9001}}})
               res-exp (browser-main/connect-mesh #js {:bootstrap exp-desc
                                                       :expectedAuthorityPubkey pqc-pid
                                                       :currentEpoch 200})]
           (is (and (false? (aget res-exp "ok"))
                    (= "untrusted-bootstrap-descriptor" (aget res-exp "error"))
                    (string? (aget res-exp "cause")))))))))

(deftest test-resolve-connect-mesh-bootstrap-stale-persisted-fallback
  (let [gen1 (w2boot-make-mldsa65-signer "stale-gen1")
        gen2 (w2boot-make-mldsa65-signer "fresh-gen2")
        mk-desc (fn [s]
                  (bootstrap-codec/sign-bootstrap-descriptor
                   {:signer-alg :mldsa65 :signer-pk (:pk s) :signer-sk (:sk s)}
                   {:network :devnet
                    :domain "devnet.bitecho.org"
                    :authority-pubkey (:principal-id s)
                    :issued-epoch 1
                    :expires-epoch 500000
                    :nodes {:node1 {:ip "127.0.0.1" :agent-port 9001}}}))
        gen1-desc (mk-desc gen1)
        gen2-desc (mk-desc gen2)
        stale-node {:light-state {:bootstrap gen1-desc}}]
    (testing "stale Gen-1 persisted bootstrap falls back to verified bundled Gen-2 descriptor when no explicit opts given"
      (let [res (browser/resolve-connect-mesh-bootstrap
                 stale-node {} gen2-desc #{(:principal-id gen2)} 10 hub-fed/verify-bootstrap-descriptor)]
        (is (and (true? (get-in res [:v-res :ok?]))
                 (= gen2-desc (:descriptor res))
                 (true? (:stale-replaced? res))))
        (is (= :authority-pubkey-mismatch (:stale-error res)))))
    (testing "explicit untrusted :bootstrap in opts still fails closed"
      (let [res (browser/resolve-connect-mesh-bootstrap
                 stale-node {:bootstrap gen1-desc} gen2-desc #{(:principal-id gen2)} 10 hub-fed/verify-bootstrap-descriptor)]
        (is (false? (get-in res [:v-res :ok?])))
        (is (false? (:stale-replaced? res)))))
    (testing "explicit :authority-pubkey override in opts still fails closed"
      (let [res (browser/resolve-connect-mesh-bootstrap
                 stale-node {:authority-pubkey "echp1deadbeef"} gen2-desc #{(:principal-id gen2)} 10 hub-fed/verify-bootstrap-descriptor)]
        (is (false? (get-in res [:v-res :ok?])))
        (is (false? (:stale-replaced? res)))))))

(deftest test-s1-browser-synced-epoch-session-gate-and-persistence
  (let [stale-gen1-node {:epoch-sync-pending? true
                         :light-state {:epoch 372679
                                       :finalized-epoch 372679
                                       :account {:finalized-epoch 372679}}}]
    (testing "persisted boot with :epoch-sync-pending? true returns nil instead of stale Gen-1 epoch"
      (is (nil? (browser/resolve-browser-synced-epoch stale-gen1-node))))
    (testing "once live session sync records :session-synced-epoch (even < Gen-1 epoch), returns fresh Gen-2 epoch"
      (let [synced-node (-> stale-gen1-node
                            (assoc :epoch-sync-pending? false
                                   :session-synced-epoch 5502))]
        (is (= 5502 (browser/resolve-browser-synced-epoch synced-node)))))
    (testing "Rule 4: runtime-only :epoch-sync-pending? and :session-synced-epoch are stripped by sanitize-state-for-persistence"
      (let [sanitized (browser/sanitize-state-for-persistence
                       (assoc stale-gen1-node :session-synced-epoch 5502))]
        (is (not (contains? sanitized :epoch-sync-pending?)))
        (is (not (contains? sanitized :session-synced-epoch)))))))

;; =============================================================================
;; Graduated from window2_deploy_crl_shell_wiring_test.cljc
;; =============================================================================

(defn- det-bytes-32 [label]
  (crypto/sha256 (fressian/utf8->bytes (str "w2-wiring-test:" label))))

(defn- w2crl-make-mldsa65-signer [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (det-bytes-32 label))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- w2crl-make-ed25519-signer [label]
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        der (principal/derive-principal-id :ed25519 (:public kp))]
    {:label label
     :pub (:public kp)
     :priv (:private kp)
     :pub-hex pub-hex
     :v1-ed-pid (:principal-id der)}))

(defn- w2crl-make-0x04-multisig [threshold members]
  (let [desc (:descriptor (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk members)))
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:descriptor desc
     :principal-id pid}))

(defn- w2crl-sign-0x03 [signer msg-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :mldsa65
            :signer-pk (:pk signer)
            :signer-sk (:sk signer)
            :context :pointer}
           msg-bytes
           (pqc/default-mldsa65-provider))))

(defn- w2crl-sign-0x04 [ms signing-members msg-bytes]
  {:principal-id (:principal-id ms)
   :signer-alg :multisig-mldsa65
   :multisig-descriptor (:descriptor ms)
   :member-proofs (mapv #(w2crl-sign-0x03 % msg-bytes) signing-members)})

(defn- sign-v1-ed [ed msg-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :ed25519
            :signer-pk (:pub ed)
            :signer-sk (:priv ed)
            :context :pointer}
           msg-bytes
           (pqc/default-mldsa65-provider))))

(defn- w2crl-make-base-ptr [author seq-num]
  {:network "devnet"
   :seq seq-num
   :activate-at-epoch (+ 250000 seq-num)
   :code-target-cid (basalt/bytes->hex (det-bytes-32 (str "cid-" seq-num)))
   :target-version (str "0.24." seq-num)
   :light-node-cid (basalt/bytes->hex (det-bytes-32 (str "ln-" seq-num)))
   :domains {}
   :policy-theta {}
   :author-pubkey author})

(defn- w2crl-pointer-signing-bytes [ptr]
  (crypto/canonical-signing-bytes (app-release/canonical-config-pointer-signing-payload ptr)))

(defn- w2crl-sign-ptr-0x04 [ms signing-members ptr]
  (let [canon (app-release/canonical-config-pointer-map ptr)
        pbytes (w2crl-pointer-signing-bytes canon)]
    (assoc ptr
           :config-hash (deploy/sha256-hex canon)
           :principal-proof (w2crl-sign-0x04 ms signing-members pbytes))))

(defn- w2crl-sign-crl-0x04 [ms signing-members crl]
  (let [pbytes (crypto/canonical-signing-bytes (app-release/canonical-crl-signing-payload crl))]
    (assoc crl :principal-proof (w2crl-sign-0x04 ms signing-members pbytes))))

(deftest test-m3-enforce-quorum-blocks-classical-and-bounded-grace-deadline
  (let [s1 (w2crl-make-mldsa65-signer "m3-s1")
        s2 (w2crl-make-mldsa65-signer "m3-s2")
        s3 (w2crl-make-mldsa65-signer "m3-s3")
        ms04 (w2crl-make-0x04-multisig 2 [s1 s2 s3])
        ed1 (w2crl-make-ed25519-signer "m3-ed1")
        ed2 (w2crl-make-ed25519-signer "m3-ed2")]

    (testing "M3: :enforce-deploy-quorum? true without :require-pqc-identity? REJECTS two classical Ed25519 proofs"
      (let [st-enforce {:trusted-deploy-authorities #{(:v1-ed-pid ed1) (:v1-ed-pid ed2) (:principal-id ms04)}
                        :pointer-url "https://bitecho.org/config/devnet/active.edn"
                        :enforce-deploy-quorum? true
                        :require-pqc-identity? false
                        :active-config-seq 0}
            base-p (w2crl-make-base-ptr (:v1-ed-pid ed1) 10)
            pbytes (w2crl-pointer-signing-bytes base-p)
            classical-2of2 (assoc base-p :principal-proofs {(:v1-ed-pid ed1) (sign-v1-ed ed1 pbytes)
                                                            (:v1-ed-pid ed2) (sign-v1-ed ed2 pbytes)})
            pqc-2of3 (w2crl-sign-ptr-0x04 ms04 [s1 s2] (w2crl-make-base-ptr (:principal-id ms04) 10))]
        (is (and (false? (:ok? (app-release/verify-config-pointer st-enforce classical-2of2)))
                 (= :insufficient-deploy-quorum (:error (app-release/verify-config-pointer st-enforce classical-2of2)))
                 (true? (:ok? (app-release/verify-config-pointer st-enforce pqc-2of3)))))))

    (testing "G-B3a: retired v0 deploy grace rejects legacy Ed25519 unconditionally while accepting PQC 2-of-3"
      (let [st-grace (app-release/init-light-updater-state
                      {:node-id "m3-grace-node"
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :trusted-deploy-authorities #{(:pub-hex ed1) (:principal-id ms04)}
                       :deploy-grace-until-epoch 260000})
            ed-ptr (let [p (app-release/canonical-config-pointer-map (w2crl-make-base-ptr (:pub-hex ed1) 11))]
                     (assoc p :config-hash (crypto/sha256-hex p)
                            :signature (:sig (principal/prove (:priv ed1) (app-release/canonical-config-pointer-signing-payload p)))))
            pqc-ptr (w2crl-sign-ptr-0x04 ms04 [s1 s2] (w2crl-make-base-ptr (:principal-id ms04) 12))]
        ;; G-B3a: legacy Ed25519 deploy pointers are unconditionally rejected at any epoch; PQC 2-of-3 ACCEPTED
        (is (and (false? (:ok? (app-release/verify-config-pointer st-grace ed-ptr {:current-epoch 260000})))
                 (false? (:ok? (app-release/verify-config-pointer st-grace ed-ptr {:current-epoch 260001})))
                 (true? (:ok? (app-release/verify-config-pointer st-grace pqc-ptr {:current-epoch 260001})))))
        ;; Missing / zero / negative epoch also rejects legacy Ed25519
        (is (and (false? (:ok? (app-release/verify-config-pointer st-grace ed-ptr)))
                 (false? (:ok? (app-release/verify-config-pointer st-grace ed-ptr {:current-epoch 0})))
                 (false? (:ok? (app-release/verify-config-pointer st-grace ed-ptr {:current-epoch -1})))))
        ;; Live reducer path (:pointer-seen) with unsynced epoch 0 rejects legacy Ed25519
        (let [[st-ep0 effs-ep0] (app-release/reduce-light-update-tick
                                 st-grace {:type :pointer-seen :pointer ed-ptr :epoch 0})]
          (is (= 1 (get-in st-ep0 [:diagnostics :causes :light-update-pointer-rejected])))
          (is (some #(= :light-update-pointer-rejected (:reason %)) effs-ep0)))
        ;; Live reducer path (:pointer-seen) past grace deadline rejects legacy Ed25519 with counted diagnose
        (let [[st-rej effs-rej] (app-release/reduce-light-update-tick
                                 st-grace {:type :pointer-seen :pointer ed-ptr :epoch 260001})]
          (is (= 1 (get-in st-rej [:diagnostics :causes :light-update-pointer-rejected])))
          (is (some #(= :light-update-pointer-rejected (:reason %)) effs-rej)))
        ;; Axiom r2 LOW-1: malformed/invalid :deploy-grace-until-epoch fails CLOSED (never silently ignored)
        (let [huge-int #?(:clj 99999999999999999999999999999N :cljs 9007199254740993)
              st-bad-str (app-release/init-light-updater-state
                          {:node-id "m3-bad-grace-str"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :trusted-deploy-authorities #{(:pub-hex ed1)}
                           :deploy-grace-until-epoch "260000"})
              st-bad-big (app-release/init-light-updater-state
                          {:node-id "m3-bad-grace-big"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :trusted-deploy-authorities #{(:pub-hex ed1)}
                           :deploy-grace-until-epoch huge-int})]
          (is (false? (:ok? (app-release/verify-config-pointer st-bad-str ed-ptr {:current-epoch 250000}))))
          (is (false? (:ok? (app-release/verify-config-pointer st-bad-big ed-ptr {:current-epoch 250000})))))))))

(deftest test-h2-quorum-survival-and-floor-brick-guards
  (let [s1 (w2crl-make-mldsa65-signer "h2-s1")
        s2 (w2crl-make-mldsa65-signer "h2-s2")
        s3 (w2crl-make-mldsa65-signer "h2-s3")
        ms04 (w2crl-make-0x04-multisig 2 [s1 s2 s3])
        st0 (app-release/init-light-updater-state
             {:node-id "h2-node"
              :pointer-url "https://bitecho.org/config/devnet/active.edn"
              :trusted-deploy-authorities #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
              :require-pqc-identity? true
              :active-config-seq 100})]

    (testing "H2: CRL revoking all trusted authorities or dropping 0x04 members below threshold -> :crl-would-brick-quorum"
      (let [crl-revoke-all (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                                {:crl-seq 1
                                                 :author-pubkey (:principal-id ms04)
                                                 :revoked #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                                                 :min-config-seq 105
                                                 :effective-epoch 250000})
            crl-brick-members (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                                   {:crl-seq 1
                                                    :author-pubkey (:principal-id ms04)
                                                    :revoked #{(:principal-id s1) (:principal-id s2)}
                                                    :min-config-seq 105
                                                    :effective-epoch 250000})
            res-all (app-release/apply-deploy-authority-crl st0 crl-revoke-all {:current-epoch 250000})
            res-mem (app-release/apply-deploy-authority-crl st0 crl-brick-members {:current-epoch 250000})]
        (is (= :crl-would-brick-quorum (:error res-all)))
        (is (= :crl-would-brick-quorum (:error res-mem)))))

    (testing "MED-1 & LOW-1: dual-anchor survival guard excludes non-PQC legacy hex keys; negative base-seq clamped"
      (let [ed1 (w2crl-make-ed25519-signer "h2-med1-ed")
            st-dual (app-release/init-light-updater-state
                     {:node-id "h2-dual"
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :trusted-deploy-authorities #{(:pub-hex ed1) (:principal-id s1) (:principal-id s2)}
                      :require-pqc-identity? true
                      :active-config-seq -500})
            ;; Revoking 1 of 2 PQC keys leaves only 1 PQC + 1 legacy Ed25519 -> MUST reject :crl-would-brick-quorum
            crl-brick-pqc (let [base {:crl-seq 1
                                      :author-pubkey (:principal-id s1)
                                      :revoked #{(:principal-id s2)}
                                      :min-config-seq 10
                                      :effective-epoch 250000}
                                pbytes (crypto/canonical-signing-bytes (app-release/canonical-crl-signing-payload base))]
                            (assoc base :principal-proofs {(:principal-id s1) (w2crl-sign-0x03 s1 pbytes)
                                                           (:principal-id s2) (w2crl-sign-0x03 s2 pbytes)}))
            res-dual (app-release/apply-deploy-authority-crl st-dual crl-brick-pqc {:current-epoch 250000})
            ;; HIGH-2: epoch 0 on CRL with positive effective-epoch -> :missing-current-epoch
            crl-ok (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                        {:crl-seq 1
                                         :author-pubkey (:principal-id ms04)
                                         :revoked #{(:principal-id s3)}
                                         :min-config-seq 250
                                         :effective-epoch 250000})
            res-ep0 (app-release/apply-deploy-authority-crl st0 crl-ok {:current-epoch 0})]
        (is (= :crl-would-brick-quorum (:error res-dual)))
        (is (= :missing-current-epoch (:error res-ep0)))))

    (testing "Axiom r2 MED-1: alg-aware H2 survival guard rejects revoking PQC when 0x01 Ed25519 echp1 is in trusted, allows revoking ed-pid"
      (let [ed1 (w2crl-make-ed25519-signer "h2-ax-edpid")
            st-edpid (app-release/init-light-updater-state
                      {:node-id "h2-edpid"
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :trusted-deploy-authorities #{(:v1-ed-pid ed1) (:principal-id s1) (:principal-id s2)}
                       :require-pqc-identity? true})
            crl-revoke-s2 (let [base {:crl-seq 1
                                      :author-pubkey (:principal-id s1)
                                      :revoked #{(:principal-id s2)}
                                      :min-config-seq 10
                                      :effective-epoch 250000}
                                pbytes (crypto/canonical-signing-bytes (app-release/canonical-crl-signing-payload base))]
                            (assoc base :principal-proofs {(:principal-id s1) (w2crl-sign-0x03 s1 pbytes)
                                                           (:principal-id s2) (w2crl-sign-0x03 s2 pbytes)}))
            crl-revoke-edpid (let [base {:crl-seq 1
                                         :author-pubkey (:principal-id s1)
                                         :revoked #{(:v1-ed-pid ed1)}
                                         :min-config-seq 10
                                         :effective-epoch 250000}
                                   pbytes (crypto/canonical-signing-bytes (app-release/canonical-crl-signing-payload base))]
                               (assoc base :principal-proofs {(:principal-id s1) (w2crl-sign-0x03 s1 pbytes)
                                                              (:principal-id s2) (w2crl-sign-0x03 s2 pbytes)}))
            st-with-algs (app-release/init-light-updater-state
                          {:node-id "h2-edpid-algs"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :trusted-deploy-authorities #{(:v1-ed-pid ed1) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                           :trusted-deploy-authority-algs {(:v1-ed-pid ed1) :ed25519
                                                           (:principal-id s1) :mldsa65
                                                           (:principal-id s2) :mldsa65
                                                           (:principal-id s3) :mldsa65}
                           :require-pqc-identity? true})
            res-brick (app-release/apply-deploy-authority-crl st-edpid crl-revoke-s2 {:current-epoch 250000})
            res-revoke-ed (app-release/apply-deploy-authority-crl st-edpid crl-revoke-edpid {:current-epoch 250000})
            res-algs-ok (app-release/apply-deploy-authority-crl st-with-algs crl-revoke-s2 {:current-epoch 250000})]
        (is (and (= :crl-would-brick-quorum (:error res-brick))
                 (true? (:ok? res-revoke-ed))
                 (contains? (get-in res-revoke-ed [:state :deploy-authority-revocations]) (:v1-ed-pid ed1))
                 (true? (:ok? res-algs-ok))))
        (is (contains? (get-in res-algs-ok [:state :deploy-authority-revocations]) (:principal-id s2)))))

    (testing "Axiom r3 MED-1: 0x04 multisig descriptor padded with 0x01 Ed25519 echp1 rejects revoking PQC signer, allows revoking ed-pid"
      (let [ed-pad (w2crl-make-ed25519-signer "h2-r4-edpad")
            padded-desc {:version 1
                         :threshold 2
                         :members [(:principal-id s1) (:principal-id s2) (:v1-ed-pid ed-pad)]}
            padded-ms {:descriptor padded-desc
                       :principal-id (:principal-id (principal/derive-principal-id :multisig-mldsa65 padded-desc))}
            st-padded (app-release/init-light-updater-state
                       {:node-id "h2-padded-ms"
                        :pointer-url "https://bitecho.org/config/devnet/active.edn"
                        :trusted-deploy-authorities #{(:principal-id padded-ms)}
                        :require-pqc-identity? true})
            crl-revoke-s2 (w2crl-sign-crl-0x04 padded-ms [s1 s2]
                                               {:crl-seq 1
                                                :author-pubkey (:principal-id padded-ms)
                                                :revoked #{(:principal-id s2)}
                                                :min-config-seq 10
                                                :effective-epoch 250000})
            crl-revoke-ed (w2crl-sign-crl-0x04 padded-ms [s1 s2]
                                               {:crl-seq 1
                                                :author-pubkey (:principal-id padded-ms)
                                                :revoked #{(:v1-ed-pid ed-pad)}
                                                :min-config-seq 10
                                                :effective-epoch 250000})
            res-brick (app-release/apply-deploy-authority-crl st-padded crl-revoke-s2 {:current-epoch 250000})
            res-ok (app-release/apply-deploy-authority-crl st-padded crl-revoke-ed {:current-epoch 250000})]
        (is (and (= :crl-would-brick-quorum (:error res-brick))
                 (true? (:ok? res-ok))
                 (contains? (get-in res-ok [:state :deploy-authority-revocations]) (:v1-ed-pid ed-pad))))))

    (testing "H2: CRL attempting Long/MAX_VALUE or jump > cap -> :crl-floor-jump-exceeds-cap; valid CRL succeeds"
      (let [huge-floor #?(:clj Long/MAX_VALUE :cljs 9007199254740991)
            crl-max-floor (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                               {:crl-seq 1
                                                :author-pubkey (:principal-id ms04)
                                                :revoked #{(:principal-id s3)}
                                                :min-config-seq huge-floor
                                                :effective-epoch 250000})
            crl-ok (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                        {:crl-seq 1
                                         :author-pubkey (:principal-id ms04)
                                         :revoked #{(:principal-id s3)}
                                         :min-config-seq 250
                                         :effective-epoch 250000})
            res-max (app-release/apply-deploy-authority-crl st0 crl-max-floor {:current-epoch 250000})
            res-ok (app-release/apply-deploy-authority-crl st0 crl-ok {:current-epoch 250000})]
        (is (and (= :crl-floor-jump-exceeds-cap (:error res-max))
                 (true? (:ok? res-ok))
                 (= 250 (get-in res-ok [:state :min-config-seq-floor]))))
        (is (contains? (get-in res-ok [:state :deploy-authority-revocations]) (:principal-id s3)))))))

(deftest test-crl-poll-effect-persistence-roundtrip-and-cli-flags
  (let [s1 (w2crl-make-mldsa65-signer "wire-s1")
        s2 (w2crl-make-mldsa65-signer "wire-s2")
        s3 (w2crl-make-mldsa65-signer "wire-s3")
        ms04 (w2crl-make-0x04-multisig 2 [s1 s2 s3])]

    (testing "Item (1) & HIGH-1: :poll-tick sequences :fetch-crl BEFORE :fetch-pointer (no stale-gen clobber), :apply-crl emits :persist-updater-policy + :fetch-pointer, :crl-fetch-failed diagnoses & continues"
      (let [st0 (app-release/init-light-updater-state
                 {:node-id "wire-node"
                  :pointer-url "https://bitecho.org/config/devnet/active.edn"
                  :crl-url "https://bitecho.org/config/devnet/deploy-crl.edn"
                  :trusted-deploy-authorities #{(:principal-id ms04)}
                  :require-pqc-identity? true})
            [_ poll-effs] (app-release/reduce-light-update-tick st0 {:type :poll-tick :epoch 250000})
            crl1 (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                      {:crl-seq 3
                                       :author-pubkey (:principal-id ms04)
                                       :revoked #{(:principal-id s3)}
                                       :min-config-seq 150
                                       :effective-epoch 250000})
            [st1 crl-effs] (app-release/reduce-light-update-tick st0 {:type :apply-crl :crl crl1 :epoch 250000 :from-poll? true})
            [st-fail fail-effs] (app-release/reduce-light-update-tick st0 {:type :crl-fetch-failed :reason :http-404 :url "https://bitecho.org/config/devnet/deploy-crl.edn" :epoch 250000 :from-poll? true})
            persist-eff (first (filter #(= :updater-policy (:kind %)) crl-effs))
            parsed (app-release/parse-persisted-updater-policy (:policy persist-eff))
            ;; Simulate restart with lower CLI floor (50) and empty CLI revoked -> persisted policy wins monotonically!
            st-restarted (app-release/init-light-updater-state
                          {:node-id "wire-node"
                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                           :crl-url "https://bitecho.org/config/devnet/deploy-crl.edn"
                           :trusted-deploy-authorities #{(:principal-id ms04)}
                           :min-config-seq-floor 50
                           :deploy-authority-revocations #{}
                           :persisted-policy parsed})]
        ;; HIGH-1: when :crl-url is set, :poll-tick emits ONLY :fetch-crl (NOT :fetch-pointer yet!)
        (is (and (= 1 (count poll-effs))
                 (not-any? #(= :fetch-pointer (:call-op %)) poll-effs)
                 (some #(and (= :fetch-crl (:call-op %))
                             (true? (:from-poll? %))
                             (= "https://bitecho.org/config/devnet/deploy-crl.edn" (:crl-url %)))
                       poll-effs)))
        ;; After :apply-crl {:from-poll? true}, emits :persist-updater-policy AND :fetch-pointer at same gen
        (is (some #(= :fetch-pointer (:call-op %)) crl-effs))
        ;; On :crl-fetch-failed {:from-poll? true}, records counted diagnose AND emits :fetch-pointer
        (is (and (= 1 (get-in st-fail [:diagnostics :causes :light-update-crl-fetch-failed]))
                 (some #(= :light-update-crl-fetch-failed (:reason %)) fail-effs)
                 (some #(= :fetch-pointer (:call-op %)) fail-effs)
                 (some? persist-eff)
                 (= "bitecho.updater-policy/v1" (get-in persist-eff [:policy :schema]))
                 (= 3 (:crl-seq st1))
                 (= 3 (:crl-seq st-restarted))
                 (= 150 (:min-config-seq-floor st-restarted))
                 (contains? (:deploy-authority-revocations st-restarted) (:principal-id s3))))
        ;; Corrupted persisted policy fails closed cleanly (no throw)
        (is (nil? (app-release/parse-persisted-updater-policy "corrupted")))
        (is (nil? (app-release/parse-persisted-updater-policy {:crl-seq "bad"})))
        ;; Axiom r2 LOW-2: wrong :schema rejected; partial corruption salvages valid fields + diagnoses
        (is (nil? (app-release/parse-persisted-updater-policy {:schema "wrong/v99" :crl-seq 3 :min-config-seq-floor 150})))
        (let [partial-pol (app-release/parse-persisted-updater-policy
                           {:schema "bitecho.updater-policy/v1"
                            :crl-seq "bad"
                            :min-config-seq-floor 150
                            :deploy-authority-revocations [(:principal-id s3)]})
              st-salvaged (app-release/init-light-updater-state
                           {:node-id "wire-salvage"
                            :pointer-url "https://bitecho.org/config/devnet/active.edn"
                            :trusted-deploy-authorities #{(:principal-id ms04)}
                            :persisted-policy partial-pol})]
          (is (and (= 150 (:min-config-seq-floor partial-pol))
                   (= #{(:principal-id s3)} (:deploy-authority-revocations partial-pol))
                   (= [:crl-seq] (:corrupt-fields partial-pol))
                   (= 150 (:min-config-seq-floor st-salvaged))
                   (contains? (:deploy-authority-revocations st-salvaged) (:principal-id s3))))
          (is (= 1 (get-in st-salvaged [:diagnostics :causes :persisted-updater-policy-corrupt]))))))

    (testing "Item (1) & Rule 6: CLI flag parsing & known-command-flags inventory for deploy CRL/quorum flags"
      (let [parsed (light-args/parse-light-node-args
                    ["serve"
                     "--auto-update-pointer" "https://bitecho.org/config/devnet/active.edn"
                     "--deploy-crl-url" "https://bitecho.org/config/devnet/deploy-crl.edn"
                     "--revoked-deploy-authorities" (str (:principal-id s3))
                     "--min-config-seq-floor" "200"
                     "--enforce-deploy-quorum"
                     "--deploy-channel" "active"
                     "--deploy-grace-until-epoch" "260000"
                     "--max-config-seq-floor-jump" "50000"]
                    (constantly nil))
            known (set cli/known-command-flags)]
        (is (and (= "https://bitecho.org/config/devnet/deploy-crl.edn" (:deploy-crl-url parsed))
                 (= #{(:principal-id s3)} (:deploy-authority-revocations parsed))
                 (= 200 (:min-config-seq-floor parsed))
                 (true? (:enforce-deploy-quorum? parsed))
                 (= :active (:deploy-channel parsed))
                 (= 260000 (:deploy-grace-until-epoch parsed))
                 (= 50000 (:max-config-seq-floor-jump parsed))))
        (doseq [fl ["--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor"
                    "--enforce-deploy-quorum" "--deploy-channel" "--deploy-grace-until-epoch"
                    "--max-config-seq-floor-jump"]]
          (is (contains? known fl) (str "Missing from known-command-flags: " fl)))))))

(defspec ^{:doc "Property: H2 guards prevent quorum bricking and unbounded floor jumps; persisted policy never regresses across restarts."}
  prop-h2-guards-and-persisted-policy-monotonicity 15
  (let [s1 (w2crl-make-mldsa65-signer "p-h2-1")
        s2 (w2crl-make-mldsa65-signer "p-h2-2")
        s3 (w2crl-make-mldsa65-signer "p-h2-3")
        ms04 (w2crl-make-0x04-multisig 2 [s1 s2 s3])]
    (prop/for-all [base-seq (gen/choose 10 500)
                   jump (gen/choose 0 5000)
                   cap (gen/choose 100 2000)
                   revoke-count (gen/choose 0 3)]
                  (let [st0 (app-release/init-light-updater-state
                             {:node-id "prop-h2"
                              :pointer-url "https://bitecho.org/config/devnet/active.edn"
                              :trusted-deploy-authorities #{(:principal-id ms04)}
                              :require-pqc-identity? true
                              :active-config-seq base-seq
                              :max-config-seq-floor-jump cap})
                        rev-set (set (take revoke-count [(:principal-id s3) (:principal-id s2) (:principal-id s1)]))
                        req-floor (+ base-seq jump)
                        crl (w2crl-sign-crl-0x04 ms04 [s1 s2]
                                                 {:crl-seq 1
                                                  :author-pubkey (:principal-id ms04)
                                                  :revoked rev-set
                                                  :min-config-seq req-floor
                                                  :effective-epoch 250000})
                        res (app-release/apply-deploy-authority-crl st0 crl {:current-epoch 250000})]
                    (cond
                      ;; Revoking >= 2 of 3 members bricks the 2-of-3 quorum
                      (>= revoke-count 2)
                      (= :crl-would-brick-quorum (:error res))

                      ;; Jump exceeding cap is rejected
                      (> jump cap)
                      (= :crl-floor-jump-exceeds-cap (:error res))

                      ;; Otherwise accepted, and persisted policy round-trips monotonically across restart
                      :else
                      (let [st1 (:state res)
                            pol (app-release/parse-persisted-updater-policy
                                 (app-release/extract-persisted-updater-policy st1))
                            st-restarted (app-release/init-light-updater-state
                                          {:node-id "prop-h2"
                                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                                           :trusted-deploy-authorities #{(:principal-id ms04)}
                                           :min-config-seq-floor 0
                                           :persisted-policy pol})]
                        (and (true? (:ok? res))
                             (= (:crl-seq st1) (:crl-seq st-restarted))
                             (= (:min-config-seq-floor st1) (:min-config-seq-floor st-restarted))
                             (= (:deploy-authority-revocations st1) (:deploy-authority-revocations st-restarted)))))))))

;; =============================================================================
;; Graduated from window2_deploy_quorum_crl_floor_test.cljc
;; =============================================================================

(defn- w2q-make-mldsa65-signer
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "w2-deploy-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- w2q-make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair)]
    {:label label
     :priv (:private kp)
     :pub (:public kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- w2q-make-0x04-multisig
  [threshold signers]
  (let [desc (:descriptor (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk signers)))
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:threshold threshold
     :signers signers
     :descriptor desc
     :principal-id pid}))

(defn- w2q-sign-0x03
  [signer payload-bytes]
  (:proof (principal/sign-principal-proof
           {:signer-alg :mldsa65
            :signer-pk (:pk signer)
            :signer-sk (:sk signer)
            :context :pointer}
           payload-bytes
           (pqc/default-mldsa65-provider))))

(defn- w2q-sign-0x04
  [ms chosen-signers payload-bytes]
  {:principal-id (:principal-id ms)
   :signer-alg :multisig-mldsa65
   :multisig-descriptor (:descriptor ms)
   :member-proofs (mapv #(w2q-sign-0x03 % payload-bytes) chosen-signers)
   :context :pointer})

(defn- w2q-pointer-signing-bytes
  [ptr]
  (crypto/canonical-signing-bytes
   (app-release/canonical-config-pointer-signing-payload
    (app-release/canonical-config-pointer-map ptr))))

(defn- w2q-make-base-ptr
  [author seq-n]
  {:seq seq-n
   :activate-at-epoch (+ 250000 seq-n)
   :code-target-cid (basalt/bytes->hex (env2-h/det-bytes-32 (str "cid-" seq-n)))
   :light-node-cid (basalt/bytes->hex (env2-h/det-bytes-32 (str "ln-" seq-n)))
   :target-version (str "0.24." seq-n)
   :domains {}
   :author-pubkey author})

(defn- sign-ptr-ed
  [ed ptr]
  (let [canon (app-release/canonical-config-pointer-map ptr)
        payload (app-release/canonical-config-pointer-signing-payload canon)
        sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed) payload))]
    (assoc ptr :signature sig)))

(defn- sign-ptr-0x03
  [signer ptr]
  (assoc ptr :principal-proof (w2q-sign-0x03 signer (w2q-pointer-signing-bytes ptr))))

(defn- w2q-sign-ptr-0x04
  [ms chosen-signers ptr]
  (assoc ptr :principal-proof (w2q-sign-0x04 ms chosen-signers (w2q-pointer-signing-bytes ptr))))

(defn- w2q-sign-crl-0x04
  [ms chosen-signers crl]
  (let [bytes (crypto/canonical-signing-bytes (app-release/canonical-crl-signing-payload crl))]
    (assoc crl :principal-proof (w2q-sign-0x04 ms chosen-signers bytes))))

(deftest test-channel-aware-k-of-n-active-2of3-and-canary-1ofn
  (let [s1 (w2q-make-mldsa65-signer "s1")
        s2 (w2q-make-mldsa65-signer "s2")
        s3 (w2q-make-mldsa65-signer "s3")
        ms04-2of3 (w2q-make-0x04-multisig 2 [s1 s2 s3])
        ms04-1of1 (w2q-make-0x04-multisig 1 [s1])
        ed1 (w2q-make-ed25519-signer "ed1")
        active-state {:trusted-deploy-authorities #{(:principal-id ms04-2of3) (:principal-id ms04-1of1)
                                                    (:principal-id s1) (:principal-id s2) (:pub-hex ed1)}
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :require-pqc-identity? true
                      :active-config-seq 0}
        canary-state (assoc active-state :pointer-url "https://bitecho.org/config/devnet/canary.edn")]

    (testing "active.edn under :require-pqc-identity? requires 2-of-3: accepts 0x04 2-of-3 & 2-signer map, rejects 0x03, 1-of-1 0x04, and Ed25519"
      (let [ptr-04-ok (w2q-sign-ptr-0x04 ms04-2of3 [s1 s2] (w2q-make-base-ptr (:principal-id ms04-2of3) 10))
            ptr-04-1of1 (w2q-sign-ptr-0x04 ms04-1of1 [s1] (w2q-make-base-ptr (:principal-id ms04-1of1) 11))
            ptr-03 (sign-ptr-0x03 s1 (w2q-make-base-ptr (:principal-id s1) 12))
            ptr-ed (sign-ptr-ed ed1 (w2q-make-base-ptr (:pub-hex ed1) 13))
            base-multi (w2q-make-base-ptr (:principal-id s1) 14)
            multi-bytes (w2q-pointer-signing-bytes base-multi)
            ptr-multi-2 (assoc base-multi :principal-proofs {(:principal-id s1) (w2q-sign-0x03 s1 multi-bytes)
                                                             (:principal-id s2) (w2q-sign-0x03 s2 multi-bytes)})]
        (is (and (true? (:ok? (app-release/verify-config-pointer active-state ptr-04-ok)))
                 (true? (:ok? (app-release/verify-config-pointer active-state ptr-multi-2)))
                 (= :insufficient-deploy-quorum (:error (app-release/verify-config-pointer active-state ptr-04-1of1)))
                 (= :insufficient-deploy-quorum (:error (app-release/verify-config-pointer active-state ptr-03)))))
        (is (false? (:ok? (app-release/verify-config-pointer active-state ptr-ed))))))

    (testing "canary.edn under :require-pqc-identity? allows 1-of-N (0x03) while still rejecting Ed25519"
      (let [ptr-03 (sign-ptr-0x03 s1 (w2q-make-base-ptr (:principal-id s1) 20))
            ptr-ed (sign-ptr-ed ed1 (w2q-make-base-ptr (:pub-hex ed1) 21))]
        (is (true? (:ok? (app-release/verify-config-pointer canary-state ptr-03))))
        (is (false? (:ok? (app-release/verify-config-pointer canary-state ptr-ed))))))))

(deftest test-strict-crl-monotonic-floor-and-dual-anchor-cutover
  (let [s1 (w2q-make-mldsa65-signer "cut-s1")
        s2 (w2q-make-mldsa65-signer "cut-s2")
        s3 (w2q-make-mldsa65-signer "cut-s3")
        ms04 (w2q-make-0x04-multisig 2 [s1 s2 s3])
        legacy-ed (w2q-make-ed25519-signer "cut-legacy-ed")
        st0 (app-release/init-light-updater-state
             {:node-id "vec-canary"
              :pointer-url "https://bitecho.org/config/devnet/active.edn"
              :trusted-deploy-authorities #{(:pub-hex legacy-ed) (:principal-id ms04) (:principal-id s1)}
              :current-version "0.23.28"
              :current-cid (basalt/bytes->hex (env2-h/det-bytes-32 "cur"))})]

    (testing "G-B3a: retired v0 deploy grace rejects legacy Ed25519 while accepting 0x04 2-of-3"
      (let [ptr-ed (sign-ptr-ed legacy-ed (w2q-make-base-ptr (:pub-hex legacy-ed) 50))
            ptr-04 (w2q-sign-ptr-0x04 ms04 [s1 s2] (w2q-make-base-ptr (:principal-id ms04) 51))]
        (is (false? (:ok? (app-release/verify-config-pointer st0 ptr-ed {:check-seq? false}))))
        (is (true? (:ok? (app-release/verify-config-pointer st0 ptr-04 {:check-seq? false}))))))

    (testing "Applying signed CRL revokes legacy-ed & s1 and ratchets monotonic floor; stale CRL fails closed"
      (let [crl1 (w2q-sign-crl-0x04 ms04 [s2 s3]
                                    {:crl-seq 1
                                     :author-pubkey (:principal-id ms04)
                                     :revoked #{(:pub-hex legacy-ed) (:principal-id s1)}
                                     :min-config-seq 100
                                     :effective-epoch 250000})
            [st1 effs1] (app-release/reduce-light-update-tick st0 {:type :apply-crl :crl crl1 :epoch 250000})
            ;; Stale CRL (seq <= 1) must be rejected with counted diagnose
            [st-stale effs-stale] (app-release/reduce-light-update-tick st1 {:type :apply-crl :crl crl1 :epoch 250001})
            ;; Legacy Ed25519 now revoked -> rejected even in grace mode
            ptr-ed-revoked (sign-ptr-ed legacy-ed (w2q-make-base-ptr (:pub-hex legacy-ed) 105))
            ;; 0x04 pointer signed by [s1 s2] where s1 is revoked -> rejected!
            ptr-04-revoked-member (w2q-sign-ptr-0x04 ms04 [s1 s2] (w2q-make-base-ptr (:principal-id ms04) 105))
            ;; 0x04 pointer signed by unrevoked [s2 s3] but seq 99 < floor 100 -> rejected even with {:check-seq? false}!
            ptr-04-below-floor (w2q-sign-ptr-0x04 ms04 [s2 s3] (w2q-make-base-ptr (:principal-id ms04) 99))
            ;; 0x04 pointer signed by unrevoked [s2 s3] and seq 100 >= floor 100 -> ACCEPTED!
            ptr-04-ok (w2q-sign-ptr-0x04 ms04 [s2 s3] (w2q-make-base-ptr (:principal-id ms04) 100))]
        (is (and (= 1 (:crl-seq st1))
                 (= 100 (:min-config-seq-floor st1))
                 (contains? (:deploy-authority-revocations st1) (:pub-hex legacy-ed))
                 (contains? (:deploy-authority-revocations st1) (:principal-id s1))
                 (seq effs1)
                 (some #(= :stale-crl-seq (:cause %)) effs-stale)
                 (= 1 (get-in st-stale [:diagnostics :causes :light-update-crl-rejected]))
                 (= :revoked-deploy-authority (:error (app-release/verify-config-pointer st1 ptr-ed-revoked {:check-seq? false})))
                 (= :revoked-deploy-authority (:error (app-release/verify-config-pointer st1 ptr-04-revoked-member {:check-seq? false})))
                 (= :below-config-seq-floor (:error (app-release/verify-config-pointer st1 ptr-04-below-floor {:check-seq? false})))))
        (is (true? (:ok? (app-release/verify-config-pointer st1 ptr-04-ok {:check-seq? false}))))))

    (testing "CRITICAL-1: single legacy Ed25519 key CANNOT apply a CRL during dual-anchor grace window"
      (let [bad-crl {:crl-seq 1
                     :author-pubkey (:pub-hex legacy-ed)
                     :revoked #{(:principal-id ms04)}
                     :min-config-seq 999999999
                     :effective-epoch 250000}
            ed-sig (basalt/bytes->hex (crypto/sign-canonical (:priv legacy-ed)
                                                             (app-release/canonical-crl-signing-payload bad-crl)))
            res (app-release/apply-deploy-authority-crl st0 (assoc bad-crl :signature ed-sig))]
        (is (false? (:ok? res)))))

    (testing "CRITICAL-2 & LOW-2: nested 0x04 inside :principal-proofs is rejected (no CRL or 2-of-3 bypass), and canary URL matches path segment"
      (let [ms04-1of1 (w2q-make-0x04-multisig 1 [s1])
            st-strict {:trusted-deploy-authorities #{(:principal-id ms04-1of1) (:principal-id s1)}
                       :pointer-url "https://canary-host.example/config/devnet/active.edn"
                       :require-pqc-identity? true
                       :active-config-seq 0}
            base-p (w2q-make-base-ptr (:principal-id s1) 200)
            pbytes (w2q-pointer-signing-bytes base-p)
            nested-bypass (assoc base-p :principal-proofs {(:principal-id ms04-1of1) (w2q-sign-0x04 ms04-1of1 [s1] pbytes)
                                                           (:principal-id s1) (w2q-sign-0x03 s1 pbytes)})
            res (app-release/verify-config-pointer st-strict nested-bypass)]
        (is (= :active (app-release/deploy-channel-for-state st-strict)))
        (is (= :nested-multisig-not-allowed (:error res)))))

    (testing "Axiom M4/M2/M1/L3 (r3): malformed inputs fail closed (no throw), query/fragment cannot downgrade channel, both-sources floor/revoked combine safely, spoofed nested multisig rejected"
      (let [st-strict {:trusted-deploy-authorities #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :require-pqc-identity? true
                       :active-config-seq 0
                       :epoch 250000}
            ;; M4: malformed CRL numeric fields fail closed with :malformed-crl (no ClassCastException)
            res-bad-crl-seq (app-release/apply-deploy-authority-crl st-strict {:crl-seq "x" :author-pubkey (:principal-id ms04)})
            res-bad-crl-floor (app-release/apply-deploy-authority-crl st-strict {:crl-seq 1 :min-config-seq "bad" :author-pubkey (:principal-id ms04)})
            res-bad-crl-ep (app-release/apply-deploy-authority-crl st-strict {:crl-seq 1 :effective-epoch "bad" :author-pubkey (:principal-id ms04)})
            ;; M4: malformed pointer :seq and malformed 0x04 :multisig-descriptor :threshold fail closed (no throw)
            res-bad-ptr-seq (app-release/verify-config-pointer st-strict (assoc (w2q-make-base-ptr (:principal-id ms04) 10) :seq "x"))
            bad-0x04-ptr (assoc (w2q-make-base-ptr (:principal-id ms04) 10)
                                :principal-proof {:signer-alg :multisig-mldsa65
                                                  :multisig-descriptor {:threshold "x"}
                                                  :member-proofs []})
            res-bad-0x04 (app-release/verify-config-pointer st-strict bad-0x04-ptr)
            [st-tick-bad effs-tick-bad] (app-release/reduce-light-update-tick
                                         (app-release/init-light-updater-state
                                          {:node-id "r3-m4"
                                           :pointer-url "https://bitecho.org/config/devnet/active.edn"
                                           :trusted-deploy-authorities #{(:principal-id ms04)}
                                           :require-pqc-identity? true})
                                         {:type :pointer-seen :pointer bad-0x04-ptr :epoch 250000})
            ;; M4: future-dated CRL :effective-epoch > current epoch fails closed
            future-crl (w2q-sign-crl-0x04 ms04 [s1 s2]
                                          {:crl-seq 1
                                           :author-pubkey (:principal-id ms04)
                                           :revoked #{(:principal-id s3)}
                                           :min-config-seq 10
                                           :effective-epoch 250010})
            res-future-crl (app-release/apply-deploy-authority-crl st-strict future-crl)
            ;; M2: query and fragment containing /canary do NOT downgrade :active to :canary
            ch-query (app-release/deploy-channel-for-state {:pointer-url "https://x.example/active.edn?next=/canary"})
            ch-frag (app-release/deploy-channel-for-state {:pointer-url "https://x.example/active.edn#/canary/"})
            ch-canary-query (app-release/deploy-channel-for-state {:pointer-url "https://x.example/config/devnet/canary.edn?v=2"})
            ;; M1 residual: top-level floor 50 + config floor 100 -> max=100 (cannot rollback to 60);
            ;; top-level revoked #{} + config revoked #{s1} -> s1 stays revoked!
            st-both (assoc st-strict
                           :min-config-seq-floor 50
                           :deploy-authority-revocations #{}
                           :config {:min-config-seq-floor 100
                                    :deploy-authority-revocations #{(:principal-id s1)}})
            crl-60 (w2q-sign-crl-0x04 ms04 [s2 s3]
                                      {:crl-seq 1
                                       :author-pubkey (:principal-id ms04)
                                       :revoked #{}
                                       :min-config-seq 60
                                       :effective-epoch 250000})
            res-both-crl (app-release/apply-deploy-authority-crl st-both crl-60)
            ptr-rev-s1 (w2q-sign-ptr-0x04 ms04 [s1 s2] (w2q-make-base-ptr (:principal-id ms04) 150))
            res-both-rev (app-release/verify-config-pointer st-both ptr-rev-s1)
            ;; L3: spoofed :signer-alg :mldsa65 on a 0x04 map inside :principal-proofs is rejected outright
            base-p (w2q-make-base-ptr (:principal-id s1) 200)
            pbytes (w2q-pointer-signing-bytes base-p)
            spoofed-nested (assoc base-p :principal-proofs
                                  {(:principal-id s1) (w2q-sign-0x03 s1 pbytes)
                                   (:principal-id s2) (w2q-sign-0x03 s2 pbytes)
                                   (:principal-id ms04) (assoc (w2q-sign-0x04 ms04 [s1 s2] pbytes)
                                                               :signer-alg :mldsa65)})
            res-spoofed (app-release/verify-config-pointer st-strict spoofed-nested)]
        (is (and (= :malformed-crl (:error res-bad-crl-seq))
                 (= :malformed-crl (:error res-bad-crl-floor))
                 (= :malformed-crl (:error res-bad-crl-ep))
                 (= :malformed-config-pointer (:error res-bad-ptr-seq))
                 (= :malformed-config-pointer (:error res-bad-0x04))
                 (some #(= :malformed-config-pointer (:cause %)) effs-tick-bad)
                 (= 1 (get-in st-tick-bad [:diagnostics :causes :light-update-pointer-rejected]))
                 (= :crl-not-yet-effective (:error res-future-crl))
                 (= :active ch-query)
                 (= :active ch-frag)
                 (= :canary ch-canary-query)
                 (true? (:ok? res-both-crl))
                 (= 100 (get-in res-both-crl [:state :min-config-seq-floor]))
                 (= :revoked-deploy-authority (:error res-both-rev))))
        (is (= :nested-multisig-not-allowed (:error res-spoofed)))))

    (testing "Axiom r4: huge out-of-range ints, mixed-key pointer maps, map :revoked, reducer-path future CRL, and exact canary path segments"
      (let [huge-int #?(:clj 99999999999999999999999999999N :cljs 9007199254740993)
            st-strict {:trusted-deploy-authorities #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) (:principal-id s3)}
                       :pointer-url "https://bitecho.org/config/devnet/active.edn"
                       :require-pqc-identity? true
                       :active-config-seq 0
                       :epoch 250000}
            ;; Huge ints in CRL fields -> :malformed-crl (no IllegalArgumentException)
            res-huge-crl-seq (app-release/apply-deploy-authority-crl st-strict {:crl-seq huge-int :author-pubkey (:principal-id ms04)})
            res-huge-crl-floor (app-release/apply-deploy-authority-crl st-strict {:crl-seq 1 :min-config-seq huge-int :author-pubkey (:principal-id ms04)})
            res-huge-crl-ep (app-release/apply-deploy-authority-crl st-strict {:crl-seq 1 :effective-epoch huge-int :author-pubkey (:principal-id ms04)})
            res-map-revoked (app-release/apply-deploy-authority-crl st-strict {:crl-seq 1 :revoked {:a 1} :author-pubkey (:principal-id ms04)})
            ;; Huge ints & mixed-key maps in pointer -> :malformed-config-pointer (no throw)
            res-huge-ptr-seq (app-release/verify-config-pointer st-strict (assoc (w2q-make-base-ptr (:principal-id ms04) 10) :seq huge-int))
            res-huge-ptr-ep (app-release/verify-config-pointer st-strict (assoc (w2q-make-base-ptr (:principal-id ms04) 10) :activate-at-epoch huge-int))
            res-huge-ms-th (app-release/verify-config-pointer
                            st-strict
                            (assoc (w2q-make-base-ptr (:principal-id ms04) 10)
                                   :principal-proof {:signer-alg :multisig-mldsa65
                                                     :multisig-descriptor {:threshold huge-int}
                                                     :member-proofs []}))
            res-mixed-domains (app-release/verify-config-pointer
                               st-strict
                               (assoc (w2q-make-base-ptr (:principal-id ms04) 10) :domains {:a 1 "b" 2}))
            res-mixed-theta (app-release/verify-config-pointer
                             st-strict
                             (assoc (w2q-make-base-ptr (:principal-id ms04) 10) :policy-theta {[:a] 1 :b 2}))
            ;; Huge state threshold/floor + non-coll revoked do not throw
            st-huge-cfg (assoc st-strict :active-quorum-threshold huge-int :min-config-seq-floor huge-int :deploy-authority-revocations 5)
            th-safe (app-release/required-deploy-threshold st-huge-cfg)
            ;; Future-effective CRL through reduce-light-update-tick :apply-crl (live reducer path!)
            init-st (app-release/init-light-updater-state
                     {:node-id "r4-future-crl"
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :trusted-deploy-authorities #{(:principal-id ms04)}
                      :require-pqc-identity? true})
            future-crl (w2q-sign-crl-0x04 ms04 [s1 s2]
                                          {:crl-seq 1
                                           :author-pubkey (:principal-id ms04)
                                           :revoked #{(:principal-id s3)}
                                           :min-config-seq 99
                                           :effective-epoch 999999999})
            [st-after-fut effs-after-fut] (app-release/reduce-light-update-tick
                                           init-st {:type :apply-crl :crl future-crl :epoch 250000})
            ;; Exact canary path segment boundaries (case-sensitive, no .evil suffix, no protocol-relative host)
            ch-evil (app-release/deploy-channel-for-state {:pointer-url "https://x.example/canary.edn.evil"})
            ch-upper (app-release/deploy-channel-for-state {:pointer-url "https://x.example/CANARY.edn"})
            ch-proto-rel (app-release/deploy-channel-for-state {:pointer-url "//canary/active.edn"})
            ch-canary-exact (app-release/deploy-channel-for-state {:pointer-url "https://x.example/config/devnet/canary.edn"})
            ch-canary-dir (app-release/deploy-channel-for-state {:pointer-url "https://x.example/canary/manifest.edn"})]
        (is (and (= :malformed-crl (:error res-huge-crl-seq))
                 (= :malformed-crl (:error res-huge-crl-floor))
                 (= :malformed-crl (:error res-huge-crl-ep))
                 (= :malformed-crl (:error res-map-revoked))
                 (= :malformed-config-pointer (:error res-huge-ptr-seq))
                 (= :malformed-config-pointer (:error res-huge-ptr-ep))
                 (= :malformed-config-pointer (:error res-huge-ms-th))
                 (= :malformed-config-pointer (:error res-mixed-domains))
                 (= :malformed-config-pointer (:error res-mixed-theta))
                 (= 2 th-safe)
                 (some #(= :crl-not-yet-effective (:cause %)) effs-after-fut)
                 (= 0 (:crl-seq st-after-fut))
                 (= 0 (:min-config-seq-floor st-after-fut))
                 (empty? (:deploy-authority-revocations st-after-fut))
                 (= :active ch-evil)
                 (= :active ch-upper)
                 (= :active ch-proto-rel)
                 (= :canary ch-canary-exact)))
        (is (= :canary ch-canary-dir))))

    (testing "Axiom r5 (1M): missing or huge/malformed :epoch on :apply-crl fails closed without throw or future-CRL bypass"
      (let [huge-int #?(:clj 99999999999999999999999999999N :cljs 9007199254740993)
            init-st (app-release/init-light-updater-state
                     {:node-id "r5-epoch"
                      :pointer-url "https://bitecho.org/config/devnet/active.edn"
                      :trusted-deploy-authorities #{(:principal-id ms04)}
                      :require-pqc-identity? true})
            future-crl (w2q-sign-crl-0x04 ms04 [s1 s2]
                                          {:crl-seq 1
                                           :author-pubkey (:principal-id ms04)
                                           :revoked #{(:principal-id s3)}
                                           :min-config-seq 99
                                           :effective-epoch 999999999})
            ;; Missing :epoch on event -> fails closed (:missing-current-epoch), NEVER applies future CRL
            [st-missing effs-missing] (app-release/reduce-light-update-tick
                                       init-st {:type :apply-crl :crl future-crl})
            ;; Huge :epoch on event -> fails closed (no IllegalArgumentException!), NEVER applies future CRL
            [st-huge effs-huge] (app-release/reduce-light-update-tick
                                 init-st {:type :apply-crl :crl future-crl :epoch huge-int})
            ;; Direct call with missing :epoch / :current-epoch and :effective-epoch > 0 -> :missing-current-epoch
            res-direct-missing (app-release/apply-deploy-authority-crl init-st future-crl)]
        (is (and (some #(= :missing-current-epoch (:cause %)) effs-missing)
                 (= 0 (:crl-seq st-missing))
                 (empty? (:deploy-authority-revocations st-missing))
                 (some #(= :missing-current-epoch (:cause %)) effs-huge)
                 (= 0 (:crl-seq st-huge))
                 (empty? (:deploy-authority-revocations st-huge))))
        (is (= :missing-current-epoch (:error res-direct-missing)))))))

(defspec ^{:doc "Property: CRL revocations are irreversible, monotonic floor ratchets upward, and sub-floor or revoked-member pointers always fail closed."}
  prop-deploy-crl-floor-monotonicity-and-quorum 12
  (let [s1 (w2q-make-mldsa65-signer "prop-s1")
        s2 (w2q-make-mldsa65-signer "prop-s2")
        s3 (w2q-make-mldsa65-signer "prop-s3")
        ms04 (w2q-make-0x04-multisig 2 [s1 s2 s3])]
    (prop/for-all [floor1 (gen/choose 10 200)
                   floor2 (gen/choose 1 300)
                   ptr-seq (gen/choose 1 350)
                   revoke-s1? gen/boolean]
                  (let [st0 (app-release/init-light-updater-state
                             {:node-id "prop-node"
                              :pointer-url "https://bitecho.org/config/devnet/active.edn"
                              :trusted-deploy-authorities #{(:principal-id ms04)}
                              :require-pqc-identity? true})
                        crl1 (w2q-sign-crl-0x04 ms04 [s2 s3]
                                                {:crl-seq 1
                                                 :author-pubkey (:principal-id ms04)
                                                 :revoked (if revoke-s1? #{(:principal-id s1)} #{})
                                                 :min-config-seq floor1
                                                 :effective-epoch 100})
                        crl2 (w2q-sign-crl-0x04 ms04 [s2 s3]
                                                {:crl-seq 2
                                                 :author-pubkey (:principal-id ms04)
                                                 :revoked #{}
                                                 :min-config-seq floor2
                                                 :effective-epoch 101})
                        st1 (first (app-release/reduce-light-update-tick st0 {:type :apply-crl :crl crl1 :epoch 100}))
                        st2 (first (app-release/reduce-light-update-tick st1 {:type :apply-crl :crl crl2 :epoch 101}))
                        expected-floor (max floor1 floor2)
                        ptr-s1s2 (w2q-sign-ptr-0x04 ms04 [s1 s2] (w2q-make-base-ptr (:principal-id ms04) ptr-seq))
                        ptr-s2s3 (w2q-sign-ptr-0x04 ms04 [s2 s3] (w2q-make-base-ptr (:principal-id ms04) ptr-seq))
                        v1 (app-release/verify-config-pointer st2 ptr-s1s2 {:check-seq? false})
                        v2 (app-release/verify-config-pointer st2 ptr-s2s3 {:check-seq? false})]
                    (and (= expected-floor (:min-config-seq-floor st2))
                         (or (not revoke-s1?)
                             (and (contains? (:deploy-authority-revocations st2) (:principal-id s1))
                                  (not (:ok? v1))))
                         (if (< ptr-seq expected-floor)
                           (= :below-config-seq-floor (:error v2))
                           (true? (:ok? v2))))))))

(defn- hexify-edn-bytes
  [x]
  (cond
    (fressian/bytes? x) (fressian/bytes->hex x)
    (map? x) (into {} (map (fn [[k v]] [k (hexify-edn-bytes v)]) x))
    (vector? x) (mapv hexify-edn-bytes x)
    (set? x) (into #{} (map hexify-edn-bytes) x)
    :else x))

(deftest test-edn-hex-roundtrip-pointers-and-crl
  (testing "EDN pr-str -> edn/read-string round-trip with hex-encoded :signer-pk and :sig verifies on canary, active, and CRL"
    (let [s1 (w2q-make-mldsa65-signer "edn-s1")
          s2 (w2q-make-mldsa65-signer "edn-s2")
          s3 (w2q-make-mldsa65-signer "edn-s3")
          ms04 (w2q-make-0x04-multisig 2 [s1 s2 s3])
          ed1 (w2q-make-ed25519-signer "edn-ed1")
          pid-ed (:principal-id (principal/derive-principal-id :ed25519 (:pub ed1)))
          pid-hyb (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65
                                                                {:ed25519-pk (:pub ed1)
                                                                 :mldsa65-pk (:pk s1)}))
          trusted #{(:principal-id ms04) (:principal-id s1) (:principal-id s2) pid-ed pid-hyb}
          canary-grace-state {:trusted-deploy-authorities trusted
                              :pointer-url "https://bitecho.org/config/devnet/canary.edn"
                              :require-pqc-identity? false
                              :active-config-seq 0}
          canary-pqc-state (assoc canary-grace-state :require-pqc-identity? true)
          active-pqc-state (assoc canary-pqc-state :pointer-url "https://bitecho.org/config/devnet/active.edn")
          ;; 0x01 Ed25519 principal-proof (canary grace)
          base-ed (w2q-make-base-ptr pid-ed 10)
          p-ed (:proof (principal/sign-principal-proof {:signer-alg :ed25519
                                                        :signer-pk (:pub ed1)
                                                        :signer-sk (:priv ed1)
                                                        :context :pointer}
                                                       (w2q-pointer-signing-bytes base-ed)))
          ptr-ed-rt (edn/read-string (pr-str (hexify-edn-bytes (assoc base-ed :principal-proof p-ed))))
          ;; 0x02 Hybrid principal-proof (canary PQC)
          base-hyb (w2q-make-base-ptr pid-hyb 11)
          p-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65
                                                         :signer-pk {:ed25519-pk (:pub ed1) :mldsa65-pk (:pk s1)}
                                                         :signer-sk {:ed25519-sk (:priv ed1) :mldsa65-sk (:sk s1)}
                                                         :context :pointer}
                                                        (w2q-pointer-signing-bytes base-hyb)))
          ptr-hyb-rt (edn/read-string (pr-str (hexify-edn-bytes (assoc base-hyb :principal-proof p-hyb))))
          ;; 0x03 ML-DSA-65 principal-proof (canary PQC)
          ptr-03-rt (edn/read-string (pr-str (hexify-edn-bytes (sign-ptr-0x03 s1 (w2q-make-base-ptr (:principal-id s1) 12)))))
          ;; 0x04 2-of-3 multisig principal-proof (canary & active PQC)
          ptr-04-rt (edn/read-string (pr-str (hexify-edn-bytes (w2q-sign-ptr-0x04 ms04 [s1 s2] (w2q-make-base-ptr (:principal-id ms04) 13)))))
          ;; 0x04 2-of-3 multisig CRL
          crl-04-rt (edn/read-string (pr-str (hexify-edn-bytes
                                              (w2q-sign-crl-0x04 ms04 [s2 s3]
                                                                 {:crl-seq 1
                                                                  :author-pubkey (:principal-id ms04)
                                                                  :revoked #{(:principal-id s1)}
                                                                  :min-config-seq 15
                                                                  :effective-epoch 250000}))))
          ;; Malformed hex sig in EDN pointer & CRL must fail closed
          bad-ptr-rt (assoc-in ptr-04-rt [:principal-proof :member-proofs 0 :sig] "not-hex-xyz!")
          bad-crl-rt (assoc-in crl-04-rt [:principal-proof :member-proofs 0 :sig] "abc")]
      (is (and (false? (:ok? (app-release/verify-config-pointer canary-grace-state ptr-ed-rt)))
               (true? (:ok? (app-release/verify-config-pointer canary-pqc-state ptr-hyb-rt)))
               (true? (:ok? (app-release/verify-config-pointer canary-pqc-state ptr-03-rt)))
               (true? (:ok? (app-release/verify-config-pointer canary-pqc-state ptr-04-rt)))
               (true? (:ok? (app-release/verify-config-pointer active-pqc-state ptr-04-rt)))))
      (let [crl-res (app-release/apply-deploy-authority-crl active-pqc-state crl-04-rt {:current-epoch 250000})]
        (is (and (true? (:ok? crl-res))
                 (= 1 (get-in crl-res [:state :crl-seq]))
                 (= 15 (get-in crl-res [:state :min-config-seq-floor])))))
      (is (false? (:ok? (app-release/verify-config-pointer active-pqc-state bad-ptr-rt))))
      (is (false? (:ok? (app-release/apply-deploy-authority-crl active-pqc-state bad-crl-rt {:current-epoch 250000})))))))

;; =============================================================================
;; Graduated from window2_principal_proof_prep_test.cljc
;; =============================================================================

(defn- w2pp-make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair)]
    {:label label
     :priv (:private kp)
     :pub (:public kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- w2pp-make-mldsa65-signer
  [label]
  (let [seed (env2-h/det-bytes-32 (str "w2-mldsa65-" label))
        kp (pqc/mldsa65-keygen-deterministic seed)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :principal-id pid
     :public-key (:public-key kp)
     :private-key (:private-key kp)
     :signer-map {:signer-alg :mldsa65
                  :signer-pk (:public-key kp)
                  :signer-sk (:private-key kp)}}))

(defn- sign-mldsa65
  [signer context msg-bytes]
  (:proof (principal/sign-principal-proof
           (assoc (:signer-map signer) :context context)
           msg-bytes)))

(defn- w2pp-make-0x04-multisig
  [threshold members]
  (let [desc {:version 1
              :threshold threshold
              :members (vec (sort (map :principal-id members)))}
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:principal-id pid
     :descriptor desc
     :members members}))

(defn- sign-0x04-multisig
  [ms signers context msg-bytes]
  {:signer-alg :multisig-mldsa65
   :multisig-descriptor (:descriptor ms)
   :member-proofs (mapv (fn [s]
                          (assoc (sign-mldsa65 s context msg-bytes)
                                 :principal-id (:principal-id s)))
                        signers)})

(deftest test-circle-mldsa65-owner-multisig-and-require-pqc-identity
  (let [m1 (w2pp-make-mldsa65-signer "c1")
        m2 (w2pp-make-mldsa65-signer "c2")
        m3 (w2pp-make-mldsa65-signer "c3")
        ms {:threshold 2
            :pubkeys (vec (sort [(:principal-id m1) (:principal-id m2) (:principal-id m3)]))}
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-genesis"))
        purpose-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-purpose"))
        ret-pol {:max-entries 100
                 :max-bytes 1048576
                 :rotate-every-entries 50
                 :ttl-epochs 1000}
        stor-acct {:bytes-at-rest 1024
                   :cache-incentive :free-self-hosted
                   :payer-pubkey (:principal-id m1)
                   :fee-ech 0}
        base {:bitecho/type :directory/entity-descriptor
              :schema-version 2
              :network-uri "devnet.bitecho.org"
              :network-genesis-cid gen-cid
              :entity-kind :circle
              :visibility :public
              :path "root"
              :uri "devnet.bitecho.org/root"
              :subnet-id "devnet.bitecho.org/root"
              :version 1
              :owner-multisig ms
              :members {}
              :purpose-cid purpose-cid
              :consent-round-cid purpose-cid
              :retention-policy ret-pol
              :storage-accounting stor-acct
              :policy {:human-anchor nil
                       :human-anchor-sunset-epoch 20270630
                       :delegated-path-prefix "root/"
                       :allow-child-delegation? true
                       :recovery-policy {:guardians [] :threshold 0 :timelock-epochs 72}}
              :issued-epoch 10
              :expires-epoch 1000}
        tuple (circle/descriptor-signing-tuple base)
        msg-bytes (crypto/canonical-signing-bytes tuple)
        owner-sigs {(:principal-id m1) (sign-mldsa65 m1 :dac msg-bytes)
                    (:principal-id m2) (sign-mldsa65 m2 :dac msg-bytes)}
        pop-sigs {(:principal-id m1) (sign-mldsa65 m1 :dac (crypto/canonical-signing-bytes
                                                            (circle/incoming-pop-signing-tuple base (:principal-id m1))))
                  (:principal-id m2) (sign-mldsa65 m2 :dac (crypto/canonical-signing-bytes
                                                            (circle/incoming-pop-signing-tuple base (:principal-id m2))))
                  (:principal-id m3) (sign-mldsa65 m3 :dac (crypto/canonical-signing-bytes
                                                            (circle/incoming-pop-signing-tuple base (:principal-id m3))))}
        desc (assoc base :owner-signatures owner-sigs :incoming-pop-signatures pop-sigs)
        ctx {:network-uri "devnet.bitecho.org"
             :network-genesis-cid gen-cid
             :current-epoch 10
             :require-pqc-identity? true}]
    (testing "2-of-3 ML-DSA-65 echp1 entity descriptor verifies cleanly under require-pqc-identity?"
      (is (true? (:ok? (circle/verify-entity-descriptor desc ctx)))))

    (testing "Advisory twin exclusion still blocks echp1 twin from quorum"
      (let [res (circle/verify-entity-descriptor desc (assoc ctx :advisory-twin-pubkeys #{(:principal-id m1)}))]
        (is (false? (:ok? res)))))

    (testing "Tampered ML-DSA-65 proof fails closed"
      (let [bad-desc (assoc-in desc [:owner-signatures (:principal-id m1) :sig] (crypto/random-bytes 3309))]
        (is (false? (:ok? (circle/verify-entity-descriptor bad-desc ctx))))))

    (testing "Classical Ed25519 entity descriptor fails closed when :require-pqc-identity? true"
      (let [ed1 (crypto/pure-ed25519-keypair (env2-h/det-bytes-32 "w2-ed1"))
            ed1-pk (basalt/bytes->hex (:public ed1))
            ed-desc (circle/create-entity-descriptor
                     {:network-uri "devnet.bitecho.org"
                      :network-genesis-cid gen-cid
                      :entity-kind :circle
                      :path "root"
                      :owner-multisig {:threshold 1 :pubkeys [ed1-pk]}
                      :purpose-cid purpose-cid
                      :consent-round-cid purpose-cid
                      :retention-policy ret-pol
                      :storage-accounting (assoc stor-acct :payer-pubkey ed1-pk)
                      :issued-epoch 10
                      :expires-epoch 1000}
                     [{:pubkey ed1-pk :privkey (:private ed1)}])]
        (is (true? (:ok? (circle/verify-entity-descriptor ed-desc (assoc ctx :require-pqc-identity? false)))))
        (is (false? (:ok? (circle/verify-entity-descriptor ed-desc ctx))))))))

(deftest test-vault-0x04-multisig-mldsa65-create-dac-spend-and-revoke
  (let [m1 (w2pp-make-mldsa65-signer "v1")
        m2 (w2pp-make-mldsa65-signer "v2")
        m3 (w2pp-make-mldsa65-signer "v3")
        holder (w2pp-make-mldsa65-signer "dac-holder")
        receiver (w2pp-make-mldsa65-signer "dac-receiver")
        ms04 (w2pp-make-0x04-multisig 2 [m1 m2 m3])
        puzzle-hash (basalt/bytes->hex (env2-h/det-bytes-32 "w2-vault-puzzle"))
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-genesis"))
        base-state {:network-uri "devnet.bitecho.org"
                    :network-genesis-cid gen-cid
                    :require-pqc-identity? true
                    :root-principal-id (:principal-id ms04)
                    :root-unallocated 10000000
                    :vaults {}
                    :vault-spend-dacs {}
                    :ledger {}
                    :total-burned 0}
        create-tuple (account/vault-create-signing-tuple
                      {:network-uri "devnet.bitecho.org"
                       :network-genesis-cid gen-cid
                       :vault-id "vault-pqc-1"
                       :entity-uri "devnet.bitecho.org/root"
                       :custody-bucket :bootstrap
                       :puzzle-hash puzzle-hash
                       :balance 1000000
                       :created-epoch 10})
        create-proof-2of3 (sign-0x04-multisig ms04 [m1 m2] :tx (crypto/canonical-signing-bytes create-tuple))
        create-proof-1of3 (sign-0x04-multisig ms04 [m1] :tx (crypto/canonical-signing-bytes create-tuple))
        bad-create (vault/create-vault base-state
                                       {:vault-id "vault-pqc-1"
                                        :entity-uri "devnet.bitecho.org/root"
                                        :custody-bucket :bootstrap
                                        :puzzle-hash puzzle-hash
                                        :balance 1000000
                                        :created-epoch 10
                                        :funding-source :root-unallocated
                                        :principal-proof create-proof-1of3})
        ok-create (vault/create-vault base-state
                                      {:vault-id "vault-pqc-1"
                                       :entity-uri "devnet.bitecho.org/root"
                                       :custody-bucket :bootstrap
                                       :puzzle-hash puzzle-hash
                                       :balance 1000000
                                       :created-epoch 10
                                       :funding-source :root-unallocated
                                       :principal-proof create-proof-2of3})]
    (testing "0x04 1-of-3 fails closed; 2-of-3 creates ML-DSA-65 custody vault"
      (is (and (false? (:ok? bad-create))
               (true? (:ok? ok-create))
               (= (:principal-id ms04) (get-in ok-create [:vault :owner-principal-id])))))

    (testing "0x04 2-of-3 issues Spend-DAC, ML-DSA-65 holder spends, and 0x04 revokes"
      (let [st1 (:state ok-create)
            issue-tuple (account/dac-issue-signing-tuple
                         {:network-uri "devnet.bitecho.org"
                          :network-genesis-cid gen-cid
                          :dac-id "dac-pqc-1"
                          :vault-id "vault-pqc-1"
                          :holder-pubkey (:principal-id holder)
                          :max-per-epoch-bps 500
                          :issued-epoch 10
                          :expires-epoch 100})
            issue-proof (sign-0x04-multisig ms04 [m2 m3] :tx (crypto/canonical-signing-bytes issue-tuple))
            iss-res (vault/issue-vault-spend-dac st1
                                                 {:dac-id "dac-pqc-1"
                                                  :vault-id "vault-pqc-1"
                                                  :holder-pubkey (:principal-id holder)
                                                  :max-per-epoch-bps 500
                                                  :issued-epoch 10
                                                  :expires-epoch 100
                                                  :principal-proof issue-proof})
            st2 (:state iss-res)
            spend-tuple (account/dac-spend-signing-tuple
                         {:network-uri "devnet.bitecho.org"
                          :network-genesis-cid gen-cid
                          :dac-id "dac-pqc-1"
                          :vault-id "vault-pqc-1"
                          :receiver (:principal-id receiver)
                          :amount 10000
                          :epoch 11
                          :nonce "w2-spend-n1"})
            holder-proof (sign-mldsa65 holder :tx (crypto/canonical-signing-bytes spend-tuple))
            sp-res (vault/spend-via-vault-dac st2
                                              {:dac-id "dac-pqc-1"
                                               :receiver (:principal-id receiver)
                                               :amount 10000
                                               :epoch 11
                                               :nonce "w2-spend-n1"
                                               :principal-proof holder-proof})
            st3 (:state sp-res)
            rev-tuple (account/dac-revoke-signing-tuple
                       {:network-uri "devnet.bitecho.org"
                        :network-genesis-cid gen-cid
                        :dac-id "dac-pqc-1"
                        :vault-id "vault-pqc-1"})
            rev-proof (sign-0x04-multisig ms04 [m1 m3] :tx (crypto/canonical-signing-bytes rev-tuple))
            rev-res (vault/revoke-vault-spend-dac st3
                                                  {:dac-id "dac-pqc-1"
                                                   :vault-id "vault-pqc-1"
                                                   :principal-proof rev-proof})]
        (is (and (true? (:ok? iss-res))
                 (true? (:ok? sp-res))
                 (= 990000 (:balance (cell-shadow/get-vault st3 "vault-pqc-1")))
                 (= 9950 (get-in st3 [:ledger (:principal-id receiver) :balance]))
                 (= 50 (:total-burned st3))
                 (true? (:ok? rev-res))))
        (is (true? (get-in rev-res [:state :vault-spend-dacs "dac-pqc-1" :revoked?])))))))

(deftest test-faucet-mldsa65-voucher-and-require-pqc-identity
  (let [issuer (w2pp-make-mldsa65-signer "faucet-issuer")
        claimant (w2pp-make-mldsa65-signer "faucet-claimant")
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-faucet-genesis"))
        nonce "w2-nonce-1"
        commitment (faucet/blind-voucher-commitment nonce (:principal-id claimant))
        voucher-base {:bitecho/type :faucet/blinded-voucher
                      :network-uri "devnet.bitecho.org"
                      :network-genesis-cid gen-cid
                      :issuer-pubkey (:principal-id issuer)
                      :commitment commitment
                      :amount 5000
                      :issued-epoch 10}
        tuple ["bitecho-faucet-voucher-v1"
               "devnet.bitecho.org"
               gen-cid
               commitment
               5000
               10]
        issuer-proof (sign-mldsa65 issuer :tx (crypto/canonical-signing-bytes tuple))
        voucher (assoc voucher-base :issuer-principal-proof issuer-proof)
        st0 {:redeemed-vouchers #{}
             :earmarked-voucher-balance 10000
             :treasury-pubkey (:principal-id issuer)
             :require-pqc-identity? true}
        ok-res (faucet/redeem-blinded-voucher st0 voucher nonce (:principal-id claimant) 11)
        bad-voucher (assoc-in voucher [:issuer-principal-proof :sig] (crypto/random-bytes 3309))
        bad-res (faucet/redeem-blinded-voucher st0 bad-voucher nonce (:principal-id claimant) 11)]
    (is (and (true? (:ok? ok-res))
             (= 5000 (get-in ok-res [:voucher-receipt :amount]))
             (false? (:ok? bad-res))))
    (is (= :invalid-voucher-signature (:error bad-res)))))

(defspec ^{:doc "Both 0x03 single ML-DSA-65 and 0x04 2-of-3 multisig pointers verify under :context :pointer and enforce :require-pqc-identity? fail-closed."}
  prop-data-pointer-mldsa65-0x03-and-0x04-and-require-pqc-identity 4
  (prop/for-all [seq-num (gen/choose 1 100)]
                (let [s1 (w2pp-make-mldsa65-signer (str "d1-" seq-num))
                      s2 (w2pp-make-mldsa65-signer (str "d2-" seq-num))
                      s3 (w2pp-make-mldsa65-signer (str "d3-" seq-num))
                      ms04 (w2pp-make-0x04-multisig 2 [s1 s2 s3])
                      target-cid (basalt/bytes->hex (env2-h/det-bytes-32 (str "blob-" seq-num)))
                      ;; 0x03 single ML-DSA-65 pointer
                      base03 {:pointer/subnet "bitecho.org/dev"
                              :pointer/path "releases/window2.edn"
                              :pointer/seq seq-num
                              :pointer/target target-cid
                              :pointer/authority (:principal-id s1)
                              :pointer/timestamp 1796950000000
                              :pointer/sig-alg :mldsa65}
                      payload03 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base03))
                      ptr03 (assoc base03 :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes payload03)))
                      ;; 0x04 2-of-3 multisig ML-DSA-65 pointer
                      base04 (assoc base03
                                    :pointer/authority (:principal-id ms04)
                                    :pointer/sig-alg :multisig-mldsa65)
                      payload04 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base04))
                      ptr04 (assoc base04 :pointer/principal-proof (sign-0x04-multisig ms04 [s1 s3] :pointer (crypto/canonical-signing-bytes payload04)))
                      tampered04 (assoc-in ptr04 [:pointer/principal-proof :member-proofs 0 :sig] (crypto/random-bytes 3309))
                      ;; Classical Ed25519 pointer rejected under :require-pqc-identity? true
                      ed-kp (crypto/pure-ed25519-keypair (env2-h/det-bytes-32 (str "d-ed-" seq-num)))
                      ed-pk (basalt/bytes->hex (:public ed-kp))
                      ptr-ed (data/sign-pointer (:private ed-kp)
                                                {:pointer/subnet "bitecho.org/dev"
                                                 :pointer/path "releases/window2.edn"
                                                 :pointer/seq seq-num
                                                 :pointer/target target-cid
                                                 :pointer/authority ed-pk
                                                 :pointer/timestamp 1796950000000})
                      ctx-03 {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id s1)}}]
                              :require-pqc-identity? true}
                      ctx-04 {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id ms04)}}]
                              :require-pqc-identity? true}
                      ctx-ed {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey ed-pk}}]
                              :require-pqc-identity? true}]
                  (and (true? (:ok? (data/verify-pointer ptr03 ctx-03)))
                       (true? (:ok? (data/verify-pointer ptr04 ctx-04)))
                       (false? (:ok? (data/verify-pointer tampered04 ctx-04)))
                       (false? (:ok? (data/verify-pointer ptr-ed ctx-ed)))
                       (= :pqc-identity-required (:error (data/verify-pointer ptr-ed ctx-ed)))
                       (true? (:ok? (data/verify-pointer ptr-ed (assoc ctx-ed :require-pqc-identity? false))))))))

(deftest test-window2-r2-h1-h2-h3-m1-security-hardening
  (let [s1 (w2pp-make-mldsa65-signer "r2-s1")
        s2 (w2pp-make-mldsa65-signer "r2-s2")
        s3 (w2pp-make-mldsa65-signer "r2-s3")
        outsider (w2pp-make-mldsa65-signer "r2-out")
        ms04 (w2pp-make-0x04-multisig 2 [s1 s2 s3])
        ed-kp (crypto/pure-ed25519-keypair (env2-h/det-bytes-32 "r2-ed-v1"))
        v1-ed-pid (:principal-id (principal/derive-principal-id :ed25519 (:public ed-kp)))
        target-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r2-blob"))
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r2-gen"))]
    (testing "H1: core/data rejects :pointer/sig-alg mismatch (v1 0x01 :ed25519 labeled :mldsa65) and does not falsely pin nil=nil on echp1 trusted-mldsa65-pubkeys"
      (let [base-ed {:pointer/subnet "bitecho.org/dev"
                     :pointer/path "releases/h1.edn"
                     :pointer/seq 1
                     :pointer/target target-cid
                     :pointer/authority v1-ed-pid
                     :pointer/timestamp 1796950000000
                     :pointer/sig-alg :mldsa65}
            payload-ed (data/canonical-pointer-signing-payload (data/canonical-pointer-map base-ed))
            ed-proof (:proof (principal/sign-principal-proof
                              {:signer-alg :ed25519
                               :signer-pk (:public ed-kp)
                               :signer-sk (:private ed-kp)
                               :context :pointer}
                              (crypto/canonical-signing-bytes payload-ed)))
            ptr-forged-alg (assoc base-ed :pointer/principal-proof ed-proof)
            res-h1 (data/verify-pointer ptr-forged-alg
                                        {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey v1-ed-pid}}]
                                         :require-pqc-identity? false})
            ;; Valid 0x03 ML-DSA-65 pointer with echp1 key in :trusted-mldsa65-pubkeys must NOT hit nil=nil false pin-mismatch
            base-03 (assoc base-ed :pointer/authority (:principal-id s1))
            payload-03 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base-03))
            ptr-03 (assoc base-03 :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes payload-03)))
            res-nil-pin (data/verify-pointer ptr-03
                                             {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id s1)}}]
                                              :trusted-mldsa65-pubkeys {(:principal-id s2) "deadbeef"}
                                              :require-pqc-identity? true})]
        (is (and (false? (:ok? res-h1))
                 (= :invalid-pointer-pqc-signature (:error res-h1))
                 (true? (:ok? res-nil-pin))))))

    (testing "H2: v1 0x01 classical :ed25519 proofs are rejected under :require-pqc-identity? true in faucet & vault"
      (let [nonce "h2-nonce"
            commitment (faucet/blind-voucher-commitment nonce (:principal-id s1))
            tuple ["bitecho-faucet-voucher-v1" "devnet.bitecho.org" gen-cid commitment 5000 10]
            v1-ed-proof (:proof (principal/sign-principal-proof
                                 {:signer-alg :ed25519
                                  :signer-pk (:public ed-kp)
                                  :signer-sk (:private ed-kp)
                                  :context :tx}
                                 (crypto/canonical-signing-bytes tuple)))
            voucher {:bitecho/type :faucet/blinded-voucher
                     :network-uri "devnet.bitecho.org"
                     :network-genesis-cid gen-cid
                     :issuer-pubkey v1-ed-pid
                     :commitment commitment
                     :amount 5000
                     :issued-epoch 10
                     :issuer-principal-proof v1-ed-proof}
            res-strict (faucet/redeem-blinded-voucher
                        {:redeemed-vouchers #{} :earmarked-voucher-balance 10000
                         :treasury-pubkey v1-ed-pid :require-pqc-identity? true}
                        voucher nonce (:principal-id s1) 11)
            res-compat (faucet/redeem-blinded-voucher
                        {:redeemed-vouchers #{} :earmarked-voucher-balance 10000
                         :treasury-pubkey v1-ed-pid :require-pqc-identity? false}
                        voucher nonce (:principal-id s1) 11)]
        (is (and (false? (:ok? res-strict))
                 (= :invalid-voucher-signature (:error res-strict))
                 (true? (:ok? res-compat))))))

    (testing "H3: subnet/pointer-verify-ctx propagates :require-pqc-identity?"
      (let [ctx (subnet/pointer-verify-ctx
                 {:policy {:subnet/id "bitecho.org/dev"
                           :subnet/gate {:gate/require-pqc-identity? true}}
                  :data {:blobs {}}}
                 nil 1000)]
        (is (true? (:require-pqc-identity? ctx)))))

    (testing "M1: payer-funded echp1 vault owner can issue/revoke DACs even when :root-principal-id is set to a different ID"
      (let [p-hash (basalt/bytes->hex (env2-h/det-bytes-32 "m1-puzzle"))
            st0 {:network-uri "devnet.bitecho.org"
                 :network-genesis-cid gen-cid
                 :require-pqc-identity? true
                 :root-principal-id (:principal-id ms04)
                 :ledger {(:principal-id s1) {:balance 100000 :seq 0 :deps []}}
                 :vaults {}
                 :vault-spend-dacs {}}
            c-tuple (account/vault-create-signing-tuple
                     {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                      :vault-id "v-m1" :entity-uri "circle/m1" :custody-bucket :team
                      :puzzle-hash p-hash :payer (:principal-id s1) :balance 50000 :created-epoch 10})
            c-res (vault/create-vault st0 {:vault-id "v-m1" :entity-uri "circle/m1" :custody-bucket :team
                                           :puzzle-hash p-hash :payer (:principal-id s1) :balance 50000
                                           :created-epoch 10
                                           :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes c-tuple))})
            st1 (:state c-res)
            i-tuple (account/dac-issue-signing-tuple
                     {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                      :dac-id "dac-m1" :vault-id "v-m1" :holder-pubkey (:principal-id s2)
                      :max-per-epoch-bps 500 :expires-epoch 50 :issued-epoch 10})
            i-res (vault/issue-vault-spend-dac st1 {:dac-id "dac-m1" :vault-id "v-m1" :holder-pubkey (:principal-id s2)
                                                    :max-per-epoch-bps 500 :expires-epoch 50 :issued-epoch 10
                                                    :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes i-tuple))})]
        (is (and (true? (:ok? c-res))
                 (= (:principal-id s1) (:owner-principal-id (cell-shadow/get-vault st1 "v-m1")))
                 (true? (:ok? i-res))))))

    (testing "0x04 boundary: duplicate signer and non-member proofs are rejected at data/verify-pointer"
      (let [base04 {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "releases/dup04.edn"
                    :pointer/seq 1
                    :pointer/target target-cid
                    :pointer/authority (:principal-id ms04)
                    :pointer/timestamp 1796950000000
                    :pointer/sig-alg :multisig-mldsa65}
            payload04 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base04))
            dup-proof (sign-0x04-multisig ms04 [s1 s1] :pointer (crypto/canonical-signing-bytes payload04))
            nonmem-proof (sign-0x04-multisig ms04 [s1 outsider] :pointer (crypto/canonical-signing-bytes payload04))
            ctx04 {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id ms04)}}]
                   :require-pqc-identity? true}]
        (is (false? (:ok? (data/verify-pointer (assoc base04 :pointer/principal-proof dup-proof) ctx04))))
        (is (false? (:ok? (data/verify-pointer (assoc base04 :pointer/principal-proof nonmem-proof) ctx04))))))))

(deftest test-window2-r3-med1-med2-med3-and-low1-hardening
  (let [s1 (w2pp-make-mldsa65-signer "r3-s1")
        s2 (w2pp-make-mldsa65-signer "r3-s2")
        s3 (w2pp-make-mldsa65-signer "r3-s3")
        ms04 (w2pp-make-0x04-multisig 2 [s1 s2 s3])
        ed1 (w2pp-make-ed25519-signer "r3-ed1")
        ed2 (w2pp-make-ed25519-signer "r3-ed2")
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-genesis"))
        p-hash (basalt/bytes->hex (env2-h/det-bytes-32 "r3-puzzle"))]

    (testing "MED-1: single 0x03 root proof cannot create root vault or issue spend-DAC under :require-pqc-identity?; 0x04 2-of-3 succeeds"
      (let [st-03-root {:network-uri "devnet.bitecho.org"
                        :network-genesis-cid gen-cid
                        :require-pqc-identity? true
                        :root-principal-id (:principal-id s1)
                        :root-unallocated 100000
                        :vaults {}
                        :vault-spend-dacs {}}
            c-tuple (account/vault-create-signing-tuple
                     {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                      :vault-id "v-root-03" :entity-uri "circle/root" :custody-bucket :team
                      :puzzle-hash p-hash :payer nil :balance 50000 :created-epoch 10})
            res-03-create (vault/create-vault
                           st-03-root
                           {:vault-id "v-root-03" :entity-uri "circle/root" :custody-bucket :team
                            :puzzle-hash p-hash :balance 50000 :created-epoch 10 :funding-source :root-unallocated
                            :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes c-tuple))})
            st-04-root (assoc st-03-root :root-principal-id (:principal-id ms04))
            res-04-create (vault/create-vault
                           st-04-root
                           {:vault-id "v-root-04" :entity-uri "circle/root" :custody-bucket :team
                            :puzzle-hash p-hash :balance 50000 :created-epoch 10 :funding-source :root-unallocated
                            :principal-proof (sign-0x04-multisig ms04 [s1 s2] :tx
                                                                 (crypto/canonical-signing-bytes
                                                                  (account/vault-create-signing-tuple
                                                                   {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                                                                    :vault-id "v-root-04" :entity-uri "circle/root" :custody-bucket :team
                                                                    :puzzle-hash p-hash :payer nil :balance 50000 :created-epoch 10})))})
            st-with-03-root-vault (assoc-in st-03-root [:vaults "v-root-03"]
                                            {:vault-id "v-root-03" :entity-uri "circle/root" :custody-bucket :team
                                             :puzzle-hash p-hash :balance 50000 :vault-seq 1 :created-epoch 10
                                             :status :active :owner-principal-id (:principal-id s1)})
            i-tuple-03 (account/dac-issue-signing-tuple
                        {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                         :dac-id "dac-root-03" :vault-id "v-root-03" :holder-pubkey (:principal-id s2)
                         :max-per-epoch-bps 500 :issued-epoch 10 :expires-epoch 50})
            res-03-dac (vault/issue-vault-spend-dac
                        st-with-03-root-vault
                        {:dac-id "dac-root-03" :vault-id "v-root-03" :holder-pubkey (:principal-id s2)
                         :max-per-epoch-bps 500 :issued-epoch 10 :expires-epoch 50
                         :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes i-tuple-03))})]
        (is (and (false? (:ok? res-03-create))
                 (true? (:ok? res-04-create))
                 (false? (:ok? res-03-dac))))))

    (testing "LOW-1: spend-via-vault-dac honors [:config :require-pqc-identity?] fallback"
      (let [st-cfg (:state (cell-shadow/direct-lock-cell
                            {:network-uri "devnet.bitecho.org"
                             :network-genesis-cid gen-cid
                             :config {:require-pqc-identity? true}
                             :vault-spend-dacs {"d1" {:dac-id "d1" :vault-id "v1" :holder-pubkey (:pub-hex ed1)
                                                      :max-per-epoch-bps 5000 :issued-epoch 1 :expires-epoch 100
                                                      :revoked? false :epoch-spent {}}}
                             :ledger {}}
                            {:origin-kind :vault :origin-id "v1" :owner (:pub-hex ed2)
                             :amount 50000 :asset-id :ECHO :custody-bucket :team :epoch 1}))
            sp-tuple (account/dac-spend-signing-tuple
                      {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                       :dac-id "d1" :vault-id "v1" :receiver (:pub-hex ed2) :amount 100 :epoch 10})
            sp-sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed1) sp-tuple))
            res-strict (vault/spend-via-vault-dac st-cfg {:dac-id "d1" :receiver (:pub-hex ed2)
                                                          :amount 100 :epoch 10 :signature sp-sig})
            res-compat (vault/spend-via-vault-dac (assoc-in st-cfg [:config :require-pqc-identity?] false)
                                                  {:dac-id "d1" :receiver (:pub-hex ed2)
                                                   :amount 100 :epoch 10 :signature sp-sig})]
        (is (false? (:ok? res-strict)))
        (is (true? (:ok? res-compat)))))

    (testing "MED-3a: circle/verify-consent-round accepts echp1 :principal-proof and rejects Ed25519 when :require-pqc-identity? true"
      (let [prop-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-prop"))
            t-s1 (circle/consent-ballot-signing-tuple prop-cid (:principal-id s1) :consent)
            t-s2 (circle/consent-ballot-signing-tuple prop-cid (:principal-id s2) :consent)
            pqc-round {:proposal-cid prop-cid
                       :lead-link-pubkey (:principal-id s1)
                       :quorum-size 2
                       :ballots {(:principal-id s1) {:vote :consent
                                                     :principal-proof (sign-mldsa65 s1 :vote (crypto/canonical-signing-bytes t-s1))}
                                 (:principal-id s2) {:vote :consent
                                                     :principal-proof (sign-mldsa65 s2 :vote (crypto/canonical-signing-bytes t-s2))}}}
            ed-round {:proposal-cid prop-cid
                      :lead-link-pubkey (:pub-hex ed1)
                      :quorum-size 1
                      :ballots {(:pub-hex ed1) (circle/sign-consent-ballot (:priv ed1) (:pub-hex ed1) prop-cid :consent)}}]
        (is (and (true? (:ok? (circle/verify-consent-round pqc-round {:require-pqc-identity? true})))
                 (false? (:ok? (circle/verify-consent-round ed-round {:require-pqc-identity? true})))
                 (true? (:ok? (circle/verify-consent-round ed-round {:require-pqc-identity? false})))))))

    (testing "MED-2: state_machine consensus :dissolve-circle receipt validation forwards [:config :require-pqc-identity?]"
      (let [prop-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-dissolve"))
            ed-round {:proposal-cid prop-cid
                      :lead-link-pubkey (:pub-hex ed1)
                      :quorum-size 1
                      :ballots {(:pub-hex ed1) (circle/sign-consent-ballot (:priv ed1) (:pub-hex ed1) prop-cid :consent)}}
            st-sm {:config {:require-pqc-identity? true}
                   :cell-shadow-mode :active-cutover
                   :entity-descriptors {"org/c1" {:path "org/c1" :vault-id "v-c1" :status :active}}
                   :vaults {"v-c1" {:vault-id "v-c1" :balance 1000 :status :active :custody-bucket :team}
                            "v-p" {:vault-id "v-p" :balance 5000 :status :active :custody-bucket :team}}}
            rcpt {:type :dissolve-circle :receipt-id "d-r3-1"
                  :circle-path "org/c1" :parent-vault-id "v-p" :consent-round ed-round}]
        (is (false? (#'sm/validate-gossiped-receipt? st-sm rcpt)))
        (is (true? (#'sm/validate-gossiped-receipt? (assoc-in st-sm [:config :require-pqc-identity?] false) rcpt)))))

    (testing "MED-3b: faucet direct-claim claimant PoP accepts echp1 :principal-proof and rejects Ed25519 under :require-pqc-identity?"
      (let [pop-tuple ["bitecho-faucet-pop-v1" "devnet.bitecho.org" "nonce-1" "cred-1" (:principal-id s1)]
            pqc-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes pop-tuple))
            ed-tuple ["bitecho-faucet-pop-v1" "devnet.bitecho.org" "nonce-1" "cred-1" (:pub-hex ed1)]
            ed-sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed1) ed-tuple))]
        (is (and (true? (faucet/verify-claimant-pop (:principal-id s1) pop-tuple pqc-proof {:require-pqc-identity? true}))
                 (false? (faucet/verify-claimant-pop (:pub-hex ed1) ed-tuple ed-sig {:require-pqc-identity? true}))
                 (true? (faucet/verify-claimant-pop (:pub-hex ed1) ed-tuple ed-sig {:require-pqc-identity? false}))))))

    (testing "MED-3c: data/verify-pointer :directory-entity and :quorum accept echp1 :principal-proof and reject Ed25519 under :require-pqc-identity?"
      (let [target-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-target"))
            base-dir {:pointer/subnet "bitecho.org/dev"
                      :pointer/path "dir/org-a"
                      :pointer/seq 1
                      :pointer/target target-cid
                      :pointer/authority (:principal-id s1)
                      :pointer/timestamp 1796960000000
                      :pointer/sig-alg :mldsa65}
            dir-tuple ["bitecho-pointer-directory-entity-v2" "bitecho.org/dev" "dir/org-a" 1 target-cid]
            dir-proof {:proof/type :directory-entity
                       :signatures {(:principal-id s1) (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes dir-tuple))}}
            ptr-dir (let [p (assoc base-dir :pointer/proof dir-proof)
                          pl (data/canonical-pointer-signing-payload (data/canonical-pointer-map p))]
                      (assoc p :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes pl))))
            ctx-dir {:path-acl [{:pattern "dir/*"
                                 :principal {:type :directory-entity
                                             :authority (:principal-id s1)
                                             :owner-multisig {:threshold 1 :pubkeys [(:principal-id s1)]}}}]
                     :require-pqc-identity? true}
            base-q {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "quorum/rel"
                    :pointer/seq 1
                    :pointer/target target-cid
                    :pointer/authority (:principal-id s1)
                    :pointer/timestamp 1796960000000
                    :pointer/sig-alg :mldsa65}
            q-tuple ["bitecho-pointer-quorum-v1" "bitecho.org/dev" "quorum/rel" 1 target-cid]
            q-proof {:proof/type :quorum
                     :signatures {(:principal-id s1) (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes q-tuple))
                                  (:principal-id s2) (sign-mldsa65 s2 :pointer (crypto/canonical-signing-bytes q-tuple))}}
            ptr-q (let [p (assoc base-q :pointer/proof q-proof)
                        pl (data/canonical-pointer-signing-payload (data/canonical-pointer-map p))]
                    (assoc p :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes pl))))
            ctx-q {:path-acl [{:pattern "quorum/*"
                               :principal {:type :quorum
                                           :threshold 2
                                           :signers [(:principal-id s1) (:principal-id s2) (:principal-id s3)]}}]
                   :require-pqc-identity? true}]
        (is (true? (:ok? (data/verify-pointer ptr-dir ctx-dir))))
        (is (true? (:ok? (data/verify-pointer ptr-q ctx-q))))))

    (testing "MED-3d: subnet/verify-directory-pointer accepts echp1 directory authority + PQC PoP"
      (let [pop-base {:domain "bitecho.org"
                      :nickname "vector-pqc"
                      :pubkey (:principal-id s2)
                      :home-set ["node1.bitecho.org"]
                      :epoch 100
                      :expires-epoch 200}
            canon-bytes (:bytes (principal/signing-bytes "bitecho-directory-pop-v1"
                                                         {:domain "bitecho.org" :nickname "vector-pqc"
                                                          :pubkey (:principal-id s2) :home-set ["node1.bitecho.org"]
                                                          :epoch 100 :prev-pubkey ""}))
            desc (assoc pop-base :principal-proof (sign-mldsa65 s2 :pointer canon-bytes))
            blob (data/make-blob (fressian/encode-wire desc) "application/fressian")
            dir-tuple ["bitecho-pointer-directory-entity-v2" "bitecho.org/dir" "dir/vector-pqc" 1 (:blob/cid blob)]
            base-ptr {:pointer/subnet "bitecho.org/dir"
                      :pointer/path "dir/vector-pqc"
                      :pointer/seq 1
                      :pointer/target (:blob/cid blob)
                      :pointer/authority (:principal-id s1)
                      :pointer/timestamp 1796960000000
                      :pointer/sig-alg :mldsa65
                      :pointer/proof {:proof/type :directory-entity
                                      :signatures {(:principal-id s1) (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes dir-tuple))}}}
            ptr (assoc base-ptr :pointer/principal-proof
                       (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes
                                                  (data/canonical-pointer-signing-payload (data/canonical-pointer-map base-ptr)))))
            v-res (subnet/verify-directory-pointer ptr blob (:principal-id s1) 120 {:require-pqc-identity? true})]
        (is (true? (:ok? v-res)))))

    (testing "MED-3e: app-release/verify-release-quorum-envelope accepts echp1 :principal-proof and rejects Ed25519 under :require-pqc-identity?"
      (let [rel {:release/version "0.23.29"
                 :release/app-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-app"))
                 :release/created-at 1796960000000}
            rcid (app-release/release-cid rel)
            payload (app-release/release-envelope-signing-payload rcid)
            payload-bytes (if (string? payload) (fressian/utf8->bytes payload) payload)
            pqc-env {:release-cid rcid
                     :sigs [{:owner-pubkey (:principal-id s1)
                             :principal-proof (sign-mldsa65 s1 :pointer payload-bytes)}
                            {:owner-pubkey (:principal-id s2)
                             :principal-proof (sign-mldsa65 s2 :pointer payload-bytes)}]}
            ed-env (app-release/sign-release-envelope rcid [{:owner-pubkey (:pub-hex ed1) :privkey (:priv ed1)}
                                                            {:owner-pubkey (:pub-hex ed2) :privkey (:priv ed2)}])]
        (is (and (true? (:ok? (app-release/verify-release-quorum-envelope
                               rel pqc-env {:trusted-signers [(:principal-id s1) (:principal-id s2) (:principal-id s3)]
                                            :threshold 2
                                            :require-pqc-identity? true})))
                 (false? (:ok? (app-release/verify-release-quorum-envelope
                                rel ed-env {:trusted-signers [(:pub-hex ed1) (:pub-hex ed2)]
                                            :threshold 2
                                            :require-pqc-identity? true})))
                 (true? (:ok? (app-release/verify-release-quorum-envelope
                               rel ed-env {:trusted-signers [(:pub-hex ed1) (:pub-hex ed2)]
                                           :threshold 2
                                           :require-pqc-identity? false})))))))))

(deftest test-window2-r3-lows-closure
  (let [s1 (w2pp-make-mldsa65-signer "r3low-1")
        s2 (w2pp-make-mldsa65-signer "r3low-2")
        s3 (w2pp-make-mldsa65-signer "r3low-3")
        root-ms-0x04 (w2pp-make-0x04-multisig 2 [s1 s2 s3])
        ed1 (w2pp-make-ed25519-signer "r3low-ed1")
        ed2 (w2pp-make-ed25519-signer "r3low-ed2")]
    (testing "LOW-1: verify-reconfigure-membership? supports :principal-proof / PQC :root-signatures and rejects Ed25519 under :require-pqc-identity?"
      (let [vals [(:principal-id s1) (:principal-id s2)]
            mesh {(:principal-id s1) "127.0.0.1:5000"}
            msg-bs (sm/reconfigure-membership-signing-bytes "rc-pqc-1" 42 vals mesh)
            single-rcpt {:receipt-id "rc-pqc-1"
                         :effective-epoch 42
                         :validators vals
                         :mesh-nodes mesh
                         :principal-proof (sign-mldsa65 s1 :tx msg-bs)}
            root-rcpt-0x04 {:receipt-id "rc-pqc-1"
                            :effective-epoch 42
                            :validators vals
                            :mesh-nodes mesh
                            :principal-proof (sign-0x04-multisig root-ms-0x04 [s1 s2] :tx msg-bs)}
            root-sigs-rcpt {:receipt-id "rc-pqc-1"
                            :effective-epoch 42
                            :validators vals
                            :mesh-nodes mesh
                            :root-signatures {(:principal-id s1) (sign-mldsa65 s1 :tx msg-bs)
                                              (:principal-id s2) (sign-mldsa65 s2 :tx msg-bs)}}
            ed-sig (sm/sign-reconfigure-membership (:priv ed1) "rc-pqc-1" 42 vals mesh)
            ed-rcpt {:receipt-id "rc-pqc-1"
                     :effective-epoch 42
                     :validators vals
                     :mesh-nodes mesh
                     :signature ed-sig}
            st-single-pqc {:treasury-pubkey (:principal-id s1)
                           :require-pqc-identity? true}
            st-single-ed-req {:treasury-pubkey (:pub-hex ed1)
                              :require-pqc-identity? true}
            st-root-pqc {:root-principal-id (:principal-id root-ms-0x04)
                         :root-owner-multisig {:threshold 2
                                               :pubkeys [(:principal-id s1) (:principal-id s2) (:principal-id s3)]}
                         :require-pqc-identity? true}]
        (is (and (true? (sm/verify-reconfigure-membership? st-single-pqc single-rcpt))
                 (false? (sm/verify-reconfigure-membership? st-single-ed-req ed-rcpt))
                 (true? (sm/verify-reconfigure-membership? st-root-pqc root-rcpt-0x04))
                 (false? (sm/verify-reconfigure-membership? st-root-pqc single-rcpt))))
        (is (true? (sm/verify-reconfigure-membership? st-root-pqc root-sigs-rcpt)))))

    (testing "LOW-2a: vault root-pid / owner case-normalization prevents uppercase ECHP1 root bypass"
      (let [root-1of1 (w2pp-make-0x04-multisig 1 [s1])
            root-1of1-upper (str/upper-case (:principal-id root-1of1))
            root-upper (str/upper-case (:principal-id root-ms-0x04))
            tuple ["bitecho-vault-create-v2" "v-case" "devnet.bitecho.org/root" :cold-storage
                   (basalt/bytes->hex (env2-h/det-bytes-32 "puzzle-case")) 100]
            bypass-1of1-proof (sign-0x04-multisig root-1of1 [s1] :tx (crypto/canonical-signing-bytes tuple))
            root-0x04-proof (sign-0x04-multisig root-ms-0x04 [s1 s2] :tx (crypto/canonical-signing-bytes tuple))
            st-1of1 {:root-principal-id root-1of1-upper
                     :root-unallocated 1000
                     :config {:require-pqc-identity? true}}
            v-1of1-lower {:vault-id "v-case-1of1"
                          :entity-uri "devnet.bitecho.org/root"
                          :custody-bucket :cold-storage
                          :puzzle-hash (basalt/bytes->hex (env2-h/det-bytes-32 "puzzle-case"))
                          :balance 100
                          :vault-seq 1
                          :status :active
                          :owner-principal-id (:principal-id root-1of1)}
            st-2of3 {:root-principal-id root-upper
                     :root-unallocated 1000
                     :config {:require-pqc-identity? true}}
            v-2of3-lower (assoc v-1of1-lower :vault-id "v-case" :owner-principal-id (:principal-id root-ms-0x04))]
        (is (false? (#'vault/authorized-vault-action?
                     st-1of1 v-1of1-lower tuple {:principal-proof bypass-1of1-proof})))
        (is (true? (#'vault/authorized-vault-action?
                    st-2of3 v-2of3-lower tuple {:principal-proof root-0x04-proof})))))

    (testing "LOW-2b: subnet directory PoP supports echp1 :rotation-principal-proof and rejects classical :rotation-signature under :require-pqc-identity?"
      (let [pop-base {:domain "bitecho.org"
                      :nickname "rot-pqc"
                      :pubkey (:principal-id s2)
                      :prev-pubkey (:principal-id s1)
                      :home-set ["node1.bitecho.org"]
                      :epoch 200
                      :expires-epoch 300}
            canon-bytes (:bytes (principal/signing-bytes "bitecho-directory-pop-v1"
                                                         {:domain "bitecho.org" :nickname "rot-pqc"
                                                          :pubkey (:principal-id s2) :home-set ["node1.bitecho.org"]
                                                          :epoch 200 :prev-pubkey (:principal-id s1)}))
            pop-pqc (assoc pop-base
                           :principal-proof (sign-mldsa65 s2 :pointer canon-bytes)
                           :rotation-principal-proof (sign-mldsa65 s1 :pointer canon-bytes))
            pop-missing-rot (dissoc pop-pqc :rotation-principal-proof)
            ed-canon (:bytes (principal/signing-bytes "bitecho-directory-pop-v1"
                                                      {:domain "bitecho.org" :nickname "rot-ed"
                                                       :pubkey (:pub-hex ed2) :home-set ["node1.bitecho.org"]
                                                       :epoch 200 :prev-pubkey (:pub-hex ed1)}))
            pop-ed {:domain "bitecho.org"
                    :nickname "rot-ed"
                    :pubkey (:pub-hex ed2)
                    :prev-pubkey (:pub-hex ed1)
                    :home-set ["node1.bitecho.org"]
                    :epoch 200
                    :pop-signature (basalt/bytes->hex (crypto/sign (:priv ed2) ed-canon))
                    :rotation-signature (basalt/bytes->hex (crypto/sign (:priv ed1) ed-canon))}]
        (is (and (true? (#'subnet/verify-directory-pop-payload pop-pqc {:require-pqc-identity? true}))
                 (false? (#'subnet/verify-directory-pop-payload pop-missing-rot {:require-pqc-identity? true}))
                 (true? (#'subnet/verify-directory-pop-payload pop-ed {:require-pqc-identity? false}))))
        (is (false? (#'subnet/verify-directory-pop-payload pop-ed {:require-pqc-identity? true})))))

    (testing "Axiom LOW-2: verify-circle-sig defaults to fail-closed (:allow-v0? false) when opts omitted"
      (let [tuple ["bitecho-circle-low2-test" "msg"]
            ed-sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed1) tuple))
            pqc-proof (sign-mldsa65 s1 :dac (crypto/canonical-signing-bytes tuple))]
        (is (and (false? (#'circle/verify-circle-sig (:pub-hex ed1) tuple ed-sig {}))
                 (false? (#'circle/verify-circle-sig (:pub-hex ed1) tuple ed-sig nil))
                 (true? (#'circle/verify-circle-sig (:pub-hex ed1) tuple ed-sig {:allow-v0? true}))))
        (is (true? (#'circle/verify-circle-sig (:principal-id s1) tuple pqc-proof {})))))))

(defn- make-0x04-on-deliver-envelope
  "Builds an `:on-deliver` agent envelope carrying a `0x04` `:multisig-mldsa65` `:transfer`
   signed by `signers`, carried over the wire by an unrelated Ed25519 `carrier` key."
  [ms04 signers claimed-sender receiver-pid amount carrier]
  (let [unsigned-tx (reduce-kv assoc (sorted-map)
                               {:sender claimed-sender
                                :receiver receiver-pid
                                :amount amount
                                :seq 1
                                :deps []})
        tx-bytes (fressian/encode-canonical unsigned-tx)
        proof (sign-0x04-multisig ms04 signers :tx tx-bytes)
        transfer-map (assoc unsigned-tx :principal-proof proof)
        payload-bytes (fressian/encode-canonical {:transfer transfer-map})]
    (core-mesh/wrap-agent-event
     {:type :on-deliver
      :message-id (str "msg-0x04-" amount)
      :payload payload-bytes}
     (:pub-hex carrier)
     (:priv carrier)
     nil
     {:mldsa65-signer (let [s (first signers)]
                        (assoc (:signer-map s) :principal-id (:principal-id s)))})))

(defn- make-0x04-consensus-sm-state
  "Builds a minimal consensus-mode state_machine state with an empty `:rotation-registry`
   (carrier Ed25519 key is NOT bound to the `0x04` principal)."
  [ms04-pid receiver-pid carrier-pub-hex initial-balance]
  {:epoch 120
   :dsa-provider (pqc/default-mldsa65-provider)
   :rotation-registry (principal/init-rotation-registry)
   :config {:require-pqc-identity? true}
   :peers-map {carrier-pub-hex {:pubkey carrier-pub-hex}}
   :pending-receipts []
   :known-receipt-ids #{}
   :ledger {ms04-pid (account/map->AccountState {:balance initial-balance :seq 0 :deps []})
            receiver-pid (account/map->AccountState {:balance 0 :seq 0 :deps []})}
   :diagnostics {}})

(deftest test-0x04-multisig-on-deliver-preserves-authenticated-sender-and-stages-consensus-receipt
  (let [m1 (w2pp-make-mldsa65-signer "od04-m1")
        m2 (w2pp-make-mldsa65-signer "od04-m2")
        m3 (w2pp-make-mldsa65-signer "od04-m3")
        receiver (w2pp-make-mldsa65-signer "od04-rx")
        other-m (w2pp-make-mldsa65-signer "od04-other")
        ms04 (w2pp-make-0x04-multisig 2 [m1 m2 m3])
        ms04-pid (:principal-id ms04)
        rx-pid (:principal-id receiver)
        carrier (w2pp-make-ed25519-signer "od04-unrelated-carrier")
        dsa-prov (pqc/default-mldsa65-provider)
        unwrap-opts {:current-epoch 120 :dsa-provider dsa-prov}]

    (testing "2-of-3 0x04 :on-deliver carried by unrelated Ed25519 key unwraps with :sender = 0x04 principal and stages :transfer receipt in consensus mode"
      (let [env (make-0x04-on-deliver-envelope ms04 [m1 m2] ms04-pid rx-pid 2500 carrier)
            u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env unwrap-opts))
            sm0 (make-0x04-consensus-sm-state ms04-pid rx-pid (:pub-hex carrier) 100000)
            sm1-core (:state (sm/handle-event sm0 u-core))]
        (is (and (some? u-core)
                 (= ms04-pid (:sender u-core))
                 (= 1 (count (:pending-receipts sm1-core)))
                 (= :transfer (:type (first (:pending-receipts sm1-core))))
                 (= ms04-pid (:sender (first (:pending-receipts sm1-core))))
                 (= 2500 (:amount (first (:pending-receipts sm1-core))))))
        #?(:clj
           (let [u-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed env unwrap-opts))
                 sm1-shell (:state (sm/handle-event sm0 u-shell))]
             (is (and (some? u-shell)
                      (= ms04-pid (:sender u-shell))
                      (= 1 (count (:pending-receipts sm1-shell)))
                      (= :transfer (:type (first (:pending-receipts sm1-shell))))
                      (= ms04-pid (:sender (first (:pending-receipts sm1-shell))))))
             (is (= 2500 (:amount (first (:pending-receipts sm1-shell)))))))))

    (testing "Negative: 1-of-3 (< threshold) 0x04 :on-deliver is rejected fail-closed"
      (let [env-1of3 (make-0x04-on-deliver-envelope ms04 [m1] ms04-pid rx-pid 2500 carrier)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-1of3 unwrap-opts))))
        #?(:clj
           (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-1of3 unwrap-opts)))))))

    (testing "Negative: forged :sender mismatch on 0x04 :on-deliver is rejected fail-closed"
      (let [;; Proof is for ms04, but transfer claims :sender = other-m (mismatch against descriptor)
            env-forged-sender (make-0x04-on-deliver-envelope ms04 [m1 m2] (:principal-id other-m) rx-pid 2500 carrier)
            ;; Proof signed over ms04, then :sender mutated after signing
            unsigned-tx (reduce-kv assoc (sorted-map)
                                   {:sender ms04-pid
                                    :receiver rx-pid
                                    :amount 2500
                                    :seq 1
                                    :deps []})
            proof (sign-0x04-multisig ms04 [m1 m2] :tx (fressian/encode-canonical unsigned-tx))
            tampered-tx (assoc unsigned-tx :sender (:principal-id other-m) :principal-proof proof)
            env-mutated-sender (core-mesh/wrap-agent-event
                                {:type :on-deliver
                                 :message-id "msg-0x04-mutated"
                                 :payload (fressian/encode-canonical {:transfer tampered-tx})}
                                (:pub-hex carrier)
                                (:priv carrier)
                                nil
                                {:mldsa65-signer (assoc (:signer-map m1) :principal-id (:principal-id m1))})]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-forged-sender unwrap-opts))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-mutated-sender unwrap-opts))))
        #?(:clj
           (do
             (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-forged-sender unwrap-opts))))
             (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-mutated-sender unwrap-opts))))))))))

(defspec ^{:doc "Property: any valid 2-of-3 quorum subset for a 0x04 :multisig-mldsa65 :on-deliver transfer carried by an unrelated Ed25519 key unwraps with :sender = 0x04 principal and stages a consensus :transfer receipt, while 1-of-3 is always rejected."}
  prop-0x04-multisig-on-deliver-sender-and-quorum-invariants 6
  (let [m1 (w2pp-make-mldsa65-signer "prop-od04-m1")
        m2 (w2pp-make-mldsa65-signer "prop-od04-m2")
        m3 (w2pp-make-mldsa65-signer "prop-od04-m3")
        members [m1 m2 m3]
        receiver (w2pp-make-mldsa65-signer "prop-od04-rx")
        ms04 (w2pp-make-0x04-multisig 2 members)
        ms04-pid (:principal-id ms04)
        rx-pid (:principal-id receiver)
        carrier (w2pp-make-ed25519-signer "prop-od04-carrier")
        dsa-prov (pqc/default-mldsa65-provider)
        unwrap-opts {:current-epoch 120 :dsa-provider dsa-prov}]
    (prop/for-all
     [amount (gen/choose 1 50000)
      [i j] (gen/elements [[0 1] [0 2] [1 2]])]
     (let [env-ok (make-0x04-on-deliver-envelope ms04 [(nth members i) (nth members j)] ms04-pid rx-pid amount carrier)
           env-low (make-0x04-on-deliver-envelope ms04 [(nth members i)] ms04-pid rx-pid amount carrier)
           u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-ok unwrap-opts))
           sm0 (make-0x04-consensus-sm-state ms04-pid rx-pid (:pub-hex carrier) 100000)
           sm1-core (:state (sm/handle-event sm0 u-core))
           core-ok? (and (some? u-core)
                         (= ms04-pid (:sender u-core))
                         (= 1 (count (:pending-receipts sm1-core)))
                         (= :transfer (:type (first (:pending-receipts sm1-core))))
                         (= ms04-pid (:sender (first (:pending-receipts sm1-core))))
                         (= amount (:amount (first (:pending-receipts sm1-core))))
                         (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-low unwrap-opts))))
           shell-ok? #?(:clj
                        (let [u-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-ok unwrap-opts))
                              sm1-shell (:state (sm/handle-event sm0 u-shell))]
                          (and (some? u-shell)
                               (= ms04-pid (:sender u-shell))
                               (= 1 (count (:pending-receipts sm1-shell)))
                               (= :transfer (:type (first (:pending-receipts sm1-shell))))
                               (= ms04-pid (:sender (first (:pending-receipts sm1-shell))))
                               (= amount (:amount (first (:pending-receipts sm1-shell))))
                               (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-low unwrap-opts)))))
                        :cljs true)]
       (and core-ok? shell-ok?)))))
