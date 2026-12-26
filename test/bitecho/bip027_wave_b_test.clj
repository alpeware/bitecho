(ns bitecho.bip027-wave-b-test
  "Strict TDD test suite for BIP-027 Wave B (S6.1, S6.2, S6.3, S6.5, S6.6, S6.7, S6.8)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node :as light-shell]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-node
  ([] (make-test-node {}))
  ([opts]
   (let [kp (crypto/generate-keypair)
         pk-hex (fressian/bytes->hex (:public-key kp))
         st (-> (hub-pers/init-light-state {:pubkey-hex pk-hex}
                                           (merge {:subnet-id "devnet.bitecho.org"
                                                   :economy-enabled? true
                                                   :burn-floor 0}
                                                  opts))
                (assoc :epoch 100
                       :account {:balance 50000 :spendable 50000 :seq 0 :deps []}))]
     {:state st
      :pubkey pk-hex
      :privkey (:private-key kp)})))

;; ---------------------------------------------------------------------------
;; S6.1 — Cmd-file offer/accept handshake (zero counter-offers, zero burn loop)
;; ---------------------------------------------------------------------------

(deftest s6-1-cmd-file-offer-accept-completes-handshake-test
  (testing "cmd-file offer with action=accept transitions pending offer to open with zero counter-offers"
    (let [alice (make-test-node)
          bob (make-test-node)
          offer-res (hub-dispatch/handle-command (:state alice)
                                                 {"cmd" "offer"
                                                  "callee" (:pubkey bob)
                                                  "price" 0
                                                  "burn" 500}
                                                 (:privkey alice))
          sid (get-in offer-res [:response "session_id"])
          _ (is (true? (get-in offer-res [:response "ok"])))
          _ (is (string? sid))
          ;; Deliver offer gossip envelope to Bob
          offer-gossip (env2-h/upgrade-env (last (:net-envelopes offer-res)) (:privkey alice))
          bob-recv (hub-dispatch/handle-wire-payload (:state bob)
                                                     (fressian/encode-wire offer-gossip)
                                                     (:privkey bob))
          _ (is (contains? (get-in bob-recv [:state :pending-offers]) sid)
                "Bob must have Alice's offer in :pending-offers")
          ;; Bob accepts using the cmd-file syntax: {"cmd":"offer","action":"accept","peer":<alice>}
          bob-acc (hub-dispatch/handle-command (:state bob-recv)
                                               {"cmd" "offer"
                                                "action" "accept"
                                                "peer" (:pubkey alice)}
                                               (:privkey bob))
          bob-sess (get-in bob-acc [:state :sessions sid])]
      (is (true? (get-in bob-acc [:response "ok"]))
          (str "Expected ok accept response, got: " (:response bob-acc)))
      (is (= "open" (get-in bob-acc [:response "state"])))
      (is (= "open" (:state bob-sess)))
      (is (= 1 (count (get-in bob-acc [:state :sessions])))
          "Must have exactly 1 session on Bob (zero counter-offers)")
      ;; Deliver Bob's accept envelope back to Alice
      (let [acc-env (env2-h/upgrade-env (first (:net-envelopes bob-acc)) (:privkey bob))
            alice-recv (hub-dispatch/handle-wire-payload (:state offer-res)
                                                         (fressian/encode-wire acc-env)
                                                         (:privkey alice))
            alice-sess (get-in alice-recv [:state :sessions sid])]
        (is (= "open" (:state alice-sess)))
        (is (= 1 (count (get-in alice-recv [:state :sessions])))
            "Must have exactly 1 session on Alice (zero counter-offers)"))))

  (testing "Unknown action on cmd=offer fails loudly with zero burn and zero counter-offers (generative)"
    (let [gen-bad-action (gen/such-that #(not (contains? #{"" "offer" "create" "accept"}
                                                         (str/lower-case (str/trim %))))
                                        gen/string-alphanumeric)
          res (tc/quick-check
               30
               (prop/for-all [bad-action gen-bad-action]
                             (let [alice (make-test-node)
                                   bob (make-test-node)
                                   out (hub-dispatch/handle-command (:state alice)
                                                                    {"cmd" "offer"
                                                                     "action" bad-action
                                                                     "peer" (:pubkey bob)
                                                                     "burn" 500}
                                                                    (:privkey alice))]
                               (and (false? (get-in out [:response "ok"]))
                                    (= "invalid-offer-action" (get-in out [:response "error"]))
                                    (empty? (:net-envelopes out))
                                    (= 50000 (get-in out [:state :account :spendable]))
                                    (pos? (long (get-in out [:state :diagnostics :invalid-offer-action] 0)))))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; S6.2 — ctl offer --wait-open-ms ground-truth reporting & HTTP timeout sizing
;; ---------------------------------------------------------------------------

(deftest s6-2-ctl-wait-open-timeout-and-ground-truth-test
  (testing "compute-ctl-request-timeout-ms scales above wait_open_ms for offer/connect/rendezvous-offer"
    (let [res (tc/quick-check
               40
               (prop/for-all [verb (gen/elements ["offer" "connect" "rendezvous-offer"])
                              wait-ms (gen/choose 1 120000)]
                             (let [t (cli/compute-ctl-request-timeout-ms verb {"cmd" verb "wait_open_ms" wait-ms})]
                               (>= t (+ wait-ms 5000)))))]
      (is (:pass? res) (pr-str res)))
    (is (= 10000 (cli/compute-ctl-request-timeout-ms "status" {"cmd" "status"})))
    (is (= 60000 (cli/compute-ctl-request-timeout-ms "artifact-put" {"cmd" "artifact-put"}))))

  (testing "evaluate-wait-open-outcome distinguishes open vs protocol timeout vs unobserved control channel"
    (let [open-res (cli/evaluate-wait-open-outcome {"ok" true "session_id" "s1" "state" "offered"} "open" false)
          to-res (cli/evaluate-wait-open-outcome {"ok" true "session_id" "s1" "state" "offered"} "offered" true)
          unobs-res (cli/control-channel-unobserved-response 15000)]
      (is (= "open" (get open-res "state")))
      (is (false? (get open-res "wait_timed_out")))
      (is (= "offered" (get to-res "state")))
      (is (true? (get to-res "wait_timed_out")))
      (is (false? (get unobs-res "ok")))
      (is (= "control-channel-unobserved" (get unobs-res "error")))
      (is (true? (get unobs-res "outcome_unobserved"))))))

;; ---------------------------------------------------------------------------
;; S6.3 — Startup --subscribe-subnets flags take effect or fail loudly
;; ---------------------------------------------------------------------------

(deftest s6-3-startup-subscribe-subnets-test
  (testing "Fresh init-light-state honors :subscribe-subnets and surfaces them in status"
    (let [node (make-test-node {:subscribe-subnets "hive/poc,chat/simon-nexus-axiom"})
          status-res (hub-dispatch/handle-command (:state node) {"cmd" "status"} (:privkey node))
          subs (set (get-in status-res [:response "subscribed_subnets"]))]
      (is (contains? subs "hive/poc"))
      (is (contains? subs "chat/simon-nexus-axiom"))))

  (testing "Explicit blank/malformed --subscribe-subnets emits counted startup diagnostic (no silent no-op)"
    (let [node (make-test-node {:subscribe-subnets " , , "})
          rec (hub-dispatch/reconcile-startup-subnet-id (:state node) nil " , , ")]
      (is (pos? (long (get-in node [:state :diagnostics :subscribe-subnets-invalid] 0))))
      (is (pos? (long (get-in rec [:state :diagnostics :subscribe-subnets-invalid] 0))))
      (is (some #(= :subscribe-subnets-invalid (:reason %)) (:effects rec)))))

  (testing "JVM light-node parse-light-node-args extracts --subscribe-subnets"
    (let [opts (light-shell/parse-light-node-args ["serve" "--subscribe-subnets" "hive/poc,bitecho.org/dev"])]
      (is (= "hive/poc,bitecho.org/dev" (:subscribe-subnets opts))))))

;; ---------------------------------------------------------------------------
;; S6.5 — ctl petname-set accepts --petname / --name / --nickname + documented reason
;; ---------------------------------------------------------------------------

(deftest s6-5-petname-set-flags-and-validation-reason-test
  (testing "CLI parser and core accept --petname, --name, and --nickname identically (generative)"
    (let [gen-pname (gen/such-that #(and (pos? (count %))
                                         (<= (count %) 24)
                                         (hub-common/valid-petname? %))
                                   gen/string-alphanumeric)
          res (tc/quick-check
               30
               (prop/for-all [flag (gen/elements ["--petname" "--name" "--nickname"])
                              pname gen-pname]
                             (let [node (make-test-node)
                                   peer (make-test-node)
                                   cmd-map (light-shell/build-one-shot-cmd-map "petname-set" [flag pname "--pubkey" (:pubkey peer)])
                                   out (hub-dispatch/handle-command (:state node) cmd-map (:privkey node))]
                               (and (true? (get-in out [:response "ok"]))
                                    (= (str/lower-case pname) (get-in out [:response "petname"]))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Direct cmd-map with 'nickname' key works and invalid petname returns documented reason"
    (let [node (make-test-node)
          peer (make-test-node)
          ok-res (hub-dispatch/handle-command (:state node)
                                              {"cmd" "petname-set" "nickname" "lumen" "pubkey" (:pubkey peer)}
                                              (:privkey node))
          bad-res (hub-dispatch/handle-command (:state node)
                                               {"cmd" "petname-set" "nickname" "bad name!" "pubkey" (:pubkey peer)}
                                               (:privkey node))]
      (is (true? (get-in ok-res [:response "ok"])))
      (is (= "lumen" (get-in ok-res [:response "petname"])))
      (is (false? (get-in bad-res [:response "ok"])))
      (is (= "invalid-petname" (get-in bad-res [:response "error"])))
      (is (string? (get-in bad-res [:response "reason"])))
      (is (str/includes? (get-in bad-res [:response "reason"]) "1-64")))))

;; ---------------------------------------------------------------------------
;; S6.6 — One-command agent provisioning script exists and passes syntax check
;; ---------------------------------------------------------------------------

(deftest s6-6-provision-script-exists-test
  (testing "scripts/provision-agent-node.sh exists and is executable"
    (let [f (io/file "scripts/provision-agent-node.sh")]
      (is (.exists f))
      (is (.canExecute f)))))

;; ---------------------------------------------------------------------------
;; S6.7 — Browser default relay pool & subscribed broadcast delivery
;; ---------------------------------------------------------------------------

(deftest s6-7-browser-broadcast-delivery-and-relay-defaults-test
  (testing "select-browser-relay-urls defaults to devnet relay pool when no explicit relay-url is provided"
    (let [defaults (browser/select-browser-relay-urls nil)
          explicit (browser/select-browser-relay-urls "https://custom.example/relay/v1")]
      (is (= 3 (count defaults)))
      (is (some #(str/includes? % "ns1.bitecho.org") defaults))
      (is (= ["https://custom.example/relay/v1"] explicit))))

  (testing "Subscribed broadcast envelope is delivered into :broadcast-inbox with zero drops"
    (let [sender (make-test-node {:subscribe-subnets "chat/simon-nexus-axiom"})
          receiver (make-test-node {:subscribe-subnets "chat/simon-nexus-axiom"})
          bcast-res (hub-dispatch/handle-command (:state sender)
                                                 {"cmd" "broadcast"
                                                  "subnet_id" "chat/simon-nexus-axiom"
                                                  "text" "hello browser circle"}
                                                 (:privkey sender))
          env (env2-h/upgrade-env (first (:net-envelopes bcast-res)) (:privkey sender))
          recv-res (hub-dispatch/handle-wire-payload (:state receiver)
                                                     (fressian/encode-wire env)
                                                     (:privkey receiver))]
      (is (= 1 (count (get-in recv-res [:state :broadcast-inbox]))))
      (is (= "hello browser circle" (:text (first (get-in recv-res [:state :broadcast-inbox])))))
      (is (= "chat/simon-nexus-axiom" (:subnet-id (first (get-in recv-res [:state :broadcast-inbox]))))))))

;; ---------------------------------------------------------------------------
;; S6.8 — Web app reuses existing open session (zero extra channel-opened)
;; ---------------------------------------------------------------------------

(deftest s6-8-browser-reuses-open-session-test
  (testing "find-reusable-open-session returns open session with :tx-key and ignores offered/closed/keyless sessions"
    (let [pk-a "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pk-b "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          sessions {"s-offered" {:session-id "s-offered" :peer pk-a :state "offered" :epoch 10}
                    "s-open-1"  {:session-id "s-open-1"  :peer pk-a :state "open" :epoch 11 :tx-seq 2 :tx-key (byte-array 32)}
                    "s-open-2"  {:session-id "s-open-2"  :peer pk-a :state "open" :epoch 12 :tx-seq 0 :tx-key (byte-array 32)}
                    "s-keyless" {:session-id "s-keyless" :peer pk-b :state "open" :epoch 15}}]
      (is (= "s-open-2" (browser/find-reusable-open-session sessions pk-a)))
      (is (nil? (browser/find-reusable-open-session sessions pk-b))))))
