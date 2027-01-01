(ns bitecho.browser-keystore-locked-and-cli-hygiene-test
  "Strict TDD (Rule 1) unit + generative `test.check` regression suite for:
   1. `resolve-counterparty` & `exec-transfer` target parity across `ech1...`, `echp1...`,
      88-hex SPKI, 64-hex raw, petname, and invalid targets.
   2. Fail-closed `(nil? privkey-bytes)` guard across signing verbs (`transfer`, `settle-intent`,
      `lock-intent`, `release-intent`, `refund-intent`, etc.) returning `keystore-locked` +
      counted `:keystore-locked-write-rejected` `:diagnose` effect without throwing or mutating state.
   3. Per-verb `--help` (`{\"help\" true}` / `{:help true}`) in `browser-cli/dispatch-browser-cli`.
   4. Honest browser keystore-tier classification (`:webauthn-locked` vs `:ephemeral-readonly-orphaned`
      vs `:ephemeral-memory`) and `annotate-browser-keystore-error`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Test Fixtures & Helpers
;; =============================================================================

(def ^:private spki-prefix "302a300506032b6570032100")

(defn- make-test-identity
  "Deterministic or fresh Ed25519 keypair + derived addresses for tests."
  []
  (let [kp (crypto/generate-keypair)
        spki-hex (basalt/bytes->hex (:public kp))
        raw-hex (if (= 88 (count spki-hex))
                  (subs spki-hex 24)
                  spki-hex)
        ech1-addr (bech32m/pubkey->bech32m (:public kp))
        pid-res (principal/derive-principal-id :ed25519 (:public kp))
        echp1-addr (:principal-id pid-res)]
    {:keypair kp
     :priv (:private kp)
     :pub (:public kp)
     :spki-hex spki-hex
     :raw-hex raw-hex
     :ech1 ech1-addr
     :echp1 echp1-addr}))

(defn- make-funded-light-state
  [sender-id & {:keys [petnames balance] :or {petnames {} balance 500000}}]
  (-> (hub-pers/init-light-state {:pubkey-hex (:spki-hex sender-id)} {})
      (assoc :account {:balance balance
                       :spendable balance
                       :seq 0
                       :deps []})
      (assoc :chain-epoch 10)
      (assoc :petnames petnames)))

(defn- valid-hex-64-from-bytes
  [bs]
  (let [hex-chars "0123456789abcdef"]
    (apply str
           (mapcat (fn [b]
                     (let [u (bit-and 0xff (int b))]
                       [(nth hex-chars (bit-shift-right u 4))
                        (nth hex-chars (bit-and u 0x0f))]))
                   bs))))

(def ^:private gen-32-bytes-vec
  (gen/vector (gen/choose 0 255) 32))

(def ^:private gen-invalid-target
  (gen/elements [""
                 "   "
                 "unknown-alice-xyz"
                 "ech1invalidbech32mchecksum000000"
                 "echp1invalidprincipalchecksum000000"
                 "deadbeef"
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"]))

;; =============================================================================
;; 1. resolve-counterparty & exec-transfer Target Parity (Deterministic + Generative)
;; =============================================================================

(deftest resolve-counterparty-and-exec-transfer-target-formats-test
  (testing "resolve-counterparty and exec-transfer handle ech1, echp1, 88-hex SPKI, 64-hex raw, petname, and invalid targets"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          st (make-funded-light-state alice :petnames {"bob" (:spki-hex bob)})]
      (testing "resolve-counterparty across all 5 valid formats"
        (let [r-ech1 (hub-common/resolve-counterparty st (:ech1 bob))
              r-echp1 (hub-common/resolve-counterparty st (:echp1 bob))
              r-spki (hub-common/resolve-counterparty st (:spki-hex bob))
              r-raw (hub-common/resolve-counterparty st (:raw-hex bob))
              r-pet (hub-common/resolve-counterparty st "bob")
              r-at-pet (hub-common/resolve-counterparty st "@bob")]
          (is (and (and (true? (:ok? r-ech1))
                        (= (:spki-hex bob) (:pubkey r-ech1))
                        (= "bob" (:petname r-ech1)))
                   (true? (:ok? r-echp1))
                   (= (:echp1 bob) (:pubkey r-echp1))
                   (and (true? (:ok? r-spki))
                        (= (:spki-hex bob) (:pubkey r-spki))
                        (= "bob" (:petname r-spki)))
                   (and (true? (:ok? r-raw))
                        (= (:spki-hex bob) (:pubkey r-raw))
                        (= "bob" (:petname r-raw)))
                   (and (true? (:ok? r-pet))
                        (= (:spki-hex bob) (:pubkey r-pet))
                        (= "bob" (:petname r-pet)))
                   (true? (:ok? r-at-pet))
                   (= (:spki-hex bob) (:pubkey r-at-pet))))))

      (testing "resolve-counterparty fails closed on blank/nil/invalid targets"
        (is (and (= {:ok? false :error "missing-counterparty"} (hub-common/resolve-counterparty st nil))
                 (= {:ok? false :error "missing-counterparty"} (hub-common/resolve-counterparty st ""))
                 (= {:ok? false :error "missing-counterparty"} (hub-common/resolve-counterparty st "   "))
                 (= {:ok? false :error "unknown-petname"} (hub-common/resolve-counterparty st "nonexistent-peer"))
                 (= {:ok? false :error "unknown-petname"} (hub-common/resolve-counterparty st "ech1invalidchecksum"))))
        (is (= {:ok? false :error "unknown-petname"} (hub-common/resolve-counterparty st "echp1invalidchecksum"))))

      (testing "exec-transfer succeeds across all 5 valid target formats and fails closed on invalid targets"
        (doseq [[label target expected-recv]
                [["ech1" (:ech1 bob) (:spki-hex bob)]
                 ["echp1" (:echp1 bob) (:echp1 bob)]
                 ["88-hex-spki" (:spki-hex bob) (:spki-hex bob)]
                 ["64-hex-raw" (:raw-hex bob) (:spki-hex bob)]
                 ["petname" "bob" (:spki-hex bob)]]]
          (let [res (hub-dispatch/handle-command st
                                                 {"cmd" "transfer"
                                                  "receiver" target
                                                  "amount" 1000}
                                                 (:priv alice))]
            (is (true? (hub-common/fx-reply res "ok")) (str "transfer should succeed for " label))
            (is (= expected-recv (hub-common/fx-reply res "receiver")) (str "normalized receiver for " label))
            (is (= 2 (count (hub-common/fx-envelopes res))) (str "gossip + deliver envelopes for " label))))
        (let [bad-res (hub-dispatch/handle-command st
                                                   {"cmd" "transfer"
                                                    "receiver" "ech1badchecksum000"
                                                    "amount" 1000}
                                                   (:priv alice))]
          (is (and (false? (hub-common/fx-reply bad-res "ok"))
                   (= "unknown-petname" (hub-common/fx-reply bad-res "error"))
                   (empty? (hub-common/fx-envelopes bad-res)))))))))

(defspec ^{:doc "Generative property: all 5 valid counterparty formats resolve and transfer cleanly."}
  prop-resolve-counterparty-and-transfer-valid-targets 25
  (let [alice (make-test-identity)]
    (prop/for-all [raw-bytes-vec gen-32-bytes-vec
                   target-kind (gen/elements [:ech1 :echp1 :spki :raw :petname])
                   amount (gen/choose 1 10000)]
                  (let [raw-hex (valid-hex-64-from-bytes raw-bytes-vec)
                        spki-hex (str spki-prefix raw-hex)
                        spki-bytes (basalt/hex->bytes spki-hex)
                        ech1-addr (bech32m/pubkey->bech32m spki-bytes)
                        echp1-addr (:principal-id (principal/derive-principal-id :ed25519 spki-bytes))
                        st (make-funded-light-state alice :petnames {"peer-x" spki-hex})
                        [target expected] (case target-kind
                                            :ech1 [ech1-addr spki-hex]
                                            :echp1 [echp1-addr echp1-addr]
                                            :spki [spki-hex spki-hex]
                                            :raw [raw-hex spki-hex]
                                            :petname ["peer-x" spki-hex])
                        resolved (hub-common/resolve-counterparty st target)
                        tx-res (hub-dispatch/handle-command st
                                                            {"cmd" "transfer"
                                                             "receiver" target
                                                             "amount" amount}
                                                            (:priv alice))]
                    (and (true? (:ok? resolved))
                         (= expected (:pubkey resolved))
                         (true? (hub-common/fx-reply tx-res "ok"))
                         (= expected (hub-common/fx-reply tx-res "receiver"))
                         (= 2 (count (hub-common/fx-envelopes tx-res))))))))

(defspec ^{:doc "Generative property: invalid counterparty targets fail closed with 0 envelopes."}
  prop-resolve-counterparty-invalid-targets-fail-closed 25
  (let [alice (make-test-identity)
        st (make-funded-light-state alice)]
    (prop/for-all [bad-target gen-invalid-target]
                  (let [resolved (hub-common/resolve-counterparty st bad-target)
                        tx-res (hub-dispatch/handle-command st
                                                            {"cmd" "transfer"
                                                             "receiver" bad-target
                                                             "amount" 100}
                                                            (:priv alice))]
                    (and (false? (:ok? resolved))
                         (string? (:error resolved))
                         (false? (hub-common/fx-reply tx-res "ok"))
                         (empty? (hub-common/fx-envelopes tx-res)))))))

;; =============================================================================
;; 2. Fail-Closed `(nil? privkey-bytes)` Guard Across Signing Verbs
;; =============================================================================

(deftest nil-privkey-signing-verbs-fail-closed-test
  (testing "All 5 core economic signing verbs fail closed with keystore-locked + counted :diagnose when privkey-bytes is nil"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          preimage "secret-preimage-r1"
          d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes preimage)))
          escrow-id "escrow-locked-test-1"
          st0 (-> (make-funded-light-state alice :petnames {"bob" (:spki-hex bob)})
                  (assoc-in [:escrows escrow-id]
                            {:escrow-id escrow-id
                             :payer (:spki-hex alice)
                             :receiver (:spki-hex bob)
                             :amount 1000
                             :deliverable-hash d-hash
                             :created-epoch 1
                             :expires-epoch 5
                             :status :locked}))
          cmds [["transfer" {"cmd" "transfer" "receiver" (:spki-hex bob) "amount" 1000}]
                ["settle-intent" {"cmd" "settle-intent" "receiver" (:spki-hex bob) "amount" 1000}]
                ["lock-intent" {"cmd" "lock-intent" "receiver" (:spki-hex bob) "amount" 1000 "deliverable_hash" d-hash "expires_epoch" 20}]
                ["release-intent" {"cmd" "release-intent" "escrow_id" escrow-id "preimage" preimage}]
                ["refund-intent" {"cmd" "refund-intent" "escrow_id" escrow-id}]
                ["spend-dac-issue" {"cmd" "spend-dac-issue" "delegate" (:spki-hex bob) "max_spend_per_epoch" 1000}]
                ["spend-dac-spend" {"cmd" "spend-dac-spend" "receiver" (:spki-hex bob) "amount" 100}]
                ["spend-dac-revoke" {"cmd" "spend-dac-revoke" "dac_id" "dac-1"}]
                ["vault-create" {"cmd" "vault-create" "name" "ops-vault"}]
                ["export-offer" {"cmd" "export-offer" "callee" (:spki-hex bob)}]
                ["export-poll" {"cmd" "export-poll"}]
                ["query-chain-state" {"cmd" "query-chain-state"}]]]
      (loop [st st0
             idx 1
             remaining cmds]
        (when-let [[verb cmd-map] (first remaining)]
          (let [res (hub-dispatch/handle-command st cmd-map nil)]
            (is (false? (hub-common/fx-reply res "ok")) (str verb " must return ok=false when privkey is nil"))
            (is (= "keystore-locked" (hub-common/fx-reply res "error")) (str verb " must return error=keystore-locked"))
            (is (empty? (hub-common/fx-envelopes res)) (str verb " must emit 0 net-envelopes when locked"))
            (is (= idx (get-in res [:state :diagnostics :keystore-locked-write-rejected]))
                (str verb " must increment :keystore-locked-write-rejected diagnostic counter"))
            (is (some #(and (= :fx/diagnose (:fx/type %))
                            (= :keystore-locked-write-rejected (:reason %)))
                      (:effects res))
                (str verb " must emit counted :diagnose effect"))
            (is (= (get-in st [:account :spendable])
                   (get-in res [:state :account :spendable]))
                (str verb " must not mutate spendable balance"))
            (is (= (get-in st [:escrows escrow-id :status])
                   (get-in res [:state :escrows escrow-id :status]))
                (str verb " must not mutate escrow status"))
            (recur (:state res) (inc idx) (rest remaining))))))

    (testing "MED-1 residual: import-poll with nil privkey still ingests, skips ack_request, and emits counted :keystore-locked-ack-skipped"
      (let [alice (make-test-identity)
            st0 (make-funded-light-state alice)
            dummy-hex (basalt/bytes->hex (fressian/utf8->bytes "dummy-poll-envelope"))
            poll-json (str "{\"messages\":[{\"relay_seq\":5,\"envelope_hex\":\"" dummy-hex "\"}]}")
            res (hub-dispatch/handle-command st0 {"cmd" "import-poll" "json" poll-json} nil)]
        (is (and (true? (hub-common/fx-reply res "ok"))
                 (= 1 (hub-common/fx-reply res "imported_count"))
                 (= 5 (hub-common/fx-reply res "last_relay_seq"))
                 (not (contains? (hub-common/fx-reply res) "ack_request"))
                 (= 1 (get-in res [:state :diagnostics :keystore-locked-ack-skipped]))))
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :keystore-locked-ack-skipped (:reason %))
                        (= 5 (:max-relay-seq %)))
                  (:effects res)))))))

(defspec ^{:doc "Generative property: locked signing command sequences increment :keystore-locked-write-rejected monotonically."}
  prop-nil-privkey-signing-sequence-monotonic-diagnose 30
  (let [alice (make-test-identity)
        bob (make-test-identity)
        d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "gen-secret")))
        st0 (-> (make-funded-light-state alice)
                (assoc-in [:escrows "e1"]
                          {:escrow-id "e1"
                           :payer (:spki-hex alice)
                           :receiver (:spki-hex bob)
                           :amount 500
                           :deliverable-hash d-hash
                           :created-epoch 1
                           :expires-epoch 2
                           :status :locked}))
        signing-cmds [{"cmd" "transfer" "receiver" (:spki-hex bob) "amount" 100}
                      {"cmd" "settle-intent" "receiver" (:spki-hex bob) "amount" 100}
                      {"cmd" "lock-intent" "receiver" (:spki-hex bob) "amount" 100 "deliverable_hash" d-hash "expires_epoch" 20}
                      {"cmd" "release-intent" "escrow_id" "e1" "preimage" "gen-secret"}
                      {"cmd" "refund-intent" "escrow_id" "e1"}]]
    (prop/for-all [seq-cmds (gen/vector (gen/elements signing-cmds) 1 12)]
                  (let [final (reduce (fn [{:keys [st ok-all?]} cmd]
                                        (let [res (hub-dispatch/handle-command st cmd nil)
                                              prev-cnt (long (or (get-in st [:diagnostics :keystore-locked-write-rejected]) 0))
                                              next-cnt (long (or (get-in res [:state :diagnostics :keystore-locked-write-rejected]) 0))
                                              diag-ok? (boolean
                                                        (some #(and (= :fx/diagnose (:fx/type %))
                                                                    (= :keystore-locked-write-rejected (:reason %)))
                                                              (:effects res)))]
                                          {:st (:state res)
                                           :ok-all? (and ok-all?
                                                         (false? (hub-common/fx-reply res "ok"))
                                                         (= "keystore-locked" (hub-common/fx-reply res "error"))
                                                         (empty? (hub-common/fx-envelopes res))
                                                         (= (inc prev-cnt) next-cnt)
                                                         diag-ok?)}))
                                      {:st st0 :ok-all? true}
                                      seq-cmds)]
                    (and (:ok-all? final)
                         (= (count seq-cmds)
                            (get-in final [:st :diagnostics :keystore-locked-write-rejected]))
                         (= (get-in st0 [:account :spendable])
                            (get-in final [:st :account :spendable])))))))

;; =============================================================================
;; 3. Per-Verb `--help` in `browser-cli/dispatch-browser-cli`
;; =============================================================================

(deftest browser-cli-per-verb-help-test
  (testing "Passing {\"help\" true}, {:help true}, or string truthy help flags returns structured help instead of invalid-*-params or keystore-locked"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          st0 {:light-state (make-funded-light-state alice)}]
      (doseq [verb ["transfer" "settle-intent" "lock-intent" "release-intent" "refund-intent" "status" "send"]
              help-params [{"help" true} {:help true} {"help" "true"} {:help "true"} {"help" "1"}]]
        (let [res (browser-cli/dispatch-browser-cli st0 verb help-params nil)]
          (is (true? (:ok? res)) (str verb " with " help-params " must return :ok? true"))
          (is (and (= verb (:verb res))
                   (true? (hub-common/fx-reply res "ok"))
                   (true? (hub-common/fx-reply res "help"))
                   (= verb (hub-common/fx-reply res "verb"))
                   (string? (hub-common/fx-reply res "js_method"))
                   (empty? (hub-common/fx-envelopes res))))
          (is (= st0 (:state res)))))

      (testing "help-flag-truthy? predicate"
        (is (and (true? (browser-cli/help-flag-truthy? true))
                 (true? (browser-cli/help-flag-truthy? "true"))
                 (true? (browser-cli/help-flag-truthy? "TRUE"))
                 (true? (browser-cli/help-flag-truthy? "1"))
                 (false? (browser-cli/help-flag-truthy? false))
                 (false? (browser-cli/help-flag-truthy? "false"))
                 (false? (browser-cli/help-flag-truthy? "0"))
                 (false? (browser-cli/help-flag-truthy? nil))))
        (is (false? (browser-cli/help-flag-truthy? ""))))

      (testing "Negative test: unlocked transfer with string truthy help flag NEVER executes transfer"
        (doseq [help-val ["true" "TRUE" "1" true]]
          (let [res (browser-cli/dispatch-browser-cli
                     st0
                     "transfer"
                     {"help" help-val
                      "receiver" (:spki-hex bob)
                      "amount" 100}
                     (:priv alice))]
            (is (and (true? (:ok? res))
                     (true? (hub-common/fx-reply res "ok"))
                     (true? (hub-common/fx-reply res "help"))
                     (= "transfer" (hub-common/fx-reply res "verb"))
                     (empty? (hub-common/fx-envelopes res))))
            (is (= st0 (:state res))))))

      (testing "MED-2 residual (a): nested args {\"args\" {\"help\" true ...}} returns help via dispatch-browser-cli AND handle-command"
        (let [nested-params {"args" {"help" true "receiver" (:spki-hex bob) "amount" 100}}
              r-disp (browser-cli/dispatch-browser-cli st0 "transfer" nested-params (:priv alice))
              r-core (hub-dispatch/handle-command (:light-state st0)
                                                  {"cmd" "transfer"
                                                   "args" {"help" "true"
                                                           "receiver" (:spki-hex bob)
                                                           "amount" 100}}
                                                  (:priv alice))]
          (is (and (and (true? (:ok? r-disp))
                        (true? (hub-common/fx-reply r-disp "help"))
                        (= "transfer" (hub-common/fx-reply r-disp "verb"))
                        (empty? (hub-common/fx-envelopes r-disp))
                        (= st0 (:state r-disp)))
                   (and (true? (hub-common/fx-reply r-core "ok"))
                        (true? (hub-common/fx-reply r-core "help"))
                        (= "transfer" (hub-common/fx-reply r-core "verb"))
                        (empty? (hub-common/fx-envelopes r-core)))
                   (= (:light-state st0) (:state r-core))))))

      (testing "MED-2 residual (b): exec-browser-cli string and map with --help unlocked NEVER executes transfer"
        (let [cli-str (str "transfer --help --receiver " (:spki-hex bob) " --amount 100")
              r-str (browser/exec-browser-cli st0 cli-str (:priv alice))
              r-map (browser/exec-browser-cli st0
                                              {"cmd" "transfer"
                                               "help" true
                                               "receiver" (:spki-hex bob)
                                               "amount" 100}
                                              (:priv alice))]
          (is (and (and (true? (:ok? r-str))
                        (true? (hub-common/fx-reply r-str "ok"))
                        (true? (hub-common/fx-reply r-str "help"))
                        (= "transfer" (hub-common/fx-reply r-str "verb"))
                        (empty? (hub-common/fx-envelopes r-str)))
                   (= (get-in st0 [:light-state :account :spendable])
                      (get-in r-str [:state :light-state :account :spendable]))
                   (and (true? (:ok? r-map))
                        (true? (hub-common/fx-reply r-map "ok"))
                        (true? (hub-common/fx-reply r-map "help"))
                        (= "transfer" (hub-common/fx-reply r-map "verb"))
                        (empty? (hub-common/fx-envelopes r-map)))
                   (= (get-in st0 [:light-state :account :spendable])
                      (get-in r-map [:state :light-state :account :spendable]))))))

      (testing "r4 MED: -h / h / --help variants unlocked NEVER execute transfer"
        (let [r-str-h (browser/exec-browser-cli
                       st0
                       (str "transfer -h --receiver " (:spki-hex bob) " --amount 100")
                       (:priv alice))
              r-map-dash-h (browser/exec-browser-cli
                            st0
                            {"cmd" "transfer" "-h" true "receiver" (:spki-hex bob) "amount" 100}
                            (:priv alice))
              r-map-h (browser/exec-browser-cli
                       st0
                       {"cmd" "transfer" "h" true "receiver" (:spki-hex bob) "amount" 100}
                       (:priv alice))
              r-disp-dash-h (browser-cli/dispatch-browser-cli
                             st0
                             "transfer"
                             {"-h" true "receiver" (:spki-hex bob) "amount" 100}
                             (:priv alice))
              r-disp-h-str (browser-cli/dispatch-browser-cli
                            st0
                            "transfer"
                            {"h" "true" "receiver" (:spki-hex bob) "amount" 100}
                            (:priv alice))]
          (doseq [[label res] [["exec-browser-cli -h str" r-str-h]
                               ["exec-browser-cli -h map" r-map-dash-h]
                               ["exec-browser-cli h map" r-map-h]
                               ["dispatch-browser-cli -h" r-disp-dash-h]
                               ["dispatch-browser-cli h str" r-disp-h-str]]]
            (is (true? (:ok? res)) (str label " must return :ok? true"))
            (is (true? (hub-common/fx-reply res "ok")) (str label " must return ok=true"))
            (is (true? (hub-common/fx-reply res "help")) (str label " must return help=true"))
            (is (= "transfer" (hub-common/fx-reply res "verb")) (str label " must return verb=transfer"))
            (is (empty? (hub-common/fx-envelopes res)) (str label " must emit 0 envelopes"))
            (is (= (get-in st0 [:light-state :account :spendable])
                   (get-in res [:state :light-state :account :spendable]))
                (str label " must not deduct spendable balance"))))))))

(defspec ^{:doc "Generative property: per-verb --help returns structured help without mutating state or emitting envelopes."}
  prop-browser-cli-per-verb-help-never-mutates-or-fails 30
  (let [alice (make-test-identity)
        st0 {:light-state (make-funded-light-state alice)}
        supported-verbs (vec (sort (keep (fn [[v e]] (when (= :supported (:support e)) v))
                                         browser-cli/browser-cli-verb-inventory)))]
    (prop/for-all [verb (gen/elements supported-verbs)
                   help-map (gen/elements [{"help" true} {:help true}])]
                  (let [res (browser-cli/dispatch-browser-cli st0 verb help-map nil)]
                    (and (true? (:ok? res))
                         (true? (hub-common/fx-reply res "ok"))
                         (true? (hub-common/fx-reply res "help"))
                         (= verb (hub-common/fx-reply res "verb"))
                         (empty? (hub-common/fx-envelopes res))
                         (= st0 (:state res)))))))

;; =============================================================================
;; 4. Honest Browser Keystore Tier Classification & Error Refinement
;; =============================================================================

(deftest honest-browser-keystore-tier-classification-test
  (let [alice (make-test-identity)]
    (testing "nil private key with enrolled WebAuthn credential => :webauthn-locked"
      (is (= :webauthn-locked
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key nil}
               :webauthn {:credential-id "cred-123"}}
              {:webauthn-available? true :webcrypto-available? true}))))

    (testing "nil private key with NO WebAuthn credential => :ephemeral-readonly-orphaned (never falsely :webauthn-locked)"
      (is (= :ephemeral-readonly-orphaned
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key nil}}
              {:webauthn-available? true :webcrypto-available? true})))
      (is (= :ephemeral-readonly-orphaned
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key nil}
               :webauthn {:credential-id nil}}
              {:webauthn-available? false :webcrypto-available? false})))
      (is (= :ephemeral-readonly-orphaned
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key nil}
               :keystore-security-tier :ephemeral-memory}
              {:webauthn-available? true :webcrypto-available? true}))
          "LOW-1: nil private key overrides stale explicit :keystore-security-tier")
      (is (= :webauthn-locked
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key nil}
               :keystore-security-tier :webauthn-prf-non-extractable
               :webauthn {:credential-id "cred-123"}}
              {:webauthn-available? true :webcrypto-available? true}))
          "LOW-1: nil private key with enrolled WebAuthn overrides stale tier to :webauthn-locked")
      (is (contains? kp/security-tiers :ephemeral-readonly-orphaned)))

    (testing "in-memory private key with no WebAuthn PRF or WebCrypto => :ephemeral-memory"
      (is (= :ephemeral-memory
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key (:priv alice)}}
              {:webauthn-available? true :webcrypto-available? true}))))

    (testing "active WebAuthn PRF with credential + available => :webauthn-prf-non-extractable"
      (is (= :webauthn-prf-non-extractable
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key (:priv alice)}
               :webauthn {:prf-active? true :credential-id "cred-123"}}
              {:webauthn-available? true :webcrypto-available? true}))))

    (testing "active non-extractable WebCrypto key => :webcrypto-non-extractable"
      (is (= :webcrypto-non-extractable
             (browser/classify-browser-keystore-tier
              {:keypair {:public-key (:pub alice) :private-key (:priv alice)}
               :webcrypto-non-extractable? true}
              {:webauthn-available? false :webcrypto-available? true}))))

    (testing "annotate-browser-keystore-error refines keystore-locked -> ephemeral-key-lost-readonly only for orphaned ephemeral sessions"
      (let [locked-resp {"ok" false "error" "keystore-locked" "verb" "transfer"}
            orphaned (browser/annotate-browser-keystore-error locked-resp :ephemeral-readonly-orphaned)
            webauthn (browser/annotate-browser-keystore-error locked-resp :webauthn-locked)
            other-err (browser/annotate-browser-keystore-error {"ok" false "error" "insufficient-balance"} :ephemeral-readonly-orphaned)]
        (is (and (= "ephemeral-key-lost-readonly" (get orphaned "error"))
                 (= "ephemeral-readonly-orphaned" (get orphaned "keystore_security_tier"))
                 (= "keystore-locked" (get webauthn "error"))))
        (is (= "insufficient-balance" (get other-err "error")))))))
