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
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.test :refer [deftest is]]
               :cljs [cljs.test :refer-macros [deftest is]])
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
        ech1-addr (crypto/pubkey->bech32m (:public kp))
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
;; 1. resolve-counterparty & exec-transfer Target Parity
;; =============================================================================

(defspec ^{:doc "Generative property: all 6 valid counterparty formats (ech1, echp1, spki, raw, petname, @petname) resolve and transfer cleanly."}
  prop-resolve-counterparty-and-transfer-valid-targets 30
  (let [alice (make-test-identity)]
    (prop/for-all [raw-bytes-vec gen-32-bytes-vec
                   target-kind (gen/elements [:ech1 :echp1 :spki :raw :petname :at-petname])
                   amount (gen/choose 1 10000)]
                  (let [raw-hex (valid-hex-64-from-bytes raw-bytes-vec)
                        spki-hex (str spki-prefix raw-hex)
                        spki-bytes (basalt/hex->bytes spki-hex)
                        ech1-addr (crypto/pubkey->bech32m spki-bytes)
                        echp1-addr (:principal-id (principal/derive-principal-id :ed25519 spki-bytes))
                        st (make-funded-light-state alice :petnames {"peer-x" spki-hex})
                        [target expected] (case target-kind
                                            :ech1 [ech1-addr spki-hex]
                                            :echp1 [echp1-addr echp1-addr]
                                            :spki [spki-hex spki-hex]
                                            :raw [raw-hex spki-hex]
                                            :petname ["peer-x" spki-hex]
                                            :at-petname ["@peer-x" spki-hex])
                        resolved (hub-common/resolve-counterparty st target)
                        tx-res (hub-dispatch/handle-command st {"cmd" "transfer" "receiver" target "amount" amount} (:priv alice))]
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
                        tx-res (hub-dispatch/handle-command st {"cmd" "transfer" "receiver" bad-target "amount" 100} (:priv alice))]
                    (and (false? (:ok? resolved))
                         (string? (:error resolved))
                         (false? (hub-common/fx-reply tx-res "ok"))
                         (empty? (hub-common/fx-envelopes tx-res)))))))

;; =============================================================================
;; 2. Fail-Closed `(nil? privkey-bytes)` Guard Across Signing Verbs
;; =============================================================================

(deftest import-poll-locked-keystore-skips-ack-with-diagnose-test
  (let [alice (make-test-identity)
        st0 (make-funded-light-state alice)
        dummy-hex (basalt/bytes->hex (fressian/utf8->bytes "dummy-poll-envelope"))
        res (hub-dispatch/handle-command
             st0 {"cmd" "import-poll" "json" (str "{\"messages\":[{\"relay_seq\":5,\"envelope_hex\":\"" dummy-hex "\"}]}")} nil)]
    (is (and (true? (hub-common/fx-reply res "ok"))
             (= 1 (hub-common/fx-reply res "imported_count"))
             (= 5 (hub-common/fx-reply res "last_relay_seq"))
             (not (contains? (hub-common/fx-reply res) "ack_request"))
             (= 1 (get-in res [:state :diagnostics :keystore-locked-ack-skipped]))
             (boolean (some #(and (= :fx/diagnose (:fx/type %)) (= :keystore-locked-ack-skipped (:reason %))) (:effects res)))))))

(defspec ^{:doc "Generative property: locked signing command sequences increment :keystore-locked-write-rejected monotonically."}
  prop-nil-privkey-signing-sequence-monotonic-diagnose 30
  (let [alice (make-test-identity)
        bob (make-test-identity)
        d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "gen-secret")))
        st0 (-> (make-funded-light-state alice)
                (assoc-in [:escrows "e1"]
                          {:escrow-id "e1" :payer (:spki-hex alice) :receiver (:spki-hex bob)
                           :amount 500 :deliverable-hash d-hash :created-epoch 1 :expires-epoch 2 :status :locked}))
        signing-cmds [{"cmd" "transfer" "receiver" (:spki-hex bob) "amount" 100}
                      {"cmd" "settle-intent" "receiver" (:spki-hex bob) "amount" 100}
                      {"cmd" "lock-intent" "receiver" (:spki-hex bob) "amount" 100 "deliverable_hash" d-hash "expires_epoch" 20}
                      {"cmd" "release-intent" "escrow_id" "e1" "preimage" "gen-secret"}
                      {"cmd" "refund-intent" "escrow_id" "e1"}]]
    (prop/for-all [seq-cmds (gen/vector (gen/elements signing-cmds) 1 12)]
                  (let [final (reduce (fn [{:keys [st ok-all?]} cmd]
                                        (let [res (hub-dispatch/handle-command st cmd nil)
                                              prev-cnt (long (or (get-in st [:diagnostics :keystore-locked-write-rejected]) 0))
                                              next-cnt (long (or (get-in res [:state :diagnostics :keystore-locked-write-rejected]) 0))]
                                          {:st (:state res)
                                           :ok-all? (and ok-all?
                                                         (false? (hub-common/fx-reply res "ok"))
                                                         (= "keystore-locked" (hub-common/fx-reply res "error"))
                                                         (empty? (hub-common/fx-envelopes res))
                                                         (= (inc prev-cnt) next-cnt))}))
                                      {:st st0 :ok-all? true}
                                      seq-cmds)]
                    (and (:ok-all? final)
                         (= (count seq-cmds) (get-in final [:st :diagnostics :keystore-locked-write-rejected]))
                         (= (get-in st0 [:account :spendable]) (get-in final [:st :account :spendable])))))))

;; =============================================================================
;; 3. Per-Verb `--help` in `browser/dispatch-browser-cli` & `exec-browser-cli`
;; =============================================================================

(defspec ^{:doc "Generative property: per-verb --help / -h / h / nested args returns structured help without mutating state or emitting envelopes, even when unlocked."}
  prop-browser-cli-per-verb-help-never-mutates-or-fails 40
  (let [alice (make-test-identity)
        bob (make-test-identity)
        st0 {:light-state (make-funded-light-state alice)}
        supported-verbs (vec (sort (keep (fn [[v e]] (when (= :supported (:support e)) v))
                                         schema/browser-cli-verb-inventory)))]
    (prop/for-all [verb (gen/elements supported-verbs)
                   help-map (gen/elements [{"help" true} {:help true} {"help" "true"} {"help" "1"}
                                           {"-h" true} {"h" "true"} {"args" {"help" true}}])
                   unlocked? gen/boolean]
                  (let [sk (when unlocked? (:priv alice))
                        params (assoc help-map "receiver" (:spki-hex bob) "amount" 100)
                        res (browser/dispatch-browser-cli st0 verb params sk)
                        res-exec (browser/exec-browser-cli st0 (str "transfer -h --receiver " (:spki-hex bob) " --amount 100") sk)]
                    (and (every? true? (map schema/help-flag-truthy? [true "true" "TRUE" "1"]))
                         (not-any? true? (map schema/help-flag-truthy? [false "false" "0" nil ""]))
                         (true? (:ok? res))
                         (true? (hub-common/fx-reply res "help"))
                         (= verb (hub-common/fx-reply res "verb"))
                         (empty? (hub-common/fx-envelopes res))
                         (= st0 (:state res))
                         (true? (:ok? res-exec))
                         (true? (hub-common/fx-reply res-exec "help"))
                         (empty? (hub-common/fx-envelopes res-exec))
                         (= st0 (:state res-exec)))))))

;; =============================================================================
;; 4. Honest Browser Keystore Tier Classification & Error Refinement
;; =============================================================================

(deftest honest-browser-keystore-tier-classification-test
  (let [alice (make-test-identity)
        both {:webauthn-available? true :webcrypto-available? true}]
    (is (contains? kp/security-tiers :ephemeral-readonly-orphaned))
    (doseq [[exp st env]
            [[:webauthn-locked {:keypair {:public-key (:pub alice) :private-key nil} :webauthn {:credential-id "cred-123"}} both]
             [:ephemeral-readonly-orphaned {:keypair {:public-key (:pub alice) :private-key nil}} both]
             [:ephemeral-readonly-orphaned {:keypair {:public-key (:pub alice) :private-key nil} :webauthn {:credential-id nil}} {:webauthn-available? false :webcrypto-available? false}]
             [:ephemeral-readonly-orphaned {:keypair {:public-key (:pub alice) :private-key nil} :keystore-security-tier :ephemeral-memory} both]
             [:webauthn-locked {:keypair {:public-key (:pub alice) :private-key nil} :keystore-security-tier :webauthn-prf-non-extractable :webauthn {:credential-id "cred-123"}} both]
             [:ephemeral-memory {:keypair {:public-key (:pub alice) :private-key (:priv alice)}} both]
             [:webauthn-prf-non-extractable {:keypair {:public-key (:pub alice) :private-key (:priv alice)} :webauthn {:prf-active? true :credential-id "cred-123"}} both]
             [:webcrypto-non-extractable {:keypair {:public-key (:pub alice) :private-key (:priv alice)} :webcrypto-non-extractable? true} {:webauthn-available? false :webcrypto-available? true}]]]
      (is (= exp (browser/classify-browser-keystore-tier st env))))
    (let [locked {"ok" false "error" "keystore-locked" "verb" "transfer"}
          orphaned (browser/annotate-browser-keystore-error locked :ephemeral-readonly-orphaned)]
      (is (= ["ephemeral-key-lost-readonly" "ephemeral-readonly-orphaned" "keystore-locked" "insufficient-balance"]
             [(get orphaned "error") (get orphaned "keystore_security_tier")
              (get (browser/annotate-browser-keystore-error locked :webauthn-locked) "error")
              (get (browser/annotate-browser-keystore-error {"ok" false "error" "insufficient-balance"} :ephemeral-readonly-orphaned) "error")])))))
