(ns bitecho.p2b-trust-verifier-cutover-test
  "Slice P2-B (`GAP2-P2-P3-TRUST-REVOCATION-AND-VERIFIER-CUTOVER`) Strict-TDD Suite:
   1. Differential parity for DAC-v1 (`grant/verify-dac-v1` + `data/verify-dac`),
      Spend-DAC (`spend-dac/validate-and-apply-spend-dac-debit`), and
      Vault-DAC (`vault/spend-via-vault-dac`).
   2. Mixed-alias quorum deduplication via `principal/verify-threshold` (pre-rotation
      Ed25519 + post-rotation ML-DSA-65 via `rotation-registry` = max 1 vote).
   3. `principal/verify-equivocation` soundness (Ed25519, ML-DSA-65, hybrid,
      `rotation-registry`, `require-pqc-identity?`, identical-message & mismatched-signer rejection)
      plus `witness/verify-equivocation-proof` & `circle/verify-equivocation-proof?`.
   4. Static ratchets: 0 `count-valid-*` definitions in `src/`, 0 `(future ` in `cap/witness.cljc`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.witness :as witness]
            [bitecho.circles.vault :as vault]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private gen-cid (apply str (repeat 64 "a")))

(defn- seed-bytes
  [n]
  #?(:clj (let [bs (byte-array 32)]
            (dotimes [i 32] (aset bs i (unchecked-byte (mod (+ (* n 31) (* i 17) 7) 256))))
            bs)
     :cljs (let [bs (js/Uint8Array. 32)]
             (dotimes [i 32] (aset bs i (mod (+ (* n 31) (* i 17) 7) 256)))
             bs)))

(defn- ed-kp
  [n]
  (let [kp (crypto/generate-keypair (seed-bytes n))
        spki-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        pid (:principal-id (principal/derive-principal-id :ed25519 spki-hex))]
    {:public (:public kp)
     :private (:private kp)
     :spki-hex spki-hex
     :raw64-hex (subs spki-hex 24)
     :pid pid}))

(defn- pqc-kp
  [n]
  (let [prov (pqc/default-mldsa65-provider)
        res (pqc/mldsa65-keygen-deterministic (seed-bytes (+ 100 n)))
        _ (assert (:ok? res) (str "mldsa65-keygen failed: " res))
        raw-pk (:public-key res)
        spki-hex (str principal/mldsa65-spki-prefix-hex (str/lower-case (basalt/bytes->hex raw-pk)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 raw-pk))]
    {:public raw-pk
     :private (:private-key res)
     :spki-hex spki-hex
     :pid pid
     :provider prov}))

(defn- make-signed-dac-v1
  [anchor-kp agent-id {:keys [issued-epoch expires-epoch max-spend-per-epoch scopes]
                       :or {issued-epoch 10 expires-epoch 50 max-spend-per-epoch 0 scopes ["relay" "write"]}}]
  (let [base {:anchor-pubkey (:spki-hex anchor-kp)
              :agent-pubkey agent-id
              :issued-epoch issued-epoch
              :expires-epoch expires-epoch
              :max-spend-per-epoch max-spend-per-epoch
              :scopes scopes}
        canon-str (data/canonical-dac-string base)
        dac-id (data/canonical-dac-id base)
        sig (str/lower-case (basalt/bytes->hex (crypto/sign (:private anchor-kp) (fressian/utf8->bytes canon-str))))]
    (assoc base :dac-id dac-id :signature sig)))

;; =============================================================================
;; 1. DAC-v1 Differential Parity (`grant/verify-dac-v1` + `data/verify-dac`)
;; =============================================================================

(deftest dac-v1-cutover-differential-parity-test
  (let [anchor (ed-kp 1)
        agent (ed-kp 2)
        other (ed-kp 3)
        agent-pqc (pqc-kp 4)
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:spki-hex agent)
                           :prev-signer {:signer-pk (:spki-hex agent) :signer-sk (:private agent)}
                           :new-principal-id (:pid agent-pqc)
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public agent-pqc) :signer-sk (:private agent-pqc)}
                           :epoch 5}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))]
    (testing "exact legacy error strings, :expected_dac_id, never-expires, +2 skew, nil clock, rotation"
      (let [valid-dac (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 10 :expires-epoch 50 :scopes ["relay" "anchor"]})
            never-exp (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 10 :expires-epoch 0 :scopes ["relay"]})
            eq-ep (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 10 :expires-epoch 10 :scopes ["relay"]})
            bad-order (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 20 :expires-epoch 10 :scopes ["relay"]})
            self-dac (make-signed-dac-v1 anchor (:spki-hex anchor) {:issued-epoch 10 :expires-epoch 50 :scopes ["relay"]})
            opts-base {:expected-agent-pubkey (:spki-hex agent)
                       :trust-anchors #{(:spki-hex anchor)}
                       :current-epoch 10}]
        (doseq [[label dac opts expected-ok expected-err]
                [[:valid valid-dac opts-base true nil]
                 [:valid-nil-clock valid-dac (dissoc opts-base :current-epoch) true nil]
                 [:valid-inclusive-expiry valid-dac (assoc opts-base :current-epoch 50) true nil]
                 [:expired valid-dac (assoc opts-base :current-epoch 51) false "dac-expired"]
                 [:valid-plus2-skew valid-dac (assoc opts-base :current-epoch 8) true nil]
                 [:future-plus3-skew valid-dac (assoc opts-base :current-epoch 7) false "dac-future-epoch"]
                 [:never-expires-allowed never-exp opts-base true nil]
                 [:never-expires-disallowed never-exp (assoc opts-base :disallow-never-expires? true) false "dac-expired"]
                 [:equal-iss-exp eq-ep opts-base true nil]
                 [:exp-lt-iss bad-order opts-base false "dac-expired"]
                 [:revoked valid-dac (assoc opts-base :revoked-dac-ids #{(:dac-id valid-dac)}) false "dac-revoked"]
                 [:untrusted-anchor valid-dac (assoc opts-base :trust-anchors #{(:spki-hex other)}) false "dac-anchor-untrusted"]
                 [:agent-mismatch valid-dac (assoc opts-base :expected-agent-pubkey (:spki-hex other)) false "dac-agent-mismatch"]
                 [:rotated-agent valid-dac (assoc opts-base :expected-agent-pubkey (:pid agent-pqc) :rotation-registry rot-reg) true nil]
                 [:scope-allowed valid-dac (assoc opts-base :required-scope "anchor") true nil]
                 [:scope-denied valid-dac (assoc opts-base :required-scope "admin") false "dac-scope-not-permitted"]
                 [:bad-id (assoc valid-dac :dac-id (apply str (repeat 64 "0"))) opts-base false "invalid-dac-id"]
                 [:bad-sig (assoc valid-dac :signature (apply str (repeat 128 "0"))) opts-base false "invalid-dac-signature"]
                 [:self-signed self-dac (assoc opts-base :expected-agent-pubkey (:spki-hex anchor)) false "invalid-dac-keys"]
                 [:malformed "not-a-map" opts-base false "malformed-dac"]]]
          (let [r-data (data/verify-dac dac opts)
                r-grant (grant/verify-dac-v1 dac opts)]
            (is (= expected-ok (:ok? r-data)) (str "data/verify-dac " label " got " r-data))
            (is (= expected-ok (:valid? r-data)) (str "data/verify-dac :valid? " label))
            (is (= expected-err (:error r-data)) (str "data/verify-dac error " label " got " r-data))
            (is (= r-data r-grant) (str "grant/verify-dac-v1 == data/verify-dac for " label))
            (when (= :bad-id label)
              (is (= (:dac-id valid-dac) (:expected_dac_id r-data))))))))

    (testing "generative property: DAC-v1 window & skew invariants"
      (let [res (tc/quick-check
                 40
                 (prop/for-all [iss (gen/choose 0 50)
                                delta (gen/choose 0 40)
                                cur (gen/choose 0 100)]
                               (let [exp (+ iss delta)
                                     dac (make-signed-dac-v1 anchor (:spki-hex agent)
                                                             {:issued-epoch iss :expires-epoch exp :scopes ["relay"]})
                                     opts {:expected-agent-pubkey (:spki-hex agent)
                                           :trust-anchors #{(:spki-hex anchor)}
                                           :current-epoch cur}
                                     r (data/verify-dac dac opts)]
                                 (cond
                                   (and (pos? exp) (< exp cur))
                                   (and (false? (:ok? r)) (= "dac-expired" (:error r)))

                                   (> iss (+ cur 2))
                                   (and (false? (:ok? r)) (= "dac-future-epoch" (:error r)))

                                   :else
                                   (true? (:ok? r))))))]
        (is (:pass? res) (pr-str res))))))

;; =============================================================================
;; 2. Spend-DAC Verifier Cutover (`spend_dac/validate-and-apply-spend-dac-debit`)
;; =============================================================================

(deftest spend-dac-cutover-test
  (let [issuer (ed-kp 10)
        holder (ed-kp 11)
        recip (ed-kp 12)
        make-state (fn [sdac]
                     {:epoch 10
                      :ledger {(:spki-hex issuer) {:balance 100000 :seq 0 :deps []}}
                      :spend-dacs {(:dac-id sdac) sdac}})]
    (testing "unconstrained legacy Spend-DAC (:allowed-ops nil) permits all legacy ops"
      (let [sdac (spend-dac/issue-spend-dac
                  (:spki-hex issuer) (:private issuer)
                  {:dac-id "sd-unconstrained" :holder (:spki-hex holder) :cap 1000 :issued-epoch 5 :expiry-epoch 50})]
        (doseq [op [:relay-burn :artifact-put :transfer :burn-for-credit :blob-put-chunk]]
          (let [intent (spend-dac/sign-spend-dac-intent
                        (:private holder)
                        {:spend-dac-id "sd-unconstrained" :holder (:spki-hex holder) :recipient (:spki-hex recip)
                         :op op :amount 100 :burn-fee 10 :nonce (str "n-" (name op)) :epoch 10})
                res (spend-dac/validate-and-apply-spend-dac-debit (make-state sdac) intent)]
            (is (:ok? res) (str "expected op " op " to pass, got " res))))))

    (testing "exact legacy error codes across revoked, expired, disallowed op, empty ops, invalid amount, cap boundary, bad sig"
      (let [sdac (spend-dac/issue-spend-dac
                  (:spki-hex issuer) (:private issuer)
                  {:dac-id "sd-scoped" :holder (:spki-hex holder) :cap 200 :issued-epoch 5 :expiry-epoch 50
                   :allowed-ops #{:relay-burn :artifact-put}})
            mk-intent (fn [m]
                        (spend-dac/sign-spend-dac-intent
                         (:private holder)
                         (merge {:spend-dac-id "sd-scoped" :holder (:spki-hex holder) :recipient (:spki-hex recip)
                                 :op :relay-burn :amount 100 :burn-fee 50 :nonce "n1" :epoch 10}
                                m)))]
        (is (= :allowance-revoked (:error (spend-dac/validate-and-apply-spend-dac-debit
                                           (make-state (assoc sdac :revoked? true)) (mk-intent {})))))
        (is (= :allowance-expired (:error (spend-dac/validate-and-apply-spend-dac-debit
                                           (make-state sdac) (mk-intent {:epoch 50})))))
        (is (= :spend-dac-op-not-permitted (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                    (make-state sdac) (mk-intent {:op :transfer})))))
        (is (= :spend-dac-op-not-permitted (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                    (make-state (assoc sdac :allowed-ops #{})) (mk-intent {})))))
        (is (= :invalid-spend-amount (:error (spend-dac/validate-and-apply-spend-dac-debit
                                              (make-state sdac) (mk-intent {:amount 0})))))
        (is (= :invalid-spend-amount (:error (spend-dac/validate-and-apply-spend-dac-debit
                                              (make-state sdac) (mk-intent {:burn-fee -1})))))
        (is (= :invalid-holder-signature (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                  (make-state sdac) (assoc (mk-intent {}) :sig (apply str (repeat 128 "0")))))))
        (is (:ok? (spend-dac/validate-and-apply-spend-dac-debit
                   (make-state sdac) (mk-intent {:amount 150 :burn-fee 50}))))
        (is (= :allowance-cap-exceeded (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                (make-state sdac) (mk-intent {:amount 151 :burn-fee 50})))))))))

;; =============================================================================
;; 3. Vault-DAC Verifier Cutover (`vault/spend-via-vault-dac`)
;; =============================================================================

(deftest vault-dac-cutover-test
  (let [owner (ed-kp 20)
        holder (ed-kp 21)
        recip (ed-kp 22)
        base-state {:network-uri net-uri
                    :network-genesis-cid gen-cid
                    :epoch 10
                    :vaults {"v1" {:vault-id "v1"
                                   :entity-uri "bitecho.org/dev"
                                   :status :active
                                   :balance 10000
                                   :payer (:spki-hex owner)
                                   :owner-multisig {:threshold 1 :pubkeys [(:spki-hex owner)]}}}
                    :vault-spend-dacs {"vd1" {:dac-id "vd1"
                                              :vault-id "v1"
                                              :holder-pubkey (:spki-hex holder)
                                              :max-per-epoch-bps 1000 ;; 10% = 1000
                                              :issued-epoch 10
                                              :expires-epoch 50
                                              :epoch-spent {}
                                              :used-nonces {}
                                              :revoked? false}}}
        sign-spend (fn [{:keys [amount epoch nonce] :or {amount 500 epoch 10 nonce "n1"}}]
                     (let [tuple (vault/dac-spend-signing-tuple
                                  {:network-uri net-uri :network-genesis-cid gen-cid
                                   :dac-id "vd1" :vault-id "v1" :receiver (:spki-hex recip)
                                   :amount amount :epoch epoch :nonce nonce})
                           sig (str/lower-case (basalt/bytes->hex (crypto/sign-canonical (:private holder) tuple)))]
                       {:dac-id "vd1" :receiver (:spki-hex recip) :amount amount :epoch epoch :nonce nonce :signature sig}))]
    (testing "valid spend, exact bps boundary, bps+1, revoked, expired, ep < issued-epoch, precedence"
      ;; Exact 10% cap (1000 of 10000) passes
      (is (:ok? (vault/spend-via-vault-dac base-state (sign-spend {:amount 1000 :epoch 10 :nonce "n-cap"}))))
      ;; Cap + 1 fails :vault-dac-epoch-cap-exceeded
      (is (= :vault-dac-epoch-cap-exceeded
             (:error (vault/spend-via-vault-dac base-state (sign-spend {:amount 1001 :epoch 10 :nonce "n-over"})))))
      ;; Revoked -> :vault-dac-revoked
      (is (= :vault-dac-revoked
             (:error (vault/spend-via-vault-dac (assoc-in base-state [:vault-spend-dacs "vd1" :revoked?] true)
                                                (sign-spend {:amount 100})))))
      ;; Expired -> :vault-dac-expired
      (is (= :vault-dac-expired
             (:error (vault/spend-via-vault-dac base-state (sign-spend {:amount 100 :epoch 50})))))
      ;; Legacy ep < issued-epoch (e.g. ep=5 < issued-epoch=10) still allowed when < expires-epoch
      (is (:ok? (vault/spend-via-vault-dac base-state (sign-spend {:amount 100 :epoch 5 :nonce "n-early"}))))
      ;; Invalid amount -> :invalid-dac-spend-amount
      (is (= :invalid-dac-spend-amount
             (:error (vault/spend-via-vault-dac base-state (sign-spend {:amount 0})))))
      ;; Precedence: vault-not-active fires BEFORE epoch-cap-exceeded
      (is (= :vault-not-active
             (:error (vault/spend-via-vault-dac (assoc-in base-state [:vaults "v1" :status] :frozen)
                                                (sign-spend {:amount 5000})))))
      ;; Precedence: nonce-replay fires BEFORE epoch-cap-exceeded
      (is (= :vault-dac-nonce-replay
             (:error (vault/spend-via-vault-dac (assoc-in base-state [:vault-spend-dacs "vd1" :used-nonces "n-dup"] 10)
                                                (sign-spend {:amount 5000 :nonce "n-dup"})))))
      ;; Precedence: unauthorized-dac-spend fires BEFORE epoch-cap-exceeded
      (is (= :unauthorized-dac-spend
             (:error (vault/spend-via-vault-dac base-state
                                                (assoc (sign-spend {:amount 5000}) :signature (apply str (repeat 128 "0"))))))))))

;; =============================================================================
;; 4. Mixed-Alias Quorum Deduplication (`Lumen 940` anchor #2)
;; =============================================================================

(deftest mixed-alias-quorum-deduplication-test
  (let [ed1 (ed-kp 30)
        pqc1 (pqc-kp 31)
        ed2 (ed-kp 32)
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:spki-hex ed1)
                           :prev-signer {:signer-pk (:spki-hex ed1) :signer-sk (:private ed1)}
                           :new-principal-id (:pid pqc1)
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)}
                           :epoch 1}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))
        msg (fressian/utf8->bytes "quorum-payload-v1")
        sig-ed1-raw (str/lower-case (basalt/bytes->hex (crypto/sign (:private ed1) msg)))
        proof-ed1 (:proof (principal/sign-principal-proof {:signer-alg :ed25519 :signer-pk (:spki-hex ed1) :signer-sk (:private ed1)} msg))
        proof-pqc1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)} msg (:provider pqc1)))
        sig-ed2-raw (str/lower-case (basalt/bytes->hex (crypto/sign (:private ed2) msg)))]
    (testing "pre-rotation Ed25519 + post-rotation ML-DSA-65 for same principal deduplicate to 1 vote"
      (let [res (principal/verify-threshold
                 [(:spki-hex ed1) (:pid pqc1) (:spki-hex ed2)]
                 msg
                 [{:signer (:spki-hex ed1) :sig-or-proof sig-ed1-raw}
                  {:signer (:pid pqc1) :sig-or-proof proof-pqc1}
                  proof-ed1]
                 2
                 {:rotation-registry rot-reg :dsa-provider (:provider pqc1)})]
        (is (false? (:ok? res)))
        (is (= 1 (:verified-count res))))
      ;; Adding distinct second principal ed2 reaches threshold 2
      (let [res2 (principal/verify-threshold
                  [(:spki-hex ed1) (:pid pqc1) (:spki-hex ed2)]
                  msg
                  [{:signer (:spki-hex ed1) :sig-or-proof sig-ed1-raw}
                   {:signer (:pid pqc1) :sig-or-proof proof-pqc1}
                   {:signer (:spki-hex ed2) :sig-or-proof sig-ed2-raw}]
                  2
                  {:rotation-registry rot-reg :dsa-provider (:provider pqc1)})]
        (is (true? (:ok? res2)))
        (is (= 2 (:verified-count res2)))))))

;; =============================================================================
;; 5. `principal/verify-equivocation` + `witness` & `circle` Delegation
;; =============================================================================

(deftest principal-verify-equivocation-soundness-test
  (let [ed1 (ed-kp 40)
        ed2 (ed-kp 41)
        pqc1 (pqc-kp 42)
        hyb-pk {:ed25519-pk (:public ed1) :mldsa65-pk (:public pqc1)}
        hyb-sk {:ed25519-sk (:private ed1) :mldsa65-sk (:private pqc1)}
        hyb-pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 hyb-pk))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:spki-hex ed1)
                           :prev-signer {:signer-pk (:spki-hex ed1) :signer-sk (:private ed1)}
                           :new-principal-id (:pid pqc1)
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)}
                           :epoch 3}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))
        m1 ["bitecho-subnet-merkle-witness-v1" "bitecho.org/dev" 10 (apply str (repeat 64 "1"))]
        m2 ["bitecho-subnet-merkle-witness-v1" "bitecho.org/dev" 10 (apply str (repeat 64 "2"))]
        b1 (crypto/canonical-signing-bytes m1)
        b2 (crypto/canonical-signing-bytes m2)]
    (testing "Ed25519 raw & v1, ML-DSA-65 raw SPKI & v1, Hybrid, rotation-registry, require-pqc-identity?"
      (let [s1-ed (str/lower-case (basalt/bytes->hex (crypto/sign (:private ed1) b1)))
            s2-ed (str/lower-case (basalt/bytes->hex (crypto/sign (:private ed1) b2)))
            s2-other (str/lower-case (basalt/bytes->hex (crypto/sign (:private ed2) b2)))
            s1-pqc-raw (str/lower-case (basalt/bytes->hex (:signature (pqc/mldsa65-sign (:provider pqc1) (:private pqc1) b1))))
            s2-pqc-raw (str/lower-case (basalt/bytes->hex (:signature (pqc/mldsa65-sign (:provider pqc1) (:private pqc1) b2))))
            p1-pqc (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)} b1 (:provider pqc1)))
            p2-pqc (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)} b2 (:provider pqc1)))
            p1-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk hyb-pk :signer-sk hyb-sk} b1 (:provider pqc1)))
            p2-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk hyb-pk :signer-sk hyb-sk} b2 (:provider pqc1)))]
        ;; Ed25519 valid
        (is (:ok? (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m2 s2-ed {})))
        ;; Ed25519 rejected under require-pqc-identity? true
        (is (false? (:ok? (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m2 s2-ed {:require-pqc-identity? true}))))
        ;; Identical messages rejected (even distinct byte arrays!)
        (is (= :equivocation-identical-messages
               (:error (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m1 s1-ed {}))))
        (is (= :equivocation-identical-messages
               (:error (principal/verify-equivocation (:spki-hex ed1)
                                                      (crypto/canonical-signing-bytes m1) s1-ed
                                                      (crypto/canonical-signing-bytes m1) s1-ed {}))))
        ;; Mismatched signer rejected
        (is (false? (:ok? (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m2 s2-other {}))))
        ;; ML-DSA-65 raw SPKI & v1 proof accepted (including under require-pqc-identity? true)
        (is (:ok? (principal/verify-equivocation (:spki-hex pqc1) m1 s1-pqc-raw m2 s2-pqc-raw
                                                 {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        (is (:ok? (principal/verify-equivocation (:pid pqc1) b1 p1-pqc b2 p2-pqc
                                                 {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        ;; Hybrid accepted under require-pqc-identity? true
        (is (:ok? (principal/verify-equivocation hyb-pid b1 p1-hyb b2 p2-hyb
                                                 {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        ;; Cross-rotation equivocation (pre-rotation Ed25519 on m1 + post-rotation ML-DSA-65 on m2)
        (is (:ok? (principal/verify-equivocation (:pid pqc1) m1 s1-ed m2 p2-pqc
                                                 {:rotation-registry rot-reg :dsa-provider (:provider pqc1)})))
        ;; Witness & Circle equivocation helpers delegate cleanly
        (is (:ok? (witness/verify-equivocation-proof
                   {:pubkey (:spki-hex pqc1) :msg1 m1 :sig1 s1-pqc-raw :msg2 m2 :sig2 s2-pqc-raw}
                   {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        (is (true? (circle/verify-equivocation-proof?
                    {:validator-pubkey (:spki-hex ed1) :epoch 10 :message-1 m1 :sig-1 s1-ed :message-2 m2 :sig-2 s2-ed})))))))

;; =============================================================================
;; 6. Static Ratchets (JVM)
;; =============================================================================

#?(:clj
   (deftest static-p2b-ratchets-test
     (let [src-files (->> (file-seq (io/file "src"))
                          (filter #(and (.isFile ^java.io.File %)
                                        (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                            (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                            (str/ends-with? (.getName ^java.io.File %) ".cljs")))))
           count-valid-hits (for [^java.io.File f src-files
                                  :let [txt (slurp f)]
                                  :when (re-find #"\(defn-?\s+count-valid-" txt)]
                              (.getPath f))
           witness-txt (slurp (io/file "src/bitecho/cap/witness.cljc"))]
       (is (empty? count-valid-hits)
           (str "Expected 0 count-valid-* definitions in src/, found: " (vec count-valid-hits)))
       (is (nil? (re-find #"\(future\s+" witness-txt))
           "Expected 0 (future ...) calls in src/bitecho/cap/witness.cljc")
       (is (nil? (re-find #"\(defn-?\s+verify-dac\b" (slurp (io/file "src/bitecho/hub/messaging.cljc")))))
       (is (nil? (re-find #"\(defn-?\s+verify-dac-local\b" (slurp (io/file "src/bitecho/hub/sync.cljc")))))
       (is (nil? (re-find #"\(defn-?\s+verify-dac-credential\b" (slurp (io/file "src/bitecho/core/subnet.cljc"))))))))
