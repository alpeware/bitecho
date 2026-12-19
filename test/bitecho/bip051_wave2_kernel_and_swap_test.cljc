(ns bitecho.bip051-wave2-kernel-and-swap-test
  "Strict-TDD generative & adversarial suite for BIP-051 Wave 2:
   - Closes ALL Wave 1 review flags (Vector L1/L2, Axiom M1/L1/L2, Lumen M1/L1/L2/L3).
   - S-BIP051-R2x: Deterministic two-domain cross-ledger HTLC settlement trace gating
     `:bridge/htlc-{lock,claim,refund}` kernel verbs.
   - S-BIP051-R5: Atomic same-ledger `:bridge/swap` via `bitecho.kernel/step-one` with
     maker escrow verification (`:fx-escrow-insufficient`), single-use `quote-id`
     consumption (`:fx-quote-already-consumed`), bounded TTL (`:fx-quote-ttl-exceeded`),
     strict conservation across both assets, and `:bridge-preimages` `:persist/save` rejection."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.fx :as fx]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private token-asset
  ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" :TOKEN])

(def ^:private subnet-b-asset
  ["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" :BTOK])

(def ^:private net-uri "bitecho://testnet")
(def ^:private sub-id "bitecho.org/bridge-test")

(def ^:private operator-pk
  "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111")

(def ^:private treasury-pk
  "302a300506032b65700321002222222222222222222222222222222222222222222222222222222222222222")

(defn- make-kp
  []
  (let [kp (crypto/generate-keypair)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-signed-quote
  [kp overrides]
  (let [base (merge {:entity/type :bridge/quote
                     :network-uri net-uri
                     :subnet-id sub-id
                     :quote-id "q-w2-1"
                     :maker (:pub-hex kp)
                     :asset-in :ECHO
                     :asset-out token-asset
                     :rate-num 3
                     :rate-den 2
                     :min-amt 10
                     :max-amt 10000
                     :expiry-epoch 150
                     :fee-bps 100}
                    overrides)
        sig (basalt/bytes->hex (crypto/sign-canonical (:private kp) (fx/quote-signing-tuple base)))]
    (assoc base :signature sig)))

(defn- total-fx-supply
  [ledger asset-id]
  (let [bal-sum (reduce-kv (fn [acc [_ a] v] (if (= a asset-id) (+ acc v) acc)) 0 (:balances ledger))
        esc-sum (reduce-kv (fn [acc [_ a] v] (if (= a asset-id) (+ acc v) acc)) 0 (:escrow ledger))
        burned (long (get-in ledger [:burned asset-id] 0))]
    (+ bal-sum esc-sum burned)))

(defn- total-htlc-supply
  [ledger asset-id]
  (let [bal-sum (reduce-kv (fn [acc [_ a] v] (if (= a asset-id) (+ acc v) acc)) 0 (:balances ledger))
        locked-sum (reduce-kv (fn [acc _ entry]
                                (if (and (= :locked (:status entry)) (= asset-id (:asset-id entry)))
                                  (+ acc (:amount entry))
                                  acc))
                              0
                              (:htlcs ledger))]
    (+ bal-sum locked-sum)))

;; =============================================================================
;; 1. Wave 1 Review Flag Closures (Vector L1/L2, Axiom M1/L1/L2, Lumen M1/L1/L2/L3)
;; =============================================================================

(deftest wave1-review-flags-closed-test
  (let [maker-kp (make-kp)
        taker-kp (make-kp)
        maker (:pub-hex maker-kp)
        taker (:pub-hex taker-kp)]
    (testing "Vector L1 & Lumen M1: malformed/nil rate, min-out-amt, blank domain fail closed without throwing"
      (let [q-nil-rate {:entity/type :bridge/quote
                        :network-uri net-uri :subnet-id sub-id
                        :quote-id "q-nil" :maker maker
                        :asset-in :ECHO :asset-out token-asset
                        :rate-num nil :rate-den 2
                        :min-amt 10 :max-amt 100 :expiry-epoch 150 :fee-bps 0
                        :signature "deadbeef"}
            r1 (fx/evaluate-quote q-nil-rate {:in-amt 20 :min-out-amt 1}
                                  {:network-uri net-uri :subnet-id sub-id :current-epoch 100})
            q-valid (make-signed-quote maker-kp {:quote-id "q-slip"})
            r-nil-min (fx/evaluate-quote q-valid {:in-amt 20 :min-out-amt nil}
                                         {:network-uri net-uri :subnet-id sub-id :current-epoch 100})
            r-neg-min (fx/evaluate-quote q-valid {:in-amt 20 :min-out-amt -5}
                                         {:network-uri net-uri :subnet-id sub-id :current-epoch 100})
            r-str-min (fx/evaluate-quote q-valid {:in-amt 20 :min-out-amt "bad"}
                                         {:network-uri net-uri :subnet-id sub-id :current-epoch 100})
            r-nil-domain (fx/evaluate-quote (assoc q-valid :network-uri nil :subnet-id nil)
                                            {:in-amt 20 :min-out-amt 1}
                                            {:network-uri nil :subnet-id nil :current-epoch 100})
            r-ttl (fx/evaluate-quote (make-signed-quote maker-kp {:quote-id "q-ttl" :expiry-epoch 500})
                                     {:in-amt 20 :min-out-amt 1}
                                     {:network-uri net-uri :subnet-id sub-id :current-epoch 100})]
        (is (false? (:ok? r1)))
        (is (= :fx-rate-out-of-range (:error r1)))
        (is (= :fx-invalid-min-out-amt (:error r-nil-min)))
        (is (= :fx-invalid-min-out-amt (:error r-neg-min)))
        (is (= :fx-invalid-min-out-amt (:error r-str-min)))
        (is (= :fx-quote-domain-mismatch (:error r-nil-domain)))
        (is (= :fx-quote-ttl-exceeded (:error r-ttl)))))

    (testing "Lumen L1/L2 & Vector L2: HTLC safety-delta non-integer, negative epochs, credit overflow, active cap & prune"
      (let [bad-delta (htlc/validate-swap-timelocks {:current-epoch 10 :timelock-in 50 :timelock-out 20
                                                     :safety-delta-epochs "bad"})
            preimage (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
            hl (str/lower-case (crypto/sha256-hex preimage))
            l0 (htlc/init-htlc-ledger {[maker :ECHO] 1000
                                       [taker :ECHO] (- receipt/max-safe-integer 5)})
            neg-lock (htlc/lock-htlc l0 {:htlc-id "h-neg" :sender maker :receiver taker
                                         :asset-id :ECHO :amount 10 :hashlock hl
                                         :timelock-epoch -5 :current-epoch -10})
            ok-lock (htlc/lock-htlc l0 {:htlc-id "h-ovf" :sender maker :receiver taker
                                        :asset-id :ECHO :amount 10 :hashlock hl
                                        :timelock-epoch 20 :current-epoch 10})
            ovf-claim (htlc/claim-htlc (:ledger ok-lock)
                                       {:htlc-id "h-ovf" :caller taker :preimage preimage :current-epoch 15})]
        (is (= :htlc-invalid-timelock (:error bad-delta)))
        (is (= :htlc-invalid-timelock (:error neg-lock)))
        (is (:ok? ok-lock))
        (is (= :htlc-balance-overflow (:error ovf-claim)))
        ;; Per-principal active cap + prune-settled-htlcs
        (let [l-cap (htlc/init-htlc-ledger {[maker :ECHO] 10000})
              p1 (fressian/utf8->bytes "11111111111111111111111111111111")
              h1 (str/lower-case (crypto/sha256-hex p1))
              r-a (htlc/lock-htlc l-cap {:htlc-id "h-1" :sender maker :receiver taker
                                         :asset-id :ECHO :amount 10 :hashlock h1
                                         :timelock-epoch 20 :current-epoch 10 :max-active-per-principal 1})
              p2 (fressian/utf8->bytes "22222222222222222222222222222222")
              h2 (str/lower-case (crypto/sha256-hex p2))
              r-b (htlc/lock-htlc (:ledger r-a) {:htlc-id "h-2" :sender maker :receiver taker
                                                 :asset-id :ECHO :amount 10 :hashlock h2
                                                 :timelock-epoch 20 :current-epoch 10 :max-active-per-principal 1})
              claimed (htlc/claim-htlc (:ledger r-a) {:htlc-id "h-1" :caller taker :preimage p1 :current-epoch 12})
              pruned (htlc/prune-settled-htlcs (:ledger claimed) {:current-epoch 100 :retain-epochs 10})]
          (is (:ok? r-a))
          (is (= :htlc-active-cap-exceeded (:error r-b)))
          (is (:ok? claimed))
          (is (not (contains? (:htlcs pruned) "h-1")))
          ;; Used hashlock remains recorded to prevent replay after pruning
          (is (contains? (:used-hashlocks pruned) h1)))))

    (testing "Axiom L2 & Lumen L3: transition duplicate swap, in-flight cap, and authorized :bump-generation"
      (let [c0 (htlc/init-bridge-conn {:generation 1 :max-in-flight 1})
            [c1 fx1] (htlc/transition c0 {:type :bump-generation})
            [c2 fx2] (htlc/transition c1 {:type :register-swap :swap-id "s1" :generation 1})
            [c3 fx3] (htlc/transition c2 {:type :register-swap :swap-id "s1" :generation 1})
            [c4 fx4] (htlc/transition c3 {:type :register-swap :swap-id "s2" :generation 1})
            [c5 fx5] (htlc/transition c4 {:type :bump-generation :authorized? true})]
        (is (= 1 (:generation c1)))
        (is (= :unauthorized-generation-bump (:code (first fx1))))
        (is (empty? fx2))
        (is (= :duplicate-bridge-swap (:code (first fx3))))
        (is (= :bridge-in-flight-cap-exceeded (:code (first fx4))))
        (is (= 2 (:generation c5)))
        (is (empty? fx5))))))

;; =============================================================================
;; 2. S-BIP051-R2x: Deterministic Two-Domain Cross-Ledger HTLC Settlement Trace
;; =============================================================================

(deftest s-bip051-r2x-two-domain-cross-ledger-htlc-trace-test
  (testing "S-BIP051-R2x: Domain A (ECHO) <-> Domain B (BTOK) atomic HTLC via kernel/step-one"
    (let [alice-kp (make-kp)
          bob-kp (make-kp)
          alice (:pub-hex alice-kp)
          bob (:pub-hex bob-kp)
          preimage (fressian/utf8->bytes "s-bip051-r2x-secret-preimage-32b")
          hashlock (str/lower-case (crypto/sha256-hex preimage))
          tl-check (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-in 140 :timelock-out 120})
          ;; Two independent domain kernel states
          k-a0 (kernel/init-kernel-state {:bridge/htlc (htlc/init-htlc-ledger {[alice :ECHO] 5000})})
          k-b0 (kernel/init-kernel-state {:bridge/htlc (htlc/init-htlc-ledger {[bob subnet-b-asset] 8000})})
          ;; Step 1: Alice locks 1000 ECHO on Domain A (timelock 140)
          [k-a1 fx-a1] (kernel/step-one k-a0 {:op :bridge/htlc-lock
                                              :genesis-cid genesis-cid
                                              :htlc-id "domA-1"
                                              :sender alice :receiver bob
                                              :asset-id :ECHO :amount 1000
                                              :hashlock hashlock
                                              :timelock-epoch 140 :current-epoch 100
                                              :pair-role :initiator})
          ;; Step 2: Bob locks 1500 BTOK on Domain B (timelock 120, safety delta = 20 >= 16)
          [k-b1 fx-b1] (kernel/step-one k-b0 {:op :bridge/htlc-lock
                                              :genesis-cid genesis-cid
                                              :htlc-id "domB-1"
                                              :sender bob :receiver alice
                                              :asset-id subnet-b-asset :amount 1500
                                              :hashlock hashlock
                                              :timelock-epoch 120 :current-epoch 102
                                              :pair-role :responder})
          ;; Step 3: Alice reveals preimage to claim 1500 BTOK on Domain B (epoch 115 < 120)
          [k-b2 fx-b2] (kernel/step-one k-b1 {:op :bridge/htlc-claim
                                              :genesis-cid genesis-cid
                                              :htlc-id "domB-1"
                                              :caller alice :preimage preimage :current-epoch 115})
          ;; Step 4: Bob observes preimage and claims 1000 ECHO on Domain A (epoch 125 < 140)
          [k-a2 fx-a2] (kernel/step-one k-a1 {:op :bridge/htlc-claim
                                              :genesis-cid genesis-cid
                                              :htlc-id "domA-1"
                                              :caller bob :preimage preimage :current-epoch 125})
          ;; Step 5: Late refund attempt on already-claimed HTLC fails closed with counted :fx/diagnose
          [k-a3 fx-a3] (kernel/step-one k-a2 {:op :bridge/htlc-refund
                                              :genesis-cid genesis-cid
                                              :htlc-id "domA-1"
                                              :current-epoch 150})]
      (is (:ok? tl-check))
      (is (= :fx/telemetry (:fx/type (first fx-a1))))
      (is (= :fx/telemetry (:fx/type (first fx-b1))))
      (is (= :fx/telemetry (:fx/type (first fx-b2))))
      (is (= :fx/telemetry (:fx/type (first fx-a2))))
      (is (= :fx/diagnose (:fx/type (first fx-a3))))
      (is (= :htlc-already-settled (:code (first fx-a3))))
      (is (= 1 (get-in k-a3 [:diagnostics :dropped])))
      ;; Final balances & exact supply conservation across BOTH domains
      (is (= 4000 (get-in k-a2 [:durable :bridge/htlc :balances [alice :ECHO]])))
      (is (= 1000 (get-in k-a2 [:durable :bridge/htlc :balances [bob :ECHO]])))
      (is (= 5000 (total-htlc-supply (get-in k-a2 [:durable :bridge/htlc]) :ECHO)))
      (is (= 6500 (get-in k-b2 [:durable :bridge/htlc :balances [bob subnet-b-asset]])))
      (is (= 1500 (get-in k-b2 [:durable :bridge/htlc :balances [alice subnet-b-asset]])))
      (is (= 8000 (total-htlc-supply (get-in k-b2 [:durable :bridge/htlc]) subnet-b-asset)))
      ;; Zero preimage persisted in either domain's durable state
      (is (empty? (schema/find-forbidden-persist-keys (:durable k-a2))))
      (is (empty? (schema/find-forbidden-persist-keys (:durable k-b2))))
      ;; Kernel :persist/save rejects :bridge-preimages fail-closed
      (let [[k-sec fx-sec] (kernel/step-one k-a3 {:op :persist/save
                                                  :genesis-cid genesis-cid
                                                  :payload {:bridge-preimages {"domA-1" preimage}}})]
        (is (= :secret-persist-rejected (:code (first fx-sec))))
        (is (= 2 (get-in k-sec [:diagnostics :dropped])))))))

;; =============================================================================
;; 3. S-BIP051-R5: Generative Atomic `:bridge/swap` Kernel Conservation & Replay
;; =============================================================================

(deftest s-bip051-r5-atomic-bridge-swap-kernel-prop-test
  (let [maker-kp (make-kp)
        taker-kp (make-kp)
        maker (:pub-hex maker-kp)
        taker (:pub-hex taker-kp)
        res (tc/quick-check
             40
             (prop/for-all [in-amt (gen/choose 100 5000)
                            rate-num (gen/choose 1 20)
                            rate-den (gen/choose 1 20)
                            fee-bps (gen/choose 0 500)]
                           (let [conv (fx/convert-amount in-amt rate-num rate-den)]
                             (if-not (:ok? conv)
                               true
                               (let [out-gross (:out-amt conv)
                                     q (make-signed-quote maker-kp
                                                          {:quote-id (str "q-" in-amt "-" rate-num "-" rate-den "-" fee-bps)
                                                           :rate-num rate-num :rate-den rate-den
                                                           :min-amt 1 :max-amt 10000
                                                           :expiry-epoch 200 :fee-bps fee-bps})
                                     init-echo 20000
                                     init-tok (+ out-gross 5000)
                                     k0 (kernel/init-kernel-state
                                         {:bridge/fx (fx/init-fx-ledger
                                                      {:balances {[taker :ECHO] init-echo
                                                                  [maker token-asset] init-tok}})})
                                     ;; Before maker locks escrow, swap MUST fail closed with :fx-escrow-insufficient
                                     [k-no-esc fx-no-esc]
                                     (kernel/step-one k0 {:op :bridge/swap
                                                          :genesis-cid genesis-cid
                                                          :quote q
                                                          :taker taker
                                                          :in-amt in-amt
                                                          :min-out-amt 1
                                                          :network-uri net-uri
                                                          :subnet-id sub-id
                                                          :current-epoch 100
                                                          :operator operator-pk
                                                          :subnet-treasury treasury-pk})
                                     ;; Lock maker escrow
                                     [k1 _] (kernel/step-one k0 {:op :bridge/escrow-lock
                                                                 :genesis-cid genesis-cid
                                                                 :maker maker
                                                                 :asset-id token-asset
                                                                 :amount out-gross})
                                     ;; Execute atomic swap
                                     [k2 fx2] (kernel/step-one k1 {:op :bridge/swap
                                                                   :genesis-cid genesis-cid
                                                                   :quote q
                                                                   :taker taker
                                                                   :in-amt in-amt
                                                                   :min-out-amt 1
                                                                   :network-uri net-uri
                                                                   :subnet-id sub-id
                                                                   :current-epoch 100
                                                                   :operator operator-pk
                                                                   :subnet-treasury treasury-pk})
                                     ;; Replay same quote MUST fail closed with :fx-quote-already-consumed
                                     [k3 fx3] (kernel/step-one k2 {:op :bridge/swap
                                                                   :genesis-cid genesis-cid
                                                                   :quote q
                                                                   :taker taker
                                                                   :in-amt in-amt
                                                                   :min-out-amt 1
                                                                   :network-uri net-uri
                                                                   :subnet-id sub-id
                                                                   :current-epoch 101
                                                                   :operator operator-pk
                                                                   :subnet-treasury treasury-pk})
                                     fx-ledger (get-in k2 [:durable :bridge/fx])]
                                 (and (= :fx-escrow-insufficient (:code (first fx-no-esc)))
                                      (= init-echo (total-fx-supply (get-in k-no-esc [:durable :bridge/fx]) :ECHO))
                                      (= :fx/telemetry (:fx/type (first fx2)))
                                      (= init-echo (total-fx-supply fx-ledger :ECHO))
                                      (= init-tok (total-fx-supply fx-ledger token-asset))
                                      (= in-amt (get-in fx-ledger [:balances [maker :ECHO]]))
                                      (= :fx-quote-already-consumed (:code (first fx3)))
                                      (= 1 (get-in k3 [:diagnostics :dropped]))))))))]
    (is (:pass? res) (pr-str res))))

(deftest bridge-schema-verb-registry-test
  (testing "schema/verb-registry registers all 6 canonical :bridge/* verbs"
    (doseq [op [:bridge/escrow-lock :bridge/escrow-unlock :bridge/swap
                :bridge/htlc-lock :bridge/htlc-claim :bridge/htlc-refund]]
      (is (contains? schema/verb-registry op) (str "Missing verb: " op)))))

(deftest wave2-hardening-axiom-m1-l1-l2-l3-test
  (let [maker-kp (make-kp)
        taker-kp (make-kp)
        maker (:pub-hex maker-kp)
        taker (:pub-hex taker-kp)]
    (testing "Axiom/Lumen L1: aliased taker == operator == treasury aggregates credits before safe-add overflow check"
      (let [q (make-signed-quote maker-kp {:quote-id "q-alias-ovf" :rate-num 1 :rate-den 1
                                           :min-amt 10 :max-amt 1000 :expiry-epoch 150 :fee-bps 1000})
            ;; out-gross=100, fee=10 -> out-net=90, operator+treasury credits add onto taker
            ;; Pre-state balance = MAX - 92: individual legs (90, <=5, <=5) pass alone,
            ;; but aggregated sum exceeds MAX_SAFE_INTEGER and MUST fail closed!
            l0 (fx/init-fx-ledger {:balances {[taker :ECHO] 1000
                                              [taker token-asset] (- receipt/max-safe-integer 92)}
                                   :escrow {[maker token-asset] 1000}})
            res (fx/execute-atomic-swap l0 q
                                        {:taker taker :in-amt 100 :min-out-amt 1
                                         :operator taker :subnet-treasury taker}
                                        {:network-uri net-uri :subnet-id sub-id :current-epoch 100})]
        (is (false? (:ok? res)))
        (is (= :fx-balance-overflow (:error res)))))

    (testing "Axiom L2: expiry-based pruning of :consumed-quotes and :used-hashlocks"
      (let [q (make-signed-quote maker-kp {:quote-id "q-prune-1" :expiry-epoch 120})
            l0 (fx/init-fx-ledger {:balances {[taker :ECHO] 500}
                                   :escrow {[maker token-asset] 1000}})
            r1 (fx/execute-atomic-swap l0 q {:taker taker :in-amt 100 :min-out-amt 1}
                                       {:network-uri net-uri :subnet-id sub-id :current-epoch 100})
            pruned-before (fx/prune-consumed-quotes (:ledger r1) {:current-epoch 120})
            pruned-after (fx/prune-consumed-quotes (:ledger r1) {:current-epoch 121})]
        (is (:ok? r1))
        (is (contains? (:consumed-quotes pruned-before) "q-prune-1"))
        (is (not (contains? (:consumed-quotes pruned-after) "q-prune-1"))))
      (let [p1 (fressian/utf8->bytes "33333333333333333333333333333333")
            h1 (str/lower-case (crypto/sha256-hex p1))
            hl0 (htlc/init-htlc-ledger {[maker :ECHO] 500})
            lk (htlc/lock-htlc hl0 {:htlc-id "hp-1" :sender maker :receiver taker
                                    :asset-id :ECHO :amount 100 :hashlock h1
                                    :timelock-epoch 120 :current-epoch 100})
            cl (htlc/claim-htlc (:ledger lk) {:htlc-id "hp-1" :caller taker :preimage p1 :current-epoch 110})
            pruned (htlc/prune-settled-htlcs (:ledger cl) {:current-epoch 136 :retain-epochs 5 :prune-expired-hashlocks? true})
            not-yet-pruned (htlc/prune-settled-htlcs (:ledger cl) {:current-epoch 130 :retain-epochs 0 :prune-expired-hashlocks? true})]
        (is (:ok? cl))
        ;; Axiom seq 2661 L3: retain-epochs clamped to >= min-safety-delta-epochs (16)
        (is (contains? (:used-hashlocks not-yet-pruned) h1))
        (is (not (contains? (:used-hashlocks pruned) h1)))))

    (testing "Axiom seq 2661 L1: init-fx-ledger & init-htlc-ledger merge-sum colliding case-variant keys"
      (let [maker-upper (str/upper-case maker)
            fx-l (fx/init-fx-ledger {:balances {[maker :ECHO] 100
                                                [maker-upper :ECHO] 200}
                                     :escrow {[maker token-asset] 50
                                              [maker-upper token-asset] 75}})
            hl-l (htlc/init-htlc-ledger {[maker :ECHO] 100
                                         [maker-upper :ECHO] 200})]
        (is (= 300 (get-in fx-l [:balances [maker :ECHO]])))
        (is (= 125 (get-in fx-l [:escrow [maker token-asset]])))
        (is (= 300 (get-in hl-l [:balances [maker :ECHO]])))))

    (testing "Axiom/Lumen L3: HTLC hex-normalizes principals preventing case-variant self-swap and cap bypass"
      (let [maker-upper (str/upper-case maker)
            p1 (fressian/utf8->bytes "44444444444444444444444444444444")
            h1 (str/lower-case (crypto/sha256-hex p1))
            p2 (fressian/utf8->bytes "55555555555555555555555555555555")
            h2 (str/lower-case (crypto/sha256-hex p2))
            hl0 (htlc/init-htlc-ledger {[maker-upper :ECHO] 1000})
            self-res (htlc/lock-htlc hl0 {:htlc-id "h-self-case" :sender maker :receiver maker-upper
                                          :asset-id :ECHO :amount 10 :hashlock h1
                                          :timelock-epoch 120 :current-epoch 100})
            lk1 (htlc/lock-htlc hl0 {:htlc-id "h-cap-1" :sender maker :receiver taker
                                     :asset-id :ECHO :amount 10 :hashlock h1
                                     :timelock-epoch 120 :current-epoch 100 :max-active-per-principal 1})
            lk2 (htlc/lock-htlc (:ledger lk1) {:htlc-id "h-cap-2" :sender maker-upper :receiver taker
                                               :asset-id :ECHO :amount 10 :hashlock h2
                                               :timelock-epoch 120 :current-epoch 100 :max-active-per-principal 1})]
        (is (= :htlc-self-swap-rejected (:error self-res)))
        (is (:ok? lk1))
        (is (= :htlc-active-cap-exceeded (:error lk2)))))

    (testing "Axiom M1: kernel :bridge/config overrides spoofed event epoch/TTL and enforces :authenticated-principal"
      (let [q (make-signed-quote maker-kp {:quote-id "q-spoof-ep" :expiry-epoch 150})
            k0 (kernel/init-kernel-state
                {:bridge/config {:current-epoch 200
                                 :network-uri net-uri
                                 :subnet-id sub-id
                                 :require-authenticated-principal? true}
                 :bridge/fx (fx/init-fx-ledger {:balances {[taker :ECHO] 500}
                                                :escrow {[maker token-asset] 1000}})})
            ;; Spoofing event :current-epoch 100 cannot execute quote expired at authoritative epoch 200
            [_ fx-exp] (kernel/step-one k0 {:op :bridge/swap
                                            :genesis-cid genesis-cid
                                            :quote q
                                            :taker taker
                                            :authenticated-principal taker
                                            :in-amt 100
                                            :network-uri net-uri
                                            :subnet-id sub-id
                                            :current-epoch 100
                                            :max-quote-ttl-epochs 999999})
            ;; Missing or mismatched :authenticated-principal fails closed with :bridge-unauthorized-principal
            [_ fx-unauth] (kernel/step-one k0 {:op :bridge/swap
                                               :genesis-cid genesis-cid
                                               :quote q
                                               :taker taker
                                               :authenticated-principal maker
                                               :in-amt 100
                                               :network-uri net-uri
                                               :subnet-id sub-id
                                               :current-epoch 100})]
        (is (= :fx-quote-expired (:code (first fx-exp))))
        (is (= :bridge-unauthorized-principal (:code (first fx-unauth))))))))
