(ns bitecho.bip058-h2-h4-treasury-and-refund-test
  (:require [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.economy.treasury :as treasury]
            [bitecho.state-machine :as sm]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest h2-calculate-demand-gated-mint-overflow-safe-test
  (testing "calculate-demand-gated-mint is overflow-safe up to 4.2e15 (CLJS MAX_SAFE_INTEGER scale)"
    ;; 4.2e15 * 5000 = 2.1e19 > Long/MAX_VALUE (9.22e18) and > JS MAX_SAFE_INTEGER (9.007e15)!
    (is (= 2100000000000000 (treasury/calculate-demand-gated-mint 4200000000000000 5000)))
    (is (= 1050000000000000 (treasury/calculate-demand-gated-mint 4200000000000000 2500)))
    (is (= 420000000000 (treasury/calculate-demand-gated-mint 4200000000000000 1))))
  (testing "split-mint conserves total mint without overflow up to 4.2e15"
    (let [m 4200000000000000
          s (treasury/split-mint m 20)]
      (is (= 840000000000000 (:streamlet s)))
      (is (= 3360000000000000 (:mesh s)))
      (is (= m (+ (:streamlet s) (:mesh s))))))
  (testing "Generative exactness and bounds for calculate-demand-gated-mint"
    (let [res (tc/quick-check
               80
               (prop/for-all [r (gen/choose 0 4200000000000000)
                              k (gen/choose 0 10000)]
                             (let [eff-k (min treasury/max-k-bps k)
                                   out (treasury/calculate-demand-gated-mint r k)
                                   expected (+ (* (quot r 10000) eff-k)
                                               (quot (* (rem r 10000) eff-k) 10000))]
                               (and (>= out 0)
                                    (<= out r)
                                    (= out expected)))))]
      (is (:pass? res) (pr-str res)))))

(deftest h2-distribute-shares-deterministic-integer-test
  (testing "distribute-shares is permutation-invariant, dust-bounded, and overflow-safe for large integers"
    (let [big-amt 100000000000000
          w-a {"node-a" 1000000000000 "node-b" 3000000000000}
          w-b (array-map "node-b" 3000000000000 "node-a" 1000000000000)
          s-a (treasury/distribute-shares big-amt w-a)
          s-b (treasury/distribute-shares big-amt w-b)]
      (is (= s-a s-b))
      (is (= 25000000000000 (get s-a "node-a")))
      (is (= 75000000000000 (get s-a "node-b")))))
  (testing "distribute-shares preserves float-weight compatibility deterministically"
    (is (= {"node-1" 25 "node-2" 75}
           (treasury/distribute-shares 100 {"node-1" 10.0 "node-2" 30.0}))))
  (testing "Generative conservation, dust bound, and key-order invariance"
    (let [gen-weights (gen/map (gen/elements ["n1" "n2" "n3" "n4" "n5" "n6"])
                               (gen/choose 0 1000000000)
                               {:min-elements 1 :max-elements 6})
          res (tc/quick-check
               80
               (prop/for-all [amt (gen/choose 0 1000000000000)
                              weights gen-weights]
                             (let [rev-weights (into (array-map) (reverse (seq weights)))
                                   s1 (treasury/distribute-shares amt weights)
                                   s2 (treasury/distribute-shares amt rev-weights)
                                   sum-s1 (reduce + 0 (vals s1))
                                   pos-n (count (filter pos? (vals weights)))]
                               (and (= s1 s2)
                                    (every? integer? (vals s1))
                                    (<= sum-s1 amt)
                                    (if (pos? pos-n)
                                      (< (- amt sum-s1) pos-n)
                                      (zero? sum-s1))))))]
      (is (:pass? res) (pr-str res)))))

(deftest h4-refund-rollup-escrow-cross-subnet-exemption-test
  (testing "Child-subnet :refund-rollup-escrow is NOT dropped by :subnet-mismatch-dropped and refunds payer"
    (let [payer (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 "1"))))
          op (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 "2"))))
          dac-id "dac-child-refund-001"
          cid-a (apply str (repeat 64 "a"))
          child-subnet "bitecho.org/dev"
          root-state (assoc (sm/init-state []
                                           "n1"
                                           (merge config/default-config
                                                  {:subnet-id "devnet.bitecho.org"
                                                   :genesis-ledger {payer {:balance 1000 :seq 0 :deps []}
                                                                    op {:balance 0 :seq 0 :deps []}}}))
                            :subnet-id "devnet.bitecho.org"
                            :epoch 10)
          lock-res (sm/handle-event root-state
                                    {:type :lock-rollup-escrow
                                     :subnet-id child-subnet
                                     :genesis-cid cid-a
                                     :dac-id dac-id
                                     :payer payer
                                     :operator op
                                     :asset-id :ECHO
                                     :cap 400
                                     :expiry-epoch 15
                                     :settlement-grace-epochs 2})
          st-locked (:state lock-res)]
      (is (= 600 (get-in st-locked [:ledger payer :balance])))
      (is (zero? (get-in st-locked [:diagnostics :subnet-mismatch-dropped] 0)))
      ;; Advance past expiry + grace and refund with child :subnet-id
      (let [st-expired (assoc st-locked :epoch 20)
            refund-res (sm/handle-event st-expired
                                        {:type :refund-rollup-escrow
                                         :subnet-id child-subnet
                                         :dac-id dac-id})
            st-refunded (:state refund-res)]
        (is (zero? (get-in st-refunded [:diagnostics :subnet-mismatch-dropped] 0))
            "Child-subnet :refund-rollup-escrow must not be dropped as subnet mismatch")
        (is (= 1000 (get-in st-refunded [:ledger payer :balance]))
            "Expired child-subnet escrow must refund full 400 ECH back to payer"))))
  (testing "Non-exempt child-subnet events still fail closed with :subnet-mismatch-dropped"
    (let [root-state (assoc (sm/init-state [] "n1" config/default-config)
                            :subnet-id "devnet.bitecho.org")
          res (sm/handle-event root-state {:type :broadcast :subnet-id "bitecho.org/dev"})]
      (is (= 1 (get-in res [:state :diagnostics :subnet-mismatch-dropped]))))))
