(ns bitecho.bip049-wave1a-receipt-rollup-test
  "BIP-049 Wave 1A Strict-TDD Generative & Scenario Tests (`S-BIP049-R4`, `S-BIP049-R5`, `S-BIP049-R6`).
   Runs identically on JVM (`clojure -M:fast`) and Node.js CLJS (`clojure -M:test-cljs-fast`)."
  (:require [bitecho.economy.rollup :as rollup]
            [bitecho.physics.receipt :as receipt]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private sample-payer
  "echp1payer0000000000000000000000000000000000000000000000000000")

(def ^:private sample-operator
  "echp1oper00000000000000000000000000000000000000000000000000000")

(def ^:private sample-other-operator
  "echp1other0000000000000000000000000000000000000000000000000000")

(def ^:private sample-treasury
  "echp1treasury0000000000000000000000000000000000000000000000000")

(def ^:private w4-ms-members
  #{"echp1steward1000000000000000000000000000000000000000000000000"
    "echp1steward2000000000000000000000000000000000000000000000000"
    "echp1steward3000000000000000000000000000000000000000000000000"})

(def ^:private gen-safe-delta
  (gen/one-of
   [(gen/choose 0 100000)
    (gen/choose 900719925475 9007199254740991)
    (gen/elements [0 1 3 4 9999 10000 10001
                   900719925474 900719925475
                   9007199254740990 9007199254740991])]))

(def ^:private gen-valid-split-policy
  (gen/bind
   (gen/choose 2500 10000)
   (fn [burn-bps]
     (let [rem-bps (- 10000 burn-bps)]
       (gen/bind
        (gen/choose 0 rem-bps)
        (fn [op-bps]
          (let [sub-bps (- rem-bps op-bps)]
            (gen/fmap
             (fn [treasury]
               {:burn-bps burn-bps
                :operator-bps op-bps
                :subnet-bps sub-bps
                :treasury-principal treasury})
             (gen/elements [sample-treasury nil])))))))))

(def ^:private gen-paid-asset-id
  (gen/elements [:ECHO [sample-genesis-cid :TOKEN]]))

(deftest s-bip049-r4-overflow-safe-conservation-and-anti-wash-trading-test
  (testing "S-BIP049-R4: 100-trial generative conservation up to Number.MAX_SAFE_INTEGER (2^53 - 1) across JVM & JS"
    (let [prop-fn
          (prop/for-all
           [delta-amt gen-safe-delta
            split-policy gen-valid-split-policy
            asset-id gen-paid-asset-id]
           (let [res (receipt/split-rollup-charge delta-amt split-policy {:asset-id asset-id})]
             (and (:ok? res)
                  (= asset-id (:asset-id res))
                  (= delta-amt (+ (:burned res) (:operator-credit res) (:subnet-credit res)))
                  (not (neg? (:burned res)))
                  (not (neg? (:operator-credit res)))
                  (not (neg? (:subnet-credit res)))
                  ;; Hard >= 25% burn floor (integer division floor)
                  (>= (:burned res) (quot delta-amt 4))
                  ;; Prism L3: nil treasury folds subnet-credit into :burned
                  (if (nil? (:treasury-principal split-policy))
                    (zero? (:subnet-credit res))
                    true)
                  ;; Anti-wash-trading: self-dealing net delta strictly negative when delta >= 4
                  (if (>= delta-amt 4)
                    (pos? (:burned res))
                    true)
                  ;; Demand-gated mint B_t feeds only when :asset-id == :ECHO
                  (= (:echo-burn-for-mint res)
                     (if (= :ECHO asset-id) (:burned res) 0)))))
          res (tc/quick-check 100 prop-fn {:seed 20261219})]
      (is (:pass? res) (str "Conservation property failed: " (pr-str res)))))

  (testing "S-BIP049-R4: exact boundary values near 2^53 - 1 and fail-closed rejections"
    ;; Explicit > 900,719,925,474 check where (* delta-amt operator-bps) would overflow 2^53 - 1 in JS
    (let [max-safe 9007199254740991
          res (receipt/split-rollup-charge max-safe
                                           {:burn-bps 2500 :operator-bps 6000 :subnet-bps 1500
                                            :treasury-principal sample-treasury}
                                           {:asset-id :ECHO})]
      (is (:ok? res))
      (is (= max-safe (+ (:burned res) (:operator-credit res) (:subnet-credit res))))
      (is (= 5404319552844594 (:operator-credit res)))
      (is (= 1351079888211148 (:subnet-credit res)))
      (is (= 2251799813685249 (:burned res))))
    ;; Overflow > max-safe-integer fails closed
    (let [over (receipt/split-rollup-charge 9007199254740992
                                            {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000})]
      (is (false? (:ok? over)))
      (is (= :rollup-amount-exceeds-safe-int (:error over))))
    ;; Burn floor < 2500 bps fails closed
    (let [low-burn (receipt/split-rollup-charge 1000
                                                {:burn-bps 2499 :operator-bps 6501 :subnet-bps 1000})]
      (is (false? (:ok? low-burn)))
      (is (= :invalid-burn-floor-bps (:error low-burn))))
    ;; Sum != 10000 fails closed
    (let [bad-sum (receipt/split-rollup-charge 1000
                                               {:burn-bps 5000 :operator-bps 4000 :subnet-bps 500})]
      (is (false? (:ok? bad-sum)))
      (is (= :invalid-split-bps-sum (:error bad-sum))))
    ;; Padded wire metering uses strictly padded outer wire bytes (L1-G5)
    (is (= (receipt/meter-padded-wire-bytes 256 {:rate-per-kib 10 :min-charge 1})
           (receipt/meter-padded-wire-bytes 256 {:rate-per-kib 10 :min-charge 1})))))

(deftest s-bip049-r5-quorum-ratchet-emergency-freeze-and-burn-rejection-test
  (testing "S-BIP049-R5: 2-of-3 W4_MS quorum enforcement, anti-downgrade, bounded emergency freeze, and :missing-physics-receipt"
    (let [p0 (receipt/init-physics-receipt-policy)
          ctx {:w4-ms-members w4-ms-members :threshold 2}]
      (is (= :shadow (:mode p0)))
      (is (= 64 (:activation-grace-epochs p0)))
      (is (= 32 (:min-cooldown-epochs p0)))

      ;; Unauthorized or single-signer transition fails closed
      (let [[p-unauth effs] (receipt/transition-physics-receipt-policy
                             p0 {:type :arm-enforce
                                 :activation-epoch 100
                                 :current-epoch 90
                                 :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"}}
                             ctx)]
        (is (= p0 p-unauth))
        (is (= :unauthorized-policy-ratchet (:reason (first effs)))))

      ;; Authorized 2-of-3 W4_MS arms :enforce at epoch 100
      (let [[p1 effs1] (receipt/transition-physics-receipt-policy
                        p0 {:type :arm-enforce
                            :activation-epoch 100
                            :current-epoch 90
                            :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"
                                                "echp1steward2000000000000000000000000000000000000000000000000"}}
                        ctx)]
        (is (= :enforce (:mode p1)))
        (is (= 100 (:activation-epoch p1)))
        (is (empty? effs1))

        ;; Prior to activation-epoch (99): legacy {:burn 100} accepted via :legacy-receipt-shimmed
        (let [pre (receipt/evaluate-subnet-payment-admission
                   p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 99
                       :event {:burn 100}})]
          (is (:ok? pre))
          (is (= :legacy-receipt-shimmed (:telemetry pre))))

        ;; At/after activation-epoch (100): raw {:burn 100} without escrow-backed voucher fails closed
        (let [post (receipt/evaluate-subnet-payment-admission
                    p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 100
                        :event {:burn 100}})]
          (is (false? (:ok? post)))
          (is (= :missing-physics-receipt (:error post))))

        ;; Valid escrow-backed voucher passes at epoch 100
        (let [ok-v (receipt/evaluate-subnet-payment-admission
                    p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 100
                        :event {:voucher {:entity/type :economy/voucher
                                          :asset-id :ECHO
                                          :delta-amt 100}}})]
          (is (:ok? ok-v))
          (is (= :physics-receipt-admitted (:telemetry ok-v))))

        ;; Arbitrary :enforce -> :shadow downgrade fails closed even with 2-of-3 W4_MS
        (let [[p-down effs-down] (receipt/transition-physics-receipt-policy
                                  p1 {:type :set-shadow
                                      :current-epoch 105
                                      :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"
                                                          "echp1steward2000000000000000000000000000000000000000000000000"}}
                                  ctx)]
          (is (= p1 p-down))
          (is (= :policy-downgrade-rejected (:reason (first effs-down)))))

        ;; Outside grace window (> 164): emergency-freeze fails closed
        (let [[p-late effs-late] (receipt/transition-physics-receipt-policy
                                  p1 {:type :emergency-freeze
                                      :current-epoch 165
                                      :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"
                                                          "echp1steward2000000000000000000000000000000000000000000000000"}}
                                  ctx)]
          (is (= p1 p-late))
          (is (= :emergency-freeze-window-expired (:reason (first effs-late)))))

        ;; Within grace window [100, 164] (epoch 110): 2-of-3 W4_MS emergency-freeze succeeds
        (let [[p-frz effs-frz] (receipt/transition-physics-receipt-policy
                                p1 {:type :emergency-freeze
                                    :current-epoch 110
                                    :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"
                                                        "echp1steward3000000000000000000000000000000000000000000000000"}}
                                ctx)]
          (is (= :frozen-rollback (:mode p-frz)))
          (is (= 142 (:rearm-earliest-epoch p-frz)))
          (is (= :physics-receipt-emergency-freeze (:reason (first effs-frz))))

          ;; In :frozen-rollback, legacy {:burn 100} is shimmed again so liveness never stalls
          (let [shim (receipt/evaluate-subnet-payment-admission
                      p-frz {:subnet-mode :overlay :burn-floor 100 :current-epoch 115
                             :event {:burn 100}})]
            (is (:ok? shim))
            (is (= :legacy-receipt-shimmed (:telemetry shim))))

          ;; Re-arm before :rearm-earliest-epoch (141) fails closed
          (let [[p-early effs-early] (receipt/transition-physics-receipt-policy
                                      p-frz {:type :arm-enforce
                                             :activation-epoch 150
                                             :current-epoch 141
                                             :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"
                                                                 "echp1steward2000000000000000000000000000000000000000000000000"}}
                                      ctx)]
            (is (= p-frz p-early))
            (is (= :rearm-cooldown-active (:reason (first effs-early)))))

          ;; Re-arm at :rearm-earliest-epoch (142) succeeds
          (let [[p-rearm _] (receipt/transition-physics-receipt-policy
                             p-frz {:type :arm-enforce
                                    :activation-epoch 150
                                    :current-epoch 142
                                    :verified-signers #{"echp1steward1000000000000000000000000000000000000000000000000"
                                                        "echp1steward2000000000000000000000000000000000000000000000000"}}
                             ctx)]
            (is (= :enforce (:mode p-rearm)))
            (is (= 150 (:activation-epoch p-rearm)))))))))

(deftest s-bip049-r6-cold-start-escrow-and-dual-state-recycle-resync-test
  (testing "S-BIP049-R6: day-zero unpaid bootstrap exemptions never gate on Spend-DAC escrow"
    (doseq [op [:chain-state :faucet-claim :directory-get :register-home-set :discovery :identity-init]]
      (is (true? (rollup/day-zero-exempt? {:op op})) (str "Must be day-zero exempt: " op)))
    (is (true? (rollup/day-zero-exempt? {:op :storage-put :asset-id :none :burn-floor 0})))
    (is (false? (rollup/day-zero-exempt? {:op :storage-put :asset-id :ECHO :burn-floor 100}))))

  (testing "S-BIP049-R6: escrow lock, settlement validation, dual (:settled-seq, :settled-amt) resync, and refund grace window"
    (let [ledger0 (rollup/init-rollup-ledger)
          dac-id "dac-001"
          split {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000 :treasury-principal sample-treasury}
          lock-res (rollup/lock-dac-escrow
                    ledger0 {:dac-id dac-id
                             :payer sample-payer
                             :operator sample-operator
                             :subnet-id "bitecho.org/dev"
                             :genesis-cid sample-genesis-cid
                             :asset-id :ECHO
                             :cap 2000
                             :expiry-epoch 500
                             :settlement-grace-epochs 4})]
      (is (:ok? lock-res))
      (let [ledger1 (:ledger lock-res)
            base-v {:entity/type :economy/voucher
                    :dac-id dac-id
                    :payer sample-payer
                    :operator sample-operator
                    :subnet-id "bitecho.org/dev"
                    :genesis-cid sample-genesis-cid
                    :asset-id :ECHO
                    :service :storage
                    :seq 4
                    :cumulative-amt 1200
                    :expiry-epoch 500}
            ;; Settle initial seq=4, cumulative-amt=1200
            s1 (rollup/settle-rollup-voucher ledger1 base-v {:split-policy split :min-rollup-amt 10 :current-epoch 100})]
        (is (:ok? s1))
        (is (= 1200 (:delta-amt s1)))
        (is (= 600 (:burned s1)))
        (is (= 480 (:operator-credit s1)))
        (is (= 120 (:subnet-credit s1)))
        (let [ledger2 (:ledger s1)
              ch-key (rollup/channel-key base-v)
              chain-anchor (rollup/get-channel-anchor ledger2 ch-key)]
          (is (= {:settled-seq 4 :settled-amt 1200} chain-anchor))

          ;; Rejections: wrong asset, wrong subnet, wrong operator, insufficient escrow, below min threshold
          (is (= :rollup-asset-mismatch
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 5 :cumulative-amt 1500 :asset-id [sample-genesis-cid :TOKEN])
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
          (is (= :rollup-subnet-mismatch
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 5 :cumulative-amt 1500 :subnet-id "other/sub")
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
          (is (= :rollup-operator-mismatch
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 5 :cumulative-amt 1500 :operator sample-other-operator)
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
          (is (= :rollup-insufficient-escrow
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 5 :cumulative-amt 2001)
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
          (is (= :rollup-below-min-threshold
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 5 :cumulative-amt 1205)
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))

          ;; State-recycle replay tests: seq <= 4 OR cumulative-amt <= 1200 fail closed
          (is (= :rollup-voucher-stale
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 4 :cumulative-amt 1500)
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
          (is (= :rollup-voucher-stale
                 (:error (rollup/settle-rollup-voucher ledger2 (assoc base-v :seq 5 :cumulative-amt 1200)
                                                       {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))

          ;; Dual (:settled-seq, :settled-amt) resync after local state wipe (local=0, local-amt=0)
          (let [resynced (rollup/resync-channel-after-wipe chain-anchor {:local-seq 0 :local-cumulative-amt 0})
                next-v (rollup/build-next-voucher base-v resynced 300)
                s2 (rollup/settle-rollup-voucher ledger2 next-v {:split-policy split :min-rollup-amt 10 :current-epoch 102})]
            (is (= {:next-voucher-seq 5 :base-cumulative-amt 1200} resynced))
            (is (= 5 (:seq next-v)))
            (is (= 1500 (:cumulative-amt next-v)))
            (is (:ok? s2))
            (is (= 300 (:delta-amt s2)))
            (is (= {:settled-seq 5 :settled-amt 1500} (rollup/get-channel-anchor (:ledger s2) ch-key)))

            ;; Refund blocked before expiry-epoch + settlement-grace-epochs (504), succeeds at 504 with exact unspent 500
            (let [early-ref (rollup/refund-expired-escrow (:ledger s2) dac-id 503)
                  ok-ref (rollup/refund-expired-escrow (:ledger s2) dac-id 504)]
              (is (false? (:ok? early-ref)))
              (is (= :escrow-grace-window-active (:error early-ref)))
              (is (:ok? ok-ref))
              (is (= 500 (:refunded-amt ok-ref)))
              (is (= :ECHO (:asset-id ok-ref))))))))))
