(ns bitecho.bip058-w2-active-duty-and-fee-controller-test
  "Strict-TDD Cross-Runtime (JVM + CLJS) Tests for BIP-058-W2 (Tokenomics v3 — Draft 4):
   - §4 / §8 Pure integer `integer-sqrt` (isqrt) with pinned Seat #6 boundary/tie vectors
   - §4 / §8 Concave `isqrt` active-duty mint distribution (`distribute-active-duty-shares`)
     with iterative `s_max <= 3300 bps` (33%) saturation cap, passive-node exclusion, and
     H2 largest-remainder canonical pubkey tie-breaking
   - §3 / §8 Pure integer EIP-1559 supply-target fee-scale controller (`step-fee-scale-controller`)
     targeting `500 bps/yr` (5%/yr of S_circ) with `+/-1000 bps` (+/-10%) hysteresis deadband,
     `+/-1250 bps` max step, controller precedence vs `k(S_circ)` backstop, and opt-in
     `burn/effective-signaling-burn-floor` dynamic scaling."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-keypair
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bip058-w2|" label)))
        kp (crypto/pure-ed25519-keypair seed)]
    {:pubkey (str/lower-case (basalt/bytes->hex (:public kp)))
     :priv (:private kp)}))

;; ---------------------------------------------------------------------------
;; 1. §4 Pinned Cross-Runtime `isqrt` Boundary & Tie Vectors (Seat #6)
;; ---------------------------------------------------------------------------

(deftest integer-sqrt-pinned-boundary-vectors-test
  (testing "BIP-058 §4 pure integer floor(sqrt(n)) across ties, negative/nil, and 42B@10^5 sub-unit scale"
    (is (= 0 (treasury/integer-sqrt nil)))
    (is (= 0 (treasury/integer-sqrt -100)))
    (is (= 0 (treasury/integer-sqrt 0)))
    (is (= 1 (treasury/integer-sqrt 1)))
    (is (= 1 (treasury/integer-sqrt 2)))
    (is (= 1 (treasury/integer-sqrt 3)))
    (is (= 2 (treasury/integer-sqrt 4)))
    (is (= 2 (treasury/integer-sqrt 8)))
    (is (= 3 (treasury/integer-sqrt 9)))
    (is (= 3 (treasury/integer-sqrt 15)))
    (is (= 4 (treasury/integer-sqrt 16)))
    (is (= 9 (treasury/integer-sqrt 99)))
    (is (= 10 (treasury/integer-sqrt 100)))
    ;; 4.2e15 = 42B * 10^5: floor(sqrt(4.2e15)) = 64807406 (since 64807406^2 = 4199999872462836 < 4.2e15 < 64807407^2)
    (is (= 64807406 (treasury/integer-sqrt treasury/hard-cap-sub-units)))
    ;; Exact square right around hard-cap scale
    (is (= 64807406 (treasury/integer-sqrt 4199999872462836)))
    (is (= 64807406 (treasury/integer-sqrt 4200000002063648)))
    (is (= 64807407 (treasury/integer-sqrt 4200000002063649)))))

(defspec ^{:doc "Property: integer-sqrt satisfies exact floor bounds r^2 <= n < (r+1)^2 up to 4.2e15 sub-unit scale."}
  prop-integer-sqrt-exact-bounds 100
  (prop/for-all [n (gen/one-of [(gen/choose 0 1000)
                                (gen/choose 1000000 1000000000000)
                                (gen/choose 4199999000000000 treasury/hard-cap-sub-units)])]
                (let [r (treasury/integer-sqrt n)
                      r1 (inc r)]
                  #?(:clj (let [bn (bigint n)
                                br (bigint r)
                                br1 (bigint r1)]
                            (and (<= (* br br) bn)
                                 (< bn (* br1 br1))))
                     :cljs (let [bn (js/BigInt (js/Math.trunc n))
                                 br (js/BigInt (js/Math.trunc r))
                                 br1 (js/BigInt (js/Math.trunc r1))]
                             (and (boolean (js* "(~{} * ~{}) <= ~{}" br br bn))
                                  (boolean (js* "~{} < (~{} * ~{})" bn br1 br1))))))))

;; ---------------------------------------------------------------------------
;; 2. §4 / §8 Concave isqrt Active-Duty Distribution + s_max <= 33% + H2 Tie-Break
;; ---------------------------------------------------------------------------

(deftest active-duty-distribution-cap-isqrt-and-tie-break-test
  (testing "Normative constants align with §8 defaults"
    (is (= 3300 treasury/active-duty-s-max-bps))
    (is (= 10000 treasury/default-fee-scale-bps))
    (is (= 100 treasury/min-fee-scale-bps))
    (is (= 100000 treasury/max-fee-scale-bps))
    (is (= 500 treasury/default-fee-target-annual-bps))
    (is (= 1250 treasury/default-fee-max-step-bps))
    (is (= 1000 treasury/default-fee-deadband-bps))
    (is (= 168 treasury/default-trailing-burn-epochs))
    (is (= 8760 treasury/default-epochs-per-year)))

  (testing "Passive / zero-work accounts get 0; whale hits 33% cap and redistributes cleanly via largest remainder"
    (let [work {"whale" 100000000
                "n1" 100
                "n2" 100
                "n3" 100
                "passive-zero" 0
                "passive-neg" -50}
          res (treasury/distribute-active-duty-shares 10000 work)]
      (is (= 3300 (get res "whale")))
      ;; Remaining 6700 split equally by sqrt(100)=10 among [n1 n2 n3] -> 2233 rem 1 -> n1 gets +1
      (is (= 2234 (get res "n1")))
      (is (= 2233 (get res "n2")))
      (is (= 2233 (get res "n3")))
      (is (nil? (get res "passive-zero")))
      (is (nil? (get res "passive-neg")))
      (is (= 10000 (reduce + 0 (vals res))))))

  (testing "Multi-wave iterative water-filling across multiple heavy validators (cap = 33%)"
    (let [work {"w1" 100000000
                "w2" 100000000
                "w3" 100000000
                "tiny" 1}
          res (treasury/distribute-active-duty-shares 10000 work)]
      (is (= {"w1" 3300 "w2" 3300 "w3" 3300 "tiny" 100} res))
      (is (= 10000 (reduce + 0 (vals res))))))

  (testing "Tie-break uses canonical pubkey order deterministically regardless of insertion order"
    (let [m1 (array-map "dd" 1 "bb" 1 "cc" 1 "aa" 1)
          m2 (array-map "aa" 1 "cc" 1 "dd" 1 "bb" 1)
          s1 (treasury/distribute-active-duty-shares 10 m1)
          s2 (treasury/distribute-active-duty-shares 10 m2)]
      (is (= s1 s2))
      ;; Wait: cap = floor(10 * 3300 / 10000) = 3; all 4 sorted [aa bb cc dd] get q=2, rem=2 -> aa=3, bb=3, cc=2, dd=2
      (is (= {"aa" 3 "bb" 3 "cc" 2 "dd" 2} s1))
      (is (= 10 (reduce + 0 (vals s1))))))

  (testing "Fail-closed s_max <= 33% when fewer than 4 active validators exist or caller passes > 3300 bps"
    ;; Even if caller passes :s-max-bps 9000, normative ceiling stays <= 3300 bps!
    (is (= {"solo" 3300} (treasury/distribute-active-duty-shares 10000 {"solo" 10000} {:s-max-bps 9000})))
    (is (= {"a" 3300 "b" 3300} (treasury/distribute-active-duty-shares 10000 {"a" 10000 "b" 10000})))
    (is (= {"a" 3300 "b" 3300 "c" 3300} (treasury/distribute-active-duty-shares 10000 {"a" 10000 "b" 10000 "c" 10000}))))

  (testing "Overflow-safe exact distribution at 42B @ 10^5 sub-unit scale"
    (let [work {"a" treasury/hard-cap-sub-units
                "b" 400000000000000
                "c" 100000000000000
                "d" 25000000000000}
          amt 4000000000000000
          res (treasury/distribute-active-duty-shares amt work)
          cap (* (quot amt 10000) treasury/active-duty-s-max-bps)]
      (is (every? #(<= % cap) (vals res)))
      (is (= amt (reduce + 0 (vals res)))))))

(defspec ^{:doc "Property: Active-duty distribution is permutation-invariant, enforces share <= floor(M * 3300 / 10000), excludes zero work, and conserves full M whenever active count >= 4."}
  prop-active-duty-distribution-conservation-cap-and-permutation 80
  (prop/for-all [amt (gen/one-of [(gen/choose 0 50000)
                                  (gen/choose 1000000 1000000000000)])
                 works (gen/vector (gen/choose 0 100000000000) 1 8)]
                (let [entries (map-indexed (fn [idx w] [(str "node-" idx) w]) works)
                      fwd (into (array-map) entries)
                      rev (into (array-map) (reverse entries))
                      r1 (treasury/distribute-active-duty-shares amt fwd)
                      r2 (treasury/distribute-active-duty-shares amt rev)
                      active-cnt (count (filter pos? works))
                      cap (quot (* amt treasury/active-duty-s-max-bps) 10000)
                      total-alloc (reduce + 0 (vals r1))]
                  (and (= r1 r2)
                       (every? integer? (vals r1))
                       (every? pos? (vals r1))
                       (every? #(<= % cap) (vals r1))
                       (<= total-alloc amt)
                       (if (zero? active-cnt)
                         (empty? r1)
                         (if (>= (* active-cnt cap) amt)
                           (= total-alloc amt)
                           (= total-alloc (* active-cnt cap))))))))

;; ---------------------------------------------------------------------------
;; 3. §3 / §8 EIP-1559 Supply-Target Controller, Deadband & Precedence
;; ---------------------------------------------------------------------------

(deftest eip1559-controller-boundaries-and-precedence-test
  (testing "target-window-burn computes exact BigInt 500 bps/yr target over 168 epochs without floats"
    ;; 10B * 500 * 168 / (10000 * 8760) = 9,589,041 ECH
    (is (= 9589041 (treasury/target-window-burn 10000000000)))
    ;; 3B floor * 500 * 168 / 87,600,000 = 2,876,712 ECH
    (is (= 2876712 (treasury/target-window-burn 3000000000)))
    (is (= 0 (treasury/target-window-burn 0))))

  (testing "Pinned +/-10% hysteresis deadband [9000..11000] on target=10000 and +/-1250 bps max step"
    (let [hold-low (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 9000 :fee-scale-bps 10000})
          hold-mid (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 10000 :fee-scale-bps 10000})
          hold-hi (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 11000 :fee-scale-bps 10000})
          raise-edge (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 8999 :fee-scale-bps 10000})
          lower-edge (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 11001 :fee-scale-bps 10000})
          zero-burn (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 0 :fee-scale-bps 10000})
          spike-burn (treasury/step-fee-scale-controller {:target-burn 10000 :actual-burn 50000 :fee-scale-bps 10000})]
      (is (= :hold (:action hold-low)))
      (is (= 10000 (:fee-scale-bps hold-low)))
      (is (= 0 (:delta-bps hold-low)))
      (is (true? (:in-deadband? hold-mid)))
      (is (= :hold (:action hold-hi)))
      (is (= 10000 (:fee-scale-bps hold-hi)))
      (is (= :raise (:action raise-edge)))
      ;; 10.01% deficit -> step_bps = floor(1001 * 1250 / 10000) = 125 bps -> +125
      (is (= 10125 (:fee-scale-bps raise-edge)))
      (is (= :lower (:action lower-edge)))
      (is (= 9875 (:fee-scale-bps lower-edge)))
      ;; Max step cap: +/-1250 bps (1/8) even at 0 burn or 5x burn spike!
      (is (= 11250 (:fee-scale-bps zero-burn)))
      (is (= 8750 (:fee-scale-bps spike-burn)))))

  (testing "Multi-step demand-shock convergence keeps zero oscillation in deadband and finite flips on shift"
    (let [target 1000000
          shocks (concat (repeat 5 5000000)   ;; 100k demand spike -> scale drops
                         (repeat 4 1000000)   ;; settles inside deadband -> holds flat
                         (repeat 4 200000))   ;; demand drop -> scale rises gently (single flip)
          final (reduce (fn [st actual]
                          (let [step-res (treasury/step-fee-scale-controller
                                          (assoc st :target-burn target :actual-burn actual))]
                            (merge st step-res)))
                        {:fee-scale-bps 10000 :direction-flips 0}
                        shocks)]
      (is (< (:fee-scale-bps final) 10000))
      (is (>= (:fee-scale-bps final) treasury/min-fee-scale-bps))
      (is (= 1 (:direction-flips final)))))

  (testing "Controller precedence: EIP-1559 adjusts while k(S_circ) stays at 5000 above 6B; k backstop engages below 6B"
    (let [above-6b (treasury/evaluate-burn-and-recycle-controllers
                    {:circulating-supply-ech 8900000000
                     :actual-burn 20000000
                     :fee-scale-bps 10000})
          below-6b (treasury/evaluate-burn-and-recycle-controllers
                    {:circulating-supply-ech 4500000000
                     :actual-burn 10000000
                     :fee-scale-bps 10000})]
      (is (= :eip1559-fee-scale (:primary-controller above-6b)))
      (is (= :recycle-floor-k-bps (:backstop-controller above-6b)))
      (is (= :lower (:action above-6b)))
      (is (= 5000 (:effective-k-bps above-6b)))
      (is (false? (:backstop-active? above-6b)))
      (is (= 7450 (:effective-k-bps below-6b)))
      (is (true? (:backstop-active? below-6b))))))

(defspec ^{:doc "Property: EIP-1559 controller obeys exact deadband hold, bounded relative step <= max-step-bps, and [min..max] clamping."}
  prop-eip1559-controller-deadband-step-and-bounds 80
  (prop/for-all [cur-scale (gen/choose treasury/min-fee-scale-bps treasury/max-fee-scale-bps)
                 target (gen/choose 1000 1000000000)
                 actual (gen/choose 0 2000000000)]
                (let [res (treasury/step-fee-scale-controller
                           {:fee-scale-bps cur-scale
                            :target-burn target
                            :actual-burn actual})
                      low-th (quot (* target 9000) 10000)
                      high-th (quot (* target 11000) 10000)
                      next-sc (:fee-scale-bps res)
                      max-delta (max 1 (quot (* cur-scale treasury/default-fee-max-step-bps) 10000))]
                  (and (>= next-sc treasury/min-fee-scale-bps)
                       (<= next-sc treasury/max-fee-scale-bps)
                       (cond
                         (and (>= actual low-th) (<= actual high-th))
                         (and (= :hold (:action res))
                              (= next-sc cur-scale)
                              (= 0 (:delta-bps res)))

                         (> actual high-th)
                         (and (= :lower (:action res))
                              (<= next-sc cur-scale)
                              (<= (- cur-scale next-sc) max-delta))

                         :else
                         (and (= :raise (:action res))
                              (>= next-sc cur-scale)
                              (<= (- next-sc cur-scale) max-delta)))))))

;; ---------------------------------------------------------------------------
;; 4. End-to-End process-treasury-epoch Wiring & burn/effective-signaling-burn-floor
;; ---------------------------------------------------------------------------

(deftest active-duty-and-fee-controller-epoch-and-burn-integration-test
  (let [treasury-kp (make-keypair "w2-treasury")
        cust-kp (make-keypair "w2-custody")
        v0 (make-keypair "w2-v0-whale")
        v1 (make-keypair "w2-v1")
        v2 (make-keypair "w2-v2")
        v3 (make-keypair "w2-v3")
        passive-kp (make-keypair "w2-passive")
        ledger {(:pubkey cust-kp) (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                (:pubkey v0) (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})
                (:pubkey passive-kp) (account/map->AccountState {:balance 0 :seq 0 :deps []})}]
    (testing "process-treasury-epoch with :burn-and-recycle + :active-duty-only? + :fee-controller-enabled?"
      (let [res (treasury/process-treasury-epoch
                 {:emission-mode :burn-and-recycle
                  :active-duty-only? true
                  :fee-controller-enabled? true
                  :fee-scale-bps 10000
                  :trailing-burns [10000000]
                  :n-epochs 1
                  :window-epochs 1
                  :ledger ledger
                  :custody-pubkeys #{(:pubkey cust-kp)}
                  :validators [(:pubkey v0) (:pubkey v1) (:pubkey v2) (:pubkey v3) (:pubkey passive-kp)]
                  :validator-attested-work {(:pubkey v0) 100000000
                                            (:pubkey v1) 100
                                            (:pubkey v2) 100
                                            (:pubkey v3) 100
                                            (:pubkey passive-kp) 0}
                  :mesh-nodes {(:pubkey v0) 100000000
                               (:pubkey v1) 100
                               (:pubkey v2) 100
                               (:pubkey v3) 100}})]
        ;; S_circ = 4.5B -> effective-k-bps = 7450 -> m-t = 7,450,000 -> 20% = 1,490,000 / 80% = 5,960,000
        (is (= 7450 (:effective-k-bps res)))
        (is (true? (:active-duty-only? res)))
        (is (= 3300 (:validator-stake-saturation-bps res)))
        ;; Whale capped at 33% on both Streamlet and Mesh pools; passive zero-work node receives 0!
        (is (<= (get (:streamlet-shares res) (:pubkey v0) 0) (quot (* (:m-streamlet res) 3300) 10000)))
        (is (<= (get (:mesh-shares res) (:pubkey v0) 0) (quot (* (:m-mesh res) 3300) 10000)))
        (is (nil? (get (:all-mint-shares res) (:pubkey passive-kp))))
        (is (= (:epoch-mint res) (+ (:actual-minted res) (:mint-dust res) (:unclaimed-mint res))))
        (is (= (:epoch-mint res) (:actual-minted res)))
        ;; High burn relative to 1-epoch 5%/yr target steps fee-scale DOWN!
        (is (= :lower (get-in res [:fee-controller :action])))
        (is (< (:fee-scale-bps res) 10000))
        ;; Cryptographic apply-epoch-mint succeeds cleanly
        (let [sig (treasury/sign-epoch-mint (:priv treasury-kp) 7 (:all-mint-shares res) (:mint-dust res))
              st0 {:treasury-pubkey (:pubkey treasury-kp)
                   :config {:emission-mode :burn-and-recycle}
                   :ledger ledger
                   :minted-epochs #{}}
              st1 (treasury/apply-epoch-mint st0 {:epoch 7
                                                  :allocations (:all-mint-shares res)
                                                  :epoch-gate (:epoch-mint res)
                                                  :mint-dust (:mint-dust res)
                                                  :signature sig})]
          (is (contains? (:minted-epochs st1) 7))
          (is (<= (treasury/total-supply-ech st1) treasury/hard-cap))))))

  (testing "burn/effective-signaling-burn-floor stays unchanged by default and scales cleanly when opt-in enabled"
    ;; Default legacy devnet state untouched (even with :fee-scale-bps present if :fee-controller-enabled? is off)
    (is (= 100 (burn/effective-signaling-burn-floor {})))
    (is (= 100 (burn/effective-signaling-burn-floor {:config {:fee-scale-bps 176}})))
    ;; Sim v4 176 bps -> floor(100 * 176 / 10000) = 1 (never 0 spam floor!)
    (is (= 1 (burn/effective-signaling-burn-floor {:config {:fee-controller-enabled? true :fee-scale-bps 176}})))
    (is (= 2 (burn/effective-signaling-burn-floor {:config {:fee-controller-enabled? true :fee-scale-bps 176 :min-scaled-burn-floor 2}})))
    (is (= 17 (burn/effective-signaling-burn-floor {:config {:fee-controller-enabled? true :min-signaling-burn 1000 :fee-scale-bps 176}})))
    (is (= 150 (burn/effective-signaling-burn-floor {:config {:fee-controller-enabled? true :fee-scale-bps 15000}})))
    (is (= 0 (burn/effective-signaling-burn-floor {:config {:economy-enabled? false :fee-controller-enabled? true :fee-scale-bps 15000}})))))

(defspec ^{:doc "Property: burn/scale-burn-amount is overflow-safe up to 4.2e15 sub-unit scale within 2^53-1 output headroom and preserves >= min-floor."}
  prop-scale-burn-amount-bounds-and-conservation 80
  (prop/for-all [[base-amt scale-bps]
                 (gen/one-of
                  [(gen/tuple (gen/choose 0 5000) (gen/choose 0 200000))
                   (gen/tuple (gen/choose 100000 90000000000000) (gen/choose 0 200000))
                   (gen/tuple (gen/choose 4199999000000000 treasury/hard-cap-sub-units) (gen/choose 0 20000))])]
                (let [out (burn/scale-burn-amount base-amt scale-bps 1)
                      clamped-sc (max burn/min-fee-scale-bps (min burn/max-fee-scale-bps scale-bps))
                      expected #?(:clj (max 1N (quot (* (bigint base-amt) (bigint clamped-sc)) 10000N))
                                  :cljs (let [bb (js/BigInt (js/Math.trunc base-amt))
                                              bs (js/BigInt (js/Math.trunc clamped-sc))
                                              tenk (js/BigInt 10000)
                                              q (js/Number (js* "(~{} * ~{}) / ~{}" bb bs tenk))]
                                          (max 1 q)))]
                  (if (zero? base-amt)
                    (zero? out)
                    (and (integer? out)
                         (>= out 1)
                         (= out (long expected)))))))
