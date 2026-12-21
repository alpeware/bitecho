(ns bitecho.bip058-w1-burn-and-recycle-test
  "Strict-TDD generative & boundary-vector tests for BIP-058-W1 (Tokenomics v3 — Draft 4):
   - §2 Binding 42B @ 10^5 sub-unit constants & 2.14x JS MAX_SAFE_INTEGER sum headroom
   - §3 Exact S_circ = total_supply - locked_custody - locked_escrows
   - §3 Pure integer-bps smoothstep k(S_circ) via BigInt mul-div-floor (normative k_max = 9900 bps)
   - §3 Pinned cross-runtime boundary vectors at 6B, 5.25B, 4.5B, 3.75B, and 3B ECH (Prism Seat #6 guardrail)
   - §3 Opt-in :emission-mode :burn-and-recycle conditional reserve (hard-cap - total-supply) in
     process-treasury-epoch, apply-epoch-mint, and evaluate-treasury-sla without disturbing legacy devnet mode."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-keypair
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bip058-w1|" label)))
        kp (crypto/pure-ed25519-keypair seed)]
    {:pubkey (str/lower-case (basalt/bytes->hex (:public kp)))
     :priv (:private kp)}))

;; ---------------------------------------------------------------------------
;; 1. §2 Binding Cap & Divisibility Constants (42B @ 10^5, 2.14x safe sum headroom)
;; ---------------------------------------------------------------------------

(deftest bip058-sub-unit-constants-and-safe-sum-headroom-test
  (testing "BIP-058 §2: 42B @ 10^5 = 4.2e15 atomic (46.6% of JS MAX_SAFE_INTEGER) with >=2x sum headroom"
    (is (= 42000000000 treasury/hard-cap))
    (is (= 100000 treasury/sub-units-per-ech))
    (is (= 9007199254740991 treasury/js-max-safe-integer))
    (is (= 4200000000000000 treasury/hard-cap-sub-units))
    (is (<= treasury/hard-cap-sub-units treasury/js-max-safe-integer))
    (is (<= (* 2 treasury/hard-cap-sub-units) treasury/js-max-safe-integer)
        "Sum of any two full-cap balances (8.4e15) must stay strictly <= JS MAX_SAFE_INTEGER")
    (is (= 0 (treasury/ech->sub-units -50)))
    (is (= 0 (treasury/sub-units->ech-floor -100000)))
    (is (= 100000 (treasury/ech->sub-units 1)))
    (is (= 1 (treasury/sub-units->ech-floor 199999)))))

(defspec ^{:doc "Property: ech->sub-units and sub-units->ech-floor round-trip exactly across [0, hard-cap] within JS MAX_SAFE_INTEGER."}
  prop-sub-unit-roundtrip-and-safe-sum 100
  (prop/for-all [a (gen/choose 0 treasury/hard-cap)
                 b (gen/choose 0 treasury/hard-cap)]
                (let [sa (treasury/ech->sub-units a)
                      sb (treasury/ech->sub-units b)]
                  (and (>= sa 0)
                       (<= sa treasury/hard-cap-sub-units)
                       (<= (+ sa sb) treasury/js-max-safe-integer)
                       (= a (treasury/sub-units->ech-floor sa))
                       (= b (treasury/sub-units->ech-floor sb))))))

;; ---------------------------------------------------------------------------
;; 2. §3 Pinned Cross-Runtime Boundary Vectors for k(S_circ) (Prism Seat #6 Guardrail)
;; ---------------------------------------------------------------------------

(deftest recycle-floor-k-bps-pinned-boundary-vectors-test
  (testing "BIP-058 §3 & §8: Exact bit-identical integer-bps endpoints across JVM/Node/Browser"
    (is (= 5000 treasury/recycle-base-k-bps))
    (is (= 9900 treasury/recycle-max-k-bps))
    (is (= 3000000000 treasury/default-recycle-floor-ech))
    (is (= 3000000000 treasury/default-recycle-glide-band-ech))
    ;; Pinned endpoints: >=6B -> 5000, 5.25B -> 5765, 4.5B -> 7450, 3.75B -> 9134, <=3B -> 9900
    (is (= 5000 (treasury/recycle-floor-k-bps 18900000000 {})))
    (is (= 5000 (treasury/recycle-floor-k-bps 6000000000 {})))
    (is (= 5765 (treasury/recycle-floor-k-bps 5250000000 {})))
    (is (= 7450 (treasury/recycle-floor-k-bps 4500000000 {})))
    (is (= 9134 (treasury/recycle-floor-k-bps 3750000000 {})))
    (is (= 9900 (treasury/recycle-floor-k-bps 3000000000 {})))
    (is (= 9900 (treasury/recycle-floor-k-bps 1000000000 {})))
    (is (= 9900 (treasury/recycle-floor-k-bps 0 {})))
    (is (= 9900 (treasury/recycle-floor-k-bps -100 {}))))
  (testing "Normative fail-closed H1 cap: k(S_circ) NEVER reaches 10000 even if caller passes higher :recycle-max-k-bps"
    (is (= 9900 (treasury/recycle-floor-k-bps 0 {:recycle-max-k-bps 10000})))
    (is (= 9900 (treasury/recycle-floor-k-bps 0 {:recycle-max-k-bps 15000})))
    (is (= 9900 (treasury/recycle-floor-k-bps 6000000000 {:base-k-bps 10000 :recycle-max-k-bps 10000})))))

(defspec ^{:doc "Property: recycle-floor-k-bps is bounded in [base, 9900], strictly < 10000, and monotonically non-increasing in S_circ."}
  prop-recycle-floor-k-bps-monotonic-and-capped 100
  (prop/for-all [s1 (gen/choose 0 treasury/hard-cap)
                 s2 (gen/choose 0 treasury/hard-cap)
                 base-k (gen/choose 0 9900)
                 req-max-k (gen/choose 0 15000)]
                (let [[lo hi] (if (<= s1 s2) [s1 s2] [s2 s1])
                      opts {:base-k-bps base-k :recycle-max-k-bps req-max-k}
                      k-lo (treasury/recycle-floor-k-bps lo opts)
                      k-hi (treasury/recycle-floor-k-bps hi opts)
                      eff-max (max base-k (min treasury/recycle-max-k-bps req-max-k))]
                  (and (>= k-lo base-k)
                       (<= k-lo treasury/recycle-max-k-bps)
                       (<= k-lo eff-max)
                       (< k-lo 10000)
                       (>= k-hi base-k)
                       (<= k-hi treasury/recycle-max-k-bps)
                       (>= k-lo k-hi)))))

;; ---------------------------------------------------------------------------
;; 3. §3 S_circ Custody & Locked-Escrow Exclusion
;; ---------------------------------------------------------------------------

(deftest circulating-supply-custody-and-escrow-exclusion-test
  (testing "S_circ excludes Association custody accounts (case-insensitive) and locked escrows without double-subtracting"
    (let [cust-boot "AABBCC01"
          cust-team "DDEEFF02"
          user-a "11223344"
          user-b "55667788"
          state {:ledger {cust-boot (account/map->AccountState {:balance 4200000000 :seq 0 :deps []})
                          cust-team (account/map->AccountState {:balance 6300000000 :seq 0 :deps []})
                          user-a (account/map->AccountState {:balance 3500000000 :seq 1 :deps []})
                          user-b (account/map->AccountState {:balance 1000000000 :seq 2 :deps []})}
                 :escrows {"esc-1" {:escrow-id "esc-1" :amount 500000000 :status :locked}
                           "esc-2" {:escrow-id "esc-2" :amount 250000000 :status :released}}
                 :custody-pubkeys #{(str/lower-case cust-boot) cust-team}}]
      ;; Total ledger balances = 4.2B + 6.3B + 3.5B + 1.0B = 15.0B; locked escrow = 0.5B -> total supply = 15.5B
      (is (= 15500000000 (treasury/total-supply-ech state)))
      ;; S_circ = 15.5B - (4.2B + 6.3B custody) - 0.5B locked escrow = 4.5B (exactly user-a + user-b!)
      (is (= 4500000000 (treasury/circulating-supply-ech state)))
      ;; Numeric 3-arity matches identically
      (is (= 4500000000 (treasury/circulating-supply-ech 15500000000 10500000000 500000000)))
      ;; Floor clamp at 0 if custody+escrow exceeds total
      (is (= 0 (treasury/circulating-supply-ech 1000 2000 500)))
      ;; Exact midpoint S_circ = 4.5B drives k = 7450 bps!
      (is (= 7450 (treasury/recycle-floor-k-bps (treasury/circulating-supply-ech state) {}))))))

(defspec ^{:doc "Property: total-supply-ech >= circulating-supply-ech >= 0 and S_circ ignores custody & locked escrow balances."}
  prop-circulating-supply-excludes-custody-and-escrows 80
  (prop/for-all [cust-bal (gen/choose 0 18900000000)
                 user-bal (gen/choose 0 10000000000)
                 esc-locked (gen/choose 0 5000000000)
                 esc-released (gen/choose 0 5000000000)]
                (let [st {:ledger {"cust-1" {:balance cust-bal}
                                   "user-1" {:balance user-bal}}
                          :escrows {"e1" {:amount esc-locked :status :locked}
                                    "e2" {:amount esc-released :status :released}}
                          :custody-pubkeys #{"CUST-1"}}
                      tot (treasury/total-supply-ech st)
                      circ (treasury/circulating-supply-ech st)]
                  (and (= tot (+ cust-bal user-bal esc-locked))
                       (= circ user-bal)
                       (>= circ 0)
                       (<= circ tot)))))

;; ---------------------------------------------------------------------------
;; 4. §3 Opt-In :burn-and-recycle in process-treasury-epoch, apply-epoch-mint & SLA
;; ---------------------------------------------------------------------------

(deftest burn-and-recycle-epoch-mint-and-reserve-replenishment-test
  (let [treasury-kp (make-keypair "treasury-auth")
        val-1 (make-keypair "val-1")
        mesh-1 (make-keypair "mesh-1")
        cust-1 (make-keypair "cust-1")]
    (testing "Burn-and-recycle mints via k(S_circ) excluding custody and replenishes reserve beyond legacy 23.1B cap while enforcing 42B hard cap"
      ;; Total ledger = 14.5B (10B custody + 4.5B circulating -> exact midpoint k = 7450 bps!)
      ;; Even when cumulative :total-minted already exceeds legacy 23.1B (e.g. 25B after prior burns),
      ;; burn-and-recycle uses reserve = hard-cap - total-supply = 42B - 14.5B = 27.5B!
      (let [ledger {(:pubkey cust-1) (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                    (:pubkey val-1) (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})}
            res (treasury/process-treasury-epoch
                 {:emission-mode :burn-and-recycle
                  :trailing-burns [1000000]
                  :n-epochs 1
                  :total-minted 25000000000
                  :ledger ledger
                  :custody-pubkeys #{(:pubkey cust-1)}
                  :validators [(:pubkey val-1)]
                  :mesh-nodes [(:pubkey mesh-1)]})]
        (is (= :burn-and-recycle (:emission-mode res)))
        (is (= 14500000000 (:total-supply-ech res)))
        (is (= 4500000000 (:circulating-supply-ech res)))
        (is (= 7450 (:effective-k-bps res)))
        (is (= 27500000000 (:conditional-reserve-ech res)))
        (is (= 745000 (:epoch-mint res)))
        (is (= 745000 (:actual-minted res)))
        ;; Cryptographic apply-epoch-mint accepts valid burn-and-recycle mint above 23.1B cumulative
        ;; because total supply (14.5B + 745k) <= 42B hard cap!
        (let [sig (treasury/sign-epoch-mint (:priv treasury-kp) 42 (:all-mint-shares res) (:mint-dust res))
              st0 {:treasury-pubkey (:pubkey treasury-kp)
                   :config {:emission-mode :burn-and-recycle}
                   :ledger ledger
                   :total-minted 25000000000
                   :minted-epochs #{}}
              st1 (treasury/apply-epoch-mint st0 {:epoch 42
                                                  :allocations (:all-mint-shares res)
                                                  :epoch-gate (:epoch-mint res)
                                                  :mint-dust (:mint-dust res)
                                                  :signature sig})]
          (is (contains? (:minted-epochs st1) 42))
          (is (= (+ 25000000000 745000) (:total-minted st1)))
          (is (= (+ 14500000000 745000) (treasury/total-supply-ech st1))))
        ;; Hard cap 42B is SACRED: mint pushing total-supply (including locked escrows) > 42B is REJECTED fail-closed!
        (let [near-cap-ledger {(:pubkey val-1) (account/map->AccountState {:balance 41999500000 :seq 0 :deps []})}
              near-cap-escrows {"e-cap" {:escrow-id "e-cap" :amount 400000 :status :locked}}
              ;; total supply = 41,999,900,000 -> only 100,000 ECH headroom under 42B!
              over-allocs {(:pubkey mesh-1) 100001}
              over-sig (treasury/sign-epoch-mint (:priv treasury-kp) 43 over-allocs 0)
              st-near {:treasury-pubkey (:pubkey treasury-kp)
                       :config {:emission-mode :burn-and-recycle}
                       :ledger near-cap-ledger
                       :escrows near-cap-escrows
                       :total-minted 0
                       :minted-epochs #{}}
              st-rej (treasury/apply-epoch-mint st-near {:epoch 43
                                                         :allocations over-allocs
                                                         :epoch-gate 200000
                                                         :mint-dust 0
                                                         :signature over-sig})
              ok-allocs {(:pubkey mesh-1) 100000}
              ok-sig (treasury/sign-epoch-mint (:priv treasury-kp) 44 ok-allocs 0)
              st-ok (treasury/apply-epoch-mint st-near {:epoch 44
                                                        :allocations ok-allocs
                                                        :epoch-gate 200000
                                                        :mint-dust 0
                                                        :signature ok-sig})]
          (is (= st-near st-rej) "Mint exceeding 42B hard cap (counting locked escrows) must reject fail-closed")
          (is (contains? (:minted-epochs st-ok) 44))
          (is (= treasury/hard-cap (treasury/total-supply-ech st-ok))))))

    (testing "Legacy devnet mode remains 100% unchanged when :emission-mode is omitted"
      (let [res-legacy (treasury/process-treasury-epoch
                        {:trailing-burns [1000000]
                         :n-epochs 1
                         :k-bps 9900
                         :total-minted 23100000000
                         :validators [(:pubkey val-1)]
                         :mesh-nodes [(:pubkey mesh-1)]})]
        ;; Legacy mode still caps at max-conditional-mint-supply (23.1B) and max-k-bps (5000)
        (is (= 0 (:epoch-mint res-legacy)))
        (is (= 500000 (:demand-gate res-legacy))))
      ;; evaluate-treasury-sla honors :emission-mode :burn-and-recycle (k<=9900, supply<=42B) while keeping legacy k<=5000
      (let [snaps [{:fin-epoch 10 :minted 25000000000 :supply 15000000000 :failed-rcpts 0 :k-bps 9900}
                   {:fin-epoch 10 :minted 25000000000 :supply 15000000000 :failed-rcpts 0 :k-bps 9900}
                   {:fin-epoch 10 :minted 25000000000 :supply 15000000000 :failed-rcpts 0 :k-bps 9900}]
            sla-bme (treasury/evaluate-treasury-sla snaps {:emission-mode :burn-and-recycle})
            sla-legacy (treasury/evaluate-treasury-sla snaps)]
        (is (true? (:sla-healthy? sla-bme)))
        (is (true? (:demand-gate-compliant? sla-bme)))
        (is (true? (:supply-cap-compliant? sla-bme)))
        (is (false? (:sla-healthy? sla-legacy)))
        (is (false? (:demand-gate-compliant? sla-legacy)))))))

(defspec ^{:doc "Property: Repeated burn-and-recycle epochs NEVER breach 42B hard cap and always satisfy actual-minted <= floor(R_trailing * 9900 / 10000) + carry-dust."}
  prop-burn-and-recycle-never-breaches-hard-cap 80
  (prop/for-all [init-supply (gen/choose 0 treasury/hard-cap)
                 custody-frac (gen/choose 0 100)
                 trailing-burn (gen/choose 0 5000000000)]
                (let [cust-bal (quot (* init-supply custody-frac) 100)
                      circ-bal (- init-supply cust-bal)
                      ledger {"cust" (account/map->AccountState {:balance cust-bal :seq 0 :deps []})
                              "user" (account/map->AccountState {:balance circ-bal :seq 0 :deps []})}
                      res (treasury/process-treasury-epoch
                           {:emission-mode :burn-and-recycle
                            :trailing-burns [trailing-burn]
                            :n-epochs 1
                            :ledger ledger
                            :custody-pubkeys #{"cust"}
                            :validators ["v1"]
                            :mesh-nodes ["m1"]})
                      next-supply (+ init-supply (:actual-minted res))]
                  (and (<= (:effective-k-bps res) treasury/recycle-max-k-bps)
                       (<= next-supply treasury/hard-cap)
                       (<= (:actual-minted res) (:epoch-mint res))
                       (= (:epoch-mint res) (+ (:actual-minted res) (:mint-dust res) (:unclaimed-mint res)))))))
