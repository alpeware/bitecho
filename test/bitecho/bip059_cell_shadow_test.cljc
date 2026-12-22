(ns bitecho.bip059-cell-shadow-test
  "BIP-059-CELL-SHADOW Strict-TDD Generative & Adversarial Invariant Suite (Rule 1).
   Covers all 7 ratified Stage-1 invariants plus Axiom M1/M2/L1/L2 & Lumen 426 refinements:
   1. BigInt sub-unit overflow safety (`4.2e15`) + exact legacy equivalence (`M1`).
   2. Cross-runtime `puzzle-cid-strict` determinism, pinned CID preservation (`D1`),
      non-portable AST fail-closed rejection, and SCI-free `puzzle-ops/try-puzzle-cid`.
   3. Unified 8-bucket conservation (incl. `[:rollup-ledger :escrows]`) + BIP-058
      `:burn-and-recycle` `live_supply <= HARD_CAP` (`D5`).
   4. Zero-interference `:disabled` (`0` keys) & `:shadow-read-only` 5-ledger bijection,
      multi-asset `[origin-kind asset-id]` totals (`L1`), O(1) `:voucher-channel` with
      gross `d` & `25/0` burn floor (`L2`), strict string `origin-id`, bounded `:meta`.
   5. Divergence & saturation fail-visible (`:fx/diagnose`, `:healthy? false`, never
      blocking legacy consensus in `:shadow-read-only`; fail-closed in `:active-cutover`).
   6. Cross-ledger ID collision isolation, `:shadow-rev` monotonic nullifiers on Vault-DAC
      spends / `:allocate`, and bounded `168`-epoch pruning + replay window safety.
   7. Snapshot v1 frozen N/N-1 digest vs Snapshot v2 (`:snapshot-schema-version 2`,
      `\"bitecho-state-checkpoint-v2\"`, `:bounty-escrows`, `:vault-spend-dacs`, `:rollup-ledger`,
      `:cells`, `:cell-nullifiers`, `:rev-by-origin`), v1 downgrade rejection, genesis-lift
      re-derivation with `:rev-by-origin` continuity, and v2-gated Vault-DAC revoke priority."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fx :as fx]
            [bitecho.light-node.core :as light-core]
            [bitecho.physics.receipt :as receipt]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-nonempty-id
  (gen/fmap (fn [n] (str "id-" n)) (gen/choose 1 100000)))

(def ^:private gen-owner
  (gen/elements ["echp1owner0000000000000000000000000000000000000000000000000001"
                 "echp1owner0000000000000000000000000000000000000000000000000002"
                 "echp1owner0000000000000000000000000000000000000000000000000003"]))

(def ^:private net-ctx
  {:network-uri "devnet.bitecho.org"
   :network-genesis-cid (apply str (repeat 64 "1"))})

;; =============================================================================
;; 1. Sub-Unit Overflow Safety (`4.2e15`) + Exact Legacy Equivalence (`M1`/`D2`)
;; =============================================================================

(deftest prop-subunit-overflow-and-legacy-equivalence-test
  (testing "M1/D2: BigInt calculate-settlement-take & apportion-settlement-take match legacy exactly on safe range and never overflow up to 4.2e15"
    (let [res-legacy
          (tc/quick-check
           60
           (prop/for-all
            [amts (gen/not-empty (gen/vector (gen/choose 1 100000000) 1 8))
             bps (gen/choose 0 200)]
            (let [total-gross (reduce + 0 amts)
                  take-fn (burn/calculate-settlement-take total-gross bps)
                  expected-legacy (quot (* total-gross bps) 10000)
                  conds (mapv (fn [i a] {:type :release :receiver (str "r" i) :amount a})
                              (range (count amts)) amts)
                  app (escrow/apportion-settlement-take conds bps)
                  sum-take (reduce + 0 (map :take app))
                  sum-net (reduce + 0 (map :net app))
                  exp-total-take (escrow/calculate-escrow-settlement-take total-gross bps)]
              (and (= take-fn expected-legacy)
                   (= sum-take exp-total-take)
                   (= (+ sum-net sum-take) total-gross)
                   (every? #(and (<= 0 (:take %) (:amount %))
                                 (= (:net %) (- (:amount %) (:take %))))
                           app)))))
          res-subunits
          (tc/quick-check
           60
           (prop/for-all
            [weights (gen/not-empty (gen/vector (gen/choose 1 1000000) 2 10))
             scale (gen/choose 100000000 1000000000)
             bps (gen/elements [1 25 50 100 200])]
            (let [amts (mapv (fn [w] (min 400000000000000 (* w scale))) weights)
                  total-gross (reduce + 0 amts)]
              (if (> total-gross treasury/hard-cap-sub-units)
                true
                (let [conds (mapv (fn [i a] {:type :release :receiver (str "r" i) :amount a})
                                  (range (count amts)) amts)
                      app (escrow/apportion-settlement-take conds bps)
                      sum-take (reduce + 0 (map :take app))
                      sum-net (reduce + 0 (map :net app))
                      exp-total-take (escrow/calculate-escrow-settlement-take total-gross bps)]
                  (and (= sum-take exp-total-take)
                       (= (+ sum-net sum-take) total-gross)
                       (every? #(and (<= 0 (:take %) (:amount %))
                                     (= (:net %) (- (:amount %) (:take %))))
                               app)))))))]
      (is (:pass? res-legacy) (pr-str res-legacy))
      (is (:pass? res-subunits) (pr-str res-subunits)))))

;; =============================================================================
;; 2. Cross-Runtime `puzzle-cid-strict` & SCI-Free `try-puzzle-cid` (`D1`)
;; =============================================================================

(deftest prop-puzzle-cid-strict-determinism-and-rejection-test
  (testing "D1: Pinned canonical CIDs preserved verbatim under strict subset, formatting/comment/; fn* perturbations invariant, non-portable ASTs fail closed"
    ;; Existing pinned CIDs MUST remain bit-identical
    (let [htlc-res (puzzle/puzzle-cid-strict puzzle-ops/standard-htlc-puzzle-source)
          bounty-res (puzzle/puzzle-cid-strict puzzle-ops/canonical-bounty-puzzle-source)]
      (is (true? (:ok? htlc-res)))
      (is (= puzzle-ops/standard-htlc-cid-hex (:cid htlc-res)))
      (is (true? (:ok? bounty-res)))
      (is (= puzzle-ops/canonical-bounty-cid-hex (:cid bounty-res))))

    ;; Comment + "; fn*" + whitespace + map/set reordering invariance
    (let [base "(fn [env sol] {:b 2 :a #{1 2 3} :ok true :x nil :s \"hi\" :n -9007199254740991 :m 9007199254740991})"
          perturbed (str ";; fn* comment-griefing attempt\r\n"
                         "  (fn   [env   sol]  ;; another ; fn* comment\n"
                         "    {:m 9007199254740991\t:n -9007199254740991 :s \"hi\" :x nil :ok true :a #{3 1 2} :b 2})\r\n")
          r1 (puzzle/puzzle-cid-strict base)
          r2 (puzzle/puzzle-cid-strict perturbed)]
      (is (true? (:ok? r1)) (pr-str r1))
      (is (= (:cid r1) (:cid r2))))

    ;; Adversarial non-portable inputs MUST fail closed (0 silent UTF-8 fallback!)
    (doseq [bad-src ["(fn [e s] [[:release 1.0 (:receiver e)]])"
                     "(fn [e s] [[:release 0.0 (:receiver e)]])"
                     "(fn [e s] [[:release 1e5 (:receiver e)]])"
                     "(fn [e s] [[:release 9007199254740992 (:receiver e)]])"
                     "(fn [e s] [[:release -9007199254740992 (:receiver e)]])"
                     "(fn [e s] (= \\space (:x s)))"
                     "#(+ % 1)"
                     "(fn* [e s] [])"
                     "(fn [e s] 1/2)"
                     "(fn [e s] #\"abc\")"
                     "(fn [e s] [unclosed"]]
      (let [res (puzzle/puzzle-cid-strict bad-src)]
        (is (false? (:ok? res)) (str "Expected fail-closed rejection for: " bad-src " got: " (pr-str res)))
        (is (= :non-portable-puzzle-ast (:error res)) (str "Wrong error for: " bad-src))))

    ;; Comment containing "; fn*" MUST NOT trigger raw-text fn* censorship when strict AST check is used
    (let [commented-htlc (str ";; note: fn* is banned at AST level\n" puzzle-ops/standard-htlc-puzzle-source)
          ev-res (puzzle/eval-puzzle commented-htlc
                                     {:mode :payer-authorized}
                                     {:amount 100 :receiver "r1" :puzzle-hash puzzle-ops/standard-htlc-cid-hex}
                                     {:strict-ast? true})]
      (is (true? (:valid? ev-res)) (pr-str ev-res)))

    ;; Non-throwing `puzzle-ops/try-puzzle-cid` fast-paths precomputed CIDs even when SCI is unloaded
    (let [saved @puzzle-ops/sci-runtime-atom]
      (try
        (reset! puzzle-ops/sci-runtime-atom nil)
        #?(:clj
           (binding [puzzle-ops/*disable-auto-clj-sci* true]
             (is (= {:ok? true :cid puzzle-ops/standard-htlc-cid-hex :precomputed? true}
                    (puzzle-ops/try-puzzle-cid puzzle-ops/standard-htlc-puzzle-source)))
             (is (= {:ok? true :cid puzzle-ops/canonical-bounty-cid-hex :precomputed? true}
                    (puzzle-ops/try-puzzle-cid puzzle-ops/canonical-bounty-puzzle-source)))
             (let [unloaded (puzzle-ops/try-puzzle-cid "(fn [e s] [])")]
               (is (false? (:ok? unloaded)))
               (is (= :sci-runtime-not-loaded (:error unloaded)))))
           :cljs
           (do
             (is (= {:ok? true :cid puzzle-ops/standard-htlc-cid-hex :precomputed? true}
                    (puzzle-ops/try-puzzle-cid puzzle-ops/standard-htlc-puzzle-source)))
             (let [unloaded (puzzle-ops/try-puzzle-cid "(fn [e s] [])")]
               (is (false? (:ok? unloaded)))
               (is (= :sci-runtime-not-loaded (:error unloaded))))))
        (finally
          (reset! puzzle-ops/sci-runtime-atom saved))))))

;; =============================================================================
;; 3. 8-Bucket Conservation + BIP-058 `:burn-and-recycle` (`D5`)
;; =============================================================================

(deftest prop-8bucket-conservation-and-burn-and-recycle-test
  (testing "D5: verify-8-bucket-conservation includes [:rollup-ledger :escrows] and supports :burn-and-recycle live_supply <= HARD_CAP"
    (let [res
          (tc/quick-check
           50
           (prop/for-all
            [liq (gen/choose 0 1000000)
             esc (gen/choose 0 500000)
             bnt (gen/choose 0 500000)
             vlt (gen/choose 0 500000)
             rlp-cap (gen/choose 100 500000)
             rlp-spent (gen/choose 0 100)
             unalloc (gen/choose 0 500000)
             burned (gen/choose 0 500000)
             sunset (gen/choose 0 500000)]
            (let [rlp-rem (- rlp-cap rlp-spent)
                  total (+ liq esc bnt vlt rlp-rem unalloc burned sunset)
                  st {:ledger {"a" {:balance liq}}
                      :escrows {"e1" {:status :locked :amount esc}
                                "e2" {:status :released :amount 99999}}
                      :bounty-escrows {"b1" {:status :open :gross-amount bnt}}
                      :vaults {"v1" {:balance vlt :status :active}}
                      :rollup-ledger {:escrows {"dac-1" {:asset-id :ECHO :cap rlp-cap :spent rlp-spent :refunded? false}
                                                "dac-2" {:asset-id :ECHO :cap 777 :spent 0 :refunded? true}
                                                "dac-3" {:asset-id [(apply str (repeat 64 "a")) :sub] :cap 888 :spent 0 :refunded? false}}}
                      :root-unallocated unalloc
                      :total-burned burned
                      :sunset-custody-burned sunset
                      :genesis-custody-supply total
                      :total-minted 0}
                  r (vault/verify-8-bucket-conservation st)]
              (and (true? (:ok? r))
                   (= rlp-rem (get-in r [:buckets :rollup-escrows]))
                   (= (- total burned sunset) (:live-supply r))))))]
      (is (:pass? res) (pr-str res)))

    ;; Under :burn-and-recycle, cumulative genesis + minted > 42B is VALID iff live_supply <= 42B!
    (let [cap vault/max-supply-cap-ech
          st-rec {:ledger {"a" {:balance 10000000000}}
                  :vaults {"v1" {:balance 10000000000 :status :active}}
                  :total-burned 30000000000
                  :sunset-custody-burned 0
                  :genesis-custody-supply 20000000000
                  :total-minted 30000000000} ;; cumulative = 50B > 42B, live = 20B <= 42B
          r-legacy (vault/verify-8-bucket-conservation st-rec {:emission-mode :legacy-cap})
          r-recycle (vault/verify-8-bucket-conservation st-rec {:emission-mode :burn-and-recycle})]
      (is (false? (:ok? r-legacy)))
      (is (= :supply-cap-exceeded (:error r-legacy)))
      (is (true? (:ok? r-recycle)) (pr-str r-recycle))
      (is (= 20000000000 (:live-supply r-recycle)))
      ;; Live supply > cap STILL fails closed under :burn-and-recycle!
      (let [st-over (assoc-in st-rec [:ledger "a" :balance] (+ cap 1))
            st-over (assoc st-over :total-minted (+ 30000000000 (- (+ cap 1) 10000000000)))
            r-over (vault/verify-8-bucket-conservation st-over {:emission-mode :burn-and-recycle})]
        (is (false? (:ok? r-over)))
        (is (= :supply-cap-exceeded (:error r-over)))))))

;; =============================================================================
;; 4. Zero-Interference `:disabled` & `:shadow-read-only` 5-Ledger Bijection
;; =============================================================================

(deftest prop-shadow-disabled-zero-footprint-and-5ledger-parity-test
  (testing "M1: :disabled adds 0 keys to init-state and init-light-state"
    (let [s0 (sm/init-state [] "pk1")
          ls0 (light-core/init-light-state "pk1" {})]
      (is (not (contains? s0 :cell-shadow)))
      (is (not (contains? s0 :cells)))
      (is (not (contains? ls0 :cell-shadow)))
      (is (not (contains? ls0 :cells)))))

  (testing "All 5 legacy locked-value ledgers mirror into Cell-Shadow with exact per-[origin asset] totals, O(1) voucher-channel, 25/0 burn floor, and zero legacy mutation"
    (let [res
          (tc/quick-check
           40
           (prop/for-all
            [esc-amt (gen/choose 100 50000)
             bnt-amt (gen/choose 200 50000)
             vlt-amt (gen/choose 1000 50000)
             dac-spend (gen/choose 10 500)
             htlc-amt (gen/choose 10 50000)
             vc-cap (gen/choose 1000 50000)
             vc-steps (gen/vector (gen/choose 20 120) 1 8)
             owner gen-owner]
            (let [sh0 (cell/init-shadow-state (assoc net-ctx :mode :shadow-read-only))
                  ;; 1. Escrow lock -> release
                  [sh1 fx1] (cell/apply-shadow-op sh0 {:op :lock
                                                       :origin-kind :escrow
                                                       :origin-id "esc-1"
                                                       :owner owner
                                                       :amount esc-amt
                                                       :asset-id :ECHO
                                                       :puzzle-cid puzzle-ops/standard-htlc-cid-hex
                                                       :epoch 10
                                                       :expires-epoch 50})
                  ;; 2. Bounty create -> settle (verbatim legacy profile)
                  [sh2 fx2] (cell/apply-shadow-op sh1 {:op :lock
                                                       :origin-kind :bounty-escrow
                                                       :origin-id "bnt-1"
                                                       :owner owner
                                                       :amount bnt-amt
                                                       :asset-id :ECHO
                                                       :puzzle-cid puzzle-ops/canonical-bounty-cid-hex
                                                       :epoch 10
                                                       :meta {:legacy-profile :bounty-v1-gross-split}})
                  ;; 3. Vault create (:bootstrap custody) -> DAC spend (seq unchanged, shadow-rev increments!)
                  [sh3 fx3] (cell/apply-shadow-op sh2 {:op :lock
                                                       :origin-kind :vault
                                                       :origin-id "vlt-1"
                                                       :owner owner
                                                       :amount vlt-amt
                                                       :asset-id :ECHO
                                                       :puzzle-cid (apply str (repeat 64 "c"))
                                                       :custody-bucket :bootstrap
                                                       :chartered? true
                                                       :seq 1
                                                       :epoch 10})
                  take-dac (escrow/calculate-escrow-settlement-take dac-spend 50)
                  [sh4 fx4] (cell/apply-shadow-op sh3 {:op :relock
                                                       :origin-kind :vault
                                                       :origin-id "vlt-1"
                                                       :spend-kind :dac-spend
                                                       :new-amount (- vlt-amt dac-spend)
                                                       :released-net (- dac-spend take-dac)
                                                       :burn-amount take-dac
                                                       :seq 1 ;; vault-seq unchanged!
                                                       :epoch 11})
                  ;; 4. Bridge HTLC lock on custom asset-id (multi-asset separation L1!)
                  sub-asset [(apply str (repeat 64 "d")) :usdc]
                  [sh5 fx5] (cell/apply-shadow-op sh4 {:op :lock
                                                       :origin-kind :htlc
                                                       :origin-id "htlc-1"
                                                       :owner owner
                                                       :amount htlc-amt
                                                       :asset-id sub-asset
                                                       :puzzle-cid puzzle-ops/standard-htlc-cid-hex
                                                       :epoch 11
                                                       :expires-epoch 40})
                  ;; 5. Voucher-channel lock + N sequential O(1) HWM rollup settlements (gross delta d, 25/0 floor)
                  [sh6 fx6] (cell/apply-shadow-op sh5 {:op :lock
                                                       :origin-kind :voucher-channel
                                                       :origin-id "dac-vc-1"
                                                       :owner owner
                                                       :amount vc-cap
                                                       :asset-id :ECHO
                                                       :puzzle-cid puzzle-ops/standard-htlc-cid-hex
                                                       :seq 0
                                                       :epoch 11
                                                       :expires-epoch 200})
                  [sh7 vc-spent vc-burn vc-ok?]
                  (reduce
                   (fn [[sh spent acc-b ok?] [idx d]]
                     (if (or (not ok?) (> (+ spent d) vc-cap))
                       [sh spent acc-b ok?]
                       (let [sp (receipt/split-rollup-charge d {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0})
                             b-amt (:burned sp)
                             rem' (- vc-cap (+ spent d))
                             [sh' fx'] (cell/apply-shadow-op sh {:op :relock
                                                                 :origin-kind :voucher-channel
                                                                 :origin-id "dac-vc-1"
                                                                 :spend-kind :voucher-settle
                                                                 :gross-delta d
                                                                 :new-amount rem'
                                                                 :released-net (- d b-amt)
                                                                 :burn-amount b-amt
                                                                 :validator-credit 0
                                                                 :seq (inc idx)
                                                                 :epoch (+ 12 idx)})
                             live-vc-count (count (filter #(= :voucher-channel (:origin-kind %)) (vals (:cells sh'))))]
                         [sh' (+ spent d) (+ acc-b b-amt)
                          (and ok?
                               (true? (:ok? sp))
                               (empty? fx')
                               (<= live-vc-count 1)
                               (= 0 (long (or (:validator-credit sp) 0)))
                               (>= (* 10000 b-amt) (* 2500 d)))])))
                   [sh6 0 0 true]
                   (map-indexed vector vc-steps))
                  ;; Bootstrap sunset burns remaining :bootstrap vault into :sunset-burn
                  [sh8 fx8] (cell/apply-bootstrap-sunset-shadow sh7 26280)
                  all-fx (concat fx1 fx2 fx3 fx4 fx5 fx6 fx8)]
              (and vc-ok?
                   (empty? all-fx)
                   (true? (:healthy? sh8))
                   (zero? (:divergence-count sh8))
                   ;; Multi-asset totals separated by [origin-kind asset-id]
                   (= esc-amt (get-in sh8 [:totals-by-origin [:escrow :ECHO]]))
                   (= bnt-amt (get-in sh8 [:totals-by-origin [:bounty-escrow :ECHO]]))
                   (= 0 (get-in sh8 [:totals-by-origin [:vault :ECHO]] 0))
                   (= htlc-amt (get-in sh8 [:totals-by-origin [:htlc sub-asset]]))
                   (= (- vc-cap vc-spent) (get-in sh8 [:totals-by-origin [:voucher-channel :ECHO]]))
                   ;; Custody burn isolated from commercial burn; sunset isolated in :sunset-burn
                   (= take-dac (get-in sh8 [:burn-totals :custody-burn]))
                   (= vc-burn (get-in sh8 [:burn-totals :commercial-burn]))
                   (= (- vlt-amt dac-spend) (get-in sh8 [:burn-totals :sunset-burn]))
                   ;; Vault shadow-rev advanced on DAC spend + sunset (0 -> 1 -> 2)
                   (= 2 (get-in sh8 [:rev-by-origin [:vault "vlt-1"]]))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 5. Divergence & Saturation Fail-Visible / Never-Blocks (`M2`, `Lumen 426`)
;; =============================================================================

(deftest prop-divergence-and-saturation-semantics-test
  (testing "M2 / Lumen 426: Shadow divergence, cap saturation, nullifier saturation, non-string origin-id, and oversized meta emit canonical :fx/diagnose + latch :healthy? false without throwing"
    (let [sh0 (cell/init-shadow-state (assoc net-ctx
                                             :mode :shadow-read-only
                                             :max-active-cells-per-principal 2
                                             :max-active-cells-global 3
                                             :max-nullifiers 2
                                             :max-settled-cells 2))
          ;; Non-string origin-id fails visible (L1: never silently coerce 1 -> "1")
          [sh-bad-id fx-bad-id] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :escrow :origin-id 1 :owner "o1" :amount 10 :asset-id :ECHO :puzzle-cid puzzle-ops/standard-htlc-cid-hex :epoch 1})
          ;; Oversized meta fails visible (L1)
          big-meta (into {} (map (fn [i] [(keyword (str "k" i)) i]) (range 12)))
          [_ fx-meta] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :escrow :origin-id "e-meta" :owner "o1" :amount 10 :asset-id :ECHO :puzzle-cid puzzle-ops/standard-htlc-cid-hex :epoch 1 :meta big-meta})
          ;; Per-principal cap saturation (cap = 2)
          [s1 _] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :escrow :origin-id "e1" :owner "o1" :amount 10 :asset-id :ECHO :puzzle-cid puzzle-ops/standard-htlc-cid-hex :epoch 1})
          [s2 _] (cell/apply-shadow-op s1 {:op :lock :origin-kind :escrow :origin-id "e2" :owner "o1" :amount 10 :asset-id :ECHO :puzzle-cid puzzle-ops/standard-htlc-cid-hex :epoch 1})
          [s3 fx-cap] (cell/apply-shadow-op s2 {:op :lock :origin-kind :escrow :origin-id "e3" :owner "o1" :amount 10 :asset-id :ECHO :puzzle-cid puzzle-ops/standard-htlc-cid-hex :epoch 1})
          ;; Nullifier window saturation (cap = 2, all young < 168 epochs)
          [s2a _] (cell/apply-shadow-op s2 {:op :consume :origin-kind :escrow :origin-id "e1" :spend-kind :release :released-net 9 :burn-amount 1 :epoch 2})
          [s2b _] (cell/apply-shadow-op s2a {:op :consume :origin-kind :escrow :origin-id "e2" :spend-kind :release :released-net 9 :burn-amount 1 :epoch 2})
          [s2c _] (cell/apply-shadow-op s2b {:op :lock :origin-kind :escrow :origin-id "e4" :owner "o1" :amount 10 :asset-id :ECHO :puzzle-cid puzzle-ops/standard-htlc-cid-hex :epoch 3})
          [s2d fx-null-sat] (cell/apply-shadow-op s2c {:op :consume :origin-kind :escrow :origin-id "e4" :spend-kind :release :released-net 9 :burn-amount 1 :epoch 3})
          ;; Parity check detects out-of-band legacy tampering loudly
          [s-tamper fx-tamper] (cell/verify-shadow-parity s2 {:escrows {"e1" {:status :locked :amount 999}
                                                                        "e2" {:status :locked :amount 10}}})]
      (is (false? (:healthy? sh-bad-id)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :cell-invalid-origin-id (:code %))) fx-bad-id))
      (is (every? fx/valid-effect? fx-bad-id))
      (is (some #(= :cell-meta-bound-exceeded (:code %)) fx-meta))
      (is (false? (:healthy? s3)))
      (is (some #(= :cell-active-cap-exceeded (:code %)) fx-cap))
      (is (false? (:healthy? s2d)))
      (is (some #(= :cell-nullifier-window-saturated (:code %)) fx-null-sat))
      (is (false? (:healthy? s-tamper)))
      (is (pos? (:divergence-count s-tamper)))
      (is (some #(= :cell-shadow-divergence (:code %)) fx-tamper)))))

;; =============================================================================
;; 6. Cross-Ledger ID Collision Isolation & Bounded Pruning
;; =============================================================================

(deftest prop-cross-ledger-id-collision-and-pruning-test
  (testing "Identical string ID across all 5 origin-kinds yields 5 distinct Cell IDs; pruning bounds settled cells & protects replay window >= 168 epochs"
    (let [res
          (tc/quick-check
           40
           (prop/for-all
            [shared-id gen-nonempty-id
             owner gen-owner]
            (let [kinds [:escrow :bounty-escrow :vault :htlc :voucher-channel]
                  cids (mapv #(cell/derive-cell-id (assoc net-ctx :origin-kind % :origin-id shared-id :shadow-rev 0)) kinds)
                  sh0 (cell/init-shadow-state (assoc net-ctx :mode :shadow-read-only))
                  sh-all (reduce (fn [sh k]
                                   (first (cell/apply-shadow-op sh {:op :lock
                                                                    :origin-kind k
                                                                    :origin-id shared-id
                                                                    :owner owner
                                                                    :amount 100
                                                                    :asset-id :ECHO
                                                                    :puzzle-cid puzzle-ops/standard-htlc-cid-hex
                                                                    :epoch 5})))
                                 sh0
                                 kinds)
                  ;; Consume ONLY :escrow — all other 4 MUST remain :live and untouched!
                  [sh-after _] (cell/apply-shadow-op sh-all {:op :consume
                                                             :origin-kind :escrow
                                                             :origin-id shared-id
                                                             :spend-kind :refund
                                                             :released-net 100
                                                             :burn-amount 0
                                                             :epoch 10})
                  ;; Prune at epoch 177 (< 10 + 168 = 178): nullifier MUST NOT be evicted!
                  sh-mid (cell/prune-shadow-state sh-after 177)
                  ;; Prune at epoch 178 (>= 10 + 168): settled cell + expired nullifier cleanly pruned, 4 live cells preserved!
                  sh-pruned (cell/prune-shadow-state sh-after 178)]
              (and (= 5 (count (set cids)))
                   (= 4 (count (:cells sh-after)))
                   (= 1 (count (:nullifiers sh-mid)))
                   (= 4 (count (:cells sh-pruned)))
                   (= 0 (count (:settled-cells sh-pruned)))
                   (= 0 (count (:nullifiers sh-pruned)))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 7. Snapshot v1 Frozen vs v2 Genesis + Downgrade Reject + Genesis Lift + Priority
;; =============================================================================

(deftest prop-snapshot-v1-v2-roundtrip-downgrade-and-genesis-lift-test
  (testing "D6 / M1 / M2: v1 digest untouched in :shadow-read-only; v2 hashes bounty-escrows, vault-spend-dacs, rollup-ledger, cells, cell-nullifiers, rev-by-origin; downgrade rejected; genesis lift re-derives IDs with rev continuity"
    (let [kp (crypto/generate-keypair "bip059-cell-shadow-snap-v2-val")
          pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          priv (:private kp)
          b (streamlet/->Block 10 "gen" [] pub-hex 10)
          bh (streamlet/hash-block b)
          base-st (-> (sm/init-state [] pub-hex (assoc config/default-config :validators [pub-hex]))
                      (assoc :last-executed-finalized-epoch 10
                             :latest-finalized-block-hash bh
                             :blocks {bh b}
                             :block-depths {bh 10}
                             :ledger {pub-hex {:balance 1000 :seq 1 :deps []}}
                             :bounty-escrows {"b1" {:status :open :gross-amount 50}}
                             :vault-spend-dacs {"vd1" {:dac-id "vd1" :vault-id "v1" :revoked? true}}
                             :rollup-ledger {:escrows {"r1" {:asset-id :ECHO :cap 100 :spent 20 :refunded? false}}}
                             :settled-escrow-ids #{"old-e1"}))
          ;; 1. v1 digest MUST be bit-identical with or without ephemeral :cell-shadow!
          st-with-shadow (assoc base-st :cell-shadow (cell/init-shadow-state (assoc net-ctx :mode :shadow-read-only)))
          snap-v1-a (sm/build-checkpoint-snapshot base-st)
          snap-v1-b (sm/build-checkpoint-snapshot st-with-shadow)]
      (is (not (contains? snap-v1-b :cell-shadow)))
      (is (not (contains? snap-v1-b :snapshot-schema-version)))
      (is (= (sm/compute-checkpoint-state-digest snap-v1-a)
             (sm/compute-checkpoint-state-digest snap-v1-b)))

      ;; 2. v2 snapshot covers ALL authoritative maps + reserved :cells, :cell-nullifiers, :rev-by-origin
      (let [st-v2 (-> base-st
                      (assoc-in [:config :snapshot-schema-version] 2)
                      (assoc-in [:config :min-snapshot-schema-version] 2)
                      (assoc :cells {} :cell-nullifiers {} :rev-by-origin {[:vault "v1"] 3}))
            snap-v2 (sm/build-checkpoint-snapshot st-v2)
            d-v2 (sm/compute-checkpoint-state-digest snap-v2)
            att-v2 (sm/sign-checkpoint-attestation priv pub-hex 10 bh d-v2)
            cp-v2 (assoc snap-v2 :state-digest d-v2 :checkpoint-qc [att-v2])]
        (is (= 2 (:snapshot-schema-version snap-v2)))
        (is (= {[:vault "v1"] 3} (:rev-by-origin snap-v2)))
        (is (true? (sm/verify-checkpoint-qc? st-v2 cp-v2)))

        ;; Tampering ANY v2 field invalidates verify-checkpoint-qc?
        (is (false? (sm/verify-checkpoint-qc? st-v2 (assoc-in cp-v2 [:bounty-escrows "b1" :gross-amount] 999))))
        (is (false? (sm/verify-checkpoint-qc? st-v2 (assoc-in cp-v2 [:vault-spend-dacs "vd1" :revoked?] false))))
        (is (false? (sm/verify-checkpoint-qc? st-v2 (assoc-in cp-v2 [:rollup-ledger :escrows "r1" :spent] 0))))
        (is (false? (sm/verify-checkpoint-qc? st-v2 (assoc-in cp-v2 [:rev-by-origin [:vault "v1"]] 0))))

        ;; Downgrade attack: v1 checkpoint rejected when :min-snapshot-schema-version 2!
        (let [d-v1 (sm/compute-checkpoint-state-digest snap-v1-a)
              att-v1 (sm/sign-checkpoint-attestation priv pub-hex 10 bh d-v1)
              cp-v1 (assoc snap-v1-a :state-digest d-v1 :checkpoint-qc [att-v1])]
          (is (true? (sm/verify-checkpoint-qc? base-st cp-v1)))
          (is (false? (sm/verify-checkpoint-qc? st-v2 cp-v1))))

        ;; handle-receive-checkpoint restores v2 fields including :vault-spend-dacs & :rev-by-origin
        (let [fresh-v2 (-> (sm/init-state [] pub-hex (assoc config/default-config
                                                            :validators [pub-hex]
                                                            :snapshot-schema-version 2
                                                            :min-snapshot-schema-version 2))
                           (assoc :epoch 0 :last-executed-finalized-epoch 0))
              restored (:state (sm/handle-receive-checkpoint fresh-v2 cp-v2))]
          (is (= true (get-in restored [:vault-spend-dacs "vd1" :revoked?])))
          (is (= {[:vault "v1"] 3} (:rev-by-origin restored)))
          (is (= #{"old-e1"} (:settled-escrow-ids restored)))))

      ;; 3. Genesis lift re-derives cell-ids & nullifiers under new genesis-cid preserving :rev-by-origin
      (let [sh0 (cell/init-shadow-state (assoc net-ctx :mode :shadow-read-only))
            [sh1 _] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :vault :origin-id "v1" :owner "o1" :amount 5000 :asset-id :ECHO :puzzle-cid (apply str (repeat 64 "e")) :epoch 1})
            [sh2 _] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :vault :origin-id "v1" :spend-kind :dac-spend :new-amount 4900 :released-net 99 :burn-amount 1 :seq 1 :epoch 2})
            new-gen-cid (apply str (repeat 64 "9"))
            lift (cell/lift-shadow-to-genesis-cells sh2 {:network-uri "mainnet.bitecho.org"
                                                         :network-genesis-cid new-gen-cid})
            old-cid (first (keys (:cells sh2)))
            new-cid (first (keys (:cells lift)))]
        (is (true? (:ok? lift)))
        (is (not= old-cid new-cid))
        (is (= 1 (get-in lift [:rev-by-origin [:vault "v1"]])))
        (is (= 4900 (:amount (get-in lift [:cells new-cid])))))

      ;; 4. Vault-DAC in-block priority: v1 legacy unchanged (both bucket 9), v2 strictly revoke(2) < spend(5)
      (is (= 9 (sm/receipt-block-priority {:type :vault-spend-dac-revoke} {:snapshot-schema-version 1})))
      (is (= 9 (sm/receipt-block-priority {:type :vault-spend-dac-spend} {:snapshot-schema-version 1})))
      (is (< (sm/receipt-block-priority {:type :vault-spend-dac-revoke} {:snapshot-schema-version 2})
             (sm/receipt-block-priority {:type :vault-spend-dac-spend} {:snapshot-schema-version 2})))

        ;; 5. Genesis reset helper supports schema v2 reservation cleanly
      (let [st-gen (deploy/reserve-genesis-v2-cell-state base-st {:network-genesis-cid (apply str (repeat 64 "7"))})]
        (is (= 2 (get-in st-gen [:config :snapshot-schema-version])))
        (is (= 2 (get-in st-gen [:config :min-snapshot-schema-version])))
        (is (= {} (:cells st-gen)))
        (is (= {} (:cell-nullifiers st-gen)))
        (is (= {} (:rev-by-origin st-gen)))))))

;; =============================================================================
;; 7b. Stage-2 r2 Regressions: 4.2e15 Voucher Burn Floor, Nil Gross-Delta, Negative Amounts, Malformed Puzzle CID
;; =============================================================================

(deftest r2-voucher-burn-floor-bigint-and-bounds-regression-test
  (testing "M1: 25/0 voucher burn floor works overflow-free at BIP-058 4.2e15 scale and when gross-delta is nil"
    (let [pcid (apply str (repeat 64 "a"))
          big-total 4200000000000000
          big-gross 4000000000000000
          big-burn  1000000000000000
          big-net   3000000000000000
          big-rem    200000000000000
          sh0 (cell/init-shadow-state (assoc net-ctx :mode :shadow-read-only))
          [sh1 _] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :voucher-channel :origin-id "vc-big"
                                             :owner "alice" :amount big-total :asset-id :ECHO :puzzle-cid pcid :epoch 1})
          ;; Valid exact 25% at 4.2e15 scale (would have thrown ArithmeticException on Long (* 10000 ...))
          [sh-ok fx-ok] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :voucher-channel :origin-id "vc-big"
                                                   :spend-kind :voucher-settle :new-amount big-rem
                                                   :released-net big-net :burn-amount big-burn
                                                   :gross-delta big-gross :seq 1 :epoch 2})
          ;; Under-burned by 1 sub-unit at 4.2e15 scale
          [sh-under fx-under] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :voucher-channel :origin-id "vc-big"
                                                         :spend-kind :voucher-settle :new-amount big-rem
                                                         :released-net (inc big-net) :burn-amount (dec big-burn)
                                                         :gross-delta big-gross :seq 1 :epoch 2})
          ;; Nil gross-delta MUST NOT bypass 25/0 floor!
          [sh-nil fx-nil] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :voucher-channel :origin-id "vc-big"
                                                     :spend-kind :voucher-settle :new-amount big-rem
                                                     :released-net (inc big-net) :burn-amount (dec big-burn)
                                                     :gross-delta nil :seq 1 :epoch 2})]
      (is (true? (:healthy? sh-ok)))
      (is (empty? fx-ok))
      (is (= big-burn (get-in sh-ok [:burn-totals :commercial-burn])))
      (is (false? (:healthy? sh-under)))
      (is (= :cell-voucher-burn-floor-violated (:code (first fx-under))))
      (is (false? (:healthy? sh-nil)))
      (is (= :cell-voucher-burn-floor-violated (:code (first fx-nil))))))

  (testing "M2 & L1: negative burn-amount/released-net rejected; non-nil malformed next-puzzle-cid latches drift"
    (let [pcid (apply str (repeat 64 "b"))
          sh0 (cell/init-shadow-state (assoc net-ctx :mode :shadow-read-only))
          [sh1 _] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :escrow :origin-id "e-neg"
                                             :owner "alice" :amount 1000 :asset-id :ECHO :puzzle-cid pcid :epoch 1})
          [sh-c-neg fx-c-neg] (cell/apply-shadow-op sh1 {:op :consume :origin-kind :escrow :origin-id "e-neg"
                                                         :spend-kind :release :released-net 1100 :burn-amount -100 :epoch 2})
          [sh-r-neg fx-r-neg] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :escrow :origin-id "e-neg"
                                                         :spend-kind :spend :new-amount 500
                                                         :released-net 600 :burn-amount -100 :epoch 2})
          [sh-bad-p fx-bad-p] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :escrow :origin-id "e-neg"
                                                         :spend-kind :spend :new-amount 500
                                                         :released-net 400 :burn-amount 100
                                                         :next-puzzle-cid "not-a-64-hex-cid" :epoch 2})]
      (is (false? (:healthy? sh-c-neg)))
      (is (= :cell-invalid-amount (:code (first fx-c-neg))))
      (is (false? (:healthy? sh-r-neg)))
      (is (= :cell-invalid-amount (:code (first fx-r-neg))))
      (is (false? (:healthy? sh-bad-p)))
      (is (= :cell-shadow-puzzle-cid-drift (:code (first fx-bad-p)))))))

;; =============================================================================
;; 8. Static Purity & SCI-Free Hygiene Ratchet (`AGENTS.md` Rules 2 & 5)
;; =============================================================================

#?(:clj
   (deftest cell-shadow-purity-and-sci-free-static-test
     (testing "src/bitecho/economy/cell_shadow.cljc has 0 atoms, 0 direct :diagnostics updates, 0 wall-clock calls, and 0 static SCI/Edamame/puzzle requires"
       (let [src (slurp (io/file "src/bitecho/economy/cell_shadow.cljc"))]
         (is (not (re-find #"\(atom\b" src)))
         (is (not (re-find #"update-in.*:diagnostics" src)))
         (is (not (re-find #"currentTimeMillis|System/nanoTime|js/Date" src)))
         (is (not (str/includes? src "[bitecho.economy.puzzle ")))
         (is (not (str/includes? src "[sci.core")))
         (is (not (str/includes? src "[edamame.core")))))))
