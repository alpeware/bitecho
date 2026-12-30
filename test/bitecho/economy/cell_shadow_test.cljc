(ns bitecho.economy.cell-shadow-test
  "Canonical Cell-Shadow, dual-read, record codec, tracker marker, single-authority mode resolver, and cell hardening test suite (graduated from BIP-059/P5/Safety-Gate-0a)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.index.tracker :as tracker]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.physics.receipt :as receipt]
            [bitecho.physics.storage :as phys-storage]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [bitecho.shell.tracker-fold :as tracker-fold])
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.edn :as edn]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [fressian.core :as fcore]))

;; =============================================================================
;; Graduated from bip059_cell_shadow_test.cljc
;; =============================================================================

(def ^:private gen-nonempty-id
  (gen/fmap (fn [n] (str "id-" n)) (gen/choose 1 100000)))

(def ^:private gen-owner
  (gen/elements ["echp1owner0000000000000000000000000000000000000000000000000001"
                 "echp1owner0000000000000000000000000000000000000000000000000002"
                 "echp1owner0000000000000000000000000000000000000000000000000003"]))

(def ^:private net-ctx
  {:network-uri "devnet.bitecho.org"
   :network-genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"})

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
    (binding [puzzle-ops/*disable-auto-clj-sci* true]
      (is (= {:ok? true :cid puzzle-ops/standard-htlc-cid-hex :precomputed? true}
             (puzzle-ops/try-puzzle-cid puzzle-ops/standard-htlc-puzzle-source)))
      (is (= {:ok? true :cid puzzle-ops/canonical-bounty-cid-hex :precomputed? true}
             (puzzle-ops/try-puzzle-cid puzzle-ops/canonical-bounty-puzzle-source)))
      (let [unloaded (puzzle-ops/try-puzzle-cid "(fn [e s] [])")]
        (is (false? (:ok? unloaded)))
        (is (= :sci-runtime-not-loaded (:error unloaded)))))))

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
                      :cells {"c-esc" {:cell-id "c-esc" :origin-kind :escrow :origin-id "e1" :status :live :asset-id :ECHO :amount esc}
                              "c-esc-spent" {:cell-id "c-esc-spent" :origin-kind :escrow :origin-id "e2" :status :spent :asset-id :ECHO :amount 99999}
                              "c-bnt" {:cell-id "c-bnt" :origin-kind :bounty-escrow :origin-id "b1" :status :live :asset-id :ECHO :amount bnt}
                              "c-vlt" {:cell-id "c-vlt" :origin-kind :vault :origin-id "v1" :status :live :asset-id :ECHO :amount vlt}
                              "c-rlp" {:cell-id "c-rlp" :origin-kind :voucher-channel :origin-id "dac-1" :status :live :asset-id :ECHO :amount rlp-rem}
                              "c-rlp-ref" {:cell-id "c-rlp-ref" :origin-kind :voucher-channel :origin-id "dac-2" :status :spent :asset-id :ECHO :amount 777}
                              "c-rlp-sub" {:cell-id "c-rlp-sub" :origin-kind :voucher-channel :origin-id "dac-3" :status :live :asset-id ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :sub] :amount 888}}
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
                  :cells {"c-v1" {:cell-id "c-v1" :origin-kind :vault :origin-id "v1" :status :live :asset-id :ECHO :amount 10000000000}}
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

(deftest prop-shadow-disabled-zero-footprint-and-5ledger-parity-test
  (testing "M1: :disabled adds 0 keys to init-state and init-light-state"
    (let [s0 (sm/init-state [] "pk1")
          ls0 (hub-pers/init-light-state "pk1" {})]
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
                                                       :puzzle-cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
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
                  sub-asset ["dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" :usdc]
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
          ;; Consensus rehydration detects corrupt cell tampering loudly
          [s-tamper fx-tamper] (cell/rehydrate-shadow-from-consensus-cells
                                {:cells {"bad-id" {:cell-id "mismatch" :status :live :origin-kind :escrow :origin-id "e1" :amount 10}}})]
      (is (false? (:healthy? sh-bad-id)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :cell-invalid-origin-id (:code %))) fx-bad-id))
      (is (every? schema/valid-effect? fx-bad-id))
      (is (some #(= :cell-meta-bound-exceeded (:code %)) fx-meta))
      (is (false? (:healthy? s3)))
      (is (some #(= :cell-active-cap-exceeded (:code %)) fx-cap))
      (is (false? (:healthy? s2d)))
      (is (some #(= :cell-nullifier-window-saturated (:code %)) fx-null-sat))
      (is (false? (:healthy? s-tamper)))
      (is (seq fx-tamper)))))

(defspec ^{:doc "Identical string ID across all 5 origin-kinds yields 5 distinct Cell IDs; pruning bounds settled cells & protects replay window >= 168 epochs"}
  prop-cross-ledger-id-collision-and-pruning-test 40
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
          (= 0 (count (:nullifiers sh-pruned)))))))

(deftest prop-snapshot-v1-v2-roundtrip-downgrade-and-genesis-lift-test
  (testing "D6 / M1 / M2: v1 digest untouched in :shadow-read-only; v2 hashes bounty-escrows, vault-spend-dacs, rollup-ledger, cells, cell-nullifiers, rev-by-origin; downgrade rejected; genesis lift re-derives IDs with rev continuity"
    (let [kp (crypto/generate-keypair "bip059-cell-shadow-snap-v2-val")
          pub-hex (basalt/bytes->hex (:public kp))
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
            [sh1 _] (cell/apply-shadow-op sh0 {:op :lock :origin-kind :vault :origin-id "v1" :owner "o1" :amount 5000 :asset-id :ECHO :puzzle-cid "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" :epoch 1})
            [sh2 _] (cell/apply-shadow-op sh1 {:op :relock :origin-kind :vault :origin-id "v1" :spend-kind :dac-spend :new-amount 4900 :released-net 99 :burn-amount 1 :seq 1 :epoch 2})
            new-gen-cid "9999999999999999999999999999999999999999999999999999999999999999"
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
      (let [st-gen (deploy/reserve-genesis-v2-cell-state base-st {:network-genesis-cid "7777777777777777777777777777777777777777777777777777777777777777"})]
        (is (= 2 (get-in st-gen [:config :snapshot-schema-version])))
        (is (= 2 (get-in st-gen [:config :min-snapshot-schema-version])))
        (is (= {} (:cells st-gen)))
        (is (= {} (:cell-nullifiers st-gen)))
        (is (= {} (:rev-by-origin st-gen)))))))

(deftest r2-voucher-burn-floor-bigint-and-bounds-regression-test
  (testing "M1: 25/0 voucher burn floor works overflow-free at BIP-058 4.2e15 scale and when gross-delta is nil"
    (let [pcid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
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
    (let [pcid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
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
;; Graduated from bip059_s5_1b_dual_read_test.cljc
;; =============================================================================

(defn- u8-bytes
  [xs]
  #?(:clj (byte-array (map unchecked-byte xs))
     :cljs (js/Uint8Array. (clj->js xs))))

(defn- deterministic-ed25519-signer
  [seed-byte]
  (let [seed (u8-bytes (repeat 32 seed-byte))
        kp (crypto/pure-ed25519-keypair seed)
        pk-bytes (:public kp)
        pid (:principal-id (principal/derive-principal-id :ed25519 pk-bytes))]
    {:principal-id pid
     :pubkey-hex (str "302a300506032b6570032100" (str/lower-case (fressian/bytes->hex pk-bytes)))
     :signer-alg :ed25519
     :signer-pk pk-bytes
     :signer-sk (:private kp)}))

(defn- deterministic-mldsa65-signer
  [seed-byte]
  (let [seed (u8-bytes (repeat 32 seed-byte))
        kp (pqc/mldsa65-keygen-deterministic seed)
        pk-bytes (:public-key kp)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk-bytes))]
    {:principal-id pid
     :pubkey-hex (str/lower-case (fressian/bytes->hex pk-bytes))
     :signer-alg :mldsa65
     :signer-pk pk-bytes
     :signer-sk (:private-key kp)}))

(defn- build-signed-v2-rpc-call
  [signer {:keys [net-uri op req-id args timestamp-ms]
           :or {net-uri env2/default-net-uri
                op :chain-state
                req-id "req-s5-1b-1"
                args {:subnet "bitecho.org/dev"}
                timestamp-ms 1797910000000}}]
  (let [unsigned {:v 2
                  :t :rpc/call
                  :net net-uri
                  :id req-id
                  :to {:kind :validator :id "ns1"}
                  :from (:principal-id signer)
                  :ts-ms timestamp-ms
                  :body {:id req-id
                         :op op
                         :payload args}}
        sres (env2/sign-envelope-v2 unsigned signer)]
    (assert (:ok? sres) (str "sign-envelope-v2 failed: " (pr-str sres)))
    (:envelope sres)))

(deftest prescan-l1-overflow-safe-length-bounds-test
  (testing "L1: tag-bytes / tag-string / chunked with Long/MAX_VALUE length fails closed without signed int64 overflow"
    (let [max-i64 [0x7f 0xff 0xff 0xff 0xff 0xff 0xff 0xff]
          ;; tag-bytes (215) + tag-int (248) + Long/MAX_VALUE
          bomb-bytes (u8-bytes (concat [fcore/tag-bytes fcore/tag-int] max-i64))
          ;; tag-string (227) + tag-int (248) + Long/MAX_VALUE
          bomb-str (u8-bytes (concat [fcore/tag-string fcore/tag-int] max-i64))
          ;; tag-bytes-chunk (214) + tag-int (248) + Long/MAX_VALUE
          bomb-bchunk (u8-bytes (concat [fcore/tag-bytes-chunk fcore/tag-int] max-i64))
          ;; tag-string-chunk (226) + tag-int (248) + Long/MAX_VALUE
          bomb-schunk (u8-bytes (concat [fcore/tag-string-chunk fcore/tag-int] max-i64))]
      (doseq [[label bs] [[:tag-bytes bomb-bytes]
                          [:tag-string bomb-str]
                          [:tag-bytes-chunk bomb-bchunk]
                          [:tag-string-chunk bomb-schunk]]]
        (let [res (fressian/prescan-fressian-bounds bs)]
          (is (false? (:ok? res)) (str label " must fail closed"))
          (is (= :wire-truncated (:error res)) (str label " must return :wire-truncated")))))))

(deftest decode-wire-strict-v1-compat-blocks-bombs-and-keeps-v1-corpus-test
  (testing "Billion Laughs container priority-cache bomb is rejected even on v1-compat decode-wire-strict"
    ;; 205 (put-priority-cache) wrapping a 2-element list (230) of ints [1 2] -> container cached!
    (let [container-cache-bomb (u8-bytes [fcore/tag-put-priority-cache
                                          (+ fcore/tag-list-packed-length-start 2)
                                          1 2])
          scan (fressian/prescan-fressian-bounds container-cache-bomb fressian/default-bounded-decode-opts)]
      (is (false? (:ok? scan)))
      (is (= :env2-forbidden-wire-backref (:error scan)))
      (is (nil? (fressian/decode-wire container-cache-bomb)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                            #"wire|bounds|backref"
                            (fressian/decode-wire-strict container-cache-bomb)))))

  (testing "Deep nested list (depth 200) is rejected before fcore/read (zero StackOverflowError)"
    (let [depth-bomb (u8-bytes (concat (repeat 200 (+ fcore/tag-list-packed-length-start 1)) [1]))]
      (is (nil? (fressian/decode-wire depth-bomb)))
      (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                            #"wire|depth"
                            (fressian/decode-wire-strict depth-bomb)))))

  (testing "Forbidden tags (tag-regex, tag-bigdec, tag-structtype) rejected on v1-compat decode-wire-strict"
    (let [regex-wire (u8-bytes [fcore/tag-regex (+ fcore/tag-string-packed-length-start 1) 97])
          bigdec-wire (u8-bytes [fcore/tag-bigdec (+ fcore/tag-bytes-packed-length-start 1) 1 0])
          struct-wire (u8-bytes [fcore/tag-structtype (+ fcore/tag-string-packed-length-start 1) 97 0])]
      (doseq [bs [regex-wire bigdec-wire struct-wire]]
        (is (nil? (fressian/decode-wire bs)))
        (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                     (fressian/decode-wire-strict bs))))))

  (testing "Legitimate v1 frames with repeated keyword priority-cache backrefs still decode cleanly"
    (let [v1-msg {:version 1
                  :type :rpc-req
                  :req-id "req-v1-1"
                  :op :chain-state
                  :entries (vec (for [i (range 10)] {:epoch (+ 332000 i) :hash "abcd" :ok true}))}
          wire (fressian/encode-wire v1-msg)
          decoded (fressian/decode-wire-strict wire)]
      (is (= v1-msg decoded)))))

(defspec ^{:doc "Property: legitimate v1 wire frames with repeated keyword cache backrefs roundtrip cleanly under v1-compat decode-wire-strict."}
  prop-v1-compat-prescan-accepts-legitimate-v1-wire-corpus 30
  (prop/for-all [ks (gen/vector (gen/elements [:epoch :seq :type :from :subnet :hash :ok :count]) 1 6)
                 vals (gen/vector (gen/one-of [gen/small-integer
                                               gen/boolean
                                               (gen/such-that #(<= (count %) 32) gen/string-alphanumeric)])
                                  1 6)
                 rows (gen/choose 1 8)]
                (let [entry (zipmap ks vals)
                      payload {:version 1 :type :gossip :items (vec (repeat rows entry))}
                      wire (fressian/encode-wire payload)]
                  (= payload (fressian/decode-wire-strict wire)))))

(deftest dual-read-inbound-adapter-and-dtls-stripping-test
  (let [pqc-signer (deterministic-mldsa65-signer 42)
        ed-signer (deterministic-ed25519-signer 43)
        v2-rpc (build-signed-v2-rpc-call pqc-signer {})
        v2-bytes (fressian/encode-canonical v2-rpc)
        v2-ed-rpc (build-signed-v2-rpc-call ed-signer {})
        v2-ed-bytes (fressian/encode-canonical v2-ed-rpc)
        v1-msg {:version 1 :type :rpc-req :req-id "v1-r1" :op :chain-state
                :dtls-attestation {:forged true}
                :nested {"dtls_attestation" {:forged true}}}]
    (testing "Signed PQC ML-DSA-65 Envelope v2 decodes v2-natively without :v1-message projection (Axiom M4, P6-B)"
      (let [res (env2/decode-envelope-v2-wire v2-bytes {:net-uri env2/default-net-uri})]
        (is (true? (:ok? res)))
        (is (= 2 (:wire-version res)))
        (is (= :rpc/call (:type res)))
        (is (= (:principal-id pqc-signer) (:verified-sender res)))
        (is (not (contains? res :v1-message)))
        (is (= :rpc/call (get-in res [:envelope :t])))
        (is (= :chain-state (get-in res [:envelope :body :op])))
        (is (= "req-s5-1b-1" (get-in res [:envelope :body :id])))))

    (testing "Axiom M4: classical Ed25519 Envelope v2 fails closed by default (:allow-v0? false) unless explicitly opted in"
      (let [r-default (env2/decode-envelope-v2-wire v2-ed-bytes {:net-uri env2/default-net-uri})
            r-opt-in (env2/decode-envelope-v2-wire v2-ed-bytes {:net-uri env2/default-net-uri :allow-v0? true})]
        (is (false? (:ok? r-default)))
        (is (true? (:ok? r-opt-in)))))

    (testing "Signed Envelope v2 fails closed when :envelope-v2-read? false"
      (let [res (env2/decode-envelope-v2-wire v2-bytes {:envelope-v2-read? false})]
        (is (false? (:ok? res)))
        (is (= :env2-read-disabled (:error res)))
        (is (seq (:effects res)))))

    (testing "Polyglot map (:v 2 + :agent-pubkey) rejected fail-closed"
      (let [poly (assoc v2-rpc :agent-pubkey (:pubkey-hex pqc-signer))
            res (env2/decode-envelope-v2-wire poly {:net-uri env2/default-net-uri})]
        (is (false? (:ok? res)))
        (is (= :env2-polyglot-rejected (:error res)))))

    (testing "BIP-060 Wave 3A: All non-v2 wire frames fail closed with :env2-v1-wire-retired + :fx/diagnose"
      (let [res-v1 (env2/decode-envelope-v2-wire v1-msg {})
            non-agent {:type :checkpoint-response :epoch 332100 :dtls-attestation {:forged true}
                       :nested {"dtls_attestation" {:forged true}}}
            res-na (env2/decode-envelope-v2-wire non-agent {})
            stripped (env2/strip-forged-dtls-attestation non-agent)]
        (is (false? (:ok? res-v1)))
        (is (= :env2-v1-wire-retired (:error res-v1)))
        (is (seq (:effects res-v1)))
        (is (false? (:ok? res-na)))
        (is (= :env2-v1-wire-retired (:error res-na)))
        (is (not (contains? stripped :dtls-attestation)))
        (is (not (contains? (:nested stripped) "dtls_attestation")))))

    (testing "BIP-060 Wave 3A: Raw non-v2 frames fail closed on strict v2 decode-inbound-wire-v1-or-v2"
      (let [chunk-v1 {:type :artifact-blob-chunk-res
                      :cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      :offset 0
                      :bytes (u8-bytes (repeat 196608 7))}
            snap-v1 {:type :checkpoint-response
                     :epoch 332100
                     :snapshot (u8-bytes (repeat 204800 9))}
            r-chunk (env2/decode-envelope-v2-wire (fressian/encode-canonical chunk-v1) {})
            r-snap (env2/decode-envelope-v2-wire (fressian/encode-canonical snap-v1) {})]
        (is (false? (:ok? r-chunk)))
        (is (= :env2-v1-wire-retired (:error r-chunk)))
        (is (false? (:ok? r-snap)))
        (is (= :env2-v1-wire-retired (:error r-snap)))))

    (testing "Lumen M3: :v 2 frame with 1200-element vector (> max-collection-len 1024) fails closed"
      (let [big-v2 (build-signed-v2-rpc-call pqc-signer {:args {:items (vec (range 1200))}})
            big-bytes (fressian/encode-canonical big-v2)
            r-in (env2/decode-envelope-v2-wire big-bytes {:net-uri env2/default-net-uri})]
        (is (false? (:ok? r-in)))
        (is (= :wire-collection-len-exceeded (:error r-in)))))

    (testing "BIP-062 Wave 1: Strict v2 wire decoder accepts authenticated v2 and rejects all v1 frames fail-closed"
      (let [r1 (env2/decode-envelope-v2-wire v2-bytes {:net-uri env2/default-net-uri})
            r-unauth (env2/decode-envelope-v2-wire
                      {:version 1 :type :rpc-req :agent-pubkey (:pubkey-hex pqc-signer) :op :chain-state}
                      {:net-uri env2/default-net-uri})
            r-down (env2/decode-envelope-v2-wire
                    {:version 1 :type :rpc-req :agent-pubkey (:pubkey-hex pqc-signer) :op :chain-state}
                    {:net-uri env2/default-net-uri})]
        (is (true? (:ok? r1)))
        (is (false? (:ok? r-unauth)))
        (is (= :env2-v1-wire-retired (:error r-unauth)))
        (is (false? (:ok? r-down)))
        (is (= :env2-v1-wire-retired (:error r-down)))
        (is (seq (:effects r-down)))))

    (testing "Gate G-A: Default status summary reports unconditional :v 2 defaults & survives malformed config (Axiom L2)"
      (let [st (env2/envelope-v2-status-summary {})
            st-bad (env2/envelope-v2-status-summary {:env2-tx "bad" :env2-rx -1})]
        (is (true? (:env2_read st)))
        (is (true? (:env2_emit st)))
        (is (true? (:env2_pin_enforce st)))
        (is (= 0 (:env2_tx st)))
        (is (= 0 (:env2_tx st-bad)))
        (is (= 0 (:env2_rx st-bad)))
        (is (not (contains? st-bad :env2_unpin_epoch)))))

    (testing "Axiom L2: v2-native agent ingress allowlists :session/msg :kind and fails closed with :diagnose"
      (let [bad-sess {:v 2
                      :t :session/msg
                      :id "sess-l2-1"
                      :net env2/default-net-uri
                      :from (:principal-id pqc-signer)
                      :to {:kind :peer :id "peer-1"}
                      :cap {:min-v 1 :max-v 2}
                      :body {:session-id "s1"
                             :counter 1
                             :ciphertext (u8-bytes [1 2 3])
                             :kind :reconfigure-membership}}
            res (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-canonical bad-sess))]
        (is (false? (:ok? res)))
        (is (= :env2-invalid-body (:error res)))
        (is (some? (:diagnose res)))
        (is (seq (:effects res)))))))

(deftest core-mesh-and-rpc-dual-read-adapters-test
  (let [pqc-signer (deterministic-mldsa65-signer 77)
        ed-signer (deterministic-ed25519-signer 78)
        v2-rpc (build-signed-v2-rpc-call pqc-signer {:req-id "req-dual-mesh-1" :op :chain-state})
        v2-bytes (fressian/encode-canonical v2-rpc)]
    (testing "core-mesh/unwrap-authenticated-agent-event accepts signed PQC v2 :rpc/call and binds verified :sender"
      (let [ev (:event (core-mesh/unwrap-authenticated-agent-event-detailed v2-bytes))]
        (is (map? ev))
        (is (= :rpc-req (:type ev)))
        (is (= :chain-state (:op ev)))
        (is (= "req-dual-mesh-1" (:req-id ev)))
        (is (= (:principal-id pqc-signer) (:sender ev)))
        (is (= 2 (:envelope-version ev)))))

    (testing "Axiom M4: core-mesh/unwrap-authenticated-agent-event rejects Ed25519 v2 by default"
      (let [ed-v2 (fressian/encode-canonical (build-signed-v2-rpc-call ed-signer {}))]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed ed-v2))))
        (is (map? (:event (core-mesh/unwrap-authenticated-agent-event-detailed ed-v2 {:allow-v0? true}))))))

    (testing "Lumen H2: core-mesh/unwrap-authenticated-agent-event enforces allowed-agent-events on v2"
      (let [rec-v2 {:v 2
                    :t :record/put
                    :net env2/default-net-uri
                    :id "rec-1"
                    :to {:kind :validator :id "ns1"}
                    :from (:principal-id pqc-signer)
                    :body {:subnet "bitecho.org/dev"
                           :path "a/b"
                           :seq 1
                           :target-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
            signed-rec (:envelope (env2/sign-envelope-v2 rec-v2 pqc-signer))]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-canonical signed-rec)))))))

    (testing "core-mesh/unwrap-authenticated-agent-event rejects v2 when :envelope-v2-read? false"
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed v2-bytes {:envelope-v2-read? false})))))

    (testing "core-mesh/unwrap-authenticated-agent-event rejects polyglot map (:v 2 + :agent-pubkey)"
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                         (assoc v2-rpc :agent-pubkey (:pubkey-hex pqc-signer)))))))

    (testing "rpc/try-dispatch-relay-rpc-envelope dispatches signed PQC v2 :rpc/call through shared :http handler"
      (let [seen-sender (atom nil)
            rpc-ctx {:handlers {:chain-state (fn [_payload auth-ctx]
                                               (reset! seen-sender (:sender auth-ctx))
                                               {:ok? true :data {:finalized-epoch 332100}})}}
            res (rpc/try-dispatch-relay-rpc-envelope v2-bytes rpc-ctx)]
        (is (true? (:handled? res)))
        (is (false? (:replicate? res)))
        (is (= 200 (:status res)))
        (is (= (:principal-id pqc-signer) (:sender res)))
        (is (= (:principal-id pqc-signer) @seen-sender))
        (is (= 332100 (get-in res [:rpc-res :data :finalized-epoch])))))

    (testing "Vector M1: relay rejects v2 :rpc/call with wrong :net, Fressian backrefs, or E2EE-only :sci-eval on :http"
      (let [handler-ctx {:handlers {:chain-state (fn [_ _] {:ok? true :data {}})
                                    :sci-eval (fn [_ _] {:ok? true :data {}})}}
            wrong-net-v2 (build-signed-v2-rpc-call pqc-signer {:net-uri "evil-other-network.org"})
            sci-v2 (build-signed-v2-rpc-call pqc-signer {:op :sci-eval})
            r-wrong-net (rpc/try-dispatch-relay-rpc-envelope (fressian/encode-canonical wrong-net-v2) handler-ctx)
            r-sci-http (rpc/try-dispatch-relay-rpc-envelope (fressian/encode-canonical sci-v2) handler-ctx)]
        (is (false? (:handled? r-wrong-net)))
        (is (false? (:handled? r-sci-http)))
        ;; Standard Fressian write emits priority-cache backrefs (205); relay MUST reject non-canonical v2 bytes!
        #?(:clj
           (let [with-backrefs (fressian/write-standard-fressian (fressian/normalize-for-wire v2-rpc))
                 r-br (rpc/try-dispatch-relay-rpc-envelope with-backrefs handler-ctx)]
             (is (false? (:handled? r-br)))))))

    (testing "rpc/try-dispatch-relay-rpc-envelope fails closed on tampered v2 :rpc/call"
      (let [tampered (assoc-in v2-rpc [:body :payload :subnet] "evil.subnet")
            res (rpc/try-dispatch-relay-rpc-envelope (fressian/encode-canonical tampered)
                                                     {:handlers {:chain-state (fn [_ _] {:ok? true :data {}})}})]
        (is (false? (:handled? res)))))))

(deftest envelope-v2-cli-flags-inventory-and-strict-parsing-test
  (let [s5-flags ["--envelope-v2-read"
                  "--envelope-v2-pin-enforce"]
        reg-map (into {} (map (juxt :flag identity) flags/flag-registry))
        known-set (set cli/known-command-flags)]
    (testing "Active S5 flags registered in flags/flag-registry & cli/known-command-flags; --envelope-v2-emit & --envelope-v2-unpin-epoch hard-deleted; --envelope-v2-pin-persist deprecated no-op"
      (doseq [f s5-flags]
        (is (contains? reg-map f) (str "Missing from flags/flag-registry: " f))
        (is (true? (:security-relevant? (get reg-map f))) (str f " must be :security-relevant? true"))
        (is (contains? known-set f) (str "Missing from cli/known-command-flags: " f)))
      (is (not (contains? reg-map "--envelope-v2-emit")))
      (is (not (contains? known-set "--envelope-v2-emit")))
      (is (not (contains? reg-map "--envelope-v2-unpin-epoch")))
      (is (not (contains? known-set "--envelope-v2-unpin-epoch")))
      (is (contains? known-set "--envelope-v2-pin-persist")))

    (testing "Gate G-A / N4: Defaults unconditionally enable :v 2 (read=true, emit=true, pin-enforce=true)"
      (let [d (flags/parse-envelope-v2-flags [])]
        (is (true? (:ok? d)))
        (is (true? (:envelope-v2-read? d)))
        (is (true? (:envelope-v2-emit? d)))
        (is (true? (:envelope-v2-pin-enforce? d)))))

    (testing "Explicit overrides and light-args/parse-light-node-args integration (including deprecated --envelope-v2-pin-persist=true no-op)"
      (let [p (light-args/parse-light-node-args
               ["serve" "--envelope-v2-read=false"
                "--envelope-v2-pin-enforce=false" "--envelope-v2-pin-persist=true"]
               {:getenv-fn (constantly nil) :default-bootstrap "https://bitecho.org/devnet/bootstrap.txt"})]
        (is (false? (:envelope-v2-read? p)))
        (is (true? (:envelope-v2-emit? p)))
        (is (false? (:envelope-v2-pin-enforce? p)))))

    (testing "Retired --envelope-v2-emit and malformed flag values fail closed (N4 + Vector M2 + Lumen M2b)"
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-emit=false"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-emit=yes"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-read" "fasle"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-read" "0"]))))
      (is (false? (:ok? (flags/parse-envelope-v2-flags ["--envelope-v2-pin-enforce" "no"]))))
      (let [bad2 (light-args/parse-light-node-args
                  ["serve" "--envelope-v2-read" "fasle"]
                  {:getenv-fn (constantly nil) :default-bootstrap "https://bitecho.org/devnet/bootstrap.txt"})]
        (is (= :invalid-cli-flags (:mode bad2)))
        (is (map? (:cli-flag-error bad2)))))))

(defspec ^{:doc "Property: parse-envelope-v2-flags faithfully roundtrips active S5 CLI flags and tolerates deprecated --envelope-v2-pin-persist."}
  prop-envelope-v2-flags-roundtrip 30
  (prop/for-all [r? gen/boolean
                 pe? gen/boolean
                 pp? gen/boolean]
                (let [argv [(str "--envelope-v2-read=" r?)
                            (str "--envelope-v2-pin-enforce=" pe?)
                            (str "--envelope-v2-pin-persist=" pp?)]
                      res (flags/parse-envelope-v2-flags argv)]
                  (and (:ok? res)
                       (= r? (:envelope-v2-read? res))
                       (true? (:envelope-v2-emit? res))
                       (= pe? (:envelope-v2-pin-enforce? res))))))

#?(:clj
   (defn- extract-ns-requires
     [file]
     (try
       (let [form (binding [*read-eval* false]
                    (read {:eof nil :read-cond :preserve}
                          (java.io.PushbackReader. (io/reader file))))]
         (when (and (list? form) (= 'ns (first form)))
           (let [ns-sym (second form)
                 req-syms (atom #{})
                 walk (fn walk [x]
                        (cond
                          (and (sequential? x) (= :require (first x)))
                          (doseq [item (rest x)]
                            (cond
                              (symbol? item) (swap! req-syms conj item)
                              (and (sequential? item) (symbol? (first item)))
                              (swap! req-syms conj (first item))))
                          (instance? clojure.lang.ReaderConditional x)
                          (doseq [v (take-nth 2 (rest (:form x)))] (walk v))
                          (sequential? x)
                          (doseq [el x] (walk el))))]
             (walk (drop 2 form))
             [ns-sym @req-syms])))
       (catch Exception _ nil))))

#?(:clj
   (deftest static-bootstrap-edge-acyclicity-ci-guard-test
     (testing "BIP-059-S5 §5.7: JCS/bootstrap/update edge has 0 transitive requires on rpc.{envelope-v2,pipeline,service-gateway}"
       (let [src-files (->> (file-seq (io/file "src"))
                            (filter #(.isFile ^java.io.File %))
                            (filter #(or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                         (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                         (str/ends-with? (.getName ^java.io.File %) ".cljs"))))
             graph (into {} (keep extract-ns-requires src-files))
             forbidden #{'bitecho.rpc.envelope-v2
                         'bitecho.rpc.pipeline
                         'bitecho.rpc.service-gateway}
             transitive (fn [root]
                          (loop [q [root] seen #{root}]
                            (if (empty? q)
                              seen
                              (let [cur (peek q)
                                    nxt (remove seen (get graph cur #{}))]
                                (recur (into (pop q) nxt) (into seen nxt))))))]
         (doseq [edge-ns ['bitecho.storage.chunk-constants
                          'bitecho.storage.app-release
                          'bitecho.shell.discovery]]
           (let [deps (transitive edge-ns)
                 bad (filter forbidden deps)]
             (is (contains? graph edge-ns) (str "Expected namespace in src graph: " edge-ns))
             (is (empty? bad)
                 (str edge-ns " must NEVER transitively require " forbidden ", found: " (vec bad)))))))))

(deftest s5-1b-hygiene-l2-predecoded-map-bounds-test
  (testing "Axiom 2880 L2 / Prism 155 L2: pre-decoded :v 2 maps enforce strict iterative depth, collection-len, nodes, and payload-bytes bounds"
    (let [mldsa (deterministic-mldsa65-signer 51)
          deep-payload (reduce (fn [acc _] {:nest acc}) {:leaf 1} (range 40))
          deep-env (build-signed-v2-rpc-call mldsa {:args deep-payload})
          deep-res (env2/decode-envelope-v2-wire deep-env {:envelope-v2-read? true
                                                           :net-uri env2/default-net-uri})
          wide-payload {:items (vec (range 1050))}
          wide-env (build-signed-v2-rpc-call mldsa {:args wide-payload})
          wide-res (env2/decode-envelope-v2-wire wide-env {:envelope-v2-read? true
                                                           :net-uri env2/default-net-uri})
          big-str (apply str (repeat 70000 "a"))
          big-env (build-signed-v2-rpc-call mldsa {:args {:blob big-str}})
          big-res (env2/decode-envelope-v2-wire big-env {:envelope-v2-read? true
                                                         :net-uri env2/default-net-uri})
          valid-env (build-signed-v2-rpc-call mldsa {:args {:ok true}})
          valid-res (env2/decode-envelope-v2-wire valid-env {:envelope-v2-read? true
                                                             :net-uri env2/default-net-uri})]
      (is (false? (:ok? deep-res)))
      (is (= :wire-bounds-exceeded (:error deep-res)))
      (is (false? (:ok? wide-res)))
      (is (= :wire-bounds-exceeded (:error wide-res)))
      (is (false? (:ok? big-res)))
      (is (= :wire-bounds-exceeded (:error big-res)))
      (is (true? (:ok? valid-res)))
      (is (= 2 (:wire-version valid-res))))))

#?(:clj
   (deftest s5-1b-hygiene-l1-single-pass-mesh-unwrap-test
     (testing "Lumen 444 L1 / Axiom 2880 L1: unwrap-authenticated-agent-event does NOT invoke unbounded fressian/decode-wire before decode-inbound-wire-v1-or-v2"
       (let [mldsa (deterministic-mldsa65-signer 52)
             env (build-signed-v2-rpc-call mldsa {:op :chain-state :args {:subnet "bitecho.org/dev"}})
             raw-bytes (fressian/encode-canonical env)
             unbounded-calls (atom 0)
             orig-decode fressian/decode-wire]
         (with-redefs [fressian/decode-wire (fn [& args]
                                              (swap! unbounded-calls inc)
                                              (apply orig-decode args))]
           (let [ev (:event (core-mesh/unwrap-authenticated-agent-event-detailed raw-bytes {:envelope-v2-read? true
                                                                                            :net-uri env2/default-net-uri}))]
             (is (map? ev))
             (is (= 2 (:envelope-version ev)))
             (is (= :rpc-req (:type ev)))
             (is (zero? @unbounded-calls)
                 "unwrap-authenticated-agent-event must decode raw bytes in a single bounded pass via decode-inbound-wire-v1-or-v2 without calling unbounded fressian/decode-wire")))))))

;; =============================================================================
;; Graduated from bip059_s5b2_record_codec_test.cljc
;; =============================================================================

(def ^:private cid-a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private cid-b "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(def ^:private subnet-id "bitecho.org/dev")

(deftest sign-record-pointer-retention-exclusion-and-verify-test
  (let [kp (env2-h/kp-from-seed 19)]
    (testing "Prism 147: :pointer/retention-policy is NEVER injected into v1 signed canonical bytes"
      (let [base {:pointer/authority (:pub-hex kp)
                  :pointer/subnet subnet-id
                  :pointer/path "plans/test.edn"
                  :pointer/seq 3
                  :pointer/target cid-a
                  :pointer/leader-term 2
                  :pointer/proof {:proof/type :self}}
            with-ret (assoc base :pointer/retention-policy :retention/archive
                            :retention-policy :retention/archive)
            r1 (rc/sign-record-pointer (:private kp) base)
            r2 (rc/sign-record-pointer (:private kp) with-ret)
            canon1 (data/canonical-pointer-map (:pointer r1))
            canon2 (data/canonical-pointer-map (:pointer r2))]
        (is (true? (:ok? r1)))
        (is (true? (:ok? r2)))
        (is (not (contains? canon1 :pointer/retention-policy)))
        (is (not (contains? canon2 :pointer/retention-policy)))
        (is (not (contains? (:pointer r2) :pointer/retention-policy)))
        (is (= canon1 canon2))
        (is (= (:pointer/sig (:pointer r1)) (:pointer/sig (:pointer r2))))
        (is (true? (:ok? (data/verify-pointer (:pointer r1)))))
        (is (true? (:ok? (data/verify-pointer (:pointer r2)))))))

    (testing "Explicit :pointer/leader-term defaults to 0 and rejects negative/non-integer values"
      (let [no-term {:pointer/authority (:pub-hex kp)
                     :pointer/subnet subnet-id
                     :pointer/path "plans/no-term.edn"
                     :pointer/seq 1
                     :pointer/target cid-a
                     :pointer/proof {:proof/type :self}}
            r-def (rc/sign-record-pointer (:private kp) no-term)
            r-opt (rc/sign-record-pointer (:private kp) no-term {:leader-term 4})
            r-neg (rc/sign-record-pointer (:private kp) (assoc no-term :pointer/leader-term -1))
            r-str (rc/sign-record-pointer (:private kp) no-term {:leader-term "4"})]
        (is (true? (:ok? r-def)))
        (is (= 0 (get-in r-def [:pointer :pointer/leader-term])))
        (is (true? (:ok? (data/verify-pointer (:pointer r-def)))))
        (is (true? (:ok? r-opt)))
        (is (= 4 (get-in r-opt [:pointer :pointer/leader-term])))
        (is (false? (:ok? r-neg)))
        (is (= :invalid-leader-term (:error r-neg)))
        (is (false? (:ok? r-str)))
        (is (= :invalid-leader-term (:error r-str)))))

    (testing "Durable subnet policy strictly governs effective-retention-policy"
      (is (= :retention/archive (rc/effective-retention-policy :retention/archive :retention/latest)))
      (is (= :retention/latest (rc/effective-retention-policy :retention/latest :retention/archive)))
      (is (= :retention/archive (rc/effective-retention-policy nil :retention/archive)))
      (is (= :retention/latest (rc/effective-retention-policy nil :invalid-policy))))))

(deftest pointer-record-put-roundtrip-and-validation-test
  (let [kp (env2-h/kp-from-seed 29)]
    (testing ":full, :delta, and tombstone roundtrip losslessly between :pointer/* and :record/put"
      (let [full-ptr {:pointer/authority (:pub-hex kp)
                      :pointer/subnet subnet-id
                      :pointer/path "docs/readme.md"
                      :pointer/seq 5
                      :pointer/target cid-a
                      :pointer/leader-term 2
                      :pointer/mode :full
                      :pointer/expires 500
                      :pointer/issued-epoch 10
                      :pointer/expires-epoch 20
                      :pointer/proof {:proof/type :self}}
            delta-ptr {:pointer/authority (:pub-hex kp)
                       :pointer/subnet subnet-id
                       :pointer/path "docs/readme.md"
                       :pointer/seq 6
                       :pointer/target cid-b
                       :pointer/mode :delta
                       :pointer/prev-cid cid-a
                       :pointer/anchor-cid cid-a
                       :pointer/chain-depth 1
                       :pointer/leader-term 2
                       :pointer/proof {:proof/type :self}}
            tomb-ptr {:pointer/authority (:pub-hex kp)
                      :pointer/subnet subnet-id
                      :pointer/path "docs/readme.md"
                      :pointer/seq 7
                      :pointer/target nil
                      :pointer/leader-term 3
                      :pointer/proof {:proof/type :self}}]
        (doseq [p [full-ptr delta-ptr tomb-ptr]]
          (let [to-res (rc/pointer->record-put p {:retention-policy :retention/archive})
                _ (is (true? (:ok? to-res)))
                rp (:record-put to-res)
                back-res (rc/record-put->pointer rp)
                _ (is (true? (:ok? back-res)))
                back (:pointer back-res)]
            (is (= :retention/archive (:retention-policy rp)))
            (is (not (contains? back :pointer/retention-policy)))
            (is (= (:pointer/subnet p) (:pointer/subnet back)))
            (is (= (:pointer/path p) (:pointer/path back)))
            (is (= (:pointer/seq p) (:pointer/seq back)))
            (is (= (:pointer/target p) (:pointer/target back)))
            (is (= (or (:pointer/mode p) :full) (:pointer/mode back)))
            (is (= (:pointer/leader-term p) (:pointer/leader-term back)))
            (when (= :delta (:pointer/mode p))
              (is (= (:pointer/prev-cid p) (:pointer/prev-cid back)))
              (is (= (:pointer/anchor-cid p) (:pointer/anchor-cid back)))
              (is (= (:pointer/chain-depth p) (:pointer/chain-depth back))))))))

    (testing "Invalid path, mode, retention-policy, or leader-term fail closed"
      (is (false? (:ok? (rc/sign-record-pointer (:private kp)
                                                {:pointer/authority (:pub-hex kp)
                                                 :pointer/subnet subnet-id
                                                 :pointer/path "../escape"
                                                 :pointer/seq 1
                                                 :pointer/target cid-a}))))
      (is (= :invalid-record-mode
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid cid-a :mode :put}))))
      (is (= :invalid-retention-policy
             (:error (rc/pointer->record-put {:pointer/subnet subnet-id :pointer/path "a/b"
                                              :pointer/seq 1 :pointer/target cid-a}
                                             {:retention-policy :forever}))))
      (is (= :invalid-pointer-numeric-field
             (:error (rc/pointer->record-put {:pointer/subnet subnet-id :pointer/path "a/b"
                                              :pointer/seq 1 :pointer/target cid-a
                                              :size-bytes "not-an-int"}))))
      (is (= :invalid-pointer-numeric-field
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid cid-a :expires "soon"}))))
      (is (= :invalid-pointer-target
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid 12345}))))
      (is (= :invalid-pointer-authority
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 1
                                              :target-cid cid-a :authority "not-a-principal"}))))
      (is (= :invalid-pointer-prev-cid
             (:error (rc/record-put->pointer {:subnet subnet-id :path "a/b" :seq 2
                                              :target-cid cid-a :mode :delta
                                              :prev-cid "short" :anchor-cid cid-a :chain-depth 1})))))))

(defspec ^{:doc "test.check: sign-record-pointer -> verify -> apply-record & omitted leader-term never beats higher term"}
  prop-record-codec-roundtrip-and-term-ordering-test
  30
  (let [kp (env2-h/kp-from-seed 37)]
    (prop/for-all [low-seq (gen/choose 1 100)
                   hi-term (gen/choose 1 20)
                   hi-seq (gen/choose 1 50)]
                  (let [p-hi {:pointer/authority (:pub-hex kp)
                              :pointer/subnet subnet-id
                              :pointer/path "prop/key"
                              :pointer/seq hi-seq
                              :pointer/target cid-a
                              :pointer/leader-term hi-term
                              :pointer/proof {:proof/type :self}}
                        p-omitted {:pointer/authority (:pub-hex kp)
                                   :pointer/subnet subnet-id
                                   :pointer/path "prop/key"
                                   :pointer/seq (+ hi-seq low-seq)
                                   :pointer/target cid-b
                                   :pointer/proof {:proof/type :self}}
                        s-hi (rc/sign-record-pointer (:private kp) p-hi)
                        s-om (rc/sign-record-pointer (:private kp) p-omitted)
                        t0 (record/init-record-table)
                        a1 (record/apply-record t0 (:pointer s-hi) {:principal-type :leader})
                        a2 (record/apply-record (:table a1) (:pointer s-om) {:principal-type :leader})
                        n-hi (:record (record/normalize-record (:pointer s-hi)))
                        n-om (:record (record/normalize-record (:pointer s-om)))]
                    (and (:ok? s-hi)
                         (:ok? s-om)
                         (true? (:ok? (data/verify-pointer (:pointer s-hi))))
                         (true? (:ok? (data/verify-pointer (:pointer s-om))))
                         (= 0 (:pointer/leader-term (:pointer s-om)))
                         (= :advance (record/compare-record-order n-om n-hi {:principal-type :leader}))
                         (= :stale (record/compare-record-order n-hi n-om {:principal-type :leader}))
                         (true? (:applied? a1))
                         (true? (:stale? a2)))))))

;; =============================================================================
;; Graduated from bip059_s5b3_tracker_marker_test.cljc
;; =============================================================================

(defn- permute-vec
  [xs swaps]
  (let [n (count xs)]
    (if (<= n 1)
      (vec xs)
      (loop [v (vec xs)
             idx 0
             ss swaps]
        (if (or (empty? ss) (>= idx (dec n)))
          v
          (let [j (+ idx (mod (Math/abs (long (first ss))) (- n idx)))
                a (nth v idx)
                b (nth v j)]
            (recur (-> v (assoc idx b) (assoc j a)) (inc idx) (rest ss))))))))

(defn- make-era0-events
  [prefix item-id base-ts]
  [{:event-id (str prefix "-pre-1")
    :ts-ms base-ts
    :op :upsert
    :item-id item-id
    :fields {:title (str "Init " item-id) :state :open}}])

(deftest s5b3-pqc-epoch-marker-roundtrips-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        ed-kp (crypto/generate-keypair)
        ed-pk (fressian/bytes->hex (:public ed-kp))
        ed-sk (:private ed-kp)
        dsa-kp (pqc/mldsa65-keygen dsa-prov)
        dsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        hyb-ed (crypto/generate-keypair)
        hyb-ed-pk (fressian/bytes->hex (:public hyb-ed))
        hyb-ed-sk (:private hyb-ed)
        hyb-dsa (pqc/mldsa65-keygen dsa-prov)
        other-dsa (pqc/mldsa65-keygen dsa-prov)
        other-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key other-dsa)))]

    (testing "Ed25519 3-arity backwards-compatible roundtrip"
      (let [pre (make-era0-events "l" "ITEM-ED" 1000)
            post [{:event-id "l-post-1" :ts-ms 2000 :op :upsert :item-id "ITEM-ED"
                   :event-seq 1 :chain-epoch 505 :fields {:state :implementing}}]
            m (tracker/sign-epoch-marker ed-sk
                                         {:actor :lumen :authority ed-pk
                                          :marker-epoch 1 :cutover-ts-ms 1500
                                          :cutover-chain-epoch 500 :seq-start 1}
                                         pre)
            log {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 1
                 :epoch-marker m :events (into pre post)}
            res (tracker/fold-actor-logs [log] {:pinned-pubkeys {:lumen ed-pk} :finalized-epoch 510})]
        (is (= :ed25519 (:sig-alg m)))
        (is (empty? (:diagnostics res)))
        (is (= :implementing (:state (first (get-in res [:snapshot :items])))))))

    (testing "ML-DSA-65 marker derives echp1 authority, roundtrips strict pin, and rejects tampered digest/wrong pin"
      (let [pre (make-era0-events "v" "ITEM-PQC" 1000)
            post [{:event-id "v-post-1" :ts-ms 2000 :op :upsert :item-id "ITEM-PQC"
                   :event-seq 1 :chain-epoch 506 :fields {:state :review}}]
            m (tracker/sign-epoch-marker dsa-kp
                                         {:actor :vector :sig-alg :mldsa65
                                          :marker-epoch 1 :cutover-ts-ms 1500
                                          :cutover-chain-epoch 500 :seq-start 1}
                                         pre
                                         {:dsa-provider dsa-prov})
            log-raw {:schema "bitecho/tracker-actor-log-v1" :actor :vector :seq 1
                     :epoch-marker m :events (into pre post)}
            log (edn/read-string (pr-str log-raw))
            ok-res (tracker/fold-actor-logs [log] {:pinned-pubkeys {:vector dsa-pid} :finalized-epoch 510 :dsa-provider dsa-prov})
            bad-pin (tracker/fold-actor-logs [log] {:pinned-pubkeys {:vector other-pid} :finalized-epoch 510 :dsa-provider dsa-prov})
            bad-pre (assoc-in log [:events 0 :fields :title] "Tampered")
            bad-dig (tracker/fold-actor-logs [bad-pre] {:pinned-pubkeys {:vector dsa-pid} :finalized-epoch 510 :dsa-provider dsa-prov})
            bad-sig (assoc-in log [:epoch-marker :marker-epoch] 2)
            bad-sig-res (tracker/fold-actor-logs [bad-sig] {:pinned-pubkeys {:vector dsa-pid} :finalized-epoch 510 :dsa-provider dsa-prov})]
        (is (= :mldsa65 (:sig-alg m)))
        (is (= dsa-pid (:authority m)))
        (is (map? (:principal-proof m)))
        (is (string? (get-in m [:principal-proof :signer-pk])))
        (is (string? (get-in m [:principal-proof :sig])))
        (is (empty? (:diagnostics ok-res)))
        (is (= :review (:state (first (get-in ok-res [:snapshot :items])))))
        (is (some #(= :tracker-epoch-marker-authority-mismatch (:reason %)) (:diagnostics bad-pin)))
        (is (some #(= :tracker-grandfathered-digest-mismatch (:reason %)) (:diagnostics bad-dig)))
        (is (some #(= :tracker-epoch-marker-sig-invalid (:reason %)) (:diagnostics bad-sig-res)))))

    (testing "Hybrid Ed25519+ML-DSA-65 marker roundtrips and rejects tampered pk-binding"
      (let [pre (make-era0-events "n" "ITEM-HYB" 1000)
            post [{:event-id "n-post-1" :ts-ms 2000 :op :upsert :item-id "ITEM-HYB"
                   :event-seq 1 :chain-epoch 507 :fields {:state :merged}}]
            m (tracker/sign-epoch-marker {:ed25519-sk hyb-ed-sk
                                          :mldsa65-pk (:public-key hyb-dsa)
                                          :mldsa65-sk (:private-key hyb-dsa)}
                                         {:actor :nexus :authority hyb-ed-pk
                                          :sig-alg :hybrid-ed25519-mldsa65
                                          :marker-epoch 1 :cutover-ts-ms 1500
                                          :cutover-chain-epoch 500 :seq-start 1}
                                         pre
                                         {:dsa-provider dsa-prov})
            log {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1
                 :epoch-marker m :events (into pre post)}
            ok-res (tracker/fold-actor-logs [log] {:pinned-pubkeys {:nexus hyb-ed-pk} :finalized-epoch 510 :dsa-provider dsa-prov})
            tampered-bind (update-in log [:epoch-marker :mldsa65-pk-sig] #(str (if (= \a (first %)) "b" "a") (subs % 1)))
            bad-bind (tracker/fold-actor-logs [tampered-bind] {:pinned-pubkeys {:nexus hyb-ed-pk} :finalized-epoch 510 :dsa-provider dsa-prov})]
        (is (= :hybrid-ed25519-mldsa65 (:sig-alg m)))
        (is (= 128 (count (:mldsa65-pk-sig m))))
        (is (empty? (:diagnostics ok-res)))
        (is (= :merged (:state (first (get-in ok-res [:snapshot :items])))))
        (is (some #(= :tracker-epoch-marker-sig-invalid (:reason %)) (:diagnostics bad-bind)))))

    (testing "Unsupported :sig-alg and mismatched ML-DSA-65 authority fail closed"
      (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                   (tracker/sign-epoch-marker ed-sk {:actor :lumen :authority ed-pk :sig-alg :rsa-2048
                                                     :cutover-ts-ms 1500 :cutover-chain-epoch 500} [])))
      (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs js/Error)
                   (tracker/sign-epoch-marker dsa-kp {:actor :vector :authority other-pid :sig-alg :mldsa65
                                                      :cutover-ts-ms 1500 :cutover-chain-epoch 500} []
                                              {:dsa-provider dsa-prov}))))))

(deftest s5b3-mint-actor-epoch-marker-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        dsa-kp (pqc/mldsa65-keygen dsa-prov)
        dsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        pre [{:event-id "p1" :ts-ms 1000 :op :upsert :item-id "I1" :fields {:title "T1" :state :open}}
             {:event-id "p2" :ts-ms 2500 :op :upsert :item-id "I2" :fields {:title "T2" :state :open}}]
        era0-log {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 5 :events pre}]

    (testing "Happy path preserves Era-0 events verbatim and passes strict fold"
      (let [res (tracker/mint-actor-epoch-marker
                 era0-log dsa-kp
                 {:sig-alg :mldsa65 :marker-epoch 1 :cutover-ts-ms 3000
                  :cutover-chain-epoch 500 :finalized-epoch 510 :seq-start 1}
                 {:dsa-provider dsa-prov})]
        (is (true? (:ok? res)))
        (is (= pre (:events (:log res))))
        (is (= dsa-pid (get-in res [:marker :authority])))
        (let [log-rt (edn/read-string (pr-str (:log res)))
              folded (tracker/fold-actor-logs [log-rt]
                                              {:pinned-pubkeys {:lumen dsa-pid}
                                               :finalized-epoch 510
                                               :dsa-provider dsa-prov})]
          (is (empty? (:diagnostics folded))))))

    (testing "Fail-closed guardrails"
      (is (= :tracker-epoch-marker-invalid (:error (tracker/mint-actor-epoch-marker "not-a-map" dsa-kp {:cutover-ts-ms 3000 :cutover-chain-epoch 500}))))
      (is (= :tracker-pre-marker-ts-exceeds-cutover
             (:error (tracker/mint-actor-epoch-marker era0-log dsa-kp
                                                      {:sig-alg :mldsa65 :cutover-ts-ms 2000 :cutover-chain-epoch 500}
                                                      {:dsa-provider dsa-prov}))))
      (is (= :tracker-future-chain-epoch
             (:error (tracker/mint-actor-epoch-marker era0-log dsa-kp
                                                      {:sig-alg :mldsa65 :cutover-ts-ms 3000 :cutover-chain-epoch 999 :finalized-epoch 500}
                                                      {:dsa-provider dsa-prov}))))
      (is (= :tracker-existing-era1-events
             (:error (tracker/mint-actor-epoch-marker
                      (update era0-log :events conj {:event-id "e1" :ts-ms 3000 :event-seq 1 :chain-epoch 501 :op :upsert :item-id "I1" :fields {:state :review}})
                      dsa-kp
                      {:sig-alg :mldsa65 :cutover-ts-ms 3000 :cutover-chain-epoch 500}
                      {:dsa-provider dsa-prov}))))
      (is (= :tracker-epoch-marker-invalid
             (:error (tracker/mint-actor-epoch-marker
                      (assoc-in era0-log [:events 0 :ts-ms] "bad")
                      dsa-kp
                      {:sig-alg :mldsa65 :cutover-ts-ms 3000 :cutover-chain-epoch 500}
                      {:dsa-provider dsa-prov})))))))

(defspec ^{:doc "Ed25519 + ML-DSA-65 + Hybrid + unmigrated Era-0 logs fold byte-identically under random permutations"}
  prop-s5b3-mixed-pqc-permutation-confluence
  25
  (let [dsa-prov (pqc/default-mldsa65-provider)
        ed-kp (crypto/generate-keypair)
        ed-pk (fressian/bytes->hex (:public ed-kp))
        dsa-kp (pqc/mldsa65-keygen dsa-prov)
        dsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        hyb-ed (crypto/generate-keypair)
        hyb-ed-pk (fressian/bytes->hex (:public hyb-ed))
        hyb-dsa (pqc/mldsa65-keygen dsa-prov)
        pins {:lumen ed-pk :vector dsa-pid :nexus hyb-ed-pk :axiom ed-pk}
        pre-l (make-era0-events "l" "SHARED" 1000)
        pre-v (make-era0-events "v" "SHARED" 1100)
        pre-n (make-era0-events "n" "SHARED" 1200)
        m-l (tracker/sign-epoch-marker (:private ed-kp)
                                       {:actor :lumen :authority ed-pk :marker-epoch 1 :cutover-ts-ms 2000 :cutover-chain-epoch 500 :seq-start 1}
                                       pre-l)
        m-v (tracker/sign-epoch-marker dsa-kp
                                       {:actor :vector :sig-alg :mldsa65 :marker-epoch 1 :cutover-ts-ms 2000 :cutover-chain-epoch 500 :seq-start 1}
                                       pre-v {:dsa-provider dsa-prov})
        m-n (tracker/sign-epoch-marker {:ed25519-sk (:private hyb-ed) :mldsa65-pk (:public-key hyb-dsa) :mldsa65-sk (:private-key hyb-dsa)}
                                       {:actor :nexus :authority hyb-ed-pk :sig-alg :hybrid-ed25519-mldsa65 :marker-epoch 1 :cutover-ts-ms 2000 :cutover-chain-epoch 500 :seq-start 1}
                                       pre-n {:dsa-provider dsa-prov})
        log-l {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 1 :epoch-marker m-l
               :events (conj pre-l {:event-id "l-p1" :ts-ms 2100 :op :upsert :item-id "SHARED" :event-seq 1 :chain-epoch 510 :fields {:state :implementing}})}
        log-v {:schema "bitecho/tracker-actor-log-v1" :actor :vector :seq 1 :epoch-marker m-v
               :events (conj pre-v {:event-id "v-p1" :ts-ms 2200 :op :upsert :item-id "SHARED" :event-seq 1 :chain-epoch 512 :fields {:state :review}})}
        log-n {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1 :epoch-marker m-n
               :events (conj pre-n {:event-id "n-p1" :ts-ms 2300 :op :upsert :item-id "SHARED" :event-seq 1 :chain-epoch 511 :fields {:state :merged}})}
        log-a {:schema "bitecho/tracker-actor-log-v1" :actor :axiom :seq 1
               :events [{:event-id "a-pre" :ts-ms 9999999999999 :op :upsert :item-id "SHARED" :fields {:state :backlog}}]}
        base-logs [log-l log-v log-n log-a]
        fold-opts {:pinned-pubkeys pins :finalized-epoch 520 :dsa-provider dsa-prov}
        expected (fressian/bytes->hex (fressian/encode-canonical (:snapshot (tracker/fold-actor-logs base-logs fold-opts))))]
    (prop/for-all [swaps-logs (gen/vector (gen/choose 0 50) 5)
                   swaps-ev (gen/vector (gen/choose 0 50) 4)]
                  (let [perm (permute-vec (mapv #(update % :events permute-vec swaps-ev) base-logs) swaps-logs)
                        r (tracker/fold-actor-logs perm fold-opts)
                        actual (fressian/bytes->hex (fressian/encode-canonical (:snapshot r)))
                        shared (some #(when (= "SHARED" (:item-id %)) %) (get-in r [:snapshot :items]))]
                    (and (= expected actual)
                         (= :review (:state shared))
                         (= :vector (:last-actor shared))
                         (some #(= :tracker-mixed-era-fold (:reason %)) (:diagnostics r)))))))

#?(:clj
   (deftest s5b3-tracker-fold-cli-flags-test
     (testing "parse-args accepts --finalized-epoch, --max-chain-epoch, and --prev-marker-epochs"
       (let [opts (tracker-fold/parse-args ["--finalized-epoch" "520"
                                            "--max-chain-epoch" "584"
                                            "--prev-marker-epochs" "{:axiom 2 \"lumen\" 1}"
                                            "--burn" "0"
                                            "--dry-run"])]
         (is (= 520 (:finalized-epoch opts)))
         (is (= 584 (:max-chain-epoch opts)))
         (is (= {:axiom 2 :lumen 1} (:prev-marker-epochs opts)))
         (is (= 0 (:burn opts)))
         (is (true? (:dry-run? opts)))))

     (testing "parse-args fails closed on negative, non-integer, malformed EDN, and missing values"
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--finalized-epoch" "-1"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--max-chain-epoch" "abc"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "[:not-a-map]"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{:lumen 0}"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{:axiom 1 \"axiom\" 2}"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{:lumen 9223372036854775808}"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs" "{broken"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--finalized-epoch"])))
       (is (thrown? clojure.lang.ExceptionInfo (tracker-fold/parse-args ["--prev-marker-epochs"]))))))

;; =============================================================================
;; Graduated from p5a_record_and_mode_resolver_test.cljc
;; =============================================================================

(defn- wire-storage [st m]
  (env2-h/native->compat (wire-ingress/handle-wire-storage-replicate st m)))

(defn- det-bytes
  [seed n]
  (let [xs (mapv #(mod (+ (* seed 31) (* % 17) 7) 256) (range n))]
    #?(:clj (byte-array (map unchecked-byte xs))
       :cljs (js/Uint8Array. (clj->js xs)))))

(defn- make-blob
  [tag]
  (let [bs (fressian/encode-canonical {:p5a-tag tag})
        cid (data/compute-cid bs)]
    {:blob/cid cid
     :blob/media-type "application/fressian"
     :blob/bytes bs}))

(defn- make-signed-ptr
  ([kp subnet path seq-num leader-term target-cid]
   (make-signed-ptr kp subnet path seq-num leader-term target-cid nil))
  ([kp subnet path seq-num leader-term target-cid extra]
   (let [pub-hex (basalt/bytes->hex (:public kp))
         base (cond-> {:pointer/authority pub-hex
                       :pointer/subnet subnet
                       :pointer/path path
                       :pointer/seq seq-num
                       :pointer/target target-cid
                       :pointer/proof {:proof/type :self}}
                (some? leader-term) (assoc :pointer/leader-term leader-term)
                (map? extra) (merge extra))]
     (data/sign-pointer (:private kp) base))))

(defn- diag-cause
  [res]
  (some (fn [e] (when (= "diagnostic" (get e "event")) (get e "cause")))
        (:stdout-events res)))

(defspec ^{:doc "account/resolve-cell-mode agrees with status/core, server_shared, rehydrate, and http"}
  prop-single-cell-mode-resolver-agreement
  50
  (let [mode-gen (gen/elements [nil :disabled :shadow-read-only :genesis-reserved :active-cutover :bogus])
        prop-agree (prop/for-all
                    [top-m mode-gen
                     cfg-m mode-gen
                     sh-m mode-gen
                     schema-v (gen/elements [1 2 3])
                     has-cells? gen/boolean
                     has-escrows? gen/boolean]
                    (let [st (cond-> {:snapshot-schema-version schema-v}
                               (some? top-m) (assoc :cell-shadow-mode top-m)
                               (some? cfg-m) (assoc-in [:config :cell-shadow-mode] cfg-m)
                               (some? sh-m) (assoc-in [:cell-shadow :mode] sh-m)
                               has-cells? (assoc :cells {"c1" {:cell-id "c1" :status :live :origin-kind :escrow
                                                               :origin-id "e1" :amount 10 :asset-id :ECHO}})
                               has-escrows? (assoc :escrows {"e1" {:amount 10}}))
                          resolved (account/resolve-cell-mode st)
                          sf-wire (get (status-core/render-status st {}) "security_flags")
                          sf-mode (keyword (get sf-wire "cell_shadow_mode"))
                          sz-node (server-shared/build-full-node-statusz-payload
                                   {:runtime "nodejs" :version "0.0.0-test" :node-id :ns1
                                    :sub {} :fin-ep 0 :egress 0 :memory {} :cfg {} :rt {} :live-st st
                                    :rt-metrics {:diagnostics {}} :now-ms 0})
                          node-mode (keyword (get-in sz-node [:cell_shadow "mode"]))
                          [rehyd _] (cell/rehydrate-shadow-from-consensus-cells st)
                          expected-rehyd (if (and (= :disabled resolved)
                                                  (cell/consensus-requires-cutover? st))
                                           :active-cutover
                                           resolved)
                          http-mode (if (map? st)
                                      (account/resolve-cell-mode st)
                                      :disabled)]
                      (and (contains? cell/valid-modes resolved)
                           (= resolved sf-mode)
                           (= resolved node-mode)
                           (= resolved http-mode)
                           (= expected-rehyd (:mode rehyd)))))]
    prop-agree))

(deftest prop-principal-type-propagated-everywhere
  (let [kp (crypto/generate-keypair (det-bytes 71 32))
        pub-hex (basalt/bytes->hex (:public kp))
        subnet "devnet.bitecho.org"
        path (str "storage/" pub-hex "/doc")
        leader-ctx {:path-acl [{:pattern "storage/*" :principal {:type :leader}}]
                    :leader-pubkeys #{pub-hex}}
        self-ctx {:path-acl [{:pattern "storage/<pubkey>/*" :principal {:type :self-path-owner}}]}]
    (testing "verify-fetched-artifact-pointer propagates verified :principal-type"
      (let [b1 (make-blob :p1)
            p1 (make-signed-ptr kp subnet path 5 1 (:blob/cid b1))
            v-leader (core-infra/verify-fetched-artifact-pointer p1 subnet path leader-ctx)
            v-self (core-infra/verify-fetched-artifact-pointer p1 subnet path self-ctx)]
        (is (true? (:ok? v-leader)))
        (is (= :leader (:principal-type v-leader)))
        (is (true? (:ok? v-self)))
        (is (= :self-path-owner (:principal-type v-self)))))

    (testing "Generative: :leader advances on higher term while non-leader forged term fails closed"
      (let [prop-pt
            (prop/for-all
             [cur-seq (gen/choose 2 20)
              delta-seq (gen/choose 1 10)
              term-bump (gen/choose 1 5)]
             (let [low-seq (max 1 (- cur-seq delta-seq))
                   b1 (make-blob [:base cur-seq])
                   b2 (make-blob [:next low-seq term-bump])
                   p1 (make-signed-ptr kp subnet path cur-seq 1 (:blob/cid b1))
                   p2 (make-signed-ptr kp subnet path low-seq (+ 1 term-bump) (:blob/cid b2))
                   st0 {:artifact-pointers {[subnet path] p1}
                        :pointers {[subnet path] p1}
                        :artifact-min-seqs {[subnet path] cur-seq}}
                   ;; Leader context: higher leader-term MUST advance even when low-seq < cur-seq
                   r-leader (hub-storage/hydrate-fetched-artifact-pointer st0 subnet path p2 leader-ctx)
                   ;; Non-leader context: higher leader-term with lower seq MUST fail closed as :stale-remote-pointer
                   r-nonleader (hub-storage/hydrate-fetched-artifact-pointer st0 subnet path p2 self-ctx)]
               (and (true? (:ok? r-leader))
                    (= (:blob/cid b2) (:cid r-leader))
                    (false? (:ok? r-nonleader))
                    (true? (:stale? r-nonleader))
                    (= :stale-remote-pointer (:error r-nonleader)))))
            res (tc/quick-check 25 prop-pt)]
        (is (:pass? res) (pr-str res))))

    (testing "Axiom M1: hub-pers/migrate-light-state ignores untrusted :principal-type on disk maps"
      (let [b-high (make-blob :disk-high)
            b-forged (make-blob :disk-forged)
            p-high (make-signed-ptr kp subnet path 10 1 (:blob/cid b-high))
            p-forged (assoc (make-signed-ptr kp subnet path 2 99 (:blob/cid b-forged))
                            :principal-type :leader)
            migrated (hub-pers/migrate-light-state
                      {:pointers {[subnet path] p-high}
                       :artifact-pointers {[subnet path] p-forged}})]
        (is (= (:blob/cid b-high) (get-in migrated [:pointers [subnet path] :pointer/target])))
        (is (= 10 (get-in migrated [:pointers [subnet path] :pointer/seq])))))))

(deftest prop-wire-replication-apply-record-delta-invariants
  (let [kp-a (crypto/generate-keypair (det-bytes 81 32))
        pub-a (basalt/bytes->hex (:public kp-a))
        kp-b (crypto/generate-keypair (det-bytes 82 32))
        subnet "devnet.bitecho.org"
        path (str "storage/" pub-a "/chain")]
    (testing "Valid :full -> :delta chain advances; forged prev-cid, authority mismatch, cycle, and depth>16 fail closed"
      (let [b0 (make-blob :anchor)
            b1 (make-blob :delta-1)
            b2 (make-blob :delta-2)
            p0 (make-signed-ptr kp-a subnet path 1 0 (:blob/cid b0))
            r0 (wire-storage {} {:subnet-id subnet :path path :pointer p0 :blob b0})
            st0 (:state r0)
            ;; Valid depth-1 delta
            p1 (make-signed-ptr kp-a subnet path 2 0 (:blob/cid b1)
                                {:pointer/mode :delta
                                 :pointer/prev-cid (:blob/cid b0)
                                 :pointer/anchor-cid (:blob/cid b0)
                                 :pointer/chain-depth 1})
            r1 (wire-storage st0 {:subnet-id subnet :path path :pointer p1 :blob b1})
            st1 (:state r1)
            ;; 1. Forged :prev-cid -> :delta-prev-mismatch
            p-bad-prev (make-signed-ptr kp-a subnet path 3 0 (:blob/cid b2)
                                        {:pointer/mode :delta
                                         :pointer/prev-cid (:blob/cid b0)
                                         :pointer/anchor-cid (:blob/cid b0)
                                         :pointer/chain-depth 2})
            r-bad-prev (wire-storage st1 {:subnet-id subnet :path path :pointer p-bad-prev :blob b2})
            ;; 2. Authority mismatch -> :delta-authority-mismatch
            p-bad-auth (make-signed-ptr kp-b subnet path 3 0 (:blob/cid b2)
                                        {:pointer/mode :delta
                                         :pointer/prev-cid (:blob/cid b1)
                                         :pointer/anchor-cid (:blob/cid b0)
                                         :pointer/chain-depth 2})
            r-bad-auth (wire-storage st1 {:subnet-id subnet :path path :pointer p-bad-auth :blob b2})
            ;; 3. Cycle (:target == anchor CID already in prev-chain) -> :delta-cycle-detected
            p-cycle (make-signed-ptr kp-a subnet path 3 0 (:blob/cid b0)
                                     {:pointer/mode :delta
                                      :pointer/prev-cid (:blob/cid b1)
                                      :pointer/anchor-cid (:blob/cid b0)
                                      :pointer/chain-depth 2})
            r-cycle (wire-storage st1 {:subnet-id subnet :path path :pointer p-cycle :blob b0})
            ;; 4. Depth exceeded (depth 17 > 16) -> :delta-depth-exceeded
            p-deep (make-signed-ptr kp-a subnet path 3 0 (:blob/cid b2)
                                    {:pointer/mode :delta
                                     :pointer/prev-cid (:blob/cid b1)
                                     :pointer/anchor-cid (:blob/cid b0)
                                     :pointer/chain-depth 17})
            r-deep (wire-storage st1 {:subnet-id subnet :path path :pointer p-deep :blob b2})]
        (is (= (:blob/cid b0) (:target (record/resolve-record (:record-table st0) subnet path))))
        (is (= (:blob/cid b1) (:target (record/resolve-record (:record-table st1) subnet path))))
        (is (= [(:blob/cid b0) (:blob/cid b1)] (:chain-cids (record/state-chain-info st1 subnet path))))
        (doseq [[label res expected-kw]
                [[:prev r-bad-prev :delta-prev-mismatch]
                 [:auth r-bad-auth :delta-authority-mismatch]
                 [:cycle r-cycle :delta-cycle-detected]
                 [:depth r-deep :delta-depth-exceeded]]]
          (is (= (name expected-kw) (diag-cause res)) (str label " cause"))
          (is (= 1 (get-in (:state res) [:diagnostics :replication-rejected])) (str label " rejected diag"))
          (is (= 1 (get-in (:state res) [:diagnostics expected-kw])) (str label " specific diag"))
          (is (= (:record-table st1) (:record-table (:state res))) (str label " zero record-table mutation")))))

    (testing "Generative parity: :idempotent / :equivocation / :stale semantics hold 100%"
      (let [prop-par
            (prop/for-all
             [ops (gen/vector
                   (gen/tuple (gen/choose 1 6) (gen/elements [0 1 2]) (gen/elements [:a :b :c]))
                   3 12)]
             (loop [rem ops
                    st {}]
               (if (empty? rem)
                 true
                 (let [[sq term tag] (first rem)
                       b (make-blob tag)
                       ptr (make-signed-ptr kp-a subnet path sq term (:blob/cid b))
                       existing (record/state-resolve-pointer st subnet path)
                       cur-seq (record/state-min-seq st subnet path)
                       expected (record/compare-record-order existing ptr {:min-floor cur-seq})
                       res (wire-storage st {:subnet-id subnet :path path :pointer ptr :blob b})
                       cause (diag-cause res)
                       ok? (case expected
                             :advance (= (:blob/cid b) (:target (record/resolve-record (:record-table (:state res)) subnet path)))
                             :idempotent (and (empty? (:stdout-events res)) (= st (:state res)))
                             :stale (= "stale-sequence" cause)
                             :equivocation (and (= "remote-pointer-equivocation" cause)
                                                (= (inc (long (get-in st [:diagnostics :replication-equivocation] 0)))
                                                   (long (get-in (:state res) [:diagnostics :replication-equivocation] 0)))))]
                   (if ok? (recur (rest rem) (:state res)) false)))))
            res (tc/quick-check 25 prop-par)]
        (is (:pass? res) (pr-str res))))))

(deftest prop-data-apply-pointer-record-table-authority
  (let [kp (crypto/generate-keypair (det-bytes 91 32))
        pub-hex (basalt/bytes->hex (:public kp))
        subnet "devnet.bitecho.org"
        path (str "storage/" pub-hex "/rt")]
    (testing "Generative: data/apply-pointer keeps [:record-table :records] & [:record-table :chains] identical to record/apply-record fold"
      (let [prop-fold
            (prop/for-all
             [ops (gen/vector
                   (gen/tuple (gen/choose 1 8) (gen/elements [0 1]) (gen/elements [:v1 :v2 :v3 nil]))
                   2 12)]
             (loop [rem ops
                    d-st (data/init-data-state)
                    rt (record/init-record-table)]
               (if (empty? rem)
                 (let [r-live (data/resolve-pointer d-st subnet path)
                       l-live (data/list-pointers d-st {:subnet subnet})
                       rt-rec (record/resolve-record rt subnet path)]
                   (and (= (:records rt) (get-in d-st [:record-table :records]))
                        (= (:chains rt) (get-in d-st [:record-table :chains]))
                        (empty? (:pointers d-st))
                        (= (:target rt-rec) (:pointer/target r-live))
                        (= (if rt-rec 1 0) (count l-live))))
                 (let [[sq term tag] (first rem)
                       b (when tag (make-blob tag))
                       ptr (make-signed-ptr kp subnet path sq term (:blob/cid b))
                       d-res (data/apply-pointer d-st ptr nil)
                       rt-res (record/apply-record rt (assoc ptr :raw-pointer ptr) {:principal-type :self-path-owner :strict-delta? true})]
                   (if (and (= (boolean (:applied? d-res)) (boolean (:applied? rt-res)))
                            (= (:records (:table rt-res)) (get-in (:state d-res) [:record-table :records]))
                            (= (:chains (:table rt-res)) (get-in (:state d-res) [:record-table :chains])))
                     (recur (rest rem) (:state d-res) (:table rt-res))
                     false)))))
            res (tc/quick-check 30 prop-fold)]
        (is (:pass? res) (pr-str res))))

    (testing "Restored legacy Gen-2 snapshot without :record-table hydrates cleanly in resolve-pointer & list-pointers"
      (let [b1 (make-blob :legacy-1)
            b2 (make-blob :legacy-2)
            p1 (make-signed-ptr kp subnet (str "storage/" pub-hex "/a") 1 0 (:blob/cid b1))
            p2 (make-signed-ptr kp subnet (str "storage/" pub-hex "/b") 2 0 (:blob/cid b2))
            legacy-st {:blobs {}
                       :pointers {[subnet (str "storage/" pub-hex "/a")] p1
                                  [subnet (str "storage/" pub-hex "/b")] p2}}]
        (is (= p1 (data/resolve-pointer legacy-st subnet (str "storage/" pub-hex "/a"))))
        (is (= p2 (data/resolve-pointer legacy-st subnet (str "storage/" pub-hex "/b"))))
        (is (= [p1 p2] (data/list-pointers legacy-st {:subnet subnet})))
        (is (= [p1 p2] (data/active-subnet-pointers legacy-st subnet)))))))

(deftest multisig-vault-dac-signer-issuance-and-nonvault-conflict-test
  (let [s1 (crypto/generate-keypair (det-bytes 101 32))
        s2 (crypto/generate-keypair (det-bytes 102 32))
        s3 (crypto/generate-keypair (det-bytes 103 32))
        recip (crypto/generate-keypair (det-bytes 104 32))
        spki #(str/lower-case (principal/canonical-principal-id (basalt/bytes->hex (:public %)) {:allow-v0? true}))
        s1-pk (spki s1)
        s2-pk (spki s2)
        s3-pk (spki s3)
        recip-pk (spki recip)
        net-uri "devnet.bitecho.org"
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        st (:state (cell/direct-lock-cell
                    {:network-uri net-uri
                     :network-genesis-cid gen-cid
                     :epoch 10
                     :vault-spend-dacs {"vd-ms" {:dac-id "vd-ms"
                                                 :vault-id "v-ms"
                                                 :holder-pubkey s1-pk
                                                 :max-per-epoch-bps 1000
                                                 :issued-epoch 10
                                                 :expires-epoch 50
                                                 :epoch-spent {}
                                                 :used-nonces {}
                                                 :revoked? false}}}
                    {:origin-kind :vault :origin-id "v-ms" :owner s1-pk
                     :owner-multisig {:threshold 2 :pubkeys [s1-pk s2-pk s3-pk]}
                     :amount 10000 :asset-id :ECHO :epoch 1
                     :meta {:entity-uri "bitecho.org/dev"}}))
        tuple (account/dac-spend-signing-tuple
               {:network-uri net-uri :network-genesis-cid gen-cid
                :dac-id "vd-ms" :vault-id "v-ms" :receiver recip-pk
                :amount 500 :epoch 10 :nonce "ms-n1"})
        sig (basalt/bytes->hex (crypto/sign-canonical (:private s1) tuple))]
    (testing "2-of-3 multisig vault issuing a spend-DAC to its first multisig signer succeeds"
      (let [res (vault/spend-via-vault-dac st {:dac-id "vd-ms" :receiver recip-pk :amount 500 :epoch 10 :nonce "ms-n1" :signature sig})]
        (is (true? (:ok? res)) (pr-str res))))

    (testing "Single-issuer self-grant on non-vault spend grant STILL fails closed with :grant-issuer-subject-conflict"
      (let [self-sdac {:grant/id "g-self-1"
                       :bitecho/type :grant-v1
                       :grant/depth 0
                       :legacy-adapter? true
                       :grant/kind :spend
                       :grant/issuer s1-pk
                       :grant/subject s1-pk
                       :grant/network-uri net-uri
                       :grant/genesis-cid gen-cid
                       :grant/subnet "global"
                       :grant/ops #{:transfer}
                       :grant/budget {:kind :cap-ech :cap 1000 :spent 0}
                       :grant/not-before 1
                       :grant/expires 50
                       :grant/nonce-policy {:mode :sequential-hwm}}
            auth-res (grant/evaluate-grant-policy
                      {:grant self-sdac
                       :request {:subnet "global" :actor s1-pk :op :transfer :amount 100}
                       :policy {:current-epoch 10}})]
        (is (false? (:ok? auth-res)))
        (is (= :grant-issuer-subject-conflict (:error auth-res)))
        (is (= :grant-legacy-adapter-forbidden
               (:error (grant/authorized?
                        {:grant self-sdac
                         :request {:subnet "global" :actor s1-pk :op :transfer :amount 100}
                         :policy {:allow-self-signed-root? true
                                  :current-epoch 10}}))))))))

(defspec ^{:doc "H5: Vault without any identifiable owner fails closed with counted :vault-missing-owner diagnostic (no synthetic zero payer)."}
  prop-h5-vault-without-owner-fails-closed 20
  (let [holder (crypto/generate-keypair (det-bytes 111 32))
        recip (crypto/generate-keypair (det-bytes 112 32))
        spki #(str/lower-case (principal/canonical-principal-id (basalt/bytes->hex (:public %)) {:allow-v0? true}))
        h-pk (spki holder)
        r-pk (spki recip)
        net-uri "devnet.bitecho.org"
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    (prop/for-all [amt (gen/choose 1 500)
                   ep (gen/choose 1 40)]
                  (let [st {:network-uri net-uri
                            :network-genesis-cid gen-cid
                            :epoch ep
                            :cells {"c-orphan" {:cell-id "c-orphan" :origin-kind :vault :origin-id "v-orphan"
                                                :status :live :asset-id :ECHO :amount 10000
                                                :meta {:entity-uri "bitecho.org/dev"}}}
                            :vault-spend-dacs {"vd-orphan" {:dac-id "vd-orphan" :vault-id "v-orphan" :holder-pubkey h-pk
                                                            :max-per-epoch-bps 1000 :issued-epoch 0 :expires-epoch 50
                                                            :epoch-spent {} :used-nonces {} :revoked? false}}}
                        tuple (account/dac-spend-signing-tuple {:network-uri net-uri :network-genesis-cid gen-cid
                                                                :dac-id "vd-orphan" :vault-id "v-orphan" :receiver r-pk
                                                                :amount amt :epoch ep :nonce "n1"})
                        sig (basalt/bytes->hex (crypto/sign-canonical (:private holder) tuple))
                        res (vault/spend-via-vault-dac st {:dac-id "vd-orphan" :receiver r-pk :amount amt :epoch ep :nonce "n1" :signature sig})]
                    (and (false? (:ok? res))
                         (= :vault-missing-owner (:error res))
                         (= 1 (get-in res [:state :diagnostics :vault-missing-owner]))
                         (some #(and (= :fx/diagnose (:fx/type %)) (= :vault-missing-owner (:reason %))) (:effects res)))))))

(defspec ^{:doc "BIP-064 Wave 3B: fold-records cold-boot hydration is O(N) (no O(N^2) full-table CID scan on insert) and preserves exact unpin/grace-queue semantics on overwrite."}
  prop-bip064-w3b-fold-records-linear-hydration-and-exact-unpin 15
  (prop/for-all [n (gen/choose 20 80)
                 shared-cid-idx (gen/choose 0 19)]
                (let [mk-cid (fn [i] (str "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" (subs (str "00000000" i) (- (count (str "00000000" i)) 8))))
                      shared-cid (mk-cid shared-cid-idx)
                      recs (mapv (fn [i]
                                   {:subnet "bitecho.org/dev"
                                    :path (str "p/" i)
                                    :seq 1
                                    :leader-term 1
                                    :target (if (== i shared-cid-idx) shared-cid (mk-cid i))
                                    :mode :full})
                                 (range n))
                      folded (record/fold-records (record/init-record-table) recs {:strict-delta? false})
                      t0 (:table folded)
                      ;; Also pin shared-cid at an extra path so overwriting shared-cid-idx does NOT unpin it
                      t1 (:table (record/apply-record t0 {:subnet "bitecho.org/dev" :path "p/alias" :seq 1 :leader-term 1 :target shared-cid :mode :full} {:strict-delta? false}))
                      ;; Overwrite shared-cid-idx -> shared-cid still pinned by p/alias
                      r-shared (record/apply-record t1 {:subnet "bitecho.org/dev" :path (str "p/" shared-cid-idx) :seq 2 :leader-term 1 :target (mk-cid (+ n 100)) :mode :full} {:strict-delta? false :current-epoch 10})
                      ;; Overwrite a unique path -> its old CID MUST be unpinned and queued in grace-queue
                      uniq-idx (if (zero? shared-cid-idx) 1 0)
                      uniq-cid (mk-cid uniq-idx)
                      r-uniq (record/apply-record (:table r-shared) {:subnet "bitecho.org/dev" :path (str "p/" uniq-idx) :seq 2 :leader-term 1 :target (mk-cid (+ n 101)) :mode :full} {:strict-delta? false :current-epoch 10})]
                  (and (= n (:applied-count folded))
                       (true? (:applied? r-shared))
                       (empty? (:unpinned-cids r-shared))
                       (true? (:applied? r-uniq))
                       (= #{uniq-cid} (:unpinned-cids r-uniq))
                       (= 10 (get-in r-uniq [:table :grace-queue uniq-cid]))))))

#?(:clj
   (deftest bip064-w3b-fold-records-3000-cold-boot-linear-time-test
     (testing "Folding 3,000 distinct pointers on cold boot completes in O(N) (< 1000ms), never O(N^2)"
       (let [recs (mapv (fn [i]
                          {:subnet "bitecho.org/dev"
                           :path (str "cold/path/" i)
                           :seq 1
                           :leader-term 1
                           :target (format "%064x" i)
                           :mode :full})
                        (range 3000))
             t0 (System/nanoTime)
             res (record/fold-records (record/init-record-table) recs {:strict-delta? false})
             elapsed-ms (/ (- (System/nanoTime) t0) 1e6)]
         (is (= 3000 (:applied-count res)))
         (is (< elapsed-ms 1000.0)
             (str "Cold-boot fold-records took " (long elapsed-ms) "ms (expected < 1000ms O(N), not O(N^2))"))))))

;; =============================================================================
;; Graduated from p5b_cell_single_authority_and_storage_cleanup_test.cljc
;; =============================================================================

(def ^:private sample-genesis
  "0000000000000000000000000000000000000000000000000000000000000001")

(defn- str->bytes
  [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-identity
  [label]
  (let [seed (crypto/sha256 (str->bytes (str "p5b-ident-" label)))
        kp (crypto/pure-ed25519-keypair seed)
        pk (basalt/bytes->hex (:public kp))]
    {:pubkey-hex pk :privkey (:private kp)}))

(defn- det-cid64
  [label]
  (basalt/bytes->hex (crypto/sha256 (str->bytes (str "p5b-cid-" label)))))

(defspec ^{:doc "Rule 1: physics/storage never materializes :pointers, :pointer-chains, or :pointer-archives; kernel :storage/get and :storage/list read [:record-table :records]"}
  prop-physics-storage-zero-mirrors
  30
  (let [ident (make-identity "storage-writer")
        sub "bitecho.org/p5b"
        op-gen (gen/tuple (gen/elements [:full :delta :chunk-manifest])
                          (gen/elements ["docs/a" "docs/b"])
                          (gen/fmap #(str "payload-" %) (gen/choose 1 500)))
        prop-fn (prop/for-all
                 [policy (gen/elements [:retention/latest :retention/archive])
                  ops (gen/vector op-gen 1 10)]
                 (let [s0 (phys-storage/init-storage-state {:retention-policy policy})
                       init-clean? (and (not (contains? s0 :pointers))
                                        (not (contains? s0 :pointer-chains))
                                        (not (contains? s0 :pointer-archives)))
                       run (reduce
                            (fn [{:keys [st seqs last-cids ok?]} [mode path txt]]
                              (let [seq-n (inc (long (get seqs path 0)))
                                    prev-cid (get last-cids path)
                                    eff-mode (if (and (= :delta mode) (nil? prev-cid)) :full mode)
                                    bs (str->bytes (str txt "-" path "-" seq-n))
                                    cid (crypto/sha256-hex bs)
                                    r (phys-storage/apply-put
                                       st
                                       (cond-> {:subnet sub
                                                :path path
                                                :mode eff-mode
                                                :leader-term 1
                                                :seq seq-n
                                                :cid cid
                                                :bytes bs}
                                         (and (= :delta eff-mode) prev-cid) (assoc :prev-cid prev-cid)))
                                    st' (:state r)
                                    no-mirrors? (and (not (contains? st' :pointers))
                                                     (not (contains? st' :pointer-chains))
                                                     (not (contains? st' :pointer-archives)))]
                                {:st st'
                                 :seqs (assoc seqs path seq-n)
                                 :last-cids (assoc last-cids path cid)
                                 :ok? (and ok? (:ok? r) no-mirrors?)}))
                            {:st s0 :seqs {} :last-cids {} :ok? init-clean?}
                            ops)
                 ;; Also verify kernel/step :storage/put -> :storage/get -> :storage/list
                       k0 (kernel/seed-subnet-policies
                           (kernel/init-kernel-state)
                           {sub {:path-acl [{:pattern "docs/*"
                                             :principal {:type :pubkey :pubkey (:pubkey-hex ident)}}]
                                 :retention-policy policy}})
                       bs-k (str->bytes (str "kernel-p5b-" (name policy)))
                       cid-k (crypto/sha256-hex bs-k)
                       ptr-k (data/sign-pointer
                              (:privkey ident)
                              {:pointer/subnet sub
                               :pointer/path "docs/k"
                               :pointer/target cid-k
                               :pointer/seq 1
                               :pointer/leader-term 1
                               :pointer/mode :full
                               :pointer/authority (:pubkey-hex ident)})
                       [k1 _] (kernel/step-one k0 {:op :storage/put
                                                   :genesis-cid sample-genesis
                                                   :subnet-uri sub
                                                   :path "docs/k"
                                                   :cid cid-k
                                                   :bytes bs-k
                                                   :seq 1
                                                   :leader-term 1
                                                   :pointer ptr-k})
                       ps1 (get-in k1 [:durable :physics/storage])
                       [_ fx-get] (kernel/step-one k1 {:op :storage/get
                                                       :genesis-cid sample-genesis
                                                       :subnet-uri sub
                                                       :path "docs/k"})
                       [_ fx-list] (kernel/step-one k1 {:op :storage/list
                                                        :genesis-cid sample-genesis
                                                        :subnet-uri sub
                                                        :prefix "docs/"})
                       get-payload (some #(when (= :rpc-reply (:op %)) (:payload %)) fx-get)
                       list-payload (some #(when (= :rpc-reply (:op %)) (:payload %)) fx-list)]
                   (and (:ok? run)
                        (not (contains? ps1 :pointers))
                        (not (contains? ps1 :pointer-chains))
                        (not (contains? ps1 :pointer-archives))
                        (= cid-k (get-in ps1 [:record-table :records [sub "docs/k"] :cid]))
                        (= cid-k (:cid get-payload))
                        (= 1 (count (:pointers list-payload)))
                        (= cid-k (:cid (first (:pointers list-payload)))))))]
    prop-fn))

(defspec ^{:doc "Rule 1 + N7: (:cells state) is sole live Cell map in :active-cutover; [:cell-shadow :cells] stays absent/nil across rehydrate + direct Cell ops, while shadow-status-summary preserves exact active_cells & 9-bucket conservation"}
  prop-cell-single-authority-no-duplicate-cells-map
  30
  (let [prop-fn (prop/for-all
                 [esc-amt (gen/choose 100 50000)
                  vlt-amt (gen/choose 200 50000)
                  bnt-amt (gen/choose 100 50000)
                  htlc-amt (gen/choose 100 50000)
                  vlt-add (gen/choose 50 5000)
                  custody (gen/elements [nil :ecosystem :partners :team])
                  ep (gen/choose 1000 500000)]
                 (let [base0 {:epoch ep
                              :cell-shadow-mode :active-cutover
                              :network-uri "devnet.bitecho.org"
                              :network-genesis-cid sample-genesis
                              :cells {}
                              :cell-nullifiers {}
                              :rev-by-origin {}}
                       [sh0 fx0] (cell/rehydrate-shadow-from-consensus-cells base0 {:mode :active-cutover})
                       st0 (assoc base0 :cell-shadow sh0)
                       s1 (:state (cell/direct-lock-cell st0 {:origin-kind :escrow :origin-id "e-1" :owner "alice" :amount esc-amt :asset-id :ECHO :epoch ep}))
                       s2 (:state (cell/direct-lock-cell s1 {:origin-kind :vault :origin-id "v-1" :owner "bob" :amount vlt-amt :asset-id :ECHO :custody-bucket custody :epoch ep}))
                       s3 (:state (cell/direct-lock-cell s2 {:origin-kind :bounty-escrow :origin-id "b-1" :owner "carol" :amount bnt-amt :asset-id :ECHO :epoch ep}))
                       s4 (:state (cell/direct-lock-cell s3 {:origin-kind :htlc :origin-id "h-1" :owner "dave" :amount htlc-amt :asset-id :ECHO :epoch ep}))
                       s5 (:state (cell/direct-credit-cell s4 {:origin-kind :vault :origin-id "v-1" :delta vlt-add :epoch (inc ep)}))
                       s6 (:state (cell/direct-consume-cell s5 {:origin-kind :escrow :origin-id "e-1" :spend-kind :release :epoch (+ ep 2)}))
                       [sh-rehyd fx-rehyd] (cell/rehydrate-shadow-from-consensus-cells s6 {:mode :active-cutover})
                       sz-live-3 (cell/shadow-status-summary (:cell-shadow s6) :active-cutover (:cells s6))
                       sz-rehyd-2 (cell/shadow-status-summary sh-rehyd :active-cutover)
                       sz-rehyd-3 (cell/shadow-status-summary sh-rehyd :active-cutover (:cells s6))
                       cust-key (name (or custody :commercial))
                       expected-cust (if (nil? custody)
                                       (+ vlt-amt vlt-add bnt-amt htlc-amt)
                                       (+ vlt-amt vlt-add))]
                   (and (empty? fx0)
                        (empty? fx-rehyd)
                        (not (contains? sh0 :cells))
                        (not (contains? (:cell-shadow s1) :cells))
                        (not (contains? (:cell-shadow s5) :cells))
                        (not (contains? (:cell-shadow s6) :cells))
                        (not (contains? sh-rehyd :cells))
                        (= 3 (count (:cells s6)))
                        (= 3 (get sz-live-3 "active_cells"))
                        (= 3 (get sz-rehyd-2 "active_cells"))
                        (= 3 (get sz-rehyd-3 "active_cells"))
                        (= 2 (get sz-rehyd-3 "nullifiers"))
                        (= 0 (get-in sz-rehyd-3 ["totals_by_origin" "escrow"]))
                        (= (+ vlt-amt vlt-add) (get-in sz-rehyd-3 ["totals_by_origin" "vault"]))
                        (= bnt-amt (get-in sz-rehyd-3 ["totals_by_origin" "bounty_escrow"]))
                        (= htlc-amt (get-in sz-rehyd-3 ["totals_by_origin" "htlc"]))
                        (= expected-cust (get-in sz-rehyd-3 ["totals_by_custody" cust-key]))
                        (true? (get sz-rehyd-3 "healthy"))
                        (= 0 (get sz-rehyd-3 "divergence_count"))
                        (= 0 (get sz-rehyd-3 "conservation_error_count")))))]
    prop-fn))

(defspec ^{:doc "Rule 1: get-escrow, get-vault, get-bounty, get-htlc, all-escrows, and all-htlcs return identical projected shapes in :active-cutover vs :disabled"}
  prop-cell-read-projection-parity
  30
  (let [prop-fn (prop/for-all
                 [esc-amt (gen/choose 100 50000)
                  vlt-amt (gen/choose 100 50000)
                  bnt-amt (gen/choose 100 50000)
                  htlc-amt (gen/choose 100 50000)
                  ep (gen/choose 10 500000)
                  custody (gen/elements [nil :ecosystem :partners])]
                 (let [d-hash (det-cid64 (str "deliv-" ep))
                       p-hash puzzle-ops/standard-htlc-cid-hex
                       hl (det-cid64 (str "hl-" ep))
                       leg-escrow {:escrow-id "esc-1" :payer "alice" :receiver "bob"
                                   :amount esc-amt :deliverable-hash d-hash :puzzle-hash p-hash
                                   :created-epoch ep :expires-epoch (+ ep 10) :status :locked}
                       leg-vault (cond-> {:vault-id "vlt-1" :balance vlt-amt :vault-seq 1
                                          :puzzle-hash p-hash :puzzle-cid p-hash
                                          :created-epoch ep :status :active
                                          :entity-uri "circle/demo" :payer "alice"}
                                   (some? custody) (assoc :custody-bucket custody))
                       proto-take (quot (* bnt-amt 50) 10000)
                       b-net (quot (* bnt-amt 8450) 10000)
                       leg-bounty {:bounty-id "bnt-1" :maintainer-pubkey "carol"
                                   :subnet-id "global" :gross-amount bnt-amt
                                   :take-bps 50 :builder-bps 8450 :protocol-take proto-take
                                   :builder-net b-net :auditor-net (- bnt-amt (+ proto-take b-net))
                                   :created-epoch ep :status :locked}
                       leg-htlc {:entity/type :bridge/htlc :htlc-id "htlc-1" :sender "dave"
                                 :receiver "erin" :asset-id :ECHO :amount htlc-amt
                                 :hashlock hl :timelock-epoch (+ ep 20)
                                 :pair-role :initiator :status :locked}
                       st-disabled {:cell-shadow-mode :disabled
                                    :escrows {"esc-1" leg-escrow}
                                    :vaults {"vlt-1" leg-vault}
                                    :bounty-escrows {"bnt-1" leg-bounty}
                                    :durable {:bridge/htlc {:htlcs {"htlc-1" leg-htlc}}}}
                       st-cut0 {:cell-shadow-mode :active-cutover
                                :network-uri "devnet.bitecho.org"
                                :network-genesis-cid sample-genesis
                                :cells {} :cell-nullifiers {} :rev-by-origin {}}
                       st-cut (-> st-cut0
                                  (cell/direct-lock-cell {:origin-kind :escrow :origin-id "esc-1" :owner "alice"
                                                          :amount esc-amt :asset-id :ECHO :puzzle-cid p-hash
                                                          :epoch ep :expires-epoch (+ ep 10)
                                                          :meta {:receiver "bob" :deliverable-hash d-hash}})
                                  :state
                                  (cell/direct-lock-cell {:origin-kind :vault :origin-id "vlt-1" :owner "alice"
                                                          :amount vlt-amt :asset-id :ECHO :custody-bucket custody
                                                          :seq 1 :epoch ep :puzzle-cid p-hash
                                                          :meta {:entity-uri "circle/demo" :custody-bucket custody :payer "alice"}})
                                  :state
                                  (cell/direct-lock-cell {:origin-kind :bounty-escrow :origin-id "bnt-1" :owner "carol"
                                                          :amount bnt-amt :asset-id :ECHO :epoch ep
                                                          :meta {:gross-amount bnt-amt :subnet-id "global"
                                                                 :take-bps 50 :builder-bps 8450}})
                                  :state
                                  (cell/direct-lock-cell {:origin-kind :htlc :origin-id "htlc-1" :owner "dave"
                                                          :amount htlc-amt :asset-id :ECHO :epoch ep
                                                          :expires-epoch (+ ep 20)
                                                          :meta {:receiver "erin" :hashlock hl :pair-role :initiator}})
                                  :state)]
                   (and (= leg-escrow (cell/get-escrow st-cut "esc-1"))
                        (= leg-vault (cell/get-vault st-cut "vlt-1"))
                        (= leg-bounty (cell/get-bounty st-cut "bnt-1"))
                        (= leg-htlc (cell/get-htlc st-cut "htlc-1"))
                        (= {"esc-1" leg-escrow} (cell/all-escrows st-cut))
                        (= {"vlt-1" leg-vault} (cell/all-vaults st-cut))
                        (= {"htlc-1" leg-htlc} (cell/all-htlcs st-cut))
                        (nil? (cell/get-escrow st-disabled "esc-1"))
                        (nil? (cell/get-escrow st-cut "missing"))
                        (nil? (cell/get-vault st-cut "missing"))
                        (nil? (cell/get-bounty st-cut "missing"))
                        (nil? (cell/get-htlc st-cut "missing")))))]
    prop-fn))

(def ^:private w2a-kp (crypto/generate-keypair))

(def ^:private w2a-pk (fressian/bytes->hex (:public w2a-kp)))

(def ^:private w2a-puzzle-hash "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(defspec ^{:doc "BIP-065 Wave 2A: Fresh states, CLI flags, config policy, and security-flags echo default to :active-cutover."}
  prop-wave2a-fresh-state-defaults-to-active-cutover 50
  (prop/for-all [ep (gen/choose 0 500)
                 bal (gen/choose 0 1000000)]
                (let [st {:epoch ep :ledger {w2a-pk {:balance bal :seq 0 :deps []}}}
                      cli (cell/parse-cell-shadow-flags [])
                      pol (cell/resolve-config-cell-shadow-policy {})
                      echo (flags/build-security-flags-echo {})]
                  (and (= :active-cutover (account/resolve-cell-mode st))
                       (true? (:ok? cli))
                       (= :active-cutover (:cell-shadow-mode cli))
                       (true? (:ok? pol))
                       (= :active-cutover (:cell-shadow-mode pol))
                       (= :active-cutover (:cell-shadow-mode echo))))))

(defspec ^{:doc "BIP-065 Wave 2A: Vault, HTLC, and circle dissolution transitions write exclusively to :cells with zero legacy dual writes and exact supply conservation."}
  prop-wave2a-vault-htlc-circle-write-exclusively-to-cells 20
  (prop/for-all [v-amt (gen/choose 1000 50000)
                 h-amt (gen/choose 100 5000)
                 suffix (gen/choose 1 99999)]
                (let [st0 {:epoch 1
                           :network-uri "devnet.bitecho.org"
                           :network-genesis-cid sample-genesis
                           :require-pqc-identity? false
                           :min-vault-balance-ech 100
                           :ledger {w2a-pk {:balance 1000000 :seq 0 :deps []}}}
                      vid (str "vault-w2a-" suffix)
                      tuple (account/vault-create-signing-tuple
                             {:network-uri "devnet.bitecho.org"
                              :network-genesis-cid sample-genesis
                              :vault-id vid
                              :entity-uri "circle://devnet.bitecho.org/w2a"
                              :custody-bucket :ecosystem
                              :puzzle-hash w2a-puzzle-hash
                              :payer w2a-pk
                              :balance v-amt
                              :created-epoch 1})
                      sig (fressian/bytes->hex (crypto/sign-canonical (:private w2a-kp) tuple))
                      vres (vault/create-vault st0 {:vault-id vid
                                                    :entity-uri "circle://devnet.bitecho.org/w2a"
                                                    :custody-bucket :ecosystem
                                                    :puzzle-hash w2a-puzzle-hash
                                                    :balance v-amt
                                                    :created-epoch 1
                                                    :payer w2a-pk
                                                    :signature sig})
                      st1 (:state vres)
                      hid (str "htlc-w2a-" suffix)
                      hlock "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                      hres (htlc/apply-consensus-htlc-lock
                            st1 {:htlc-id hid
                                 :sender w2a-pk
                                 :receiver "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                                 :asset-id :ECHO
                                 :amount h-amt
                                 :hashlock hlock
                                 :timelock-epoch 50
                                 :current-epoch 1})
                      st2 (:state hres)
          ;; Circle dissolution moves principal strictly via :cells
                      st-c0 (assoc st2 :entity-descriptors
                                   {"circle://devnet.bitecho.org/root" {:entity-kind :sovereign-id :vault-id "v-parent"}
                                    "circle://devnet.bitecho.org/root/sub" {:entity-kind :circle :vault-id vid}})
                      st-c1 (:state (cell/direct-lock-cell st-c0 {:origin-kind :vault :origin-id "v-parent"
                                                                  :owner w2a-pk :amount 5000 :asset-id :ECHO
                                                                  :custody-bucket :ecosystem :epoch 1}))
                      prop-cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                      ballot-sig (fressian/bytes->hex
                                  (crypto/sign (:private w2a-kp)
                                               (fressian/encode-canonical
                                                (circle/consent-ballot-signing-tuple prop-cid w2a-pk :consent))))
                      dres (circle/dissolve-circle st-c1 {:circle-path "circle://devnet.bitecho.org/root/sub"
                                                          :parent-vault-id "v-parent"
                                                          :consent-round {:proposal-cid prop-cid
                                                                          :lead-link-pubkey w2a-pk
                                                                          :quorum-size 1
                                                                          :ballots {w2a-pk {:vote :consent :signature ballot-sig}}}}
                                                   {:advisory-twin-pubkeys #{} :require-pqc-identity? false})]
                  (and (true? (:ok? vres))
                       (some? (cell/get-vault st1 vid))
                       (empty? (:vaults st1))
                       (= v-amt (:balance (cell/get-vault st1 vid)))
                       (= (treasury/total-supply-ech st0) (treasury/total-supply-ech st1))
                       (true? (:ok? hres))
                       (some? (cell/get-htlc st2 hid))
                       (empty? (get-in st2 [:durable :bridge/htlc :htlcs]))
                       (= h-amt (:amount (cell/get-htlc st2 hid)))
                       (= (treasury/total-supply-ech st0) (treasury/total-supply-ech st2))
                       (true? (:ok? dres))
                       (= v-amt (:returned-principal dres))
                       (empty? (:vaults (:state dres)))
                       (nil? (cell/get-vault (:state dres) vid))
                       (= (+ 5000 v-amt) (:balance (cell/get-vault (:state dres) "v-parent")))))))

(defspec ^{:doc "BIP-065 Wave 2B: state_machine escrow, bounty, and rollup-escrow transitions write exclusively to :cells with zero legacy :escrows/:bounty-escrows/[:rollup-ledger :escrows] dual-writes."}
  prop-wave2b-state-machine-escrow-bounty-rollup-cells-only 20
  (prop/for-all [esc-amt (gen/choose 1000 50000)
                 bnt-amt (gen/choose 1000 50000)
                 vc-cap (gen/choose 1000 50000)
                 suffix (gen/choose 1 99999)]
                (let [alice (:pubkey-hex (make-identity (str "w2b-a-" suffix)))
                      bob (:pubkey-hex (make-identity (str "w2b-b-" suffix)))
                      carol (:pubkey-hex (make-identity (str "w2b-c-" suffix)))
                      st0 {:epoch 1
                           :network-uri "devnet.bitecho.org"
                           :network-genesis-cid sample-genesis
                           :require-pqc-identity? false
                           :cell-shadow-mode :disabled
                           :config {:cell-shadow-mode :disabled}
                           :ledger {alice {:balance 500000 :seq 0 :deps []}
                                    bob {:balance 0 :seq 0 :deps []}
                                    carol {:balance 0 :seq 0 :deps []}}}
                      eid (str "esc-w2b-" suffix)
                      bid (str "bnt-w2b-" suffix)
                      dac (str "vc-w2b-" suffix)
                      dhash "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      ;; 1. Escrow lock -> :cells only, zero :escrows
                      st1 (:state (sm/handle-event st0 {:type :lock-intent
                                                        :escrow-id eid
                                                        :payer alice
                                                        :sender alice
                                                        :receiver bob
                                                        :amount esc-amt
                                                        :deliverable-hash dhash
                                                        :created-epoch 1
                                                        :expires-epoch 30
                                                        :epoch 1}))
                      esc-locked (cell/get-escrow st1 eid)
                      ;; 2. Escrow release -> consumes cell, zero :escrows
                      st2 (:state (sm/handle-event st1 {:type :release-intent
                                                        :escrow-id eid
                                                        :sender alice
                                                        :epoch 1}))
                      ;; 3. Bounty create -> :cells only, zero :bounty-escrows
                      st3 (:state (sm/handle-event st2 {:type :bounty-create
                                                        :bounty-id bid
                                                        :maintainer-pubkey alice
                                                        :gross-amount bnt-amt
                                                        :epoch 1}))
                      bnt-locked (cell/get-bounty st3 bid)
                      ;; 4. Bounty settle -> consumes cell, zero :bounty-escrows
                      st4 (:state (sm/handle-event st3 {:type :bounty-settle
                                                        :bounty-id bid
                                                        :maintainer-pubkey alice
                                                        :builder-pubkey bob
                                                        :auditor-pubkey carol
                                                        :claim {}
                                                        :sender alice
                                                        :epoch 1}))
                      ;; 5. Rollup escrow lock -> :cells only, zero [:rollup-ledger :escrows]
                      st5 (:state (sm/handle-event st4 {:type :lock-rollup-escrow
                                                        :dac-id dac
                                                        :payer alice
                                                        :operator bob
                                                        :subnet-id "devnet.bitecho.org"
                                                        :genesis-cid sample-genesis
                                                        :asset-id :ECHO
                                                        :cap vc-cap
                                                        :expiry-epoch 15
                                                        :settlement-grace-epochs 2}))
                      vc-locked (account/resolve-voucher-channel st5 dac)
                      ;; 6. Rollup escrow refund after expiry -> consumes cell, zero [:rollup-ledger :escrows]
                      st6 (:state (sm/handle-event (assoc st5 :epoch 25)
                                                   {:type :refund-rollup-escrow
                                                    :dac-id dac}))]
                  (and (some? esc-locked)
                       (= esc-amt (:amount esc-locked))
                       (empty? (:escrows st1))
                       (nil? (cell/get-escrow st2 eid))
                       (empty? (:escrows st2))
                       (some? bnt-locked)
                       (= bnt-amt (:gross-amount bnt-locked))
                       (empty? (:bounty-escrows st3))
                       (nil? (cell/get-bounty st4 bid))
                       (empty? (:bounty-escrows st4))
                       (some? vc-locked)
                       (= vc-cap (:cap vc-locked))
                       (empty? (get-in st5 [:rollup-ledger :escrows]))
                       (nil? (account/resolve-voucher-channel st6 dac))
                       (empty? (get-in st6 [:rollup-ledger :escrows]))))))

;; =============================================================================
;; Graduated from safety_gate_0a_cell_hardening_test.cljc
;; =============================================================================

(def ^:private gen-cid-64
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private net-uri "devnet.bitecho.org")

(def ^:private pk-alice "1111111111111111111111111111111111111111111111111111111111111111")

(def ^:private pk-bob "2222222222222222222222222222222222222222222222222222222222222222")

(def ^:private pk-carol "3333333333333333333333333333333333333333333333333333333333333333")

(defn- make-cutover-state
  [& [{:keys [balances max-per-owner max-global max-sc max-nf epoch genesis-supply]
       :or {balances {pk-alice 100000000 pk-bob 100000000}
            epoch 10}}]]
  (let [ledger (into {}
                     (map (fn [[k v]]
                            [k (account/map->AccountState {:balance (long v) :seq 0 :deps []})]))
                     balances)
        sh-opts (cond-> {:mode :active-cutover
                         :network-uri net-uri
                         :network-genesis-cid gen-cid-64}
                  (some? max-per-owner) (assoc :max-active-cells-per-principal max-per-owner)
                  (some? max-global) (assoc :max-active-cells-global max-global)
                  (some? max-sc) (assoc :max-settled-cells max-sc)
                  (some? max-nf) (assoc :max-nullifiers max-nf))
        sh (cell/init-shadow-state sh-opts)
        tot (reduce + 0 (vals balances))]
    {:epoch (long epoch)
     :snapshot-schema-version 3
     :network-uri net-uri
     :network-genesis-cid gen-cid-64
     :cell-shadow-mode :active-cutover
     :config {:network-uri net-uri
              :network-genesis-cid gen-cid-64
              :snapshot-schema-version 3
              :cell-shadow-mode :active-cutover}
     :ledger ledger
     :cells {}
     :cell-nullifiers {}
     :rev-by-origin {}
     :cell-shadow sh
     :genesis-custody-supply (long (or genesis-supply tot))
     :total-minted 0
     :total-burned 0
     :sunset-custody-burned 0
     :root-unallocated 0
     :diagnostics {}}))

(defn- htlc-hashlock-for
  [idx]
  (let [pre-bytes (fressian/encode-canonical [:preimage idx])]
    (basalt/bytes->hex (crypto/sha256 pre-bytes))))

(defspec ^{:doc "N1/N7: Single resolver agrees across cell-shadow and treasury, and derives :active-cutover from consensus Schema v3 or non-empty Cell tables when :cell-shadow-mode is omitted."}
  prop-n1-n7-single-resolver-and-consensus-derivation
  40
  (prop/for-all [amt (gen/choose 1 100000)
                 bal (gen/choose 0 100000)
                 trigger (gen/elements [:schema-v3 :cells :rev-by-origin :cell-nullifiers])]
                (let [base-st (make-cutover-state {:balances {pk-alice bal}})
                      lr (cell/direct-lock-cell
                          base-st {:origin-kind :escrow :origin-id "e-1" :owner pk-alice
                                   :amount amt :asset-id :ECHO :epoch 1 :expires-epoch 100})
                      st-with-cell (:state lr)
                      omitted-base (-> st-with-cell
                                       (dissoc :cell-shadow-mode :cell-shadow)
                                       (update :config dissoc :cell-shadow-mode))
                      st-test (case trigger
                                :schema-v3 (-> omitted-base
                                               (assoc :cells {} :rev-by-origin {} :cell-nullifiers {}
                                                      :snapshot-schema-version 3)
                                               (assoc-in [:config :snapshot-schema-version] 3))
                                :cells (-> omitted-base
                                           (assoc :snapshot-schema-version 2 :rev-by-origin {} :cell-nullifiers {})
                                           (assoc-in [:config :snapshot-schema-version] 2))
                                :rev-by-origin (-> omitted-base
                                                   (assoc :snapshot-schema-version 2 :cells {} :cell-nullifiers {})
                                                   (assoc-in [:config :snapshot-schema-version] 2))
                                :cell-nullifiers (-> omitted-base
                                                     (assoc :snapshot-schema-version 2 :cells {} :rev-by-origin {}
                                                            :cell-nullifiers {"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" 5})
                                                     (assoc-in [:config :snapshot-schema-version] 2)))
                      expected-supply (+ bal (if (= trigger :cells) amt 0))]
                  (and (= :active-cutover (account/resolve-cell-mode st-test))
                       (= expected-supply (treasury/total-supply-ech st-test))))))

(deftest test-n1-validator-restart-omitted-vs-conflicting-mode
  (testing "N1: Restarting validator with Schema v3 / non-empty :cells derives :active-cutover when omitted and fails closed on conflicting explicit mode"
    (let [kp (crypto/generate-keypair)
          pk-hex (basalt/bytes->hex (:public kp))
          ident {:node-id :ns1 :pubkey-hex pk-hex :keypair kp}
          st0 (make-cutover-state {:balances {pk-alice 5000}})
          lr (cell/direct-lock-cell
              st0 {:origin-kind :escrow :origin-id "esc-restart-1" :owner pk-alice
                   :amount 2500 :asset-id :ECHO :epoch 2 :expires-epoch 200
                   :meta {:receiver pk-bob}})
          disk-st (-> (:state lr)
                      (assoc-in [:ledger pk-alice :balance] 2500)
                      (dissoc :cell-shadow :cell-shadow-mode)
                      (update :config dissoc :cell-shadow-mode))]
      (testing "omitted flag in direct config derives :active-cutover automatically"
        (let [booted (core-mesh/rebind-restored-state disk-st {:node/id :ns1 :network :devnet} ident)]
          (is (= :active-cutover (:cell-shadow-mode booted)))
          (is (= :active-cutover (get-in booted [:config :cell-shadow-mode])))
          (is (= 1 (count (:cells booted))))
          (is (= 5000 (treasury/total-supply-ech booted)))))

      (testing "omitted BITECHO_CELL_SHADOW_MODE via parse-window1-pqc-cli-flags [] derives :active-cutover automatically"
        (let [cli-cfg (assoc (server-shared/parse-window1-pqc-cli-flags []) :node/id :ns1 :network :devnet)
              booted (core-mesh/rebind-restored-state disk-st cli-cfg ident)]
          (is (= :active-cutover (:cell-shadow-mode booted)))
          (is (= 5000 (treasury/total-supply-ech booted)))))

      (testing "explicit conflicting --cell-shadow-mode=disabled via CLI fails closed with :cell-mode-consensus-mismatch"
        (let [cli-cfg (assoc (server-shared/parse-window1-pqc-cli-flags ["--cell-shadow-mode=disabled"])
                             :node/id :ns1 :network :devnet)
              err-data (try
                         (core-mesh/rebind-restored-state disk-st cli-cfg ident)
                         nil
                         (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                           (ex-data e)))]
          (is (map? err-data))
          (is (= :cell-mode-consensus-mismatch (:error err-data)))
          (is (= :disabled (:requested-mode err-data)))
          (is (= :active-cutover (:required-mode err-data)))
          (is (= :cell-mode-consensus-mismatch (get-in err-data [:diagnose :code])))))

      (testing "explicit conflicting :disabled / :shadow-read-only / :genesis-reserved in direct config fails closed"
        (doseq [bad-mode [:disabled :shadow-read-only :genesis-reserved]]
          (let [err-data (try
                           (core-mesh/rebind-restored-state disk-st {:node/id :ns1 :network :devnet :cell-shadow-mode bad-mode} ident)
                           nil
                           (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                             (ex-data e)))]
            (is (= :cell-mode-consensus-mismatch (:error err-data))
                (str "Expected fail-closed for conflicting mode " bad-mode))
            (is (= bad-mode (:requested-mode err-data)))))))))

(defspec ^{:doc "N2(a): 65th HTLC lock (exceeding per-owner cap 64) fails atomically with original ledger balance preserved, 9-bucket conservation intact, and counted :diagnose."}
  prop-n2-htlc-65th-lock-atomic-failure
  10
  (prop/for-all [unit-amt (gen/choose 10 500)]
                (let [init-bal (* 100 unit-amt)
                      st0 (make-cutover-state {:balances {pk-alice init-bal}})
                      st64 (reduce
                            (fn [s i]
                              (let [r (htlc/apply-consensus-htlc-lock
                                       s {:htlc-id (str "htlc-cap-" i)
                                          :sender pk-alice :receiver pk-bob
                                          :asset-id :ECHO :amount unit-amt
                                          :hashlock (htlc-hashlock-for i)
                                          :timelock-epoch 100 :current-epoch 10
                                          :max-active-per-principal 100})]
                                (if (:ok? r) (:state r) (reduced ::unexpected-fail))))
                            st0
                            (range 64))
                      bal-before (get-in st64 [:ledger pk-alice :balance])
                      res65 (htlc/apply-consensus-htlc-lock
                             st64 {:htlc-id "htlc-cap-64"
                                   :sender pk-alice :receiver pk-bob
                                   :asset-id :ECHO :amount unit-amt
                                   :hashlock (htlc-hashlock-for 64)
                                   :timelock-epoch 100 :current-epoch 10
                                   :max-active-per-principal 100})]
                  (and (map? st64)
                       (= 64 (count (:cells st64)))
                       (= (- init-bal (* 64 unit-amt)) bal-before)
                       (false? (:ok? res65))
                       (= bal-before (get-in (:state res65) [:ledger pk-alice :balance]))
                       (= 64 (count (:cells (:state res65))))
                       (= :cell-lock-failed (:diag-code res65))
                       (some #(= :cell-lock-failed (:code %)) (:effects res65))
                       (:ok? (vault/verify-8-bucket-conservation (:state res65)))))))

(defspec ^{:doc "N2(b): Global active-cell cap fails atomically with original ledger balance preserved and counted :diagnose."}
  prop-n2-global-cap-atomic-failure
  20
  (prop/for-all [cap (gen/choose 2 6)
                 amt (gen/choose 10 200)]
                (let [init-bal (* 20 amt)
                      st0 (make-cutover-state {:balances {pk-alice init-bal pk-bob init-bal}
                                               :max-global cap})
                      st-full (reduce
                               (fn [s i]
                                 (let [owner (if (even? i) pk-alice pk-bob)
                                       r (htlc/apply-consensus-htlc-lock
                                          s {:htlc-id (str "g-htlc-" i)
                                             :sender owner :receiver pk-carol
                                             :asset-id :ECHO :amount amt
                                             :hashlock (htlc-hashlock-for (+ 1000 i))
                                             :timelock-epoch 100 :current-epoch 10})]
                                   (if (:ok? r) (:state r) (reduced ::fail))))
                               st0
                               (range cap))
                      bal-before (get-in st-full [:ledger pk-alice :balance])
                      over (htlc/apply-consensus-htlc-lock
                            st-full {:htlc-id "g-htlc-over"
                                     :sender pk-alice :receiver pk-carol
                                     :asset-id :ECHO :amount amt
                                     :hashlock (htlc-hashlock-for 9999)
                                     :timelock-epoch 100 :current-epoch 10})]
                  (and (map? st-full)
                       (= cap (count (:cells st-full)))
                       (false? (:ok? over))
                       (= bal-before (get-in (:state over) [:ledger pk-alice :balance]))
                       (= :cell-lock-failed (:diag-code over))
                       (:ok? (vault/verify-8-bucket-conservation (:state over)))))))

(defspec ^{:doc "N2a: In :active-cutover, consuming cells at :settled-cells cap and :nullifiers cap ALWAYS succeeds via FIFO eviction without losing or inflating ECH."}
  prop-n2a-active-cutover-consume-never-blocked-by-caps
  25
  (prop/for-all [cap (gen/choose 1 5)
                 extra (gen/choose 1 6)
                 amt (gen/choose 1 1000)]
                (let [total-ops (+ cap extra)
                      init-bal (* total-ops amt)
                      st0 (make-cutover-state {:balances {pk-alice init-bal}
                                               :max-sc cap :max-nf cap})
                      {:keys [st ok-all? saw-sc-evict? saw-nf-evict?]}
                      (reduce
                       (fn [{:keys [st ok-all? saw-sc-evict? saw-nf-evict?]} i]
                         (let [ep (+ 10 i)
                               oid (str "esc-n2a-" i)
                               s-deb (update-in st [:ledger pk-alice :balance] - amt)
                               lr (cell/direct-lock-cell
                                   s-deb {:origin-kind :escrow :origin-id oid :owner pk-alice
                                          :amount amt :asset-id :ECHO :epoch ep :expires-epoch (+ ep 50)})
                               cr (when (:ok? lr)
                                    (cell/direct-consume-cell
                                     (:state lr) {:origin-kind :escrow :origin-id oid :spend-kind :release :epoch ep}))
                               st' (when (:ok? cr)
                                     (update-in (:state cr) [:ledger pk-bob :balance] (fnil + 0) amt))
                               fx (or (:effects cr) [])]
                           {:st (or st' st)
                            :ok-all? (and ok-all? (true? (:ok? lr)) (true? (:ok? cr)))
                            :saw-sc-evict? (or saw-sc-evict? (boolean (some #(= :cell-settled-history-evicted (:code %)) fx)))
                            :saw-nf-evict? (or saw-nf-evict? (boolean (some #(= :cell-nullifier-evicted (:code %)) fx)))}))
                       {:st st0 :ok-all? true :saw-sc-evict? false :saw-nf-evict? false}
                       (range total-ops))]
                  (and ok-all?
                       saw-sc-evict?
                       saw-nf-evict?
                       (= 0 (count (:cells st)))
                       (<= (count (get-in st [:cell-shadow :settled-cells])) cap)
                       (<= (count (:cell-nullifiers st)) cap)
                       (= init-bal (treasury/total-supply-ech st))
                       (:ok? (vault/verify-8-bucket-conservation st))))))

(deftest test-n2-atomic-rollup-and-circle-and-sunset-paths
  (testing "N2: apply-lock-rollup-escrow preserves pre-debit ledger + counted :cell-lock-failed on global cap"
    (let [st0 (make-cutover-state {:balances {pk-alice 5000} :max-global 0})
          res (sm/handle-event st0 {:type :lock-rollup-escrow
                                    :dac-id "dac-cap-0"
                                    :payer pk-alice
                                    :operator pk-bob
                                    :subnet-id "sub-1"
                                    :genesis-cid gen-cid-64
                                    :asset-id :ECHO
                                    :cap 1000
                                    :expiry-epoch 100})]
      (is (= 5000 (get-in (:state res) [:ledger pk-alice :balance]))
          "Pre-debit ledger balance MUST be preserved when Cell lock fails")
      (is (= 1 (get-in (:state res) [:diagnostics :cell-lock-failed])))
      (is (some #(= :cell-lock-failed (:reason %)) (:commands res)))
      (is (:ok? (vault/verify-8-bucket-conservation (:state res))))))

  (testing "N2: circle/dissolve-circle fails atomically when parent vault Cell credit fails (no silent dissolution)"
    (let [kp (crypto/generate-keypair)
          spki-hex (circle/normalize-spki-pubkey (:public kp))
          c-path "root/child-atomic"
          desc {:entity-kind :circle
                :path c-path
                :parent-path "root"
                :vault-id "v-child"
                :status :active}
          st0 (assoc (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 3000})
                     :entity-descriptors {c-path desc})
          st1 (:state (cell/direct-lock-cell
                       st0 {:origin-kind :vault :origin-id "v-child" :owner spki-hex
                            :amount 1000 :asset-id :ECHO :epoch 1}))
          st2 (-> (:state (cell/direct-lock-cell
                           st1 {:origin-kind :vault :origin-id "v-parent" :owner spki-hex
                                :amount 1000 :asset-id :ECHO :epoch 1}))
                  (assoc-in [:cell-shadow :max-active-cells-global] 0))
          proposal-cid "1111111111111111111111111111111111111111111111111111111111111111"
          ballot (circle/sign-consent-ballot (:private kp) spki-hex proposal-cid :consent)
          consent-round {:proposal-cid proposal-cid
                         :lead-link-pubkey spki-hex
                         :eligible-voters [spki-hex]
                         :ballots {spki-hex ballot}
                         :quorum-size 1}
          d-res (circle/dissolve-circle st2 {:circle-path c-path
                                             :parent-vault-id "v-parent"
                                             :consent-round consent-round}
                                        {})]
      (is (false? (:ok? d-res)))
      (is (= :active (get-in (:state d-res) [:entity-descriptors c-path :status]))
          "Circle descriptor MUST NOT be marked :dissolved when Cell credit fails")
      (is (some? (cell/cell-by-origin (:state d-res) :vault "v-child"))
          "Child vault Cell MUST still exist when dissolve fails atomically")
      (is (some #(= :cell-credit-failed (:code %)) (:effects d-res)))))

  (testing "N2: direct-sunset-bootstrap-cells returns structured result map with effects"
    (let [st0 (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 1500})
          lr (cell/direct-lock-cell
              st0 {:origin-kind :vault :origin-id "v-boot" :owner pk-alice
                   :amount 500 :asset-id :ECHO :custody-bucket :bootstrap :epoch 1})
          st1 (:state lr)
          sr (cell/direct-sunset-bootstrap-cells st1 30000)]
      (is (map? sr))
      (is (true? (:ok? sr)))
      (is (= 500 (:burned sr)))
      (is (nil? (cell/cell-by-origin (:state sr) :vault "v-boot"))))))

(defspec ^{:doc "N3: 9-bucket conservation includes :htlc ECHO Cells and matches treasury/total-supply-ech."}
  prop-n3-9-bucket-conservation-matches-total-supply
  40
  (prop/for-all [liquid (gen/choose 100 5000)
                 esc-amt (gen/choose 1 1000)
                 bty-amt (gen/choose 1 1000)
                 vlt-amt (gen/choose 1 1000)
                 rol-amt (gen/choose 1 1000)
                 htlc-amt (gen/choose 1 1000)
                 burned (gen/choose 0 500)]
                (let [total (+ liquid esc-amt bty-amt vlt-amt rol-amt htlc-amt burned)
                      st0 (-> (make-cutover-state {:balances {pk-alice liquid}
                                                   :genesis-supply total})
                              (assoc :total-burned burned))
                      st1 (:state (cell/direct-lock-cell
                                   st0 {:origin-kind :escrow :origin-id "e1" :owner pk-alice :amount esc-amt :asset-id :ECHO :epoch 1}))
                      st2 (:state (cell/direct-lock-cell
                                   st1 {:origin-kind :bounty-escrow :origin-id "b1" :owner pk-alice :amount bty-amt :asset-id :ECHO :epoch 1}))
                      st3 (:state (cell/direct-lock-cell
                                   st2 {:origin-kind :vault :origin-id "v1" :owner pk-alice :amount vlt-amt :asset-id :ECHO :epoch 1}))
                      st4 (:state (cell/direct-lock-cell
                                   st3 {:origin-kind :voucher-channel :origin-id "r1" :owner pk-alice :amount rol-amt :asset-id :ECHO :epoch 1}))
                      st5 (:state (cell/direct-lock-cell
                                   st4 {:origin-kind :htlc :origin-id "h1" :owner pk-alice :amount htlc-amt :asset-id :ECHO :epoch 1}))
                      cons-res (vault/verify-8-bucket-conservation st5)]
                  (and (true? (:ok? cons-res))
                       (= htlc-amt (get-in cons-res [:buckets :htlcs]))
                       (= (:live-supply cons-res) (treasury/total-supply-ech st5))
                       (= (- total burned) (:live-supply cons-res))))))

(deftest test-n3-continuous-conservation-audit-on-checkpoint
  (testing "N3: Checkpoint apply in :active-cutover emits counted :cell-conservation-mismatch when supply is perturbed"
    (let [st0 (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 1000})
          ;; Perturb supply by inflating ledger without minting
          bad-st (assoc-in st0 [:ledger pk-alice :balance] 1500)
          res (sm/check-cell-conservation bad-st)]
      (is (false? (:ok? res)))
      (is (= 1 (get-in (:state res) [:diagnostics :cell-conservation-mismatch])))
      (is (some #(= :cell-conservation-mismatch (:reason %)) (:commands res))))
    (let [st0 (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 1000})
          res (sm/check-cell-conservation st0)]
      (is (true? (:ok? res)))
      (is (nil? (get-in (:state res) [:diagnostics :cell-conservation-mismatch]))))))

#?(:clj
   (deftest test-n3a-bip059-doc-status-truthful
     (testing "N3a: docs/bips/BIP-059.md status line reflects Gen-2 :active-cutover, Safety Gate 0, and retroactive Circle consent"
       (let [doc (slurp "docs/bips/BIP-059.md")
             status-line (first (filter #(str/starts-with? % "- **Status:**") (str/split-lines doc)))]
         (is (string? status-line))
         (is (str/includes? status-line ":active-cutover"))
         (is (str/includes? status-line "Safety Gate 0"))
         (is (str/includes? (str/lower-case status-line) "retroactive"))))))

(defspec ^{:doc "BIP-072A R2a/R2b/R2c: Unset-mode legacy maps never silently zero locked funds; active-cutover boot guards run unconditionally; <=0 amount Cell locks are rejected."}
  prop-r2-legacy-ledger-boot-guards-and-pos-cell-locks 30
  (let [kp (crypto/generate-keypair (crypto/sha256 (fressian/utf8->bytes "r2b-v1")))
        ident {:node-id :n1 :pubkey-hex (basalt/bytes->hex (:public kp)) :keypair kp}
        err-of (fn [f] (try (f) nil (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e (:error (ex-data e)))))]
    (prop/for-all [amt (gen/choose 1 5000)
                   nonpos (gen/one-of [(gen/return 0) (gen/choose -500 0)])
                   ok (gen/elements [:escrow :vault :bounty-escrow :htlc :voucher-channel])
                   bad-cid (gen/elements ["" "not-hex" (apply str (repeat 63 "a"))])]
                  (let [le {:escrow-id "e1" :payer "a" :receiver "b" :amount amt :status :locked}
                        lv {:vault-id "v1" :owner "a" :balance amt :status :active}
                        lb {:bounty-id "b1" :owner "c" :gross-amount amt :status :locked}
                        lh {:htlc-id "h1" :sender "d" :receiver "e" :asset-id :ECHO :amount amt :status :locked}
                        leg {:epoch 5 :ledger {"a" {:balance amt :seq 0 :deps []}}
                             :escrows {"e1" le} :vaults {"v1" lv} :bounty-escrows {"b1" lb}
                             :durable {:bridge/htlc {:htlcs {"h1" lh}}}}
                        bk (account/sum-vault-buckets leg)
                        lr (cell/direct-lock-cell (make-cutover-state {})
                                                  {:origin-kind ok :origin-id "z1" :owner "a" :amount nonpos
                                                   :asset-id :ECHO :puzzle-cid w2a-puzzle-hash :epoch 1})]
                    (and (= :disabled (account/resolve-cell-mode leg))
                         (= amt (:escrows bk) (:vaults bk) (:bounties bk) (:htlcs bk))
                         (= (* 5 amt) (treasury/total-supply-ech leg))
                         (= le (cell/get-escrow leg "e1")) (= lv (cell/get-vault leg "v1"))
                         (= lb (cell/get-bounty leg "b1")) (= lh (cell/get-htlc leg "h1"))
                         (= {"e1" le} (cell/all-escrows leg)) (= {"v1" lv} (cell/all-vaults leg)) (= {"h1" lh} (cell/all-htlcs leg))
                         (= :active-cutover-requires-schema-v2
                            (err-of #(core-mesh/build-initial-node-state {:node/id :n1 :network :devnet :protocol {:snapshot-schema-version 1 :network-genesis-cid sample-genesis}} ident)))
                         (= :active-cutover-requires-genesis-cid
                            (err-of #(core-mesh/build-initial-node-state {:node/id :n1 :network :devnet :protocol {:snapshot-schema-version 2 :network-genesis-cid bad-cid}} ident)))
                         (false? (:ok? lr)) (= :cell-invalid-amount (:error lr))
                         (boolean (some #(= :fx/diagnose (:fx/type %)) (:effects lr))))))))
