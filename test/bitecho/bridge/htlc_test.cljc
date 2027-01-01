(ns bitecho.bridge.htlc-test
  "Canonical cross-domain Bridge FX & HTLC test suite (graduated from BIP-051 Waves 1 & 2):
   - Overflow-free FX conversion differential oracle (JVM BigInteger / CLJS), fee split conservation.
   - HTLC lock/claim/refund timelock boundaries, duplicate hashlock, active cap, pruning & conservation model.
   - Domain-bound signed quotes, atomic `:bridge/swap` kernel conservation, two-domain HTLC trace,
     anti-spoof `:bridge/config`, zero-secret persistence, and single-reducer generation fencing."
  (:require [bitecho.basalt.core :as basalt]            [bitecho.bech32m :as bech32m]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser-shell]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Shared Fixtures & Helpers
;; =============================================================================

(defn- sample-pid [hex-digit]
  (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 hex-digit)))))

(def ^:private p-alice (sample-pid "1"))
(def ^:private p-bob (sample-pid "2"))
(def ^:private p-treasury (sample-pid "3"))
(def ^:private genesis-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private token-asset ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" :TOKEN])
(def ^:private subnet-b-asset ["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" :BTOK])
(def ^:private net-uri "bitecho://testnet")
(def ^:private sub-id "bitecho.org/bridge-test")
(def ^:private operator-pk "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111")
(def ^:private treasury-pk "302a300506032b65700321002222222222222222222222222222222222222222222222222222222222222222")
(def ^:private default-split {:burn-bps 2500 :operator-bps 5000 :subnet-bps 2500 :treasury-principal p-treasury})

(defn- make-preimage-32 [seed-str]
  (crypto/sha256 (fressian/utf8->bytes seed-str)))

(defn- make-kp []
  (let [kp (crypto/generate-keypair)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- make-signed-quote [kp overrides]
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
        sig (basalt/bytes->hex (crypto/sign-canonical (:private kp) (kernel/quote-signing-tuple base)))]
    (assoc base :signature sig)))

(defn- total-fx-supply [ledger asset-id]
  (+ (reduce-kv (fn [acc [_ a] v] (if (= a asset-id) (+ acc v) acc)) 0 (:balances ledger))
     (reduce-kv (fn [acc [_ a] v] (if (= a asset-id) (+ acc v) acc)) 0 (:escrow ledger))
     (long (get-in ledger [:burned asset-id] 0))))

(defn- total-htlc-supply [ledger asset-id]
  (+ (reduce-kv (fn [acc [_ a] v] (if (= a asset-id) (+ acc v) acc)) 0 (:balances ledger))
     (reduce-kv (fn [acc _ e] (if (and (= :locked (:status e)) (= asset-id (:asset-id e))) (+ acc (:amount e)) acc)) 0 (:contracts ledger))))

;; =============================================================================
;; 1. Generative Invariants (3 defspecs)
;; =============================================================================

(defspec ^{:doc "Differential FX conversion property (BigInteger oracle on JVM; safe-int bounds on CLJS)."}
  prop-bridge-fx-convert-amount-oracle #?(:clj 2000 :cljs 100)
  (prop/for-all
   [in-amt (gen/one-of [(gen/choose 1 1000000) (gen/choose 1000000000000 receipt/max-safe-integer)])
    rate-num (gen/one-of [(gen/choose 1 10000) (gen/choose 1 kernel/max-rate-component)])
    rate-den (gen/one-of [(gen/choose 1 10000) (gen/choose 1 kernel/max-rate-component)])]
   (let [res (kernel/convert-amount in-amt rate-num rate-den)]
     #?(:clj
        (let [exact (.divide (.multiply (biginteger in-amt) (biginteger rate-num)) (biginteger rate-den))
              max-bi (biginteger receipt/max-safe-integer)]
          (cond
            (> (.compareTo exact max-bi) 0) (and (false? (:ok? res)) (= :fx-amount-exceeds-safe-int (:error res)))
            (zero? (.signum exact)) (and (false? (:ok? res)) (= :fx-zero-output-rejected (:error res)))
            :else (and (true? (:ok? res)) (= (.longValueExact exact) (:out-amt res)))))
        :cljs
        (if (:ok? res)
          (and (integer? (:out-amt res)) (>= (:out-amt res) 1) (<= (:out-amt res) receipt/max-safe-integer))
          (contains? #{:fx-amount-exceeds-safe-int :fx-zero-output-rejected} (:error res)))))))

(defspec ^{:doc "HTLC command-sequence model proves exact asset conservation across lock/claim/refund/faults."}
  prop-htlc-command-sequence-conservation 60
  (prop/for-all
   [cmds (gen/vector (gen/elements [:lock :claim-ok :claim-bad :refund-early :refund-ok :replay]) 5 35)]
   (let [init-supply 10000
         l0 (htlc/init-htlc-ledger {[p-alice :ECHO] init-supply [p-bob :ECHO] 0})
         {:keys [ledger]}
         (reduce (fn [{:keys [ledger next-id]} cmd]
                   (let [hid (str "h-" next-id)
                         pre (make-preimage-32 hid)
                         hlock (str/lower-case (crypto/sha256-hex pre))
                         active-id (first (keep (fn [[id h]] (when (= :locked (:status h)) id)) (:contracts ledger)))
                         settled-id (first (keep (fn [[id h]] (when (not= :locked (:status h)) id)) (:contracts ledger)))
                         res (case cmd
                               :lock (htlc/lock-htlc ledger {:htlc-id hid :sender p-alice :receiver p-bob :asset-id :ECHO :amount 100 :hashlock hlock :timelock-epoch 50 :current-epoch 10})
                               :claim-ok (if active-id (htlc/claim-htlc ledger {:htlc-id active-id :caller p-bob :preimage (make-preimage-32 active-id) :current-epoch 40}) {:ok? false})
                               :claim-bad (if active-id (htlc/claim-htlc ledger {:htlc-id active-id :caller p-bob :preimage (make-preimage-32 "wrong") :current-epoch 40}) {:ok? false})
                               :refund-early (if active-id (htlc/refund-htlc ledger {:htlc-id active-id :current-epoch 49}) {:ok? false})
                               :refund-ok (if active-id (htlc/refund-htlc ledger {:htlc-id active-id :current-epoch 50}) {:ok? false})
                               :replay (if settled-id (htlc/claim-htlc ledger {:htlc-id settled-id :caller p-bob :preimage (make-preimage-32 settled-id) :current-epoch 40}) {:ok? false}))]
                     {:ledger (if (:ok? res) (:ledger res) ledger)
                      :next-id (if (= :lock cmd) (inc next-id) next-id)}))
                 {:ledger l0 :next-id 1}
                 cmds)]
     (= init-supply (total-htlc-supply ledger :ECHO)))))

(defspec ^{:doc "Atomic :bridge/swap via kernel/step-one requires maker escrow, conserves both assets, and blocks quote replay."}
  prop-atomic-bridge-swap-kernel-conservation 40
  (prop/for-all
   [in-amt (gen/choose 100 5000)
    rate-num (gen/choose 1 20)
    rate-den (gen/choose 1 20)
    fee-bps (gen/choose 0 500)]
   (let [conv (kernel/convert-amount in-amt rate-num rate-den)]
     (if-not (:ok? conv)
       true
       (let [maker-kp (make-kp)
             taker-kp (make-kp)
             maker (:pub-hex maker-kp)
             taker (:pub-hex taker-kp)
             out-gross (:out-amt conv)
             q (make-signed-quote maker-kp {:quote-id (str "q-" in-amt "-" rate-num "-" rate-den "-" fee-bps)
                                            :rate-num rate-num :rate-den rate-den :min-amt 1 :max-amt 10000
                                            :expiry-epoch 200 :fee-bps fee-bps})
             init-echo 20000
             init-tok (+ out-gross 5000)
             k0 (kernel/init-kernel-state {:bridge/fx (kernel/init-fx-ledger {:balances {[taker :ECHO] init-echo [maker token-asset] init-tok}})})
             swap-ev {:op :bridge/swap :genesis-cid genesis-cid :quote q :taker taker :in-amt in-amt :min-out-amt 1
                      :network-uri net-uri :subnet-id sub-id :current-epoch 100 :operator operator-pk :subnet-treasury treasury-pk}
             [k-no-esc fx-no-esc] (kernel/step-one k0 swap-ev)
             [k1 _] (kernel/step-one k0 {:op :bridge/escrow-lock :genesis-cid genesis-cid :maker maker :asset-id token-asset :amount out-gross})
             [k2 fx2] (kernel/step-one k1 swap-ev)
             [k3 fx3] (kernel/step-one k2 (assoc swap-ev :current-epoch 101))
             fx-ledger (get-in k2 [:durable :bridge/fx])]
         (and (= :fx-escrow-insufficient (:code (first fx-no-esc)))
              (= init-echo (total-fx-supply (get-in k-no-esc [:durable :bridge/fx]) :ECHO))
              (= :fx/emit (:fx/type (first fx2)))
              (= init-echo (total-fx-supply fx-ledger :ECHO))
              (= init-tok (total-fx-supply fx-ledger token-asset))
              (= in-amt (get-in fx-ledger [:balances [maker :ECHO]]))
              (= :fx-quote-already-consumed (:code (first fx3)))
              (= 1 (get-in k3 [:diagnostics :dropped]))))))))

;; =============================================================================
;; 2. FX Math, Quotes, HTLC Boundaries & Persistence / Generation Fence
;; =============================================================================

(deftest bridge-fx-quotes-htlc-boundaries-and-generation-fence-test
  (testing "FX edge regressions (2^50, 2^28, dust, safe-int), fee split & domain-bound signed quotes"
    (is (and (= :fx-rate-out-of-range (:error (kernel/convert-amount 1000 268435456 1)))
             (= :fx-amount-exceeds-safe-int (:error (kernel/convert-amount 1125899906842624 16 1)))
             (= (* 1125899906842624 7) (:out-amt (kernel/convert-amount 1125899906842624 7 1)))
             (= :fx-zero-output-rejected (:error (kernel/convert-amount 1 1 67108864)))
             (= receipt/max-safe-integer (:out-amt (kernel/convert-amount receipt/max-safe-integer 1 1)))
             (= :fx-amount-exceeds-safe-int (:error (kernel/convert-amount (inc receipt/max-safe-integer) 1 1)))))
    (let [r-fee (kernel/compute-fee-split 100000 500 default-split :ECHO)
          maker (make-kp)
          q (make-signed-quote maker {:quote-id "q-1" :network-uri "devnet.bitecho.org" :subnet-id "bitecho.org/dev" :expiry-epoch 200 :fee-bps 50 :min-amt 100})
          ctx {:network-uri "devnet.bitecho.org" :subnet-id "bitecho.org/dev" :current-epoch 150 :generation 1}]
      (is (and (= [true 5000 95000 5000] [(:ok? r-fee) (:fee-amt r-fee) (:net-amt r-fee) (+ (:burned r-fee) (:operator-credit r-fee) (:subnet-credit r-fee))])
               (= :fx-invalid-fee-bps (:error (kernel/compute-fee-split 100000 1500 default-split :ECHO)))
               (= 1500 (:out-gross (kernel/evaluate-quote q {:in-amt 1000 :min-out-amt 1400} ctx)))
               (= :fx-quote-domain-mismatch (:error (kernel/evaluate-quote q {:in-amt 1000 :min-out-amt 1400} (assoc ctx :subnet-id "bitecho.org/other"))))
               (= :fx-quote-expired (:error (kernel/evaluate-quote q {:in-amt 1000 :min-out-amt 1400} (assoc ctx :current-epoch 201))))
               (= :fx-slippage-exceeded (:error (kernel/evaluate-quote q {:in-amt 1000 :min-out-amt 1501} ctx)))
               (= :fx-same-asset-rejected (:error (kernel/evaluate-quote (assoc q :asset-out :ECHO) {:in-amt 1000 :min-out-amt 1} ctx)))))
      (is (= :fx-amount-out-of-bounds (:error (kernel/evaluate-quote q {:in-amt 50 :min-out-amt 1} ctx))))))

  (testing "HTLC timelocks, exclusive claim/refund boundary, duplicate hashlock, zero-secret persistence & generation fence"
    (is (and (true? (:ok? (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 110 :timelock-in 126})))
             (= :htlc-unsafe-timelock-delta (:error (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 110 :timelock-in 125})))
             (= :htlc-timelock-expired (:error (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 100 :timelock-in 120})))
             (= :htlc-timelock-horizon-exceeded (:error (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 110 :timelock-in (+ 100 htlc/max-timelock-horizon-epochs 1)})))))
    (let [pre (make-preimage-32 "secret-1")
          hlock (str/lower-case (crypto/sha256-hex pre))
          l0 (htlc/init-htlc-ledger {[p-alice :ECHO] 1000 [p-bob :ECHO] 0})
          l1 (:ledger (htlc/lock-htlc l0 {:htlc-id "h1" :sender p-alice :receiver p-bob :asset-id :ECHO :amount 300 :hashlock hlock :timelock-epoch 50 :current-epoch 10}))
          r-claim-ok (htlc/claim-htlc l1 {:htlc-id "h1" :caller p-bob :preimage pre :current-epoch 49})
          r-ref-ok (htlc/refund-htlc l1 {:htlc-id "h1" :current-epoch 50})
          c0 (htlc/init-bridge-conn)
          [c1 _] (htlc/transition c0 {:type :register-swap :swap-id "sw-1" :generation 1})
          [c2 _] (htlc/transition c1 {:type :bump-generation :authorized? true})
          [c3 fx-stale] (htlc/transition c2 {:type :swap-callback :swap-id "sw-1" :generation 1})
          [c4 fx-future] (htlc/transition c3 {:type :swap-callback :swap-id "sw-1" :generation 99})]
      (is (and (= :htlc-duplicate-hashlock (:error (htlc/lock-htlc l1 {:htlc-id "h2" :sender p-alice :receiver p-bob :asset-id :ECHO :amount 100 :hashlock hlock :timelock-epoch 60 :current-epoch 10})))
               (= :htlc-timelock-active (:error (htlc/refund-htlc l1 {:htlc-id "h1" :current-epoch 49})))
               (= :htlc-timelock-expired (:error (htlc/claim-htlc l1 {:htlc-id "h1" :caller p-bob :preimage pre :current-epoch 50})))
               (= 300 (get-in (:ledger r-claim-ok) [:balances [p-bob :ECHO]]))
               (= :htlc-already-settled (:error (htlc/claim-htlc (:ledger r-claim-ok) {:htlc-id "h1" :caller p-bob :preimage pre :current-epoch 49})))
               (= 1000 (get-in (:ledger r-ref-ok) [:balances [p-alice :ECHO]]))
               (contains? kernel/forbidden-persistence-keys :bridge-preimages)
               (false? (browser-shell/allowed-persistence-key? :bridge-preimages))
               (false? (browser-shell/allowed-persistence-key? "bridge-preimages"))
               (= 2 (:generation c2))
               (= :stale-generation-ignored (:code (first fx-stale)))
               (= 1 (get-in c3 [:diagnostics :dropped]))
               (= :stale-generation-ignored (:code (first fx-future)))))
      (is (= 2 (get-in c4 [:diagnostics :dropped]))))))

;; =============================================================================
;; 3. Two-Domain Cross-Ledger HTLC Trace, Verb Registry & Wave 2 Hardening
;; =============================================================================

(deftest two-domain-htlc-trace-and-bridge-hardening-test
  (testing "schema/verb-registry registers all 6 :bridge/* verbs & two-domain cross-ledger HTLC settlement trace"
    (doseq [op [:bridge/escrow-lock :bridge/escrow-unlock :bridge/swap :bridge/htlc-lock :bridge/htlc-claim :bridge/htlc-refund]]
      (is (contains? schema/verb-registry op)))
    (let [alice (:pub-hex (make-kp))
          bob (:pub-hex (make-kp))
          preimage (fressian/utf8->bytes "s-bip051-r2x-secret-preimage-32b")
          hashlock (str/lower-case (crypto/sha256-hex preimage))
          k-a0 (kernel/init-kernel-state {:bridge/htlc (htlc/init-htlc-ledger {[alice :ECHO] 5000})})
          k-b0 (kernel/init-kernel-state {:bridge/htlc (htlc/init-htlc-ledger {[bob subnet-b-asset] 8000})})
          [k-a1 fx-a1] (kernel/step-one k-a0 {:op :bridge/htlc-lock :genesis-cid genesis-cid :htlc-id "domA-1" :sender alice :receiver bob :asset-id :ECHO :amount 1000 :hashlock hashlock :timelock-epoch 140 :current-epoch 100 :pair-role :initiator})
          [k-b1 fx-b1] (kernel/step-one k-b0 {:op :bridge/htlc-lock :genesis-cid genesis-cid :htlc-id "domB-1" :sender bob :receiver alice :asset-id subnet-b-asset :amount 1500 :hashlock hashlock :timelock-epoch 120 :current-epoch 102 :pair-role :responder})
          [k-b2 fx-b2] (kernel/step-one k-b1 {:op :bridge/htlc-claim :genesis-cid genesis-cid :htlc-id "domB-1" :caller alice :preimage preimage :current-epoch 115})
          [k-a2 fx-a2] (kernel/step-one k-a1 {:op :bridge/htlc-claim :genesis-cid genesis-cid :htlc-id "domA-1" :caller bob :preimage preimage :current-epoch 125})
          [k-a3 fx-a3] (kernel/step-one k-a2 {:op :bridge/htlc-refund :genesis-cid genesis-cid :htlc-id "domA-1" :current-epoch 150})
          [k-sec fx-sec] (kernel/step-one k-a3 {:op :persist/save :genesis-cid genesis-cid :payload {:bridge-preimages {"domA-1" preimage}}})]
      (is (and (= [:fx/emit :fx/emit :fx/emit :fx/emit] (mapv #(:fx/type (first %)) [fx-a1 fx-b1 fx-b2 fx-a2]))
               (= [:fx/diagnose :htlc-already-settled 1] [(:fx/type (first fx-a3)) (:code (first fx-a3)) (get-in k-a3 [:diagnostics :dropped])])
               (= [4000 1000 5000] [(get-in k-a2 [:durable :bridge/htlc :balances [alice :ECHO]]) (get-in k-a2 [:durable :bridge/htlc :balances [bob :ECHO]]) (total-htlc-supply (get-in k-a2 [:durable :bridge/htlc]) :ECHO)])
               (= [6500 1500 8000] [(get-in k-b2 [:durable :bridge/htlc :balances [bob subnet-b-asset]]) (get-in k-b2 [:durable :bridge/htlc :balances [alice subnet-b-asset]]) (total-htlc-supply (get-in k-b2 [:durable :bridge/htlc]) subnet-b-asset)])
               (empty? (schema/find-forbidden-persist-keys (:durable k-a2)))
               (empty? (schema/find-forbidden-persist-keys (:durable k-b2)))))
      (is (= [:secret-persist-rejected 2] [(:code (first fx-sec)) (get-in k-sec [:diagnostics :dropped])]))))

  (testing "Hardening: malformed quote/min-out/TTL, overflow, active caps, case-normalization, pruning & anti-spoof :bridge/config"
    (let [maker-kp (make-kp)
          taker-kp (make-kp)
          maker (:pub-hex maker-kp)
          maker-upper (str/upper-case maker)
          taker (:pub-hex taker-kp)
          q-valid (make-signed-quote maker-kp {:quote-id "q-slip"})
          ctx {:network-uri net-uri :subnet-id sub-id :current-epoch 100}
          pre1 (fressian/utf8->bytes "11111111111111111111111111111111")
          h1 (str/lower-case (crypto/sha256-hex pre1))
          pre2 (fressian/utf8->bytes "22222222222222222222222222222222")
          h2 (str/lower-case (crypto/sha256-hex pre2))
          l-ovf (htlc/init-htlc-ledger {[maker :ECHO] 1000 [taker :ECHO] (- receipt/max-safe-integer 5)})
          ok-ovf (htlc/lock-htlc l-ovf {:htlc-id "h-ovf" :sender maker :receiver taker :asset-id :ECHO :amount 10 :hashlock h1 :timelock-epoch 20 :current-epoch 10})
          l-cap (htlc/init-htlc-ledger {[maker-upper :ECHO] 10000})
          lk1 (htlc/lock-htlc l-cap {:htlc-id "h-1" :sender maker :receiver taker :asset-id :ECHO :amount 10 :hashlock h1 :timelock-epoch 120 :current-epoch 100 :max-active-per-principal 1})
          cl1 (htlc/claim-htlc (:ledger lk1) {:htlc-id "h-1" :caller taker :preimage pre1 :current-epoch 110})
          c0 (htlc/init-bridge-conn {:generation 1 :max-in-flight 1})
          [c1 fx1] (htlc/transition c0 {:type :bump-generation})
          [c2 _] (htlc/transition c1 {:type :register-swap :swap-id "s1" :generation 1})
          [c3 fx3] (htlc/transition c2 {:type :register-swap :swap-id "s1" :generation 1})
          [c4 fx4] (htlc/transition c3 {:type :register-swap :swap-id "s2" :generation 1})
          [c5 fx5] (htlc/transition c4 {:type :bump-generation :authorized? true})
          q-alias (make-signed-quote maker-kp {:quote-id "q-alias-ovf" :rate-num 1 :rate-den 1 :min-amt 10 :max-amt 1000 :expiry-epoch 150 :fee-bps 1000})
          r-prune (kernel/execute-atomic-swap (kernel/init-fx-ledger {:balances {[taker :ECHO] 500} :escrow {[maker token-asset] 1000}})
                                              (make-signed-quote maker-kp {:quote-id "q-prune-1" :expiry-epoch 120})
                                              {:taker taker :in-amt 100 :min-out-amt 1} ctx)
          k-cfg (kernel/init-kernel-state {:bridge/config {:current-epoch 200 :network-uri net-uri :subnet-id sub-id :require-authenticated-principal? true}
                                           :bridge/fx (kernel/init-fx-ledger {:balances {[taker :ECHO] 500} :escrow {[maker token-asset] 1000}})})
          q-exp (make-signed-quote maker-kp {:quote-id "q-spoof-ep" :expiry-epoch 150})]
      (is (and (and (= :fx-rate-out-of-range (:error (kernel/evaluate-quote (assoc q-valid :rate-num nil) {:in-amt 20 :min-out-amt 1} ctx)))
                    (= :fx-invalid-min-out-amt (:error (kernel/evaluate-quote q-valid {:in-amt 20 :min-out-amt nil} ctx)))
                    (= :fx-invalid-min-out-amt (:error (kernel/evaluate-quote q-valid {:in-amt 20 :min-out-amt -5} ctx)))
                    (= :fx-invalid-min-out-amt (:error (kernel/evaluate-quote q-valid {:in-amt 20 :min-out-amt "bad"} ctx)))
                    (= :fx-quote-domain-mismatch (:error (kernel/evaluate-quote (assoc q-valid :network-uri nil :subnet-id nil) {:in-amt 20 :min-out-amt 1} {:network-uri nil :subnet-id nil :current-epoch 100})))
                    (= :fx-quote-ttl-exceeded (:error (kernel/evaluate-quote (make-signed-quote maker-kp {:quote-id "q-ttl" :expiry-epoch 500}) {:in-amt 20 :min-out-amt 1} ctx)))
                    (= :htlc-invalid-timelock (:error (htlc/validate-swap-timelocks {:current-epoch 10 :timelock-in 50 :timelock-out 20 :safety-delta-epochs "bad"})))
                    (= :htlc-invalid-timelock (:error (htlc/lock-htlc l-ovf {:htlc-id "h-neg" :sender maker :receiver taker :asset-id :ECHO :amount 10 :hashlock h1 :timelock-epoch -5 :current-epoch -10})))
                    (= :htlc-balance-overflow (:error (htlc/claim-htlc (:ledger ok-ovf) {:htlc-id "h-ovf" :caller taker :preimage pre1 :current-epoch 15})))
                    (= :htlc-self-swap-rejected (:error (htlc/lock-htlc l-cap {:htlc-id "h-self" :sender maker :receiver maker-upper :asset-id :ECHO :amount 10 :hashlock h2 :timelock-epoch 120 :current-epoch 100})))
                    (= :htlc-active-cap-exceeded (:error (htlc/lock-htlc (:ledger lk1) {:htlc-id "h-2" :sender maker-upper :receiver taker :asset-id :ECHO :amount 10 :hashlock h2 :timelock-epoch 120 :current-epoch 100 :max-active-per-principal 1})))
                    (not (contains? (:contracts (htlc/prune-settled-htlcs (:ledger cl1) {:current-epoch 200 :retain-epochs 10})) "h-1"))
                    (contains? (:used-hashlocks (htlc/prune-settled-htlcs (:ledger cl1) {:current-epoch 130 :retain-epochs 0 :prune-expired-hashlocks? true})) h1)
                    (not (contains? (:used-hashlocks (htlc/prune-settled-htlcs (:ledger cl1) {:current-epoch 136 :retain-epochs 5 :prune-expired-hashlocks? true})) h1)))
               (= [:unauthorized-generation-bump :duplicate-bridge-swap :bridge-in-flight-cap-exceeded 2]
                  [(:code (first fx1)) (:code (first fx3)) (:code (first fx4)) (:generation c5)])
               (and (empty? fx5)
                    (= :fx-balance-overflow (:error (kernel/execute-atomic-swap (kernel/init-fx-ledger {:balances {[taker :ECHO] 1000 [taker token-asset] (- receipt/max-safe-integer 92)} :escrow {[maker token-asset] 1000}}) q-alias {:taker taker :in-amt 100 :min-out-amt 1 :operator taker :subnet-treasury taker} ctx)))
                    (contains? (:consumed-quotes (kernel/prune-consumed-quotes (:ledger r-prune) {:current-epoch 120})) "q-prune-1")
                    (not (contains? (:consumed-quotes (kernel/prune-consumed-quotes (:ledger r-prune) {:current-epoch 121})) "q-prune-1"))
                    (= 300 (get-in (kernel/init-fx-ledger {:balances {[maker :ECHO] 100 [maker-upper :ECHO] 200}}) [:balances [maker :ECHO]]))
                    (= 125 (get-in (kernel/init-fx-ledger {:escrow {[maker token-asset] 50 [maker-upper token-asset] 75}}) [:escrow [maker token-asset]]))
                    (= 300 (get-in (htlc/init-htlc-ledger {[maker :ECHO] 100 [maker-upper :ECHO] 200}) [:balances [maker :ECHO]]))
                    (= :fx-quote-expired (:code (first (second (kernel/step-one k-cfg {:op :bridge/swap :genesis-cid genesis-cid :quote q-exp :taker taker :authenticated-principal taker :in-amt 100 :network-uri net-uri :subnet-id sub-id :current-epoch 100 :max-quote-ttl-epochs 999999}))))))
               (= :bridge-unauthorized-principal (:code (first (second (kernel/step-one k-cfg {:op :bridge/swap :genesis-cid genesis-cid :quote q-exp :taker taker :authenticated-principal maker :in-amt 100 :network-uri net-uri :subnet-id sub-id :current-epoch 100}))))))))))
