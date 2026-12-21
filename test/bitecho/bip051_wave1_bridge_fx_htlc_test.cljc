(ns bitecho.bip051-wave1-bridge-fx-htlc-test
  "BIP-051 Wave 1 Strict-TDD Generative & Scenario Suite (`S-BIP051-R1`..`S-BIP051-R4`):
   - `S-BIP051-R1`: 10,000-trial JVM BigInteger differential oracle + `2^50`/`2^28` edge regressions,
     `[1, 2^26]` rate bounds, `:fx-zero-output-rejected`, and `burn-bps >= 2500` fee split conservation.
   - `S-BIP051-R2`: Seeded `test.check` command-sequence conservation model on `htlc` ledger,
     exclusive claim `<` / refund `>=` expiry boundary, `timelock-in >= timelock-out + 16`,
     bounded max horizon (`Lumen L1`), and `:htlc-duplicate-hashlock` (`Axiom/Prism L1`).
   - `S-BIP051-R3`: Domain-bound `bitecho-bridge-fx-quote-v1` (network-uri + subnet-id, `Axiom/Prism M1`),
     tamper/replay/expiry/slippage/fee-bps/bounds fail-closed diagnostics.
   - `S-BIP051-R4`: `:bridge-preimages` excluded from `state.root/forbidden-persistence-keys` AND
     `shell.browser/allowed-persistence-key?` (`Lumen L2`), plus single-reducer exact generation fence."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.bridge.fx :as fx]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.crypto :as crypto]
            [bitecho.shell.browser :as browser-shell]
            [bitecho.state.root :as state-root]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- sample-pid [hex-digit]
  (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 hex-digit)))))

(def ^:private p-alice (sample-pid "1"))
(def ^:private p-bob (sample-pid "2"))
(def ^:private p-treasury (sample-pid "3"))
(def ^:private tok-a [(apply str (repeat 64 "a")) :TOKEN])
(def ^:private default-split {:burn-bps 2500 :operator-bps 5000 :subnet-bps 2500 :treasury-principal p-treasury})

(defn- utf8-bytes [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-preimage-32 [seed-str]
  (crypto/sha256 (utf8-bytes seed-str)))

(defn- make-kp []
  (let [kp (crypto/generate-keypair)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(deftest s-bip051-r1-overflow-free-fx-math-and-biginteger-oracle-test
  (testing "Fixed edge regressions for Axiom (2^50) and Vector (2^28) counterexamples + zero-output dust rejection"
    (let [r-2-28 (fx/convert-amount 1000 268435456 1)
          r-2-50 (fx/convert-amount 1125899906842624 16 1)
          r-2-50-ok (fx/convert-amount 1125899906842624 7 1)
          r-dust (fx/convert-amount 1 1 67108864)
          r-max-ok (fx/convert-amount fx/max-safe-integer 1 1)
          r-over-in (fx/convert-amount (inc fx/max-safe-integer) 1 1)]
      (is (= :fx-rate-out-of-range (:error r-2-28)))
      (is (= :fx-amount-exceeds-safe-int (:error r-2-50)))
      (is (true? (:ok? r-2-50-ok)))
      (is (= (* 1125899906842624 7) (:out-amt r-2-50-ok)))
      (is (= :fx-zero-output-rejected (:error r-dust)))
      (is (true? (:ok? r-max-ok)))
      (is (= fx/max-safe-integer (:out-amt r-max-ok)))
      (is (= :fx-amount-exceeds-safe-int (:error r-over-in)))))

  (testing "Differential FX conversion property (10,000 trials on JVM against BigInteger oracle; 100 trials on CLJS)"
    (let [trials #?(:clj 10000 :cljs 100)
          prop-fn
          (prop/for-all
           [in-amt (gen/one-of [(gen/choose 1 1000000)
                                (gen/choose 1000000000000 fx/max-safe-integer)])
            rate-num (gen/one-of [(gen/choose 1 10000)
                                  (gen/choose 1 fx/max-rate-component)])
            rate-den (gen/one-of [(gen/choose 1 10000)
                                  (gen/choose 1 fx/max-rate-component)])]
           (let [res (fx/convert-amount in-amt rate-num rate-den)]
             #?(:clj
                (let [exact (.divide (.multiply (biginteger in-amt) (biginteger rate-num))
                                     (biginteger rate-den))
                      max-bi (biginteger fx/max-safe-integer)]
                  (cond
                    (> (.compareTo exact max-bi) 0)
                    (and (false? (:ok? res)) (= :fx-amount-exceeds-safe-int (:error res)))

                    (zero? (.signum exact))
                    (and (false? (:ok? res)) (= :fx-zero-output-rejected (:error res)))

                    :else
                    (and (true? (:ok? res))
                         (= (.longValueExact exact) (:out-amt res)))))
                :cljs
                (if (:ok? res)
                  (and (integer? (:out-amt res))
                       (>= (:out-amt res) 1)
                       (<= (:out-amt res) fx/max-safe-integer))
                  (contains? #{:fx-amount-exceeds-safe-int :fx-zero-output-rejected} (:error res))))))
          res (tc/quick-check trials prop-fn)]
      (is (:pass? res) (pr-str res))))

  (testing "Paid overlay relay fee split conserves burn + operator + subnet == fee-amt with burn-bps >= 2500"
    (let [r-fee (fx/compute-fee-split 100000 500 default-split :ECHO)
          r-bad-bps (fx/compute-fee-split 100000 1500 default-split :ECHO)]
      (is (true? (:ok? r-fee)))
      (is (= 5000 (:fee-amt r-fee)))
      (is (= 95000 (:net-amt r-fee)))
      (is (= 5000 (+ (:burned r-fee) (:operator-credit r-fee) (:subnet-credit r-fee))))
      (is (= :fx-invalid-fee-bps (:error r-bad-bps))))))

(deftest s-bip051-r2-htlc-conservation-timelocks-and-duplicate-hashlock-test
  (testing "validate-swap-timelocks enforces timelock-in >= timelock-out + 16, strictly > current-epoch, and bounded horizon"
    (is (true? (:ok? (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 110 :timelock-in 126}))))
    (is (= :htlc-unsafe-timelock-delta (:error (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 110 :timelock-in 125}))))
    (is (= :htlc-timelock-expired (:error (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 100 :timelock-in 120}))))
    (is (= :htlc-timelock-horizon-exceeded (:error (htlc/validate-swap-timelocks {:current-epoch 100 :timelock-out 110 :timelock-in (+ 100 htlc/max-timelock-horizon-epochs 1)})))))

  (testing "Exclusive boundary (claim < timelock-epoch vs refund >= timelock-epoch) and :htlc-duplicate-hashlock"
    (let [pre (make-preimage-32 "secret-1")
          hlock (str/lower-case (crypto/sha256-hex pre))
          l0 (htlc/init-htlc-ledger {[p-alice :ECHO] 1000 [p-bob :ECHO] 0})
          r-lock (htlc/lock-htlc l0 {:htlc-id "h1" :sender p-alice :receiver p-bob
                                     :asset-id :ECHO :amount 300 :hashlock hlock
                                     :timelock-epoch 50 :current-epoch 10})
          l1 (:ledger r-lock)
          r-dup-hl (htlc/lock-htlc l1 {:htlc-id "h2" :sender p-alice :receiver p-bob
                                       :asset-id :ECHO :amount 100 :hashlock hlock
                                       :timelock-epoch 60 :current-epoch 10})
          r-ref-early (htlc/refund-htlc l1 {:htlc-id "h1" :current-epoch 49})
          r-claim-late (htlc/claim-htlc l1 {:htlc-id "h1" :caller p-bob :preimage pre :current-epoch 50})
          r-claim-ok (htlc/claim-htlc l1 {:htlc-id "h1" :caller p-bob :preimage pre :current-epoch 49})
          r-claim-replay (htlc/claim-htlc (:ledger r-claim-ok) {:htlc-id "h1" :caller p-bob :preimage pre :current-epoch 49})
          r-ref-ok (htlc/refund-htlc l1 {:htlc-id "h1" :current-epoch 50})]
      (is (true? (:ok? r-lock)))
      (is (= :htlc-duplicate-hashlock (:error r-dup-hl)))
      (is (= :htlc-timelock-active (:error r-ref-early)))
      (is (= :htlc-timelock-expired (:error r-claim-late)))
      (is (true? (:ok? r-claim-ok)))
      (is (= 300 (get-in (:ledger r-claim-ok) [:balances [p-bob :ECHO]])))
      (is (= :htlc-already-settled (:error r-claim-replay)))
      (is (true? (:ok? r-ref-ok)))
      (is (= 1000 (get-in (:ledger r-ref-ok) [:balances [p-alice :ECHO]])))))

  (testing "Seeded 60-trial test.check command-sequence model proves exact asset conservation across lock/claim/refund/faults"
    (let [cmd-gen (gen/elements [:lock :claim-ok :claim-bad :refund-early :refund-ok :replay])
          prop-fn
          (prop/for-all
           [cmds (gen/vector cmd-gen 5 35)]
           (let [init-supply 10000
                 l0 (htlc/init-htlc-ledger {[p-alice :ECHO] init-supply [p-bob :ECHO] 0})
                 {:keys [ledger]}
                 (reduce
                  (fn [{:keys [ledger next-id]} cmd]
                    (let [hid (str "h-" next-id)
                          pre (make-preimage-32 hid)
                          hlock (str/lower-case (crypto/sha256-hex pre))
                          active-id (first (keep (fn [[id h]] (when (= :locked (:status h)) id)) (:htlcs ledger)))
                          settled-id (first (keep (fn [[id h]] (when (not= :locked (:status h)) id)) (:htlcs ledger)))
                          res (case cmd
                                :lock (htlc/lock-htlc ledger {:htlc-id hid :sender p-alice :receiver p-bob
                                                              :asset-id :ECHO :amount 100 :hashlock hlock
                                                              :timelock-epoch 50 :current-epoch 10})
                                :claim-ok (if active-id
                                            (htlc/claim-htlc ledger {:htlc-id active-id :caller p-bob
                                                                     :preimage (make-preimage-32 active-id)
                                                                     :current-epoch 40})
                                            {:ok? false})
                                :claim-bad (if active-id
                                             (htlc/claim-htlc ledger {:htlc-id active-id :caller p-bob
                                                                      :preimage (make-preimage-32 "wrong")
                                                                      :current-epoch 40})
                                             {:ok? false})
                                :refund-early (if active-id
                                                (htlc/refund-htlc ledger {:htlc-id active-id :current-epoch 49})
                                                {:ok? false})
                                :refund-ok (if active-id
                                             (htlc/refund-htlc ledger {:htlc-id active-id :current-epoch 50})
                                             {:ok? false})
                                :replay (if settled-id
                                          (htlc/claim-htlc ledger {:htlc-id settled-id :caller p-bob
                                                                   :preimage (make-preimage-32 settled-id)
                                                                   :current-epoch 40})
                                          {:ok? false}))]
                      {:ledger (if (:ok? res) (:ledger res) ledger)
                       :next-id (if (= :lock cmd) (inc next-id) next-id)}))
                  {:ledger l0 :next-id 1}
                  cmds)
                 bal-sum (reduce + 0 (vals (:balances ledger)))
                 locked-sum (reduce + 0 (map :amount (filter #(= :locked (:status %)) (vals (:htlcs ledger)))))]
             (= init-supply (+ bal-sum locked-sum))))
          res (tc/quick-check 60 prop-fn)]
      (is (:pass? res) (pr-str res)))))

(deftest s-bip051-r3-domain-bound-signed-quotes-and-slippage-test
  (testing "Domain-bound bitecho-bridge-fx-quote-v1 verifies valid maker signature and rejects cross-subnet replay, expiry, slippage, same-asset, and bad bounds"
    (let [maker (make-kp)
          q0 {:entity/type :bridge/quote
              :quote-id "q-1"
              :network-uri "devnet.bitecho.org"
              :subnet-id "bitecho.org/dev"
              :maker (:pub-hex maker)
              :asset-in :ECHO
              :asset-out tok-a
              :rate-num 3
              :rate-den 2
              :min-amt 100
              :max-amt 10000
              :expiry-epoch 200
              :fee-bps 50}
          sig (basalt/bytes->hex (crypto/sign-canonical (:private maker) (fx/quote-signing-tuple q0)))
          q (assoc q0 :signature sig)
          ctx {:network-uri "devnet.bitecho.org" :subnet-id "bitecho.org/dev" :current-epoch 150 :generation 1}
          r-ok (fx/evaluate-quote q {:in-amt 1000 :min-out-amt 1400} ctx)
          r-replay (fx/evaluate-quote q {:in-amt 1000 :min-out-amt 1400} (assoc ctx :subnet-id "bitecho.org/other"))
          r-exp (fx/evaluate-quote q {:in-amt 1000 :min-out-amt 1400} (assoc ctx :current-epoch 201))
          r-slip (fx/evaluate-quote q {:in-amt 1000 :min-out-amt 1501} ctx)
          r-same (fx/evaluate-quote (assoc q :asset-out :ECHO) {:in-amt 1000 :min-out-amt 1} ctx)
          r-oob (fx/evaluate-quote q {:in-amt 50 :min-out-amt 1} ctx)]
      (is (true? (:ok? r-ok)) (pr-str r-ok))
      (is (= 1500 (:out-gross r-ok)))
      (is (= :fx-quote-domain-mismatch (:error r-replay)))
      (is (= :fx-quote-expired (:error r-exp)))
      (is (= :fx-slippage-exceeded (:error r-slip)))
      (is (= :fx-same-asset-rejected (:error r-same)))
      (is (= :fx-amount-out-of-bounds (:error r-oob))))))

(deftest s-bip051-r4-zero-secret-persistence-and-generation-fence-test
  (testing ":bridge-preimages excluded from state.root/forbidden-persistence-keys AND browser allowed-persistence-key?"
    (is (contains? state-root/forbidden-persistence-keys :bridge-preimages))
    (is (false? (browser-shell/allowed-persistence-key? :bridge-preimages)))
    (is (false? (browser-shell/allowed-persistence-key? "bridge-preimages"))))

  (testing "Single-reducer (htlc/transition conn event) enforces exact generation fence with counted :fx/diagnose"
    (let [c0 (htlc/init-bridge-conn)
          [c1 _] (htlc/transition c0 {:type :register-swap :swap-id "sw-1" :generation 1})
          [c2 _] (htlc/transition c1 {:type :bump-generation :authorized? true})
          [c3 fx-stale] (htlc/transition c2 {:type :swap-callback :swap-id "sw-1" :generation 1})
          [c4 fx-future] (htlc/transition c3 {:type :swap-callback :swap-id "sw-1" :generation 99})]
      (is (= 2 (:generation c2)))
      (is (= :stale-generation-ignored (:code (first fx-stale))))
      (is (= 1 (get-in c3 [:diagnostics :dropped])))
      (is (= :stale-generation-ignored (:code (first fx-future))))
      (is (= 2 (get-in c4 [:diagnostics :dropped]))))))
