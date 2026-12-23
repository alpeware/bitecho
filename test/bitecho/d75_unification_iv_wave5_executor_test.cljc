(ns bitecho.d75-unification-iv-wave5-executor-test
  "Unification IV Wave 5 (`BIP-037` §C `#6` & §D `#9`) —
   Isolated Fuel-Bounded Executor Boundary, `:fuel-exhausted` Typed Failure,
   No-Store-Write Proof, Behavior Code-as-CID Introspection (`#5 protocols`),
   and Tx Trace Replay Generative & Contract Verification Suite."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.executor :as exec]
            [bitecho.crypto :as crypto]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  ([seed] (make-node seed {}))
  ([seed extra-opts]
   (let [kp (crypto/generate-keypair seed)
         pub-hex (str/lower-case (fressian/bytes->hex (:public kp)))
         st (hub-pers/init-light-state {:pubkey pub-hex}
                                         (merge {:subnet-id "bitecho.org/lab-01"
                                                 :subscribed-subnets #{"bitecho.org/lab-01" "bitecho.org/dev"}
                                                 :epoch 100}
                                                extra-opts))]
     {:pubkey pub-hex :privkey (:private kp) :state st})))

;; =============================================================================
;; §C #6: Canonical Code-as-CID & `#5 protocols` Behavior Introspection
;; =============================================================================

(deftest prop-wave5-6-code-as-cid-canonical-and-tamper-fail-closed-test
  (testing "Generative (Rule 1): compute-behavior-cid is comment/whitespace-invariant and verify-behavior-cid fails closed on tamper"
    (let [res (tc/quick-check
               30
               (prop/for-all [pad (gen/choose 0 6)
                              n (gen/choose 1 500)]
                             (let [spaces (apply str (repeat pad " "))
                                   src-a (str "(fn [env sol] [[:release " n " (:receiver env)]])")
                                   src-b (str ";; comment " n "\n" spaces "(fn [env   sol]\n  [[:release " n " (:receiver env)]])")
                                   src-c (str "(fn [env sol] [[:release " (inc n) " (:receiver env)]])")
                                   cid-a (exec/compute-behavior-cid src-a)
                                   cid-b (exec/compute-behavior-cid src-b)
                                   cid-c (exec/compute-behavior-cid src-c)
                                   ok-res (exec/verify-behavior-cid cid-a src-b)
                                   bad-res (exec/verify-behavior-cid cid-a src-c)]
                               (and (string? cid-a)
                                    (= 64 (count cid-a))
                                    (= cid-a cid-b)
                                    (not= cid-a cid-c)
                                    (true? (:ok? ok-res))
                                    (= cid-a (:behavior-cid ok-res))
                                    (false? (:ok? bad-res))
                                    (= :behavior-cid-mismatch (:error bad-res))
                                    (= :behavior-cid-mismatch (:failure-type bad-res))))))]
      (is (:pass? res) (pr-str res))))
  (testing "#5 protocols surfaces behavior_cid and executor_contract; distinct behaviors produce distinct CIDs"
    (let [{:keys [state privkey]} (make-node "w5-proto-a")
          b-cid-1 (exec/compute-behavior-cid "(fn [s m] {:next-state s :effects []})")
          b-cid-2 (exec/compute-behavior-cid "(fn [s m] {:next-state (assoc s :k 1) :effects []})")
          st1 (assoc state :behavior-cid b-cid-1)
          st2 (assoc state :behavior-cid b-cid-2)
          r-def (hub-dispatch/handle-command state {"cmd" "protocols"} privkey)
          r1 (hub-dispatch/handle-command st1 {"cmd" "protocols"} privkey)
          r2 (hub-dispatch/handle-command st2 {"cmd" "protocols"} privkey)]
      (is (true? (get-in r-def [:response "ok"])))
      (is (= 64 (count (get-in r-def [:response "behavior_cid"]))))
      (is (= exec/executor-contract-version (get-in r-def [:response "executor_contract"])))
      (is (= b-cid-1 (get-in r1 [:response "behavior_cid"])))
      (is (= b-cid-2 (get-in r2 [:response "behavior_cid"])))
      (is (not= (get-in r1 [:response "behavior_cid"])
                (get-in r2 [:response "behavior_cid"]))))))

;; =============================================================================
;; §D #9: Fuel-Bounded Executor Boundary, :fuel-exhausted & No-Store-Write Proof
;; =============================================================================

(deftest prop-wave5-9-fuel-exhausted-and-zero-commit-test
  (testing "Generative (Rule 1 & Rule 5): fuel exhaustion fails closed with :fuel-exhausted, commits nothing, and counts in :diagnostics"
    (let [res (tc/quick-check
               25
               (prop/for-all [budget (gen/choose 1 15)
                              seed (gen/choose 1 200)]
                             (let [{:keys [state]} (make-node (str "w5-fuel-" seed))
                       ;; Exceeds small step budget via nested vector/map/reduce work
                                   hungry-src "(fn [env sol] (let [xs (range 200)] (reduce (fn [a b] (+ a b)) 0 xs)))"
                                   req (exec/make-exec-request
                                        {:behavior-source hungry-src
                                         :state-ref {:epoch (:epoch state)}
                                         :message {}
                                         :env {:amount 100 :receiver (:pubkey state) :payer (:pubkey state) :epoch 100}
                                         :fuel-budget budget})
                                   outcome (exec/execute-sci-puzzle req)
                                   committed (exec/commit-executor-outcome state outcome)
                                   st' (:state committed)]
                               (and (false? (:ok? outcome))
                                    (= :fuel-exhausted (:error outcome))
                                    (= :fuel-exhausted (:failure-type outcome))
                                    (nil? (:proposal outcome))
                                    (false? (:committed? committed))
                                    (= 1 (get-in st' [:diagnostics :fuel-exhausted]))
                        ;; No store/escrow/account/pointer mutations committed
                                    (= (:escrows state) (:escrows st'))
                                    (= (:inbox state) (:inbox st'))
                                    (= (:directory-cache state) (:directory-cache st'))
                                    (some #(= :fuel-exhausted (:reason %)) (:effects committed))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-wave5-9-no-store-write-proof-test
  (testing "Generative (Rule 1 & Rule 5): any store-write attempt in SCI code, request authority, or proposal effects fails closed with :store-write-denied"
    (let [forbidden-sources ["(fn [env sol] (spit \"/tmp/pwn\" \"x\") true)"
                             "(fn [env sol] (swap! store assoc :pwn true) true)"
                             "(fn [env sol] (reset! store {}) true)"
                             "(fn [env sol] (atom {:pwn true}))"
                             "(fn [env sol] (put-blob {:cid \"abc\"}) true)"
                             "(fn [env sol] (publish-pointer {:path \"x\"}) true)"
                             "(fn [env sol] (save-state! {}) true)"]
          res (tc/quick-check
               25
               (prop/for-all [idx (gen/choose 0 (dec (count forbidden-sources)))
                              seed (gen/choose 1 200)]
                             (let [{:keys [state]} (make-node (str "w5-nowrite-" seed))
                                   src (nth forbidden-sources idx)
                                   req (exec/make-exec-request
                                        {:behavior-source src
                                         :state-ref {:epoch (:epoch state)}
                                         :message {}
                                         :env {:amount 100 :receiver (:pubkey state) :payer (:pubkey state) :epoch 100}
                                         :fuel-budget 500})
                                   outcome (exec/execute-sci-puzzle req)
                                   committed (exec/commit-executor-outcome state outcome)
                       ;; Also prove non-:none :store-write-authority is rejected
                                   bad-req-out (exec/execute-sci-puzzle (assoc req :store-write-authority :read-write))
                       ;; Also prove a rogue proposal effect {:effect :store-write} is rejected at commit
                                   rogue-commit (exec/commit-executor-outcome
                                                 state
                                                 {:ok? true
                                                  :status :ok
                                                  :behavior-cid (:behavior-cid req)
                                                  :fuel-budget 500
                                                  :fuel-used 1
                                                  :proposal {:effects [{:effect :store-write :path "evil"}]}
                                                  :diagnostics []})]
                               (and (false? (:ok? outcome))
                                    (= :store-write-denied (:error outcome))
                                    (= :store-write-denied (:failure-type outcome))
                                    (false? (:committed? committed))
                                    (= 1 (get-in (:state committed) [:diagnostics :store-write-denied]))
                                    (some #(= :store-write-denied (:reason %)) (:effects committed))
                                    (false? (:ok? bad-req-out))
                                    (= :store-write-denied (:error bad-req-out))
                                    (false? (:committed? rogue-commit))
                                    (= :store-write-denied (:error rogue-commit))
                                    (= 1 (get-in (:state rogue-commit) [:diagnostics :store-write-denied]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest wave5-9-puzzle-eval-cli-and-tx-trace-replay-test
  (testing "ctl puzzle-eval executes behind #9 boundary for valid HTLC, :fuel-exhausted, and :store-write-denied"
    (let [{:keys [state privkey pubkey]} (make-node "w5-cli-eval")
          ;; 1. Valid HTLC puzzle
          r-ok (hub-dispatch/handle-command
                state
                {"cmd" "puzzle-eval"
                 "puzzle_source" puzzle/standard-htlc-puzzle-source
                 "solution" {:mode :payer-authorized}
                 "amount" 500
                 "receiver" pubkey
                 "payer" pubkey}
                privkey)
          ;; 2. Fuel exhaustion
          r-fuel (hub-dispatch/handle-command
                  (:state r-ok)
                  {"cmd" "puzzle-eval"
                   "puzzle_source" "(fn [env sol] (reduce + 0 (range 200)))"
                   "fuel_budget" 5
                   "amount" 500
                   "receiver" pubkey}
                  privkey)
          ;; 3. Store-write attempt
          r-write (hub-dispatch/handle-command
                   (:state r-fuel)
                   {"cmd" "puzzle-eval"
                    "puzzle_source" "(fn [env sol] (spit \"/tmp/evil\" \"1\"))"
                    "amount" 500
                    "receiver" pubkey}
                   privkey)]
      (is (true? (get-in r-ok [:response "ok"])))
      (is (true? (get-in r-ok [:response "valid"])))
      (is (= (puzzle/standard-htlc-cid) (get-in r-ok [:response "behavior_cid"])))
      (is (= 1 (get-in (:state r-ok) [:diagnostics :executor-ok])))

      (is (false? (get-in r-fuel [:response "valid"])))
      (is (= "fuel-exhausted" (get-in r-fuel [:response "error"])))
      (is (= "fuel-exhausted" (get-in r-fuel [:response "failure_type"])))
      (is (= 1 (get-in (:state r-fuel) [:diagnostics :fuel-exhausted])))

      (is (false? (get-in r-write [:response "valid"])))
      (is (= "store-write-denied" (get-in r-write [:response "error"])))
      (is (= "store-write-denied" (get-in r-write [:response "failure_type"])))
      (is (= 1 (get-in (:state r-write) [:diagnostics :store-write-denied])))))
  (testing "Stretch: tx trace recording and deterministic replay converge to identical committed state"
    (let [{:keys [state pubkey]} (make-node "w5-trace")
          env {:amount 250 :receiver pubkey :payer pubkey :epoch 100}
          reqs [(exec/make-exec-request {:behavior-source puzzle/standard-htlc-puzzle-source
                                         :message {:mode :payer-authorized}
                                         :env env
                                         :fuel-budget 500})
                (exec/make-exec-request {:behavior-source "(fn [env sol] (reduce + 0 (range 200)))"
                                         :message {}
                                         :env env
                                         :fuel-budget 5})
                (exec/make-exec-request {:behavior-source "(fn [env sol] (spit \"/tmp/x\" \"1\"))"
                                         :message {}
                                         :env env
                                         :fuel-budget 500})]
          live-run (exec/record-tx-trace state reqs exec/execute-sci-puzzle)
          replayed (exec/replay-tx-trace (:trace live-run) exec/execute-sci-puzzle)]
      (is (= 3 (count (get-in live-run [:trace :txs]))))
      (is (= (:final-state live-run) (:final-state replayed)))
      (is (true? (:trace-verified? replayed)))
      (is (false? (:trace-verified? (exec/replay-tx-trace (assoc-in (:trace live-run) [:txs 0 :outcome :ok?] false) exec/execute-sci-puzzle))))
      (is (= 1 (get-in (:final-state replayed) [:diagnostics :executor-ok])))
      (is (= 1 (get-in (:final-state replayed) [:diagnostics :fuel-exhausted])))
      (is (= 1 (get-in (:final-state replayed) [:diagnostics :store-write-denied])))))
  (testing "Axiom L1/L2 hardening: real SCI fuel_used reported, malformed explicit CID and non-numeric fuel-budget fail closed"
    (let [{:keys [pubkey]} (make-node "w5-hardening")
          env {:amount 100 :receiver pubkey :payer pubkey :epoch 100}
          multi-step-req (exec/make-exec-request
                          {:behavior-source "(fn [env sol] (let [n (reduce + 0 [1 2 3 4 5])] [[:release n (:receiver env)]]))"
                           :message {}
                           :env env
                           :fuel-budget 500})
          multi-out (exec/execute-sci-puzzle multi-step-req)
          bad-cid-req (exec/make-exec-request
                       {:behavior-cid "not-a-valid-cid"
                        :behavior-source puzzle/standard-htlc-puzzle-source
                        :message {:mode :payer-authorized}
                        :env env
                        :fuel-budget 500})
          bad-cid-out (exec/execute-sci-puzzle bad-cid-req)
          bad-budget-req (exec/make-exec-request
                          {:behavior-source puzzle/standard-htlc-puzzle-source
                           :message {:mode :payer-authorized}
                           :env env
                           :fuel-budget "not-a-number"})
          bad-budget-out (exec/execute-sci-puzzle bad-budget-req)]
      (is (true? (:ok? multi-out)))
      (is (> (:fuel-used multi-out) 1))
      (is (false? (:ok? bad-cid-out)))
      (is (= :behavior-cid-mismatch (:error bad-cid-out)))
      (is (false? (:ok? bad-budget-out)))
      (is (= :invalid-fuel-budget (:error bad-budget-out))))))

(deftest wave6-a4-bitecho-lows-contract-test
  (testing "Axiom L1: fuel_used reports real SCI steps on :puzzle-eval-error path (not hardcoded 1)"
    (let [{:keys [pubkey]} (make-node "w6-l1")
          env {:amount 100 :receiver pubkey :payer pubkey :epoch 100}
          ;; Does >1 metered step before throwing a runtime error identically on JVM and CLJS
          err-src "(fn [env sol] (let [n (reduce + 0 [1 2 3 4 5])] (first n)))"
          req (exec/make-exec-request {:behavior-source err-src
                                       :message {}
                                       :env env
                                       :fuel-budget 500})
          out (exec/execute-sci-puzzle req)]
      (is (false? (:ok? out)))
      (is (= :puzzle-eval-error (:error out)))
      (is (> (:fuel-used out) 1))))
  (testing "Axiom L2: replay-tx-trace gates :ok? on :trace-verified? and returns :tx-trace-tampered on mismatch"
    (let [{:keys [state pubkey]} (make-node "w6-l2")
          env {:amount 100 :receiver pubkey :payer pubkey :epoch 100}
          reqs [(exec/make-exec-request {:behavior-source puzzle/standard-htlc-puzzle-source
                                         :message {:mode :payer-authorized}
                                         :env env
                                         :fuel-budget 500})]
          live (exec/record-tx-trace state reqs exec/execute-sci-puzzle)
          ok-replay (exec/replay-tx-trace (:trace live) exec/execute-sci-puzzle)
          bad-replay (exec/replay-tx-trace (assoc-in (:trace live) [:txs 0 :outcome :ok?] false)
                                           exec/execute-sci-puzzle)]
      (is (true? (:ok? ok-replay)))
      (is (true? (:trace-verified? ok-replay)))
      (is (false? (:ok? bad-replay)))
      (is (false? (:trace-verified? bad-replay)))
      (is (= :tx-trace-tampered (:error bad-replay)))
      (is (= :tx-trace-tampered (:failure-type bad-replay)))))
  (testing "Lumen L2 & L3: eval-puzzle-via-boundary gates release-intent pre-eval (rejecting store-write attempts) and puzzle-eval ok/valid contract is explicit"
    (let [{:keys [state privkey pubkey]} (make-node "w6-lumen-l2")
          res-ok (exec/eval-puzzle-via-boundary
                  puzzle/standard-htlc-puzzle-source
                  {:mode :payer-authorized}
                  {:amount 100 :receiver pubkey :payer pubkey :epoch 100})
          res-deny (exec/eval-puzzle-via-boundary
                    "(fn [env sol] (spit \"/tmp/pwn\" \"1\"))"
                    {}
                    {:amount 100 :receiver pubkey :payer pubkey :epoch 100})
          ;; release-intent local pre-eval now routes through executor boundary
          rel-deny (hub-dispatch/handle-command
                    state
                    {"cmd" "release-intent"
                     "escrow_id" "esc-w6-1"
                     "puzzle_source" "(fn [env sol] (spit \"/tmp/pwn\" \"1\"))"
                     "amount" 100
                     "receiver" pubkey}
                    privkey)]
      (is (true? (:valid? res-ok)))
      (is (string? (:behavior-cid res-ok)))
      (is (false? (:valid? res-deny)))
      (is (= :store-write-denied (:error res-deny)))
      (is (false? (get-in rel-deny [:response "ok"])))
      (is (= "store-write-denied" (get-in rel-deny [:response "error"]))))))
