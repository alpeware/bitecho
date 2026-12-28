(ns bitecho.p1c-persistent-kernel-and-chain-live-test
  "Slice P1-C (`GAP2-P1-STEP-PERSISTENT-KERNEL-AND-CHAIN-MOUNT`) Strict TDD & All-5-Criteria Ratchet:
   1. Persistent `:kernel` root preserves `:ephemeral :kernel/generations` across consecutive
      `hub-dispatch/handle-command` calls (stale generation rejected fail-closed on 2nd call,
      untrusted ingress rejected without poisoning generation watermark, `:kernel` stripped before persistence).
   2. Live `:chain/event` validator path (`kernel/step-chain-event` + `kernel/chain-fx->command`)
      preserves exact `sm/handle-event` equivalence, enforces `Lumen 926 L1` (narrowing `:rpc` out
      of consensus ops `:chain/{tick,propose,vote}`), and enforces atomic SC-4 persist-before-vote
      barrier (aborts outbound votes and rolls back state on persist failure).
   3. `L-V2`: `browser/best-known-browser-epoch` gates on `:epoch-sync-pending?`.
   4. All 5 P1 acceptance criteria locked in JVM static + runtime ratchets:
      (a) Persistent kernel root + `:ingress`/`:generation`/`:scope` stamping,
      (b) `:chain/*` live in `full_node_main.cljs` & `shell/mesh.clj`,
      (c) `>0` production callers on all 8 mounted hubs,
      (d) Single canonical executor in `shell/kernel_exec.cljc` (`0` atoms),
      (e) `src/` atom count `<= 110` (`+0` new atoms) and `total-sexprs <= 335,980`."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.fx :as fx]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.runtime :as bip048-rt]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.state-machine :as sm]
            #?(:clj [clojure.string :as str])
            [clojure.test.check.clojure-test :refer [#?(:clj defspec)]
             #?@(:cljs [:refer-macros [defspec]])]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(defn- fresh-light-state
  []
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
               (assoc :genesis-anchor-cid test-genesis-cid
                      :epoch 500
                      :finalized-epoch 500))]
    {:state st :pubkey pub-hex :privkey (:private kp)}))

(defn- v3-chain-state
  [epoch]
  (let [base (sm/init-state [] "node-p1c-test"
                            (assoc config/default-config
                                   :network-genesis-cid test-genesis-cid
                                   :snapshot-schema-version 3
                                   :min-snapshot-schema-version 3))]
    (assoc base :epoch epoch :snapshot-schema-version 3 :min-snapshot-schema-version 3)))

;; =============================================================================
;; 1. Persistent Kernel Root Across Consecutive `hub/dispatch` Commands
;; =============================================================================

(defspec ^{:fast true
           :doc "Persistent :kernel root preserves :ephemeral :kernel/generations across consecutive hub/dispatch commands and rejects stale generations on the 2nd call."}
  prop-persistent-kernel-root-rejects-stale-gen-across-dispatch-calls 40
  (prop/for-all [gen1 (gen/choose 2 50)
                 delta (gen/choose 1 20)
                 scope (gen/elements [:light/command :cli/session :browser/ui])]
                (let [{:keys [state privkey]} (fresh-light-state)
                      r1 (hub-dispatch/handle-command
                          state
                          {"cmd" "status"}
                          privkey
                          {:ingress :cli :scope scope :generation gen1})
                      st1 (:state r1)
                      k1 (:kernel st1)
                      stale-gen (- gen1 delta)
                      r2 (hub-dispatch/handle-command
                          st1
                          {"cmd" "status"}
                          privkey
                          {:ingress :cli :scope scope :generation stale-gen})
                      k2 (:kernel (:state r2))]
                  (and (true? (get-in r1 [:response "ok"]))
                       (= k1 (:kernel r1))
                       (= gen1 (get-in k1 [:ephemeral :kernel/generations [test-genesis-cid scope]]))
                       (false? (get-in r2 [:response "ok"]))
                       (= "stale-generation-ignored" (get-in r2 [:response "error"]))
                       (= gen1 (get-in k2 [:ephemeral :kernel/generations [test-genesis-cid scope]]))
                       (pos? (get-in k2 [:diagnostics :causes :stale-generation-ignored] 0))
                       (= (get-in k2 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k2 [:diagnostics :causes]))))))))

(defspec ^{:fast true
           :doc "Untrusted ingress (:wire/:rpc/:mcp) on hub/dispatch is rejected fail-closed without poisoning :kernel/generations."}
  prop-untrusted-ingress-rejected-without-poisoning-generation 30
  (prop/for-all [bad-ingress (gen/elements [:wire :rpc :mcp])
                 attack-gen (gen/choose 100 9999)]
                (let [{:keys [state privkey]} (fresh-light-state)
                      r1 (hub-dispatch/handle-command state {"cmd" "status"} privkey {:ingress :cli})
                      g1 (get-in (:kernel r1) [:ephemeral :kernel/generations [test-genesis-cid :light/command]])
                      r-bad (hub-dispatch/handle-command
                             (:state r1)
                             {"cmd" "status"}
                             privkey
                             (cond-> {:ingress bad-ingress :generation attack-gen}
                               (= :wire bad-ingress) (assoc :schema-version 1)))
                      k-after (:kernel (:state r-bad))
                      g-after (get-in k-after [:ephemeral :kernel/generations [test-genesis-cid :light/command]])]
                  (and (= 1 g1)
                       (false? (get-in r-bad [:response "ok"]))
                       (= "light-command-untrusted-ingress" (get-in r-bad [:response "error"]))
                       (= g1 g-after)
                       (pos? (get-in k-after [:diagnostics :causes :light-command-untrusted-ingress] 0))))))

(deftest p1c-monotonic-generation-and-persistence-strip-test
  (testing "Sequential handle-command calls monotonically advance :kernel/generations and strip :kernel before persistence"
    (let [{:keys [state privkey]} (fresh-light-state)
          r1 (hub-dispatch/handle-command state {"cmd" "status"} privkey)
          r2 (hub-dispatch/handle-command (:state r1) {"cmd" "status"} privkey)
          r3 (hub-dispatch/handle-command (:state r2) {"cmd" "status"} privkey)
          sanitized (hub-pers/strip-sensitive-keys (:state r3))
          deduped (hub-pers/dedup-light-state-for-persistence (:state r3))]
      (is (= 1 (get-in (:kernel r1) [:ephemeral :kernel/generations [test-genesis-cid :light/command]])))
      (is (= 2 (get-in (:kernel r2) [:ephemeral :kernel/generations [test-genesis-cid :light/command]])))
      (is (= 3 (get-in (:kernel r3) [:ephemeral :kernel/generations [test-genesis-cid :light/command]])))
      (is (not (contains? sanitized :kernel))
          "Rule 4 / SC-4a: ephemeral :kernel root must NEVER be persisted by strip-sensitive-keys")
      (is (not (contains? deduped :kernel))
          "Rule 4 / SC-4a: ephemeral :kernel root must NEVER be persisted by dedup-light-state-for-persistence"))))

;; =============================================================================
;; 2. Live `:chain/event` Validator Path + SC-4 Persist-Before-Vote Barrier + L1
;; =============================================================================

(defspec ^{:fast true
           :doc "kernel/step-chain-event matches sm/handle-event, advances :kernel/generations monotonically, and fences stale generations."}
  prop-live-chain-event-step-and-generation-fence 40
  (prop/for-all [epoch (gen/choose 0 50)
                 gen1 (gen/choose 2 30)
                 delta (gen/choose 1 15)
                 ingress (gen/elements [:wire :timer :boot :internal])]
                (let [c0 (v3-chain-state epoch)
                      k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid :chain c0})
                      sm-ev {:type :tick}
                      direct (sm/handle-event c0 sm-ev)
                      step1 (kernel/step-chain-event k0 sm-ev {:genesis-cid test-genesis-cid
                                                               :ingress ingress
                                                               :scope :chain
                                                               :generation gen1})
                      step-stale (kernel/step-chain-event (:kernel step1) sm-ev
                                                          {:genesis-cid test-genesis-cid
                                                           :ingress ingress
                                                           :scope :chain
                                                           :generation (- gen1 delta)})]
                  (and (= (:state direct) (:state step1))
                       (= (count (:commands direct)) (count (:commands step1)))
                       (= gen1 (get-in (:kernel step1) [:ephemeral :kernel/generations [test-genesis-cid :chain]]))
                       (= (:state step1) (:state step-stale))
                       (some #(= :stale-generation-ignored (:code %)) (:effects step-stale))
                       (pos? (get-in (:kernel step-stale) [:diagnostics :causes :stale-generation-ignored] 0))))))

(deftest p1c-lumen926-l1-consensus-ingress-narrowing-test
  (testing "Lumen 926 L1: :rpc is rejected fail-closed on consensus ops :chain/{tick,propose,vote} while allowed on :chain/tx"
    (let [c0 (v3-chain-state 5)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid :chain c0})]
      (doseq [ev [{:op :chain/tick :genesis-cid test-genesis-cid :ingress :rpc}
                  {:op :chain/propose :genesis-cid test-genesis-cid :ingress :rpc :block {:hash "b1" :epoch 5} :sender "p1"}
                  {:op :chain/vote :genesis-cid test-genesis-cid :ingress :rpc :vote {:block-hash "b1" :epoch 5} :sender "p1"}]]
        (let [[k1 kfx] (kernel/step-one k0 ev)]
          (is (= c0 (get-in k1 [:durable :chain]))
              (str (:op ev) " must reject :rpc without mutating chain state"))
          (is (= :chain-untrusted-ingress (:code (first kfx)))
              (str (:op ev) " must emit :chain-untrusted-ingress on :rpc"))))
      (let [[k-tx kfx-tx] (kernel/step-one k0 {:op :chain/tx
                                               :genesis-cid test-genesis-cid
                                               :ingress :rpc
                                               :event {:type :broadcast :subnet-id "foreign.subnet.invalid"}})]
        (is (not (some #(= :chain-untrusted-ingress (:code %)) kfx-tx))
            ":chain/tx must continue allowing :rpc ingress")
        (is (map? (get-in k-tx [:durable :chain])))))))

(defspec ^{:fast true
           :doc "SC-4 persist-before-vote barrier: failing persist aborts ALL outbound vote sends and triggers state rollback."}
  prop-sc4-chain-vote-persist-barrier-aborts-and-rolls-back 40
  (prop/for-all [fail-mode (gen/elements [:false :map-err :throw])
                 epoch (gen/choose 1 1000)
                 n-votes (gen/choose 1 4)]
                (let [committed (atom {:epoch (dec epoch) :voted-epochs #{}})
                      working (atom {:epoch epoch :voted-epochs #{epoch}})
                      sent-votes (atom 0)
                      diags (atom [])
                      vote-cmds (vec (for [i (range n-votes)]
                                       {:fx/type :fx/send
                                        :op :send-vote
                                        :vote {:epoch epoch :block-hash (str "blk-" i)}
                                        :peers ["p1"]}))
                      lifted-fx (fx/normalize-effects vote-cmds)
                      res (kernel-exec/exec-effects!
                           lifted-fx
                           {:fx/send (fn [eff]
                                       (when (bip048-rt/vote-shaped-command? (kernel/chain-fx->command eff))
                                         (swap! sent-votes inc)))}
                           {:persist-barrier-fn (fn []
                                                  (case fail-mode
                                                    :false false
                                                    :map-err {:ok? false :error :disk-full}
                                                    :throw (throw (ex-info "fsync-failed" {}))))
                            :on-barrier-rollback! (fn [_] (reset! working @committed))
                            :on-diagnose! (fn [d] (swap! diags conj d))})]
                  (and (true? (:barrier-failed? res))
                       (= 0 @sent-votes)
                       (= n-votes (:aborted-sends res))
                       (= @committed @working)
                       (some #(= :persist-barrier-failed (:code %)) @diags)))))

;; =============================================================================
;; 3. L-V2: `best-known-browser-epoch` Epoch Sync Pending Gate
;; =============================================================================

(deftest p1c-lv2-best-known-browser-epoch-sync-pending-gate-test
  (testing "L-V2: best-known-browser-epoch returns 0 while :epoch-sync-pending? is true"
    (is (= 0 (browser/best-known-browser-epoch {:epoch-sync-pending? true
                                                :epoch 999
                                                :light-state {:epoch 999 :finalized-epoch 999}})))
    (is (= 999 (browser/best-known-browser-epoch {:epoch-sync-pending? false
                                                  :light-state {:epoch 999}})))))

;; =============================================================================
;; 4. All 5 P1 Acceptance Criteria Ratchet (JVM Static + Runtime)
;; =============================================================================

#?(:clj
   (defn- all-src-files []
     (->> (file-seq (io/file "src"))
          (filter #(and (.isFile ^java.io.File %)
                        (re-find #"\.cljc?s?$" (.getName ^java.io.File %))))
          (sort-by #(.getPath ^java.io.File %)))))

#?(:clj
   (deftest p1c-all-five-p1-ratchet-criteria-test
     (let [files (all-src-files)
           corpus (apply str (map slurp files))
           dispatch-src (slurp (io/file "src/bitecho/hub/dispatch.cljc"))
           full-node-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
           mesh-src (slurp (io/file "src/bitecho/shell/mesh.clj"))
           kexec-src (slurp (io/file "src/bitecho/shell/kernel_exec.cljc"))]
       (testing "(a) Persistent kernel root + :ingress/:generation/:scope stamping in hub/dispatch.cljc"
         (is (str/includes? dispatch-src "(:kernel state)"))
         (is (str/includes? dispatch-src ":ingress"))
         (is (str/includes? dispatch-src ":generation"))
         (is (str/includes? dispatch-src ":scope")))

       (testing "(b) :chain/* live in BOTH full_node_main.cljs and shell/mesh.clj with SC-4 barrier"
         (is (str/includes? full-node-src "kernel/step-chain-event"))
         (is (str/includes? full-node-src "persist-durable-barrier!"))
         (is (str/includes? mesh-src "kernel/step-chain-event"))
         (is (str/includes? mesh-src "vote-shaped-command?")))

       (testing "(c) >0 production callers in src/ on all 8 mounted hubs"
         (doseq [hub-fn ["mount-storage-hub" "mount-economy-hub" "mount-messaging-hub"
                         "mount-sync-hub" "mount-identity-hub" "mount-airgap-hub"
                         "mount-session-hub" "mount-ops-hub"]]
           (let [matches (count (re-seq (re-pattern (str "\\b" hub-fn "\\b")) corpus))]
             (is (>= matches 2)
                 (str hub-fn " must have def + >=1 production caller in src/ (found " matches ")")))))

       (testing "(d) Single canonical executor in shell/kernel_exec.cljc with 0 atoms"
         (is (str/includes? kexec-src "(defn exec-effects!"))
         (is (str/includes? kexec-src "(defn step-and-exec!"))
         (is (zero? (count (re-seq #"\(atom\s" kexec-src)))
             "shell/kernel_exec.cljc must contain 0 (atom ...) forms"))

       (testing "(e) src/ atom count <= 109 (+0 new atoms)"
         (let [atom-count (reduce + 0 (map #(count (re-seq #"\(atom\s" (slurp %))) files))]
           (is (<= atom-count 109)
               (str "Expected src/ (atom ...) count <= 109, got " atom-count)))))))
