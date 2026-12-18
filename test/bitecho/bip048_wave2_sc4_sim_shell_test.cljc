(ns bitecho.bip048-wave2-sc4-sim-shell-test
  "BIP-048 Wave 2 Strict-TDD verification suite (`SC-1`, `SC-3`, `SC-4`, `SC-4a`, `SC-4b`):
   - `bitecho.shell` `IShell` protocol & 6 canonical `:fx/*` effect families
   - `bitecho.runtime` pure `{:durable ... :ephemeral ...}` coordinator & `SC-4` persist-before-vote barrier
   - `bitecho.shell.sim` deterministic `SimShell` with crash/restart & fault injection
   - Mandatory `v0.23.28` `state.fressian` downgrade compatibility & zero-`:ephemeral`-on-disk gate
   - `SC-1` static CI atom-budget check (`0` atoms in `shell.cljc`, `<= 1` root atom in `runtime.cljc` & `sim.cljc`)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.runtime :as runtime]
            [bitecho.shell :as shell]
            [bitecho.shell.sim :as sim]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(deftest ishell-six-canonical-effect-families-test
  (testing "SC-1/Wave 2: canonical-effect-families defines exactly the 6 BIP-048 :fx/* families and rejects unknown families fail-closed"
    (is (= #{:fx/stream :fx/cas :fx/persist :fx/crypto :fx/timer :fx/telemetry}
           shell/canonical-effect-families))
    (is (true? (shell/valid-effect? {:fx/type :fx/persist :op :save-root :seq 1 :durable {}})))
    (is (true? (shell/valid-effect? {:fx/type :fx/stream :op :send :stream-id "s1" :payload {}})))
    (is (false? (shell/valid-effect? {:fx/type :fx/unknown-verb :op :bogus})))
    (let [{:keys [valid invalid]} (shell/partition-effects
                                   [{:fx/type :fx/timer :op :schedule :id "t1" :delay-ms 10}
                                    {:fx/type :fx/bogus :op :bad}])]
      (is (= 1 (count valid)))
      (is (= 1 (count invalid))))))

(deftest sc4-persist-before-vote-crash-and-equivocation-prop-test
  (testing "SC-4/SC-4b: zero outbound vote sends before durable :persist/saved, zero double-votes across arbitrary crashes/restarts, rollback on :persist/failed, stale callback fencing (60 seeded trials)"
    (let [cmd-gen (gen/one-of
                   [(gen/fmap (fn [ep] {:cmd :propose-vote :epoch ep}) (gen/choose 1 12))
                    (gen/return {:cmd :flush-persist-ok})
                    (gen/return {:cmd :flush-persist-fail})
                    (gen/return {:cmd :inject-stale-saved})
                    (gen/return {:cmd :crash-and-restart})])
          res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector cmd-gen 1 35)]
                             (let [sh (sim/create-sim-shell {:persist-mode :manual})
                                   rt (runtime/create-runtime {:epoch 0 :voted-epochs #{}} sh)]
                               (loop [cur-rt rt
                                      rem-cmds cmds
                                      sent-epochs #{}
                                      restarted-ok? true]
                                 (if (or (not restarted-ok?) (empty? rem-cmds))
                                   (let [st @(:state-atom cur-rt)
                                         diag (:diagnostics st)
                                         disk-bytes (sim/last-persisted-bytes sh)
                                         disk-map (when disk-bytes (fressian/decode-canonical disk-bytes))
                                         disk-voted (set (or (:voted-epochs disk-map) #{}))]
                                     (and restarted-ok?
                                          ;; Every vote ever sent on the wire MUST be durably recorded on disk!
                                          (every? #(contains? disk-voted %) sent-epochs)
                                          ;; Diagnostic conservation holds
                                          (= (long (:dropped diag))
                                             (reduce + 0 (vals (:causes diag))))))
                                   (let [c (first rem-cmds)]
                                     (case (:cmd c)
                                       :propose-vote
                                       (let [ep (:epoch c)
                                             sent-before (count (sim/sent-stream-frames sh))]
                                         (runtime/enqueue-events!
                                          cur-rt
                                          [{:op :vote/propose
                                            :ingress :shell
                                            :genesis-cid sample-genesis-cid
                                            :epoch ep
                                            :block-hash (str "blk-" ep)
                                            :stream-id "bft-mesh"
                                            :vote-envelope {:type :streamlet/vote :epoch ep :block-hash (str "blk-" ep)}}])
                                         ;; Manual persist mode: NO vote may be sent immediately before :persist/saved!
                                         (let [sent-after (count (sim/sent-stream-frames sh))]
                                           (recur cur-rt (rest rem-cmds) sent-epochs (= sent-before sent-after))))

                                       :flush-persist-ok
                                       (let [sent-before (count (sim/sent-stream-frames sh))
                                             _ (sim/complete-next-persist! sh #(runtime/enqueue-events! cur-rt %) {:ok? true})
                                             new-frames (subvec (vec (sim/sent-stream-frames sh)) sent-before)
                                             new-eps (mapv #(get-in % [:payload :epoch]) new-frames)
                                             ;; No duplicate epoch ever sent!
                                             dup? (or (not= (count new-eps) (count (set new-eps)))
                                                      (some #(contains? sent-epochs %) new-eps))
                                             disk-bytes (sim/last-persisted-bytes sh)
                                             disk-voted (set (or (:voted-epochs (when disk-bytes (fressian/decode-canonical disk-bytes))) #{}))
                                             all-on-disk? (every? #(contains? disk-voted %) new-eps)]
                                         (recur cur-rt (rest rem-cmds) (into sent-epochs new-eps) (and (not dup?) all-on-disk?)))

                                       :flush-persist-fail
                                       (let [sent-before (count (sim/sent-stream-frames sh))
                                             _ (sim/complete-next-persist! sh #(runtime/enqueue-events! cur-rt %) {:ok? false :error :disk-full})
                                             sent-after (count (sim/sent-stream-frames sh))]
                                         ;; Failure must NEVER release any outbound vote send!
                                         (recur cur-rt (rest rem-cmds) sent-epochs (= sent-before sent-after)))

                                       :inject-stale-saved
                                       (let [sent-before (count (sim/sent-stream-frames sh))
                                             cur-gen (get-in @(:state-atom cur-rt) [:ephemeral :persist :gen] 1)
                                             _ (runtime/enqueue-events!
                                                cur-rt
                                                [{:op :persist/saved
                                                  :ingress :shell
                                                  :genesis-cid sample-genesis-cid
                                                  :generation (max 0 (dec (long cur-gen)))
                                                  :seq 1}])
                                             sent-after (count (sim/sent-stream-frames sh))]
                                         (recur cur-rt (rest rem-cmds) sent-epochs (= sent-before sent-after)))

                                       :crash-and-restart
                                       (let [_ (sim/clear-pending-persists! sh)
                                             disk-bytes (sim/last-persisted-bytes sh)
                                             restored-durable (if disk-bytes
                                                                (fressian/decode-canonical disk-bytes)
                                                                {:epoch 0 :voted-epochs #{}})
                                             restarted-rt (runtime/create-runtime restored-durable sh)]
                                         (recur restarted-rt (rest rem-cmds) sent-epochs true))))))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest sc4a-zero-ephemeral-and-v02328-downgrade-fressian-gate-test
  (testing "SC-4a & BIP-048 §7.2 Downgrade Gate: state.fressian written by SimShell contains ONLY :durable (zero :ephemeral/secret keys) and boots cleanly for v0.23.28"
    (let [sh (sim/create-sim-shell {:persist-mode :auto})
          rt (runtime/create-runtime {:epoch 300000 :voted-epochs #{299999}} sh)]
      (runtime/enqueue-events!
       rt
       [{:op :vote/propose
         :ingress :shell
         :genesis-cid sample-genesis-cid
         :epoch 300001
         :block-hash "blk-300001"
         :stream-id "bft-mesh"
         :vote-envelope {:type :streamlet/vote :epoch 300001 :block-hash "blk-300001"}}])
      (let [disk-bytes (sim/last-persisted-bytes sh)
            decoded (fressian/decode-canonical disk-bytes)]
        (is (some? disk-bytes))
        (is (map? decoded))
        ;; Durable voted-epochs preserved for v0.23.28 boot compatibility
        (is (= #{299999 300001} (set (:voted-epochs decoded))))
        ;; ZERO ephemeral keys ever written to state.fressian!
        (is (not (contains? decoded :ephemeral)))
        (is (not (contains? decoded :kernel/generations)))
        (is (not (contains? decoded :persist)))
        (is (not (contains? decoded :pending-sends)))
        (is (not (contains? decoded :crypto-results)))
        ;; Rebooting from decoded disk state MUST refuse to double-vote epoch 300001!
        (let [rt2 (runtime/create-runtime decoded sh)
              sent-before (count (sim/sent-stream-frames sh))]
          (runtime/enqueue-events!
           rt2
           [{:op :vote/propose
             :ingress :shell
             :genesis-cid sample-genesis-cid
             :epoch 300001
             :block-hash "blk-300001-equivocation"
             :stream-id "bft-mesh"
             :vote-envelope {:type :streamlet/vote :epoch 300001 :block-hash "blk-300001-equivocation"}}])
          (is (= sent-before (count (sim/sent-stream-frames sh))))
          (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented]))))))))

#?(:clj
   (deftest sc1-wave2-static-atom-purity-ci-gate-test
     (testing "SC-1 CI gate: shell.cljc has 0 atoms; runtime.cljc & shell/sim.cljc each have <= 1 root atom and 0 wall-clock/unseeded-rand calls"
       (let [shell-src (slurp "src/bitecho/shell.cljc")
             rt-src (slurp "src/bitecho/runtime.cljc")
             sim-src (slurp "src/bitecho/shell/sim.cljc")]
         (is (= 0 (count (re-seq #"\(\s*atom\b" shell-src))) "shell.cljc must have 0 atoms")
         (is (<= (count (re-seq #"\(\s*atom\b" rt-src)) 1) "runtime.cljc must have <= 1 root atom")
         (is (<= (count (re-seq #"\(\s*atom\b" sim-src)) 1) "shell/sim.cljc must have <= 1 root atom")
         (doseq [[label src] [["shell.cljc" shell-src] ["runtime.cljc" rt-src] ["shell/sim.cljc" sim-src]]]
           (is (not (re-find #"System/currentTimeMillis|js/Date\.now|\.now\s+js/Date" src))
               (str label " must have 0 wall-clock calls"))
           (is (not (re-find #"\(\s*rand\b|\(\s*rand-int\b|\(\s*rand-nth\b" src))
               (str label " must have 0 unseeded rand calls")))))))
