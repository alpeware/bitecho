(ns bitecho.bip048-wave2-sc4-sim-shell-test
  "BIP-048 Wave 2 Strict-TDD verification suite (`SC-1`, `SC-3`, `SC-4`, `SC-4a`, `SC-4b`):
   - `bitecho.shell` `IShell` protocol & 6 canonical `:fx/*` effect families
   - `bitecho.runtime` pure `{:durable ... :ephemeral ...}` coordinator & `SC-4` persist-before-vote barrier
   - `bitecho.shell.sim` deterministic `SimShell` with crash/restart & fault injection
   - Mandatory `v0.23.28` `state.fressian` downgrade compatibility & zero-`:ephemeral`-on-disk gate
   - `SC-1` static CI atom-budget check (`0` atoms in `shell.cljc`, `<= 1` root atom in `runtime.cljc` & `sim.cljc`)."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell :as shell]
            #?(:cljs [bitecho.shell.browser-shell :as browser-shell])
            #?(:clj [bitecho.shell.jvm :as jvm-shell])
            #?(:cljs [bitecho.shell.node :as node-shell])
            [bitecho.shell.sim :as sim]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.streamlet.core :as streamlet]
            #?(:clj [clojure.string :as str])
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
        ;; ZERO ephemeral or forbidden secret keys ever written to state.fressian!
        (is (empty? (schema/find-forbidden-persist-keys decoded)))
        (is (not (contains? decoded :ephemeral)))
        (is (not (contains? decoded :kernel/generations)))
        (is (not (contains? decoded :persist)))
        (is (not (contains? decoded :pending-sends)))
        (is (not (contains? decoded :crypto-results)))
        ;; Real v0.23.28 streamlet.core/cast-vote downgrade check on decoded disk state (Lumen L1)
        (let [kp (crypto/generate-keypair)
              v28-state (merge {:blocks {}
                                :notarized-blocks #{}
                                :keypair {:public (:public-key kp) :private (:private-key kp)}}
                               decoded)
              blk-dup (streamlet/->Block 300001 "genesis" [] "proposer")
              blk-fresh (streamlet/->Block 300002 "genesis" [] "proposer")]
          (is (nil? (streamlet/cast-vote v28-state blk-dup)) "v0.23.28 must refuse to double-vote persisted epoch 300001")
          (is (some? (streamlet/cast-vote v28-state blk-fresh)) "v0.23.28 must sign fresh epoch 300002"))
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

(deftest sc4-m1-m2-l2-hardening-prop-test
  (testing "Axiom+Lumen M1: strip-ephemeral-for-disk enforced at SimShell persist boundary (secret/ephemeral payloads fail-closed with :persist/failed and never write to disk)"
    (let [sh (sim/create-sim-shell {:persist-mode :auto})
          rt (runtime/create-runtime {:epoch 1 :voted-epochs #{}} sh)
          enq-events (atom [])]
      (shell/exec-effects!
       sh
       [{:fx/type :fx/persist
         :op :save-root
         :gen 1
         :seq 1
         :durable {:epoch 2 :privkey "TOP-SECRET" :ephemeral {:leak true}}}]
       #(swap! enq-events into %))
      (is (nil? (sim/last-persisted-bytes sh)))
      (is (= :persist/failed (:op (first @enq-events))))
      (is (= :secret-persist-rejected (:error (first @enq-events))))
      ;; Direct runtime :vote/propose never leaks secrets even if durable somehow held one
      (let [st-bad (assoc-in (runtime/init-runtime-state {:epoch 1}) [:durable :mlkem768-dk] "SECRET")
            [st-after fx] (runtime/request-durable-vote
                           st-bad
                           {:op :vote/propose
                            :epoch 2
                            :vote-envelope {:type :streamlet/vote :epoch 2}})]
        (is (not-any? #(= :fx/persist (:fx/type %)) fx))
        (is (= 1 (get-in st-after [:diagnostics :causes :secret-persist-rejected]))))
      (is (some? rt))))

  (testing "Axiom+Lumen M2: request-durable-vote rejects nil/non-map :vote-envelope and mismatched (:epoch event) vs (:epoch :vote-envelope) fail-closed"
    (let [res (tc/quick-check
               30
               (prop/for-all [ep1 (gen/choose 1 100)
                              delta (gen/choose 1 50)]
                             (let [ep2 (+ ep1 delta)
                                   st0 (runtime/init-runtime-state {:epoch 0 :voted-epochs #{}})
                                   [st-nil fx-nil] (runtime/request-durable-vote
                                                    st0
                                                    {:op :vote/propose :epoch ep1 :vote-envelope nil})
                                   [st-mis fx-mis] (runtime/request-durable-vote
                                                    st0
                                                    {:op :vote/propose
                                                     :epoch ep1
                                                     :vote-envelope {:type :streamlet/vote :epoch ep2}})]
                               (and (not-any? #(= :fx/persist (:fx/type %)) fx-nil)
                                    (= 1 (get-in st-nil [:diagnostics :causes :invalid-vote-envelope]))
                                    (not-any? #(= :fx/persist (:fx/type %)) fx-mis)
                                    (= 1 (get-in st-mis [:diagnostics :causes :vote-epoch-mismatch]))
                                    (empty? (get-in st-mis [:durable :voted-epochs])))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res))))

  (testing "Axiom+Lumen L2: SimShell catches encode exceptions and delivers :persist/failed (no silent stall)"
    (let [sh (sim/create-sim-shell {:persist-mode :auto})
          enq (atom [])]
      ;; Unencodable function value inside durable triggers fressian encode error
      (shell/exec-effects!
       sh
       [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:bad-fn (fn [] nil)}}]
       #(swap! enq into %))
      (is (nil? (sim/last-persisted-bytes sh)))
      (is (= :persist/failed (:op (first @enq))))
      (is (= :persist-encode-failed (:error (first @enq))))))

  #?(:clj
     (testing "Axiom+Lumen L2: oversized BigInt epoch fails closed with :invalid-vote-epoch instead of throwing"
       (let [st0 (runtime/init-runtime-state {:epoch 0 :voted-epochs #{}})
             [st-big fx-big] (runtime/request-durable-vote
                              st0
                              {:op :vote/propose
                               :epoch 99999999999999999999N
                               :vote-envelope {:type :streamlet/vote :epoch 99999999999999999999N}})]
         (is (not-any? #(= :fx/persist (:fx/type %)) fx-big))
         (is (= 1 (get-in st-big [:diagnostics :causes :invalid-vote-epoch])))))))

#?(:clj
   (deftest jvm-shell-atomic-fsync-sc4-and-atom-budget-test
     (testing "BIP-048 Wave 2 JvmShell: real atomic FileChannel.force + ATOMIC_MOVE + parent-dir fsync, fail-closed on nil :state-file (M1), secret rejection & IO failure (L3), and crash/restart double-vote refusal"
       ;; M1: nil :state-file MUST fail closed with :missing-state-file (never silent :persist/saved)
       (let [nil-sh (jvm-shell/create-jvm-shell {})
             nil-enq (atom [])]
         (shell/exec-effects!
          nil-sh
          [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :voted-epochs #{1}}}]
          #(swap! nil-enq into %))
         (is (= :persist/failed (:op (first @nil-enq))))
         (is (= :missing-state-file (:error (first @nil-enq))))
         (is (nil? (jvm-shell/load-durable-state nil))))
       (let [tmp-dir (.toFile (java.nio.file.Files/createTempDirectory "bitecho-jvmshell-test" (make-array java.nio.file.attribute.FileAttribute 0)))
             state-file (java.io.File. tmp-dir "state.fressian")
             secret-file (java.io.File. tmp-dir "secret-state.fressian")]
         (try
           ;; L3: forbidden secret key fails closed without creating disk file
           (let [sec-sh (jvm-shell/create-jvm-shell {:state-file (.getAbsolutePath secret-file)})
                 sec-enq (atom [])]
             (shell/exec-effects!
              sec-sh
              [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :privkey "SECRET"}}]
              #(swap! sec-enq into %))
             (is (= :persist/failed (:op (first @sec-enq))))
             (is (= :secret-persist-rejected (:error (first @sec-enq))))
             (is (not (.exists secret-file))))
           ;; L3: unwritable target directory fails closed with :persist-io-failed
           (let [bad-sh (jvm-shell/create-jvm-shell {:state-file (.getAbsolutePath tmp-dir)})
                 bad-enq (atom [])]
             (shell/exec-effects!
              bad-sh
              [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1}}]
              #(swap! bad-enq into %))
             (is (= :persist/failed (:op (first @bad-enq))))
             (is (= :persist-io-failed (:error (first @bad-enq)))))
           (let [jsh (jvm-shell/create-jvm-shell {:state-file (.getAbsolutePath state-file)})
                 rt (runtime/create-runtime {:epoch 500 :voted-epochs #{499}} jsh)]
             (runtime/enqueue-events!
              rt
              [{:op :vote/propose
                :ingress :shell
                :genesis-cid sample-genesis-cid
                :epoch 501
                :block-hash "blk-501"
                :stream-id "bft-mesh"
                :vote-envelope {:type :streamlet/vote :epoch 501 :block-hash "blk-501"}}])
             (is (.exists state-file) "state.fressian must exist on disk")
             (is (= 1 (count (jvm-shell/sent-stream-frames jsh))))
             ;; Reboot fresh runtime from on-disk state.fressian and verify double-vote refusal
             (let [disk-map (jvm-shell/load-durable-state (.getAbsolutePath state-file))
                   rt2 (runtime/create-runtime disk-map jsh)]
               (is (= #{499 501} (set (:voted-epochs disk-map))))
               (is (empty? (schema/find-forbidden-persist-keys disk-map)))
               (runtime/enqueue-events!
                rt2
                [{:op :vote/propose
                  :ingress :shell
                  :genesis-cid sample-genesis-cid
                  :epoch 501
                  :block-hash "blk-501-equiv"
                  :stream-id "bft-mesh"
                  :vote-envelope {:type :streamlet/vote :epoch 501 :block-hash "blk-501-equiv"}}])
               (is (= 1 (count (jvm-shell/sent-stream-frames jsh))) "Rebooted JvmShell runtime must never double-vote")
               (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented])))))
           (finally
             (.delete state-file)
             (.delete secret-file)
             (.delete tmp-dir)))))))

#?(:cljs
   (deftest node-shell-atomic-fsync-sc4-and-fail-closed-test
     (testing "BIP-048 Wave 2 NodeShell: atomic fsync + rename state.fressian on Node.js, nil :state-file fail-closed, secret rejection, and crash/restart double-vote refusal"
       (let [fs (js/require "node:fs")
             os (js/require "node:os")
             path (js/require "node:path")
             tmp-dir (.mkdtempSync fs (.join path (.tmpdir os) "bitecho-nodeshell-test-"))
             state-file (.join path tmp-dir "state.fressian")
             secret-file (.join path tmp-dir "secret.fressian")]
         (try
           ;; Nil :state-file fails closed
           (let [nil-sh (node-shell/create-node-shell {})
                 nil-enq (atom [])]
             (shell/exec-effects!
              nil-sh
              [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :voted-epochs #{1}}}]
              #(swap! nil-enq into %))
             (is (= :persist/failed (:op (first @nil-enq))))
             (is (= :missing-state-file (:error (first @nil-enq))))
             (is (nil? (node-shell/load-durable-state nil))))
           ;; Secret key rejected fail-closed without writing file
           (let [sec-sh (node-shell/create-node-shell {:state-file secret-file})
                 sec-enq (atom [])]
             (shell/exec-effects!
              sec-sh
              [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :privkey "SECRET"}}]
              #(swap! sec-enq into %))
             (is (= :persist/failed (:op (first @sec-enq))))
             (is (= :secret-persist-rejected (:error (first @sec-enq))))
             (is (not (.existsSync fs secret-file))))
           ;; Allow-memory-only opt-in succeeds without :state-file
           (let [mem-sh (node-shell/create-node-shell {:allow-memory-only? true})
                 mem-enq (atom [])]
             (shell/exec-effects!
              mem-sh
              [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :voted-epochs #{1}}}]
              #(swap! mem-enq into %))
             (is (= :persist/saved (:op (first @mem-enq)))))
           ;; Unwritable target directory fails closed with :persist-io-failed
           (let [bad-sh (node-shell/create-node-shell {:state-file tmp-dir})
                 bad-enq (atom [])]
             (shell/exec-effects!
              bad-sh
              [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1}}]
              #(swap! bad-enq into %))
             (is (= :persist/failed (:op (first @bad-enq))))
             (is (= :persist-io-failed (:error (first @bad-enq)))))
           ;; Monotonic floor union (Axiom M2): shrunk :voted-epochs must NEVER regress persisted epochs on disk
           (let [floor-file (.join path tmp-dir "mono-floor.fressian")
                 msh (node-shell/create-node-shell {:state-file floor-file
                                                    :strict-dir-fsync? true
                                                    :initial-voted-epochs #{598 599}})]
             (is (true? (:ok? (node-shell/persist-durable-barrier! msh {:epoch 600 :voted-epochs #{600}}))))
             (is (true? (:ok? (node-shell/persist-durable-barrier! msh {:epoch 601 :voted-epochs #{601}}))))
             (let [disk-floor (node-shell/load-durable-state floor-file)]
               (is (= #{598 599 600 601} (set (:voted-epochs disk-floor))))))
           ;; Real SC-4 persist-before-vote + crash/restart double-vote refusal
           (let [nsh (node-shell/create-node-shell {:state-file state-file})
                 rt (runtime/create-runtime {:epoch 600 :voted-epochs #{599}} nsh)]
             (runtime/enqueue-events!
              rt
              [{:op :vote/propose
                :ingress :shell
                :genesis-cid sample-genesis-cid
                :epoch 601
                :block-hash "blk-601"
                :stream-id "bft-mesh"
                :vote-envelope {:type :streamlet/vote :epoch 601 :block-hash "blk-601"}}])
             (is (.existsSync fs state-file) "state.fressian must exist on disk")
             (is (= 1 (count (node-shell/sent-stream-frames nsh))))
             (let [disk-map (node-shell/load-durable-state state-file)
                   rt2 (runtime/create-runtime disk-map nsh)]
               (is (= #{599 601} (set (:voted-epochs disk-map))))
               (is (empty? (schema/find-forbidden-persist-keys disk-map)))
               (runtime/enqueue-events!
                rt2
                [{:op :vote/propose
                  :ingress :shell
                  :genesis-cid sample-genesis-cid
                  :epoch 601
                  :block-hash "blk-601-equiv"
                  :stream-id "bft-mesh"
                  :vote-envelope {:type :streamlet/vote :epoch 601 :block-hash "blk-601-equiv"}}])
               (is (= 1 (count (node-shell/sent-stream-frames nsh))) "Rebooted NodeShell runtime must never double-vote")
               (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented])))))
           (finally
             (.rmSync fs tmp-dir #js {:recursive true :force true})))))))

(deftest sc4-validator-vote-floor-helpers-and-wiring-test
  (testing "Pure SC-4 validator vote-shaped-command?, vote-command-epoch, and merge-voted-floor-into-state prevent double-vote when 60s snapshot lags behind voted-floor.fressian"
    (is (true? (runtime/vote-shaped-command? {:type :send-vote :vote {:epoch 42}})))
    (is (true? (runtime/vote-shaped-command? {:type :send-propose :block {:epoch nil}})))
    (is (false? (runtime/vote-shaped-command? {:type :send-gossip :payload {}})))
    (is (= 42 (runtime/vote-command-epoch {:type :send-vote :vote {:epoch 42 :block-hash "b42"}})))
    (is (= 43 (runtime/vote-command-epoch {:type :send-propose :block {:epoch 43 :parent-hash "genesis"}})))
    (is (nil? (runtime/vote-command-epoch {:type :send-gossip :payload {}})))
    (let [kp (crypto/generate-keypair)
          stale-snap {:epoch 100
                      :voted-epochs #{99 100}
                      :blocks {}
                      :notarized-blocks #{}
                      :keypair {:public (:public-key kp) :private (:private-key kp)}}
          floor-disk {:epoch 101 :voted-epochs #{100 101}}
          merged (runtime/merge-voted-floor-into-state stale-snap floor-disk)
          blk-101 (streamlet/->Block 101 "genesis" [] "proposer")
          blk-102 (streamlet/->Block 102 "genesis" [] "proposer")]
      (is (= #{99 100 101} (:voted-epochs merged)))
      (is (nil? (streamlet/cast-vote merged blk-101)) "Merged floor must refuse double-vote on epoch 101 even when 60s snapshot was at 100")
      (is (some? (streamlet/cast-vote merged blk-102)) "Merged floor must allow fresh epoch 102")))

  #?(:clj
     (testing "Live SC-4 wiring in full_node_main.cljs and NodeShell wx+write-loop hardening"
       (let [fnm (slurp "src/bitecho/full_node_main.cljs")
             node-src (slurp "src/bitecho/shell/node.cljs")]
         (is (str/includes? fnm "merge-voted-floor-into-state"))
         (is (str/includes? fnm ":sc4-vote-persist-failed"))
         (is (str/includes? fnm ":sc4-vote-barrier-missing"))
         (is (str/includes? fnm ":sc4-vote-floor-corrupt-halt"))
         (is (str/includes? fnm ":strict-dir-fsync? true"))
         (is (str/includes? fnm "vote-barrier-shell"))
         (is (str/includes? node-src "\"wx\""))
         (is (str/includes? node-src "EEXIST"))))))

#?(:cljs
   (deftest browser-shell-sc4-persist-and-fail-closed-test
     (testing "BIP-048 Wave 2 BrowserShell: IShell 6 families, fail-closed on nil :storage-key, secret rejection, adapter throw -> :persist/failed, and SC-4 crash/restart double-vote refusal"
       ;; Nil :storage-key fails closed
       (let [nil-sh (browser-shell/create-browser-shell {})
             nil-enq (atom [])]
         (shell/exec-effects!
          nil-sh
          [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :voted-epochs #{1}}}]
          #(swap! nil-enq into %))
         (is (= :persist/failed (:op (first @nil-enq))))
         (is (= :missing-storage-key (:error (first @nil-enq)))))
       ;; Secret key rejected fail-closed before adapter write
       (let [writes (atom 0)
             adapter {:save! (fn [_k _bytes] (swap! writes inc))
                      :load (fn [_k] nil)}
             sec-sh (browser-shell/create-browser-shell {:storage-key "bitecho-browser-state-v1"
                                                         :persist-adapter adapter})
             sec-enq (atom [])]
         (shell/exec-effects!
          sec-sh
          [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1 :privkey "SECRET"}}]
          #(swap! sec-enq into %))
         (is (= :persist/failed (:op (first @sec-enq))))
         (is (= :secret-persist-rejected (:error (first @sec-enq))))
         (is (= 0 @writes)))
       ;; Throwing persist adapter fails closed with :persist/failed
       (let [bad-sh (browser-shell/create-browser-shell {:storage-key "bitecho-browser-state-v1"
                                                         :persist-adapter {:save! (fn [_ _] (throw (js/Error. "quota-exceeded")))
                                                                           :load (fn [_] nil)}})
             bad-enq (atom [])]
         (shell/exec-effects!
          bad-sh
          [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:epoch 1}}]
          #(swap! bad-enq into %))
         (is (= :persist/failed (:op (first @bad-enq))))
         (is (= :persist-io-failed (:error (first @bad-enq)))))
       ;; Real SC-4 persist-before-vote + crash/restart double-vote refusal via pluggable adapter
       (let [store (atom {})
             adapter {:save! (fn [k bytes] (swap! store assoc k bytes))
                      :load (fn [k] (get @store k))}
             bsh (browser-shell/create-browser-shell {:storage-key "bitecho-browser-state-v1"
                                                      :persist-adapter adapter})
             rt (runtime/create-runtime {:epoch 700 :voted-epochs #{699}} bsh)]
         (runtime/enqueue-events!
          rt
          [{:op :vote/propose
            :ingress :shell
            :genesis-cid sample-genesis-cid
            :epoch 701
            :block-hash "blk-701"
            :stream-id "bft-mesh"
            :vote-envelope {:type :streamlet/vote :epoch 701 :block-hash "blk-701"}}])
         (is (= 1 (count (browser-shell/sent-stream-frames bsh))))
         (let [restored (browser-shell/load-durable-state bsh)
               rt2 (runtime/create-runtime restored bsh)]
           (is (= #{699 701} (set (:voted-epochs restored))))
           (is (empty? (schema/find-forbidden-persist-keys restored)))
           (runtime/enqueue-events!
            rt2
            [{:op :vote/propose
              :ingress :shell
              :genesis-cid sample-genesis-cid
              :epoch 701
              :block-hash "blk-701-equiv"
              :stream-id "bft-mesh"
              :vote-envelope {:type :streamlet/vote :epoch 701 :block-hash "blk-701-equiv"}}])
           (is (= 1 (count (browser-shell/sent-stream-frames bsh))))
           (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented])))))

       (testing "Patch 9 M1: async/Promise :save! adapter fails closed with :async-adapter-unsupported (zero :persist/saved)"
         (let [events (atom [])
               async-adapter {:save! (fn [_ _] (js/Promise.resolve true))
                              :load (fn [_] nil)}
               bsh (browser-shell/create-browser-shell {:storage-key "bitecho.test.async"
                                                        :persist-adapter async-adapter})]
           (shell/exec-effects!
            bsh
            [{:fx/type :fx/persist :gen 1 :seq 1 :durable {:epoch 10 :voted-epochs #{10}}}]
            (fn [evs] (swap! events into evs)))
           (is (= 1 (count @events)))
           (is (= :persist/failed (:op (first @events))))
           (is (= :async-adapter-unsupported (:error (first @events))))
           (is (some #(= :browser-shell-async-adapter-rejected (:cause %))
                     (:telemetry @(:state-atom bsh))))))

       (testing "Patch 9 M2: monotonic 1024-bounded :voted-epochs floor union & per-principal :storage-key"
         (let [store (atom {})
               adapter {:save! (fn [k u8] (swap! store assoc k u8))
                        :load (fn [k] (get @store k))}
               bsh (browser-shell/create-browser-shell {:principal-id "echp1testprincipal"
                                                        :persist-adapter adapter
                                                        :initial-voted-epochs #{100 101 "bad"}})
               events (atom [])]
           (is (= "bitecho.sc4.durable.echp1testprincipal" (:storage-key @(:state-atom bsh))))
           (is (= #{100 101} (:voted-epochs-floor @(:state-atom bsh))))
           (shell/exec-effects!
            bsh
            [{:fx/type :fx/persist :gen 1 :seq 1 :durable {:epoch 102 :voted-epochs #{102}}}]
            (fn [evs] (swap! events into evs)))
           (is (= :persist/saved (:op (first @events))))
           (let [loaded (browser-shell/load-durable-state bsh)]
             (is (= #{100 101 102} (:voted-epochs loaded))))
           (let [huge (set (range 1 1200))]
             (shell/exec-effects!
              bsh
              [{:fx/type :fx/persist :gen 1 :seq 2 :durable {:epoch 1199 :voted-epochs huge}}]
              (fn [_] nil))
             (let [loaded (browser-shell/load-durable-state bsh)]
               (is (= 1024 (count (:voted-epochs loaded))))
               (is (contains? (:voted-epochs loaded) 1199))
               (is (not (contains? (:voted-epochs loaded) 1)))))))

       (testing "Patch 9 L1/L2: hook exception isolation, unknown :fx/type diagnose, :allow-memory-only?, bounded CAS, and load-durable-state forbidden-key throw"
         (let [events (atom [])
               bsh (browser-shell/create-browser-shell
                    {:allow-memory-only? true
                     :on-stream-send (fn [_] (throw (js/Error. "stream-hook-boom")))
                     :on-telemetry (fn [_] (throw (js/Error. "telemetry-hook-boom")))})]
           (shell/exec-effects!
            bsh
            [{:fx/type :fx/stream :stream-id "s1" :payload {:a 1}}
             {:fx/type :fx/telemetry :level :info :cause :probe}
             {:fx/type :fx/unknown-kind :foo 1}
             {:fx/type :fx/persist :gen 1 :seq 1 :durable {:epoch 5 :voted-epochs #{5}}}]
            (fn [evs] (swap! events into evs)))
           (is (= 1 (count (browser-shell/sent-stream-frames bsh))))
           (is (= :persist/saved (:op (first @events))))
           (let [causes (set (map :cause (:telemetry @(:state-atom bsh))))]
             (is (contains? causes :on-stream-send-hook-failed))
             (is (contains? causes :on-telemetry-hook-failed))
             (is (contains? causes :unknown-fx-type))))
         (let [bad-bytes (fressian/encode-canonical {:epoch 1 :private-key "secret"})
               bsh-bad (browser-shell/create-browser-shell
                        {:storage-key "bitecho.test.secret"
                         :persist-adapter {:save! (fn [_ _] nil)
                                           :load (fn [_] bad-bytes)}})]
           (is (thrown? js/Error (browser-shell/load-durable-state bsh-bad)))
           (is (some #(= :browser-shell-load-durable-failed (:cause %))
                     (:telemetry @(:state-atom bsh-bad)))))
         ;; Patch 9 L1/L2 follow-up: repeat load-failed diagnose, blank storage-key fallback, charset validation, CAS eviction diagnose
         (let [bad-bytes (fressian/encode-canonical {:epoch 1 :private-key "secret"})
               bsh-rep (browser-shell/create-browser-shell
                        {:storage-key ""
                         :principal-id "echp1validprincipal"
                         :persist-adapter {:save! (fn [_ _] nil)
                                           :load (fn [_] bad-bytes)}})]
           (is (= "bitecho.sc4.durable.echp1validprincipal" (:storage-key @(:state-atom bsh-rep))))
           (is (nil? (browser-shell/principal-storage-key "bad/principal id")))
           (is (thrown? js/Error (browser-shell/load-durable-state bsh-rep)))
           (is (thrown? js/Error (browser-shell/load-durable-state bsh-rep)))
           (is (= 2 (count (filter #(= :browser-shell-load-durable-failed (:cause %))
                                   (:telemetry @(:state-atom bsh-rep)))))))
         (let [bsh-cas (browser-shell/create-browser-shell {:allow-memory-only? true})]
           (shell/exec-effects!
            bsh-cas
            (mapv (fn [i] {:fx/type :fx/cas :op :put-chunk :cid (str "cid-" i) :bytes [i]})
                  (range 258))
            (fn [_] nil))
           (is (= 256 (count (:cas @(:state-atom bsh-cas)))))
           (is (= 2 (count (filter #(= :browser-shell-cas-evicted (:cause %))
                                   (:telemetry @(:state-atom bsh-cas)))))))))))

(deftest lumen0198-config-pointer-public-blob-acl-prop-test
  (testing "lumen-0198: extract-config-pointer-public-cids & resolve-public-config-asset-cids admit public config/* deploy assets while rejecting private/non-config/malformed CIDs fail-closed"
    (let [hex-char-gen (gen/elements (vec "0123456789abcdef"))
          cid-gen (gen/fmap #(apply str %) (gen/vector hex-char-gen 64))
          res (tc/quick-check
               40
               (prop/for-all [ln-cid cid-gen
                              fn-cid cid-gen
                              br-cid cid-gen
                              priv-cid cid-gen
                              man-cid cid-gen
                              priv-man-cid cid-gen]
                             (let [pub-manifest (pr-str {:code-target-cid ln-cid
                                                         :light-node-cid ln-cid
                                                         :full-node-cid fn-cid
                                                         :browser-cid br-cid
                                                         :bogus-cid "not-a-cid"})
                                   priv-manifest (pr-str {:light-node-cid priv-cid})
                                   inst {:subnet-id "bitecho.org/infra"
                                         :pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                                    {:pointer/subnet "bitecho.org/infra"
                                                     :pointer/path "config/devnet/canary.edn"
                                                     :pointer/target man-cid}
                                                    ["bitecho.org/dev" "config/devnet/canary.edn"]
                                                    {:pointer/subnet "bitecho.org/dev"
                                                     :pointer/path "config/devnet/canary.edn"
                                                     :pointer/target priv-man-cid}}}
                                   blobs {man-cid pub-manifest
                                          priv-man-cid priv-manifest}
                                   pub-cids (core-infra/resolve-public-config-asset-cids inst #(get blobs %))
                                   acl-ln (core-infra/evaluate-blob-read-acl
                                           {:cid ln-cid
                                            :matching-ptrs []
                                            :default-subnet "bitecho.org/infra"
                                            :public-blob-cids pub-cids
                                            :enforce-read-acl? true})
                                   acl-priv (core-infra/evaluate-blob-read-acl
                                             {:cid priv-cid
                                              :matching-ptrs []
                                              :default-subnet "bitecho.org/infra"
                                              :public-blob-cids pub-cids
                                              :enforce-read-acl? true})
                                   enf-ln (core-infra/evaluate-http-artifact-enforcement
                                           {:method "GET"
                                            :path (str "/artifact/v1/blob/" ln-cid)
                                            :metering-mode :enforce
                                            :public-blob-cids pub-cids})]
                               (and (= #{ln-cid fn-cid br-cid} pub-cids)
                                    (true? (:admitted? acl-ln))
                                    (true? (:admitted? enf-ln))
                                    (or (= priv-cid ln-cid)
                                        (= priv-cid fn-cid)
                                        (= priv-cid br-cid)
                                        (false? (:admitted? acl-priv))))))
               :seed 20261219)]
      (is (:pass? res) (pr-str res)))
    ;; Corrupt / missing manifest EDN must fail closed (return empty set, never throw)
    (let [inst {:subnet-id "bitecho.org/infra"
                :pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "config/devnet/canary.edn"
                            :pointer/target sample-genesis-cid}}}]
      (is (= #{} (core-infra/resolve-public-config-asset-cids inst (constantly "{:broken"))))
      (is (= #{} (core-infra/resolve-public-config-asset-cids inst (constantly nil)))))
    ;; Wave 2.5 Patch 3 (Axiom+Prism M1/L1): immutable manifest-CID cache avoids repeat IO/parse,
    ;; and authoritative [:data :pointers] never resurrects revoked manifests from stale :pointers
    (let [reads (atom 0)
          ln-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          stale-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          man-cid "1111111111111111111111111111111111111111111111111111111111111111"
          stale-man-cid "2222222222222222222222222222222222222222222222222222222222222222"
          inst {:subnet-id "bitecho.org/infra"
                :data {:pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "config/devnet/canary.edn"
                                   :pointer/target man-cid}}}
                :pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "config/devnet/canary.edn"
                            :pointer/target stale-man-cid}
                           ["bitecho.org/infra" "config/devnet/revoked.edn"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "config/devnet/revoked.edn"
                            :pointer/target stale-man-cid}}}
          blobs {man-cid (pr-str {:light-node-cid ln-cid})
                 stale-man-cid (pr-str {:light-node-cid stale-cid})}
          reader (fn [cid] (swap! reads inc) (get blobs cid))
          r1 (core-infra/resolve-public-config-asset-cids-cached inst {} reader)
          r2 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r1) reader)
          r3 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r2) reader)]
      (is (= #{ln-cid} (:cids r1)))
      (is (= #{ln-cid} (:cids r2)))
      (is (= #{ln-cid} (:cids r3)))
      (is (not (contains? (:cids r1) stale-cid)) "stale :pointers must never resurrect revoked manifest")
      (is (= 1 @reads) "immutable manifest CID must be read/parsed exactly once across repeated calls"))))

(deftest public-chunk-manifest-blob-acl-prop-test
  (testing "FIX-PUBLIC-CHUNK-MANIFEST-BLOB-ACL: public config/* :*-manifest-cid and public dist/* BIP-017a chunk manifests admit their chunk CIDs while private chunk manifests remain fail-closed 403"
    (let [hex-char-gen (gen/elements (vec "0123456789abcdef"))
          cid-gen (gen/fmap #(apply str %) (gen/vector hex-char-gen 64))
          chunks-gen (gen/vector cid-gen 1 4)
          sample-owner "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
          mk-manifest (fn [artifact-name chunk-cids total-sha]
                        (let [chunk-size 196608
                              chunks (vec (map-indexed (fn [idx cid]
                                                         {"index" idx
                                                          "size" chunk-size
                                                          "cid" cid})
                                                       chunk-cids))
                              res (chunk-const/build-chunk-manifest
                                   {:artifact-name artifact-name
                                    :content-type "application/octet-stream"
                                    :chunk-size chunk-size
                                    :total-bytes (* chunk-size (count chunks))
                                    :total-sha256 total-sha
                                    :state-owner sample-owner
                                    :chunks chunks})]
                          {:ok? (:ok? res)
                           :blob-cid (:blob-cid res)
                           :jcs-json (:jcs-json res)}))
          res (tc/quick-check
               40
               (prop/for-all [cfg-chunks chunks-gen
                              dist-chunks chunks-gen
                              priv-chunks chunks-gen
                              cfg-total-sha cid-gen
                              dist-total-sha cid-gen
                              priv-total-sha cid-gen
                              cfg-ptr-cid cid-gen]
                             (let [cfg-man (mk-manifest "bitecho-light-node.cjs" cfg-chunks cfg-total-sha)
                                   dist-man (mk-manifest "bitecho-light-node.cjs" dist-chunks dist-total-sha)
                                   priv-man (mk-manifest "secret.bin" priv-chunks priv-total-sha)
                                   cfg-edn (pr-str {:code-target-cid cfg-total-sha
                                                    :light-node-cid cfg-total-sha
                                                    :light-node-manifest-cid (:blob-cid cfg-man)})
                                   inst {:subnet-id "bitecho.org/infra"
                                         :data {:pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                                           {:pointer/subnet "bitecho.org/infra"
                                                            :pointer/path "config/devnet/canary.edn"
                                                            :pointer/target cfg-ptr-cid}
                                                           ["bitecho.org/infra" "dist/bitecho-light-node.cjs"]
                                                           {:pointer/subnet "bitecho.org/infra"
                                                            :pointer/path "dist/bitecho-light-node.cjs"
                                                            :pointer/target (:blob-cid dist-man)}
                                                           ["bitecho.org/dev" "dist/secret.bin"]
                                                           {:pointer/subnet "bitecho.org/dev"
                                                            :pointer/path "dist/secret.bin"
                                                            :pointer/target (:blob-cid priv-man)}}}}
                                   blobs {cfg-ptr-cid cfg-edn
                                          (:blob-cid cfg-man) (:jcs-json cfg-man)
                                          (:blob-cid dist-man) (:jcs-json dist-man)
                                          (:blob-cid priv-man) (:jcs-json priv-man)}
                                   pub-cids (core-infra/resolve-public-config-asset-cids inst #(get blobs %))
                                   expected-pub (into #{cfg-total-sha (:blob-cid cfg-man)}
                                                      (concat cfg-chunks dist-chunks))
                                   all-pub-admitted?
                                   (every? (fn [c]
                                             (and (contains? pub-cids c)
                                                  (true? (:admitted?
                                                          (core-infra/evaluate-blob-read-acl
                                                           {:cid c
                                                            :matching-ptrs []
                                                            :default-subnet "bitecho.org/infra"
                                                            :public-blob-cids pub-cids
                                                            :enforce-read-acl? true})))
                                                  (true? (:admitted?
                                                          (core-infra/evaluate-http-artifact-enforcement
                                                           {:method "GET"
                                                            :path (str "/artifact/v1/blob/" c)
                                                            :metering-mode :enforce
                                                            :public-blob-cids pub-cids})))))
                                           expected-pub)
                                   all-priv-denied?
                                   (every? (fn [c]
                                             (or (contains? expected-pub c)
                                                 (and (not (contains? pub-cids c))
                                                      (false? (:admitted?
                                                               (core-infra/evaluate-blob-read-acl
                                                                {:cid c
                                                                 :matching-ptrs []
                                                                 :default-subnet "bitecho.org/infra"
                                                                 :public-blob-cids pub-cids
                                                                 :enforce-read-acl? true}))))))
                                           (conj priv-chunks (:blob-cid priv-man)))]
                               (and all-pub-admitted? all-priv-denied?)))
               :seed 20261221)]
      (is (:pass? res) (pr-str res)))
    ;; Delayed replication (nil on first call) must NOT poison cache; once present, resolves & caches with zero repeat IO.
    ;; Malformed JSON / wrong version / tampered total_bytes must fail closed (#{}) without throwing.
    (let [c0 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          c1 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          stale-c "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          total-sha "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          sample-owner "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
          man-res (chunk-const/build-chunk-manifest
                   {:artifact-name "bitecho-light-node.cjs"
                    :content-type "application/octet-stream"
                    :chunk-size 196608
                    :total-bytes (* 2 196608)
                    :total-sha256 total-sha
                    :state-owner sample-owner
                    :chunks [{"index" 0 "size" 196608 "cid" c0}
                             {"index" 1 "size" 196608 "cid" c1}]})
          stale-res (chunk-const/build-chunk-manifest
                     {:artifact-name "stale.cjs"
                      :content-type "application/octet-stream"
                      :chunk-size 196608
                      :total-bytes 196608
                      :total-sha256 stale-c
                      :state-owner sample-owner
                      :chunks [{"index" 0 "size" 196608 "cid" stale-c}]})
          man-cid (:blob-cid man-res)
          stale-man-cid (:blob-cid stale-res)
          cfg-cid "1111111111111111111111111111111111111111111111111111111111111111"
          inst {:subnet-id "bitecho.org/infra"
                :data {:pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "config/devnet/canary.edn"
                                   :pointer/target cfg-cid}
                                  ["bitecho.org/infra" "dist/bitecho-light-node.cjs"]
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "dist/bitecho-light-node.cjs"
                                   :pointer/target man-cid}}}
                :pointers {["bitecho.org/infra" "dist/bitecho-light-node.cjs"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "dist/bitecho-light-node.cjs"
                            :pointer/target stale-man-cid}}}
          blobs-atom (atom {cfg-cid (pr-str {:light-node-cid total-sha
                                             :light-node-manifest-cid man-cid})
                            stale-man-cid (:jcs-json stale-res)})
          reads (atom 0)
          reader (fn [cid] (swap! reads inc) (get @blobs-atom cid))
          ;; Call 1: manifest blob not yet replicated -> cfg-cid resolved, chunks missing, man-cid NOT cached as empty
          r1 (core-infra/resolve-public-config-asset-cids-cached inst {} reader)]
      (is (= #{total-sha man-cid} (:cids r1)))
      ;; Now manifest blob finishes replicating
      (swap! blobs-atom assoc man-cid (:jcs-json man-res))
      (let [r2 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r1) reader)
            reads-after-r2 @reads
            r3 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r2) reader)]
        (is (= #{total-sha man-cid c0 c1} (:cids r2)))
        (is (= #{total-sha man-cid c0 c1} (:cids r3)))
        (is (not (contains? (:cids r2) stale-c)) "stale :pointers must never resurrect revoked chunk manifests")
        (is (= reads-after-r2 @reads) "cached chunk manifest must incur zero repeat disk IO"))
      ;; Malformed / tampered chunk manifests fail closed
      (is (= #{} (core-infra/extract-chunk-manifest-public-cids "{not-json")))
      (is (= #{} (core-infra/extract-chunk-manifest-public-cids "{\"version\":2,\"chunks\":[]}")))
      (is (= #{} (core-infra/extract-chunk-manifest-public-cids nil))))))

#?(:clj
   (deftest sc1-wave2-static-atom-purity-ci-gate-test
     (testing "SC-1 CI gate: shell.cljc has 0 atoms; runtime.cljc, shell/sim.cljc, shell/jvm.clj, shell/node.cljs, and shell/browser_shell.cljs each have <= 1 root atom and 0 wall-clock/unseeded-rand calls"
       (let [shell-src (slurp "src/bitecho/shell.cljc")
             rt-src (slurp "src/bitecho/runtime.cljc")
             sim-src (slurp "src/bitecho/shell/sim.cljc")
             jvm-src (slurp "src/bitecho/shell/jvm.clj")
             node-src (slurp "src/bitecho/shell/node.cljs")
             browser-src (slurp "src/bitecho/shell/browser_shell.cljs")]
         (is (= 0 (count (re-seq #"\(\s*atom\b" shell-src))) "shell.cljc must have 0 atoms")
         (is (<= (count (re-seq #"\(\s*atom\b" rt-src)) 1) "runtime.cljc must have <= 1 root atom")
         (is (<= (count (re-seq #"\(\s*atom\b" sim-src)) 1) "shell/sim.cljc must have <= 1 root atom")
         (is (<= (count (re-seq #"\(\s*atom\b" jvm-src)) 1) "shell/jvm.clj must have <= 1 root atom")
         (is (<= (count (re-seq #"\(\s*atom\b" node-src)) 1) "shell/node.cljs must have <= 1 root atom")
         (is (<= (count (re-seq #"\(\s*atom\b" browser-src)) 1) "shell/browser_shell.cljs must have <= 1 root atom")
         (doseq [[label src] [["shell.cljc" shell-src]
                              ["runtime.cljc" rt-src]
                              ["shell/sim.cljc" sim-src]
                              ["shell/jvm.clj" jvm-src]
                              ["shell/node.cljs" node-src]
                              ["shell/browser_shell.cljs" browser-src]]]
           (is (not (re-find #"System/currentTimeMillis|js/Date\.now|\.now\s+js/Date" src))
               (str label " must have 0 wall-clock calls"))
           (is (not (re-find #"\(\s*rand\b|\(\s*rand-int\b|\(\s*rand-nth\b" src))
               (str label " must have 0 unseeded rand calls")))))))
