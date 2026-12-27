(ns bitecho.d57-bip028-phase3-jvm-shells-test
  "BIP-028 Phase 3 (JVM Shells + Layer 2 Telemetry + 60s CAS-Retry Instrumentation + CI Atom Inventory):
   Strict-TDD generative and static/lifecycle contract tests."
  (:require [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [bitecho.shell.light-node :as jvm-light])
            #?(:clj [bitecho.shell.mesh :as jvm-mesh])
            #?(:clj [bitecho.shell.persistence :as jvm-persistence])
            #?(:clj [clojure.java.io :as io])
            #?(:cljs [bitecho.full-node-main :as full-node-main])))

#?(:clj
   (def ^:private known-top-level-atom-inventory
     "BIP-028 Phase 3 CI Atom-Inventory Allowlist:
      Every top-level `(def`/`(defonce` `(atom ...)` under `src/bitecho/` MUST be
      explicitly inventoried here. Adding an uninventoried top-level atom fails CI."
     {"src/bitecho/browser_main.cljs"
      #{"browser-runtime-atom"}
      "src/bitecho/full_node_main.cljs"
      #{"runtime-metrics-atom"}
      "src/bitecho/node_main.cljs"
      #{"process-runtime-atom"}
      "src/bitecho/shell/browser.cljc"
      #{"browser-storage-runtime-atom"}
      "src/bitecho/shell/http.clj"
      #{"default-http-runtime-atom"}
      "src/bitecho/shell/light_node.clj"
      #{"jvm-light-runtime-atom"}
      "src/bitecho/shell/light_node_shared.cljc"
      #{"storage-rpc-req-seq"}
      "src/bitecho/shell/mesh.clj"
      #{"jvm-mesh-runtime-atom"}
      "src/bitecho/shell/persistence.clj"
      #{"last-saved-snapshots"}
      "src/bitecho/shell/tracker_fold.clj"
      #{"read-auth-nonce-seq"}}))

(deftest prop-cas-retry-60s-window-invariants
  (testing "60s CAS-retry sliding window maintains monotonic totals, prunes stale >60s samples, and emits :cas-retry-high-contention"
    (let [step-gen (gen/tuple (gen/choose 0 15000)
                              (gen/choose 1 12))
          prop-fn
          (prop/for-all
           [steps (gen/vector step-gen 1 40)
            threshold (gen/choose 2 20)]
           (loop [w (state-root/init-cas-retry-window {:high-contention-threshold threshold})
                  now-ms 100000
                  expected-total 0
                  remaining steps]
             (if (empty? remaining)
               (let [stats (state-root/cas-retry-stats w now-ms)]
                 (and (= expected-total (:total-retries stats))
                      (>= (:retries-60s stats) 0)
                      (<= (:retries-60s stats) expected-total)))
               (let [[dt attempts] (first remaining)
                     next-now (+ now-ms dt)
                     retries (max 0 (dec attempts))
                     [w' effs] (state-root/record-cas-retry w next-now attempts :state/test)
                     stats (state-root/cas-retry-stats w' next-now)
                     next-total (+ expected-total retries)
                     expected-diag? (and (pos? retries)
                                         (>= (:retries-60s stats) threshold))]
                 (if (and (= next-total (:total-retries stats))
                          (<= (:retries-60s stats) next-total)
                          (every? #(>= (:ts %) (- next-now state-root/default-cas-retry-window-ms))
                                  (:events w'))
                          (= expected-diag?
                             (boolean (some #(= :cas-retry-high-contention (:reason %)) effs))))
                   (recur w' next-now next-total (rest remaining))
                   false)))))
          res (tc/quick-check 50 prop-fn)]
      (is (:pass? res) (pr-str res)))))

(deftest prop-atom-inventory-scanner-and-checker
  (testing "Pure scan-top-level-atoms extracts top-level def/defonce atoms, ignores comments, and check-atom-inventory fails closed on uninventoried atoms"
    (let [sym-gen (gen/fmap #(str "atom-" %) (gen/choose 1 999))
          prop-fn
          (prop/for-all
           [names (gen/vector-distinct sym-gen {:min-elements 1 :max-elements 6})
            use-defonce? gen/boolean
            has-extra? gen/boolean]
           (let [def-kw (if use-defonce? "defonce" "def")
                 src (str ";; (def commented-out (atom {}))\n"
                          (str/join "\n"
                                    (map #(str "(" def-kw " ^:private " % "\n  \"doc\"\n  (atom {}))")
                                         names))
                          (when has-extra?
                            "\n(def rogue-uninventoried-atom (atom 0))"))
                 discovered (state-root/scan-top-level-atoms src)
                 expected-set (cond-> (set names)
                                has-extra? (conj "rogue-uninventoried-atom"))
                 chk (state-root/check-atom-inventory {"src/example.clj" discovered}
                                                      {"src/example.clj" (set names)})]
             (and (= expected-set discovered)
                  (= (not has-extra?) (:ok? chk))
                  (if has-extra?
                    (= [["src/example.clj" "rogue-uninventoried-atom"]] (:uninventoried chk))
                    (empty? (:uninventoried chk))))))
          res (tc/quick-check 40 prop-fn)]
      (is (:pass? res) (pr-str res)))))

(deftest test-statusz-layer2-memory-telemetry-contract
  (testing "merge-full-node-statusz-contract preserves Layer 2 heap_spaces and jvm_buffer_pools in both keyword and string modes"
    (let [heap-spaces [{:space_name "old_space" :space_size 33554432 :space_used_size 16777216 :space_available_size 16777216 :physical_space_size 33554432}]
          jvm-pools [{:name "direct" :count 12 :memory_used_bytes 65536 :total_capacity_bytes 65536}]
          kw-res (status-core/merge-full-node-statusz-contract
                  {:memory {:array_buffers_bytes 1024
                            :external_bytes 2048
                            :heap_spaces heap-spaces
                            :jvm_buffer_pools jvm-pools}}
                  {:off-heap-attribution {:array-buffers-bytes 1024
                                          :external-bytes 2048
                                          :unattributed-rss-bytes-heuristic 4096}})
          str-res (status-core/merge-full-node-statusz-contract
                   {"memory" {"array_buffers_bytes" 1024
                              "external_bytes" 2048
                              "heap_spaces" heap-spaces
                              "jvm_buffer_pools" jvm-pools}}
                   {:off-heap-attribution {:array-buffers-bytes 1024
                                           :external-bytes 2048
                                           :unattributed-rss-bytes-heuristic 4096}})]
      (is (= heap-spaces (get-in kw-res [:memory :heap_spaces])))
      (is (= jvm-pools (get-in kw-res [:memory :jvm_buffer_pools])))
      (is (= 4096 (get-in kw-res [:off_heap_attribution "unattributed_rss_bytes_heuristic"])))
      (is (= heap-spaces (get-in str-res ["memory" "heap_spaces"])))
      (is (= jvm-pools (get-in str-res ["memory" "jvm_buffer_pools"])))
      (is (= 4096 (get-in str-res ["off_heap_attribution" "unattributed_rss_bytes_heuristic"]))))))

#?(:clj
   (deftest test-ci-atom-inventory-enforcement
     (testing "BIP-028 Phase 3 CI Atom-Inventory Enforcement: every top-level atom under src/bitecho/ is explicitly inventoried"
       (let [src-dir (io/file "src/bitecho")
             files (->> (file-seq src-dir)
                        (filter #(.isFile ^java.io.File %))
                        (filter #(re-find #"\.(clj|cljs|cljc)$" (.getName ^java.io.File %)))
                        (sort-by #(.getPath ^java.io.File %)))
             discovered (reduce (fn [acc ^java.io.File f]
                                  (let [rel (str/replace (.getPath f) "\\" "/")
                                        atoms (state-root/scan-top-level-atoms (slurp f))]
                                    (if (seq atoms)
                                      (assoc acc rel atoms)
                                      acc)))
                                {}
                                files)
             chk (state-root/check-atom-inventory discovered known-top-level-atom-inventory)]
         (is (true? (:ok? chk))
             (str "CI atom inventory violation! Uninventoried: " (pr-str (:uninventoried chk))
                  " Stale allowlist: " (pr-str (:stale-allowlist chk))))))))

#?(:clj
   (deftest test-phase3-jvm-shells-and-l6-wiring
     (testing "full_node_main.cljs closes Axiom L6 (:shell/mesh-peer-ice-pwds real eviction) and adds V8 getHeapSpaceStatistics"
       (let [src (slurp (io/file "src/bitecho/full_node_main.cljs"))
             srv-shared (slurp (io/file "src/bitecho/shell/server_shared.cljc"))]
         (is (str/includes? src "getHeapSpaceStatistics")
             "full_node_main.cljs must sample V8 getHeapSpaceStatistics for Layer 2 telemetry")
         (is (or (str/includes? src ":heap_spaces")
                 (and (str/includes? src "server-shared/build-full-node-statusz-payload")
                      (str/includes? srv-shared ":heap_spaces")))
             "full_node_main.cljs must surface :heap_spaces in /statusz memory")
         (is (not (str/includes? src "(when (fn? (:evict! entry))"))
             "Axiom L6: :shell/mesh-peer-ice-pwds :registry/destroy! must not look for nonexistent :evict! key on plain entries")))

     (testing "shell/mesh.clj migrates to Registered State Root, reaps idle authenticated agent-conns, bounds peer-ice-pwds, and exposes JVM direct-buffer telemetry"
       (let [src (slurp (io/file "src/bitecho/shell/mesh.clj"))
             srv-shared (slurp (io/file "src/bitecho/shell/server_shared.cljc"))]
         (is (str/includes? src "bitecho.state.root"))
         (is (str/includes? src "state-root/init-state-root"))
         (is (str/includes? src "core-infra/plan-idle-agent-reap")
             "HIGH #1: JVM shell/mesh.clj must reap idle authenticated agent-conns via plan-idle-agent-reap")
         (is (or (str/includes? src "core-infra/put-bounded-peer-ice-pwd")
                 (str/includes? srv-shared "core-infra/put-bounded-peer-ice-pwd"))
             "HIGH #2: JVM shell/mesh.clj must bound peer-ice-pwds via put-bounded-peer-ice-pwd")
         (is (str/includes? src "default-max-agent-conns")
             "JVM shell/mesh.clj must enforce agent-conns admission cap")
         (is (str/includes? src "BufferPoolMXBean")
             "JVM shell/mesh.clj must expose Layer 2 JVM direct-buffer telemetry")))

     (testing "shell/persistence.clj routes save-state-to-disk through state-root/sanitize-state-root-for-persistence"
       (let [src (slurp (io/file "src/bitecho/shell/persistence.clj"))]
         (is (str/includes? src "state-root/sanitize-state-root-for-persistence"))))

     (testing "shell/http.clj migrates to Registered State Root, uses admit-bounded-waiter, cleans up on stop, and exposes JVM direct-buffer telemetry"
       (let [src (slurp (io/file "src/bitecho/shell/http.clj"))]
         (is (str/includes? src "bitecho.state.root"))
         (is (str/includes? src "state-root/init-state-root"))
         (is (str/includes? src "state-root/admit-bounded-waiter"))
         (is (str/includes? src "BufferPoolMXBean"))))

     (testing "shell/light_node.clj migrates to Registered State Root (via shared init-light-state-root), bounds p2p/ingress peers & peer-ice-pwds, and sanitizes persistence"
       (let [src (slurp (io/file "src/bitecho/shell/light_node.clj"))
             shared-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))]
         (is (str/includes? src "bitecho.state.root"))
         (is (or (str/includes? src "state-root/init-state-root")
                 (and (str/includes? src "ln-shared/init-light-state-root")
                      (str/includes? shared-src "state-root/init-state-root"))))
         (is (or (str/includes? src "state-root/admit-bounded-peer")
                 (and (str/includes? src "ln-shared/admit-bounded-peer-entry!")
                      (str/includes? shared-src "state-root/admit-bounded-peer"))))
         (is (str/includes? src "core-infra/put-bounded-peer-ice-pwd"))
         (is (or (str/includes? src "state-root/sanitize-state-root-for-persistence")
                 (str/includes? shared-src "state-root/sanitize-state-root-for-persistence")))))

     (testing "BIP-048 §5.2 :advanced Closure externs: resources/closure-externs.js declares fs/promises/sync methods without duplicates and shell/node.cljs type-hints ^js"
       (let [ext (slurp (io/file "resources/closure-externs.js"))
             nsrc (slurp (io/file "src/bitecho/shell/node.cljs"))
             full-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
             light-build (slurp (io/file "scripts/build-node-light-node.sh"))
             full-build (slurp (io/file "scripts/build-full-node-bundle.sh"))
             decl-names (->> (str/split-lines ext)
                             (keep #(second (re-matches #"^\s*(NodeExterns\.[A-Za-z0-9_]+)\s*=.*$" %))))]
         (is (= (count decl-names) (count (distinct decl-names)))
             (str "resources/closure-externs.js must not contain duplicate NodeExterns assignments: "
                  (vec (keys (filter #(> (val %) 1) (frequencies decl-names))))))
         (doseq [sym ["NodeExterns.promises" "NodeExterns.mkdir" "NodeExterns.writeFile"
                      "NodeExterns.chmod" "NodeExterns.rename" "NodeExterns.unlink"
                      "NodeExterns.resolve" "NodeExterns.close" "NodeExterns.readdirSync"
                      "NodeExterns.mkdtempSync" "NodeExterns.rmSync" "NodeExterns.mkdirSync"
                      "NodeExterns.renameSync" "NodeExterns.unlinkSync" "NodeExterns.fsyncSync"
                      "NodeExterns.openSync" "NodeExterns.writeSync" "NodeExterns.closeSync"
                      "NodeExterns.dirname" "NodeExterns.join" "nodeCrypto.randomBytes"
                      "NodeExterns.getHeapSpaceStatistics" "NodeExterns.memoryUsage"
                      "NodeExterns.execFile" "NodeExterns.copyFile"
                      "NodeExterns.execArgv" "NodeExterns.filename"
                      "force: true"]]
           (is (str/includes? ext sym) (str "Missing Closure extern: " sym)))
         (is (str/includes? nsrc "^js node-fsp"))
         (is (str/includes? nsrc "^js node-fs"))
         (is (str/includes? nsrc "^js node-path"))
         (is (str/includes? nsrc "^js node-crypto"))
         (is (str/includes? full-src "verify-atomic-fs-roundtrip-async!"))
         (is (str/includes? full-build "async_atomic_write_ok"))
         (is (str/includes? light-build "state.fressian")))
       (let [bsrc (slurp (io/file "src/bitecho/shell/browser.cljc"))
             hsrc (str (slurp (io/file "src/bitecho/shell/http.clj")) "\n"
                       (slurp (io/file "src/bitecho/shell/server_shared.cljc")))]
         (is (str/includes? bsrc "IWatchable"))
         (is (str/includes? bsrc "IAtom2"))
         (is (or (str/includes? hsrc "IWatchable") (str/includes? bsrc "IWatchable")))
         (is (or (str/includes? hsrc "IAtom2") (str/includes? bsrc "IAtom2")))
         (is (str/includes? hsrc "CAS retries"))))))

#?(:clj
   (deftest test-phase3-jvm-behavioral-reap-bound-and-telemetry
     (testing "HIGH #1: JVM mesh/reap-idle-anon-agent-conns! reaps BOTH idle anonymous (>=10s) AND idle authenticated (>=300s) agent-conns while preserving active authenticated conns"
       (let [now-ms (System/currentTimeMillis)
             agent-conns (atom {[:anon 1] {:phase :open :generation 1 :created-at (- now-ms 15000) :last-rx-at (- now-ms 15000)}
                                "auth-idle-hex" {:phase :open :generation 1 :created-at (- now-ms 350000) :last-rx-at (- now-ms 350000)}
                                "auth-active-hex" {:phase :open :generation 1 :created-at (- now-ms 350000) :last-rx-at (- now-ms 1000)}})
             reaped (jvm-mesh/reap-idle-anon-agent-conns! agent-conns 10000 300000)]
         (is (= 2 reaped))
         (is (= :down (get-in @agent-conns [[:anon 1] :phase])))
         (is (= :down (get-in @agent-conns ["auth-idle-hex" :phase])))
         (is (= :open (get-in @agent-conns ["auth-active-hex" :phase])))))

     (testing "HIGH #2: light-node/put-bounded-light-ice-pwd! enforces FIFO 512 bound and counts :peer-ice-pwds-evicted"
       (let [pwds (atom {:order []})
             st (atom {:diagnostics {}})]
         (dotimes [i 515]
           (jvm-light/put-bounded-light-ice-pwd! pwds (str "ufrag-" i) (str "pwd-" i) (str "owner-" i) st))
         (is (= 512 (count (:order @pwds))))
         (is (nil? (get @pwds "ufrag-0")))
         (is (= "pwd-514" (get @pwds "ufrag-514")))
         (is (= 3 (get-in @st [:diagnostics :peer-ice-pwds-evicted])))))

     (testing "Layer 2: mesh/sample-jvm-memory-telemetry returns heap + BufferPoolMXBean direct-buffer metrics"
       (let [m (jvm-mesh/sample-jvm-memory-telemetry)]
         (is (pos? (:heap-used-bytes m)))
         (is (>= (:direct-buffer-bytes m) 0))
         (is (vector? (:jvm-buffer-pools m)))))

     (testing "Persistence sanitizer: persistence/strip-unserializable-state strips :shell/* runtime keys"
       (let [cleaned (jvm-persistence/strip-unserializable-state
                      {:epoch 42
                       :shell/http-waiters {:x 1}
                       :shell/registries {:r 2}})]
         (is (= 42 (:epoch cleaned)))
         (is (not (contains? cleaned :shell/http-waiters)))
         (is (not (contains? cleaned :shell/registries)))))

     (testing "Axiom Phase 3 M4: light-node/admit-bounded-peer-entry! on ingress {:send-fn :close-fn} map closes evicted socket and counts :peer-registry-cap-evicted"
       (let [ingress (atom {})
             st (atom {:diagnostics {}})
             closed (atom [])]
         (dotimes [i 4]
           (jvm-light/admit-bounded-peer-entry!
            ingress (str "ing-" i)
            {:send-fn (fn [_] true)
             :close-fn (fn [] (swap! closed conj (str "ing-" i)))}
            2 :shell/ingress-peers st))
         (is (= 2 (count @ingress)))
         (is (= ["ing-0" "ing-1"] @closed)
             "Evicted ingress peers must have their :close-fn invoked")
         (is (= 2 (get-in @st [:diagnostics :peer-registry-cap-evicted])))))))

(deftest prop-full-node-runtime-metrics-shell-diet-invariants
  (testing "BIP-048 Wave 2.5 Patch 5: Single-authority full-node runtime-metrics reducer preserves monotonic counters, sticky shutdown, write-once sha256, and bounded AB baseline"
    (let [ev-gen (gen/one-of
                  [(gen/return {:type :poll-inc})
                   (gen/return {:type :validator-event-error})
                   (gen/return {:type :mark-shutting-down})
                   (gen/fmap (fn [s] {:type :cache-bundle-sha256 :sha256 s})
                             (gen/elements ["aaa111" "bbb222" "unknown"]))
                   (gen/fmap (fn [[ms heap]] {:type :poll-sample :now-ms ms :heap-used heap})
                             (gen/tuple (gen/choose 1000 500000) (gen/choose 0 100000000)))
                   (gen/fmap (fn [[j ms]] {:type :cache-status-snapshot :json j :updated-at-ms ms})
                             (gen/tuple (gen/elements ["{\"ok\":true}" "{\"ok\":false}"])
                                        (gen/choose 1000 500000)))
                   (gen/fmap (fn [h] {:type :set-attr-gap-hysteresis :high? h}) gen/boolean)
                   (gen/fmap (fn [[ab attr ms]] {:type :post-gc-anchor-reset :ab ab :attr attr :now-ms ms})
                             (gen/tuple (gen/choose 0 2000000) (gen/choose 0 2000000) (gen/choose 1000 500000)))
                   (gen/fmap (fn [[ab attr]] {:type :post-gc-anchor-snap-down :ab ab :attr attr})
                             (gen/tuple (gen/choose 0 2000000) (gen/choose 0 2000000)))
                   (gen/fmap (fn [[cur-ab app-b ms pgc?]]
                               {:type :sample-runtime-baseline-ab
                                :current-ab cur-ab
                                :app-buckets-bytes app-b
                                :now-ms ms
                                :post-gc? pgc?})
                             (gen/tuple (gen/choose 0 2000000)
                                        (gen/choose 0 500000)
                                        (gen/choose 1000 200000)
                                        gen/boolean))])
          prop-fn
          (prop/for-all
           [events (gen/vector ev-gen 1 60)]
           (loop [st (status-core/init-full-node-runtime-metrics {})
                  exp-polls 0
                  exp-verrs 0
                  seen-shutdown? false
                  first-sha nil
                  remaining events]
             (if (empty? remaining)
               (let [base-bytes (long (or (get-in st [:runtime-baseline-ab :bytes]) 0))]
                 (and (= exp-polls (long (get-in st [:poll-telemetry :poll-count] 0)))
                      (= exp-verrs (long (:validator-event-error-count st 0)))
                      (= seen-shutdown? (boolean (:shutting-down? st)))
                      (= first-sha (:running-bundle-sha256 st))
                      (<= 0 base-bytes 524288)))
               (let [ev (first remaining)
                     st' (status-core/transition-full-node-runtime-metrics st ev)
                     polls' (if (= :poll-inc (:type ev)) (inc exp-polls) exp-polls)
                     verrs' (if (= :validator-event-error (:type ev)) (inc exp-verrs) exp-verrs)
                     shut' (or seen-shutdown? (= :mark-shutting-down (:type ev)))
                     sha' (if (and (nil? first-sha)
                                   (= :cache-bundle-sha256 (:type ev))
                                   (some? (:sha256 ev)))
                            (:sha256 ev)
                            first-sha)]
                 (if (and (or (not seen-shutdown?) (true? (:shutting-down? st')))
                          (<= (long (or (get-in st' [:runtime-baseline-ab :bytes]) 0)) 524288))
                   (recur st' polls' verrs' shut' sha' (rest remaining))
                   false)))))
          res (tc/quick-check 60 prop-fn)]
      (is (:pass? res) (str "Full-node runtime-metrics shell-diet property failed: " (pr-str res))))))

#?(:cljs
   (deftest test-full-node-rpc-ctx-default-cursors-no-nil-deref
     (testing "BIP-048 §5.2 Slice A1-1 r2 (Lumen H1): build-full-node-rpc-ctx on empty rt returns non-nil :voucher-ledger-atom cursor and :statusz handler succeeds without nil deref"
       (let [ctx (full-node-main/build-full-node-rpc-ctx {} nil nil)
             v-atom (:voucher-ledger-atom ctx)
             st-res ((get-in ctx [:handlers :statusz]) {})]
         (is (some? v-atom) ":voucher-ledger-atom must be non-nil even when rt omits it")
         (is (map? @v-atom) ":voucher-ledger-atom must deref to voucher ledger state map")
         (let [orig @v-atom]
           (try
             (is (= (assoc orig :probe true) (reset! v-atom (assoc orig :probe true)))
                 "Axiom L1: root-key-cursor must implement IReset")
             (is (true? (:probe @v-atom)))
             (finally
               (reset! v-atom orig))))
         (is (true? (:ok? st-res)) ":statusz handler must succeed without nil-deref")
         (is (map? (get-in st-res [:data :storage_rpc_metering]))
             ":statusz payload must include :storage_rpc_metering summary")))))

(deftest test-shared-state-root-swap-transition-and-log-sanitizer
  (testing "state-root/swap-transition! applies pure [st' res] step cleanly"
    (let [a (atom {:n 1})
          res (state-root/swap-transition! a (fn [st] [(update st :n inc) {:prev (:n st)}]))]
      (is (= {:n 2} @a))
      (is (= {:prev 1} res))))
  (testing "status-core/sanitize-log-payload strips raw byte arrays into keyword or string metadata maps"
    (let [raw #?(:clj (byte-array [1 2 3 4]) :cljs (js/Uint8Array. #js [1 2 3 4]))
          blob {:blob/cid "cid-1" :blob/media-type "text/plain" :blob/bytes raw}
          kw-san (status-core/sanitize-log-payload [{:blob blob :raw raw}])
          str-san (status-core/sanitize-log-payload {:blob blob :extra raw}
                                                    {:size-key "size_bytes"
                                                     :cid-key "cid"
                                                     :media-type-key "media_type"})]
      (is (= [{:blob {:size_bytes 4 :cid "cid-1" :media_type "text/plain"}
               :raw {:size_bytes 4}}]
             kw-san))
      (is (= {:blob {"size_bytes" 4 "cid" "cid-1" "media_type" "text/plain"}
              :extra {"size_bytes" 4}}
             str-san)))))
