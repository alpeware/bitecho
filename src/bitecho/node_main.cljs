(ns bitecho.node-main
  "Standalone Node.js Light-Node CLI & Daemon Boundary Shell (Phase 4 Milestone 14 Step 14B / M2b).
   Provides 100% CLI flag, JSONL wire, `state.fressian` persistence, `node-identity.edn` identity,
   and transport (`UDP` via `node:dgram` + RFC 4571 `TCP` / `HTTP CONNECT` via `node:net`) parity
   with the JVM `bitecho.shell.light-node` shell, backed by `bitecho.light-node.core`,
   `bitecho.fressian`, and `datachannel.api`."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as core-record]
            [bitecho.core.storage :as core-storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.economy.puzzle]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.kernel :as kernel]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.node :as node-shell]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.snapshot.core :as snap]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.mealy-rpc :as mealy-rpc]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as plugin-rpc]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.transport.sci-repl]
            [bitecho.vcs.patch :as vcs-patch]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.mdns :as mdns]
            [goog.object :as gobj]))

(crypto/ensure-node-webcrypto-global!)

(def ^:private cursor rt-adapter/make-atom-cursor)

;; Atom #1 of <= 3 (BIP-039 Wave A hard CI gate): single process-wide runtime root.
(defonce ^:private process-runtime-atom
  (atom {:telemetry {:ab-baseline nil
                     :post-gc-anchor {:last-post-gc-ab nil :last-post-gc-attr nil :last-gc-ms 0}
                     :attr-gap-hysteresis-high? false
                     :runtime {:state-save-ms []
                               :ctl-ms []
                               :event-loop-lag-ms []
                               :state-bytes 0
                               :events-log-bytes 0
                               :events-log-max-bytes cli/default-max-events-log-bytes
                               :cache-budget-bytes cache/default-max-cache-bytes
                               :cache-index (cache/init-cache-index)
                               :loop-sampler-started? false
                               :warn-thresholds status-core/default-latency-thresholds
                               :diagnostics {}}
                     :scratch-guard (state-root/init-scratch-buffer-guard)
                     :events-out-errors 0
                     :last-load-diagnostics []}
         :writers {}
         :barrier-chains {}
         :mesh-chunk-handlers {}}))

(def ^:private light-runtime-baseline-ab-atom (cursor process-runtime-atom [:telemetry :ab-baseline]))
(def ^:private light-post-gc-anchor-atom (cursor process-runtime-atom [:telemetry :post-gc-anchor]))
(def ^:private light-attr-gap-hysteresis-high-atom (cursor process-runtime-atom [:telemetry :attr-gap-hysteresis-high?]))

(defn- maybe-refresh-light-post-gc-anchor!
  "BIP-028 Phase 4 (Axiom L4): Periodic 30s post-GC anchor on light-node when `--expose-gc` is available."
  ([attributed-bytes] (maybe-refresh-light-post-gc-anchor! attributed-bytes nil))
  ([attributed-bytes current-ab]
   (rt-adapter/refresh-post-gc-anchor!
    #(deref light-post-gc-anchor-atom)
    #(reset! light-post-gc-anchor-atom {:last-post-gc-ab %1 :last-post-gc-attr %2 :last-gc-ms %3})
    #(swap! light-post-gc-anchor-atom assoc :last-post-gc-ab %1 :last-post-gc-attr %2)
    attributed-bytes current-ab (.now js/Date))))

(defn- sample-light-runtime-baseline-ab-bytes
  ([current-ab app-buckets-bytes] (sample-light-runtime-baseline-ab-bytes current-ab app-buckets-bytes false))
  ([current-ab app-buckets-bytes post-gc?]
   (rt-adapter/step-atom-pair!
    light-runtime-baseline-ab-atom
    #(status-core/sample-runtime-baseline-ab % current-ab app-buckets-bytes 393216 (.now js/Date) post-gc?))))

;; =============================================================================
;; 1. Fingerprints, ICE Credentials, & Bootstrap Descriptor Parsing
;; =============================================================================

(declare dial-p2p-peer!  fetch-keybox-bundle-node!)

;; -----------------------------------------------------------------------------
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; -----------------------------------------------------------------------------

;; =============================================================================
;; 2. Argument Parsing (`parse-light-node-args` & `build-one-shot-cmd-map`)
;; =============================================================================

;; =============================================================================
;; 3. Atomic `state.fressian` & `node-identity.edn` Persistence (`0600`)
;; =============================================================================

(def ^:private light-state-writers-atom (cursor process-runtime-atom [:writers]))

(def ^{:doc "BIP-025 §5.3 / BIP-039 Wave A: Cursor into single-authority process-runtime-atom for Node.js light-node storage, cache index, and latency ring buffers."}
  light-runtime-telemetry-atom
  (cursor process-runtime-atom [:telemetry :runtime]))

(def ^:private inc-diag!
  (fn
    ([k] (conn-core/inc-diag! light-runtime-telemetry-atom k))
    ([a k] (conn-core/inc-diag! a k))))

(defn- start-light-event-loop-lag-sampler!
  "BIP-025 §5.3: Starts a lightweight 1s `.unref()`'d event-loop lag probe for light-node `serve`."
  [warn-ms]
  (when-not (:loop-sampler-started? @light-runtime-telemetry-atom)
    (swap! light-runtime-telemetry-atom assoc :loop-sampler-started? true :loop-expected-ms (+ (.now js/Date) 1000))
    (let [thr (schema/long0 warn-ms (:event-loop-lag-ms status-core/default-latency-thresholds))
          iv (js/setInterval
              (fn []
                (let [now (.now js/Date)
                      lag (max 0 (- now (or (:loop-expected-ms @light-runtime-telemetry-atom) now)))
                      [next-ring effs] (status-core/record-latency-sample
                                        (:event-loop-lag-ms @light-runtime-telemetry-atom)
                                        lag
                                        {:max-samples status-core/default-latency-ring-max
                                         :warn-ms thr
                                         :diag-reason :event-loop-lag-high})]
                  (swap! light-runtime-telemetry-atom
                         #(cond-> (assoc % :event-loop-lag-ms next-ring :loop-expected-ms (+ now 1000))
                            (seq effs) (fx/record-diag :event-loop-lag-high)))))
              1000)]
      (when (.-unref iv) (.unref iv)))))

(defonce ^:private light-snapshot-scratch-writer
  (fressian/make-reusable-writer 65536))

(def ^:private light-snapshot-scratch-guard-atom
  (cursor process-runtime-atom [:telemetry :scratch-guard]))

(defn- sample-tls-http-static-ab-bytes!
  "BIP-033 M1: Measures live deduplicated ArrayBuffer bytes referenced by Node.js HTTP/HTTPS
   globalAgent active & idle TLS sockets and writes `:tls-http-static-ab-bytes` into
   `light-runtime-telemetry-atom`."
  [seen-abs]
  (let [collect-agent (fn [^js agent]
                        (when agent
                          (let [out (transient [])]
                            (doseq [k ["sockets" "freeSockets"]]
                              (when-let [m (gobj/get agent k)]
                                (doseq [host-key (js/Object.keys m)]
                                  (when-let [arr (gobj/get m host-key)]
                                    (dotimes [i (.-length arr)]
                                      (conj! out (aget arr i)))))))
                            (persistent! out))))
        tls-roots (try
                    (into (vec (collect-agent (.-globalAgent light-args/node-https)))
                          (collect-agent (.-globalAgent light-args/node-http)))
                    (catch :default _ []))
        measured (long (light-args/measure-light-ab-bytes-dedup seen-abs tls-roots))]
    (swap! light-runtime-telemetry-atom assoc :tls-http-static-ab-bytes measured)
    measured))

(def record-ctl-latency!
  "Delegates to canonical `bitecho.shell.light-node-shared/record-ctl-latency!`."
  (fn
    ([elapsed-ms] (ln-shared/record-ctl-latency! light-runtime-telemetry-atom elapsed-ms nil nil))
    ([elapsed-ms state-atom] (ln-shared/record-ctl-latency! light-runtime-telemetry-atom elapsed-ms state-atom nil))))

(defn check-light-fd-pressure!
  "Evaluates live process FD utilization via `ln-shared/check-fd-pressure!`."
  [state-atom event-out]
  (ln-shared/check-fd-pressure! light-runtime-telemetry-atom [] state-atom event-out (light-args/sample-light-os-fd-telemetry)))

(def build-light-runtime-ctx
  "BIP-025 §5.3 (F3) / BIP-026 S6.1 (B11) / BIP-028 Phase 4: Builds the live `:storage`,
   `:latency`, `:memory`, and `:off-heap-attribution` runtime-ctx map for
   `bitecho.status.core/render-status` (`bitecho.status/v1`)."
  (fn
    ([] (build-light-runtime-ctx nil))
    ([live-state]
     (let [t @light-runtime-telemetry-atom
           idx (or (:cache-index t) (cache/init-cache-index))
           cs (cache/cache-storage-summary idx)
           state-dir (or (:state-dir t) ".")
           disk-idx-bytes (try
                            (let [idx-path (.join light-args/node-path (str state-dir) "cache" "index.fressian")]
                              (when (.existsSync light-args/node-fs idx-path)
                                (schema/long0 (.-size (.statSync light-args/node-fs idx-path)))))
                            (catch :default _ nil))
           host-free (try
                       (when (fn? (.-statfsSync light-args/node-fs))
                         (let [st (.statfsSync light-args/node-fs state-dir)]
                           (when st
                             (* (long (or (gobj/get st "bavail") (gobj/get st "bfree") 0))
                                (schema/long0 (gobj/get st "bsize"))))))
                       (catch :default _ nil))
           seen-abs (js/Set.)
           st-ab-bytes (light-args/measure-light-ab-bytes-dedup seen-abs [live-state (:state-snapshot t)])
           dc-sess-ab-bytes (light-args/measure-light-ab-bytes-dedup seen-abs [(:p2p-conns t)])
           scratch-ab-bytes (long (fressian/writer-capacity-bytes light-snapshot-scratch-writer))
           tls-http-ab-bytes (sample-tls-http-static-ab-bytes! seen-abs)
           hot-cache-bytes (long (or (:total-bytes idx) (:cache-bytes cs) 0))
           app-buckets-sum (+ hot-cache-bytes st-ab-bytes dc-sess-ab-bytes scratch-ab-bytes tls-http-ab-bytes)
           gc-attr-mode (if (fn? (aget js/globalThis "gc")) "expose-gc" "no-expose-gc")
           ;; On first boot, run GC before measuring light-runtime-baseline-ab so boot garbage isn't baked in
           _ (when (nil? @light-runtime-baseline-ab-atom)
               (let [gc-fn (aget js/globalThis "gc")]
                 (when (fn? gc-fn)
                   (try (gc-fn) (catch :default _ nil)))))
           read-mem (fn []
                      (try
                        (let [m (.memoryUsage js/process)]
                          {:rss-bytes (schema/long0 (.-rss m))
                           :heap-used-bytes (schema/long0 (.-heapUsed m))
                           :heap-total-bytes (schema/long0 (.-heapTotal m))
                           :external-bytes (schema/long0 (.-external m))
                           :array-buffers-bytes (schema/long0 (.-arrayBuffers m))})
                        (catch :default _ nil)))
           mem-raw0 (read-mem)
           runtime-base-ab (sample-light-runtime-baseline-ab-bytes
                            (:array-buffers-bytes mem-raw0)
                            app-buckets-sum)
           runtime-base-ab-eff0 (if mem-raw0
                                  (min runtime-base-ab
                                       (max 0 (- (schema/long0 (:array-buffers-bytes mem-raw0)) app-buckets-sum)))
                                  runtime-base-ab)
           live-attr-sum0 (+ app-buckets-sum runtime-base-ab-eff0)
           gc-anchor (maybe-refresh-light-post-gc-anchor! live-attr-sum0 (:array-buffers-bytes mem-raw0))
           mem-raw (or (read-mem) mem-raw0)
           runtime-base-ab (sample-light-runtime-baseline-ab-bytes
                            (:array-buffers-bytes mem-raw)
                            app-buckets-sum
                            (true? (:just-ran-gc? gc-anchor)))
           runtime-base-ab-eff (if mem-raw
                                 (min runtime-base-ab
                                      (max 0 (- (schema/long0 (:array-buffers-bytes mem-raw)) app-buckets-sum)))
                                 runtime-base-ab)
           live-attr-sum (+ app-buckets-sum runtime-base-ab-eff)
           pending-gc-ab (state-root/compute-v8-pending-gc-ab-bytes
                          (:array-buffers-bytes mem-raw)
                          live-attr-sum
                          gc-anchor)
           mem-acct (when mem-raw
                      (state-root/compute-memory-accounting
                       mem-raw
                       {:hot-blob-cache-bytes hot-cache-bytes
                        :snapshot-scratch-ab-bytes scratch-ab-bytes
                        :state-machine-ab-bytes st-ab-bytes
                        :datachannel-session-ab-bytes dc-sess-ab-bytes
                        :tls-http-static-ab-bytes tls-http-ab-bytes
                        :node-runtime-baseline-ab-bytes runtime-base-ab-eff
                        :v8-pending-gc-ab-bytes pending-gc-ab}))
           _ (when mem-acct
               (let [hyst (state-root/evaluate-attribution-gap-hysteresis
                           @light-attr-gap-hysteresis-high-atom
                           (:unattributed-ab-pct mem-acct))]
                 (reset! light-attr-gap-hysteresis-high-atom (:high? hyst))
                 (when (:emit-diag? hyst)
                   (inc-diag! :offheap-attribution-gap-high))))
           heap-spaces (light-args/sample-light-heap-spaces)
           os-fd (light-args/sample-light-os-fd-telemetry)
           base-ctx (light-rt/build-base-storage-telemetry
                     t
                     {:cache-summary cs
                      :disk-idx-bytes disk-idx-bytes
                      :host-free-bytes host-free
                      :os-fd os-fd
                      :binary-sha256 @light-args/process-binary-sha256
                      :extra-storage {:cache-bytes hot-cache-bytes
                                      :cache-entries (schema/long0 (:cache-entries cs) (count (or (:entries idx) {})))
                                      :cache-evictions (schema/long0 (get-in t [:diagnostics :cache-blob-evicted]))}})]
       (cond-> base-ctx
         mem-raw
         (assoc :memory (cond-> {:rss_bytes (:rss-bytes mem-raw)
                                 :heap_used_bytes (:heap-used-bytes mem-raw)
                                 :heap_total_bytes (:heap-total-bytes mem-raw)
                                 :external_bytes (:external-bytes mem-raw)
                                 :array_buffers_bytes (:array-buffers-bytes mem-raw)}
                          (seq heap-spaces) (assoc :heap_spaces heap-spaces))
                :off-heap-attribution {:hot-blob-cache-bytes hot-cache-bytes
                                       :relay-queue-bytes 0
                                       :datachannel-queue-bytes 0
                                       :snapshot-scratch-ab-bytes scratch-ab-bytes
                                       :state-machine-ab-bytes st-ab-bytes
                                       :datachannel-session-ab-bytes dc-sess-ab-bytes
                                       :tls-http-static-ab-bytes tls-http-ab-bytes
                                       :gc-attribution-mode gc-attr-mode
                                       :node-runtime-baseline-ab-bytes (:node-runtime-baseline-ab-bytes mem-acct)
                                       :v8-pending-gc-ab-bytes (:v8-pending-gc-ab-bytes mem-acct)
                                       :attributed-array-buffers-bytes (:attributed-array-buffers-bytes mem-acct)
                                       :array-buffers-bytes (:array-buffers-bytes mem-raw)
                                       :external-bytes (:external-bytes mem-raw)
                                       :unattributed-array-buffers-bytes (:unattributed-array-buffers-bytes mem-acct)
                                       :unattributed-ab-pct (:unattributed-ab-pct mem-acct)
                                       :unattributed-rss-bytes-heuristic (:unattributed-rss-bytes-heuristic mem-acct)})
         (map? (:auto-update t))
         (assoc :auto-update (:auto-update t)))))))

(defn save-light-state-async!
  "Coalesces and offloads runtime `state.fressian` persistence via `bitecho.snapshot.core/transition-writer`
   and `fs.promises` so the Node.js event loop never blocks on disk I/O (BIP-014 / P-ASYNC-2).
   Refuses to overwrite legacy `state.fressian` when `:migration-deferred?` is true (BIP-025 F2)."
  [state-file state]
  (when (not (str/blank? (str state-file)))
    (if (true? (:migration-deferred? state))
      (do
        (inc-diag! :state-save-deferred-pending-migration)
        false)
      (let [path-key (str state-file)
            _ (when-not (contains? @light-state-writers-atom path-key)
                (swap! light-state-writers-atom assoc path-key (snap/init-writer-state {:node-id "light-node"})))
            writer-atom (cursor process-runtime-atom [:writers path-key])
            step-writer! #(kernel-exec/swap-transition! writer-atom (fn [w] (snap/transition-writer w %)))
            run-writer!
            (fn run-writer! [effects]
              (kernel-exec/exec-writer-effects!
               effects
               {:write-snapshot!
                (fn [{:keys [generation epoch payload]}]
                  (js/setImmediate
                   (fn []
                     (let [acq-res (kernel-exec/swap-transition!
                                    light-snapshot-scratch-guard-atom
                                    (fn [g]
                                      (let [[g' res _effs] (state-root/transition-scratch-buffer-guard
                                                            g {:type :acquire-scratch})]
                                        [g' res])))
                           use-scratch? (boolean (:acquired? acq-res))
                           scratch-gen (:generation acq-res)
                           released? (rt-adapter/make-io-cell false)
                           release-scratch! (fn []
                                              (when (and use-scratch? (light-args/cas! released? false true))
                                                (swap! light-snapshot-scratch-guard-atom
                                                       #(first (state-root/transition-scratch-buffer-guard
                                                                % {:type :release-scratch :generation scratch-gen})))))
                           fail! (fn [e]
                                   (release-scratch!)
                                   (run-writer! (step-writer! {:type :write-failed :generation generation :epoch epoch :error (schema/err-msg e)})))]
                       (try
                         (let [t0-ns (light-args/monotonic-now-ns)
                               encoded (hub-pers/encode-light-state
                                        (state-root/sanitize-state-root-for-persistence payload)
                                        (when use-scratch? {:reusable-writer light-snapshot-scratch-writer}))
                               encoded-len (fressian/count-bytes encoded)]
                           (-> (node-shell/atomic-write-file-async! path-key encoded 0600)
                               (.then (fn [_]
                                        (release-scratch!)
                                        (let [save-ms (light-args/monotonic-elapsed-ms t0-ns)
                                              warn-ms (schema/long0 (get-in @light-runtime-telemetry-atom [:warn-thresholds :state-save-ms]) (:state-save-ms status-core/default-latency-thresholds))
                                              [next-ring slow-effs] (status-core/record-latency-sample
                                                                     (:state-save-ms @light-runtime-telemetry-atom)
                                                                     save-ms
                                                                     {:max-samples status-core/default-latency-ring-max
                                                                      :warn-ms warn-ms
                                                                      :diag-reason :state-save-slow})]
                                          (swap! light-runtime-telemetry-atom
                                                 (fn [m]
                                                   (cond-> (assoc m :state-save-ms next-ring :state-bytes encoded-len)
                                                     (seq slow-effs) (fx/record-diag :state-save-slow))))
                                          (run-writer! (step-writer! {:type :write-succeeded :generation generation :epoch epoch})))))
                               (.catch fail!)))
                         (catch :default e (fail! e)))))))}))]
        (run-writer! (step-writer! {:type :request-write :epoch (schema/long0 (:epoch state)) :payload state}))
        true))))

(def save-light-state!
  "Persists sanitized light-node state via cross-platform Fressian (`state.fressian`)
   with atomic rename and `0600` permissions (`M2a-2`), delegating to `conn-core/save-light-state-sync!`."
  (fn [state-file state]
    (conn-core/save-light-state-sync!
     state-file state
     {:on-deferred! #(inc-diag! :state-save-deferred-pending-migration)
      :write-atomic! #(node-shell/atomic-write-file! %1 %2 0600)})))

(def ^:private light-state-barrier-chains-atom (cursor process-runtime-atom [:barrier-chains]))

(defn save-light-state-barrier!
  "BIP-021 §2.4: Non-blocking generation-ordered async write-barrier (`write-temp` + async `fh.sync()` + `rename`)
   serialized per `state-file` via `fs.promises` (NEVER blocking `.fsyncSync` on Node.js's event loop).
   Returns a Promise that resolves once state is durably flushed."
  [state-file state]
  (if-not (not (str/blank? (str state-file)))
    (js/Promise.resolve false)
    (let [path-key (str state-file)
          encoded (hub-pers/encode-light-state (state-root/sanitize-state-root-for-persistence state))
          buf (if (.isBuffer js/Buffer encoded)
                encoded
                (.from js/Buffer (.-buffer encoded) (.-byteOffset encoded) (.-byteLength encoded)))
          ;; BIP-033 Item 1: reuse deterministic single-slot .barrier.tmp per state-file
          tmp-path (str path-key ".barrier.tmp")
          prev-p (or (get @light-state-barrier-chains-atom path-key) (js/Promise.resolve true))
          next-p (-> prev-p
                     (.catch (fn [_] nil))
                     (.then (fn [_]
                              (-> (.open light-args/node-fsp tmp-path "w" 0600)
                                  (.then (fn [fh]
                                           (-> (.writeFile fh buf)
                                               (.then (fn [_] (.sync fh)))
                                               (.then (fn [_] (.close fh))
                                                      (fn [err]
                                                        (-> (.close fh)
                                                            (.catch (fn [_] nil))
                                                            (.then (fn [_] (throw err)))))))))
                                  (.then (fn [_] (.rename light-args/node-fsp tmp-path path-key)))
                                  (.then (fn [_] true))
                                  (.catch (fn [err]
                                            (try (.unlink light-args/node-fsp tmp-path) (catch :default _ nil))
                                            (throw err)))))))]
      (swap! light-state-barrier-chains-atom assoc path-key next-p)
      next-p)))

(def ^:private last-load-diagnostics-atom (cursor process-runtime-atom [:telemetry :last-load-diagnostics]))

(defn- apply-telemetry-cli-opts!
  "BIP-025 (V-RT2): Applies CLI cache/log budget flags to `light-runtime-telemetry-atom` at startup."
  [opts]
  (swap! light-runtime-telemetry-atom
         (fn [m]
           (cond-> m
             (some? (:max-cache-bytes opts)) (assoc :cache-budget-bytes (long (:max-cache-bytes opts)))
             (some? (:max-events-log-bytes opts)) (assoc :events-log-max-bytes (long (:max-events-log-bytes opts)))))))

(defn- apply-startup-identity-and-load-diagnostics!
  "Propagates live identity `:keystore-security-tier`, merges identity + corrupt-state-load
   diagnostics into `[:diagnostics]`, marks `:pending-corrupt-auto-restore? true` on corrupt
   `state.fressian` fallback (F3b), and emits structured JSON `:diagnose` lines on stderr."
  [state identity]
  (let [load-diags @last-load-diagnostics-atom
        _ (reset! last-load-diagnostics-atom [])
        corrupt-fallback? (boolean (some #(= :local-state-corrupt-fallback (:reason %)) load-diags))
        all-diags (into (vec (or (:diagnostics identity) [])) load-diags)
        tier (or (:keystore-security-tier identity) (:keystore-security-tier state) :ephemeral-memory)
        st-with-diags (reduce (fn [st d]
                                (if-let [r (:reason d)]
                                  (fx/record-diag st r)
                                  st))
                              (assoc state :keystore-security-tier tier)
                              all-diags)]
    (doseq [d all-diags]
      (light-args/emit-stderr-diagnose! d))
    (cond-> st-with-diags
      corrupt-fallback? (assoc :pending-corrupt-auto-restore? true))))

(def ^:private node-sync-cache-io
  {:join-blob-path (fn [sd s c] (.join light-args/node-path (str sd) "cache" "blobs" s c))
   :join-index-path (fn [sd] (.join light-args/node-path (str sd) "cache" "index.fressian"))
   :exists? #(.existsSync light-args/node-fs %)
   :file-size #(.-size (.statSync light-args/node-fs %))
   :read-bytes! #(crypto/compact-u8 (.readFileSync light-args/node-fs %))
   :write-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
   :delete-file! (fn [p] (when (.existsSync light-args/node-fs p) (.unlinkSync light-args/node-fs p) true))
   :on-error! (fn [_] (inc-diag! :cache-blob-unlink-failed))})

(def write-cache-blob!
  "BIP-025 §2.1: Atomically writes raw blob bytes to `<state-dir>/cache/blobs/<2>/<cid>` (`0600`)
   via `light-rt/write-cache-blob-sync!`."
  (fn [state-dir cid bs]
    (light-rt/write-cache-blob-sync! state-dir cid bs node-sync-cache-io)))

(def save-cache-index!
  "BIP-025 §2.2 (Axiom A2): Atomically persists `<state-dir>/cache/index.fressian` (`0600`)
   via `light-rt/save-cache-index-sync!`."
  (fn [state-dir cache-index]
    (light-rt/save-cache-index-sync! state-dir cache-index node-sync-cache-io)))

(defn write-cache-blob-async!
  "BIP-025 §2.1 (F1/F4): Non-blocking async atomic write of raw blob bytes to
   `<state-dir>/cache/blobs/<2>/<cid>` (`0600`) via `fs.promises`."
  [state-dir cid bs]
  (if-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (.join light-args/node-path (str state-dir) "cache" "blobs" shard norm-cid)]
      (-> (node-shell/atomic-write-file-async! (str dest) bs 0600)
          (.then (fn [_] {:ok? true :cid norm-cid :path dest}))
          (.catch (fn [e]
                    (inc-diag! :cache-blob-write-failed)
                    {:ok? false :cid norm-cid :error (schema/err-msg e)}))))
    (js/Promise.resolve {:ok? false :error "invalid-cid"})))

(defn save-cache-index-async!
  "BIP-025 §2.2 (F1/F4): Non-blocking async atomic persistence of `<state-dir>/cache/index.fressian`."
  [state-dir cache-index]
  (let [idx-path (.join light-args/node-path (str state-dir) "cache" "index.fressian")
        encoded (fressian/encode-wire-uncompressed cache-index)]
    (-> (node-shell/atomic-write-file-async! (str idx-path) encoded 0600)
        (.then (fn [_] {:ok? true :bytes (fressian/count-bytes encoded) :path idx-path}))
        (.catch (fn [e]
                  (inc-diag! :cache-index-write-failed)
                  {:ok? false :error (schema/err-msg e)})))))

(defn delete-cache-blob-async!
  "BIP-025 §2.3 (F1/F4): Non-blocking async unlink of evicted blob `<state-dir>/cache/blobs/<2>/<cid>`."
  [state-dir cid]
  (if-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (.join light-args/node-path (str state-dir) "cache" "blobs" shard norm-cid)]
      (-> (.unlink light-args/node-fsp dest)
          (.then (fn [_] true))
          (.catch (fn [e]
                    (when (not= "ENOENT" (.-code e))
                      (inc-diag! :cache-blob-unlink-failed))
                    false))))
    (js/Promise.resolve false)))

(def delete-cache-blob!
  "BIP-025 §2.3 (F1): Synchronous unlink helper via `light-rt/delete-cache-blob-sync!`."
  (fn [state-dir cid]
    (when-let [r (light-rt/delete-cache-blob-sync! state-dir cid node-sync-cache-io)]
      (if (:ok? r) (when (:deleted? r) true) false))))

(defn- apply-cache-effects*
  [state-file state cache-effects opts io-fns]
  (let [state-dir (.dirname light-args/node-path (str state-file))
        {:keys [put-blob! delete-blob!]} io-fns
        cas-nsh (node-shell/create-node-shell
                 {:allow-memory-only? true
                  :on-cas #(case (:op %)
                             :put-chunk (put-blob! (:state-dir %) (:cid %) (:bytes %))
                             :delete-chunk (delete-blob! (:state-dir %) (:cid %))
                             nil)})
        ev-res (conn-core/run-disk-cache-effects!
                state-dir
                (:cache-index @light-runtime-telemetry-atom)
                cache-effects
                {:pinned (set (or (:pinned-cids state) #{}))
                 :active (core-record/collect-state-pinned-cids state (:external-pinned-cids opts))
                 :max-bytes (long (or (:max-cache-bytes opts)
                                      (:cache-budget-bytes @light-runtime-telemetry-atom)
                                      cache/default-max-cache-bytes))}
                (assoc io-fns
                       :put-blob! #(node-shell/exec-node-cas! cas-nsh {:op :put-chunk :state-dir %1 :cid %2 :bytes %3})
                       :delete-blob! #(node-shell/exec-node-cas! cas-nsh {:op :delete-chunk :state-dir %1 :cid %2})
                       :on-evict! (fn [_] (inc-diag! :cache-blob-evicted))
                       :on-diag! inc-diag!))]
    (swap! light-runtime-telemetry-atom assoc :cache-index (:cache-index ev-res))
    (reduce core-infra/bump-diagnostic-counter state (:diag-reasons ev-res))))

(defn execute-cache-effects!
  "BIP-025 §2.1-2.3 (F1/F8/F9) + BIP-061 Wave 4B: Drains pure reducer `:cache-effects`
   (`:cache-put`, `:cache-evict`, `:cache-delete`) through `NodeShell` `:fx/cas`.
   Defaults to non-blocking async writes (retaining hot copy until settlement, F8);
   pass `{:sync? true}` for synchronous one-shot/test execution."
  ([state-file state cache-effects] (execute-cache-effects! state-file state cache-effects nil))
  ([state-file state cache-effects opts]
   (if (or (nil? state-file) (str/blank? (str state-file)) (empty? cache-effects))
     state
     (let [max-hot (schema/long0 (:max-inline-hot-blobs opts))
           sync? (true? (:sync? opts))
           state-atom (:state-atom opts)
           ps-arr #js []
           io-fns (if sync?
                    {:put-blob! write-cache-blob!
                     :delete-blob! delete-cache-blob!
                     :save-index! #(try (save-cache-index! %1 %2) (catch :default _ nil))}
                    {:put-blob! write-cache-blob-async!
                     :delete-blob! delete-cache-blob-async!
                     :save-index! save-cache-index-async!
                     :collect-promise! #(.push ps-arr %)})
           st2 (apply-cache-effects* state-file state cache-effects opts io-fns)]
       (if (and (not sync?) state-atom (pos? (.-length ps-arr)))
         (do
           (-> (.all js/Promise ps-arr)
               (.then (fn [results]
                        (when (every? #(true? (:ok? %)) (array-seq results))
                          (swap! state-atom cache/prune-inline-hot-blobs max-hot))))
               (.catch (fn [_] (inc-diag! :cache-blob-write-failed))))
           st2)
         (cache/prune-inline-hot-blobs st2 max-hot))))))

(defn- run-cache-effects-node!
  [sf effs sa]
  (reset! sa (execute-cache-effects! sf @sa effs {:state-atom sa})))

(defn execute-cache-effects-sync!
  "BIP-025 §2.1-2.3 (F1/F9): Synchronous cache-effects drainer delegating to `execute-cache-effects!`."
  ([state-file state cache-effects] (execute-cache-effects-sync! state-file state cache-effects nil))
  ([state-file state cache-effects opts]
   (execute-cache-effects! state-file state cache-effects (assoc opts :sync? true))))

(def hydrate-cache-blob!
  "BIP-025 §2.1 (F1): Read-through Tier-2 cache hydration via `light-rt/read-verified-disk-cache-blob`."
  (fn
    ([state-file state cid] (hydrate-cache-blob! state-file state cid nil))
    ([state-file state cid opts]
     (if-let [hot (get-in state [:blobs cid])]
       {:hit? true :source :memory :bytes hot :state state}
       (let [state-dir (when (and state-file (not (str/blank? (str state-file))))
                         (.dirname light-args/node-path (str state-file)))
             disk (light-rt/read-verified-disk-cache-blob
                   state-dir cid
                   {:join-blob-path (fn [sd s c] (.join light-args/node-path (str sd) "cache" "blobs" s c))
                    :exists? #(.existsSync light-args/node-fs %)
                    :read-bytes! #(crypto/compact-u8 (.readFileSync light-args/node-fs %))})]
         (if (:ok? disk)
           (let [idx0 (or (:cache-index @light-runtime-telemetry-atom) (cache/init-cache-index))
                 idx1 (cache/record-hit idx0 (:cid disk))]
             (swap! light-runtime-telemetry-atom
                    #(-> %
                         (assoc :cache-index idx1)
                         (fx/record-diag :cache-hydrate)))
             (if (true? (:sync? opts))
               (try (save-cache-index! state-dir idx1) (catch :default _ nil))
               (save-cache-index-async! state-dir idx1))
             {:hit? true
              :source :disk
              :bytes (:bytes disk)
              :state (fx/record-diag state :cache-hydrate)})
           (do
             (inc-diag! :cache-miss)
             {:hit? false
              :reason :cache-miss
              :state (fx/record-diag state :cache-miss)})))))))

(def maybe-hydrate-state-for-read!
  "BIP-025 F7 + BIP-035: Production read-through hydration wrapper for `storage-get` / `artifact-get`."
  (fn
    ([state-file state eff-verb cmd-map] (maybe-hydrate-state-for-read! state-file state eff-verb cmd-map nil))
    ([state-file state eff-verb cmd-map opts]
     (let [needed-cids (if state-file (cache/resolve-read-chain-cids state eff-verb cmd-map) [])]
       (if (seq needed-cids)
         (reduce (fn [cur-st target-cid]
                   (let [hyd (hydrate-cache-blob! state-file cur-st target-cid opts)]
                     (if (:hit? hyd)
                       (do
                         (when-let [sa (:state-atom opts)]
                           (inc-diag! sa :cache-hydrate))
                         (cache/inject-hydrated-blob (:state hyd) target-cid (:bytes hyd)))
                       (do
                         (when-let [sa (:state-atom opts)]
                           (inc-diag! sa :cache-miss))
                         (:state hyd)))))
                 state
                 needed-cids)
         state)))))

(defn hydrate-artifact-get-async!
  "P0 Pointer-Layer Read-Through + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b (Node.js):
   Delegates to `conn-core/hydrate-artifact-get!`."
  [state-file state-atom cmd-map relay-url opts cb]
  (conn-core/hydrate-artifact-get!
   state-file state-atom cmd-map relay-url opts
   {:state-dir (when (and state-file (not (str/blank? (str state-file))))
                 (.dirname light-args/node-path (str state-file)))
    :url-encode js/encodeURIComponent
    :compact-bytes crypto/compact-u8
    :parse-json #(js->clj (js/JSON.parse %))
    :hydrate-cache-blob! hydrate-cache-blob!
    :write-cache-blob! write-cache-blob!
    :send-http-rpc! light-args/node-http-rpc-sender!
    :legacy-get-blob-bytes! (fn [url auth-ctx done]
                              (mealy-rpc/node-http-get-bytes-signed! state-atom url nil 15000 nil auth-ctx done))
    :legacy-get-pointer-str! (fn [url auth-ctx done]
                               (mealy-rpc/node-http-get-string-signed! state-atom url 10000 auth-ctx done))}
   cb))

(def migrate-legacy-state-file!
  "BIP-025 §2.4: Crash-safe, idempotent extract-before-compact migration of legacy bloated `state.fressian`,
   delegating to `light-rt/migrate-legacy-state-file!`."
  (fn
    ([state-file decoded-state] (migrate-legacy-state-file! state-file decoded-state nil))
    ([state-file decoded-state opts]
     (let [res (light-rt/migrate-legacy-state-file!
                state-file decoded-state opts
                {:parent-dir #(.dirname light-args/node-path (str %))
                 :host-free-bytes light-args/query-host-free-disk-bytes
                 :bytes-length fressian/count-bytes
                 :file-size (fn [sf] (if (.existsSync light-args/node-fs (str sf)) (.-size (.statSync light-args/node-fs (str sf))) 0))
                 :write-cache-blob! write-cache-blob!
                 :save-cache-index! save-cache-index!
                 :write-state-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
                 :inc-diag! (fn [_] nil)})]
       (when (:migrated? res)
         (swap! light-runtime-telemetry-atom assoc
                :cache-index (:cache-index res)
                :state-bytes (fressian/count-bytes (hub-pers/encode-light-state (:state res)))))
       (doseq [d (:effects res)] (swap! last-load-diagnostics-atom conj d))
       res))))

(def load-light-state!
  "Loads persisted light-node state from `state.fressian` via `conn-core/decode-and-migrate-light-state!`."
  (fn
    ([state-file] (load-light-state! state-file nil))
    ([state-file opts]
     (when (and (some? state-file)
                (not (str/blank? (str state-file)))
                (.existsSync light-args/node-fs (str state-file)))
       (let [buf (.readFileSync light-args/node-fs (str state-file))
             u8 (crypto/compact-u8 buf)]
         (when (pos? (.-byteLength u8))
           (swap! light-runtime-telemetry-atom assoc :state-bytes (.-byteLength u8))
           (conn-core/decode-and-migrate-light-state!
            state-file u8 opts
            {:on-corrupt! #(swap! last-load-diagnostics-atom conj %)
             :backup-v0238! (fn [bak-path _]
                              (when-not (.existsSync light-args/node-fs bak-path)
                                (try (node-shell/atomic-write-file! bak-path buf 0600) (catch :default _ nil))))
             :migrate-legacy! migrate-legacy-state-file!})))))))

(defn- handle-node-stage-c-verb!
  "Handles Row 6 & Row 11 Phase 1 shell verbs (`backup-put`, `backup-restore`, `identity-migrate`)
   uniformly across Node.js Light one-shot CLI and `ctl` daemon control server."
  [verb cmd-map state-atom identity state-dir state-file relay-url opts cb]
  (case verb
    "backup-put"
    (let [st @state-atom
          provider (:key-provider identity)
          {:keys [subnet-id slot voucher spend-dac-id] art-relay :relay-url}
          (light-rt/extract-stage-c-backup-opts cmd-map opts relay-url backup/default-backup-slot)
          sub-id subnet-id
          base-url (light-args/node-artifact-base-url art-relay)
          own-pk (kp/public-key provider)]
      (conn-core/publish-encrypted-backup!
       {:key-provider provider :identity identity :state st :subnet-id sub-id :slot slot
        :node-role :nodejs :now-ms (.now js/Date) :relay-url art-relay
        :voucher voucher :spend-dac-id spend-dac-id
        :send-http-rpc! light-args/node-http-rpc-sender!
        :http-post-blob-fn
        (fn [blob done]
          (let [blob-buf (.from js/Buffer (:blob/bytes blob))
                post! (fn [ep]
                        (let [auth-hdrs (core-infra/sign-http-blob-auth
                                         #(kp/sign provider %) own-pk (:blob/cid blob) (.now js/Date)
                                         {:epoch ep})]
                          (light-args/node-http-request!
                           (str base-url "/artifact/v1/blob") "POST"
                           (merge {"Content-Type" (or (:blob/media-type blob) "application/x-bitecho-e2ee-fressian")
                                   "X-Bitecho-Blob-Cid" (:blob/cid blob) "X-Bitecho-Pubkey" own-pk
                                   "Content-Length" (.-length blob-buf)} auth-hdrs)
                           blob-buf 10000 done)))]
            (if-let [ep (light-args/node-synced-epoch state-atom)]
              (post! ep)
              (light-args/fetch-cold-node-epoch! base-url state-atom post!))))
        :http-post-pointer-fn
        (fn [ptr done]
          (let [ptr-buf (.from js/Buffer
                               (.stringify js/JSON
                                           (clj->js {"subnet" (:pointer/subnet ptr) "path" (:pointer/path ptr)
                                                     "authority" (:pointer/authority ptr) "seq" (:pointer/seq ptr)
                                                     "leader_term" (:pointer/leader-term ptr) "target" (:pointer/target ptr)
                                                     "proof" {"type" "self"} "sig" (:pointer/sig ptr)}))
                               "utf8")]
            (light-args/node-http-request!
             (str base-url "/artifact/v1/pointer") "POST"
             {"Content-Type" "application/json; charset=utf-8" "X-Bitecho-Pubkey" own-pk
              "Content-Length" (.-length ptr-buf)}
             ptr-buf 10000 done)))}
       (fn [res]
         (let [st' (:state res)]
           (reset! state-atom st')
           (when (and state-file (or (:ok? res) (:stage res)))
             (try (save-light-state-async! state-file st') (catch :default _ nil)))
           (when (and (not (:ok? res)) (:stage res))
             (light-args/emit-stderr-diagnose! {:reason :backup-publish-failed
                                                :detail (if (:rpc-error res)
                                                          (str "rpc-" (name (:rpc-error res)) "-" (:status res))
                                                          (str (name (:stage res)) "-http-" (:status res)))}))
           (cb (assoc (hub-common/native->compat
                       (hub-common/hub-fx st' {:reply (light-rt/format-backup-put-response
                                                       res {:subnet-id sub-id :canonical-error->wire-fn errors/canonical-error->wire})}))
                      :ok? (boolean (:ok? res))))))))

    "backup-restore"
    (let [st @state-atom
          provider (:key-provider identity)
          own-pk (kp/public-key provider)
          {:keys [subnet-id slot min-expected-seq observed-hwm] art-relay :relay-url}
          (light-rt/extract-stage-c-backup-opts cmd-map opts relay-url backup/default-backup-slot)
          sub-id subnet-id
          path (backup/backup-pointer-path own-pk slot)
          base-url (light-args/node-artifact-base-url art-relay)]
      (conn-core/fetch-backup-pointer-and-blob!
       {:relay-base base-url :subnet-id sub-id :backup-path path :default-seq 1
        :url-encode js/encodeURIComponent :compact-bytes crypto/compact-u8
        :get-list! (fn [list-url done]
                     (mealy-rpc/node-http-get-bytes-signed!
                      state-atom list-url nil 10000 nil
                      {:pk own-pk :sk provider :method "GET" :path "/artifact/v1/list" :subnet sub-id}
                      (fn [l-res]
                        (done (if (:ok? l-res)
                                (assoc l-res :parsed (try (light-args/parse-json-safe (light-args/bytes->utf8-safe (:bytes l-res))) (catch :default _ nil)))
                                l-res)))))
        :get-blob! (fn [cid blob-url done]
                     (mealy-rpc/node-http-get-bytes-signed!
                      state-atom (str blob-url "?subnet=" (js/encodeURIComponent sub-id)) nil 10000 nil
                      {:pk own-pk :sk provider :method "GET" :path (str "/artifact/v1/blob/" cid) :subnet sub-id}
                      done))}
       (fn [fetched]
         (let [emit! (fn [ok? s r] (cb (assoc (hub-common/native->compat (hub-common/hub-fx s {:reply r})) :ok? ok?)))]
           (if-not (:ok? fetched)
             (emit! false st (light-rt/format-backup-restore-fetch-error fetched path {:cmd-key? false}))
             (let [res (light-args/restore-node-encrypted-backup
                        {:key-provider provider :local-state @state-atom
                         :blob (:blob fetched) :pointer (:pointer fetched) :slot slot
                         :min-expected-seq min-expected-seq :observed-hwm observed-hwm})]
               (if-not (:ok? res)
                 (emit! false @state-atom (light-rt/format-backup-restore-response res {:cmd-key? false}))
                 (let [st' (assoc (:state res) :keystore-security-tier (:keystore-security-tier identity))]
                   (kernel-exec/exec-effects! (:effects res) {:fx/diagnose light-args/emit-stderr-diagnose!} {:on-diagnose! light-args/emit-stderr-diagnose!})
                   (reset! state-atom st')
                   (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
                   (emit! true st' (light-rt/format-backup-restore-response res {:cmd-key? false :restored-flag? true}))))))))))

    "identity-migrate"
    (let [{:keys [passphrase diagnostics]} (light-args/resolve-node-keystore-passphrase! (conn-core/extract-cmd-passphrase-opts cmd-map opts))
          emit! (fn [ok? s r] (cb (assoc (hub-common/native->compat (hub-common/hub-fx s {:reply r})) :ok? ok?)))]
      (doseq [d diagnostics] (light-args/emit-stderr-diagnose! d))
      (if (str/blank? (str passphrase))
        (emit! false @state-atom
               (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "missing-passphrase"})))
        (let [identity-dir (.join light-args/node-path (str state-dir) "identity")
              _ (.mkdirSync light-args/node-fs identity-dir #js {:recursive true})
              enc-file (.join light-args/node-path identity-dir "keystore.enc.edn")
              seed (kp/extract-ed25519-seed (:privkey-bytes identity))
              verify-open (mealy-rpc/write-sealed-keystore! enc-file
                                                            {:pubkey (:pubkey-hex identity)
                                                             :seed-bytes seed
                                                             :passphrase passphrase
                                                             :created-ms (.now js/Date)
                                                             :metadata {:cert-pem (get-in identity [:cert-data :cert])
                                                                        :key-pem (get-in identity [:cert-data :key])
                                                                        :fingerprint (:fingerprint identity)
                                                                        :ice-creds (:ice-creds identity)}}
                                                            true)]
          (if-not (:ok? verify-open)
            (emit! false @state-atom
                   (errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail "migration-verify-failed"})))
            (let [st' (-> @state-atom
                          (assoc :keystore-security-tier :encrypted-keystore-0600)
                          (fx/record-diag :keystore-migrated-to-encrypted))]
              (light-args/emit-stderr-diagnose! {:reason :keystore-migrated-to-encrypted :path enc-file})
              (reset! state-atom st')
              (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil)))
              (emit! true st'
                     {"ok" true
                      "migrated" true
                      "keystore_security_tier" "encrypted-keystore-0600"
                      "path" enc-file}))))))

    "rotate-principal"
    (conn-core/handle-rotate-principal!
     cmd-map state-atom identity relay-url opts
     {:resolve-passphrase! light-args/resolve-node-keystore-passphrase!
      :on-diagnostics! #(doseq [d %] (light-args/emit-stderr-diagnose! d))
      :ensure-enc-file! (fn []
                          (let [identity-dir (.join light-args/node-path (str state-dir) "identity")]
                            (.mkdirSync light-args/node-fs identity-dir #js {:recursive true})
                            (.join light-args/node-path identity-dir "keystore.enc.edn")))
      :file-exists? #(.existsSync light-args/node-fs %)
      :read-utf8! #(.readFileSync light-args/node-fs % "utf8")
      :write-sealed-and-reopen! (fn [enc-file ks-opts] (mealy-rpc/write-sealed-keystore! enc-file ks-opts true))
      :submit-envelope! (fn [rurl env done]
                          (mealy-rpc/submit-relay-envelope! rurl env {:timeout-ms 5000}
                                                            (fn [r] (done (boolean (and (map? r) (or (true? (:ok r)) (true? (get r "ok")))))))))
      :format-error #(errors/canonical-error->wire (errors/canonical-error :keystore-unlock-failed {:detail %}))
      :build-base-meta (fn []
                         {:cert-pem (get-in identity [:cert-data :cert])
                          :key-pem (get-in identity [:cert-data :key])
                          :fingerprint (:fingerprint identity)
                          :ice-creds (:ice-creds identity)})
      :on-rotated-commit! (fn [st' bundle enc-file]
                            (light-args/emit-stderr-diagnose! {:reason :principal-rotated :principal-id (:principal-id bundle) :path enc-file})
                            (reset! state-atom st')
                            (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil))))}
     cb)

    ("provision-kem-keys" "rotate-kem-keys")
    (conn-core/handle-provision-or-rotate-kem-keys!
     verb cmd-map state-atom identity opts
     {:resolve-passphrase! light-args/resolve-node-keystore-passphrase!
      :provision-kem-keys kp/provision-keystore-kem-keys
      :on-diagnostics! #(doseq [d %] (light-args/emit-stderr-diagnose! d))
      :enc-file-path (fn []
                       (let [eff-state-dir (or state-dir (:state-dir opts) (.join light-args/node-path (.homedir light-args/node-os) ".bitecho-light"))]
                         (.join light-args/node-path (str eff-state-dir) "identity" "keystore.enc.edn")))
      :file-exists? #(.existsSync light-args/node-fs %)
      :read-utf8! #(.readFileSync light-args/node-fs % "utf8")
      :write-utf8-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
      :on-committed! (fn [st'] (when state-file (try (save-light-state-async! state-file st') (catch :default _ nil))))}
     cb)
    nil))

;; =============================================================================
;; 4. Single-Authority Shell Lifecycle State Machine (Rules 4 & 5)
;; =============================================================================

(def ^:private mesh-chunk-handlers-atom (cursor process-runtime-atom [:mesh-chunk-handlers]))

(defn- try-dispatch-mesh-chunk-res!
  "Intercepts inbound `:artifact-blob-chunk-res` (BIP-022 Stage D.1) and `:rpc-res`
   (BIP-039 Wave D M1) frames strictly by `:req-id`.
   Returns true if handled, false otherwise. Emits counted Rule 5 diagnostics on error."
  ([payload]
   (try-dispatch-mesh-chunk-res! payload nil nil))
  ([payload state-atom event-out]
   (let [has-chunk? (boolean (seq @mesh-chunk-handlers-atom))
         has-rpc? (boolean (seq (get @process-runtime-atom :rpc-wire-callbacks)))]
     (when (or has-chunk? has-rpc?)
       (let [decoded (try (hub-pers/thaw-payload payload) (catch :default _ nil))]
         (cond
           (and has-rpc? (map? decoded) (= :rpc-res (:type decoded)))
           (let [req-id (str (:req-id decoded))
                 handler (get-in @process-runtime-atom [:rpc-wire-callbacks req-id])]
             (when (fn? handler)
               (swap! process-runtime-atom update :rpc-wire-callbacks dissoc req-id)
               (try
                 (handler decoded)
                 (catch :default e
                   (let [msg (or (ex-message e) (str e))]
                     (when state-atom
                       (inc-diag! state-atom :wire-rpc-dispatch-error))
                     (when event-out
                       (event-out {"event" "diagnose"
                                   "reason" "wire-rpc-dispatch-error"
                                   "req_id" req-id
                                   "detail" msg})))))
               true))

           (and has-chunk? (map? decoded) (= :artifact-blob-chunk-res (:type decoded)))
           (let [req-id (:req-id decoded)
                 cid (str (:cid decoded))
                 handler (when req-id (get @mesh-chunk-handlers-atom req-id))]
             (when (fn? handler)
               (try
                 (handler decoded)
                 (catch :default e
                   (let [msg (or (ex-message e) (str e))]
                     (when state-atom
                       (inc-diag! state-atom :mesh-chunk-dispatch-error))
                     (when event-out
                       (event-out {"event" "auto-update-diagnose"
                                   "reason" "mesh-chunk-dispatch-error"
                                   "cid" cid
                                   "detail" msg})))))
               true))))))))

;; =============================================================================
;; 5. Async DataChannel Dialing, Validator Quorum Sync, & Directory Fetching
;; =============================================================================

(def make-client-callbacks
  "Creates callback handlers for client DataChannel connection on Node.js, delegating to `ln-shared/make-client-callbacks`."
  (fn [client-node channel-id on-connected send-fn-atom ctx]
    (ln-shared/make-client-callbacks
     client-node channel-id on-connected send-fn-atom ctx
     {:apply-conn-event! light-args/apply-conn-event!
      :sync-conn-diagnostics! light-args/sync-conn-diagnostics!
      :create-data-channel! api/create-data-channel!
      :try-dispatch-chunk-res! try-dispatch-mesh-chunk-res!
      :with-state-lock! (fn [_c f] (f))
      :node-transport-ip light-rt/node-transport-ip
      :execute-cache-effects! run-cache-effects-node!
      :save-state-async! save-light-state-async!
      :dial-p2p-peer! dial-p2p-peer!
      :send-routed-envelopes! ln-shared/send-routed-envelopes!
      :dispatch-auto-reply! (fn [envs sfa sa ca eo rfn copts]
                              (ln-shared/dispatch-auto-reply!
                               envs sfa sa ca eo rfn copts
                               {:apply-conn-event! light-args/apply-conn-event!
                                :sync-conn-diagnostics! light-args/sync-conn-diagnostics!
                                :reconnect-mode :cps}))
      :on-close-pre! #(on-connected :connect-failed)
      :proactive-reconnect! (fn [rfn _c] (rfn (fn [_] nil)))})))

(def dial-single-node!
  "Dials a single validator node via `datachannel.api` (UDP, TCP, or HTTP CONNECT proxy) on Node.js
   and invokes `(cb {:ok? true ...})` or `(cb {:ok? false :error ...})`."
  (fn [identity node opts cb]
    (let [client-node (api/create-node (light-rt/build-validator-node-config identity node opts nil))
          channel-id (rt-adapter/make-io-cell nil)
          send-fn-atom (rt-adapter/make-io-cell nil)
          dial-st (rt-adapter/make-io-cell {:settled? false :timer nil})
          send-fn (light-rt/make-validator-send-fn
                   client-node channel-id (assoc opts :identity identity)
                   {:bytes-pred #(instance? js/Uint8Array %) :api-send! api/send!
                    :apply-conn-event! light-args/apply-conn-event! :sync-conn-diagnostics! light-args/sync-conn-diagnostics!})
          _ (reset! send-fn-atom send-fn)
          settle! (fn [res]
                    (when (kernel-exec/swap-transition!
                           dial-st #(if (:settled? %) [% false] [(assoc % :settled? true) true]))
                      (when-let [t (:timer @dial-st)] (js/clearTimeout t) (swap! dial-st assoc :timer nil))
                      (cb (ln-shared/dial-single-node-outcome res client-node channel-id send-fn api/close!))))
          callbacks (make-client-callbacks client-node channel-id settle! send-fn-atom (assoc opts :identity identity))
          transport (:transport opts)
          remote-sdp (light-rt/build-validator-remote-sdp node opts boot-codec/normalize-fingerprint #(light-args/resolve-proxy-url nil))]
      (swap! dial-st assoc :timer (js/setTimeout #(settle! :timeout) (schema/long0 (:timeout-ms opts) 8000)))
      (try
        (if (or (= transport :tcp) (= transport :connect))
          (api/start-tcp! client-node remote-sdp callbacks)
          (api/start! client-node remote-sdp callbacks))
        (api/set-max-message-size! client-node)
        (catch :default _ (settle! :connect-failed))))))

(def connect-validators!
  "Establishes WebRTC DataChannel connection to validators in `bootstrap-descriptor` on Node.js,
   delegating failover orchestration to `conn-core/connect-validators!`."
  (fn [identity bootstrap-descriptor opts cb]
    (conn-core/connect-validators!
     identity bootstrap-descriptor opts
     {:make-relay-send-fn
      (fn [relay-url o]
        (let [q-cell (rt-adapter/make-io-cell {:q #queue [] :in-flight? false})
              state-atom (:state-atom o)
              drain! (fn drain! []
                       (if-let [[env send-cb] (peek (:q @q-cell))]
                         (mealy-rpc/submit-relay-envelope!
                          relay-url env (assoc o :identity identity)
                          (fn [r]
                            (let [ok? (true? (or (get r "ok") (:ok r)))
                                  err (when-not ok? (or (get r "error") (:error r) "relay-send-failed"))]
                              (when-not ok?
                                (light-rt/record-conn-diagnostic! state-atom :validator-relay-send-failed {:error err}))
                              (swap! q-cell update :q pop)
                              (when send-cb
                                (send-cb (if ok?
                                           {:ok? true}
                                           {:ok? false
                                            :error err
                                            :permanent? (hub-storage/permanent-relay-send-error? err)})))
                              (drain!))))
                         (swap! q-cell assoc :in-flight? false)))]
          (fn [env & [send-cb]]
            (when (kernel-exec/swap-transition!
                   q-cell
                   (fn [s]
                     (let [s1 (update s :q conj [env send-cb])]
                       (if (:in-flight? s1)
                         [s1 false]
                         [(assoc s1 :in-flight? true) true]))))
              (drain!))
            true)))
      :validate-node-fingerprints light-rt/validate-node-fingerprints
      :invoke-custom-dialer! (fn [dialer id bs o on-res] (dialer id bs o on-res))
      :ordered-validator-candidates light-rt/ordered-validator-candidates
      :dial-single-node! dial-single-node!}
     cb)))

;; =============================================================================
;; 6. JSONL Output, `wait-event`, `serve`, & `one-shot` Execution Modes
;; =============================================================================

(def append-event-jsonl!
  "BIP-025 §5.2 (V1): Appends a single JSON object line to `events-out-path` with a `timestamp_ms` field
   via `light-rt/enrich-event-jsonl-record`, enforcing bounded atomic rotate-1."
  (fn
    ([events-out-path data] (append-event-jsonl! events-out-path data nil))
    ([events-out-path data opts]
     (when (and (some? events-out-path) (not (str/blank? (str events-out-path))) (map? data))
       (let [p (str events-out-path)
             parent (.dirname light-args/node-path p)
             _ (when parent (.mkdirSync light-args/node-fs parent #js {:recursive true}))
             safe-data (status-core/sanitize-log-payload data light-args/log-sanitize-opts)
             enriched (light-rt/enrich-event-jsonl-record safe-data (js/Date.now))
             line (str (light-args/write-json-str enriched) "\n")
             line-bytes (.-length (js/Buffer.from line "utf8"))
             max-bytes (max 1 (long (or (:max-events-log-bytes opts)
                                        (:events-log-max-bytes @light-runtime-telemetry-atom)
                                        cli/default-max-events-log-bytes)))
             cur-size (if (.existsSync light-args/node-fs p)
                        (try (.-size (.statSync light-args/node-fs p)) (catch :default _ 0))
                        0)]
         (when (and (pos? cur-size) (> (+ cur-size line-bytes) max-bytes))
           (let [rot-path (str p ".1")]
             (.renameSync light-args/node-fs p rot-path)
             (inc-diag! :events-log-rotated)
             (when-let [st-atom (:state-atom opts)]
               (inc-diag! st-atom :events-log-rotated))
             (try (light-args/emit-stderr-diagnose! {:reason :events-log-rotated :path rot-path})
                  (catch :default _ nil))))
         (.appendFileSync light-args/node-fs p line "utf8")
         (swap! light-runtime-telemetry-atom assoc
                :events-log-bytes (if (and (pos? cur-size) (> (+ cur-size line-bytes) max-bytes))
                                    line-bytes
                                    (+ cur-size line-bytes))
                :events-log-max-bytes max-bytes))))))

(def ^:private events-out-error-count-atom (cursor process-runtime-atom [:telemetry :events-out-errors]))

(def emit-json-line!
  "Writes `data` as a JSON line to `process.stdout` and optionally mirrors to `events-out-path`."
  (fn
    ([data] (emit-json-line! data nil nil))
    ([data events-out-path] (emit-json-line! data events-out-path nil))
    ([data events-out-path state-atom]
     (let [safe-data (status-core/sanitize-log-payload data light-args/log-sanitize-opts)]
       (.write (.-stdout js/process) (str (light-args/write-json-str safe-data) "\n"))
       (ln-shared/emit-events-out-with-diagnostics!
        events-out-path safe-data append-event-jsonl!
        #(swap! events-out-error-count-atom inc)
        state-atom
        (fn [err]
          (.write (.-stderr js/process)
                  (str "WARN: append-event-jsonl! failed for " events-out-path ": " err "\n"))))))))

(defn read-new-cmd-file-lines-with-ino!
  "BIP-025 §5.2 (V1): Inode-aware reader across atomic `<path> -> <path>.1` rotations."
  [cmd-file-path cursor]
  (cli/read-lines-with-ino-adapter!
   cmd-file-path cursor
   {:stat-meta (fn [p]
                 (when (.existsSync light-args/node-fs p)
                   (try (let [st (.statSync light-args/node-fs p)] {:ino (.-ino st) :size (.-size st)})
                        (catch :default _ nil))))
    :read-lines! light-args/read-new-cmd-file-lines!}))

(def run-wait-event!
  "Polls `--events-out` (or `<state-dir>/events.jsonl`) via `ln-shared/run-wait-event!`
   with inode-aware `{:offset :ino}` tailing and `.1` rotation drain."
  (fn [opts]
    (ln-shared/run-wait-event!
     opts
     {:default-state-dir #(.join light-args/node-path (.homedir light-args/node-os) ".bitecho" "light-node")
      :join-path (fn [d f] (.join light-args/node-path d f))
      :warn-events-out-mismatch!
      (fn [sd ep]
        (ln-shared/check-events-out-mismatch!
         sd ep
         {:read-control-json (fn [d]
                               (let [cf (.join light-args/node-path d "control.json")]
                                 (when (.existsSync light-args/node-fs cf)
                                   (try (light-args/parse-json-safe (.readFileSync light-args/node-fs cf "utf8"))
                                        (catch :default _ nil)))))
          :canonical-path #(.resolve light-args/node-path %)
          :warn! #(.write (.-stderr js/process) (str % "\n"))}))
      :init-cursor (fn [ep scan-from-start?]
                     (let [st (when (.existsSync light-args/node-fs ep)
                                (try (.statSync light-args/node-fs ep) (catch :default _ nil)))]
                       {:offset (if (and (not scan-from-start?) st) (.-size st) 0)
                        :ino (when st (.-ino st))}))
      :read-new-lines-with-cursor! read-new-cmd-file-lines-with-ino!
      :parse-json light-args/parse-json-safe
      :emit! emit-json-line!
      :schedule-next! (fn [ms f] (js/setTimeout f ms))}
     (fn [res] (.exit js/process (if (:ok? res) 0 1))))))

;; =============================================================================
;; P2P Direct Signaling & Transport Binding
;; =============================================================================

(def dial-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel (TCP/UDP/mDNS) or HTTPS relay leg,
   delegating shared orchestration to `bitecho.shell.light-node-shared/dial-p2p-peer!`."
  (fn [state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info & [state-file]]
    (ln-shared/dial-p2p-peer!
     state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info state-file
     {:resolve-proxy-url #(light-args/resolve-proxy-url nil)
      :plan-dial-targets (fn [pk cands]
                           (let [ca (:conn-atom dial-info)
                                 relays (or (:relay-urls dial-info) (:relay-urls @state-atom))]
                             (when (and ca (nil? (get-in @ca [:disco :hwm pk])) (seq relays))
                               (mealy-rpc/fetch-and-discover-peer-transports! ca relays pk nil))
                             (light-rt/plan-p2p-dial-targets!
                              (or (:disco dial-info) (when ca (:disco @ca)) (:disco @state-atom))
                              pk :node cands api/close!)))
      :save-state-async! save-light-state-async!
      :after-mdns-delay! (fn [queried? f] (if queried? (js/setTimeout f 50) (f)))
      :dial-https-leg!
      (fn [cand {:keys [peer-pk sid]} on-result]
        (let [initial-url (light-rt/normalize-p2p-https-relay-url cand)
              local-pub (or (:pubkey @state-atom) "")
              assigned-gen (rt-adapter/make-io-cell nil)
              on-close-fired? (rt-adapter/make-io-cell false)
              poll-st (rt-adapter/make-io-cell {:timer nil :since-mseq 0 :since-bseq 0 :consec-errs 0})
              on-close-fn (fn [ev]
                            (when-let [t (:timer @poll-st)] (js/clearTimeout t) (swap! poll-st assoc :timer nil))
                            ((ln-shared/make-p2p-on-close-fn
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              assigned-gen on-close-fired? state-file save-light-state-async!)
                             ev))
              poll-opts (fn [base]
                          (cond-> (assoc base :state-atom state-atom)
                            (light-args/node-synced-epoch state-atom) (assoc :poll-epoch (light-args/node-synced-epoch state-atom))))
              start-https!
              (fn [active-url]
                (let [peer-send! (fn [env]
                                   (if @on-close-fired?
                                     false
                                     (try (mealy-rpc/submit-relay-envelope! active-url env {:timeout-ms 5000} (fn [_] nil)) true
                                          (catch :default _ false))))
                      peer-close! #(try (on-close-fn {:type :on-close}) (catch :default _ nil))
                      my-gen (ln-shared/register-p2p-peer-and-bind!
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              peer-send! peer-close! {:transport "https" :relay-url active-url :env2-ctx (:env2-ctx dial-info)}
                              assigned-gen hub-msg/build-p2p-link-bind-envelope state-file save-light-state-async!)
                      poll-loop!
                      (fn poll-loop! []
                        (when (and (not @on-close-fired?) p2p-peers-atom
                                   (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                          (let [{:keys [since-mseq since-bseq]} @poll-st]
                            (mealy-rpc/poll-relay-envelopes!
                             active-url local-pub privkey-bytes
                             (poll-opts {:since-seq since-mseq :since-broadcast-seq since-bseq :timeout-ms 1500})
                             (fn [poll-res]
                               (when (and (not @on-close-fired?) p2p-peers-atom
                                          (= my-gen (get-in @p2p-peers-atom [peer-pk :generation])))
                                 (let [{:keys [since-mseq since-bseq consec-errs]} @poll-st
                                       b (ln-shared/ingest-p2p-https-poll-batch!
                                          state-atom poll-res active-url privkey-bytes emit-event!
                                          ln-shared/send-routed-envelopes! p2p-peers-atom ingress-peers-atom
                                          since-mseq since-bseq fressian/hex->bytes
                                          #(when state-file (try (save-light-state-async! state-file @state-atom) (catch :default _ nil)))
                                          (:env2-ctx dial-info))
                                       {:keys [delay-ms consecutive-errors]}
                                       (relay/compute-relay-poll-delay-ms
                                        {:poll-res poll-res :consecutive-errors consec-errs :base-delay-ms 250 :max-delay-ms 30000})]
                                   (swap! poll-st assoc
                                          :since-mseq (:since-mseq b)
                                          :since-bseq (:since-bseq b)
                                          :consec-errs consecutive-errors
                                          :timer (js/setTimeout poll-loop! delay-ms)))))))))]
                  (swap! poll-st assoc :timer (js/setTimeout poll-loop! 100))
                  (on-result true)))]
          (mealy-rpc/poll-relay-envelopes!
           initial-url local-pub privkey-bytes (poll-opts {:since-seq 0 :timeout-ms 0})
           (fn [probe-res]
             (if (light-rt/p2p-https-probe-ok? probe-res)
               (start-https! initial-url)
               (if-let [loopback-fb (light-rt/p2p-https-loopback-fallback-url initial-url (:host cand))]
                 (mealy-rpc/poll-relay-envelopes!
                  loopback-fb local-pub privkey-bytes (poll-opts {:since-seq 0 :timeout-ms 0})
                  (fn [fb-res] (if (light-rt/p2p-https-probe-ok? fb-res) (start-https! loopback-fb) (on-result false))))
                 (on-result false)))))))
      :dial-datachannel-leg!
      (fn [cand {:keys [peer-pk sid proxy-url]} on-result]
        (let [transport (or (:transport cand) :tcp)
              client-node (api/create-node {:port 0 :setup "active"})
              assigned-gen (rt-adapter/make-io-cell nil)
              on-close-fired? (rt-adapter/make-io-cell false)
              dc-st (rt-adapter/make-io-cell {:channel-id nil :settled? false :timer nil})
              claim-settle! #(kernel-exec/swap-transition!
                              dc-st (fn [s] (if (:settled? s) [s false] [(assoc s :settled? true) true])))
              clear-t! #(when-let [t (:timer @dc-st)] (js/clearTimeout t) (swap! dc-st assoc :timer nil))
              settle! (fn [ok?]
                        (when (claim-settle!)
                          (clear-t!)
                          (when-not ok? (try (api/close! client-node) (catch :default _ nil)))
                          (on-result ok?)))
              {:keys [peer-send! on-close-fn peer-close! on-message remote-sdp]}
              (ln-shared/make-p2p-dc-peer-handlers
               {:state-atom state-atom :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom
                :peer-pk peer-pk :sid sid :privkey-bytes privkey-bytes :emit-event! emit-event!
                :send-routed-envelopes! ln-shared/send-routed-envelopes! :state-file state-file :save-state-async! save-light-state-async!
                :cand cand :dial-info dial-info :normalize-fingerprint boot-codec/normalize-fingerprint :proxy-url proxy-url
                :client-node client-node :get-channel-id #(:channel-id @dc-st)
                :assigned-gen assigned-gen :on-close-fired? on-close-fired?
                :bytes-pred #(instance? js/Uint8Array %) :api-send! api/send! :api-close! api/close!})
              on-opened! (fn [evt]
                           (swap! dc-st assoc :channel-id (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0))
                           (when (claim-settle!)
                             (clear-t!)
                             (ln-shared/register-p2p-peer-and-bind!
                              state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                              peer-send! peer-close! {:transport (name transport) :env2-ctx (:env2-ctx dial-info)}
                              assigned-gen hub-msg/build-p2p-link-bind-envelope state-file save-light-state-async!)
                             (on-result true)))
              callbacks {:on-open on-opened!
                         :on-data-channel on-opened!
                         :on-message on-message
                         :on-close (fn [ev] (if (:settled? @dc-st) (on-close-fn ev) (settle! false)))}]
          (swap! dc-st assoc :timer (js/setTimeout #(settle! false) 3000))
          (try
            (api/set-callbacks! client-node callbacks)
            (if (or (= transport :tcp) (= transport :connect))
              (api/start-tcp! client-node remote-sdp callbacks)
              (api/start! client-node remote-sdp callbacks))
            (catch :default _ (settle! false)))))})))

(def start-ingress-tcp-listener!
  "Starts a passive RFC 4571 DTLS-over-TCP & UDP DataChannel ingress listener on Node.js,
   delegating peer connection and listener lifecycle to `ln-shared`."
  (fn [identity opts]
    (let [tcp-port (int (or (:ingress-tcp-port opts) 0))
          udp-port (int (or (:p2p-udp-port opts) tcp-port 0))]
      (when (or (pos? tcp-port) (pos? udp-port))
        (let [{:keys [state-atom]} opts
              ingress-peers-atom (or (:ingress-peers-atom opts)
                                     (do (swap! process-runtime-atom assoc-in [:ingress-fallback :peers] {})
                                         (cursor process-runtime-atom [:ingress-fallback :peers])))
              peer-ice-pwds (or (:peer-ice-pwds opts)
                                (do (swap! process-runtime-atom assoc-in [:ingress-fallback :ice-pwds] {:order []})
                                    (cursor process-runtime-atom [:ingress-fallback :ice-pwds])))
              on-conn-fn
              (ln-shared/make-ingress-on-connection-fn
               identity opts ingress-peers-atom
               {:set-max-message-size! api/set-max-message-size!
                :peer-node-key (fn [_pn] (str "ing-" (.now js/Date) "-" (.toString (.randomBytes light-args/node-crypto 4) "hex")))
                :bytes-pred #(instance? js/Uint8Array %)
                :api-send! api/send!
                :api-close! api/close!
                :api-set-callbacks! api/set-callbacks!
                :admit-bounded-peer! ln-shared/admit-bounded-peer-entry!
                :verify-p2p-link-bind hub-msg/verify-p2p-link-bind
                :node-transport-ip light-rt/node-transport-ip
                :execute-cache-effects! run-cache-effects-node!
                :fetch-keybox-bundle! (fn [eff id sa sf eo rurl] (fetch-keybox-bundle-node! eff id sa sf eo rurl))
                :save-state-async! save-light-state-async!
                :dial-p2p-peer! dial-p2p-peer!
                :send-routed-envelopes! ln-shared/send-routed-envelopes!
                :send-routed-envelopes-async! light-args/node-send-routed-envelopes-async!
                :connection-live? light-rt/connection-live?})]
          (ln-shared/start-p2p-ingress-listeners!
           identity opts tcp-port udp-port ingress-peers-atom peer-ice-pwds on-conn-fn
           {:listen-tcp! api/listen-tcp!
            :listen-udp! api/listen!
            :on-udp-error! (fn [e]
                             (when state-atom
                               (light-rt/record-conn-diagnostic! state-atom :udp-listen-failed {:port udp-port :error (or (ex-message e) (str e))})))
            :close! api/close!}))))))

(defn- make-node-vcs-io
  [state-file state-atom identity]
  (let [state-dir (when (and state-file (not (str/blank? (str state-file))))
                    (.dirname light-args/node-path (str state-file)))
        rpc-pk (or (:pubkey-hex identity) (:pubkey identity))
        rpc-sk (:privkey-bytes identity)
        has-rpc-creds? (and (schema/non-blank-str? rpc-pk) (some? rpc-sk))
        fetch-remote!
        (fn [urls cid sub-id max-bytes cb]
          (let [norm-cid (str/lower-case (str/trim (str cid)))
                clean-urls (vec (distinct (keep relay/normalize-relay-base-url urls)))
                max-b (when (some? max-bytes) (long max-bytes))]
            (letfn [(try-url [rem]
                      (if (empty? rem)
                        (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
                        (let [base (first rem)
                              legacy-get!
                              (fn []
                                (let [bpath (str "/artifact/v1/blob/" norm-cid)
                                      q (when (schema/non-blank-str? sub-id)
                                          (str "?subnet=" (js/encodeURIComponent sub-id)))
                                      get-opts (when max-b {:max-bytes max-b})]
                                  (mealy-rpc/node-http-get-bytes-signed!
                                   state-atom (str base bpath q) nil 15000 get-opts
                                   (when has-rpc-creds?
                                     {:pk rpc-pk :sk rpc-sk :method "GET" :path bpath :subnet sub-id})
                                   (fn [res]
                                     (cond
                                       (and (:ok? res) (:bytes res))
                                       (let [u8 (crypto/compact-u8 (:bytes res))
                                             actual (vcs-patch/blob-cid u8)]
                                         (if (= actual norm-cid)
                                           (cb {:ok? true :bytes u8})
                                           (do
                                             (inc-diag! state-atom :remote-blob-cid-mismatch)
                                             (cb {:ok? false :error-kw :vcs-blob-hash-mismatch
                                                  :detail {:cid norm-cid :actual actual}}))))

                                       (= "response-too-large" (:error res))
                                       (cb {:ok? false
                                            :error-kw :vcs-checkout-too-large
                                            :detail {:cid norm-cid
                                                     :bytes (or (:total-bytes res) (:received-bytes res))
                                                     :max-bytes max-b}})

                                       :else
                                       (try-url (rest rem)))))))]
                          (if has-rpc-creds?
                            (conn-core/storage-rpc-get-blob!
                             state-atom
                             (cond-> {:cid norm-cid :subnet sub-id}
                               max-b (assoc :max-bytes max-b))
                             (merge {:pubkey-hex rpc-pk
                                     :privkey-bytes rpc-sk
                                     :relay-url base
                                     :relay-only? true
                                     :wire-available? false
                                     :state-snapshot (select-keys @state-atom conn-core/env2-snapshot-keys)}
                                    (conn-core/build-outbound-env2-opts @state-atom identity nil {:relay-url base}))
                             {:send-http-rpc! light-args/node-http-rpc-sender!}
                             (fn [rpc-res]
                               (cond
                                 (and (:ok? rpc-res) (:bytes rpc-res))
                                 (let [u8 (crypto/compact-u8 (:bytes rpc-res))]
                                   (if (= norm-cid (vcs-patch/blob-cid u8))
                                     (cb {:ok? true :bytes u8})
                                     (cb {:ok? false :error-kw :vcs-blob-hash-mismatch
                                          :detail {:cid norm-cid :actual (vcs-patch/blob-cid u8)}})))

                                 (= :vcs-checkout-too-large (:error rpc-res))
                                 (cb {:ok? false
                                      :error-kw :vcs-checkout-too-large
                                      :detail {:cid norm-cid :bytes (:bytes rpc-res) :max-bytes max-b}})

                                 (= :blob-cid-mismatch (:error rpc-res))
                                 (cb {:ok? false :error-kw :vcs-blob-hash-mismatch :detail {:cid norm-cid}})

                                 (conn-core/storage-rpc-payment-or-enforce-error? rpc-res)
                                 (cb {:ok? false
                                      :error-kw :vcs-missing-blob
                                      :detail {:cid norm-cid
                                               :status (:status rpc-res)
                                               :rpc_error (some-> (or (:rpc-error rpc-res) (:error rpc-res)) name)}})

                                 :else
                                 (legacy-get!))))
                            (legacy-get!)))))]
              (try-url clean-urls))))]
    {:read-cache-blob!
     (fn [cid]
       (if state-file
         (let [r (hydrate-cache-blob! state-file @state-atom cid {:sync? true})]
           (if (:hit? r)
             {:ok? true :bytes (:bytes r)}
             {:ok? false}))
         {:ok? false}))
     :write-cache-blob!
     (fn [cid bs]
       (when state-dir
         (write-cache-blob! state-dir cid bs)))
     :fetch-remote-blob!
     (fn [urls cid sub-id cb]
       (fetch-remote! urls cid sub-id nil cb))
     :fetch-remote-blob-bounded!
     fetch-remote!
     :put-remote-artifact!
     (fn [rurl blob ptr sub-id id-map st-snap cb]
       (mealy-rpc/post-artifact-to-relay!
        rurl "artifact-put"
        {"ok" true
         "blob" blob
         "pointer" ptr
         "subnet_id" sub-id
         :blob-auth-identity id-map
         :storage-rpc-state-snapshot (select-keys st-snap conn-core/env2-snapshot-keys)}
        cb))
     :fetch-remote-pointer-seq!
     (fn [rurl sub-id ptr-path cb]
       (mealy-rpc/fetch-remote-pointer-seq-async! state-atom identity rurl sub-id ptr-path cb))
     :walk-import-dir!
     (fn [in-dir limits]
       (let [sep (.-sep light-args/node-path)]
         (light-rt/walk-vcs-import-dir!
          in-dir limits
          {:init-root (fn [root-str]
                        (let [root-st (when (.existsSync light-args/node-fs root-str) (.lstatSync light-args/node-fs root-str))]
                          (if (or (nil? root-st) (.isSymbolicLink root-st) (not (.isDirectory root-st)))
                            {:ok? false}
                            (let [abs-root (.resolve light-args/node-path root-str)
                                  abs-real-root (.realpathSync light-args/node-fs abs-root)]
                              {:ok? true :abs-root abs-root :real-root abs-real-root}))))
           :real-path #(.realpathSync light-args/node-fs %)
           :within-root? (fn [rp rr]
                           (or (= rp rr)
                               (str/starts-with? rp (if (str/ends-with? rr sep) rr (str rr sep)))))
           :list-children (fn [cur-dir]
                            (mapv (fn [nm] {:name nm :path (.join light-args/node-path cur-dir nm)})
                                  (.readdirSync light-args/node-fs cur-dir)))
           :rel-path (fn [abs-root full]
                       (.replace (.relative light-args/node-path abs-root full) (js/RegExp. "\\\\" "g") "/"))
           :stat-child (fn [full]
                         (let [st (.lstatSync light-args/node-fs full)]
                           {:symlink? (.isSymbolicLink st) :dir? (.isDirectory st) :file? (.isFile st)}))
           :read-regular (fn [full rel max-file]
                           (light-args/read-node-regular-nofollow-bounded
                            full rel max-file :vcs-file-too-large :vcs-invalid-source-dir))})))
     :read-patch-file!
     (fn [patch-file max-bytes]
       (try
         (let [p (str patch-file)
               st (when (.existsSync light-args/node-fs p) (.lstatSync light-args/node-fs p))]
           (cond
             (or (nil? st) (.isSymbolicLink st) (not (.isFile st)))
             {:ok? false :error (if (and st (.isSymbolicLink st)) :vcs-symlink-not-supported :vcs-patch-read-failed)
              :detail {:patch-file p}}

             :else
             (let [rd (light-args/read-node-regular-nofollow-bounded
                       p p max-bytes :vcs-patch-too-large :vcs-patch-read-failed)]
               (if-not (:ok? rd)
                 rd
                 {:ok? true :diff (.toString ^js (:buf rd) "utf8")}))))
         (catch :default e
           {:ok? false :error :vcs-patch-read-failed :detail {:message (schema/err-msg e)}})))}))

(defn handle-node-vcs!
  "BIP-052 Phase A Node.js light-node handler for `vcs` (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
  [cmd-map state-atom identity state-file relay-url on-done]
  (light-rt/execute-vcs-async!
   cmd-map state-atom identity state-file relay-url
   (make-node-vcs-io state-file state-atom identity)
   on-done))

(defn- make-node-artifact-io-callbacks
  [get-identity-fn]
  {:handle-faucet-claim! light-args/handle-node-faucet-claim!
   :handle-statusz! mealy-rpc/handle-node-statusz!
   :handle-artifact-put-chunked! mealy-rpc/handle-node-artifact-put-chunked!
   :handle-artifact-get-chunked! mealy-rpc/handle-node-artifact-get-chunked!
   :handle-vcs! handle-node-vcs!
   :hydrate-state-for-read! (fn [sf sa verb m urls on-done]
                              (if (and (= verb "artifact-get") (seq urls))
                                (let [ident (get-identity-fn)]
                                  (hydrate-artifact-get-async!
                                   sf sa m (first urls)
                                   (merge {:state-atom sa :identity ident}
                                          (select-keys ident [:pubkey-hex :privkey-bytes]))
                                   on-done))
                                (on-done (maybe-hydrate-state-for-read! sf @sa verb m {:state-atom sa}))))
   :hydrate-pointer-readthrough! (fn [sa verb m urls on-done]
                                   (if-let [rurl (first urls)]
                                     (mealy-rpc/hydrate-pointer-readthrough-async! sa verb m rurl {:identity (get-identity-fn)} (fn [_] (on-done @sa)))
                                     (on-done @sa)))
   :post-artifact! (fn [rurl verb intent on-done]
                     (mealy-rpc/post-artifact-to-relay!
                      rurl verb
                      (if (contains? #{"storage-put" "artifact-put"} verb)
                        (assoc intent "ok" true)
                        intent)
                      on-done))
   :post-artifact-fire-and-forget! (fn [rurl verb resp]
                                     (mealy-rpc/post-artifact-to-relay! rurl verb resp (fn [_] nil)))
   :execute-cache-effects! run-cache-effects-node!
   :maybe-write-artifact-out-file! mealy-rpc/maybe-write-artifact-out-file!
   :execute-planned-effects! (fn [sa verb m res rurl on-done]
                               (mealy-rpc/execute-planned-effects-async! sa verb m res rurl nil on-done))})

(defn handle-serve-line!
  "Processes a single STDIN or `--cmd-file` JSON line in `serve` mode, invoking `(done-cb resp)` when complete.
   Delegates shared orchestration to `bitecho.shell.light-node-shared/handle-serve-line!`."
  [line ctx done-cb]
  (let [{:keys [events-out state-file]} ctx
        emit! (fn [payload]
                (emit-json-line! payload (when (state-root/mirror-to-events-log? payload) events-out)))]
    (ln-shared/handle-serve-line!
     line
     ctx
     (merge
      (make-node-artifact-io-callbacks #(:identity ctx))
      {:emit! emit!
       :on-done done-cb
       :parse-json light-args/parse-json-safe
       :resolve-relay-url (fn [bs copts]
                            (light-rt/resolve-effective-relay-url copts bs nil))
       :sync-account! mealy-rpc/maybe-sync-account-state!
       :send-http-rpc! light-args/node-http-rpc-sender!
       :fetch-directory-descriptor! mealy-rpc/fetch-directory-descriptor!
       :enrich-artifact-cmd-map (fn [verb m _relay-url] (mealy-rpc/enrich-artifact-cmd-map verb m))
       :fetch-remote-pointer-seq! (fn [rurl sub-id ptr-path cb]
                                    (mealy-rpc/fetch-remote-pointer-seq-async! (:state-atom ctx) (:identity ctx) rurl sub-id ptr-path cb))
       :handle-stage-c-verb! (fn [v m sa id rurl copts on-done]
                               (handle-node-stage-c-verb!
                                (str v) m sa id
                                (when state-file (.dirname light-args/node-path (str state-file)))
                                state-file rurl copts
                                (fn [res] (on-done (dissoc res :ok?)))))
       :build-runtime-ctx (fn []
                            (let [base (build-light-runtime-ctx)]
                              (if-let [ra (:runtime-atom ctx)]
                                (let [rt-val @ra
                                      c (:conn rt-val)
                                      mesh-summary (status-core/derive-node-mesh-summary
                                                    {:conn c
                                                     :p2p-peers (get-in rt-val [:p2p :peers])
                                                     :ingress-peers (get-in rt-val [:p2p :ingress])})]
                                  (cond-> (assoc base
                                                 :runtime-root (light-rt/runtime-atom-summary rt-val)
                                                 :mesh-summary mesh-summary)
                                    c (assoc :conn (assoc c :diagnostics (light-args/conn-diagnostics-summary c))
                                             :connected? (boolean (or (true? (:ok? c))
                                                                      (#{:open :connected} (:phase c)))))))
                                base)))
       :fetch-keybox-bundle! fetch-keybox-bundle-node!
       :dial-p2p-peer! dial-p2p-peer!
       :maybe-wait-open! (fn [resp sid wms sa copts rurl em done-cb]
                           (ln-shared/maybe-wait-open!
                            resp sid wms sa copts rurl em done-cb
                            {:delay! (fn [ms f] (js/setTimeout f ms))
                             :poll-relay! (fn [u pk sk] (mealy-rpc/poll-relay-envelopes! u pk sk nil nil))}))
       :connection-live? light-rt/connection-live?
       :send-routed-envelopes! ln-shared/send-routed-envelopes!
       :send-routed-envelopes-async! light-args/node-send-routed-envelopes-async!
       :send-all-envelopes! light-rt/send-all-envelopes!
       :send-all-envelopes-async! (fn [conn envs cb]
                                    (let [sfn (:send-fn conn)]
                                      (cond
                                        (or (nil? sfn) (empty? envs))
                                        (cb (boolean (light-rt/send-all-envelopes! sfn envs)))

                                        (= :http-relay (:transport conn))
                                        (letfn [(step [rem all-ok? first-err]
                                                  (if (empty? rem)
                                                    (cb (if all-ok?
                                                          true
                                                          (or first-err false)))
                                                    (sfn (first rem)
                                                         (fn [res]
                                                           (let [ok? (if (map? res) (true? (:ok? res)) (true? res))
                                                                 perm? (and (map? res) (true? (:permanent? res)))]
                                                             (if (and (not ok?) perm?)
                                                               (cb res)
                                                               (step (rest rem)
                                                                     (and all-ok? ok?)
                                                                     (or first-err (when (and (not ok?) (map? res)) res)))))))))]
                                          (step (vec envs) true nil))

                                        :else
                                        (cb (boolean (light-rt/send-all-envelopes! sfn envs))))))
       :reconnect-cps! (fn [rfn on-done] (rfn on-done))
       :connect-validators! connect-validators!
       :apply-conn-event! light-args/apply-conn-event!
       :sync-conn-diagnostics! light-args/sync-conn-diagnostics!
       :save-state-async! save-light-state-async!
       :mirror-to-relay! (fn [rurl catom sa envs on-done]
                           (ln-shared/mirror-envelopes-to-relay!
                            rurl catom sa envs mealy-rpc/submit-relay-envelope! on-done true))}))))

(defn- handle-ctl-wait!
  "Non-blocking wait handler for control server /ctl endpoint via `ln-shared/run-ctl-wait-async!`."
  [cmd-map ctx cb]
  (ln-shared/run-ctl-wait-async!
   cmd-map (:state-atom ctx)
   {:exec-cmd! #(handle-serve-line! %1 ctx %2)
    :schedule-next! (fn [ms f] (js/setTimeout f ms))}
   cb))

(def start-control-server!
  "Starts loopback-only (127.0.0.1) control HTTP server on control-port (default 5020 or ephemeral).
   Writes <state-dir>/control.json with 0600 permissions including canonical `events_out` (BIP-020 Catch 4)."
  (fn [state-dir ctx conn-opts]
    (let [req-port (int (or (:control-port conn-opts) 5020))
          raw-events-out (or (:events-out conn-opts) (:events-out ctx))
          canon-events-out (when (schema/non-blank-str? raw-events-out)
                             (.resolve light-args/node-path raw-events-out))
          _ (when-let [st-atom (:state-atom ctx)]
              (swap! st-atom assoc :events-out canon-events-out))
          token (.toString (.randomBytes light-args/node-crypto 32) "hex")
          pid (.-pid js/process)
          ctrl-file (.join light-args/node-path state-dir "control.json")
          record-ctl-sock-err! (fn [err]
                                 (when-let [st-atom (:state-atom ctx)]
                                   (inc-diag! st-atom :ctl-socket-error))
                                 (emit-json-line! {"event" "diagnostic"
                                                   "reason" "ctl-socket-error"
                                                   "code" (or (when err (.-code err)) "unknown")
                                                   "detail" (or (when err (.-message err)) (str err))}
                                                  (:events-out ctx)))
          safe-send-json! (fn [res status-code payload-map]
                            (when (and res (not (.-writableEnded res)) (not (.-destroyed res)))
                              (try
                                (.writeHead res status-code #js {"Content-Type" "application/json"})
                                (.end res (light-args/write-json-str payload-map))
                                (catch :default e
                                  (record-ctl-sock-err! e)))))
          server (.createServer
                  light-args/node-http
                  (fn [req res]
                    (.on req "error" record-ctl-sock-err!)
                    (.on res "error" record-ctl-sock-err!)
                    (try
                      (let [v (light-rt/validate-ctl-http-request
                               {:method (.-method req)
                                :path (.-pathname (js/URL. (str "http://127.0.0.1" (.-url req))))
                                :auth-hdr (aget (.-headers req) "authorization")
                                :expected-token token})]
                        (if-not (:ok? v)
                          (safe-send-json! res (:status v) (:body v))
                          (let [body-chunks #js []]
                            (.on req "data" (fn [chunk] (.push body-chunks chunk)))
                            (.on req "end"
                                 (fn []
                                   (let [body-str (.toString (.concat (.-Buffer js/globalThis) body-chunks) "utf8")
                                         cmd-map (light-args/parse-json-safe body-str)]
                                     (if-not (and (map? cmd-map) (contains? cmd-map "cmd"))
                                       (safe-send-json! res 400 {"ok" false "error" "malformed-command"})
                                       (let [cmd-name (get cmd-map "cmd")
                                             ctl-t0-ns (light-args/monotonic-now-ns)
                                             done-fn (fn [result]
                                                       (when-not (status-core/ctl-latency-excluded-cmd? cmd-name)
                                                         (record-ctl-latency! (light-args/monotonic-elapsed-ms ctl-t0-ns) (:state-atom ctx)))
                                                       (safe-send-json! res 200 (or result {"ok" true})))]
                                         (cond
                                           (contains? #{"wait" "wait-event"} cmd-name) (handle-ctl-wait! cmd-map ctx done-fn)
                                           (= "plugin" cmd-name) (mealy-rpc/handle-ctl-plugin-node! cmd-map ctx done-fn)
                                           (= "service" cmd-name) (mealy-rpc/handle-ctl-service-node! cmd-map ctx done-fn)
                                           :else (handle-serve-line! cmd-map ctx done-fn))))))))))
                      (catch :default _
                        (safe-send-json! res 500 {"ok" false "error" "internal-server-error"})))))]
      (try (set! (.-requestTimeout server) 0) (catch :default _ nil))
      (.on server "connection" (fn [sock] (when sock (.on sock "error" record-ctl-sock-err!))))
      (let [write-ctrl-file!
            (fn []
              (let [ctrl-info (light-rt/build-control-json-info (.-port (.address server)) token pid canon-events-out)]
                (try
                  (node-shell/atomic-write-file! ctrl-file (light-args/write-json-str ctrl-info) 0600)
                  (catch :default _ nil))))]
        (.once server "error"
               (fn [err]
                 (let [code (.-code err)
                       st-atom (:state-atom ctx)]
                   (when (and st-atom (= code "EADDRINUSE"))
                     (inc-diag! st-atom :control-port-bind-failed))
                   (try
                     (binding [*print-fn* *print-err-fn*]
                       (println (str "WARN: Control port " req-port " unavailable (" code "), falling back to ephemeral port")))
                     (catch :default _ nil))
                   (when (= code "EADDRINUSE")
                     (.listen server 0 "127.0.0.1" write-ctrl-file!)))))
        (.listen server req-port "127.0.0.1" write-ctrl-file!))
      {:server server
       :control-file ctrl-file
       :stop! (fn []
                (try (.close server) (catch :default _ nil))
                (try
                  (when (.existsSync light-args/node-fs ctrl-file)
                    (.unlinkSync light-args/node-fs ctrl-file))
                  (catch :default _ nil)))})))

(def run-ctl!
  "Executes a CLI command against a running light-node daemon via loopback control socket on Node.js."
  (fn [opts]
    (light-rt/run-ctl!
     opts
     {:emit! (fn [p] (emit-json-line! p))
      :emit-raw! (fn [s] (println s))
      :finish! (fn [_r code] (light-args/exit-after-stdout-drain! code))
      :write-utf8! (fn [p s]
                     (try
                       (node-shell/atomic-write-file! p s 0600)
                       {:ok? true}
                       (catch :default e {:ok? false :error (.-message e)})))
      :control-exists? (fn [sd] (.existsSync light-args/node-fs (.join light-args/node-path sd "control.json")))
      :read-control-json (fn [sd]
                           (try (light-args/parse-json-safe (.readFileSync light-args/node-fs (.join light-args/node-path sd "control.json") "utf8"))
                                (catch :default e {"error" (.-message e)})))
      :read-cmd-file-json (fn [cf]
                            (when (.existsSync light-args/node-fs cf)
                              (try (light-args/parse-json-safe (.readFileSync light-args/node-fs cf "utf8"))
                                   (catch :default _ nil))))
      :build-cmd-map light-args/node-build-one-shot-cmd-map
      :parse-json-or-raw (fn [s] (or (light-args/parse-json-safe s) s))
      :http-post-ctl! light-args/node-post-ctl-http!})))

(def run-auto-sync-tick!
  "Executes a single non-blocking background chain-state quorum sync tick on Node.js
   delegating shared orchestration to `bitecho.shell.light-node-shared/run-auto-sync-tick!`."
  (fn [state-atom bootstrap identity state-file conn-opts]
    (let [sync-atom (or (:sync-atom conn-opts)
                        (do (swap! process-runtime-atom assoc :sync-fallback
                                   (sync-core/init-sync-state
                                    {:interval-ms (or (:sync-interval-ms conn-opts) sync-core/default-sync-interval-ms)
                                     :stall-threshold-ms (or (:stall-threshold-ms conn-opts) sync-core/default-stall-threshold-ms)}))
                            (cursor process-runtime-atom [:sync-fallback])))]
      (ln-shared/run-auto-sync-tick!
       state-atom bootstrap identity state-file conn-opts sync-atom
       {:check-fd-pressure! check-light-fd-pressure!
        :sync-account! mealy-rpc/maybe-sync-account-state!
        :connection-live? light-rt/connection-live?
        :send-all-envelopes! light-rt/send-all-envelopes!
        :reconnect-cps! (fn [rfn on-reconn] (rfn on-reconn))
        :apply-conn-event! light-args/apply-conn-event!
        :sync-conn-diagnostics! light-args/sync-conn-diagnostics!
        :save-state-async! save-light-state-async!}))))

(defn- start-light-node-auto-updater!
  "P-UPD-1 / D40.1: Runs the generation-tagged `state-root/reduce-light-update-tick` polling loop
   for Node.js light nodes (`serve` mode). Verifies pointer signature + monotonic version +
   SHA-256 == CID, runs async pre-swap `--version` health check, atomically swaps bundle (with
   `.lkg` rollback backup), emits structured JSONL events, and exits cleanly (`0`) for
   supervisor/driver respawn."
  ([opts identity events-out stop-all! save-state-fn!]
   (start-light-node-auto-updater! opts identity events-out stop-all! save-state-fn! nil))
  ([opts identity events-out stop-all! save-state-fn! conn-atom]
   (if-not (:auto-update-pointer opts)
     (do
       (swap! light-runtime-telemetry-atom assoc :auto-update
              {:enabled? false
               :pointer nil
               :trusted-authorities-count 0
               :last-check-ms nil
               :last-error nil
               :disabled-reason "opt-in-flags-not-set"})
       nil)
     (let [pointer-url (:auto-update-pointer opts)
           bundle-path (when (exists? js/__filename) js/__filename)
           current-cid (try
                         (when (and bundle-path (.existsSync light-args/node-fs bundle-path))
                           (let [h (.createHash light-args/node-crypto "sha256")]
                             (.update h (.readFileSync light-args/node-fs bundle-path))
                             (.digest h "hex")))
                         (catch :default _ nil))
           proxy-url (light-args/resolve-proxy-url (:proxy opts))
           poll-ms (max 5000 (schema/long0 (:auto-update-interval-ms opts) 60000))
           trusted-auths (if (contains? opts :trusted-deploy-authorities)
                           (:trusted-deploy-authorities opts)
                           config/default-trusted-deploy-authorities)
           state-dir (:state-dir opts)
           policy-path (when (schema/non-blank-str? state-dir)
                         (.join light-args/node-path state-dir "updater-policy.edn"))
           persisted-pol (when (and policy-path (.existsSync light-args/node-fs policy-path))
                           (state-root/parse-persisted-updater-policy-str
                            (try (.readFileSync light-args/node-fs policy-path "utf8") (catch :default _ "{:unclosed"))))
           read-cur-epoch (fn []
                            (let [ep (get-in @light-runtime-telemetry-atom [:sync :finalized-epoch])]
                              (when (and (integer? ep) (pos? ep)) ep)))
           _ (swap! light-runtime-telemetry-atom assoc :auto-update
                    {:enabled? true
                     :pointer pointer-url
                     :trusted-authorities-count (count (or trusted-auths []))
                     :last-check-ms (.now js/Date)
                     :last-error nil
                     :disabled-reason nil})
           init-cfg (state-root/build-updater-init-config-from-opts
                     opts
                     (cond-> {:node-id (or (:peer-id identity) "light-node")
                              :artifact-role :light-node
                              :current-version config/version
                              :current-cid current-cid
                              :pointer-url pointer-url
                              :trusted-deploy-authorities trusted-auths
                              :proxy-url proxy-url
                              :poll-interval-ms poll-ms
                              :persisted-policy persisted-pol}
                       (not (contains? opts :prefer-manifest-first?))
                       (assoc :prefer-manifest-first? true)))
           _ (swap! process-runtime-atom assoc :updater
                    {:state (state-root/init-light-updater-state init-cfg)
                     :staged-bytes nil
                     :staged-path nil
                     :stage-write-promise nil
                     :retry-timer nil})
           updater-atom (cursor process-runtime-atom [:updater :state])
           staged-bytes-atom (cursor process-runtime-atom [:updater :staged-bytes])
           staged-path-atom (cursor process-runtime-atom [:updater :staged-path])
           stage-write-promise-atom (cursor process-runtime-atom [:updater :stage-write-promise])
           retry-timer-atom (cursor process-runtime-atom [:updater :retry-timer])
           updater-io
           {:pointer-url pointer-url
            :trusted-deploy-authorities trusted-auths
            :read-epoch read-cur-epoch
            :mesh-connected? #(boolean (and conn-atom (fn? (:send-fn @conn-atom))))
            :fetch-http! (fn [url {:keys [proxy-url timeout-ms range]} cb]
                           (light-args/http-get-bytes! url proxy-url timeout-ms {:range range :total-timeout-ms timeout-ms} cb))
            :on-pointer-ok! (fn [{:keys [pointer verified-config-pointer?]}]
                              (let [now-ms (.now js/Date)]
                                (swap! light-runtime-telemetry-atom update :auto-update
                                       status-core/record-auto-update-check now-ms nil)
                                (when (and (:state-atom opts) verified-config-pointer?)
                                  (ln-shared/apply-config-pointer-env2-override! (:state-atom opts) pointer)
                                  (when-let [rurl (:relay-url opts)]
                                    (ln-shared/maybe-probe-relay-env2-cap!
                                     (:state-atom opts) opts rurl now-ms
                                     (fn [probe-url cb]
                                       (mealy-rpc/query-statusz!
                                        (:state-atom opts)
                                        {:relay-url probe-url
                                         :relay-only? (boolean (:relay-only? opts))}
                                        cb)))))))
            :on-pointer-error! (fn [{:keys [reason error-str status error url]}]
                                 (swap! light-runtime-telemetry-atom update :auto-update
                                        status-core/record-auto-update-check (.now js/Date) error-str)
                                 (emit-json-line!
                                  (if (= :malformed-pointer-edn reason)
                                    {"event" "auto-update-diagnose" "reason" "malformed-pointer-edn" "url" url}
                                    {"event" "auto-update-diagnose" "reason" "fetch-pointer-failed" "status" status "error" error})
                                  events-out))
            :on-crl-error! (fn [{:keys [reason url status error]}]
                             (emit-json-line!
                              (if (= :malformed-crl-edn reason)
                                {"event" "auto-update-diagnose" "reason" "malformed-crl-edn" "url" url}
                                {"event" "auto-update-diagnose" "reason" "fetch-crl-failed" "url" url "status" status "error" error})
                              events-out))
            :persist-policy! (fn [pol]
                               (when policy-path
                                 (try
                                   (node-shell/atomic-write-file! policy-path (pr-str pol) 0600)
                                   (catch :default e
                                     (emit-json-line! {"event" "auto-update-diagnose"
                                                       "reason" "persist-updater-policy-failed"
                                                       "error" (str e)}
                                                      events-out)))))
            :fetch-mesh-chunks! (fn [eff dispatch!]
                                  (let [gen (:generation eff)
                                        cid (:cid eff)
                                        chunk-bytes (or (:chunk-size-bytes eff) state-root/default-mesh-chunk-size-bytes)
                                        probe-ms (or (:probe-timeout-ms eff) 3000)
                                        chunk-ms (or (:chunk-timeout-ms eff) 5000)
                                        total-ms (or (:total-timeout-ms eff) 15000)
                                        send-fn (when conn-atom (:send-fn @conn-atom))]
                                    (if-not (fn? send-fn)
                                      (dispatch! {:type :mesh-fetch-failed :cid cid :reason :mesh-disconnected :generation gen})
                                      (let [req-id (str "mesh-upd-" gen "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (.now js/Date))
                                            mesh-st (rt-adapter/make-io-cell {:asm (state-root/init-mesh-chunk-assembly cid chunk-bytes)
                                                                              :settled? false :chunk-timer nil :total-timer nil})
                                            claim! #(kernel-exec/swap-transition!
                                                     mesh-st (fn [s] (if (:settled? s) [s false] [(assoc s :settled? true) true])))
                                            cleanup! (fn []
                                                       (swap! mesh-chunk-handlers-atom dissoc req-id)
                                                       (let [{:keys [chunk-timer total-timer]} @mesh-st]
                                                         (when chunk-timer (js/clearTimeout chunk-timer))
                                                         (when total-timer (js/clearTimeout total-timer))
                                                         (swap! mesh-st assoc :chunk-timer nil :total-timer nil)))
                                            fail! (fn [reason]
                                                    (when (claim!)
                                                      (cleanup!)
                                                      (dispatch! {:type :mesh-fetch-failed :cid cid :reason reason :generation gen})))
                                            send-chunk! (fn send-chunk! [offset length timeout-ms retried?]
                                                          (when-let [t (:chunk-timer @mesh-st)] (js/clearTimeout t))
                                                          (swap! mesh-st assoc :chunk-timer
                                                                 (js/setTimeout
                                                                  #(if (and (not (:settled? @mesh-st)) (not retried?))
                                                                     (send-chunk! offset length chunk-ms true)
                                                                     (fail! :mesh-chunk-timeout))
                                                                  timeout-ms))
                                                          (try
                                                            (let [req (state-root/build-mesh-chunk-request cid offset length req-id)
                                                                  pk-hex (or (:pubkey-hex identity) (:pubkey identity))
                                                                  w-res (light-args/wrap-v2-detailed-or-diag! req pk-hex (:privkey-bytes identity) (:state-atom opts) identity opts)]
                                                              (if (:ok? w-res)
                                                                (send-fn (:envelope w-res))
                                                                (fail! (or (:error w-res) :env2-sign-failed))))
                                                            (catch :default _ (fail! :mesh-send-failed))))
                                            on-chunk-res (fn [res]
                                                           (when (and (not (:settled? @mesh-st)) (= req-id (:req-id res)))
                                                             (let [step (state-root/reduce-mesh-chunk-response (:asm @mesh-st) res)]
                                                               (cond
                                                                 (not (:ok? step)) (fail! (or (:error step) :mesh-chunk-error))
                                                                 (:done? step)
                                                                 (when (claim!)
                                                                   (cleanup!)
                                                                   (reset! staged-bytes-atom (:bytes step))
                                                                   (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes step) :source :mesh :generation gen}))
                                                                 :else
                                                                 (do
                                                                   (swap! mesh-st assoc :asm (:state step))
                                                                   (send-chunk! (get-in step [:next-req :offset])
                                                                                (get-in step [:next-req :length])
                                                                                chunk-ms false))))))]
                                        (swap! mesh-chunk-handlers-atom assoc req-id on-chunk-res)
                                        (swap! mesh-st assoc :total-timer (js/setTimeout #(fail! :mesh-total-timeout) total-ms))
                                        (send-chunk! 0 chunk-bytes probe-ms false)))))
            :schedule-retry! (fn [delay-ms f]
                               (when-let [prev @retry-timer-atom] (js/clearTimeout prev))
                               (reset! retry-timer-atom (js/setTimeout f delay-ms)))
            :set-staged-bytes! #(reset! staged-bytes-atom %)
            :on-blob-error! (fn [{:keys [cid url status error]}]
                              (emit-json-line! {"event" "auto-update-diagnose" "reason" "fetch-bundle-blob-failed"
                                                "cid" cid "url" url "status" status "error" error} events-out))
            :stage-bundle! (fn [eff]
                             (when-let [bs (and bundle-path (or (:bytes eff) @staged-bytes-atom))]
                               (reset! staged-bytes-atom bs)
                               (let [[tmp-p wp] (node-shell/stage-node-update-bundle!
                                                 bundle-path ".bitecho-update-" (:cid eff) bs
                                                 #(emit-json-line! {"event" "auto-update-diagnose" "reason" "stage-write-failed" "detail" (.-message %)} events-out))]
                                 (reset! staged-path-atom tmp-p)
                                 (reset! stage-write-promise-atom wp))))
            :atomic-swap! (fn [{:keys [generation cid]} dispatch!]
                            (node-shell/execute-node-update-swap!
                             {:bundle-path bundle-path :tmp-p @staged-path-atom :write-p @stage-write-promise-atom
                              :gen generation :cid cid
                              :active-tr (or (:manifest (mealy-rpc/verify-node-boot-trusted-root! opts)) state-root/bundled-trusted-root-manifest)
                              :check-args ["--help"] :check-timeout-ms 10000
                              :check-ok-fn (fn [err _ _] (nil? err))
                              :on-trust-fail! #(do (inc-diag! %) (emit-json-line! {"event" "auto-update-diagnose" "reason" (name %) "preserve_active" true "preserve_lkg" true} events-out))
                              :on-applied! #(do (when save-state-fn! (save-state-fn!)) (when stop-all! (stop-all!)) (emit-json-line! {"event" "auto-update-applied" "cid" % "restarting" true} events-out))
                              :on-swap-fail! #(emit-json-line! {"event" "auto-update-diagnose" "reason" "atomic-swap-failed" "detail" (.-message %)} events-out)
                              :dispatch! dispatch!}))
            :restore-lkg! (fn [eff]
                            (when-let [tmp-p @staged-path-atom] (-> (.unlink light-args/node-fsp tmp-p) (.catch (fn [_] nil))))
                            (emit-json-line! {"event" "auto-update-rolled-back" "lkg_version" (:lkg-version eff) "lkg_cid" (:lkg-cid eff)} events-out))
            :on-diagnose! #(emit-json-line! {"event" "auto-update-diagnose" "reason" (name (or (:reason %) :unknown)) "cause" (when (:cause %) (name (:cause %)))} events-out)
            :on-obs-record! #(emit-json-line! {"event" "auto-update-obs" "transition" (name (or (get-in % [:record :data :transition]) :unknown))} events-out)}
           dispatch! (fn dispatch! [ev]
                       (doseq [eff (kernel-exec/swap-transition! updater-atom #(state-root/reduce-light-update-tick % ev))]
                         (kernel-exec/dispatch-updater-effect! eff updater-io dispatch!)))
           t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 15000)
           iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
       (fn []
         (js/clearTimeout t0)
         (js/clearInterval iv)
         (when-let [rt @retry-timer-atom]
           (js/clearTimeout rt)
           (reset! retry-timer-atom nil)))))))

(def reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at Node.js boot (`W2.3`, `Prism seq 51 L1/L2`) via
   canonical `light-rt/reconcile-boot-mode-b-floors!`."
  (fn [state-file state-dir initial-state active-generation opts]
    (light-rt/reconcile-boot-mode-b-floors!
     state-file state-dir initial-state active-generation opts
     {:inspect-marker! light-args/inspect-lkg-recovery-marker-node
      :file-exists? #(.existsSync ^js light-args/node-fs %)
      :save-state! save-light-state!
      :unlink-and-fsync-marker!
      (fn [mp]
        (.unlinkSync ^js light-args/node-fs mp)
        (try
          (let [dfd (.openSync ^js light-args/node-fs (.dirname ^js light-args/node-path mp) "r")]
            (try (.fsyncSync ^js light-args/node-fs dfd) (finally (.closeSync ^js light-args/node-fs dfd))))
          (catch :default _ nil)))})))

(defn run-serve!
  "Runs the Node.js light node in continuous JSONL `serve` mode reading STDIN (and optional `--cmd-file`)
   and writing STDOUT (and optional `--events-out`). Enforces OS-atomic `serve.lock` (Row 10),
   delegating shared startup/reconnect/poll/maintenance/teardown to `bitecho.light-node.runtime` & `bitecho.shell.light-node-shared`."
  [opts]
  (let [state-dir (:state-dir opts)
        events-out (:events-out opts)
        tr-boot (mealy-rpc/verify-node-boot-trusted-root! opts)
        lock-res (when (:ok? tr-boot)
                   (if (:skip-single-instance-lock? opts)
                     {:ok? true
                      :locked-pid (.-pid js/process)
                      :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file
                                                                     :lock-id (.join ^js light-args/node-path state-dir "serve.lock")
                                                                     :self-id (.-pid js/process)
                                                                     :runtime "nodejs"})
                                         :role :single
                                         :holder-pid (.-pid js/process))}
                     (mealy-rpc/acquire-serve-lock! state-dir opts)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (inc-diag! err-k)
        (emit-json-line! {"ok" false
                          "event" "diagnose"
                          "reason" (name err-k)
                          "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
                          "lkg_available" (boolean (:lkg-available? tr-boot))}
                         events-out)
        (if (:embedded? opts)
          {:ok? false :error err-k}
          (.exit js/process 1)))

      (not (:ok? lock-res))
      (do
        (emit-json-line!
         (light-rt/build-duplicate-serve-error-event lock-res (.join ^js light-args/node-path state-dir "serve.lock"))
         events-out)
        (.exit js/process 1))

      :else
      (let [my-lock-pid (:locked-pid lock-res)
            my-lock-token (:token lock-res)
            lock-state (:lock-state lock-res)
            _ (when (:reclaimed-stale-lock? lock-res)
                (emit-json-line! {"event" "stale-serve-lock-reclaimed" "stale_pid" (:stale-pid lock-res) "pid" my-lock-pid}
                                 events-out))
            state-file (.join light-args/node-path state-dir "state.fressian")
            _ (try
                (let [entries (js->clj (.readdirSync light-args/node-fs state-dir))
                      orphans (state-root/classify-orphan-state-tmps "state.fressian" entries)
                      reclaimed (reduce
                                 (fn [acc fname]
                                   (let [fp (.join light-args/node-path state-dir fname)
                                         sz (try (schema/long0 (.-size (.statSync light-args/node-fs fp))) (catch :default _ 0))]
                                     (try (.unlinkSync light-args/node-fs fp) (+ acc sz) (catch :default _ acc))))
                                 0 orphans)]
                  (when (seq orphans)
                    (swap! light-runtime-telemetry-atom fx/record-diag :state-orphan-tmp-cleaned (count orphans))
                    (emit-json-line! {"event" "diagnose" "reason" "state-orphan-tmp-cleaned"
                                      "count" (count orphans) "reclaimed_bytes" reclaimed}
                                     events-out)))
                (catch :default _ nil))
            cmd-file (:cmd-file opts)
            identity (mealy-rpc/load-or-create-light-identity! state-dir opts)]
        (light-args/load-bootstrap-descriptor!
         (:bootstrap opts)
         (light-rt/bootstrap-load-opts opts)
         (fn [b-res]
           (if-not (:ok? b-res)
             (do
               (mealy-rpc/release-serve-lock! state-dir my-lock-pid my-lock-token)
               (emit-json-line! {"event" "connection-failed" "connected" false "error" (:error b-res)} events-out)
               (.exit js/process 1))
             (let [_ (apply-telemetry-cli-opts! opts)
                   bootstrap (:descriptor b-res)
                   loaded-state (load-light-state! state-file (cond-> {} (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts))))
                   hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts
                                                       {:reset-network-state? (boolean (:reset-network-state? opts))})]
               (if-not (:ok? hyd)
                 (do (emit-json-line! (:blocked-event hyd) events-out) (.exit js/process 1))
                 (let [_ (doseq [ev (:stdout-events hyd)] (emit-json-line! ev events-out))
                       initial-state0 (apply-startup-identity-and-load-diagnostics! (:state hyd) identity)
                       _ (light-args/node-err-json! (:security-flags-event hyd))
                       active-gen (long (or (:release-generation tr-boot)
                                            (:release-generation state-root/bundled-trusted-root-manifest)
                                            1))
                       floor-rec (reconcile-boot-mode-b-floors! state-file state-dir initial-state0 active-gen opts)
                       _ (when-not (:ok? floor-rec)
                           (let [ferr (or (:error floor-rec) :mode-b-floor-release-generation-mismatch)]
                             (inc-diag! ferr)
                             (emit-json-line! {"ok" false
                                               "event" "diagnose"
                                               "reason" (name ferr)
                                               "halt_crash_loop" true
                                               "recovery_required" true}
                                              events-out)
                             (mealy-rpc/release-serve-lock! state-dir my-lock-pid my-lock-token)
                             (.exit js/process 1)))
                       arch-rec (light-rt/reconcile-archival-startup! (:state floor-rec) identity {})
                       initial-state (:state arch-rec)
                       _ (when (or (:needs-save? hyd)
                                   (not= (:state floor-rec) initial-state))
                           (conn-core/try-nil #(save-light-state! state-file initial-state)))
                       mdns-host (mdns/generate-mdns-hostname)
                       lan-ip (light-args/detect-lan-ipv4)
                       ingress-port (int (or (:ingress-tcp-port opts) 0))
                       p2p-udp-port (int (or (:p2p-udp-port opts) ingress-port 0))
                       stun-servers (or (stun-proto/parse-stun-server-list (:stun-servers opts))
                                        (stun-proto/extract-bootstrap-stun-servers bootstrap))
                       default-cands (stun-proto/build-light-node-p2p-candidates
                                      {:mdns-host mdns-host :lan-ip lan-ip :udp-port p2p-udp-port :tcp-port ingress-port})
                       sync-interval-ms (max 1000 (schema/long0 (:sync-interval-ms opts) sync-core/default-sync-interval-ms))
                       init-sync (sync-core/init-sync-state {:interval-ms sync-interval-ms
                                                             :stall-threshold-ms (or (:stall-threshold-ms opts) sync-core/default-stall-threshold-ms)
                                                             :enabled? (boolean (:auto-sync? opts true))})
                       nsh (node-shell/create-node-shell
                            {:state-file state-file
                             :allow-memory-only? (boolean (:embedded? opts))
                             :key-provider (rt-adapter/resolve-key-provider identity)
                             :on-cas #(case (:op %)
                                        :put-chunk (write-cache-blob-async! (or (:state-dir %) state-dir) (:cid %) (:bytes %))
                                        :delete-chunk (delete-cache-blob-async! (or (:state-dir %) state-dir) (:cid %))
                                        nil)
                             :on-telemetry #(when-let [c (or (get-in % [:diagnostic :code]) (:op %))] (inc-diag! c))})
                       rt (runtime/create-runtime initial-state nsh)
                       nsh-handlers (kernel-exec/make-shell-exec-handlers nsh)
                       step-runtime! #(kernel-exec/step-and-exec!
                                       (:state-atom rt) kernel/step-one % nsh-handlers
                                       {:on-diagnose! (fn [d] (inc-diag! (or (:code d) :diagnose)))})
                       _ (swap! process-runtime-atom assoc :serve
                                (assoc (light-rt/init-node-runtime
                                        {:core (assoc initial-state
                                                      :mdns-hostname mdns-host
                                                      :lan-ip lan-ip
                                                      :default-p2p-candidates default-cands
                                                      :runtime-ctx {:runtime :nodejs :lock-state lock-state :sync-state init-sync})
                                         :conn (light-args/init-conn-state)
                                         :sync init-sync
                                         :rpc (transport-rpc/init-rpc-client-state)
                                         :mealy-rpc {:state (mealy-rpc/init-state
                                                             {:enabled? (boolean (:enable-mealy-rpc? opts))
                                                              :workspace-roots (light-args/resolve-mealy-workspace-roots! (:mealy-workspace-roots opts))
                                                              :sandbox-mode :none
                                                              :allow-unsandboxed? (boolean (:mealy-allow-unsandboxed? opts))})
                                                     :procs {}}
                                         :plugin-rpc (mealy-rpc/load-plugin-pins-node! state-dir opts)
                                         :service-gateway (mealy-rpc/load-service-gateway-node! state-dir
                                                                                                (or (:principal-id identity) (:pubkey-hex identity))
                                                                                                (or (rt-adapter/identity->server-mldsa65-signer identity)
                                                                                                    (:privkey-bytes identity)))
                                         :service-gateway-sign-fn (when-let [sk (:privkey-bytes identity)]
                                                                    (fn [msg-bytes] (crypto/sign sk msg-bytes)))
                                         :service-gateway-pack-cap-fn (when-let [sk (:privkey-bytes identity)]
                                                                        (fn [cap-opts]
                                                                          (core-storage/pack-capability-descriptor
                                                                           (assoc cap-opts :privkey sk))))
                                         :p2p {:peers {} :ingress {} :mdns (mdns/init-mdns-table)}
                                         :control {:queue [] :processing? false :shutting-down? false
                                                   :maint-timer nil :stop-updater nil :conn-opts nil
                                                   :since-mseq (schema/long0 (:relay-since-seq initial-state))
                                                   :since-bseq (schema/long0 (:relay-since-broadcast-seq initial-state))
                                                   :polling? false :cmd-offset 0}})
                                       :node-shell nsh
                                       :runtime rt
                                       :step-runtime! step-runtime!))
                       runtime-atom (cursor process-runtime-atom [:serve])
                       _ (swap! runtime-atom
                                (fn [rt]
                                  (let [reg-res (plugin-rpc/register-reloaded-plugins-in-gateway
                                                 (:service-gateway rt)
                                                 (get-in rt [:plugin-rpc :registry]))]
                                    (-> rt
                                        (assoc :service-gateway (:gateway reg-res))
                                        (assoc :state-root (ln-shared/init-light-state-root (:pubkey-hex identity) :light-node nil))))))
                       state-atom (cursor runtime-atom [:core])
                       _ (when (:enable-mealy-rpc? opts)
                           (swap! state-atom hub-ops/seed-mealy-rpc-policy (:mealy-dev-members opts)))
                       _ (do (swap! state-atom hub-ops/enable-peer-devops-admin-policy
                                    (true? (:enable-peer-devops-admin? opts))) nil)
                       _ (do (swap! state-atom hub-ops/enable-plugin-rpc-policy
                                    (true? (:enable-plugin-rpc? opts))
                                    (true? (:plugin-allow-describe? opts))) nil)
                       _ (ln-shared/load-transport-floor!
                          (cursor runtime-atom [:conn]) state-dir nil
                          {:apply-conn-event! light-args/apply-conn-event!
                           :floor-file-path #(.join light-args/node-path % "transport-floor.edn")
                           :file-exists? #(.existsSync light-args/node-fs %)
                           :read-utf8! #(.readFileSync light-args/node-fs % "utf8")})
                       _ (ln-shared/maybe-auto-restore-corrupt-state!
                          state-atom bootstrap opts
                          {:emit-stderr-diagnose! light-args/emit-stderr-diagnose!
                           :save-state-async! (fn [st] (save-light-state-async! state-file st))
                           :backup-restore! (fn [auto-relay on-res]
                                              (handle-node-stage-c-verb!
                                               "backup-restore"
                                               {"cmd" "backup-restore" "relay_url" auto-relay}
                                               state-atom identity state-dir state-file auto-relay opts on-res))})
                       conn-atom (cursor runtime-atom [:conn])
                       mealy-reply-fn! (light-rt/make-serve-rpc-reply-fn
                                        {:state-atom state-atom :conn-atom conn-atom :identity identity
                                         :state-file state-file :opts opts
                                         :handle-cmd-fn hub-dispatch/handle-command
                                         :build-cmd-opts-fn ln-shared/build-cmd-opts
                                         :send-routed! ln-shared/send-routed-envelopes!
                                         :p2p-peers-atom (cursor runtime-atom [:p2p :peers])
                                         :ingress-peers-atom (cursor runtime-atom [:p2p :ingress])
                                         :save-state-async! save-light-state-async!})
                       event-out (fn [ev]
                                   (emit-json-line! ev events-out)
                                   (when (and (:enable-mealy-rpc? opts)
                                              (map? ev)
                                              (= "peer-rpc-exec-request" (get ev "event"))
                                              (str/starts-with? (str (get ev "op")) "mealy/"))
                                     (mealy-rpc/handle-mealy-rpc-exec-request! runtime-atom identity mealy-reply-fn! ev))
                                   (when (and (true? (:enable-peer-devops-admin? opts))
                                              (map? ev)
                                              (= "peer-rpc-exec-request" (get ev "event"))
                                              (str/starts-with? (str (get ev "op")) "devops/"))
                                     (let [op-str (str (or (get ev "op") ""))
                                           op-kw (peer-rpc/normalize-op op-str)
                                           sid-wire (get ev "session_id")
                                           req-id (get ev "req_id")
                                           idem-key (get ev "idempotency_key")
                                           raw-payload (let [p (get ev "payload")] (if (map? p) p {}))
                                           plan (peer-rpc/build-structured-devops-plan
                                                 op-kw raw-payload
                                                 {:enable-peer-devops-admin? true
                                                  :req-id req-id :idempotency-key idem-key})
                                           reply! #(mealy-reply-fn!
                                                    (ln-shared/format-devops-rpc-reply
                                                     sid-wire req-id op-str op-kw idem-key %))]
                                       (if-not (:ok? plan)
                                         (reply! plan)
                                         (let [clean-env (clj->js (peer-rpc/scrub-subprocess-env
                                                                   (js->clj (.-env js/process))))]
                                           (.execFile light-args/node-child-process
                                                      (:bin plan)
                                                      (clj->js (:argv plan))
                                                      #js {"encoding" "utf8"
                                                           "timeout" (:timeout-ms plan)
                                                           "maxBuffer" (:max-bytes plan)
                                                           "shell" false
                                                           "env" clean-env}
                                                      (fn [err stdout stderr]
                                                        (let [raw-res (if err
                                                                        {:ok? false
                                                                         :timed-out? (boolean (or (.-killed err) (= "ETIMEDOUT" (.-code err))))
                                                                         :exit-code (when (number? (.-code err)) (long (.-code err)))
                                                                         :output (str (or stdout "") (when (seq stderr) (str "\n" stderr)))
                                                                         :detail (or (.-message err) (str err))}
                                                                        {:ok? true :output (str (or stdout ""))})]
                                                          (reply! (light-rt/finalize-devops-plan-result plan raw-res)))))))))
                                   (when (and (true? (:enable-plugin-rpc? opts))
                                              (map? ev)
                                              (= "peer-rpc-exec-request" (get ev "event"))
                                              (let [op-s (str (get ev "op"))]
                                                (or (= op-s "plugin/describe")
                                                    (str/starts-with? op-s "plugin."))))
                                     (mealy-rpc/handle-plugin-rpc-exec-request! runtime-atom opts mealy-reply-fn! ev)))
                       conn-opts-atom (cursor runtime-atom [:control :conn-opts])
                       reconnect-fn (fn [cb]
                                      (ln-shared/run-serve-reconnect!
                                       state-atom conn-atom conn-opts-atom identity bootstrap
                                       {:apply-conn-event! light-args/apply-conn-event!
                                        :connect-validators! connect-validators!
                                        :sync-conn-diagnostics! light-args/sync-conn-diagnostics!
                                        :build-recovery-envelopes light-rt/build-reconnect-recovery-envelopes
                                        :send-all-envelopes! light-rt/send-all-envelopes!}
                                       (fn [reconn] (when cb (cb reconn)))))
                       sync-atom (cursor runtime-atom [:sync])
                       mdns-svc (conn-core/try-nil mdns/start-mdns-service! {:initial-hosts {mdns-host lan-ip}})
                       mdns-atom (or mdns-svc (cursor runtime-atom [:p2p :mdns]))
                       p2p-peers-atom (cursor runtime-atom [:p2p :peers])
                       ingress-peers-atom (cursor runtime-atom [:p2p :ingress])
                       state-root-atom (cursor runtime-atom [:state-root])
                       wire-open-fn (fn []
                                      (let [c @conn-atom]
                                        (boolean (and (:ok? c)
                                                      (fn? (:send-fn c))
                                                      (not (:relay-only? opts))))))
                       wire-send-fn (fn [req done!]
                                      (let [c @conn-atom
                                            send-fn (:send-fn c)
                                            rid (str (:req-id req))
                                            pk-hex (or (:pubkey-hex identity) (:pubkey identity))]
                                        (if-not (and (:ok? c) (fn? send-fn))
                                          (done! (transport-rpc/make-rpc-res rid false {} :wire-not-open))
                                          (let [settled (rt-adapter/make-io-cell false)
                                                t (js/setTimeout
                                                   (fn []
                                                     (when (light-args/cas! settled false true)
                                                       (swap! process-runtime-atom update :rpc-wire-callbacks dissoc rid)
                                                       (done! (transport-rpc/make-rpc-res rid false {} :wire-rpc-timeout))))
                                                   4000)]
                                            (swap! process-runtime-atom assoc-in [:rpc-wire-callbacks rid]
                                                   (fn [res-map]
                                                     (when (light-args/cas! settled false true)
                                                       (js/clearTimeout t)
                                                       (done! res-map))))
                                            (try
                                              (let [w-res (light-args/wrap-v2-detailed-or-diag! req pk-hex (:privkey-bytes identity) state-atom identity opts)]
                                                (if (:ok? w-res)
                                                  (send-fn (env2/encode-agent-envelope-wire (:envelope w-res)))
                                                  (when (light-args/cas! settled false true)
                                                    (js/clearTimeout t)
                                                    (swap! process-runtime-atom update :rpc-wire-callbacks dissoc rid)
                                                    (done! (transport-rpc/make-rpc-res rid false {} (or (:error w-res) :env2-sign-failed))))))
                                              (catch :default _
                                                (when (light-args/cas! settled false true)
                                                  (js/clearTimeout t)
                                                  (swap! process-runtime-atom update :rpc-wire-callbacks dissoc rid)
                                                  (done! (transport-rpc/make-rpc-res rid false {} :wire-send-failed)))))))))
                       probe-relay-cap-async! (fn [probe-url cb]
                                                (mealy-rpc/query-statusz!
                                                 state-atom
                                                 (assoc opts
                                                        :identity identity
                                                        :relay-url probe-url
                                                        :relay-only? (boolean (:relay-only? opts)))
                                                 cb))
                       _ (when-let [rurl (or (:relay-url opts) (:relay-url @state-atom))]
                           (ln-shared/maybe-probe-relay-env2-cap!
                            state-atom opts rurl (.now js/Date) probe-relay-cap-async!))
                       conn-opts (assoc opts
                                        :runtime-atom runtime-atom
                                        :wire-open? wire-open-fn
                                        :wire-send! wire-send-fn
                                        :probe-relay-env2-cap! probe-relay-cap-async!
                                        :state-atom state-atom :state-root-atom state-root-atom :conn-atom conn-atom
                                        :sync-atom sync-atom :event-out event-out :reconnect-fn reconnect-fn
                                        :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                                        :mdns-atom mdns-atom :mdns-svc mdns-svc :state-file state-file)
                       _ (reset! conn-opts-atom conn-opts)
                       ingress-listener (start-ingress-tcp-listener! identity conn-opts)
                       _ (when (and (pos? p2p-udp-port) (seq stun-servers))
                           (light-args/probe-stun-srflx!
                            stun-servers {:state-atom state-atom :timeout-ms 1500}
                            (fn [res]
                              (when (:ok? res)
                                (let [srflx-ip (:ip res) srflx-port (or (:port res) p2p-udp-port)]
                                  (swap! state-atom assoc
                                         :srflx-address (str srflx-ip ":" srflx-port)
                                         :default-p2p-candidates (stun-proto/build-light-node-p2p-candidates
                                                                  {:mdns-host mdns-host :lan-ip lan-ip :udp-port p2p-udp-port
                                                                   :srflx-ip srflx-ip :srflx-port srflx-port :tcp-port ingress-port})))))))
                       ctx {:runtime-atom runtime-atom :state-atom state-atom :state-root-atom state-root-atom :conn-atom conn-atom
                            :events-out events-out :state-dir state-dir :state-file state-file :identity identity :bootstrap bootstrap
                            :ingress-peers-atom ingress-peers-atom :p2p-peers-atom p2p-peers-atom
                            :mdns-atom mdns-atom :conn-opts conn-opts}
                       ctrl-svc (conn-core/try-nil #(start-control-server! state-dir ctx opts))
                       maint-timer (cursor runtime-atom [:control :maint-timer])
                       stop-updater-atom (cursor runtime-atom [:control :stop-updater])
                       stop-all! (fn []
                                   (when-let [su @stop-updater-atom] (conn-core/try-nil su))
                                   (light-args/reset-rpc-transport! runtime-atom :shutdown)
                                   (when-let [mt @maint-timer] (conn-core/try-nil js/clearInterval mt))
                                   (ln-shared/cleanup-serve-resources!
                                    {:release-lock! #(mealy-rpc/release-serve-lock! state-dir my-lock-pid my-lock-token)
                                     :p2p-peers-atom p2p-peers-atom :ingress-peers-atom ingress-peers-atom
                                     :ctrl-svc ctrl-svc :stop-mdns! (when mdns-svc #(mdns/stop-mdns-service! mdns-svc))
                                     :ingress-listener ingress-listener}))
                       _ (when-let [su (start-light-node-auto-updater!
                                        (assoc opts :state-atom state-atom) identity events-out stop-all!
                                        #(save-light-state! state-file @state-atom) conn-atom)]
                           (reset! stop-updater-atom su))
                       _ (when (:max-events-log-bytes opts)
                           (swap! light-runtime-telemetry-atom assoc :events-log-max-bytes (:max-events-log-bytes opts)))
                       _ (when (:max-cache-bytes opts)
                           (swap! light-runtime-telemetry-atom assoc :cache-budget-bytes (:max-cache-bytes opts)))
                       _ (start-light-event-loop-lag-sampler! (:event-loop-lag-warn-ms opts))
                       watchdog-ms (light-args/env-pos-int "BITECHO_SHUTDOWN_WATCHDOG_MS" 5000)
                       hang-ms (light-args/env-pos-int "BITECHO_TEST_HANG_SHUTDOWN_MS" 0)
                       graceful-shutdown!
                       (fn []
                         (when (kernel-exec/swap-transition! runtime-atom light-rt/step-shutdown-once)
                           (step-runtime! {:op :conn/closed :ingress :shell :genesis-cid (or (:genesis-cid @state-atom) "serve")
                                           :scope :conn :generation (kernel/current-generation @(:state-atom rt)) :peer-id "serve"})
                           (let [wd (js/setTimeout
                                     (fn []
                                       (try (light-args/node-err-json! {:event "diagnose" :reason "shutdown-watchdog-forced-exit" :timeout_ms watchdog-ms})
                                            (catch :default _ nil))
                                       (.exit js/process 124))
                                     watchdog-ms)
                                 pre-p (if (pos? hang-ms)
                                         (js/Promise. (fn [resolve _] (js/setTimeout #(resolve true) hang-ms)))
                                         (js/Promise.resolve true))]
                             (-> pre-p
                                 (.then (fn [_]
                                          (if (and state-file (not (true? (:migration-deferred? @state-atom))))
                                            (save-light-state-barrier! state-file @state-atom)
                                            (js/Promise.resolve false))))
                                 (.catch (fn [_] nil))
                                 (.then (fn [_]
                                          (light-rt/save-transport-floor!
                                           (cursor runtime-atom [:conn]) state-dir
                                           {:floor-file-path #(.join light-args/node-path % "transport-floor.edn")
                                            :write-utf8! #(.writeFileSync light-args/node-fs %1 %2 "utf8")})
                                          (stop-all!)
                                          (js/clearTimeout wd)
                                          (.exit js/process 0)))))))
                       _ (do (.on js/process "exit" (fn [_] (stop-all!)))
                             (.on js/process "beforeExit" (fn [_] (stop-all!)))
                             (.on js/process "SIGINT" graceful-shutdown!)
                             (.on js/process "SIGTERM" graceful-shutdown!))
                       drain-queue! (fn drain! []
                                      (when-let [line (kernel-exec/swap-transition! runtime-atom light-rt/step-control-complete)]
                                        (handle-serve-line! line ctx (fn [_] (drain!)))))
                       enqueue-line! (fn [line]
                                       (when-not (str/blank? line)
                                         (when-let [next-line (kernel-exec/swap-transition! runtime-atom #(light-rt/step-control-enqueue % line))]
                                           (handle-serve-line! next-line ctx (fn [_] (drain-queue!))))))
                       _ (reset! maint-timer
                                 (js/setInterval
                                  #(do
                                     (light-args/tick-rpc-timeouts! runtime-atom (.now js/Date))
                                     (ln-shared/run-serve-maintenance-tick!
                                      state-atom conn-atom p2p-peers-atom ingress-peers-atom identity state-file opts
                                      {:save-state-async! save-light-state-async!
                                       :send-routed-envelopes! ln-shared/send-routed-envelopes!
                                       :send-routed-envelopes-async! light-args/node-send-routed-envelopes-async!
                                       :emit! event-out
                                       :dispatch-cmd! (fn [cmd] (enqueue-line! (light-args/write-json-str cmd)))}))
                                  5000))]
                   (reconnect-fn
                    (fn [conn-res]
                      (emit-json-line! (light-rt/build-serve-ready-event conn-res opts) events-out)
                      (when-let [effective-relay-url (when-not (:no-poll? opts) (light-rt/resolve-effective-relay-url opts bootstrap nil))]
                        (when (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
                                  (:kem-member-keys identity))
                          (let [effs (kernel-exec/swap-transition!
                                      state-atom
                                      #(let [p (hub-msg/plan-keybox-boot-hydration % {:now-ms (.now js/Date)})]
                                         [(:state p) (:effects p)]))]
                            (kernel-exec/exec-effects!
                             (filterv #(= :http/fetch-keybox-bundle (:op %)) effs)
                             {:http/fetch-keybox-bundle
                              (fn [eff]
                                (try (fetch-keybox-bundle-node! eff identity state-atom state-file event-out effective-relay-url)
                                     (catch :default _ nil)))})))
                        (let [since-mseq (cursor runtime-atom [:control :since-mseq])
                              since-bseq (cursor runtime-atom [:control :since-bseq])
                              polling? (cursor runtime-atom [:control :polling?])
                              poll-errs (cursor runtime-atom [:control :poll-consec-errs])
                              poll-tick!
                              (fn poll-tick! []
                                (when (light-args/cas! polling? false true)
                                  (let [subnets (or (:subnets opts) (vec (sort (hub-common/effective-subscribed-subnets @state-atom))))
                                        poll-ep (light-args/node-synced-epoch state-atom)]
                                    (mealy-rpc/poll-relay-envelopes!
                                     effective-relay-url (or (:pubkey-hex identity) (:pubkey identity)) (:privkey-bytes identity)
                                     (cond-> {:since-seq @since-mseq :since-broadcast-seq @since-bseq :timeout-ms 2000 :state-atom state-atom}
                                       poll-ep (assoc :poll-epoch poll-ep)
                                       subnets (assoc :subnets subnets))
                                     (fn [poll-res]
                                       (let [next-d! (fn [pr base]
                                                       (let [{:keys [delay-ms consecutive-errors]}
                                                             (relay/compute-relay-poll-delay-ms
                                                              {:poll-res pr :consecutive-errors (or @poll-errs 0)
                                                               :base-delay-ms base :max-delay-ms 30000})]
                                                         (reset! poll-errs consecutive-errors)
                                                         delay-ms))
                                             next-delay
                                             (try
                                               (let [{:keys [new-mseq new-bseq had-items?]}
                                                     (ln-shared/ingest-relay-poll-batch!
                                                      poll-res @since-mseq @since-bseq state-atom state-file identity
                                                      p2p-peers-atom ingress-peers-atom mdns-atom conn-res effective-relay-url
                                                      {:hex->bytes basalt/hex->bytes
                                                       :opts opts
                                                       :execute-cache-effects! run-cache-effects-node!
                                                       :fetch-keybox-bundle! fetch-keybox-bundle-node!
                                                       :save-state-async! save-light-state-async!
                                                       :event-out event-out
                                                       :dial-p2p-peer! (fn [sa p2p ing mdns pk em di & [sf]]
                                                                         (dial-p2p-peer! sa p2p ing mdns pk em
                                                                                         (assoc di
                                                                                                :conn-atom (cursor runtime-atom [:conn])
                                                                                                :disco (get-in @runtime-atom [:conn :disco]))
                                                                                         sf))
                                                       :send-routed-envelopes! ln-shared/send-routed-envelopes!
                                                       :send-routed-envelopes-async! light-args/node-send-routed-envelopes-async!
                                                       :submit-relay! (fn [rurl env] (mealy-rpc/submit-relay-envelope! rurl env {:timeout-ms 5000} (fn [_] nil)))})]
                                                 (reset! since-mseq new-mseq)
                                                 (reset! since-bseq new-bseq)
                                                 (when had-items?
                                                   (let [ack-ep (light-args/node-synced-epoch state-atom)]
                                                     (mealy-rpc/ack-relay-envelopes! effective-relay-url (or (:pubkey-hex identity) (:pubkey identity))
                                                                                     (:privkey-bytes identity) new-mseq
                                                                                     (cond-> {:ack-broadcast-seq new-bseq :state-atom state-atom}
                                                                                       ack-ep (assoc :poll-epoch ack-ep)))))
                                                 (next-d! poll-res (if had-items? 250 1000)))
                                               (catch :default _ (next-d! nil 1000))
                                               (finally (reset! polling? false)))]
                                         (js/setTimeout poll-tick! next-delay)))))))]
                          (poll-tick!)))
                      (when (boolean (:auto-sync? opts true))
                        (run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts)
                        (js/setInterval #(run-auto-sync-tick! state-atom bootstrap identity state-file conn-opts) sync-interval-ms))
                      (let [ring-peers (p2p-ring/normalize-ring-peers (:p2p-ring-peers opts) (:pubkey-hex identity))
                            kem-present? (boolean (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys seq)
                                                      (seq (:kem-member-keys identity))))]
                        (swap! state-atom update :runtime-ctx merge
                               {:p2p-ring-peers ring-peers
                                :kem-keys-present? kem-present?})
                        (when (seq ring-peers)
                          (js/setInterval
                           #(ln-shared/run-p2p-ring-tick!
                             state-atom ring-peers opts bootstrap p2p-ring/plan-p2p-ring-maintenance
                             (fn [cmd] (enqueue-line! (js/JSON.stringify (clj->js cmd)))))
                           p2p-ring/default-ring-backoff-base-ms)))
                      (when (and cmd-file (not (str/blank? (str cmd-file))))
                        (let [cf (str cmd-file)
                              parent (.dirname light-args/node-path cf)
                              _ (when parent (.mkdirSync light-args/node-fs parent #js {:recursive true}))
                              _ (when-not (.existsSync light-args/node-fs cf) (.writeFileSync light-args/node-fs cf "" "utf8"))
                              offset-atom (cursor runtime-atom [:control :cmd-offset])
                              _ (reset! offset-atom (.-size (.statSync light-args/node-fs cf)))]
                          (js/setInterval
                           (fn []
                             (let [{:keys [lines next-offset]} (try (light-args/read-new-cmd-file-lines! cf @offset-atom)
                                                                    (catch :default _ {:lines [] :next-offset @offset-atom}))]
                               (reset! offset-atom next-offset)
                               (doseq [ln lines] (enqueue-line! ln))))
                           50)))
                      (when-not (:no-stdio? opts)
                        (let [rl (.createInterface light-args/node-readline #js {:input (.-stdin js/process) :terminal false})]
                          (.on rl "line" (fn [line] (enqueue-line! line)))
                          (.on rl "close" (fn []
                                            (when-not (light-args/keep-alive-on-stdin-eof? opts)
                                              (js/setTimeout #(.exit js/process 0) 100))))))))))))))))))

(defn- fetch-keybox-bundle-node!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on Node.js when unlocked `:kem-member-keys` exist."
  [eff identity state-atom state-file event-out relay-url]
  (let [mkeys (light-rt/extract-unlocked-kem-member-keys identity)
        base (when (and (map? mkeys) relay-url (not (str/blank? (str relay-url))))
               (relay/normalize-relay-base-url relay-url))
        sub (:subnet-id eff)
        path (:path eff)
        id-pk (or (:pubkey-hex identity) (:pubkey identity))
        id-sk (or (:privkey-bytes identity) (:key-provider identity))]
    (when (and base (string? sub) (string? path))
      (let [commit! #(ln-shared/commit-keybox-bundle-outcome!
                      state-atom eff % event-out state-file save-light-state-async!)]
        (mealy-rpc/node-http-get-string-signed!
         state-atom
         (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str sub))
              "&path=" (js/encodeURIComponent (str path)))
         10000
         {:pk id-pk :sk id-sk :method "GET" :path "/artifact/v1/pointer" :subnet sub}
         (fn [body]
           (let [parsed (when (schema/non-blank-str? body)
                          (or (conn-core/try-nil edn/read-string body) (light-args/parse-json-safe body)))
                 raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))
                 v (when raw-ptr (core-infra/verify-fetched-artifact-pointer raw-ptr sub path))]
             (if-not (:ok? v)
               (commit! {:ok? false :error :keybox-bundle-pointer-failed})
               (let [cid (:pointer/target (:pointer v))
                     blob-path (str "/artifact/v1/blob/" cid)]
                 (mealy-rpc/node-http-get-bytes-signed!
                  state-atom
                  (str base blob-path "?subnet=" (js/encodeURIComponent (str sub)))
                  nil 15000 nil
                  {:pk id-pk :sk id-sk :method "GET" :path blob-path :subnet sub}
                  (fn [res]
                    (if-not (:ok? res)
                      (commit! {:ok? false :error :keybox-bundle-fetch-failed})
                      (let [u8 (crypto/compact-u8 (:bytes res))
                            actual-cid (conn-core/try-nil data/compute-cid u8)]
                        (if (not= actual-cid cid)
                          (commit! {:ok? false :error :keybox-bundle-cid-mismatch})
                          (commit! {:ok? true
                                    :body-bytes u8
                                    :member-keys mkeys
                                    :verify-opts (cond-> {:subnet-id sub}
                                                   (seq (get-in @state-atom [:bootstrap :stewards]))
                                                   (assoc :trusted-stewards (get-in @state-atom [:bootstrap :stewards])))})))))))))))))))

(def poll-and-ingest-relay-once!
  "Polls the relay once on Node.js via `ln-shared/poll-and-ingest-relay-once!`."
  (fn [relay-url identity state-atom state-file opts cb]
    (ln-shared/poll-and-ingest-relay-once!
     relay-url identity state-atom state-file opts
     {:poll-relay! mealy-rpc/poll-relay-envelopes!
      :hex->bytes basalt/hex->bytes
      :execute-cache-effects! run-cache-effects-node!
      :fetch-keybox-bundle! fetch-keybox-bundle-node!
      :dial-p2p-peer! dial-p2p-peer!
      :save-state-async! save-light-state-async!
      :ack-relay! mealy-rpc/ack-relay-envelopes!}
     cb)))

(defn- build-light-node-io
  "Builds shared Node.js IO adapter map used across `run-one-shot!`, `run-mcp!`, and `run-mcp-http!`."
  [opts]
  (let [submit-envs! (fn [rurl envs cb]
                       (light-rt/submit-relay-envelopes-sequential! rurl envs mealy-rpc/submit-relay-envelope! cb))
        delegate-fn! (fn [sd cm o cb]
                       (light-rt/try-delegate-one-shot-to-daemon!
                        sd cm o
                        {:read-control-json light-args/node-read-control-json
                         :prepare-delegation light-rt/prepare-daemon-delegation
                         :pid-alive? node-shell/pid-alive?
                         :post-ctl-http! light-args/node-post-ctl-http!
                         :parse-json light-args/parse-json-safe}
                        cb))
        active-cell (rt-adapter/make-io-cell {:id nil :state nil})]
    (merge
     (make-node-artifact-io-callbacks #(:id @active-cell))
     {:emit! emit-json-line!
      :emit-stderr! light-args/node-err-json!
      :on-diagnose! light-args/node-err-json!
      :finish-exit! (fn [_ code] (light-args/exit-after-stdout-drain! code))
      :try-delegate! delegate-fn!
      :try-delegate-to-daemon! delegate-fn!
      :state-file-path #(.join light-args/node-path % "state.fressian")
      :load-identity! #(let [id (mealy-rpc/load-or-create-light-identity! %1 %2)] (swap! active-cell assoc :id id) id)
      :load-bootstrap! #(light-args/load-bootstrap-descriptor! %1 (light-rt/bootstrap-load-opts opts) %2)
      :apply-telemetry! apply-telemetry-cli-opts!
      :load-state! #(load-light-state! %1 (cond-> {} (some? (:min-free-disk-bytes %2)) (assoc :min-free-disk-bytes (:min-free-disk-bytes %2))))
      :on-subnet-blocked! (fn [_] (.exit js/process 1))
      :apply-startup-diagnostics! #(do (when %2 (swap! active-cell assoc :id %2))
                                       (apply-startup-identity-and-load-diagnostics! %1 %2))
      :save-state! save-light-state!
      :send-http-rpc! light-args/node-http-rpc-sender!
      :save-state-async! save-light-state-async!
      :make-state-atom #(do (swap! process-runtime-atom assoc :one-shot-core %)
                            (let [a (cursor process-runtime-atom [:one-shot-core])]
                              (swap! active-cell assoc :state a) a))
      :resolve-relay-url #(light-rt/resolve-effective-relay-url %1 %2 (light-args/resolve-relay-url nil))
      :enrich-artifact-cmd-map (fn ([v m] (mealy-rpc/enrich-artifact-cmd-map v m)) ([v m _] (mealy-rpc/enrich-artifact-cmd-map v m)))
      :fetch-remote-pointer-seq! #(let [{:keys [id state]} @active-cell]
                                    (mealy-rpc/fetch-remote-pointer-seq-async! state id %1 %2 %3 %4))
      :fetch-directory-descriptor! mealy-rpc/fetch-directory-descriptor!
      :sync-account! mealy-rpc/maybe-sync-account-state!
      :poll-relay-once! poll-and-ingest-relay-once!
      :handle-stage-c-verb! (fn [v m sa id sf rurl o on-done]
                              (handle-node-stage-c-verb! (str v) m sa id (when sf (.dirname light-args/node-path (str sf))) sf rurl o on-done))
      :connect-validators! connect-validators!
      :send-and-close! (fn [conn-res envs on-done]
                         (let [close-and-done! (fn [sent?]
                                                 (when-let [n (:node conn-res)] (conn-core/try-nil api/close! n))
                                                 (on-done sent?))]
                           (if (= :http-relay (:transport conn-res))
                             (light-rt/send-all-envelopes! (:send-fn conn-res) envs close-and-done!)
                             (let [sent? (light-rt/send-all-envelopes! (:send-fn conn-res) envs)]
                               (js/setTimeout #(close-and-done! sent?) 50)))))
      :submit-relay-envelopes-async! submit-envs!
      :delay! #(js/setTimeout %2 %1)})))

(def run-one-shot!
  "Executes a single one-shot light-node command on Node.js via `ln-shared/run-one-shot!`."
  (fn [opts]
    (ln-shared/run-one-shot! opts (build-light-node-io opts))))

(def run-daemon!
  "Zero-glue process supervisor managing the Node.js light-node serve daemon,
   delegating shared orchestration to `light-rt/run-daemon!`."
  (fn [opts]
    (let [tr-boot (mealy-rpc/verify-node-boot-trusted-root! opts)]
      (if-not (:ok? tr-boot)
        (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
          (inc-diag! err-k)
          (emit-json-line! (light-rt/trusted-root-boot-error-payload err-k tr-boot))
          (if (:embedded? opts)
            {:ok? false :error err-k}
            (.exit js/process 1)))
        (light-rt/run-daemon!
         opts
         {:ensure-dir! (fn [sd] (when-not (.existsSync light-args/node-fs sd) (.mkdirSync light-args/node-fs sd #js {:recursive true})))
          :emit! (fn [m] (emit-json-line! m))
          :check-status! (fn [sd on-st]
                           (light-rt/check-daemon-status!
                            sd
                            {:read-control-json light-args/node-read-control-json
                             :post-ctl-http! light-args/node-post-ctl-http!
                             :parse-json light-args/parse-json-safe}
                            on-st))
          :read-daemon-pid (fn [sd]
                             (let [pf (.join light-args/node-path sd "daemon.pid") cf (.join light-args/node-path sd "control.json")]
                               (or (when (.existsSync light-args/node-fs pf) (conn-core/try-nil #(js/parseInt (str/trim (.readFileSync light-args/node-fs pf "utf8")) 10)))
                                   (when (.existsSync light-args/node-fs cf) (conn-core/try-nil #(get (light-args/parse-json-safe (.readFileSync light-args/node-fs cf "utf8")) "pid"))))))
          :kill-pid-and-clean! (fn [sd pid on-done]
                                 (conn-core/try-nil #(.kill js/process (long pid) "SIGTERM"))
                                 (doseq [f [(.join light-args/node-path sd "daemon.pid") (.join light-args/node-path sd "control.json")]]
                                   (when (.existsSync light-args/node-fs f) (conn-core/try-nil #(.unlinkSync light-args/node-fs f))))
                                 (on-done))
          :spawn-serve! (fn [sd serve-args]
                          (let [pf (.join light-args/node-path sd "daemon.pid")
                                lf (.join light-args/node-path sd "daemon.log")
                                out-fd (.openSync light-args/node-fs lf "a")
                                script (aget (.-argv js/process) 1)
                                child (.spawn light-args/node-child-process (.-execPath js/process)
                                              (clj->js (rt-adapter/build-node-spawn-args
                                                        (array-seq (.-execArgv js/process))
                                                        script
                                                        (into ["light-node"] serve-args)))
                                              #js {:detached true :stdio #js ["ignore" out-fd out-fd]})
                                pid (.-pid child)]
                            (.unref child)
                            (.writeFileSync light-args/node-fs pf (str pid "\n") "utf8")
                            {:pid pid :alive? #(node-shell/pid-alive? pid)
                             :log-tail-fn #(try (.readFileSync light-args/node-fs lf "utf8") (catch :default _ ""))}))
          :delay! (fn [ms f] (js/setTimeout f ms))}
         (fn [res] (.exit js/process (if (false? (get res "ok")) 1 0))))))))

(defn- init-mcp-context!
  "Shared startup hydration for stdio `run-mcp!` and Streamable HTTP `run-mcp-http!`."
  [opts on-ready]
  (let [state-dir (:state-dir opts)
        state-file (.join light-args/node-path state-dir "state.fressian")
        identity (mealy-rpc/load-or-create-light-identity! state-dir opts)
        _ (apply-telemetry-cli-opts! opts)
        load-opts (cond-> {}
                    (some? (:min-free-disk-bytes opts)) (assoc :min-free-disk-bytes (:min-free-disk-bytes opts)))]
    (light-args/load-bootstrap-descriptor!
     (:bootstrap opts)
     (light-rt/bootstrap-load-opts opts)
     (fn [b-res]
       (when (and (not (:ok? b-res)) (true? (:require-pqc-identity? opts)))
         (throw (ex-info (str "Bootstrap descriptor verification failed: " (:error b-res))
                         {:type :UntrustedBootstrapDescriptor :error (:error b-res)})))
       (let [bootstrap (when (:ok? b-res) (:descriptor b-res))
             _ (when-not (:ok? b-res)
                 (light-args/node-err-json! {"event" "diagnose" "reason" "mcp-bootstrap-load-failed" "error" (str (:error b-res))}))
             loaded-state (load-light-state! state-file load-opts)
             hyd (light-rt/hydrate-startup-state loaded-state identity bootstrap opts)
             base-state (apply-startup-identity-and-load-diagnostics!
                         (or (:state hyd)
                             loaded-state
                             (hub-pers/init-light-state identity (cond-> {:bootstrap bootstrap}
                                                                   (:subnet-id opts) (assoc :subnet-id (:subnet-id opts))
                                                                   (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                                                   (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                                                                   (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                                                                   (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts))))))
                         identity)
             _ (swap! process-runtime-atom assoc :mcp-core base-state)
             state-atom (cursor process-runtime-atom [:mcp-core])
             effective-relay-url (light-rt/resolve-effective-relay-url opts bootstrap (light-args/resolve-relay-url nil))
             io (build-light-node-io opts)]
         (on-ready {:state-dir state-dir
                    :identity identity
                    :state-atom state-atom
                    :bootstrap bootstrap
                    :effective-relay-url effective-relay-url
                    :io io}))))))

(defn run-mcp-http!
  "Runs the standalone localhost Streamable HTTP Bitecho MCP JSON-RPC 2.0 server via `mcp/handle-mcp-http-request!`."
  [opts]
  (let [bind-res (mcp/validate-mcp-http-bind (:mcp-host opts) (:mcp-port opts))]
    (if-not (:ok? bind-res)
      (do (light-args/node-err-json! {"event" "diagnose" "reason" (name (:error bind-res)) "effects" (:effects bind-res)})
          (.exit js/process 1))
      (let [{:keys [host port]} bind-res]
        (init-mcp-context!
         opts
         (fn [{:keys [state-dir identity state-atom bootstrap effective-relay-url io]}]
           (let [mcp-io (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
                 send-json! (fn [^js res status payload origin]
                              (.writeHead res status (clj->js (mcp/mcp-http-response-headers origin)))
                              (.end res (if (some? payload) (light-args/write-json-str payload) "")))
                 server
                 (.createServer
                  light-args/node-http
                  (fn [^js req ^js res]
                    (let [hdrs (.-headers req)]
                      (mcp/handle-mcp-http-request!
                       {:method (str (or (.-method req) ""))
                        :path (str (or (.-url req) ""))
                        :origin (when hdrs (aget hdrs "origin"))
                        :content-length (mcp/parse-mcp-content-length (when hdrs (aget hdrs "content-length")))}
                       {:host host
                        :port-fn #(when-let [^js srv (:mcp-http-server @process-runtime-atom)] (.-port (.address srv)))
                        :pubkey (:pubkey-hex identity)
                        :subnet-id-fn #(:subnet-id @state-atom)
                        :emit-diag! light-args/node-err-json!
                        :send-json! (fn [status payload origin] (send-json! res status payload origin))
                        :send-cors-preflight! (fn [origin]
                                                (.writeHead res 204 (clj->js (mcp/mcp-http-cors-preflight-headers origin)))
                                                (.end res))
                        :send-empty! (fn [status] (.writeHead res status #js {"Content-Length" "0"}) (.end res))
                        :handle-jsonrpc-body-async mcp/handle-mcp-http-jsonrpc-body-async
                        :parse-json light-args/parse-json-safe
                        :write-json light-args/write-json-str
                        :exec-cmd-async! (fn [cmd-map on-cmd-resp]
                                           (mcp/execute-mcp-command-async!
                                            state-dir state-atom identity bootstrap effective-relay-url
                                            cmd-map opts mcp-io on-cmd-resp))
                        :read-body-async!
                        (fn [max-bytes on-body]
                          (let [chunks (array)
                                body-st (rt-adapter/make-io-cell {:total-bytes 0 :aborted? false})]
                            (.on req "data"
                                 (fn [chunk]
                                   (let [{:keys [total-bytes aborted?]} @body-st]
                                     (when-not aborted?
                                       (let [next-sz (+ total-bytes (.-length chunk))]
                                         (if (> next-sz max-bytes)
                                           (do (swap! body-st assoc :aborted? true)
                                               (.destroy req)
                                               (on-body {:ok? false :bytes next-sz}))
                                           (do (swap! body-st assoc :total-bytes next-sz) (.push chunks chunk))))))))
                            (.on req "end"
                                 (fn []
                                   (when-not (:aborted? @body-st)
                                     (on-body {:ok? true :body (.toString (.concat js/Buffer chunks) "utf8")}))))))}))))]
             (swap! process-runtime-atom assoc :mcp-http-server server)
             (.on server "error"
                  (fn [err]
                    (light-args/node-err-json! {"event" "diagnose" "reason" "mcp-http-listen-failed" "error" (.-message err)})
                    (.exit js/process 1)))
             (.listen server port host
                      (fn []
                        (let [actual-port (.-port (.address server))
                              snip (mcp/build-claude-mcp-config-snippet {:host host :port actual-port :state-dir state-dir})]
                          (light-args/node-err-json! (mcp/mcp-http-ready-event
                                                      {:host host :port actual-port :pubkey (:pubkey-hex identity)
                                                       :url (:url snip) :http-config (:http-config snip)}))))))))))))

(def run-mcp!
  "Runs the Node.js Bitecho MCP JSON-RPC 2.0 server over stdio or delegates to `run-mcp-http!`."
  (fn [opts]
    (if (some? (:mcp-port opts))
      (run-mcp-http! opts)
      (let [mcp-st (rt-adapter/make-io-cell {:ctx nil :pending-lines [] :processing? false :closed? false})
            maybe-exit! (fn []
                          (let [{:keys [closed? processing? pending-lines]} @mcp-st]
                            (when (and closed? (not processing?) (empty? pending-lines))
                              (js/setTimeout #(let [s @mcp-st]
                                                (when (and (not (:processing? s)) (empty? (:pending-lines s)))
                                                  (.exit js/process 0)))
                                             20))))
            process-next!
            (fn step! []
              (let [{:keys [ctx processing? pending-lines]} @mcp-st]
                (when (and ctx (not processing?))
                  (if-let [next-line (first pending-lines)]
                    (do
                      (swap! mcp-st #(assoc % :pending-lines (subvec (vec (:pending-lines %)) 1) :processing? true))
                      (let [done-line! (fn [] (swap! mcp-st assoc :processing? false) (step!) (maybe-exit!))
                            {:keys [state-dir identity state-atom bootstrap effective-relay-url io]} ctx
                            mcp-io (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)]
                        (mcp/handle-mcp-jsonrpc-line-async!
                         next-line light-args/parse-json-safe light-args/write-json-str
                         (fn [cmd-map on-cmd-resp]
                           (mcp/execute-mcp-command-async!
                            state-dir state-atom identity bootstrap effective-relay-url cmd-map opts mcp-io on-cmd-resp))
                         (fn [rpc-resp]
                           (try (when rpc-resp (emit-json-line! rpc-resp))
                                (finally (done-line!)))))))
                    (maybe-exit!)))))
            rl (.createInterface light-args/node-readline #js {:input (.-stdin js/process) :terminal false})]
        (.on rl "line" (fn [line] (swap! mcp-st update :pending-lines conj line) (process-next!)))
        (.on rl "close" (fn [] (swap! mcp-st assoc :closed? true) (maybe-exit!)))
        (init-mcp-context! opts (fn [ctx] (swap! mcp-st assoc :ctx ctx) (process-next!)))))))

(def run-light-node-cli!
  "Dispatches Node.js light-node CLI invocation via `light-rt/run-light-node-cli!`."
  (fn [args]
    (light-rt/run-light-node-cli!
     args
     {:parse-args light-args/parse-light-node-args
      :on-invalid-flags (fn [err] (emit-json-line! err) (light-args/exit-after-stdout-drain! 1))
      :on-help (fn [help-resp] (emit-json-line! help-resp) (light-args/exit-after-stdout-drain! (light-rt/response->exit-code help-resp)))
      :mcp run-mcp!
      :daemon run-daemon!
      :ctl run-ctl!
      :serve run-serve!
      :wait-event run-wait-event!
      :one-shot run-one-shot!})))

(defn -main
  "Entrypoint for `node dist/bitecho-light-node.cjs`."
  [& args]
  (run-light-node-cli! (vec args)))

(set! *main-cli-fn* -main)
