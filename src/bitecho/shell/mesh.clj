(ns bitecho.shell.mesh
  "DataChannel mesh and boundary layer for Bitecho nodes.
   Provides WebRTC DataChannel full-mesh networking, mutual DTLS fingerprint
   authentication, transparent in-memory and datachannel transports,
   embedded HTTP /healthz & /statusz diagnostics, and node lifecycle management."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.shell.blob-fs :as blob-fs]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.mesh-shared :as mesh-shared]
            [bitecho.shell.persistence :as persistence]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.snapshot.core :as snap]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [clojure.core.async :as async]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls])
  (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
           [java.lang.management BufferPoolMXBean ManagementFactory]
           [java.net InetSocketAddress]
           [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file OpenOption StandardOpenOption]
           [java.util.concurrent Executors LinkedBlockingQueue Semaphore TimeUnit]))

(defn log-mesh-error
  "Logs an error message and exception with context for mesh operations."
  [context ^Throwable e]
  (binding [*out* *err*]
    (println (format "[mesh-error] %s: %s" context (or (when e (.getMessage e)) "unknown")))))

;; ---------------------------------------------------------------------------
;; Shared In-Memory Bus for Fast Test Transport
;; ---------------------------------------------------------------------------

(defonce ^:private jvm-mesh-runtime-atom
  (atom {:in-memory-bus {}
         :peer-mesh-chunk-handlers {}
         :active-subnet-policies {}}))

(def ^:private max-concurrent-mesh-chunk-reads 2)
(defonce ^:private mesh-chunk-read-semaphore (Semaphore. max-concurrent-mesh-chunk-reads true))

(defn has-open-mesh-peers?
  "Returns true ONLY when at least one peer DataChannel in `mesh-node` is `:open` (BIP-022 Stage D.1 F1/F6)."
  [mesh-node]
  (let [pc (:peer-conns mesh-node)]
    (boolean
     (and pc
          (some (fn [[_ c]] (and (= :open (:phase c)) (some? (:node c))))
                @pc)))))

(defn fetch-mesh-chunks-from-peers!
  "Queries connected open DataChannel peers in `mesh-node` with real `:artifact-blob-chunk-req`
   frames using `deploy/init-mesh-chunk-assembly` -> `deploy/reduce-mesh-chunk-response`,
   scoped strictly by `:req-id`, with 1 per-chunk retry and peer failover (BIP-022 Stage D.1 F1)."
  [mesh-node cid eff]
  (let [pc (:peer-conns mesh-node)
        open-peers (if pc
                     (->> @pc
                          (filter (fn [[_ c]] (and (= :open (:phase c)) (some? (:node c)))))
                          vec)
                     [])]
    (if (empty? open-peers)
      {:ok? false :reason :mesh-disconnected}
      (let [gen (long (or (:generation eff) 1))
            chunk-bytes (long (or (:chunk-size-bytes eff) deploy/default-mesh-chunk-size-bytes))
            probe-ms (long (or (:probe-timeout-ms eff) deploy/default-mesh-probe-timeout-ms))
            chunk-ms (long (or (:chunk-timeout-ms eff) deploy/default-mesh-chunk-timeout-ms))
            total-ms (long (or (:total-timeout-ms eff) (deploy/compute-mesh-fetch-ceiling-ms 0)))
            deadline-ms (+ (System/currentTimeMillis) total-ms)]
        (loop [rem-peers open-peers
               last-err :not-found]
          (if (empty? rem-peers)
            {:ok? false :reason last-err}
            (let [[peer-hex conn] (first rem-peers)
                  peer-node (:node conn)
                  ch-id (or (:channel-id conn) 0)
                  req-id (str "jvm-peer-upd-" gen "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (System/nanoTime))
                  q (LinkedBlockingQueue.)]
              (swap! jvm-mesh-runtime-atom assoc-in [:peer-mesh-chunk-handlers req-id] q)
              (let [peer-res
                    (try
                      (loop [asm (deploy/init-mesh-chunk-assembly cid chunk-bytes)
                             offset 0
                             length chunk-bytes
                             wait-ms probe-ms
                             retried? false]
                        (let [remaining (- deadline-ms (System/currentTimeMillis))]
                          (if (<= remaining 0)
                            {:ok? false :reason :mesh-total-timeout}
                            (let [req (deploy/build-mesh-chunk-request cid offset length req-id)
                                  sent-ok? (try
                                             (api/send! peer-node (fressian/encode-wire req) ch-id)
                                             true
                                             (catch Exception _ false))]
                              (if-not sent-ok?
                                {:ok? false :reason :mesh-send-failed}
                                (let [resp (.poll q (min wait-ms remaining) TimeUnit/MILLISECONDS)]
                                  (if (nil? resp)
                                    (if-not retried?
                                      (recur asm offset length chunk-ms true)
                                      {:ok? false :reason :mesh-chunk-timeout})
                                    (let [step (deploy/reduce-mesh-chunk-response asm resp)]
                                      (cond
                                        (not (:ok? step))
                                        {:ok? false :reason (or (:error step) :mesh-chunk-error)}

                                        (:done? step)
                                        {:ok? true :bytes (:bytes step) :source :mesh :peer peer-hex}

                                        :else
                                        (recur (:state step)
                                               (long (get-in step [:next-req :offset]))
                                               (long (get-in step [:next-req :length]))
                                               chunk-ms
                                               false))))))))))
                      (finally
                        (swap! jvm-mesh-runtime-atom update :peer-mesh-chunk-handlers dissoc req-id)))]
                (if (:ok? peer-res)
                  peer-res
                  (recur (rest rem-peers) (or (:reason peer-res) last-err)))))))))))

(defn read-disk-blob-chunk-positional
  "Bounded positional `FileChannel` read of `[offset, offset + min(length, 192 KiB))` from disk CAS
   (`<store-dir>/blobs/<2-char>/<cid>`), gated by a `max=2` concurrency semaphore (zero full-file
   heap allocation; BIP-022 Stage D.1)."
  [state-dir cid offset length]
  (let [off (long (or offset 0))
        req-len (max 1 (min deploy/default-mesh-chunk-size-bytes (long (or length deploy/default-mesh-chunk-size-bytes))))
        f (when (and state-dir cid) (blob-fs/blob-file state-dir cid))]
    (cond
      (or (nil? f) (not (.exists f)))
      {:ok? false :error :not-found}

      (not (.tryAcquire ^Semaphore mesh-chunk-read-semaphore))
      {:ok? false :error :busy}

      :else
      (try
        (with-open [^FileChannel fc (FileChannel/open (.toPath f)
                                                      (into-array OpenOption [StandardOpenOption/READ]))]
          (let [total-len (.size fc)]
            (if (or (neg? off) (and (pos? total-len) (>= off total-len)))
              {:ok? false :error :offset-out-of-range :total-bytes total-len}
              (let [actual-len (int (min req-len (max 0 (- total-len off))))
                    buf (byte-array actual-len)
                    bb (ByteBuffer/wrap buf)]
                (loop [pos off]
                  (when (.hasRemaining bb)
                    (let [n (.read fc bb pos)]
                      (when (pos? n)
                        (recur (+ pos n))))))
                {:ok? true
                 :bytes buf
                 :offset off
                 :length actual-len
                 :total-bytes total-len
                 :eof? (>= (+ off actual-len) total-len)}))))
        (catch Exception e
          (log-mesh-error "Positional disk blob chunk read failed" e)
          {:ok? false :error :io-error})
        (finally
          (.release ^Semaphore mesh-chunk-read-semaphore))))))

(defn- serve-disk-blob-chunk-req
  [state-dir unwrapped]
  (let [req-cid (str (:cid unwrapped))
        req-id (:req-id unwrapped)
        r (read-disk-blob-chunk-positional state-dir req-cid (:offset unwrapped) (:length unwrapped))]
    (if (:ok? r)
      (cond-> {:type :artifact-blob-chunk-res
               :ok? true
               :cid req-cid
               :offset (:offset r)
               :length (:length r)
               :total-bytes (:total-bytes r)
               :eof? (:eof? r)
               :bytes (:bytes r)}
        req-id (assoc :req-id req-id))
      (cond-> {:type :artifact-blob-chunk-res
               :ok? false
               :error (:error r)
               :cid req-cid}
        (:total-bytes r) (assoc :total-bytes (:total-bytes r))
        req-id (assoc :req-id req-id)))))

;; ---------------------------------------------------------------------------
;; Pure Mesh Protocol, Connection SM & Initialization Aliases (-> core/mesh.cljc)
;; ---------------------------------------------------------------------------

(def command->network-event "Alias for `core-mesh/command->network-event`." core-mesh/command->network-event)
(def extract-command-target-hexes "Alias for `core-mesh/extract-command-target-hexes`." core-mesh/extract-command-target-hexes)
(def allowed-agent-events "Alias for `core-mesh/allowed-agent-events`." core-mesh/allowed-agent-events)
(def canonicalize-for-signing "Alias for `core-mesh/canonicalize-for-signing`." core-mesh/canonicalize-for-signing)
(def agent-event-signing-bytes "Alias for `core-mesh/agent-event-signing-bytes`." core-mesh/agent-event-signing-bytes)
(def current-wire-version "Alias for `core-mesh/current-wire-version`." core-mesh/current-wire-version)
(def min-supported-wire-version "Alias for `core-mesh/min-supported-wire-version`." core-mesh/min-supported-wire-version)
(def max-supported-wire-version "Alias for `core-mesh/max-supported-wire-version`." core-mesh/max-supported-wire-version)
(def rolling-upgrade-compatible? "Alias for `core-mesh/rolling-upgrade-compatible?`." core-mesh/rolling-upgrade-compatible?)
(def valid-agent-envelope-version? "Alias for `core-mesh/valid-agent-envelope-version?`." core-mesh/valid-agent-envelope-version?)
(def current-wire-format "Alias for `core-mesh/current-wire-format`." core-mesh/current-wire-format)
(def supported-wire-formats "Alias for `core-mesh/supported-wire-formats`." core-mesh/supported-wire-formats)
(def reserved-wire-formats "Alias for `core-mesh/reserved-wire-formats`." core-mesh/reserved-wire-formats)
(def valid-agent-envelope-format? "Alias for `core-mesh/valid-agent-envelope-format?`." core-mesh/valid-agent-envelope-format?)
(def wrap-agent-event "Alias for `core-mesh/wrap-agent-event`." core-mesh/wrap-agent-event)
(def unwrap-authenticated-agent-event "Alias for `core-mesh/unwrap-authenticated-agent-event`." core-mesh/unwrap-authenticated-agent-event)
(def build-initial-node-state "Alias for `core-mesh/build-initial-node-state`." core-mesh/build-initial-node-state)
(def rebind-restored-state "Alias for `core-mesh/rebind-restored-state`." core-mesh/rebind-restored-state)
(def validate-contagion-config "Alias for `core-mesh/validate-contagion-config`." core-mesh/validate-contagion-config)
(def validate-node-config "Alias for `core-mesh/validate-node-config`." core-mesh/validate-node-config)
(def conn-channel-id "Alias for `core-mesh/conn-channel-id`." core-mesh/conn-channel-id)
(def conn-last-rx-at "Alias for `core-mesh/conn-last-rx-at`." core-mesh/conn-last-rx-at)
(def conn-sent-msg-ids "Alias for `core-mesh/conn-sent-msg-ids`." core-mesh/conn-sent-msg-ids)
(def init-mesh-conn-state "Alias for `core-mesh/init-mesh-conn-state`." core-mesh/init-mesh-conn-state)
(def anon-conn-key? "Alias for `core-mesh/anon-conn-key?`." core-mesh/anon-conn-key?)
(def push-mesh-diagnostic "Alias for `core-mesh/push-mesh-diagnostic`." core-mesh/push-mesh-diagnostic)

(defn record-ignored-stale-rpc!
  "Records a counted `:ignored-stale` diagnostic on the connection entry in `agent-conns`
   when a stale or reaped agent RPC is rejected (BIP-033 Item 11 / Gate 5b)."
  [agent-conns conn-key event-type generation]
  (when agent-conns
    (let [eff {:effect :ignore-stale
               :reason :stale-agent-rpc
               :conn-key conn-key
               :event-type event-type
               :generation (long (or generation 0))}]
      (get (swap! agent-conns
                  (fn [m]
                    (let [cur (or (get m conn-key)
                                  (init-mesh-conn-state {:now-ms (System/currentTimeMillis)}))]
                      (assoc m conn-key
                             (-> cur
                                 (update :ignored-stale (fnil inc 0))
                                 (push-mesh-diagnostic eff))))))
           conn-key))))

(def transition-mesh-conn "Alias for `core-mesh/transition-mesh-conn`." core-mesh/transition-mesh-conn)

(defn execute-mesh-conn-effects!
  "Executes boundary side-effects resulting from mesh connection state transitions.
   Handles :close-node, :diagnose, and :ignore-stale effects."
  ([effects]
   (execute-mesh-conn-effects! effects nil))
  ([effects opts]
   (doseq [eff effects]
     (case (:effect eff)
       :close-node
       (when-let [n (:node eff)]
         (when (and (map? n)
                    (instance? clojure.lang.IAtom (:loop-future n))
                    (nil? @(:loop-future n))
                    (instance? clojure.lang.IAtom (:selector n)))
           (reset! (:selector n) nil))
         (try (api/close! n) (catch Exception _ nil)))

       (:diagnose :ignore-stale)
       (do
         (when-let [dfn (:diagnose-fn opts)]
           (when (fn? dfn)
             (try (dfn eff) (catch Exception _ nil))))
         (when-let [datom (:diagnostics-atom opts)]
           (when (instance? clojure.lang.IAtom datom)
             (swap! datom (fn [curr] (vec (take-last 64 (conj (vec curr) eff))))))))

       nil))))

(def prune-closed-conn-tombstones "Alias for `core-mesh/prune-closed-conn-tombstones`." core-mesh/prune-closed-conn-tombstones)

(defn apply-mesh-conn-event!
  "Atomically transitions an entry in a connections atom (peer-conns or agent-conns)
   via transition-mesh-conn, executes effects outside the swap!, and returns the updated connection map."
  ([conns-atom key event]
   (apply-mesh-conn-event! conns-atom key event nil))
  ([conns-atom key event opts]
   (mesh-shared/apply-mesh-conn-event! conns-atom key event execute-mesh-conn-effects! opts)))

(defn sample-jvm-memory-telemetry
  "BIP-028 Phase 3 (Layer 2 Telemetry): Samples JVM heap usage and `BufferPoolMXBean`
   direct/mapped buffer pools."
  []
  (let [rt (Runtime/getRuntime)
        heap-total (.totalMemory rt)
        heap-free (.freeMemory rt)
        heap-used (- heap-total heap-free)
        pools (try
                (mapv (fn [^BufferPoolMXBean bp]
                        {:name (.getName bp)
                         :count (.getCount bp)
                         :memory_used_bytes (.getMemoryUsed bp)
                         :total_capacity_bytes (.getTotalCapacity bp)})
                      (ManagementFactory/getPlatformMXBeans BufferPoolMXBean))
                (catch Exception _ []))
        direct (first (filter #(= "direct" (:name %)) pools))]
    {:heap-used-bytes heap-used
     :heap-total-bytes heap-total
     :direct-buffer-bytes (long (or (:memory_used_bytes direct) 0))
     :direct-buffer-count (long (or (:count direct) 0))
     :jvm-buffer-pools pools}))

(defn- record-mesh-cas-swap!
  "BIP-028 Phase 3: Executes `(swap! target-atom f)` while tracking CAS retry contention
   in `cas-window-atom` over a 60s sliding window."
  [cas-window-atom label target-atom f]
  (let [attempts (volatile! 0)
        res (swap! target-atom
                   (fn [cur]
                     (vswap! attempts inc)
                     (f cur)))]
    (when cas-window-atom
      (let [effs-ref (volatile! [])]
        (swap! cas-window-atom
               (fn [w]
                 (let [[w' effs] (state-root/record-cas-retry w (System/currentTimeMillis) @attempts label)]
                   (vreset! effs-ref effs)
                   w')))
        (doseq [eff @effs-ref]
          (log-mesh-error (str "CAS high contention: " (pr-str eff)) nil))))
    res))

(defn reap-idle-anon-agent-conns!
  "BIP-028 Phase 3 (closes HIGH #1): Reaps BOTH idle unauthenticated anonymous agent connections
   (default >= 10,000ms) AND idle authenticated agent connections (default >= 300,000ms) via
   pure `core-infra/plan-idle-agent-reap`, closing their nodes and transitioning them to :down."
  ([agent-conns]
   (reap-idle-anon-agent-conns! agent-conns 10000 300000))
  ([agent-conns anon-max-age-ms]
   (reap-idle-anon-agent-conns! agent-conns anon-max-age-ms 300000))
  ([agent-conns anon-max-age-ms auth-max-age-ms]
   (mesh-shared/reap-idle-anon-agent-conns!
    agent-conns anon-max-age-ms auth-max-age-ms (System/currentTimeMillis)
    {:apply-event! apply-mesh-conn-event!
     :on-diagnostics! (fn [diags]
                        (doseq [diag diags]
                          (log-mesh-error (str "Agent conn idle reaped: " (pr-str diag)) nil)))})))

(def rebind-agent-conn-sender "Alias for `core-mesh/rebind-agent-conn-sender`." core-mesh/rebind-agent-conn-sender)

(defn apply-agent-sender-rebind!
  "Atomically moves an agent connection from anon-key to sender-hex,
   executing any close-node effects outside swap!."
  ([agent-conns anon-key sender-hex cid now-ms]
   (apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms nil))
  ([agent-conns anon-key sender-hex cid now-ms opts]
   (mesh-shared/apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms execute-mesh-conn-effects! opts)))

(defn- node-dtls-info
  "Reads live negotiated DTLS version and key-exchange group from a `datachannel.api` node."
  [node]
  (when-let [eng (some-> node :state-atom deref :dtls/engine)]
    {:dtls-version (dtls/negotiated-version eng)
     :dtls-group (dtls/negotiated-group eng)}))

(defn mesh-conn-diagnostics-summary
  "Computes aggregate and per-connection diagnostics for peer and agent connections."
  ([peer-conns-map]
   (core-mesh/mesh-conn-diagnostics-summary peer-conns-map {} {:node-dtls-info-fn node-dtls-info}))
  ([peer-conns-map agent-conns-map]
   (core-mesh/mesh-conn-diagnostics-summary peer-conns-map agent-conns-map {:node-dtls-info-fn node-dtls-info})))

(def render-statusz "Alias for `core-mesh/render-statusz`." core-mesh/render-statusz)
(def parse-statusz-line "Alias for `core-mesh/parse-statusz-line`." core-mesh/parse-statusz-line)

(defn evaluate-cluster-convergence
  "Pure function evaluating consensus, burn window, and soak convergence across cluster node snapshots.
   Takes {node-id {:statusz <map-or-str> :burnsz {:anchor-epoch ... :window [[ep burn take] ...]} ...}}
   and optional opts map {:min-validators N :k-bps N :quorum-size N}, returning structured convergence telemetry."
  [node-snapshots & [opts]]
  (if (empty? node-snapshots)
    {:common-finalized-epoch 0
     :finalized-epoch-skew 0
     :epoch-mismatches []
     :window-burns-converged? true
     :minted-values {}
     :minted-skew 0
     :burn-digest-converged? true
     :accountz-converged? true
     :wire-version-status :converged
     :wire-version-converged? true
     :treasury-sla {:sla-healthy? true}
     :soak-summary {:max_failed_receipts 0
                    :total_conn_dropped 0
                    :total_conn_stale 0
                    :max_finalization_lag 0
                    :max_execution_lag 0
                    :finality_healthy? true}
     :converged? true}
    (let [parsed-snapshots
          (into {}
                (map (fn [[nid snap]]
                       (let [raw-st (:statusz snap)
                             st-map (if (string? raw-st)
                                      (parse-statusz-line raw-st)
                                      (or raw-st {}))
                             fin-epoch (long (or (:finalized_epoch st-map)
                                                 (get-in snap [:burnsz :anchor-epoch])
                                                 0))
                             streamlet-fin (long (or (:finalized st-map) fin-epoch))
                             curr-epoch (long (or (:epoch st-map) fin-epoch))
                             fin-lag (max 0 (- curr-epoch fin-epoch))
                             exec-lag (max 0 (- streamlet-fin fin-epoch))
                             minted (long (or (:minted st-map) 0))
                             burn-digest (:burn_digest st-map)
                             failed-rcpts (long (or (:failed_receipts st-map) 0))
                             conn-drop (long (or (get-in snap [:connz :conn_dropped])
                                                 (:conn_dropped st-map)
                                                 0))
                             conn-stale (long (or (get-in snap [:connz :conn_stale])
                                                  (:conn_stale st-map)
                                                  0))]
                         [nid {:statusz st-map
                               :burnsz (:burnsz snap)
                               :accountz (:accountz snap)
                               :connz (:connz snap)
                               :fin-epoch fin-epoch
                               :fin-lag fin-lag
                               :exec-lag exec-lag
                               :minted minted
                               :burn-digest burn-digest
                               :failed-rcpts failed-rcpts
                               :conn-drop conn-drop
                               :conn-stale conn-stale}]))
                     node-snapshots))
          fin-epochs (mapv :fin-epoch (vals parsed-snapshots))
          common-fin-epoch (if (seq fin-epochs) (apply min fin-epochs) 0)
          max-fin-epoch (if (seq fin-epochs) (apply max fin-epochs) 0)
          fin-epoch-skew (- max-fin-epoch common-fin-epoch)

          ;; Extract node windows and check per-epoch convergence for ep <= common-finalized-epoch
          node-ep-maps (into {}
                             (map (fn [[nid snap]]
                                    [nid (into {}
                                               (map (fn [[ep b t]]
                                                      [(long ep) [(long (or b 0)) (long (or t 0))]]))
                                               (get-in snap [:burnsz :window]))])
                                  parsed-snapshots))
          candidate-epochs (into (sorted-set)
                                 (filter #(<= (long %) common-fin-epoch)
                                         (mapcat keys (vals node-ep-maps))))
          epoch-mismatches (vec (sort (filter (fn [ep]
                                                (let [vals (keep #(get % ep) (vals node-ep-maps))]
                                                  (if (>= (count parsed-snapshots) 2)
                                                    (or (< (count vals) (count parsed-snapshots))
                                                        (not (apply = vals)))
                                                    (and (>= (count vals) 2)
                                                         (not (apply = vals))))))
                                              candidate-epochs)))
          window-burns-converged? (empty? epoch-mismatches)

          minted-values (into {} (map (fn [[nid p]] [nid (:minted p)]) parsed-snapshots))
          minted-skew (if (seq (vals minted-values))
                        (- (apply max (vals minted-values)) (apply min (vals minted-values)))
                        0)

          ;; Check burn digest convergence across nodes at the same finalized-epoch
          nodes-by-fin-epoch (group-by :fin-epoch (vals parsed-snapshots))
          burn-digest-converged? (every? (fn [[_ nodes]]
                                           (let [digests (distinct (keep :burn-digest nodes))]
                                             (<= (count digests) 1)))
                                         nodes-by-fin-epoch)

          ;; Check ledger /accountz parity across all nodes when fin-epoch-skew == 0
          has-accountz? (boolean (some (fn [[_ snap]] (some? (:accountz snap))) parsed-snapshots))
          accountz-maps (when has-accountz?
                          (into {}
                                (keep (fn [[nid snap]]
                                        (let [raw-ac (:accountz snap)
                                              ac-map (cond
                                                       (string? raw-ac) (try (edn/read-string raw-ac) (catch Exception _ nil))
                                                       (map? raw-ac) raw-ac
                                                       :else nil)
                                              accounts (when (map? ac-map)
                                                         (or (:accounts ac-map) ac-map))]
                                          (when (map? accounts)
                                            [nid (into {}
                                                       (map (fn [[k v]] [k (if (map? v) (into {} v) v)]))
                                                       accounts)])))
                                      parsed-snapshots)))
          accountz-converged? (if has-accountz?
                                (let [parse-failed? (< (count accountz-maps) (count parsed-snapshots))
                                      empty-mismatch? (and (some empty? (vals accountz-maps))
                                                           (some seq (vals accountz-maps)))]
                                  (cond
                                    parse-failed? false
                                    empty-mismatch? false
                                    (zero? fin-epoch-skew) (<= (count (distinct (vals accountz-maps))) 1)
                                    :else true))
                                true)

          max-failed (if (seq (vals parsed-snapshots))
                       (apply max (map :failed-rcpts (vals parsed-snapshots)))
                       0)
          max-fin-lag (if (seq (vals parsed-snapshots))
                        (apply max (map :fin-lag (vals parsed-snapshots)))
                        0)
          max-exec-lag (if (seq (vals parsed-snapshots))
                         (apply max (map :exec-lag (vals parsed-snapshots)))
                         0)
          max-allowed-lag (long (or (:max-finalization-lag opts) 10))
          max-allowed-exec-lag (long (or (:max-execution-lag opts) 2))
          total-dropped (reduce + 0 (map :conn-drop (vals parsed-snapshots)))
          total-stale (reduce + 0 (map :conn-stale (vals parsed-snapshots)))
          finality-healthy? (and (<= fin-epoch-skew 2)
                                 (<= max-fin-lag max-allowed-lag)
                                 (<= max-exec-lag max-allowed-exec-lag))

          ;; Wire protocol version convergence check (rolling upgrade window <= 1)
          wire-versions (vec (keep (fn [[_ snap]]
                                     (or (get-in snap [:connz :protocol_version])
                                         (get-in snap [:connz "protocol_version"])))
                                   parsed-snapshots))
          has-connz? (boolean (some (fn [[_ snap]] (some? (:connz snap))) parsed-snapshots))
          require-wire-ver? (or has-connz? (true? (:require-wire-version? opts)))

          [wire-version-status wire-version-converged?]
          (if require-wire-ver?
            (if (< (count wire-versions) (count parsed-snapshots))
              [:unknown false]
              (let [all-compatible? (every? true?
                                            (for [v1 wire-versions
                                                  v2 wire-versions]
                                              (rolling-upgrade-compatible? v1 v2)))]
                (if all-compatible?
                  [:converged true]
                  [:diverged false])))
            [:unknown true])

          ;; Treasury SLA evaluation across validator snapshots
          min-vals (long (or (:min-validators opts) (min 3 (count parsed-snapshots))))
          treasury-sla (treasury/evaluate-treasury-sla parsed-snapshots (assoc (or opts {}) :min-validators min-vals))

          soak-summary {:max_failed_receipts max-failed
                        :total_conn_dropped total-dropped
                        :total_conn_stale total-stale
                        :max_finalization_lag max-fin-lag
                        :max_execution_lag max-exec-lag
                        :finality_healthy? finality-healthy?}

          converged? (and window-burns-converged?
                          burn-digest-converged?
                          finality-healthy?
                          (zero? max-failed)
                          accountz-converged?
                          wire-version-converged?
                          (:sla-healthy? treasury-sla))]
      {:common-finalized-epoch common-fin-epoch
       :finalized-epoch-skew fin-epoch-skew
       :epoch-mismatches epoch-mismatches
       :window-burns-converged? window-burns-converged?
       :minted-values minted-values
       :minted-skew minted-skew
       :burn-digest-converged? burn-digest-converged?
       :accountz-converged? accountz-converged?
       :wire-version-status wire-version-status
       :wire-version-converged? wire-version-converged?
       :treasury-sla treasury-sla
       :soak-summary soak-summary
       :converged? converged?})))

;; ---------------------------------------------------------------------------
;; Embedded HTTP Server (/healthz & /statusz)
;; ---------------------------------------------------------------------------

(defn query-node-state
  "Queries the active shell node for its current internal state with timeout.
   Reads :state-atom directly in O(1) if present, falling back to channel query."
  ([shell-node]
   (query-node-state shell-node 5000))
  ([shell-node timeout-or-opt & more]
   (when shell-node
     (let [timeout-ms (if (number? timeout-or-opt)
                        (long timeout-or-opt)
                        (long (or (:timeout-ms (apply hash-map timeout-or-opt more)) 5000)))]
       (if-let [st-atom (or (:state-atom shell-node)
                            (get-in shell-node [:shell-node :state-atom]))]
         (when (instance? clojure.lang.IDeref st-atom)
           @st-atom)
         (when-let [sh (if (:shell-node shell-node) (:shell-node shell-node) shell-node)]
           (when-let [ev-in (:events-in sh)]
             (let [reply-ch (async/promise-chan)]
               (async/put! ev-in {:type :query-state :reply-chan reply-ch})
               (let [[val _] (async/alts!! [reply-ch (async/timeout timeout-ms)])]
                 val)))))))))

(declare build-validator-chain-state-snapshot)

(defn make-http-handler
  "Creates an HttpHandler for healthz, statusz, connz, burnsz, and accountz endpoints."
  [ctx total-peers fallback-state]
  (let [{:keys [shell-node peer-conns agent-conns transport in-mem-bus identity]} ctx]
    (reify HttpHandler
      (handle [_ exchange]
        (let [path (.getPath (.getRequestURI ^HttpExchange exchange))
              [status body] (cond
                              (= path "/healthz")
                              [200 "ok\n"]

                              (= path "/statusz")
                              (let [st (or (query-node-state shell-node 500) fallback-state)
                                    connected (if (= transport :in-memory)
                                                (max 0 (dec (count (:in-memory-bus @in-mem-bus))))
                                                (count (filter (fn [[_ c]] (some? (conn-channel-id c))) (when peer-conns @peer-conns))))
                                    conn-diag (mesh-conn-diagnostics-summary (when peer-conns @peer-conns)
                                                                             (when agent-conns @agent-conns))
                                    jvm-mem (sample-jvm-memory-telemetry)
                                    base-str (str/trim-newline (render-statusz st connected total-peers conn-diag))]
                                [200 (str base-str
                                          " jvm_heap_used=" (:heap-used-bytes jvm-mem)
                                          " jvm_direct_buf_bytes=" (:direct-buffer-bytes jvm-mem)
                                          " jvm_direct_buf_count=" (:direct-buffer-count jvm-mem)
                                          "\n")])

                              (= path "/connz")
                              (let [conn-diag (mesh-conn-diagnostics-summary (when peer-conns @peer-conns)
                                                                             (when agent-conns @agent-conns))]
                                [200 (str (pr-str conn-diag) "\n")])

                              (= path "/burnsz")
                              (let [st (or (query-node-state shell-node 500) fallback-state)]
                                [200 (str (pr-str (sm/extract-burn-window st)) "\n")])

                              (= path "/accountz")
                              (let [st (or (query-node-state shell-node 500) fallback-state)
                                    query (.getQuery (.getRequestURI ^HttpExchange exchange))
                                    pubkey (when query
                                             (second (re-find #"(?:^|&)pubkey=([^&]+)" query)))
                                    nonce (when query
                                            (second (re-find #"(?:^|&)nonce=([^&]+)" query)))
                                    include-escrows? (and query (str/includes? query "include-escrows=true"))
                                    snap (when (and pubkey nonce identity (map? st))
                                           (try
                                             (build-validator-chain-state-snapshot st identity pubkey nonce)
                                             (catch Exception _ nil)))
                                    resp (cond
                                           pubkey
                                           (cond-> {:pubkey pubkey
                                                    :account (when-let [a (get (:ledger st) pubkey)] (into {} a))
                                                    :spendable (sm/spendable-balance st pubkey)
                                                    :finalized-epoch (long (or (:last-executed-finalized-epoch st) 0))}
                                             snap (assoc :snapshot snap))

                                           include-escrows?
                                           {:accounts (into {} (map (fn [[k v]] [k (into {} v)]) (:ledger st)))
                                            :escrows (into {} (map (fn [[k v]] [k (into {} v)]) (:escrows st)))
                                            :failed-receipts-count (long (or (:failed-receipts-count st) 0))
                                            :pending-receipts-count (long (count (or (:pending-receipts st) [])))
                                            :epoch (long (or (:epoch st) 0))
                                            :finalized-epoch (long (or (:last-executed-finalized-epoch st) 0))}

                                           :else
                                           {:accounts (into {} (map (fn [[k v]] [k (into {} v)]) (:ledger st)))
                                            :finalized-epoch (long (or (:last-executed-finalized-epoch st) 0))})]
                                [200 (str (pr-str resp) "\n")])

                              :else
                              [404 "not found\n"])
              resp-bytes (.getBytes ^String body StandardCharsets/UTF_8)]
          (.getResponseHeaders ^HttpExchange exchange)
          (.set (.getResponseHeaders ^HttpExchange exchange) "Content-Type" "text/plain; charset=utf-8")
          (.sendResponseHeaders ^HttpExchange exchange status (alength resp-bytes))
          (with-open [os (.getResponseBody ^HttpExchange exchange)]
            (.write os resp-bytes)))))))

(defn- start-http-server!
  "Starts embedded HTTP server if enabled."
  [http-cfg ctx total-peers fallback-state]
  (when (get http-cfg :enabled? true)
    (let [port (int (get http-cfg :port 8080))
          host (str (get http-cfg :host "127.0.0.1"))
          server (HttpServer/create (InetSocketAddress. ^String host port) 0)
          handler (make-http-handler ctx total-peers fallback-state)]
      (.createContext server "/healthz" handler)
      (.createContext server "/statusz" handler)
      (.createContext server "/connz" handler)
      (.createContext server "/burnsz" handler)
      (.createContext server "/accountz" handler)
      (.setExecutor server (Executors/newVirtualThreadPerTaskExecutor))
      (.start server)
      server)))

;; ---------------------------------------------------------------------------
;; Mesh Transports & Lifecycle
;; ---------------------------------------------------------------------------

(declare init-datachannel-peer!)
(declare build-validator-chain-state-snapshot)

(defn create-peer-datachannel-node
  "Constructs a DataChannel node map using persistent DTLS cert-data and deterministic ICE credentials,
   avoiding runtime throwaway certificate generation."
  ([local-port setup cert-data local-ice local-fp]
   (create-peer-datachannel-node local-port setup cert-data local-ice local-fp nil))
  ([local-port setup cert-data local-ice local-fp turn-config]
   (let [opts (cond-> {:port local-port :setup setup}
                turn-config (assoc :turn-config turn-config)
                (and turn-config (some? (:use-turn-relay? turn-config)))
                (assoc :use-turn-relay? (boolean (:use-turn-relay? turn-config)))
                (and turn-config (nil? (:use-turn-relay? turn-config)) (true? (:force-relay? turn-config)))
                (assoc :use-turn-relay? true))
         local-sdp-params {:port local-port
                           :ice-ufrag (:ufrag local-ice)
                           :ice-pwd (:pwd local-ice)
                           :fingerprint local-fp
                           :setup setup}
         dc-root-atom (atom {:running false
                             :state-atom nil
                             :channel nil
                             :selector nil
                             :loop-future nil
                             :remote-addr nil
                             :callbacks nil})]
     {:opts opts
      :cert-data cert-data
      :ice-creds local-ice
      :local-sdp-params local-sdp-params
      :running (server-shared/make-atom-cursor dc-root-atom [:running])
      :state-atom (server-shared/make-atom-cursor dc-root-atom [:state-atom])
      :channel (server-shared/make-atom-cursor dc-root-atom [:channel])
      :selector (server-shared/make-atom-cursor dc-root-atom [:selector])
      :loop-future (server-shared/make-atom-cursor dc-root-atom [:loop-future])
      :remote-addr (server-shared/make-atom-cursor dc-root-atom [:remote-addr])
      :shared-channel? false
      :callbacks (server-shared/make-atom-cursor dc-root-atom [:callbacks])})))

(defn send-peer-keepalives!
  "Sends a keepalive frame to each connected peer DataChannel."
  [peer-conns]
  (mesh-shared/send-peer-keepalives!
   peer-conns
   {:apply-event! apply-mesh-conn-event!
    :on-send-error! (fn [_peer-hex e] (log-mesh-error "Failed to send keepalive" e))}))

(declare init-datachannel-peer!)

(defn check-and-reconnect-peers!
  "Checks peer datachannel health and attempts reconnect if closed, stalled during handshake, or quiet past timeout-ms.
   Respects dynamic membership changes in [:state-atom :peers-map], shutting down connections to removed peers."
  ([ctx]
   (check-and-reconnect-peers! ctx 20000 (System/currentTimeMillis)))
  ([ctx timeout-ms]
   (check-and-reconnect-peers! ctx timeout-ms (System/currentTimeMillis)))
  ([ctx timeout-ms now-ms]
   (let [active-peers-map (when-let [sa (get-in ctx [:shell-node :state-atom])]
                            (:peers-map @sa))]
     (mesh-shared/check-and-reconnect-peers!
      ctx active-peers-map timeout-ms now-ms
      {:apply-event! apply-mesh-conn-event!
       :init-peer! init-datachannel-peer!
       :on-reconnect-error! (fn [pid e] (log-mesh-error (str "Peer reconnect error for " pid) e))}))))

(defn- start-ticker!
  "Starts the periodic virtual-thread timer pushing :tick events, sending peer keepalives, and auto-reconnecting."
  [ctx tick-interval-ms]
  (let [{:keys [shell-node transport]} ctx
        timeout-ms (max 20000 (* 2 (long tick-interval-ms)))
        executor (Executors/newSingleThreadScheduledExecutor)
        initial-delay (let [t (long tick-interval-ms)
                            rem-ms (mod (System/currentTimeMillis) t)]
                        (if (zero? rem-ms) t (- t rem-ms)))]
    (.scheduleAtFixedRate executor
                          (fn []
                            (try
                              (async/put! (:events-in shell-node)
                                          {:type :tick :now-ms (System/currentTimeMillis) :rng (java.util.Random.)})
                              (when (= transport :datachannel)
                                (send-peer-keepalives! (:peer-conns ctx))
                                (check-and-reconnect-peers! ctx timeout-ms))
                              (when-let [ac (:agent-conns ctx)]
                                (reap-idle-anon-agent-conns! ac 10000))
                              (catch Exception e
                                (log-mesh-error "Ticker loop error" e))))
                          initial-delay
                          tick-interval-ms
                          TimeUnit/MILLISECONDS)
    executor))

(def ^:private extract-gossip-msg-id "Alias for `core-mesh/extract-gossip-msg-id`." core-mesh/extract-gossip-msg-id)
(def ensure-fressian-wire-bytes "Alias for `core-mesh/ensure-fressian-wire-bytes`." core-mesh/ensure-fressian-wire-bytes)

(defn set-active-subnet-policies!
  "Sets the active server-side `:subnet-policies` map enforced by JVM mesh DC ingress,
   gossip fanout, and replay (`lumen-0176`, BIP B Flip #3 parity with Node `full_node_main.cljs`)."
  [policies]
  (swap! jvm-mesh-runtime-atom assoc :active-subnet-policies (if (map? policies) policies {})))

(defn forward-gossip-to-agents!
  "Forwards a frozen gossip network event to all connected agent DataChannels, optionally excluding a sender.
   Deduplicates messages per agent connection using :sent-msg-ids, enforces Fressian wire encoding and
   BIP B Flip #3 confidentiality policies (`jvm-mesh-runtime-atom`), and drops malformed bytes loudly."
  [agent-conns frozen-evt exclude-sender]
  (mesh-shared/forward-gossip-to-agents!
   agent-conns frozen-evt exclude-sender
   {:apply-event! apply-mesh-conn-event!
    :require-established? false
    :subnet-policies (:active-subnet-policies @jvm-mesh-runtime-atom)}))

(defn- record-bounded-sent-msg-id!
  "Records `mid` on `agent-conns`/`pk`, enforcing the 1024-entry FIFO cap for both
   canonical reducer-managed connections and legacy IAtom `:sent-msg-ids` callers (Wave 21A)."
  [agent-conns pk conn mid]
  (when mid
    (if (instance? clojure.lang.IAtom (:sent-msg-ids conn))
      (swap! (:sent-msg-ids conn)
             (fn [curr]
               (let [curr-set (set curr)
                     curr-order (or (::sent-order (meta curr)) (vec curr-set))]
                 (if (contains? curr-set mid)
                   curr
                   (let [overflow? (>= (count curr-set) 1024)
                         evicted (when overflow? (first curr-order))
                         next-set (cond-> curr-set
                                    evicted (disj evicted)
                                    true (conj mid))
                         next-order (cond-> (if overflow? (subvec curr-order 1) curr-order)
                                      true (conj mid))]
                     (with-meta next-set {::sent-order next-order}))))))
      (apply-mesh-conn-event! agent-conns pk {:type :record-sent-msg :msg-id mid}))))

(defn forward-relay-agent-effect!
  "Forwards an admitted relay `:forward-to-agents` effect (broadcasts incl. zero-burn
   chat subnets and unicast DMs) to authenticated connected WebRTC agent DataChannels."
  [agent-conns eff]
  (when agent-conns
    (let [plan (core-mesh/plan-relay-agent-forward @agent-conns eff {:skip-bridge? true})
          wire-bytes (:wire-bytes plan)
          msg-id (:msg-id plan)
          env-id (:envelope-id plan)]
      (when (and wire-bytes (seq (:targets plan)))
        (doseq [pk (:targets plan)]
          (when-let [conn (get @agent-conns pk)]
            (if-let [on-msg (:on-message conn)]
              (try
                (on-msg wire-bytes)
                (record-bounded-sent-msg-id! agent-conns pk conn msg-id)
                (when (and env-id (not= env-id msg-id))
                  (record-bounded-sent-msg-id! agent-conns pk conn env-id))
                (catch Exception e
                  (apply-mesh-conn-event! agent-conns pk
                                          {:type :send-failed :error (or (.getMessage e) "send-failed")})
                  nil))
              (when-let [node (:node conn)]
                (when-let [cid (or (conn-channel-id conn) 0)]
                  (try
                    (api/send! node wire-bytes cid)
                    (record-bounded-sent-msg-id! agent-conns pk conn msg-id)
                    (when (and env-id (not= env-id msg-id))
                      (record-bounded-sent-msg-id! agent-conns pk conn env-id))
                    (catch Exception e
                      (apply-mesh-conn-event! agent-conns pk
                                              {:type :send-failed :error (or (.getMessage e) "send-failed")})
                      nil)))))))))))

(defn- start-net-out-loop!
  "Consumes net-out commands, transforms them to peer events, and delivers to targets."
  [ctx]
  (let [{:keys [shell-node identity transport peer-conns in-mem-bus agent-conns]} ctx]
    (async/go-loop []
      (when-let [cmd (async/<! (:net-out shell-node))]
        (try
          (let [targets (extract-command-target-hexes cmd)
                sender-hex (:pubkey-hex identity)
                evt (command->network-event cmd sender-hex)
                frozen (fressian/encode-wire evt)]
            (doseq [target targets]
              (if (= transport :in-memory)
                (when-let [peer-entry (get-in @in-mem-bus [:in-memory-bus target])]
                  (let [thawed (assoc (fressian/decode-wire frozen)
                                      :sender sender-hex
                                      :sender-pubkey-bytes (get-in identity [:keypair :public])
                                      :rng (java.util.Random.))]
                    (async/put! (:network-in peer-entry) thawed)))
                (when-let [conn (or (get @peer-conns target)
                                    (when agent-conns (get @agent-conns target)))]
                  (when-let [cid (conn-channel-id conn)]
                    (try
                      (when-let [node (:node conn)]
                        (api/send! node frozen cid))
                      (catch Exception e
                        (let [target-conns (if (get @peer-conns target) peer-conns agent-conns)]
                          (when target-conns
                            (apply-mesh-conn-event! target-conns target
                                                    {:type :send-failed :peer target :error (or (.getMessage e) "send-failed")})))
                        nil))))))
            (when (and (or (= (:type cmd) :send-gossip)
                           (= (:type evt) :receive-gossip))
                       agent-conns)
              (forward-gossip-to-agents! agent-conns frozen nil)))
          (catch Exception e
            (log-mesh-error "Net-out loop error" e)))
        (recur)))))

(defn- init-datachannel-peer!
  "Establishes a single peer DataChannel connection using single-authority lifecycle state machine."
  [ctx pid peer-cfg]
  (let [{:keys [shell-node]} ctx]
    (mesh-shared/init-datachannel-peer!
     ctx pid peer-cfg
     {:apply-event! apply-mesh-conn-event!
      :create-peer-node! create-peer-datachannel-node
      :get-state-map (fn []
                       (or (when-let [sa (:state-atom shell-node)] @sa)
                           (when shell-node (query-node-state shell-node 500))))
      :on-dial-invalid! (fn [reason p detail]
                          (case reason
                            :invalid-peer-fingerprint
                            (log-mesh-error (format "Invalid peer fingerprint for %s" p)
                                            (ex-info "Invalid peer fingerprint" {:peer p :fingerprint detail}))
                            :missing-ice-credentials
                            (log-mesh-error (format "Missing ICE credentials for peer %s" p)
                                            (ex-info "Missing ICE credentials" (assoc detail :peer p)))
                            nil))
      :on-init-error! (fn [reason p e]
                        (if (= reason :peer-mesh-chunk-send-failed)
                          (log-mesh-error "Failed to send peer artifact-blob-chunk-res" e)
                          (log-mesh-error (format "Failed to connect to peer %s" p) e)))
      :on-ledger-sync-response! (fn [ls-atom msg]
                                  (let [cur-gen (:generation @ls-atom)]
                                    (swap! ls-atom
                                           (fn [ls]
                                             (first (core-mesh/transition-ledger-sync
                                                     ls {:type :response
                                                         :generation cur-gen
                                                         :response msg}))))))
      :handle-chunk-req! (fn [node ch-id msg]
                           (let [res-map (if-let [sdir (or (:state-dir shell-node)
                                                           (get-in shell-node [:config :state-dir]))]
                                           (serve-disk-blob-chunk-req sdir msg)
                                           (deploy/serve-mesh-blob-chunk nil msg))]
                             (try
                               (api/send! node (fressian/encode-wire res-map) ch-id)
                               (catch Exception e
                                 (log-mesh-error "Failed to send peer artifact-blob-chunk-res" e)))))
      :on-chunk-res! (fn [msg]
                       (when-let [req-id (:req-id msg)]
                         (when-let [^LinkedBlockingQueue q (get-in @jvm-mesh-runtime-atom [:peer-mesh-chunk-handlers req-id])]
                           (.offer q msg))))
      :dispatch-peer-event! (fn [peer-hex msg]
                              (async/put! (:network-in shell-node)
                                          (assoc msg
                                                 :sender peer-hex
                                                 :sender-pubkey-bytes (basalt/hex->bytes peer-hex)
                                                 :now-ms (System/currentTimeMillis)
                                                 :rng (java.util.Random.))))
      :forward-gossip! forward-gossip-to-agents!})))

(defn- replay-cached-gossip-to-agent!
  "Replays all cached epoch gossip messages to a newly connected or identified agent DataChannel,
   deduplicating per agent connection via :sent-msg-ids."
  [shell-node agent-conns conn-key]
  (mesh-shared/replay-cached-gossip-to-agent!
   (query-node-state shell-node 200) agent-conns conn-key
   {:apply-event! apply-mesh-conn-event!
    :subnet-policies (:active-subnet-policies @jvm-mesh-runtime-atom)}))

(def build-validator-chain-state-snapshot "Alias for `core-mesh/build-validator-chain-state-snapshot`." core-mesh/build-validator-chain-state-snapshot)

(defn query-peer-validators-chain-state!
  "Queries connected validator peers over the persistent in-band `peer-conns` mesh
   for signed chain-state snapshots of `target-pubkey` with `nonce` (`P-NET-1`).
   Returns vector of signed snapshots collected within `timeout-ms` (default 800ms)."
  ([vnode target-pubkey nonce]
   (query-peer-validators-chain-state! vnode target-pubkey nonce 800))
  ([vnode target-pubkey nonce timeout-ms]
   (let [pconns-atom (:peer-conns vnode)
         w-atom (:peer-snapshot-waiters vnode)
         open-conns (when (instance? clojure.lang.IDeref pconns-atom)
                      (->> (vals @pconns-atom)
                           (filter (fn [c] (and (= :open (:phase c)) (:node c))))
                           vec))]
     (if-not (and target-pubkey (instance? clojure.lang.IAtom w-atom) (seq open-conns))
       []
       (let [n-str (str (or nonce ""))
             k [target-pubkey n-str]
             snaps-atom (server-shared/make-atom-cursor w-atom [k :snapshots])
             done-prom (promise)
             target-cnt (count open-conns)
             payload (fressian/encode-wire {:type :peer-chain-state-query
                                            :target-pubkey target-pubkey
                                            :nonce n-str})]
         (swap! w-atom assoc k {:snapshots []
                                :snapshots-atom snaps-atom
                                :done-promise done-prom
                                :target-count target-cnt})
         (try
           (doseq [c open-conns]
             (try
               (api/send! (:node c) payload (or (conn-channel-id c) 0))
               (catch Exception _ nil)))
           (deref done-prom (long (or timeout-ms 800)) false)
           (or @snaps-atom [])
           (finally
             (swap! w-atom dissoc k))))))))

(defn make-agent-connection-handler
  "Returns a connection handler function for an incoming agent node.
   Works identically for UDP and TCP agent connections using single-authority lifecycle state."
  ([shell-node agent-conns]
   (make-agent-connection-handler shell-node agent-conns nil nil))
  ([shell-node agent-conns peer-ice-pwds]
   (make-agent-connection-handler shell-node agent-conns peer-ice-pwds nil))
  ([shell-node agent-conns peer-ice-pwds validator-identity]
   (fn [agent-node]
     (when (and (map? agent-node)
                (instance? clojure.lang.IAtom (:loop-future agent-node))
                (nil? @(:loop-future agent-node))
                (instance? clojure.lang.IAtom (:selector agent-node)))
       (reset! (:selector agent-node) nil))
     (let [active-agent-cnt (if agent-conns
                              (core-mesh/live-agent-conns-count @agent-conns)
                              0)]
       (if (>= active-agent-cnt state-root/default-max-agent-conns)
         (do
           (log-mesh-error (str "Agent conn cap exceeded (" active-agent-cnt "/" state-root/default-max-agent-conns "), closing incoming node") nil)
           (try (api/close! agent-node) (catch Exception _ nil)))
         (let [init-gen (inc (long (reduce max 0 (map #(long (or (:generation %) 0)) (vals (or (when agent-conns (deref agent-conns)) {}))))))
               agent-meta-atom (atom {:conn-key [:anon (System/identityHashCode agent-node)]
                                      :node-gen init-gen})
               conn-key (server-shared/make-atom-cursor agent-meta-atom [:conn-key])
               node-gen (server-shared/make-atom-cursor agent-meta-atom [:node-gen])]
           (try (api/set-max-message-size! agent-node) (catch Exception _ nil))
           (when agent-conns
             (apply-mesh-conn-event! agent-conns @conn-key
                                     {:type :accept-started :generation @node-gen :node agent-node :channel-id 0}))
           (api/set-callbacks!
            agent-node
            {:on-open (fn [evt]
                        (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
                              has-cid? (or (contains? evt :channel-id)
                                           (contains? evt :stream-id)
                                           (some? (get-in evt [:channel :id])))
                              updated (when agent-conns
                                        (apply-mesh-conn-event! agent-conns @conn-key
                                                                {:type :on-open :generation @node-gen :node agent-node :channel-id cid}))]
                          (when (and has-cid? (or (nil? agent-conns) (= agent-node (:node updated))))
                            (when-not (anon-conn-key? @conn-key)
                              (replay-cached-gossip-to-agent! shell-node agent-conns @conn-key)))))
             :on-data-channel (fn [evt]
                                (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
                                      updated (when agent-conns
                                                (apply-mesh-conn-event! agent-conns @conn-key
                                                                        {:type :on-data-channel :generation @node-gen :node agent-node :channel-id cid}))]
                                  (when (or (nil? agent-conns) (= agent-node (:node updated)))
                                    (when-not (anon-conn-key? @conn-key)
                                      (replay-cached-gossip-to-agent! shell-node agent-conns @conn-key)))))
             :on-message
             (fn [evt]
               (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
                     active? (or (nil? agent-conns)
                                 (= agent-node (:node (get @agent-conns @conn-key))))]
                 (if-not active?
                   (when agent-conns
                     (apply-mesh-conn-event! agent-conns @conn-key
                                             {:type :on-message :generation @node-gen :node agent-node :channel-id cid}))
                   (let [sn-cfg (:config shell-node)
                         unwrap-opts (cond-> {:envelope-v2-read? (if (contains? sn-cfg :envelope-v2-read?)
                                                                   (boolean (:envelope-v2-read? sn-cfg))
                                                                   true)}
                                       (:network-uri sn-cfg) (assoc :net-uri (:network-uri sn-cfg)))
                         unwrapped (unwrap-authenticated-agent-event (:payload evt) unwrap-opts)]
                     (if-not unwrapped
                       (when agent-conns
                         (apply-mesh-conn-event! agent-conns @conn-key
                                                 {:type :invalid-frame :generation @node-gen :node agent-node :error "invalid-agent-envelope"}))
                       (do
                         (when (and (= :register-home-set (:type unwrapped))
                                    (:ice-ufrag unwrapped)
                                    (:ice-pwd unwrapped))
                           (let [ufrag (:ice-ufrag unwrapped)
                                 pwd (:ice-pwd unwrapped)
                                 sender (:sender unwrapped)
                                 node-ufrag (when-let [sa (:state-atom agent-node)] (:remote-ice-ufrag @sa))
                                 can-set? (and (or (nil? node-ufrag) (= node-ufrag ufrag))
                                               (or (nil? peer-ice-pwds)
                                                   (not (instance? clojure.lang.Atom peer-ice-pwds))
                                                   (let [curr-pwds @peer-ice-pwds
                                                         owner (get curr-pwds [:owner ufrag])]
                                                     (or (nil? owner) (= owner sender)))))]
                             (when can-set?
                               (when (instance? clojure.lang.Atom peer-ice-pwds)
                                 (let [evict-diag (volatile! nil)]
                                   (swap! peer-ice-pwds
                                          (fn [m]
                                            (let [[pwds' effs]
                                                  (core-infra/put-bounded-peer-ice-pwd m ufrag pwd sender 512)]
                                              (vreset! evict-diag effs)
                                              pwds')))
                                   (doseq [d @evict-diag]
                                     (log-mesh-error (str "peer-ice-pwds evicted: " (pr-str d)) nil))))
                               (try
                                 (api/set-remote-ice-credentials! agent-node ufrag pwd)
                                 (catch Exception _
                                   (when-let [st-atom (:state-atom agent-node)]
                                     (swap! st-atom assoc
                                            :remote-ice-ufrag ufrag
                                            :remote-ice-pwd pwd)))))))
                         (let [sender (:sender unwrapped)
                               query-only? (= (:type unwrapped) :query-chain-state)
                               chunk-req? (= (:type unwrapped) :artifact-blob-chunk-req)
                               ephemeral-rpc? (or query-only? chunk-req?)]
                           (when (and sender (not ephemeral-rpc?) (anon-conn-key? @conn-key) (not= sender @conn-key))
                             (let [old-key @conn-key]
                               (if agent-conns
                                 (let [rebound (apply-agent-sender-rebind! agent-conns old-key sender cid (System/currentTimeMillis))]
                                   (when (= agent-node (:node rebound))
                                     (reset! conn-key sender)
                                     (reset! node-gen (long (or (:generation rebound) @node-gen)))
                                     (replay-cached-gossip-to-agent! shell-node agent-conns sender)))
                                 (reset! conn-key sender))))
                           (let [evt-type (:type unwrapped)
                                 updated (when (and agent-conns
                                                    (core-mesh/should-touch-agent-conn-on-message? @conn-key evt-type))
                                           (apply-mesh-conn-event! agent-conns @conn-key
                                                                   {:type :on-message :generation @node-gen :node agent-node :channel-id cid}))
                                 live-conn (or updated (when agent-conns (get @agent-conns @conn-key)))]
                             (if-not (core-mesh/should-serve-agent-rpc? (boolean agent-conns) @conn-key evt-type live-conn agent-node)
                               (do
                                 (record-ignored-stale-rpc! agent-conns @conn-key evt-type @node-gen)
                                 (log-mesh-error (str "Ignored stale agent RPC (" evt-type ") on conn " @conn-key) nil))
                               (cond
                                 chunk-req?
                                 (let [req-cid (str (:cid unwrapped))
                                       st (or (when-let [sa (:state-atom shell-node)] @sa)
                                              (when shell-node (query-node-state shell-node 500)))
                                       blob-bs (get-in st [:data :blob-store :entries req-cid :bytes])
                                       res-map (if (fressian/bytes? blob-bs)
                                                 (deploy/serve-mesh-blob-chunk blob-bs unwrapped)
                                                 (if-let [sdir (or (:state-dir shell-node)
                                                                   (get-in shell-node [:config :state-dir]))]
                                                   (serve-disk-blob-chunk-req sdir unwrapped)
                                                   (deploy/serve-mesh-blob-chunk nil unwrapped)))]
                                   (try
                                     (api/send! agent-node (fressian/encode-wire res-map) cid)
                                     (catch Exception e
                                       (log-mesh-error "Failed to send artifact-blob-chunk-res to agent" e))))

                                 query-only?
                                 (let [st (or (when-let [sa (:state-atom shell-node)] @sa)
                                              (when shell-node (query-node-state shell-node 500)))
                                       v-id (or validator-identity (:identity shell-node))
                                       snapshot (when (and (map? st) (seq st))
                                                  (build-validator-chain-state-snapshot st v-id (:pubkey unwrapped) (:nonce unwrapped)))]
                                   (when (and (map? snapshot) (string? (:signature snapshot)) (not (str/blank? (:signature snapshot))))
                                     (try
                                       (api/send! agent-node (fressian/encode-wire snapshot) cid)
                                       (catch Exception e
                                         (log-mesh-error "Failed to send chain-state-snapshot to agent" e))))
                                   (when (anon-conn-key? @conn-key)
                                     (when agent-conns
                                       (apply-mesh-conn-event! agent-conns @conn-key
                                                               {:type :on-close :generation @node-gen :node agent-node}))
                                     (try (api/close! agent-node) (catch Exception _ nil))))

                                 :else
                                 (let [conf-ok? (if (= (:type unwrapped) :receive-gossip)
                                                  (let [cr (relay/check-gossip-wire-confidentiality
                                                            (:active-subnet-policies @jvm-mesh-runtime-atom)
                                                            (:payload evt))]
                                                    (when-not (:ok? cr)
                                                      (log-mesh-error
                                                       (str "Rejected DC gossip by confidentiality policy: "
                                                            (name (or (:error cr) :cleartext-rejected-on-encrypted-subnet)))
                                                       nil))
                                                    (boolean (:ok? cr)))
                                                  true)]
                                   (when conf-ok?
                                     (async/put! (:network-in shell-node) unwrapped)
                                     (when (and (= (:type unwrapped) :receive-gossip) agent-conns)
                                       (forward-gossip-to-agents! agent-conns (:payload evt) (:sender unwrapped))))
                                   (when (and (not= (:type unwrapped) :receive-gossip)
                                              (:recipient unwrapped)
                                              agent-conns)
                                     (let [recip (:recipient unwrapped)
                                           dm-bytes (core-mesh/ensure-fressian-wire-bytes (:payload evt))
                                           dm-id (when dm-bytes (core-mesh/extract-gossip-msg-id dm-bytes))]
                                       (when dm-bytes
                                         (when-let [conn (get @agent-conns recip)]
                                           (when (and (not (anon-conn-key? recip))
                                                      (not (and dm-id (contains? (core-mesh/conn-sent-msg-ids conn) dm-id))))
                                             (when-let [node (:node conn)]
                                               (let [cid (or (conn-channel-id conn) 0)]
                                                 (try
                                                   (api/send! node dm-bytes cid)
                                                   (when dm-id
                                                     (apply-mesh-conn-event! agent-conns recip {:type :record-sent-msg :msg-id dm-id}))
                                                   (catch Exception e
                                                     (apply-mesh-conn-event! agent-conns recip {:type :send-failed :error (or (.getMessage e) "send-failed")})
                                                     nil))))))
                                         (doseq [[bkey bconn] @agent-conns
                                                 :when (and (core-mesh/bridge-agent-conn-key? bkey)
                                                            (some? (:on-message bconn)))]
                                           (try ((:on-message bconn) dm-bytes) (catch Exception _ nil)))))))))))))))))
             :on-close (fn [_]
                         (when agent-conns
                           (apply-mesh-conn-event! agent-conns @conn-key
                                                   {:type :on-close :generation @node-gen :node agent-node})))})))))))

(defn- init-agent-listener!
  "Starts agent ingress listener when enabled.
   Sanitizes incoming agent messages using unwrap-authenticated-agent-event."
  [config identity shell-node transport agent-conns peer-ice-pwds]
  (when (and (= transport :datachannel)
             (get-in config [:cluster :listen-agents?] false))
    (let [port (int (get-in config [:cluster :agent-port] 5010))
          listen-opts {:port port
                       :cert-data (:cert-data identity)
                       :ice-creds (:ice-creds identity)
                       :peer-ice-pwds peer-ice-pwds}]
      (api/listen! listen-opts
                   {:on-connection (make-agent-connection-handler shell-node agent-conns peer-ice-pwds identity)}))))

(defn- init-agent-tcp-listener!
  "Starts TCP agent ingress listener when enabled (RFC 4571 framing)."
  [config identity shell-node transport agent-conns peer-ice-pwds]
  (when (and (= transport :datachannel)
             (get-in config [:cluster :listen-agents?] false))
    (let [port (int (or (get-in config [:cluster :agent-tcp-port])
                        (get-in config [:cluster :agent-port])
                        5010))
          listen-opts {:port port
                       :cert-data (:cert-data identity)
                       :ice-creds (:ice-creds identity)
                       :peer-ice-pwds peer-ice-pwds}]
      (api/listen-tcp! listen-opts
                       {:on-connection (make-agent-connection-handler shell-node agent-conns peer-ice-pwds identity)}))))

;; ---------------------------------------------------------------------------
;; Transparent Go-Loop Shell Node (Inlined from bitecho.shell.core)
;; ---------------------------------------------------------------------------

(def is-network-command? "Alias for `core-mesh/is-network-command?`." core-mesh/is-network-command?)
(def allowed-network-events "Alias for `core-mesh/allowed-network-events`." core-mesh/allowed-network-events)
(def ^:private valid-network-event? "Alias for `core-mesh/valid-network-event?`." core-mesh/valid-network-event?)

(defn- dispatch-commands!
  "Routes generated commands to appropriate shell output channels."
  [commands app-out net-out events-in node-pubkey]
  (doseq [cmd commands]
    (cond
      (= (:type cmd) :app-event)
      (async/put! app-out (assoc cmd :node-pubkey node-pubkey))
      (or (= (:type cmd) :diagnose) (= (:effect cmd) :diagnose))
      nil
      (is-network-command? cmd) (async/put! net-out cmd)
      :else (async/put! events-in cmd))))

(defn- start-persistence-worker!
  "Spawns a dedicated thread draining persist-ch to immutable epoch-addressed snapshots
   via `bitecho.snapshot.core` (when `:node-id` and `:state-dir` are supplied) or
   `persistence/save-state-to-disk` for explicit single-file test paths."
  ([persist-ch snapshot-filename]
   (start-persistence-worker! persist-ch snapshot-filename nil))
  ([persist-ch snapshot-filename {:keys [node-id state-dir keep-epochs min-keep]}]
   (let [init-writer (snap/init-writer-state {:node-id (or node-id "node")
                                              :keep-epochs keep-epochs
                                              :min-keep min-keep})]
     (async/thread
       (loop [writer-st init-writer]
         (when-let [state-to-save (async/<!! persist-ch)]
           (let [next-writer
                 (if (and node-id state-dir)
                   (let [ep (long (or (:last-executed-finalized-epoch state-to-save)
                                      (:epoch state-to-save)
                                      0))
                         [st1 effs1] (snap/transition-writer writer-st
                                                             {:type :request-write
                                                              :epoch ep
                                                              :payload state-to-save
                                                              :node-id node-id})]
                     (reduce
                      (fn [wst eff]
                        (if (= :write-snapshot (:effect eff))
                          (let [res (persistence/save-epoch-snapshot!
                                     state-dir node-id (:payload eff)
                                     {:epoch (:epoch eff)
                                      :keep-epochs (or keep-epochs snap/default-keep-epochs)
                                      :min-keep (or min-keep snap/default-min-keep)})
                                ev (if (:ok? res)
                                     {:type :write-succeeded
                                      :generation (:generation eff)
                                      :epoch (:epoch eff)
                                      :filename (:filename res)}
                                     {:type :write-failed
                                      :generation (:generation eff)
                                      :epoch (:epoch eff)
                                      :error (:error res)})
                                [st2 _] (snap/transition-writer wst ev)]
                            st2)
                          wst))
                      st1
                      effs1))
                   (do
                     (persistence/save-state-to-disk snapshot-filename state-to-save)
                     writer-st))]
             (recur next-writer))))))))

(defn start-node
  "Starts a transparent go-loop wrapping the state machine.
   Returns a map with channels :events-in, :network-in, :net-out, :app-out, :persist-ch, :stop-ch, and :state-atom.
   Snapshots state to disk automatically via dedicated async/thread sliding-buffer channel.
   Accepts an optional opts map:
     :persist?  — when false, disables persistence entirely (default true)
     :persist-every-event? — when true, persists on every event rather than throttling to :tick"
  ([initial-state]
   (start-node initial-state persistence/default-snapshot-filename))
  ([initial-state snapshot-filename]
   (start-node initial-state snapshot-filename {}))
  ([initial-state snapshot-filename opts]
   (let [persist? (get opts :persist? true)
         persist-every? (get opts :persist-every-event? false)
         state-atom (atom initial-state)
         events-in (async/chan 8192)
         network-in (async/chan 8192)
         net-out (async/chan 8192)
         app-out (async/chan 8192)
         persist-ch (when persist? (async/chan (async/sliding-buffer 1)))
         persist-done-ch (when persist? (start-persistence-worker! persist-ch snapshot-filename opts))
         stop-ch (async/chan)]
     (async/go-loop [state initial-state]
       (let [[val port] (async/alts! [events-in network-in stop-ch])]
         (cond
           (= port stop-ch) nil
           (nil? val) (recur state)
           (= port network-in)
           (if (valid-network-event? val)
             (let [res (try
                         (sm/handle-event state val)
                         (catch Throwable t
                           {:exception t}))]
               (if-let [t (:exception res)]
                 (let [new-state (-> state
                                     (update :event-errors-count (fnil inc 0))
                                     (assoc :last-event-error (or (.getMessage ^Throwable t) (str (class t)))))]
                   (reset! state-atom new-state)
                   (recur new-state))
                 (let [{new-state :state commands :commands} res]
                   (reset! state-atom new-state)
                   (dispatch-commands! commands app-out net-out events-in (:node-pubkey new-state))
                   (when (and persist? persist-every?)
                     (async/put! persist-ch new-state))
                   (recur new-state))))
             (let [new-state (update state :dropped-network-events-count (fnil inc 0))]
               (reset! state-atom new-state)
               (recur new-state)))

           (and (= port events-in) (= (:type val) :query-state))
           (do (async/put! (:reply-chan val) state) (recur state))

           (= port events-in)
           (let [res (try
                       (sm/handle-event state val)
                       (catch Throwable t
                         {:exception t}))]
             (if-let [t (:exception res)]
               (let [new-state (-> state
                                   (update :event-errors-count (fnil inc 0))
                                   (assoc :last-event-error (or (.getMessage ^Throwable t) (str (class t)))))]
                 (reset! state-atom new-state)
                 (recur new-state))
               (let [{new-state :state commands :commands} res]
                 (reset! state-atom new-state)
                 (dispatch-commands! commands app-out net-out events-in (:node-pubkey new-state))
                 (when (and persist? (or persist-every? (= (:type val) :tick)))
                   (async/put! persist-ch new-state))
                 (recur new-state)))))))
     {:events-in events-in
      :network-in network-in
      :net-out net-out
      :app-out app-out
      :persist-ch persist-ch
      :persist-done-ch persist-done-ch
      :stop-ch stop-ch
      :state-atom state-atom})))

(defn stop-node
  "Gracefully stops a running shell node."
  [node]
  (async/put! (:stop-ch node) true)
  (async/close! (:events-in node))
  (async/close! (:network-in node))
  (async/close! (:net-out node))
  (async/close! (:app-out node))
  (when-let [pch (:persist-ch node)]
    (when-let [st-atom (:state-atom node)]
      (async/put! pch @st-atom))
    (async/close! pch)
    (when-let [done-ch (:persist-done-ch node)]
      (async/alts!! [done-ch (async/timeout 2000)]))))

(defn stop-mesh-node!
  "Stops all running resources of a mesh node cleanly."
  [mesh-node]
  (when-let [srv (:http-server mesh-node)]
    (try (.stop ^HttpServer srv 0) (catch Exception _ nil)))
  (when-let [exec (:ticker-executor mesh-node)]
    (try (.shutdownNow ^java.util.concurrent.ExecutorService exec) (catch Exception _ nil)))
  (when-let [al (:agent-listener mesh-node)]
    (try (api/close! al) (catch Exception _ nil)))
  (when-let [atl (:agent-tcp-listener mesh-node)]
    (try (api/close! atl) (catch Exception _ nil)))
  (when-let [pcs (:peer-conns mesh-node)]
    (doseq [[peer-hex _] @pcs]
      (apply-mesh-conn-event! pcs peer-hex {:type :shutdown})))
  (when-let [acs (:agent-conns mesh-node)]
    (doseq [[k _] @acs]
      (apply-mesh-conn-event! acs k {:type :shutdown})))
  (when-let [psw (:peer-snapshot-waiters mesh-node)]
    (doseq [[_ p] @psw]
      (try (deliver p nil) (catch Exception _ nil)))
    (reset! psw {}))
  (when-let [pwds (:peer-ice-pwds mesh-node)]
    (reset! pwds {:order []}))
  (swap! jvm-mesh-runtime-atom assoc :peer-mesh-chunk-handlers {})
  (when (= (:transport mesh-node) :in-memory)
    (swap! jvm-mesh-runtime-atom update :in-memory-bus dissoc (get-in mesh-node [:identity :pubkey-hex])))
  (when-let [sh (:shell-node mesh-node)]
    (try (stop-node sh) (catch Exception _ nil)))
  true)

(defn start-mesh-node!
  "Starts a full Bitecho mesh node."
  ([config]
   (start-mesh-node! config {}))
  ([config opts]
   (let [merged-pols (merge-with merge (:subnet-policies config) (get-in config [:http :relay :subnet-policies]))
         _ (when (seq merged-pols)
             (set-active-subnet-policies! merged-pols))
         node-id (or (:node/id config) (:node-id config) :node-1)
         state-dir (or (:state-dir config) "data")
         identity (or (:identity opts) (identity/load-or-create-node-identity! state-dir node-id))
         transport (or (:transport opts) (:transport config) :datachannel)
         state-subdir (str (io/file state-dir "state"))
         legacy-snap-name (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")
         snapshot-file (str (io/file state-subdir legacy-snap-name))
         loaded-state (or (when-let [f (:snapshot-file opts)] (persistence/load-state-from-disk f))
                          (persistence/load-latest-epoch-snapshot state-subdir node-id legacy-snap-name))
         initial-state (if loaded-state
                         (rebind-restored-state loaded-state config identity)
                         (build-initial-node-state config identity))
         shell-node (start-node initial-state snapshot-file
                                {:persist? (get opts :persist? true)
                                 :node-id node-id
                                 :state-dir state-subdir
                                 :keep-epochs (or (:snapshot-keep-epochs config) snap/default-keep-epochs)
                                 :min-keep (or (:snapshot-min-keep config) snap/default-min-keep)})
         mesh-root-atom (atom {:peer-conns {}
                               :agent-conns {}
                               :peer-ice-pwds {:order []}
                               :peer-snapshot-waiters {}
                               :ledger-sync (core-mesh/init-ledger-sync-state)
                               :cas-retry (state-root/init-cas-retry-window)
                               :state-root nil})
         peer-conns (server-shared/make-atom-cursor mesh-root-atom [:peer-conns])
         agent-conns (server-shared/make-atom-cursor mesh-root-atom [:agent-conns])
         peer-ice-pwds (server-shared/make-atom-cursor mesh-root-atom [:peer-ice-pwds])
         peer-snapshot-waiters (server-shared/make-atom-cursor mesh-root-atom [:peer-snapshot-waiters])
         ledger-sync-atom (server-shared/make-atom-cursor mesh-root-atom [:ledger-sync])
         cas-retry-atom (server-shared/make-atom-cursor mesh-root-atom [:cas-retry])
         state-root-atom (server-shared/init-atom-cursor!
                          mesh-root-atom
                          [:state-root]
                          (reduce (fn [r spec]
                                    (first (state-root/register-resource-registry r spec)))
                                  (state-root/register-persistence-sanitizer
                                   (state-root/init-state-root {:node-id node-id :runtime :jvm-mesh})
                                   persistence/strip-unserializable-state)
                                  [{:registry/name :shell/mesh-agent-conns
                                    :registry/bound {:max-entries state-root/default-max-agent-conns :max-bytes nil :eviction :oldest-idle}
                                    :registry/reaper {:interval-ms 10000 :anon-idle-ms 10000 :auth-idle-ms 300000}
                                    :registry/destroy! (fn [conn] (when-let [n (:node conn)] (try (api/close! n) (catch Exception _ nil))))}
                                   {:registry/name :shell/mesh-peer-ice-pwds
                                    :registry/bound {:max-entries 512 :max-bytes nil :eviction :fifo}
                                    :registry/reaper {:on-insert-evict true}
                                    :registry/destroy! (fn [x]
                                                         (when-let [u (if (map? x) (:ufrag x) x)]
                                                           (record-mesh-cas-swap!
                                                            cas-retry-atom :shell/mesh-peer-ice-pwds peer-ice-pwds
                                                            (fn [m]
                                                              (let [m' (dissoc (or m {}) u [:owner u])]
                                                                (assoc m' :order (vec (remove #{u} (or (:order m') [])))))))))}
                                   {:registry/name :shell/mesh-peer-snapshot-waiters
                                    :registry/bound {:max-entries 256 :max-bytes nil :eviction :timeout}
                                    :registry/reaper {:on-shutdown true}
                                    :registry/destroy! (fn [p] (when p (try (deliver p nil) (catch Exception _ nil))))}
                                   {:registry/name :shell/mesh-chunk-handlers
                                    :registry/bound {:max-entries state-root/default-max-chunk-handlers :max-bytes nil :eviction :timeout}
                                    :registry/reaper {:timeout-ms 15000}
                                    :registry/destroy! (fn [k] (swap! jvm-mesh-runtime-atom update :peer-mesh-chunk-handlers dissoc k))}]))
         cluster-cfg (get config :cluster {})
         nodes-cfg (get cluster-cfg :nodes {})
         sorted-ids (vec (sort-by name (keys nodes-cfg)))
         node-idx (into {} (map-indexed (fn [i k] [k i]) sorted-ids))
         ctx {:node-id node-id
              :identity identity
              :transport transport
              :shell-node shell-node
              :state-root-atom state-root-atom
              :cas-retry-atom cas-retry-atom
              :peer-conns peer-conns
              :agent-conns agent-conns
              :peer-ice-pwds peer-ice-pwds
              :peer-snapshot-waiters peer-snapshot-waiters
              :ledger-sync-atom ledger-sync-atom
              :in-mem-bus jvm-mesh-runtime-atom
              :node-idx node-idx
              :nodes-cfg nodes-cfg}]
     (if (= transport :in-memory)
       (swap! jvm-mesh-runtime-atom assoc-in [:in-memory-bus (:pubkey-hex identity)] {:node-id node-id :network-in (:network-in shell-node)})
       (doseq [[pid pcfg] nodes-cfg :when (not= pid node-id)]
         (try
           (init-datachannel-peer! ctx pid pcfg)
           (catch Exception e
             (log-mesh-error (str "Failed to initialize peer " pid) e)))))
     (start-net-out-loop! ctx)
     (let [tick-interval (or (get-in config [:protocol :tick-interval-ms])
                             (get-in initial-state [:config :tick-interval-ms])
                             (:tick-interval-ms config/devnet-config)
                             10000)
           ticker (start-ticker! ctx tick-interval)
           agent-listener (init-agent-listener! config identity shell-node transport agent-conns peer-ice-pwds)
           agent-tcp-listener (init-agent-tcp-listener! config identity shell-node transport agent-conns peer-ice-pwds)
           http-server (start-http-server! (get config :http {})
                                           ctx
                                           (count (disj (set (keys nodes-cfg)) node-id))
                                           initial-state)
           node-map {:node-id node-id
                     :identity identity
                     :transport transport
                     :shell-node shell-node
                     :state-root-atom state-root-atom
                     :cas-retry-atom cas-retry-atom
                     :state-atom (:state-atom shell-node)
                     :peer-conns peer-conns
                     :agent-conns agent-conns
                     :peer-ice-pwds peer-ice-pwds
                     :peer-snapshot-waiters peer-snapshot-waiters
                     :http-server http-server
                     :ticker-executor ticker
                     :agent-listener agent-listener
                     :agent-tcp-listener agent-tcp-listener
                     :config config}]
       (assoc node-map :stop! #(stop-mesh-node! node-map))))))
