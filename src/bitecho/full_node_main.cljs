(ns bitecho.full-node-main
  "Milestone D36 (`BIP-010 / BIP-011: P-NODE-1`): Standalone Node.js Full / Infra Node Boundary Shell (`dist/bitecho-full-node.cjs`).
   Full JVM infra-node parity (`bitecho.shell.{infra,dns,http,smtp,blob-fs}`) on Node.js v22+ with zero JVM:
   - Authoritative UDP DNS (`:53` via `node:dgram`) delegated to `bitecho.core.protocol.dns`
   - Edge HTTP (`:80`), Port `:443` Passthrough Multiplexer (`HTTP CONNECT` allowlist, DTLS/STUN/SNI ingress, mTLS HTTPS),
     and localhost diagnostics server (`127.0.0.1:8080`)
   - Relay API (`/relay/v1/{send,poll,ack,chain-state,health,status}`), Artifact API (`/artifact/v1/{blob,pointer,list}`),
     Directory API (`/directory/v1/*`), ACME HTTP-01 (`/.well-known/acme-challenge/*`), Static/Git/Pointer serving
   - Inbound SMTP (`:25` via `node:net`) delegated to `bitecho.core.protocol.smtp`
   - Byte-for-byte on-disk compatibility with `/var/lib/clj-web/{subnet-pointers.fressian,blobs/,certs/,identity/,mail/}`
     and AES-256-GCM decryption of `tls/current-cert` via `/etc/clj-web/tls-secret.key`
   - Single-authority generation-tagged lifecycle state (`bitecho.core.infra/transition-shell`, Rules 4 & 5).

   Written Shell Allowlist (`BIP-037` Wave 4 §A1):
   - MAY: bind OS sockets (UDP/TCP/HTTP/HTTPS/DNS/SMTP), read/write disk blobs & atomic state snapshots,
     run wall-clock timers/signals, execute declared `:effects` from pure `.cljc` cores, and feed typed
     IO outcomes back to pure `commit-*-outcome` reducers.
   - MAY NOT: originate consensus/economic/ACL state transitions, duplicate protocol/URL/CLI parsing logic
     that belongs in shared `.cljc`, or silently swallow non-2xx / verification failures (Rule 5)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.bip041 :as bip041]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.acme :as acme-proto]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.smtp :as smtp-proto]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.puzzle]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.host.core :as host]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.observability.core :as obs]
            [bitecho.ops.incident :as incident]
            [bitecho.rpc.server-ctx :as rpc-server-ctx]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.runtime :as bip048-rt]
            [bitecho.shell.identity-shared :as id-shared]
            [bitecho.shell.mesh-shared :as mesh-shared]
            [bitecho.shell.node :as node-shell]
            [bitecho.snapshot.core :as snap]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.transport.sci-repl]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls]
            [datalog.query :as dq]
            [goog.object :as gobj]))

(def ^:private node-fs (js/require "node:fs"))
(def ^:private node-fsp (.-promises node-fs))
(def ^:private node-path (js/require "node:path"))
(def ^:private node-http (js/require "node:http"))
(def ^:private node-https (js/require "node:https"))
(def ^:private node-child-process (js/require "node:child_process"))
(def ^:private node-tls (js/require "node:tls"))
(def ^:private node-net (js/require "node:net"))
(def ^:private node-dgram (js/require "node:dgram"))
(def ^:private node-crypto (js/require "node:crypto"))
(crypto/ensure-node-webcrypto-global!)
(def ^:private node-zlib (js/require "node:zlib"))

(def full-node-version
  "Current Node.js Full / Infra Node release version."
  config/version)

(def ^:private peer-http-agent
  "BIP-027 S6.4: Dedicated bounded outbound `http.Agent` for peer heartbeats & control plane."
  (let [AgentCtor (.-Agent ^js node-http)
        cfg core-infra/default-peer-http-agent-config]
    (new AgentCtor #js {:keepAlive (:keep-alive? cfg)
                        :maxSockets (:max-sockets cfg)
                        :maxFreeSockets (:max-free-sockets cfg)
                        :timeout (:timeout-ms cfg)})))

(def ^:private peer-replication-http-agent
  "BUG-BIP044-EAGER-REPLICATION-BACKPRESSURE: Dedicated bounded outbound `http.Agent`
   (`maxSockets: 2`) for bulk peer artifact replication, strictly isolated from `peer-http-agent`
   so 1 MiB blob replication can never starve peer heartbeats."
  (let [AgentCtor (.-Agent ^js node-http)
        cfg core-infra/default-peer-replication-http-agent-config]
    (new AgentCtor #js {:keepAlive (:keep-alive? cfg)
                        :maxSockets (:max-sockets cfg)
                        :maxFreeSockets (:max-free-sockets cfg)
                        :timeout (:timeout-ms cfg)})))

(def ^:private peer-https-agent
  "BIP-028 Phase 1: Dedicated bounded outbound `https.Agent` (replaces unbounded `https.globalAgent`)."
  (let [AgentCtor (.-Agent ^js node-https)
        cfg core-infra/default-peer-http-agent-config]
    (new AgentCtor #js {:keepAlive (:keep-alive? cfg)
                        :maxSockets (:max-sockets cfg)
                        :maxFreeSockets (:max-free-sockets cfg)
                        :timeout (:timeout-ms cfg)})))

(defonce ^:private runtime-metrics-atom
  (atom (status-core/init-full-node-runtime-metrics
         {:status-rate-limiter (incident/init-status-rate-limiter)
          :scratch-guard (state-root/init-scratch-buffer-guard)
          :obs-router (obs/init-sink-router {:node-id "full-node"})
          :defense-state (defense/init-defense-state
                          {:cookie-secret (.toString (.randomBytes node-crypto 32) "hex")})
          :peer-replication-queue (core-infra/init-peer-replication-queue)
          :default-storage-metering (transport-rpc/init-storage-metering-state)
          :default-voucher-ledger (transport-rpc/init-voucher-ledger-state)})))

(defn- root-path-cursor
  "Non-nil `IDeref`/`IReset`/`ISwap` single-authority cursor backed by `(get-in @root path)` (zero extra atoms)."
  ([path-or-k]
   (root-path-cursor runtime-metrics-atom path-or-k))
  ([root path-or-k]
   (let [path (if (vector? path-or-k) path-or-k [path-or-k])]
     (reify
       IDeref
       (-deref [_] (get-in @root path))
       IReset
       (-reset! [_ newval] (swap! root assoc-in path newval) newval)
       ISwap
       (-swap! [_ f] (get-in (swap! root update-in path f) path))
       (-swap! [_ f a] (get-in (swap! root update-in path f a) path))
       (-swap! [_ f a b] (get-in (swap! root update-in path f a b) path))
       (-swap! [_ f a b xs] (get-in (swap! root update-in path #(apply f % a b xs)) path))))))

(defn- init-cursor!
  "Initializes `path-or-k` inside single-authority `root` with `init-val` and returns a cursor lens (zero extra atoms)."
  [root path-or-k init-val]
  (let [c (root-path-cursor root path-or-k)]
    (reset! c init-val)
    c))

(defn- make-io-cell
  "Wave 17A (mirrors `node_main.cljs` BIP-039 Wave A): Ephemeral single-request/single-socket IO
   callback cell (`IDeref`/`IReset`/`ISwap`). Used strictly for per-request/per-callback guards
   (never for persistent domain or daemon lifecycle state, which lives in the 4 single-authority roots)."
  [init]
  (let [box (array init)]
    (reify
      IDeref
      (-deref [_] (aget box 0))
      IReset
      (-reset! [_ new-val]
        (aset box 0 new-val)
        new-val)
      ISwap
      (-swap! [_ f]
        (let [nv (f (aget box 0))]
          (aset box 0 nv)
          nv))
      (-swap! [_ f a]
        (let [nv (f (aget box 0) a)]
          (aset box 0 nv)
          nv))
      (-swap! [_ f a b]
        (let [nv (f (aget box 0) a b)]
          (aset box 0 nv)
          nv))
      (-swap! [_ f a b xs]
        (let [nv (apply f (aget box 0) a b xs)]
          (aset box 0 nv)
          nv)))))

(defn- swap-prev!
  "Single-threaded Node.js swap returning the previous value before applying `(apply swap! cell f args)`.
   Works uniformly on atoms, single-authority `root-path-cursor` lenses, and `make-io-cell` cells."
  [cell f & args]
  (let [prev @cell]
    (apply swap! cell f args)
    prev))

(defn- root-key-cursor
  "Non-nil `IDeref`/`IReset`/`ISwap` cursor backed by `(get @runtime-metrics-atom k)` (zero extra atoms)."
  [k]
  (root-path-cursor [k]))

(defn- running-bundle-sha256
  "Computes and caches the SHA-256 hex digest of the currently executing Node.js bundle once."
  []
  (or (:running-bundle-sha256 @runtime-metrics-atom)
      (let [sha (try
                  (let [fp (when (exists? js/__filename) js/__filename)]
                    (when (and fp (.existsSync node-fs fp))
                      (let [h (.createHash node-crypto "sha256")]
                        (.update h (.readFileSync node-fs fp))
                        (.digest h "hex"))))
                  (catch :default _ nil))]
        (:running-bundle-sha256
         (swap! runtime-metrics-atom
                status-core/transition-full-node-runtime-metrics
                {:type :cache-bundle-sha256 :sha256 (or sha "unknown")})))))

(defn- start-event-loop-lag-sampler!
  "Starts a lightweight 1s event-loop lag probe (bounded to last 60 samples) with BIP-025 §5.3 threshold diagnostics."
  []
  (when-not (:loop-sampler-started? @runtime-metrics-atom)
    (swap! runtime-metrics-atom assoc :loop-sampler-started? true)
    (let [expected-ms (volatile! (+ (.now js/Date) 1000))
          warn-ms (long (or (some-> (aget (.-env js/process) "BITECHO_EVENT_LOOP_LAG_WARN_MS") js/parseInt)
                            (:event-loop-lag-ms status-core/default-latency-thresholds)))
          iv (js/setInterval
              (fn []
                (let [now (.now js/Date)
                      lag (max 0 (- now @expected-ms))]
                  (vreset! expected-ms (+ now 1000))
                  (let [[next-ring effs] (status-core/record-latency-sample
                                          (:loop-lag-samples @runtime-metrics-atom)
                                          lag
                                          {:max-samples status-core/default-latency-ring-max
                                           :warn-ms warn-ms
                                           :diag-reason :event-loop-lag-high})]
                    (swap! runtime-metrics-atom
                           (fn [m]
                             (let [prev-samples (:loop-lag-samples m)
                                   prev-tier (or (get-in m [:defense-state :pressure-state]) :nominal)
                                   fd-util (double (or (get-in m [:os-telemetry :fd_utilization_pct]) 0.0))
                                   eff-lag (defense/effective-sustained-lag-ms
                                            prev-samples lag prev-tier)]
                               (-> m
                                   (assoc :loop-lag-samples next-ring)
                                   (cond-> (seq effs) (update-in [:diagnostics :event-loop-lag-high] (fnil inc 0)))
                                   (update :defense-state
                                           (fn [dst]
                                             (first (defense/update-adaptive-pressure
                                                     dst {:event-loop-lag-ms eff-lag
                                                          :fd-utilization-pct fd-util
                                                          :now-ms now})))))))))))
              1000)]
      (when (.-unref iv) (.unref iv)))))

(defn- sample-v8-heap-headroom-pct
  "Returns remaining V8 heap headroom as a percentage [0.0..100.0] of heap_size_limit."
  []
  (try
    (let [v8 (js/require "v8")
          stats (.getHeapStatistics v8)
          used (double (.-used_heap_size stats))
          limit (double (.-heap_size_limit stats))]
      (if (pos? limit)
        (/ (Math/round (* 1000.0 (max 0.0 (* 100.0 (- 1.0 (/ used limit)))))) 1000.0)
        0.0))
    (catch :default _ 0.0)))

(defn- record-heap-sample!
  [now-ms heap-used]
  (let [updated (swap! runtime-metrics-atom update :heap-samples
                       (fn [v]
                         (let [v' (conj (vec (or v [])) {:ts-ms now-ms :heap-used heap-used})]
                           (if (> (count v') 10) (subvec v' (- (count v') 10)) v'))))]
    (obs/compute-heap-slope-bytes-per-min (:heap-samples updated))))

(defn- sample-node-runtime-telemetry!
  "P-OBS-5 / F-SOAK-1 runtime telemetry hook: samples process RSS/heap, event-loop lag, and
   poll-route counts into the P-OBS-2 sink router without blocking the request path."
  [node-id active-waiters]
  (try
    (let [now-ms (.now js/Date)
          poll-t (:poll-telemetry @runtime-metrics-atom)
          last-ms (:last-sample-ms poll-t 0)]
      (when (>= (- now-ms last-ms) 15000)
        (let [mem (.memoryUsage js/process)
              rt-rec (obs/collect-nodejs-runtime
                      {:node-id node-id
                       :rss-bytes (.-rss mem)
                       :heap-used-bytes (.-heapUsed mem)
                       :heap-total-bytes (.-heapTotal mem)
                       :external-bytes (.-external mem)
                       :event-loop-lag-ms 0.0})
              relay-rec (obs/collect-relay-metric
                         {:node-id node-id
                          :poll-queue-depth (long (:poll-count poll-t 0))
                          :active-waiters (long (or active-waiters 0))
                          :dropped (long (get-in @runtime-metrics-atom [:obs-router :dropped] 0))})]
          (swap! runtime-metrics-atom
                 (fn [rm]
                   (-> rm
                       (status-core/transition-full-node-runtime-metrics
                        {:type :poll-sample :now-ms now-ms :heap-used (.-heapUsed mem)})
                       (update :obs-router
                               (fn [r]
                                 (first (obs/route-records r [rt-rec relay-rec] {:disk {:ok? true} :network {:ok? true}}))))))))))
    (catch :default _ nil)))

(declare apply-mesh-conn-event! apply-shell-event! fetch-validator-chain-state-snapshots! forward-gossip-to-agents! start-validator-mesh-node! step-validator-event!)

(defn- sample-v8-max-old-space-mb
  "BIP-027 S5: Returns effective V8 heap_size_limit in MiB from `v8.getHeapStatistics()`."
  []
  (try
    (let [v8 (js/require "v8")
          stats (.getHeapStatistics v8)
          limit (double (.-heap_size_limit stats))]
      (when (pos? limit)
        (js/Math.round (/ limit 1048576.0))))
    (catch :default _ nil)))

(defn- sample-v8-heap-space-statistics
  "BIP-028 Phase 3 (Layer 2 Telemetry): Returns Closure `:advanced`-safe V8 heap space
   statistics from `v8.getHeapSpaceStatistics()`."
  []
  (try
    (let [v8 (js/require "v8")
          spaces (.getHeapSpaceStatistics v8)]
      (when (and spaces (array? spaces))
        (mapv (fn [^js sp]
                {:space_name (str (or (gobj/get sp "space_name") ""))
                 :space_size (long (or (gobj/get sp "space_size") 0))
                 :space_used_size (long (or (gobj/get sp "space_used_size") 0))
                 :space_available_size (long (or (gobj/get sp "space_available_size") 0))
                 :physical_space_size (long (or (gobj/get sp "physical_space_size") 0))})
              (array-seq spaces))))
    (catch :default _ nil)))

(defn- apply-server-hardening!
  "BIP-027 S3: Closure `:advanced`-safe shared server hardening helper applied to ALL 6
   `createServer` listeners (`:http`, `:https`, `:validator-http`, `:diag-http`,
   `:tcp-passthrough`, `:tcp-smtp`)."
  [^js srv kind opts]
  (when srv
    (let [cfg (core-infra/server-hardening-config kind opts)]
      (gobj/set srv "maxConnections" (:max-connections cfg))
      (when-let [ka (:keep-alive-timeout-ms cfg)]
        (gobj/set srv "keepAliveTimeout" ka))
      (when-let [hdr (:headers-timeout-ms cfg)]
        (gobj/set srv "headersTimeout" hdr))
      (when-let [req (:request-timeout-ms cfg)]
        (gobj/set srv "requestTimeout" req))))
  srv)

(defn- sample-os-telemetry-async!
  "BIP-027 S4: Async telemetry-tick host OS sampler (zero hot-path sync I/O).
   Reads `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/stat`, `/proc/meminfo`, `/proc/self/fd`,
   and `statfsSync` for `state-dir`, updating `runtime-metrics-atom` and emitting counted
   loud threshold diagnostics (`close_wait_high`, `open_fds_high`, `disk_free_low`,
   `cpu_steal_high`, `swap_used_high`)."
  [state-dir shell-atom]
  (let [read-opt (fn [p]
                   (-> (.readFile node-fsp p "utf8")
                       (.catch (fn [_] nil))))
        read-fds (fn []
                   (-> (.readdir node-fsp "/proc/self/fd")
                       (.then (fn [arr] (alength arr)))
                       (.catch (fn [_] nil))))]
    (-> (js/Promise.all
         #js [(read-opt "/proc/net/tcp")
              (read-opt "/proc/net/tcp6")
              (read-opt "/proc/stat")
              (read-opt "/proc/meminfo")
              (read-fds)
              (read-opt "/proc/self/limits")])
        (.then
         (fn [results]
           (try
             (let [tcp4 (aget results 0)
                   tcp6 (aget results 1)
                   stat-txt (aget results 2)
                   mem-txt (aget results 3)
                   open-fds (aget results 4)
                   limits-txt (aget results 5)
                   fd-limit-soft (:soft (status-core/parse-proc-self-limits-nofile limits-txt))
                   fd-util (status-core/compute-fd-utilization-pct open-fds fd-limit-soft)
                   sockets (status-core/parse-proc-net-tcp tcp4 tcp6)
                   curr-cpu (status-core/parse-proc-stat-cpu stat-txt)
                   prev-cpu (:os-prev-cpu @runtime-metrics-atom)
                   cpu-pct (if (and prev-cpu curr-cpu)
                             (status-core/compute-cpu-usage-pct prev-cpu curr-cpu)
                             {:usage_pct 0.0 :steal_pct 0.0})
                   meminfo (status-core/parse-proc-meminfo mem-txt)
                   disk (try
                          (let [dir (or state-dir ".")
                                stfs (.statfsSync node-fs dir)
                                bsize (double (or (gobj/get stfs "bsize") 0))
                                bavail (double (or (gobj/get stfs "bavail") 0))
                                blocks (double (or (gobj/get stfs "blocks") 0))]
                            {:free_bytes (long (* bavail bsize))
                             :total_bytes (long (* blocks bsize))})
                          (catch :default _ {:free_bytes nil :total_bytes nil}))
                   os-sample {:sockets sockets
                              :cpu cpu-pct
                              :memory {:total_bytes (:total_bytes meminfo)
                                       :free_bytes (:free_bytes meminfo)
                                       :available_bytes (:available_bytes meminfo)}
                              :swap {:total_bytes (:swap_total_bytes meminfo)
                                     :used_bytes (:swap_used_bytes meminfo)}
                              :disk disk
                              :open_fds open-fds
                              :fd_limit_soft fd-limit-soft
                              :fd_utilization_pct fd-util
                              :close_wait (:close_wait sockets)
                              :cpu_steal_pct (:steal_pct cpu-pct)
                              :disk_free_bytes (:free_bytes disk)
                              :swap_used_bytes (:swap_used_bytes meminfo)}
                   effs (state-root/swap-transition!
                         runtime-metrics-atom
                         (fn [m]
                           (let [[t-st effs] (status-core/evaluate-os-thresholds
                                              (:os-threshold-state m)
                                              os-sample)]
                             [(assoc m
                                     :os-prev-cpu (or curr-cpu (:os-prev-cpu m))
                                     :os-threshold-state t-st
                                     :os-telemetry (assoc os-sample :thresholds (:active t-st)))
                              effs])))]
               (when shell-atom
                 (doseq [eff effs]
                   (apply-shell-event! shell-atom (assoc eff :type :diagnose)))))
             (catch :default _ nil))))
        (.catch (fn [_] nil)))))

(defn- start-offheap-gc-monitor!
  "BIP-025 §4.2 / BIP-027 S4: Hysteresis + exponential-backoff off-heap ArrayBuffer/external
   GC monitor + OS telemetry sampler on the existing 30s tick (no new timers). Gated by pure
   `core-infra/should-trigger-offheap-gc?` and `core-infra/record-offheap-gc-result`, emitting
   Rule 5 `:offheap-gc-triggered` and `:offheap-gc-ineffective-backoff` with measured `gc_pause_ms`."
  ([shell-atom]
   (start-offheap-gc-monitor! shell-atom nil))
  ([shell-atom state-dir]
   (let [gc-state-atom (init-cursor! runtime-metrics-atom [:subsystems :offheap-gc] (core-infra/init-offheap-gc-state))
         read-mem (fn []
                    (let [raw-mem (.memoryUsage js/process)]
                      (core-infra/normalize-memory-telemetry
                       {:rss (.-rss raw-mem)
                        :heapUsed (.-heapUsed raw-mem)
                        :heapTotal (.-heapTotal raw-mem)
                        :external (.-external raw-mem)
                        :arrayBuffers (.-arrayBuffers raw-mem)})))
         _ (sample-os-telemetry-async! state-dir shell-atom)
         timer (js/setInterval
                (fn []
                  (try
                    (sample-os-telemetry-async! state-dir shell-atom)
                    (let [gc-fn (aget js/globalThis "gc")
                          now-ms (.now js/Date)
                          pre-mem (read-mem)
                          gst @gc-state-atom]
                      (when (core-infra/should-trigger-offheap-gc?
                             {:memory pre-mem
                              :last-gc-ms (:last-gc-ms gst)
                              :now-ms now-ms
                              :gc-available? (fn? gc-fn)
                              :cooldown-ms (:effective-cooldown-ms gst)
                              :max-array-buffers-bytes (:max-array-buffers-bytes gst)
                              :max-external-bytes (:max-external-bytes gst)})
                        (let [t0 (.now js/Date)
                              _ (gc-fn)
                              pause-ms (max 0 (- (.now js/Date) t0))
                              post-mem (read-mem)
                              [gst' effs] (core-infra/record-offheap-gc-result
                                           gst
                                           {:now-ms now-ms
                                            :pre-memory pre-mem
                                            :post-memory post-mem
                                            :pause-ms pause-ms})]
                          (reset! gc-state-atom gst')
                          (swap! runtime-metrics-atom assoc :last-gc-pause-ms pause-ms)
                          (doseq [eff effs]
                            (apply-shell-event! shell-atom
                                                (assoc eff :type :diagnose))))))
                    (catch :default _ nil)))
                30000)]
     (when (.-unref timer) (.unref timer))
     #(js/clearInterval timer))))

;; =============================================================================
;; 1. Byte / Buffer / Crypto / Diagnostic Helpers
;; =============================================================================

(defn- kp->pk-hex [kp]
  (let [pub (or (:public-key kp) (:public kp))]
    (if (string? pub) pub (basalt/bytes->hex pub))))

(defn- kp->sk [kp]
  (or (:private-key kp) (:private kp)))

(defn- buf->u8 ^js [buf]
  (if (instance? js/Uint8Array buf)
    (crypto/compact-u8 buf)
    (crypto/compact-u8 (.from js/Buffer buf))))

(defn- u8->buf ^js [u8]
  (if (.isBuffer js/Buffer u8)
    u8
    (.from js/Buffer (.-buffer u8) (.-byteOffset u8) (.-byteLength u8))))

(defn- sha256-buf-hex [buf]
  (-> (.createHash node-crypto "sha256")
      (.update buf)
      (.digest "hex")))

(defn- log-diagnostic!
  [diag]
  (try
    (let [now-ms (.now js/Date)
          sample-box (volatile! {:emit? true :diag-out diag})
          _ (swap! runtime-metrics-atom update :banned-log-sampler
                   (fn [sm]
                     (let [[sm' dec] (defense/sample-banned-source-log
                                      sm (assoc (if (map? diag) diag {:detail (str diag)}) :now-ms now-ms))]
                       (vreset! sample-box dec)
                       sm')))
          {:keys [emit? diag-out]} @sample-box]
      (when emit?
        (.write (.-stderr js/process)
                (str (js/JSON.stringify (clj->js (status-core/sanitize-log-payload (assoc diag-out :ts now-ms)))) "\n"))))
    (catch :default _ nil)))

(defn- apply-shell-event!
  ([shell-atom event]
   (apply-shell-event! shell-atom event nil))
  ([shell-atom event close-fn]
   (let [effs (state-root/swap-transition! shell-atom #(core-infra/transition-shell % event))]
     (doseq [eff effs]
       (cond
         (and (= :close-resources (:effect eff)) close-fn)
         (try (close-fn (:resources eff)) (catch :default _ nil))

         (= :diagnose (:effect eff))
         (log-diagnostic! eff)))
     @shell-atom)))

;; =============================================================================
;; 2. AES-256-GCM TLS Secret & Decryption (Exact JVM Parity with shell/infra.clj)
;; =============================================================================

(defn- resolve-tls-secret
  [{:keys [tls-secret tls-secret-file]}]
  (cond
    (and (some? tls-secret) (fressian/bytes? tls-secret) (pos? (fressian/count-bytes tls-secret)))
    (u8->buf tls-secret)

    (and (string? tls-secret) (not (str/blank? tls-secret)))
    (let [s (str/trim tls-secret)]
      (if (re-matches #"[0-9a-fA-F]{64}" s)
        (.from js/Buffer (str/lower-case s) "hex")
        (.from js/Buffer s "utf8")))

    (and (string? tls-secret-file) (.existsSync node-fs tls-secret-file))
    (let [s (str/trim (.readFileSync node-fs tls-secret-file "utf8"))]
      (when-not (str/blank? s)
        (if (re-matches #"[0-9a-fA-F]{64}" s)
          (.from js/Buffer (str/lower-case s) "hex")
          (.from js/Buffer s "utf8"))))

    :else nil))

(defn- normalize-32-byte-secret
  [secret-buf]
  (cond
    (and secret-buf (= 32 (.-length secret-buf))) secret-buf
    secret-buf (-> (.createHash node-crypto "sha256") (.update secret-buf) (.digest))
    :else (throw (ex-info "Invalid 32-byte TLS cluster secret" {}))))

(defn- decrypt-tls-key-pem
  "Decrypts JVM-encrypted `{:iv <bytes> :ciphertext <bytes-with-16B-gcm-tag>}` using Node `aes-256-gcm`."
  [secret-buf {:keys [iv ciphertext]}]
  (let [key-buf (normalize-32-byte-secret secret-buf)
        iv-buf (u8->buf iv)
        ct-all (u8->buf ciphertext)
        ct-len (.-length ct-all)]
    (when (< ct-len 16)
      (throw (ex-info "AES-GCM ciphertext too short" {:len ct-len})))
    (let [ct-body (.subarray ct-all 0 (- ct-len 16))
          auth-tag (.subarray ct-all (- ct-len 16))
          decipher (.createDecipheriv node-crypto "aes-256-gcm" key-buf iv-buf)]
      (.setAuthTag decipher auth-tag)
      (let [p1 (.update decipher ct-body)
            p2 (.final decipher)]
        (.toString (.concat js/Buffer #js [p1 p2]) "utf8")))))

(defn- compute-relay-auth-hmac
  [secret-buf endpoint body-buf]
  (when (and secret-buf (pos? (.-length secret-buf)))
    (let [hmac (.createHmac node-crypto "sha256" secret-buf)]
      (.update hmac (.from js/Buffer (str endpoint ":") "utf8"))
      (when (and body-buf (pos? (.-length body-buf)))
        (.update hmac body-buf))
      (.digest hmac "hex"))))

;; =============================================================================
;; 3. Disk-Backed Blob CAS (`blobs/<2>/<cid>`) & Fressian Pointer Snapshot
;; =============================================================================

(defn- write-disk-blob-async!
  "Zero-Sync-IO async CAS blob persistence (`fs.promises`) returning a JS Promise
   that resolves to `{:ok? true :cid ... :path ...}` or `{:ok? false :error ... :detail ...}`.
   Emits Rule 5 `:diagnose` on failure. When `(:verified-cid? opts)` is true, skips
   redundant SHA-256 recomputation on already-verified blobs (BUG-BIP044-EAGER-REPLICATION-BACKPRESSURE)."
  ([state-dir blob shell-atom]
   (write-disk-blob-async! state-dir blob shell-atom nil))
  ([state-dir blob shell-atom opts]
   (let [ncid (core-infra/normalize-cid (:blob/cid blob))
         bs (:blob/bytes blob)
         mt (str (or (:blob/media-type blob) "application/octet-stream"))]
     (if-not (and (core-infra/valid-cid? ncid) (fressian/bytes? bs))
       (do
         (apply-shell-event! shell-atom {:type :diagnose :reason :blob-fs-malformed-write :cid ncid})
         (js/Promise.resolve {:ok? false :error :malformed-blob :detail "malformed-blob"}))
       (let [actual (if (:verified-cid? opts) ncid (data/compute-cid bs))]
         (if (not= ncid actual)
           (do
             (apply-shell-event! shell-atom {:type :diagnose :reason :blob-cid-mismatch :expected ncid :actual actual})
             (js/Promise.resolve {:ok? false :error :blob-cid-mismatch :detail "blob-cid-mismatch"}))
           (let [dest (node-shell/blob-file-path state-dir ncid)
                 mdest (node-shell/blob-meta-path state-dir ncid)
                 buf (u8->buf bs)
                 meta-str (pr-str {:media-type mt :size (.-length buf)})]
             (-> (.access node-fsp dest)
                 (.catch (fn [_] (node-shell/atomic-write-file-async! dest buf nil)))
                 (.then (fn [_]
                          (-> (.access node-fsp mdest)
                              (.catch (fn [_] (node-shell/atomic-write-file-async! mdest meta-str nil))))))
                 (.then (fn [_] {:ok? true :cid ncid :path dest}))
                 (.catch (fn [e]
                           (let [msg (or (.-message e) (str e))]
                             (apply-shell-event! shell-atom
                                                 {:type :diagnose
                                                  :reason :blob-fs-async-write-failed
                                                  :cid ncid
                                                  :detail msg})
                             {:ok? false :error :blob-fs-async-write-failed :detail msg})))))))))))

(defn- write-disk-blob!
  "Fire-and-forget wrapper over `write-disk-blob-async!` for non-HTTP gossip ingestion paths."
  [state-dir blob shell-atom]
  (write-disk-blob-async! state-dir blob shell-atom)
  {:ok? true :cid (core-infra/normalize-cid (:blob/cid blob))})

(def ^:private max-concurrent-mesh-chunk-reads 2)

(defn- read-disk-blob-slice-async!
  "Bounded positional `fs.promises.open` + `fh.read` CAS chunk reader (`<= 192 KiB` default for
   mesh chunks, or configurable `:max-len` for HTTP `206 Range` slices) gated by a `max=2`
   concurrency semaphore (BIP-022 Stage D.1). Eliminates full-file reads and `arrayBuffers` spikes.
   Accepts a single `state-dir` string or a vector of candidate directories."
  ([state-dirs cid offset length shell-atom cb]
   (read-disk-blob-slice-async! state-dirs cid offset length shell-atom nil cb))
  ([state-dirs cid offset length shell-atom opts cb]
   (let [ncid (core-infra/normalize-cid cid)
         off (max 0 (long (or offset 0)))
         max-len (long (or (:max-len opts) deploy/default-mesh-chunk-size-bytes))
         req-len (max 1 (min max-len (long (or length deploy/default-mesh-chunk-size-bytes))))
         dirs (vec (distinct (remove str/blank? (if (sequential? state-dirs) state-dirs [state-dirs]))))
         paths (vec (keep #(node-shell/blob-file-path % ncid) dirs))]
     (cond
       (empty? paths)
       (cb {:ok? false :error :not-found})

       (>= (long (or (:mesh-chunk-read-active @runtime-metrics-atom) 0)) max-concurrent-mesh-chunk-reads)
       (do
         (when shell-atom
           (apply-shell-event! shell-atom {:type :diagnose :reason :mesh-chunk-read-throttled :cid ncid}))
         (cb {:ok? false :error :busy}))

       :else
       (do
         (swap! runtime-metrics-atom update :mesh-chunk-read-active (fnil inc 0))
         (let [released? (volatile! false)
               release! (fn []
                          (when-not @released?
                            (vreset! released? true)
                            (swap! runtime-metrics-atom update :mesh-chunk-read-active #(max 0 (dec (long (or % 0)))))))
               try-path! (fn try-path! [idx]
                           (if (>= idx (count paths))
                             (do
                               (release!)
                               (cb {:ok? false :error :not-found}))
                             (let [fpath (nth paths idx)
                                   fh-box (volatile! nil)]
                               (-> (.open node-fsp fpath "r")
                                   (.then (fn [^js fh]
                                            (vreset! fh-box fh)
                                            (.stat fh)))
                                   (.then (fn [^js st]
                                            (let [total-len (long (gobj/get st "size"))]
                                              (if (and (pos? total-len) (>= off total-len))
                                                {:ok? false :error :offset-out-of-range :total-bytes total-len}
                                                (let [actual-len (int (min req-len (max 0 (- total-len off))))
                                                      buf (.allocUnsafe js/Buffer actual-len)
                                                      ^js fh @fh-box]
                                                  (-> (.read fh buf 0 actual-len off)
                                                      (.then (fn [^js r]
                                                               (let [nread (long (gobj/get r "bytesRead"))
                                                                     slice-buf (.subarray buf 0 nread)
                                                                     u8 (crypto/compact-u8 slice-buf)]
                                                                 {:ok? true
                                                                  :bytes u8
                                                                  :offset off
                                                                  :length nread
                                                                  :total-bytes total-len
                                                                  :eof? (>= (+ off nread) total-len)})))))))))
                                   (.then (fn [res]
                                            (let [^js fh @fh-box
                                                  close-p (if fh (-> (.close fh) (.catch (fn [_] nil))) (js/Promise.resolve nil))]
                                              (-> close-p
                                                  (.then (fn [_]
                                                           (release!)
                                                           (cb res)))))))
                                   (.catch (fn [^js e]
                                             (let [^js fh @fh-box
                                                   code (when e (gobj/get e "code"))
                                                   close-p (if fh (-> (.close fh) (.catch (fn [_] nil))) (js/Promise.resolve nil))]
                                               (-> close-p
                                                   (.then (fn [_]
                                                            (if (= "ENOENT" code)
                                                              (try-path! (inc idx))
                                                              (do
                                                                (release!)
                                                                (when shell-atom
                                                                  (apply-shell-event! shell-atom {:type :diagnose :reason :blob-fs-io-error :cid ncid :detail (or (when e (gobj/get e "message")) (str e))}))
                                                                (cb {:ok? false :error :io-error})))))))))))))]
           (try-path! 0)))))))

(defn- read-disk-blob-async!
  "Zero-Sync-IO async CAS blob read (`fs.promises`), invoking `(cb result-map)`."
  [state-dir cid shell-atom cb]
  (let [ncid (core-infra/normalize-cid cid)
        fpath (node-shell/blob-file-path state-dir ncid)
        mpath (node-shell/blob-meta-path state-dir ncid)]
    (if-not fpath
      (cb {:ok? false :error :blob-not-found})
      (-> (.readFile node-fsp fpath)
          (.then (fn [buf]
                   (let [u8 (buf->u8 buf)
                         actual (data/compute-cid u8)]
                     (if (not= ncid actual)
                       (do
                         (apply-shell-event! shell-atom {:type :diagnose :reason :blob-fs-corrupt :expected ncid :actual actual})
                         (cb {:ok? false :error :blob-cid-mismatch}))
                       (-> (if mpath
                             (-> (.readFile node-fsp mpath "utf8")
                                 (.then (fn [s] (try (edn/read-string s) (catch :default _ nil))))
                                 (.catch (fn [_] nil)))
                             (js/Promise.resolve nil))
                           (.then (fn [meta-map]
                                    (cb {:ok? true
                                         :path fpath
                                         :blob {:blob/cid ncid
                                                :blob/media-type (or (:media-type meta-map) "application/octet-stream")
                                                :blob/bytes u8}}))))))))
          (.catch (fn [e]
                    (if (= "ENOENT" (.-code e))
                      (cb {:ok? false :error :blob-not-found})
                      (do
                        (apply-shell-event! shell-atom {:type :diagnose :reason :blob-fs-io-error :cid ncid :detail (or (.-message e) (str e))})
                        (cb {:ok? false :error :blob-io-error})))))))))

(defn- read-disk-blob!
  "Boot-only synchronous CAS blob reader (used during initial TLS cert load).
   Runtime HTTP handlers use `read-disk-blob-async!`."
  [state-dir cid shell-atom]
  (let [ncid (core-infra/normalize-cid cid)
        fpath (node-shell/blob-file-path state-dir ncid)
        mpath (node-shell/blob-meta-path state-dir ncid)]
    (if-not (and fpath (.existsSync node-fs fpath))
      {:ok? false :error :blob-not-found}
      (try
        (let [buf (.readFileSync node-fs fpath)
              u8 (buf->u8 buf)
              actual (data/compute-cid u8)]
          (if (not= ncid actual)
            (do
              (apply-shell-event! shell-atom {:type :diagnose :reason :blob-fs-corrupt :expected ncid :actual actual})
              {:ok? false :error :blob-cid-mismatch})
            (let [meta-map (when (and mpath (.existsSync node-fs mpath))
                             (try (edn/read-string (.readFileSync node-fs mpath "utf8"))
                                  (catch :default _ nil)))]
              {:ok? true
               :path fpath
               :blob {:blob/cid ncid
                      :blob/media-type (or (:media-type meta-map) "application/octet-stream")
                      :blob/bytes u8}})))
        (catch :default e
          (apply-shell-event! shell-atom {:type :diagnose :reason :blob-fs-io-error :cid ncid :detail (.-message e)})
          {:ok? false :error :blob-io-error})))))

(defn- save-pointers-snapshot!
  "Zero-Sync-IO async pointer snapshot persistence via `atomic-write-file-async!`."
  [state-dir subnet-state shell-atom]
  (when state-dir
    (try
      (let [dest (.join node-path state-dir "subnet-pointers.fressian")
            payload (cond-> {:subnet-id (:subnet-id subnet-state)
                             :policy (:policy subnet-state)
                             :pointers (get-in subnet-state [:data :pointers] {})}
                      (some? (:policy-seq-floor subnet-state))
                      (assoc :policy-seq-floor (long (:policy-seq-floor subnet-state)))
                      (map? (:operational-params subnet-state))
                      (assoc :operational-params (:operational-params subnet-state)))
            encoded (fressian/encode-canonical payload)]
        (-> (node-shell/atomic-write-file-async! dest (u8->buf encoded) nil)
            (.catch (fn [e]
                      (apply-shell-event! shell-atom
                                          {:type :diagnose
                                           :reason :snapshot-save-failed
                                           :detail (or (.-message e) (str e))})))))
      (catch :default e
        (apply-shell-event! shell-atom {:type :diagnose :reason :snapshot-save-failed :detail (.-message e)})))))

(defn- load-pointers-snapshot
  [state-dir shell-atom]
  (when state-dir
    (let [fpath (.join node-path state-dir "subnet-pointers.fressian")]
      (when (.existsSync node-fs fpath)
        (try
          (let [buf (.readFileSync node-fs fpath)]
            (fressian/decode-wire (buf->u8 buf)))
          (catch :default e
            (apply-shell-event! shell-atom {:type :diagnose :reason :snapshot-load-failed :detail (.-message e)})
            nil))))))

;; =============================================================================
;; 4. Node Identity Loading (`<state-dir>/identity/node-identity.edn` & `cluster/node-identity.edn`)
;; =============================================================================

(defn- generate-random-ice-creds
  []
  {:ufrag (.toString (.randomBytes node-crypto 4) "hex")
   :pwd (.toString (.randomBytes node-crypto 12) "hex")})

(defn- resolve-full-node-passphrase-file-from-argv
  []
  (let [argv (vec (drop 2 (array-seq (.-argv js/process))))]
    (loop [xs argv]
      (when (seq xs)
        (let [a (first xs)]
          (cond
            (and (= a "--keystore-passphrase-file") (second xs)) (second xs)
            (str/starts-with? (str a) "--keystore-passphrase-file=")
            (subs (str a) (count "--keystore-passphrase-file="))
            :else (recur (rest xs))))))))

(defn- resolve-full-node-keystore-passphrase!
  [shell-atom]
  (let [pw-file (resolve-full-node-passphrase-file-from-argv)
        emit-diag! (fn [d]
                     (when shell-atom (apply-shell-event! shell-atom (assoc d :type :diagnose)))
                     (.write (.-stderr js/process)
                             (str (js/JSON.stringify (clj->js (assoc d :event "diagnose" :reason (name (:reason d))))) "\n")))]
    (cond
      (and (string? pw-file) (not (str/blank? pw-file)))
      (if-not (.existsSync node-fs pw-file)
        (do
          (emit-diag! {:effect :diagnose :reason :keystore-passphrase-file-not-found :path pw-file})
          {:passphrase nil})
        (let [st (.statSync node-fs pw-file)
              mode (bit-and (.-mode st) 0777)
              insecure? (pos? (bit-and mode 0077))
              pw (str/trim (.readFileSync node-fs pw-file "utf8"))]
          (when insecure?
            (emit-diag! {:effect :diagnose :reason :keystore-passphrase-file-insecure-perms :path pw-file}))
          {:passphrase (when-not (str/blank? pw) pw)}))

      :else
      (let [env-pw (aget (.-env js/process) "BITECHO_KEYSTORE_PASSPHRASE")]
        {:passphrase (when (and (string? env-pw) (not (str/blank? env-pw))) env-pw)}))))

(defn- load-or-create-node-identity!
  ([state-dir node-id]
   (load-or-create-node-identity! state-dir node-id nil))
  ([state-dir node-id shell-atom]
   (let [id-dir (.join node-path state-dir "identity")
         enc-file (.join node-path id-dir "keystore.enc.edn")
         id-file (.join node-path id-dir "node-identity.edn")
         legacy-file (.join node-path state-dir "cluster" "node-identity.edn")
         emit-diag! (fn [d]
                      (when shell-atom (apply-shell-event! shell-atom (assoc d :type :diagnose)))
                      (.write (.-stderr js/process)
                              (str (js/JSON.stringify (clj->js (assoc d :event "diagnose" :reason (name (:reason d))))) "\n")))
         read-ed-map (fn [f]
                       (when (.existsSync node-fs f)
                         (try
                           (let [m (edn/read-string (.readFileSync node-fs f "utf8"))]
                             (when (map? m) m))
                           (catch :default e
                             (emit-diag! {:effect :diagnose :reason :identity-read-failed :file f :detail (.-message e)})
                             nil))))
         {:keys [passphrase]} (resolve-full-node-keystore-passphrase! shell-atom)
         id-map (read-ed-map id-file)
         legacy-map (read-ed-map legacy-file)
         combined (merge id-map legacy-map)
         has-enc? (.existsSync node-fs enc-file)
         ;; Step 1: Resolve Ed25519 keypair + security tier (Row 11 Phase 1)
         ed-res
         (cond
           has-enc?
           (let [ks-map (read-ed-map enc-file)
                 res (id-shared/unlock-encrypted-keystore-map ks-map passphrase)]
             (when-not (:ok? res)
               (let [err (or (:error res) :keystore-unlock-failed)
                     det (or (:detail res) :invalid-passphrase-or-corrupt)]
                 (emit-diag! {:effect :diagnose :reason err :detail (name det)})
                 (throw (ex-info (if (= err :mldsa65-keystore-corrupt)
                                   "ML-DSA-65 keystore material corrupt"
                                   "Keystore unlock failed")
                                 {:error err :detail det}))))
             {:pk-hex (:pubkey-hex res)
              :sk-hex (:privkey-hex res)
              :key-provider (:key-provider res)
              :tier :encrypted-keystore-0600
              :metadata (:metadata res)
              :mldsa65-keypair (:mldsa65-keypair res)
              :principal-id (:principal-id res)
              :sig-alg (:sig-alg res)
              :write-plaintext? false})

           (and (string? (:pubkey-hex combined)) (string? (:privkey-hex combined)))
           (let [pk-hex (str/lower-case (str/trim (:pubkey-hex combined)))
                 sk-hex (str/lower-case (str/trim (:privkey-hex combined)))
                 seed (kp/extract-ed25519-seed (basalt/hex->bytes sk-hex))]
             (if-not (str/blank? (str passphrase))
               (let [sealed-ks (kp/seal-keystore-edn {:pubkey pk-hex
                                                      :seed-bytes seed
                                                      :passphrase passphrase
                                                      :created-ms (.now js/Date)})
                     _ (node-shell/atomic-write-file! enc-file (pr-str sealed-ks) 0600)
                     verify-open (kp/open-keystore-edn (read-ed-map enc-file) passphrase)]
                 (when-not (:ok? verify-open)
                   (throw (ex-info "Keystore migration verification failed" {:error :keystore-unlock-failed})))
                 (emit-diag! {:effect :diagnose :reason :keystore-migrated-to-encrypted :path enc-file})
                 {:pk-hex pk-hex
                  :sk-hex sk-hex
                  :key-provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                  :tier :encrypted-keystore-0600
                  :write-plaintext? false})
               (do
                 (emit-diag! {:effect :diagnose :reason :legacy-plaintext-keystore-in-use :path id-file})
                 {:pk-hex pk-hex
                  :sk-hex sk-hex
                  :key-provider (kp/make-memory-key-provider seed :legacy-file-0600)
                  :tier :legacy-file-0600
                  :write-plaintext? false})))

           :else
           (let [kp-map (crypto/generate-keypair)
                 pk-hex (str/lower-case (kp->pk-hex kp-map))
                 sk-hex (str/lower-case (basalt/bytes->hex (kp->sk kp-map)))
                 seed (kp/extract-ed25519-seed (kp->sk kp-map))]
             (if-not (str/blank? (str passphrase))
               (let [sealed-ks (kp/seal-keystore-edn {:pubkey pk-hex
                                                      :seed-bytes seed
                                                      :passphrase passphrase
                                                      :created-ms (.now js/Date)})
                     _ (node-shell/atomic-write-file! enc-file (pr-str sealed-ks) 0600)]
                 {:pk-hex pk-hex
                  :sk-hex sk-hex
                  :key-provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                  :tier :encrypted-keystore-0600
                  :write-plaintext? false})
               (do
                 (emit-diag! {:effect :diagnose :reason :legacy-plaintext-keystore-in-use :path id-file})
                 {:pk-hex pk-hex
                  :sk-hex sk-hex
                  :key-provider (kp/make-memory-key-provider seed :legacy-file-0600)
                  :tier :legacy-file-0600
                  :write-plaintext? true}))))
         pk-hex (:pk-hex ed-res)
         sk-hex (:sk-hex ed-res)
         pk-bytes (basalt/hex->bytes pk-hex)
         sk-bytes (basalt/hex->bytes sk-hex)
         eff-combined (merge combined (:metadata ed-res))
         has-dtls? (and (string? (:cert-pem eff-combined))
                        (string? (:key-pem eff-combined))
                        (string? (:fingerprint eff-combined)))
         gen-cert (when-not has-dtls? (dtls/generate-cert))
         cert-pem (if has-dtls? (:cert-pem eff-combined) (:cert-pem gen-cert))
         key-pem (if has-dtls? (:key-pem eff-combined) (:key-pem gen-cert))
         fp (core-mesh/normalize-fingerprint (if has-dtls? (:fingerprint eff-combined) (:fingerprint gen-cert)))
         persisted-ice (or (:ice-creds eff-combined)
                           (when (and (:ice-ufrag eff-combined) (:ice-pwd eff-combined))
                             {:ufrag (:ice-ufrag eff-combined) :pwd (:ice-pwd eff-combined)}))
         ice-creds (if (and (map? persisted-ice)
                            (string? (:ufrag persisted-ice))
                            (string? (:pwd persisted-ice))
                            (not (str/blank? (:ufrag persisted-ice)))
                            (not (str/blank? (:pwd persisted-ice))))
                     persisted-ice
                     (generate-random-ice-creds))
         _ (when (and (= :encrypted-keystore-0600 (:tier ed-res))
                      (not has-enc?)
                      (not (str/blank? (str passphrase))))
             (let [seed (kp/extract-ed25519-seed sk-bytes)
                   sealed-ks (kp/seal-keystore-edn {:pubkey pk-hex
                                                    :seed-bytes seed
                                                    :passphrase passphrase
                                                    :created-ms (.now js/Date)
                                                    :metadata {:cert-pem cert-pem
                                                               :key-pem key-pem
                                                               :fingerprint fp
                                                               :ice-creds ice-creds}})]
               (node-shell/atomic-write-file! enc-file (pr-str sealed-ks) 0600)))
         needs-write? (and (:write-plaintext? ed-res)
                           (or (not (and (map? id-map)
                                         (:pubkey-hex id-map)
                                         (:privkey-hex id-map)
                                         (:cert-pem id-map)
                                         (:key-pem id-map)
                                         (:fingerprint id-map)
                                         (:ice-creds id-map)))
                               (not= ice-creds (:ice-creds id-map))))]
     (when needs-write?
       (try
         (node-shell/atomic-write-file! id-file
                                        (pr-str {:pubkey-hex pk-hex
                                                 :privkey-hex sk-hex
                                                 :cert-pem cert-pem
                                                 :key-pem key-pem
                                                 :fingerprint fp
                                                 :ice-creds ice-creds})
                                        0600)
         (catch :default e
           (when shell-atom
             (apply-shell-event! shell-atom {:type :diagnose :reason :identity-write-failed :detail (.-message e)})))))
     {:node-id node-id
      :key-provider (:key-provider ed-res)
      :keystore-security-tier (:tier ed-res)
      :raw-pubkey-hex (kp/public-key (:key-provider ed-res))
      :pubkey-hex pk-hex
      :privkey-hex sk-hex
      :pubkey-bytes pk-bytes
      :privkey-bytes sk-bytes
      :keypair {:public pk-bytes :private sk-bytes}
      :mldsa65-keypair (:mldsa65-keypair ed-res)
      :principal-id (:principal-id ed-res)
      :sig-alg (or (:sig-alg ed-res) "ed25519")
      :cert-pem cert-pem
      :key-pem key-pem
      :fingerprint fp
      :ice-creds ice-creds
      :cert-data {:cert cert-pem
                  :key key-pem
                  :fingerprint fp}})))

;; =============================================================================
;; 5. Unified Subnet Runtime Helpers
;; =============================================================================

(defn- get-mem-blob!
  [rt ncid sid now-ms]
  (state-root/swap-transition!
   (:subnet-atom rt)
   (fn [cur]
     (let [r (data/get-blob (get-in cur [:data :blobs]) ncid {:subnet sid :now-ms now-ms})]
       [(assoc-in cur [:data :blobs] (:store r)) r]))))

(defn- resolve-cid-blob-async!
  "Zero-Sync-IO async CID blob resolver: hits in-memory cache synchronously, offloads disk reads to `read-disk-blob-async!`."
  [rt cid now-ms cb]
  (if (or (nil? cid) (str/blank? (str cid)))
    (cb {:ok? false :error :not-found})
    (let [ncid (core-infra/normalize-cid cid)
          inst @(:subnet-atom rt)
          sid (:subnet-id inst)
          denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))]
      (if (contains? denied ncid)
        (cb {:ok? false :denied? true :error :denied-cid :cid ncid})
        (let [r1 (get-mem-blob! rt ncid sid now-ms)]
          (if (:hit? r1)
            (cb {:ok? true
                 :cid ncid
                 :blob (:blob r1)
                 :file-path (node-shell/blob-file-path (:state-dir rt) ncid)})
            (read-disk-blob-async!
             (:state-dir rt) ncid (:shell-atom rt)
             (fn [disk-res]
               (if (:ok? disk-res)
                 (do
                   (swap! (:subnet-atom rt)
                          (fn [cur]
                            (assoc cur :data (:state (data/put-data-blob (:data cur) (:blob disk-res) now-ms)))))
                   (cb {:ok? true
                        :cid ncid
                        :blob (:blob disk-res)
                        :file-path (:path disk-res)}))
                 (cb {:ok? false :error :missing-blob :cid ncid}))))))))))

(defn- resolve-cid-blob!
  [rt cid now-ms]
  (if (or (nil? cid) (str/blank? (str cid)))
    {:ok? false :error :not-found}
    (let [ncid (core-infra/normalize-cid cid)
          inst @(:subnet-atom rt)
          sid (:subnet-id inst)
          denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))]
      (if (contains? denied ncid)
        {:ok? false :denied? true :error :denied-cid :cid ncid}
        (let [r1 (get-mem-blob! rt ncid sid now-ms)]
          (if (:hit? r1)
            {:ok? true
             :cid ncid
             :blob (:blob r1)
             :file-path (node-shell/blob-file-path (:state-dir rt) ncid)}
            (let [disk-res (read-disk-blob! (:state-dir rt) ncid (:shell-atom rt))]
              (if (:ok? disk-res)
                (do
                  (swap! (:subnet-atom rt)
                         (fn [cur]
                           (assoc cur :data (:state (data/put-data-blob (:data cur) (:blob disk-res) now-ms)))))
                  {:ok? true
                   :cid ncid
                   :blob (:blob disk-res)
                   :file-path (:path disk-res)})
                {:ok? false :error :missing-blob :cid ncid}))))))))

(defn- resolve-path-blob!
  [rt path now-ms]
  (let [inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        path-str (str path)
        raw-ptr (or (get-in inst [:data :pointers [(str sid) path-str]])
                    (get-in inst [:pointers [(str sid) path-str]])
                    (get-in inst [:pointers path-str]))
        tombstoned? (boolean (or (contains? (:tombstones inst) path-str)
                                 (contains? (get-in inst [:data :tombstones]) path-str)
                                 (and raw-ptr (nil? (:pointer/target raw-ptr)))))
        denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))
        raw-cid (when-let [t (:pointer/target raw-ptr)] (core-infra/normalize-cid t))
        denied-cid? (boolean (and raw-cid (contains? denied raw-cid)))]
    (if (or tombstoned? denied-cid?)
      {:ok? false :denied? true :tombstoned? tombstoned?
       :error (if tombstoned? :tombstoned :denied-cid) :pointer raw-ptr :cid raw-cid}
      (let [ptr (data/resolve-pointer (:data inst) sid path-str now-ms)]
        (if-not ptr
          {:ok? false :error :not-found}
          (assoc (resolve-cid-blob! rt (:pointer/target ptr) now-ms) :pointer ptr))))))

(defn- load-tls-cert-key-from-disk-or-subnet!
  [rt]
  (let [state-dir (:state-dir rt)
        tls-secret (:tls-secret rt)
        shell-atom (:shell-atom rt)
        ;; 1. Try subnet pointer "tls/current-cert" (Fressian + AES-256-GCM)
        from-subnet
        (when tls-secret
          (try
            (let [res (resolve-path-blob! rt "tls/current-cert" (.now js/Date))]
              (when (:ok? res)
                (let [decoded (fressian/decode-wire (get-in res [:blob :blob/bytes]))
                      cert-pem (:cert-pem decoded)
                      enc-key (:encrypted-key decoded)
                      key-pem (when enc-key (decrypt-tls-key-pem tls-secret enc-key))]
                  (when (and cert-pem key-pem)
                    {:cert-pem cert-pem :key-pem key-pem :source :subnet-fressian}))))
            (catch :default e
              (apply-shell-event! shell-atom {:type :diagnose :reason :tls-subnet-decrypt-failed :detail (.-message e)})
              nil)))
        ;; 2. Try <state-dir>/certs/bundle.edn
        bundle-edn (.join node-path state-dir "certs" "bundle.edn")
        from-bundle
        (when (and (nil? from-subnet) (.existsSync node-fs bundle-edn))
          (try
            (let [m (edn/read-string (.readFileSync node-fs bundle-edn "utf8"))]
              (when (and (:cert-pem m) (:key-pem m))
                {:cert-pem (:cert-pem m) :key-pem (:key-pem m) :source :bundle-edn}))
            (catch :default e
              (apply-shell-event! shell-atom {:type :diagnose :reason :tls-bundle-read-failed :detail (.-message e)})
              nil)))
        ;; 3. Try <state-dir>/certs/fullchain.pem + privkey.pem
        fc-path (.join node-path state-dir "certs" "fullchain.pem")
        pk-path (.join node-path state-dir "certs" "privkey.pem")
        from-pem
        (when (and (nil? from-subnet) (nil? from-bundle)
                   (.existsSync node-fs fc-path) (.existsSync node-fs pk-path))
          (try
            {:cert-pem (.readFileSync node-fs fc-path "utf8")
             :key-pem (.readFileSync node-fs pk-path "utf8")
             :source :pem-files}
            (catch :default e
              (apply-shell-event! shell-atom {:type :diagnose :reason :tls-pem-read-failed :detail (.-message e)})
              nil)))]
    (or from-subnet from-bundle from-pem)))

(defn- maybe-hot-reload-tls!
  [rt ptr]
  (when (and (= "tls/current-cert" (:pointer/path ptr))
             (some? (:pointer/target ptr))
             (:tls-ctx-atom rt)
             (:tls-secret rt))
    (when-let [{:keys [cert-pem key-pem]} (load-tls-cert-key-from-disk-or-subnet! rt)]
      (try
        (let [ctx (.createSecureContext node-tls #js {:cert cert-pem :key key-pem})]
          (reset! (:tls-ctx-atom rt) ctx)
          (reset! (:tls-pem-atom rt) {:cert-pem cert-pem :key-pem key-pem}))
        (catch :default e
          (apply-shell-event! (:shell-atom rt)
                              {:type :diagnose :reason :tls-hot-reload-failed :detail (.-message e)}))))))

(defn- eligible-http-peers
  [config]
  (let [peers (get-in config [:cluster :nodes])
        my-id (or (:node/id config) (:node-id config))]
    (when (map? peers)
      (for [[nid pinfo] peers
            :let [ip (or (:ip4 pinfo) (:ip pinfo) (:host pinfo))
                  port (or (:http-port pinfo) (get-in config [:http :http-port]) 80)]
            :when (and (not= (name (keyword nid)) (when my-id (name (keyword my-id))))
                       (some? ip))]
        {:node-id (keyword nid) :ip ip :port (long port)}))))

(defn- post-to-peer!
  ([peer endpoint headers body-buf shell-atom diag-reason]
   (post-to-peer! peer endpoint headers body-buf shell-atom diag-reason nil))
  ([peer endpoint headers body-buf shell-atom diag-reason opts]
   (let [done? (make-io-cell false)
         finish! (fn [outcome]
                   (when (compare-and-set! done? false true)
                     (when-let [cb (:on-complete opts)]
                       (cb outcome))))
         agent (or (:agent opts) peer-http-agent)]
     (try
       (let [req-opts #js {:hostname (:ip peer)
                           :port (:port peer)
                           :path endpoint
                           :method "POST"
                           :timeout 10000
                           :agent agent
                           :headers (clj->js (assoc headers "Content-Length" (.-length body-buf)))}
             req (.request node-http req-opts
                           (fn [res]
                             (let [sc (.-statusCode res)
                                   ra-hdr (when (.-headers res) (aget (.-headers res) "retry-after"))
                                   ra-ms (when (or (= sc 429) (= sc 503))
                                           (core-infra/compute-retry-after-delay-ms ra-hdr 0))
                                   cls (core-infra/classify-peer-replication-response
                                        {:status sc
                                         :peer (:node-id peer)
                                         :reason diag-reason})]
                               (when-let [diag (:diagnose cls)]
                                 (apply-shell-event! shell-atom diag))
                               (.resume res)
                               (finish! {:ok? (:ok? cls)
                                         :status sc
                                         :retry-after-ms ra-ms}))))]
         (.on req "error"
              (fn [err]
                (let [msg (or (.-message err) (str err))]
                  (when-let [diag (:diagnose (core-infra/classify-peer-replication-response
                                              {:error msg
                                               :peer (:node-id peer)
                                               :reason diag-reason}))]
                    (apply-shell-event! shell-atom diag))
                  (finish! {:ok? false :error msg}))))
         (.on req "timeout"
              (fn []
                (.destroy req)
                (when-let [diag (:diagnose (core-infra/classify-peer-replication-response
                                            {:error "timeout"
                                             :peer (:node-id peer)
                                             :reason diag-reason}))]
                  (apply-shell-event! shell-atom diag))
                (finish! {:ok? false :error "timeout"})))
         (.write req body-buf)
         (.end req))
       (catch :default e
         (let [msg (or (.-message e) (str e))]
           (when-let [diag (:diagnose (core-infra/classify-peer-replication-response
                                       {:error msg
                                        :peer (:node-id peer)
                                        :reason diag-reason}))]
             (apply-shell-event! shell-atom diag))
           (finish! {:ok? false :error msg})))))))

(declare dispatch-peer-replication-effects!)

(defn- schedule-peer-replication-drain!
  [rt delay-ms]
  (let [d (long (max 250 (min 30000 (or delay-ms 2000))))]
    (js/setTimeout
     (fn []
       (let [eff-box (volatile! nil)]
         (swap! runtime-metrics-atom update :peer-replication-queue
                (fn [q]
                  (let [r (core-infra/drain-peer-replication q (.now js/Date))]
                    (vreset! eff-box (:effects r))
                    (:queue r))))
         (dispatch-peer-replication-effects! rt @eff-box)))
     d)))

(defn- dispatch-peer-replication-effects!
  [rt effects]
  (doseq [eff effects]
    (case (:effect eff)
      :diagnose
      (apply-shell-event! (:shell-atom rt) (assoc eff :type :diagnose))

      :dispatch-peer-replication
      (let [{:keys [peer req-id item]} eff
            {:keys [peer-info endpoint headers payload-buf]} item]
        (post-to-peer!
         peer-info endpoint headers payload-buf (:shell-atom rt) :peer-artifact-replicate-failed
         {:agent peer-replication-http-agent
          :on-complete
          (fn [outcome]
            (let [now-ms (.now js/Date)
                  eff-box (volatile! nil)]
              (swap! runtime-metrics-atom update :peer-replication-queue
                     (fn [q]
                       (let [r (core-infra/complete-peer-replication q peer req-id outcome now-ms)]
                         (vreset! eff-box (:effects r))
                         (:queue r))))
              (dispatch-peer-replication-effects! rt @eff-box)
              (when (and (not (:ok? outcome))
                         (seq (get-in @runtime-metrics-atom [:peer-replication-queue :peers peer :pending])))
                (schedule-peer-replication-drain! rt (or (:retry-after-ms outcome) 2000)))))}))

      nil)))

(defn- replicate-artifact-to-peers!
  [rt kind payload-buf headers]
  (when (get-in (:config rt) [:cluster :enabled?] false)
    (let [endpoint (if (= kind :blob) "/artifact/v1/blob" "/artifact/v1/pointer")
          hmac (compute-relay-auth-hmac (:tls-secret rt) endpoint payload-buf)
          hdrs (cond-> (assoc headers "X-Bitecho-Artifact-Replicated" "true")
                 hmac (assoc "X-Bitecho-Artifact-Auth" hmac))
          now-ms (.now js/Date)]
      (doseq [peer (eligible-http-peers (:config rt))]
        (let [peer-id (:node-id peer)
              item {:peer-info peer
                    :endpoint endpoint
                    :headers hdrs
                    :payload-buf payload-buf}
              eff-box (volatile! nil)]
          (swap! runtime-metrics-atom update :peer-replication-queue
                 (fn [q]
                   (let [r (core-infra/enqueue-peer-replication q peer-id item now-ms)]
                     (vreset! eff-box (:effects r))
                     (:queue r))))
          (dispatch-peer-replication-effects! rt @eff-box))))))

(defn- replicate-relay-to-peers!
  [rt endpoint body-buf]
  (let [peers (eligible-http-peers (:config rt))]
    (when (and (or (get-in (:config rt) [:cluster :enabled?] false)
                   (seq peers))
               body-buf
               (pos? (.-length body-buf)))
      (let [hmac (compute-relay-auth-hmac (:tls-secret rt) endpoint body-buf)
            hdrs (cond-> {"Content-Type" "application/json"
                          "X-Bitecho-Relay-Replicated" "true"}
                   hmac (assoc "X-Bitecho-Relay-Auth" hmac))]
        (doseq [peer peers]
          (post-to-peer! peer endpoint hdrs body-buf (:shell-atom rt) :peer-relay-replicate-failed))))))

(defn- submit-subnet-event!
  [rt event]
  (let [res (state-root/swap-transition!
             (:subnet-atom rt)
             (fn [inst]
               (let [r (subnet/reduce-subnet inst event)]
                 [(:state r) r])))
        skip-disk? (boolean (:skip-disk-write? event))
        written-cids (volatile! #{})]
    (when (and (not skip-disk?) (= :put-blob (:type event)) (:blob event))
      (let [cid (core-infra/normalize-cid (:blob/cid (:blob event)))]
        (vswap! written-cids conj cid)
        (write-disk-blob! (:state-dir rt) (:blob event) (:shell-atom rt))))
    (doseq [eff (:effects res)]
      (case (:effect eff)
        :diagnose
        (apply-shell-event! (:shell-atom rt) (assoc eff :type :diagnose))

        :eager-push-blob
        (let [b (:blob eff)
              cid (core-infra/normalize-cid (:blob/cid b))]
          (when (and (not skip-disk?) (not (contains? @written-cids cid)))
            (vswap! written-cids conj cid)
            (write-disk-blob! (:state-dir rt) b (:shell-atom rt)))
          (when-not (:from-peer? event)
            (replicate-artifact-to-peers! rt :blob (u8->buf (:blob/bytes b))
                                          {"Content-Type" (or (:blob/media-type b) "application/octet-stream")
                                           "X-Bitecho-Blob-Cid" (:blob/cid b)})))

        :replicate-pointer
        (let [ptr (:pointer eff)]
          (save-pointers-snapshot! (:state-dir rt) @(:subnet-atom rt) (:shell-atom rt))
          (maybe-hot-reload-tls! rt ptr)
          (when-not (:from-peer? event)
            (replicate-artifact-to-peers! rt :pointer (.from js/Buffer (pr-str ptr) "utf8")
                                          {"Content-Type" "application/edn"})))

        :policy-updated
        (save-pointers-snapshot! (:state-dir rt) @(:subnet-atom rt) (:shell-atom rt))

        nil))
    res))

;; =============================================================================
;; 6. Authoritative UDP DNS Server (`node:dgram` + `bitecho.core.protocol.dns`)
;; =============================================================================

(defn- hydrate-cold-dns-blobs!
  [rt now-ms]
  (let [inst @(:subnet-atom rt)
        sid (:subnet-id inst)
        ptrs (get-in inst [:data :pointers] {})
        blobs (get-in inst [:data :blobs :entries] {})]
    (doseq [[[psub ppath] ptr] ptrs
            :let [cid (:pointer/target ptr)]
            :when (and (= psub sid)
                       cid
                       (or (str/starts-with? ppath "dns/")
                           (str/starts-with? ppath "acme/challenge/"))
                       (nil? (get-in blobs [cid :bytes])))]
      (resolve-path-blob! rt ppath now-ms))))

(defn- start-dns-server!
  [config rt on-ready]
  (let [shell-atom (init-cursor! runtime-metrics-atom [:subsystems :dns-shell] (core-infra/init-shell-state :dns-shell))
        _ (apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        bind-ip (get-in config [:dns :bind-ip] "0.0.0.0")
        bind-port (long (get-in config [:dns :port] 53))
        limiter-atom (init-cursor! runtime-metrics-atom [:subsystems :dns-limiter] (dns-proto/init-limiter {:capacity 40.0 :refill-per-sec 20.0}))
        sock (.createSocket node-dgram #js {:type "udp4" :reuseAddr true})]
    (.on sock "message"
         (fn [msg rinfo]
           (let [client-ip (or (.-address rinfo) "127.0.0.1")
                 client-port (.-port rinfo)
                 subnet-key (dns-proto/ip->subnet-key client-ip)
                 now-ms (.now js/Date)
                 allowed? (state-root/swap-transition!
                           limiter-atom
                           (fn [st]
                             (let [r (dns-proto/check-and-consume st subnet-key 1.0 now-ms)]
                               [(:state r) (:allowed? r)])))]
             (if-not allowed?
               (apply-shell-event! shell-atom {:type :drop :reason :dns-rrl-rate-limited :detail subnet-key})
               (try
                 (let [q-pkt (dns-proto/decode-packet (buf->u8 msg))
                       _ (hydrate-cold-dns-blobs! rt now-ms)
                       resp-pkt (dns-proto/resolve-query config @(:subnet-atom rt) q-pkt now-ms)
                       resp-bytes (dns-proto/encode-packet resp-pkt {:max-bytes 512})]
                   (.send sock (u8->buf resp-bytes) client-port client-ip))
                 (catch :default e
                   (apply-shell-event! shell-atom {:type :drop :reason :dns-udp-formerr :detail (.-message e)})
                   (when-let [id (:id (ex-data e))]
                     (try
                       (let [err-resp (dns-proto/encode-packet {:id id :qr? true :opcode 0 :aa? false :tc? false :rd? false :ra? false :rcode :formerr :questions []})]
                         (.send sock (u8->buf err-resp) client-port client-ip))
                       (catch :default _ nil)))))))))
    (.on sock "error"
         (fn [err]
           (apply-shell-event! shell-atom {:type :diagnose :reason :dns-socket-error :detail (.-message err)})))
    (.bind sock bind-port bind-ip
           (fn []
             (let [bound-port (.-port (.address sock))]
               (apply-shell-event! shell-atom {:type :started :generation gen :resources {:sock sock}})
               (on-ready {:shell-atom shell-atom
                          :udp-port bound-port
                          :stop-fn (fn []
                                     (apply-shell-event! shell-atom {:type :stop}
                                                         (fn [{:keys [sock]}]
                                                           (when sock (try (.close sock) (catch :default _ nil))))))}))))))

(defn- start-stun-server!
  "Starts an RFC 5389 UDP STUN Binding responder (`node:dgram`, default UDP `:3478`)
   for Bitecho bootstrap/home nodes (P2P scope #3). Delegates every datagram purely to
   `bitecho.core.protocol.stun/handle-stun-binding-request` with per-subnet rate limiting
   and counted Rule 5 `:diagnose` effects."
  [config _rt on-ready]
  (let [shell-atom (init-cursor! runtime-metrics-atom [:subsystems :stun-shell] (core-infra/init-shell-state :stun-shell))
        _ (apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        bind-ip (or (get-in config [:stun :bind-ip]) (get-in config [:dns :bind-ip]) "0.0.0.0")
        bind-port (long (or (get-in config [:stun :port]) (:stun-port config) stun-proto/default-stun-port))
        limiter-atom (init-cursor! runtime-metrics-atom [:subsystems :stun-limiter] (dns-proto/init-limiter {:capacity 40.0 :refill-per-sec 20.0}))
        sock (.createSocket node-dgram #js {:type "udp4" :reuseAddr true})
        ready-called? (volatile! false)
        emit-ready! (fn [handle]
                      (when-not @ready-called?
                        (vreset! ready-called? true)
                        (on-ready handle)))]
    (.on sock "message"
         (fn [msg rinfo]
           (let [client-ip (or (.-address rinfo) "127.0.0.1")
                 client-port (.-port rinfo)
                 subnet-key (dns-proto/ip->subnet-key client-ip)
                 now-ms (.now js/Date)
                 allowed? (state-root/swap-transition!
                           limiter-atom
                           (fn [st]
                             (let [r (dns-proto/check-and-consume st subnet-key 1.0 now-ms)]
                               [(:state r) (:allowed? r)])))]
             (if-not allowed?
               (apply-shell-event! shell-atom {:type :drop :reason :stun-rate-limited :detail subnet-key})
               (let [res (stun-proto/handle-stun-binding-request
                          (buf->u8 msg) {:ip client-ip :port client-port})]
                 (if (:ok? res)
                   (try
                     (.send sock (u8->buf (:response res)) client-port client-ip)
                     (catch :default e
                       (apply-shell-event! shell-atom {:type :diagnose :reason :stun-send-error :detail (.-message e)})))
                   (apply-shell-event! shell-atom {:type :drop :reason :stun-invalid-request :detail (name (or (:error res) :invalid))})))))))
    (.on sock "error"
         (fn [err]
           (apply-shell-event! shell-atom {:type :diagnose :reason :stun-socket-error :detail (.-message err)})
           (try (.close sock) (catch :default _ nil))
           (emit-ready! {:shell-atom shell-atom
                         :udp-port 0
                         :error (.-message err)
                         :stop-fn (fn [] nil)})))
    (.bind sock bind-port bind-ip
           (fn []
             (let [bound-port (.-port (.address sock))]
               (apply-shell-event! shell-atom {:type :started :generation gen :resources {:sock sock}})
               (emit-ready! {:shell-atom shell-atom
                             :udp-port bound-port
                             :stop-fn (fn []
                                        (apply-shell-event! shell-atom {:type :stop}
                                                            (fn [{:keys [sock]}]
                                                              (when sock (try (.close sock) (catch :default _ nil))))))}))))))

;; =============================================================================
;; 7. HTTP / HTTPS / Relay / Artifact / Static / CONNECT Server
;; =============================================================================

(defn- read-req-body-bounded!
  [req max-bytes cb]
  (let [chunks #js []
        total (volatile! 0)
        done? (volatile! false)]
    (.on req "data"
         (fn [chunk]
           (when-not @done?
             (let [n (+ @total (.-length chunk))]
               (if (> n max-bytes)
                 (do
                   (vreset! done? true)
                   (cb nil true))
                 (do
                   (vreset! total n)
                   (.push chunks chunk)))))))
    (.on req "end"
         (fn []
           (when-not @done?
             (vreset! done? true)
             (cb (.concat js/Buffer chunks) false))))
    (.on req "error"
         (fn [_]
           (when-not @done?
             (vreset! done? true)
             (cb nil false))))))

(defn- stream-buf-response!
  "Streams `buf` to HTTP `res` in 64 KiB chunks honoring `res.write` backpressure (`drain`)
   when larger than 256 KiB, avoiding single-shot large-buffer stalls across `:443` passthrough."
  [^js res ^js buf]
  (let [total (.-length buf)]
    (if (<= total 262144)
      (.end res buf)
      (let [chunk-sz 65536
            pos (volatile! 0)
            closed? (volatile! false)]
        (.once res "close" (fn [] (vreset! closed? true)))
        (.once res "error" (fn [] (vreset! closed? true)))
        ((fn write-next! []
           (when-not @closed?
             (loop []
               (let [off @pos]
                 (if (>= off total)
                   (.end res)
                   (let [end (min total (+ off chunk-sz))
                         slice (.subarray buf off end)]
                     (vreset! pos end)
                     (if (.write res slice)
                       (recur)
                       (.once res "drain" write-next!)))))))))))))

(defn- send-json!
  [res status obj]
  (when (>= (long status) 500)
    (swap! runtime-metrics-atom update :http-5xx-count (fnil inc 0)))
  (let [body (js/JSON.stringify (clj->js obj))
        buf (.from js/Buffer body "utf8")]
    (.writeHead res status #js {"Content-Type" "application/json; charset=utf-8"
                                "Content-Length" (.-length buf)
                                "Access-Control-Allow-Origin" "*"
                                "Access-Control-Allow-Methods" "GET, HEAD, POST, OPTIONS"})
    (.end res buf)))

(defn- send-text!
  [res status text method]
  (when (>= (long status) 500)
    (swap! runtime-metrics-atom update :http-5xx-count (fnil inc 0)))
  (let [buf (.from js/Buffer (str text) "utf8")]
    (.writeHead res status #js {"Content-Type" "text/plain; charset=utf-8"
                                "Content-Length" (.-length buf)})
    (if (= method "HEAD")
      (.end res)
      (.end res buf))))

(defn- get-header
  [req k]
  (let [v (aget (.-headers req) (str/lower-case k))]
    (if (array? v) (aget v 0) v)))

(defn- current-month-key []
  (let [d (js/Date.)
        y (.getUTCFullYear d)
        m (inc (.getUTCMonth d))]
    (str y "-" (if (< m 10) (str "0" m) m))))

(defn- current-finalized-epoch
  "Returns the live consensus finalized epoch from the embedded validator state,
   falling back to `(:state-atom rt)` or `(:epoch-atom rt)` if standalone
   (fixes BIP-018-SOAK-F2 follower lag and standalone validator nil `:epoch-atom`)."
  [rt]
  (let [vnode (:validator-node rt)
        vst (when (and vnode (:state-atom vnode)) @(:state-atom vnode))
        rst (when-let [sa (:state-atom rt)] @sa)
        v-fin (long (or (:last-executed-finalized-epoch vst)
                        (:finalized-epoch vst)
                        (:last-executed-finalized-epoch rst)
                        (:finalized-epoch rst)
                        0))
        rt-ep (long (or (when-let [ea (:epoch-atom rt)] @ea) 0))]
    (max v-fin rt-ep)))

(defn- count-proc-self-fds []
  (try
    (when (.existsSync node-fs "/proc/self/fd")
      (alength (.readdirSync node-fs "/proc/self/fd")))
    (catch :default _ nil)))

(defn- count-tcp-socket-wraps []
  (try
    (when (fn? (aget js/process "_getActiveHandles"))
      (let [handles (.call (aget js/process "_getActiveHandles") js/process)]
        (count (filter (fn [h]
                         (let [ctor (some-> h .-constructor .-name)]
                           (or (= ctor "Socket") (= ctor "TCPSocketWrap"))))
                       (array-seq handles)))))
    (catch :default _ nil)))

(declare snapshot-scratch-writer measure-ab-bytes-dedup sample-or-init-runtime-baseline-ab-bytes maybe-refresh-post-gc-anchor!)

(defn- build-statusz-payload
  [rt limiter-atom http-shell-atom dns-shell-atom smtp-shell-atom]
  (let [sub @(:subnet-atom rt)
        le (:leader-election sub)
        fin-ep (current-finalized-epoch rt)
        egress (long (get-in @limiter-atom [:egress-by-month (current-month-key)] 0))
        mem-raw (try
                  (let [m (.memoryUsage js/process)]
                    {:rss-bytes (.-rss m)
                     :heap-used-bytes (.-heapUsed m)
                     :heap-total-bytes (.-heapTotal m)
                     :external-bytes (.-external m)
                     :array-buffers-bytes (.-arrayBuffers m)})
                  (catch :default _ nil))
        max-old-space-mb (sample-v8-max-old-space-mb)
        rt-metrics @runtime-metrics-atom
        pt-reg (:passthrough-registry rt-metrics)
        blob-store (get-in sub [:data :blobs])
        vnode (:validator-node rt)
        missing-sources (make-io-cell [])
        record-missing! (fn [src-kw]
                          (swap! missing-sources conj src-kw)
                          (when-let [sra (:state-root-atom rt)]
                            (swap! sra
                                   (fn [r]
                                     (-> r
                                         (update-in [:shell/telemetry :diagnostics :telemetry-source-missing] (fnil inc 0))
                                         (update-in [:shell/telemetry :diagnostics :missing-sources]
                                                    (fn [v]
                                                      (let [cur (vec (or v []))]
                                                        (if (some #{src-kw} cur) cur (conj cur src-kw)))))))))
                          nil)
        agent-conns-cnt (if (and vnode (:agent-conns vnode))
                          (count @(:agent-conns vnode))
                          (record-missing! :validator/agent-conns))
        live-agent-conns-cnt (if (and vnode (:agent-conns vnode))
                               (core-mesh/live-agent-conns-count @(:agent-conns vnode))
                               0)
        ice-pwds-cnt (if (and vnode (:peer-ice-pwds vnode))
                       (let [pwds @(:peer-ice-pwds vnode)]
                         (if (and (map? pwds) (contains? pwds :order))
                           (count (:order pwds))
                           (count pwds)))
                       (record-missing! :validator/peer-ice-pwds))
        relay-q-bytes (if-let [ra (:relay-atom rt)]
                        (long (relay/total-queued-bytes @ra))
                        (record-missing! :relay/queue-bytes))
        hot-blob-bytes (if (and (map? blob-store) (number? (:hot-bytes blob-store)))
                         (long (:hot-bytes blob-store))
                         (record-missing! :subnet/hot-blob-cache-bytes))
        dc-q-bytes (if vnode
                     (let [sum-attr (fn [obj]
                                      (if obj
                                        (long (or (:total-bytes (try (api/memory-attribution obj) (catch :default _ nil))) 0))
                                        0))
                           peer-sum (reduce + 0 (map (fn [c] (sum-attr (:node c)))
                                                     (status-core/active-conn-entries (when (:peer-conns vnode) @(:peer-conns vnode)))))
                           agent-sum (reduce + 0 (map (fn [c] (sum-attr (:node c)))
                                                      (status-core/active-conn-entries (when (:agent-conns vnode) @(:agent-conns vnode)))))
                           lst-sum (+ (sum-attr (:agent-listener vnode))
                                      (sum-attr (:agent-tcp-listener vnode)))]
                       (+ peer-sum agent-sum lst-sum))
                     (record-missing! :validator/datachannel-queue-bytes))
        ab-now-ms (.now js/Date)
        ab-cached (status-core/resolve-ab-dedup-cache
                   rt-metrics
                   ab-now-ms
                   {:ttl-ms status-core/default-ab-dedup-ttl-ms})
        scratch-ab-bytes (long (fressian/writer-capacity-bytes snapshot-scratch-writer))
        [st-ab-bytes dc-total-ab-bytes]
        (if (:hit? ab-cached)
          (do
            (swap! runtime-metrics-atom
                   status-core/transition-full-node-runtime-metrics
                   {:type :ab-dedup-cache-hit})
            [(:st-ab-bytes ab-cached) (:dc-total-ab-bytes ab-cached)])
          (let [seen-abs (js/Set.)
                st-b (measure-ab-bytes-dedup
                      seen-abs
                      [(when (and vnode (:state-atom vnode)) @(:state-atom vnode))
                       (when-let [sa (:subnet-atom rt)] @sa)])
                dc-roots (when vnode
                           (let [extract-node (fn [n]
                                                (when n
                                                  [(:state-atom n) (:deframer-atom n)]))
                                 extract-listener (fn [lst]
                                                    (when lst
                                                      (if-let [rt-atom (:routing-table lst)]
                                                        (mapcat extract-node (vals @rt-atom))
                                                        (extract-node lst))))
                                 live-agents (status-core/active-conn-entries
                                              (when (:agent-conns vnode) @(:agent-conns vnode)))
                                 live-peers (status-core/active-conn-entries
                                             (when (:peer-conns vnode) @(:peer-conns vnode)))]
                             (concat
                              (mapcat (fn [c] (extract-node (:node c))) live-agents)
                              (mapcat (fn [c] (extract-node (:node c))) live-peers)
                              (extract-listener (:agent-listener vnode))
                              (extract-listener (:agent-tcp-listener vnode)))))
                dc-b (measure-ab-bytes-dedup seen-abs dc-roots)]
            (swap! runtime-metrics-atom
                   status-core/transition-full-node-runtime-metrics
                   {:type :ab-dedup-cache-store
                    :st-ab-bytes st-b
                    :dc-total-ab-bytes dc-b
                    :now-ms ab-now-ms})
            [st-b dc-b]))
        dc-sess-ab-bytes (max 0 (- dc-total-ab-bytes (long (or dc-q-bytes 0))))
        tls-ab-bytes (long (or (:tls-static-ab-bytes rt-metrics) 0))
        app-buckets-sum (+ (long (or hot-blob-bytes 0))
                           (long (or relay-q-bytes 0))
                           (long (or dc-q-bytes 0))
                           scratch-ab-bytes
                           st-ab-bytes
                           dc-sess-ab-bytes
                           tls-ab-bytes)
        ;; On first boot, run GC before measuring node_runtime_baseline_ab_bytes so boot garbage isn't baked in
        _ (when (nil? (:runtime-baseline-ab @runtime-metrics-atom))
            (let [gc-fn (aget js/globalThis "gc")]
              (when (fn? gc-fn)
                (try (gc-fn) (catch :default _ nil)))))
        read-mem (fn []
                   (try
                     (let [m (.memoryUsage js/process)]
                       {:rss-bytes (.-rss m)
                        :heap-used-bytes (.-heapUsed m)
                        :heap-total-bytes (.-heapTotal m)
                        :external-bytes (.-external m)
                        :array-buffers-bytes (.-arrayBuffers m)})
                     (catch :default _ nil)))
        ;; Sample process.memoryUsage AFTER measuring app buckets so attributed <= array_buffers_bytes (Axiom L3)
        mem-raw0 (or (read-mem) mem-raw)
        memory0 (core-infra/normalize-memory-telemetry mem-raw0)
        runtime-base-ab (sample-or-init-runtime-baseline-ab-bytes
                         (when mem-raw0 (:array-buffers-bytes memory0))
                         app-buckets-sum)
        runtime-base-ab-eff0 (if mem-raw0
                               (min runtime-base-ab
                                    (max 0 (- (long (or (:array-buffers-bytes memory0) 0)) app-buckets-sum)))
                               runtime-base-ab)
        live-attr-sum0 (+ app-buckets-sum runtime-base-ab-eff0)
        gc-anchor (maybe-refresh-post-gc-anchor! live-attr-sum0 (when mem-raw0 (:array-buffers-bytes memory0)))
        ;; Re-read arrayBuffers after anchor refresh in case periodic GC just ran
        mem-raw (or (read-mem) mem-raw0)
        memory (core-infra/normalize-memory-telemetry mem-raw)
        ;; During the first 90s post-boot, if a fresh post-GC anchor just ran, allow lazy Node I/O
        ;; allocPool/libuv recv slabs to warm up into the baseline (hard-capped at 384 KiB, then frozen forever).
        runtime-base-ab (sample-or-init-runtime-baseline-ab-bytes
                         (when mem-raw (:array-buffers-bytes memory))
                         app-buckets-sum
                         (true? (:just-ran-gc? gc-anchor)))
        runtime-base-ab-eff (if mem-raw
                              (min runtime-base-ab
                                   (max 0 (- (long (or (:array-buffers-bytes memory) 0)) app-buckets-sum)))
                              runtime-base-ab)
        live-attr-sum (+ app-buckets-sum runtime-base-ab-eff)
        pending-gc-ab (state-root/compute-v8-pending-gc-ab-bytes
                       (when mem-raw (:array-buffers-bytes memory))
                       live-attr-sum
                       gc-anchor)
        mem-acct (state-root/compute-memory-accounting
                  {:rss-bytes (when mem-raw (:rss-bytes memory))
                   :heap-total-bytes (when mem-raw (:heap-total-bytes memory))
                   :external-bytes (when mem-raw (:external-bytes memory))
                   :array-buffers-bytes (when mem-raw (:array-buffers-bytes memory))}
                  {:hot-blob-cache-bytes hot-blob-bytes
                   :relay-queue-bytes relay-q-bytes
                   :datachannel-queue-bytes dc-q-bytes
                   :snapshot-scratch-ab-bytes scratch-ab-bytes
                   :state-machine-ab-bytes st-ab-bytes
                   :datachannel-session-ab-bytes dc-sess-ab-bytes
                   :tls-http-static-ab-bytes tls-ab-bytes
                   :node-runtime-baseline-ab-bytes runtime-base-ab-eff
                   :v8-pending-gc-ab-bytes pending-gc-ab})
        hyst (state-root/evaluate-attribution-gap-hysteresis
              (boolean (:attr-gap-hysteresis-high? @runtime-metrics-atom))
              (:unattributed-ab-pct mem-acct))
        _ (swap! runtime-metrics-atom
                 status-core/transition-full-node-runtime-metrics
                 {:type :set-attr-gap-hysteresis :high? (:high? hyst)})
        _ (when (:emit-diag? hyst)
            (doseq [eff (:effects mem-acct)]
              (log-diagnostic! eff)))
        _ (doseq [ms (:missing-sources mem-acct)]
            (record-missing! ms))
        all-missing (vec (distinct @missing-sources))
        telem-missing-cnt (long (or (when-let [sra (:state-root-atom rt)]
                                      (get-in @sra [:shell/telemetry :diagnostics :telemetry-source-missing]))
                                    (count all-missing)))
        os-thresh-counts (get-in rt-metrics [:os-threshold-state :counts])
        base {:ok true
              :runtime "nodejs"
              :version full-node-version
              :node_id (name (or (:node-id rt) :ns3))
              :role (name (or (:role le) :standalone))
              :leader (str (or (:leader-id le) :none))
              :term (long (or (:term le) 0))
              :epoch fin-ep
              :finalized_epoch fin-ep
              :healthy (count (or (:healthy-nodes le) #{}))
              :egress_bytes egress
              :pointer_count (count (get-in sub [:data :pointers]))
              :memory (let [heap-spaces (sample-v8-heap-space-statistics)]
                        (cond-> (assoc memory
                                       :gc_pause_ms (long (:last-gc-pause-ms rt-metrics 0))
                                       :array_buffers_bytes (:array-buffers-bytes memory)
                                       :external_bytes (:external-bytes memory))
                          (number? max-old-space-mb) (assoc :max_old_space_mb max-old-space-mb)
                          (seq heap-spaces) (assoc :heap_spaces heap-spaces)))
              :passthrough {:active_pairs (count (:active-pairs pt-reg))
                            :draining_pairs (count (:draining-order pt-reg))
                            :active_drain_timers (long (:active-timers pt-reg 0))
                            :tcp_socket_wraps (count-tcp-socket-wraps)
                            :open_fds (count-proc-self-fds)}
              :security_flags (let [cfg (:config rt)
                                    sid (or (:subnet-id cfg) (:subnet-id rt) (:subnet-id sub) "devnet.bitecho.org")
                                    dac-anchors (or (:trusted-dac-anchors cfg) (:trusted-dac-anchors rt))
                                    deploy-auths (or (:trusted-deploy-authorities cfg) (:trusted-deploy-authorities rt))
                                    pin-ver (or (:pin-version cfg) (:pin-version rt))
                                    auto-upd (or (:auto-update-pointer cfg) (:auto-update-pointer rt))]
                                (flags/security-flags->wire
                                 (flags/build-security-flags-echo
                                  {:subnet-id sid
                                   :subnet-id-overridden? (boolean (and (some? (:subnet-id cfg))
                                                                        (not= (:subnet-id cfg) "devnet.bitecho.org")))
                                   :trusted-dac-anchors dac-anchors
                                   :trusted-dac-anchors-provenance (if (seq dac-anchors) :config :default)
                                   :trusted-deploy-authorities deploy-auths
                                   :pin-version pin-ver
                                   :auto-update-pointer auto-upd
                                   :keystore-security-tier (or (:keystore-security-tier rt) :legacy-file-0600)
                                   :principal-id (or (:principal-id cfg) (:principal-id rt))
                                   :sig-alg (or (:sig-alg cfg) (:sig-alg rt))
                                   :require-pqc-identity? (boolean (or (:require-pqc-identity? cfg) (:require-pqc-identity? rt)))
                                   :require-pqc? (boolean (or (:require-pqc? cfg) (:require-pqc? rt)))
                                   :require-pqc-validator-qc? (boolean (or (:require-pqc-validator-qc? cfg)
                                                                           (get-in cfg [:validator :require-pqc-validator-qc?])
                                                                           (:require-pqc-validator-qc? rt)))
                                   :validator-pqc-qc-ready? (boolean
                                                             (and (:mldsa65-ready? rt)
                                                                  (seq (or (:validator-keys cfg)
                                                                           (get-in cfg [:validator :validator-keys])
                                                                           (when-let [sa (get-in rt [:validator-node :state-atom])]
                                                                             (:validator-keys @sa))))))
                                   :envelope-v2-read? (let [live-st (when-let [sa (or (when vnode (:state-atom vnode)) (:state-atom rt))]
                                                                      @sa)
                                                            pol (core-infra/resolve-full-node-effective-env2-policy rt live-st cfg)]
                                                        (boolean (:envelope-v2-read? pol true)))
                                   :envelope-v2-emit? (let [live-st (when-let [sa (or (when vnode (:state-atom vnode)) (:state-atom rt))]
                                                                      @sa)
                                                            pol (core-infra/resolve-full-node-effective-env2-policy rt live-st cfg)]
                                                        (boolean (:envelope-v2-emit? pol false)))
                                   :envelope-v2-pin-enforce? (let [live-st (when-let [sa (or (when vnode (:state-atom vnode)) (:state-atom rt))]
                                                                             @sa)
                                                                   pol (core-infra/resolve-full-node-effective-env2-policy rt live-st cfg)]
                                                               (boolean (:envelope-v2-pin-enforce? pol false)))
                                   :envelope-v2-pin-persist? (let [live-st (when-let [sa (or (when vnode (:state-atom vnode)) (:state-atom rt))]
                                                                             @sa)
                                                                   pol (core-infra/resolve-full-node-effective-env2-policy rt live-st cfg)]
                                                               (boolean (:envelope-v2-pin-persist? pol false)))})))
              :config_pointer (when-let [sa (or (when vnode (:state-atom vnode)) (:state-atom rt))]
                                (deploy/statusz-config-pointer-summary @sa))
              :diagnostics {:runtime (core-infra/shell-status-summary @(:shell-atom rt))
                            :http (when http-shell-atom (core-infra/shell-status-summary @http-shell-atom))
                            :dns (when dns-shell-atom (core-infra/shell-status-summary @dns-shell-atom))
                            :smtp (when smtp-shell-atom (core-infra/shell-status-summary @smtp-shell-atom))
                            :event_loop_lag_high (long (get-in rt-metrics [:diagnostics :event-loop-lag-high] 0))
                            :snapshot_encode_slow (long (get-in rt-metrics [:diagnostics :snapshot-encode-slow] 0))
                            :snapshot_encode_cpu_ms (long (or (:snapshot-encode-cpu-ms rt-metrics) 0))
                            :snapshot_encode_wall_ms (long (or (:snapshot-encode-wall-ms rt-metrics) 0))
                            :snapshot_shutdown_flush_skipped_fresh (long (get-in rt-metrics [:diagnostics :snapshot-shutdown-flush-skipped-fresh] 0))
                            :snapshot_orphan_tmp_cleaned (long (get-in rt-metrics [:diagnostics :snapshot-orphan-tmp-cleaned] 0))
                            :agent_conn_idle_reaped (long (get-in rt-metrics [:diagnostics :agent-conn-idle-reaped] 0))
                            :ab_dedup_cache_hits (long (get-in @runtime-metrics-atom [:diagnostics :ab-dedup-cache-hits] 0))
                            :ab_dedup_cache_misses (long (get-in @runtime-metrics-atom [:diagnostics :ab-dedup-cache-misses] 0))
                            :telemetry_source_missing telem-missing-cnt
                            :missing_sources (mapv #(if (keyword? %) (subs (str %) 1) (str %)) all-missing)}}]
    (status-core/merge-full-node-statusz-contract
     base
     {:runtime :full-node
      :lock-state (:lock-state rt)
      :max-old-space-mb max-old-space-mb
      :os (:os-telemetry rt-metrics)
      :os-threshold-counts os-thresh-counts
      :off-heap-attribution {:agent-conns-count agent-conns-cnt
                             :peer-ice-pwds-count ice-pwds-cnt
                             :passthrough-active-pairs (count (:active-pairs pt-reg))
                             :hot-blob-cache-bytes hot-blob-bytes
                             :relay-queue-bytes relay-q-bytes
                             :datachannel-queue-bytes dc-q-bytes
                             :snapshot-scratch-ab-bytes scratch-ab-bytes
                             :state-machine-ab-bytes st-ab-bytes
                             :datachannel-session-ab-bytes dc-sess-ab-bytes
                             :tls-http-static-ab-bytes tls-ab-bytes
                             :node-runtime-baseline-ab-bytes (:node-runtime-baseline-ab-bytes mem-acct)
                             :v8-pending-gc-ab-bytes (:v8-pending-gc-ab-bytes mem-acct)
                             :attributed-array-buffers-bytes (:attributed-array-buffers-bytes mem-acct)
                             :array-buffers-bytes (when mem-raw (:array-buffers-bytes memory))
                             :external-bytes (when mem-raw (:external-bytes memory))
                             :unattributed-array-buffers-bytes (:unattributed-array-buffers-bytes mem-acct)
                             :unattributed-ab-pct (:unattributed-ab-pct mem-acct)
                             :unattributed-rss-bytes-heuristic (:unattributed-rss-bytes-heuristic mem-acct)
                             :missing-sources all-missing}
      :storage {:state-bytes (long (:last-snapshot-bytes rt-metrics 0))
                :cache-bytes (long (or hot-blob-bytes 0))
                :cache-entries (count (or (:entries blob-store) {}))
                :cache-budget-bytes (long (or (:max-hot-bytes blob-store) 0))}
      :defense (defense/defense-status-summary
                 (:defense-state rt-metrics)
                 {:relay-legs-active (long (or live-agent-conns-cnt 0))
                  :now-ms (.now js/Date)})
      :storage-rpc-metering (transport-rpc/storage-metering-status-summary
                             (if-let [ma (:storage-metering-atom rt)] @ma (:default-storage-metering rt-metrics))
                             (transport-rpc/resolve-storage-metering-policy (:config rt))
                             (if-let [va (:voucher-ledger-atom rt)] @va (:default-voucher-ledger rt-metrics)))
      :latency {:event-loop-lag-ms (:loop-lag-samples rt-metrics)
                :snapshot-encode-ms (:snapshot-encode-samples rt-metrics)}})))

(defn- resolve-safe-content-root-async!
  "Zero-Sync-IO async static content-root file resolver via `fs.promises`, invoking `(cb result-map)`."
  [content-root req-path cb]
  (if-not (and (string? content-root) (not (str/blank? content-root)))
    (cb {:ok? false :error :not-found})
    (let [subpath (core-infra/sanitize-web-subpath req-path)]
      (if (nil? subpath)
        (cb {:ok? false :error :forbidden})
        (-> (.realpath node-fsp content-root)
            (.then (fn [root-real]
                     (let [cand (.resolve node-path root-real (if (str/blank? subpath) "." subpath))]
                       (if (and (not= cand root-real)
                                (not (str/starts-with? cand (str root-real (.-sep node-path)))))
                         (js/Promise.resolve {:ok? false :error :forbidden})
                         (-> (.realpath node-fsp cand)
                             (.then (fn [real-p]
                                      (if (and (not= real-p root-real)
                                               (not (str/starts-with? real-p (str root-real (.-sep node-path)))))
                                        (js/Promise.resolve {:ok? false :error :forbidden})
                                        (-> (.stat node-fsp real-p)
                                            (.then (fn [st]
                                                     (cond
                                                       (.isFile st) (js/Promise.resolve real-p)
                                                       (.isDirectory st)
                                                       (let [idx-html (.join node-path real-p "index.html")
                                                             idx-md (.join node-path real-p "index.md")]
                                                         (-> (.access node-fsp idx-html)
                                                             (.then (fn [_] idx-html))
                                                             (.catch (fn [_]
                                                                       (-> (.access node-fsp idx-md)
                                                                           (.then (fn [_] idx-md))
                                                                           (.catch (fn [_] nil)))))))
                                                       :else (js/Promise.resolve nil))))
                                            (.then (fn [target-f]
                                                     (if-not target-f
                                                       (js/Promise.resolve {:ok? false :error :not-found})
                                                       (-> (.readFile node-fsp target-f)
                                                           (.then (fn [buf]
                                                                    (let [cid (sha256-buf-hex buf)
                                                                          ct (core-infra/content-type-for-file (.basename node-path target-f))]
                                                                      {:ok? true
                                                                       :file-path target-f
                                                                       :blob {:blob/cid cid
                                                                              :blob/media-type ct
                                                                              :blob/bytes (buf->u8 buf)}}))))))))))))))))
            (.then (fn [res] (cb res)))
            (.catch (fn [_] (cb {:ok? false :error :not-found}))))))))

(defn- parse-release-pointer-payload
  [bs]
  (let [s (fressian/bytes->utf8 bs)
        parsed (or (try (js->clj (js/JSON.parse s)) (catch :default _ nil))
                   (try (edn/read-string s) (catch :default _ nil)))]
    (when (map? parsed)
      (let [rel (or (:release parsed) (get parsed "release"))
            env (or (:envelope parsed) (get parsed "envelope"))]
        (when (and (map? rel) (map? env))
          {:release rel :envelope env})))))

(defn- hydrate-release-blobs!
  [rt release now-ms]
  (let [hdr-cid (or (:headers-config-cid release) (get release "headers_config_cid") (get release "headers-config-cid"))
        assets (or (:assets release) (get release "assets") {})
        asset-cids (keep (fn [[_ v]] (when (map? v) (or (:cid v) (get v "cid")))) assets)
        all-cids (distinct (remove nil? (cons hdr-cid asset-cids)))]
    (reduce (fn [acc cid]
              (let [res (resolve-cid-blob! rt cid now-ms)]
                (if-let [bs (and (:ok? res) (get-in res [:blob :blob/bytes]))]
                  (assoc acc (str/lower-case (str/trim (str cid))) bs)
                  acc)))
            {}
            all-cids)))

(defn- resolve-app-release-asset!
  [rt req-path now-ms]
  (let [ar-atom (:app-release-atom rt)
        ptr-res (resolve-path-blob! rt "web/app/release" now-ms)]
    (cond
      (nil? ar-atom)
      {:ok? false :fallback? true}

      (and (not (:ok? ptr-res))
           (nil? (:active-release @ar-atom)))
      {:ok? false :fallback? true}

      :else
      (do
        (when (:ok? ptr-res)
          (when-let [{:keys [release envelope]} (parse-release-pointer-payload (get-in ptr-res [:blob :blob/bytes]))]
            (let [cur-cid (get-in @ar-atom [:active-release :release-cid])
                  cand-cid (app-release/release-cid release)]
              (when (not= cand-cid cur-cid)
                (let [blobs (hydrate-release-blobs! rt release now-ms)
                      effs (state-root/swap-transition!
                            ar-atom
                            (fn [st]
                              (app-release/transition st {:type :apply-release
                                                          :generation (:generation st 0)
                                                          :release release
                                                          :envelope envelope
                                                          :blobs blobs})))]
                  (doseq [eff effs]
                    (when (= :diagnose (:type eff))
                      (apply-shell-event! (:shell-atom rt)
                                          {:type :diagnose
                                           :reason (or (:kind eff) :app-release-diagnose)
                                           :detail (:reason eff)}))))))))
        (let [st @ar-atom
              active (:active-release st)]
          (if-not active
            {:ok? false :status 503 :error (or (:last-error st) :release-not-active)}
            (let [asset-key (app-release/sanitize-app-asset-key req-path)
                  asset-cid (when asset-key (get-in active [:assets asset-key :cid]))
                  blobs (if asset-cid
                          (let [r (resolve-cid-blob! rt asset-cid now-ms)]
                            (if-let [bs (and (:ok? r) (get-in r [:blob :blob/bytes]))]
                              {asset-cid bs}
                              {}))
                          {})
                  resp (app-release/resolve-app-asset-response st req-path blobs)]
              (doseq [eff (:effects resp)]
                (when (= :diagnose (:type eff))
                  (apply-shell-event! (:shell-atom rt)
                                      {:type :diagnose
                                       :reason (or (:kind eff) :app-release-diagnose)
                                       :detail (:reason eff)})))
              resp)))))))

(defn- resolve-web-blob-async!
  "Zero-Sync-IO async web blob resolver: checks subnet pointers first, then falls back to `resolve-safe-content-root-async!`."
  [config rt req-path now-ms cb]
  (if-let [subpath (core-infra/sanitize-web-subpath req-path)]
    (let [try-paths (core-infra/web-subpath-candidates subpath {:include-bare? true})
          ptr-res (loop [ps try-paths]
                    (if-let [p (first ps)]
                      (let [r (resolve-path-blob! rt p now-ms)]
                        (if (or (:ok? r) (:denied? r)) r (recur (rest ps))))
                      {:ok? false :error :not-found}))]
      (cond
        (:ok? ptr-res) (cb ptr-res)
        (:denied? ptr-res) (cb ptr-res)
        :else (resolve-safe-content-root-async!
               (get-in config [:http :content-root])
               req-path
               (fn [disk-res]
                 (cb (if (:ok? disk-res) disk-res ptr-res))))))
    (cb {:ok? false :error :forbidden})))

(def ^:private brotli-compress-opts
  (let [consts (.-constants node-zlib)
        q-key (when consts (.-BROTLI_PARAM_QUALITY consts))
        params #js {}]
    (when (some? q-key)
      (aset params q-key 4))
    #js {:params params}))

(defn- send-compressed-buffer!
  "Sends `raw-buf` with RFC 9110 `ETag`/`If-None-Match` (`304 Not Modified`),
   `Accept-Encoding` (`br` > `gzip` > `identity`) negotiation, bounded `[cid encoding]`
   compression cache, and `Vary: Accept-Encoding` (`FEAT-HTTP-BROTLI-GZIP-APP-SERVING`)."
  [req res rt cid raw-buf status-code ct base-hdrs method limiter-atom]
  (let [total-size (.-length raw-buf)
        etag (or (get base-hdrs "ETag") (when (string? cid) (str "\"" cid "\"")))
        inm (get-header req "if-none-match")
        ae (get-header req "accept-encoding")
        compressible? (core-infra/compressible-content-type? ct)
        base-with-vary (cond-> base-hdrs
                         compressible? (core-infra/merge-vary-accept-encoding)
                         (and etag (not (contains? base-hdrs "ETag"))) (assoc "ETag" etag))
        cache-atom (:compressed-cache-atom rt)
        finish-send! (fn [out-buf encoding]
                       (let [out-len (.-length out-buf)
                             hdrs (cond-> (assoc base-with-vary "Content-Length" out-len)
                                    encoding (assoc "Content-Encoding" (name encoding)))]
                         (when (and limiter-atom (pos? out-len))
                           (swap! limiter-atom #(-> (dns-proto/record-egress % out-len (current-month-key)) :state)))
                         (.writeHead res (int status-code) (clj->js hdrs))
                         (if (= method "HEAD") (.end res) (.end res out-buf))))]
    (if (and (= 200 (int status-code)) (core-infra/etag-matches? inm etag))
      (do
        (.writeHead res 304 (clj->js (dissoc base-with-vary "Content-Length" "Content-Encoding")))
        (.end res))
      (let [encoding (core-infra/should-compress-response?
                      {:content-type ct
                       :size-bytes total-size
                       :accept-encoding ae
                       :supported-encodings [:br :gzip]})
            cached (when (and encoding cache-atom (string? cid))
                     (core-infra/compression-cache-get @cache-atom cid encoding))]
        (cond
          (nil? encoding)
          (finish-send! raw-buf nil)

          cached
          (finish-send! cached encoding)

          (= encoding :br)
          (.brotliCompress node-zlib raw-buf brotli-compress-opts
                           (fn [err br-buf]
                             (if (and (nil? err) br-buf (< (.-length br-buf) total-size))
                               (do
                                 (when (and cache-atom (string? cid))
                                   (swap! cache-atom core-infra/compression-cache-put cid :br br-buf (.-length br-buf)))
                                 (finish-send! br-buf :br))
                               (finish-send! raw-buf nil))))

          :else
          (.gzip node-zlib raw-buf
                 (fn [err gz-buf]
                   (if (and (nil? err) gz-buf (< (.-length gz-buf) total-size))
                     (do
                       (when (and cache-atom (string? cid))
                         (swap! cache-atom core-infra/compression-cache-put cid :gzip gz-buf (.-length gz-buf)))
                       (finish-send! gz-buf :gzip))
                     (finish-send! raw-buf nil)))))))))

(defn- send-resolved-blob!
  ([req res resolved method extra-headers limiter-atom]
   (send-resolved-blob! req res resolved method extra-headers limiter-atom nil))
  ([req res resolved method extra-headers limiter-atom rt]
   (let [blob (:blob resolved)
         cid (:blob/cid blob)
         raw-ct (:blob/media-type blob)
         ptr (:pointer resolved)
         ptr-pk (or (:pointer/authority ptr) (:pointer/authority-pubkey ptr))
         ptr-seq (:pointer/seq ptr)
         ptr-sig (:pointer/sig ptr)
         fallback-name (or (:pointer/path ptr)
                           (when-let [fp (:file-path resolved)] (.basename node-path fp))
                           (first (str/split (or (.-url req) "/") #"\?" 2)))
         path-ct (core-infra/content-type-for-file fallback-name)
         ct (cond
              (and (string? raw-ct) (not (str/blank? raw-ct))
                   (not (contains? core-infra/default-extension-media-types raw-ct)))
              raw-ct
              (not= path-ct "application/octet-stream") path-ct
              (and (string? raw-ct) (not (str/blank? raw-ct))) raw-ct
              :else "application/octet-stream")
         raw-buf (u8->buf (:blob/bytes blob))
         total-size (.-length raw-buf)
         etag (str "\"" cid "\"")
         inm (get-header req "if-none-match")
         range-hdr (get-header req "range")
         auth-hdrs (cond-> (merge {} extra-headers)
                     cid (assoc "X-Bitecho-Blob-Cid" cid "X-Checksum-SHA256" cid "ETag" etag)
                     ptr-pk (assoc "X-Bitecho-Pointer-Pubkey" ptr-pk)
                     ptr-seq (assoc "X-Bitecho-Pointer-Seq" (str ptr-seq))
                     ptr-sig (assoc "X-Bitecho-Pointer-Signature" ptr-sig))]
     (cond
       (core-infra/etag-matches? inm etag)
       (do
         (.writeHead res 304 (clj->js (-> auth-hdrs
                                          (assoc "Cache-Control" "public, max-age=3600")
                                          (core-infra/merge-vary-accept-encoding))))
         (.end res))

       range-hdr
       (if-let [[start end] (core-infra/parse-byte-range range-hdr total-size)]
         (let [slice (.subarray raw-buf start (inc end))
               hdrs (assoc auth-hdrs
                           "Content-Type" ct
                           "Content-Range" (str "bytes " start "-" end "/" total-size)
                           "Accept-Ranges" "bytes"
                           "Content-Length" (.-length slice))]
           (swap! limiter-atom #(-> (dns-proto/record-egress % (.-length slice) (current-month-key)) :state))
           (.writeHead res 206 (clj->js hdrs))
           (if (= method "HEAD") (.end res) (.end res slice)))
         (do
           (.writeHead res 416 #js {"Content-Range" (str "bytes */" total-size)})
           (.end res)))

       :else
       (send-compressed-buffer! req res rt cid raw-buf 200 ct
                                (assoc auth-hdrs "Content-Type" ct "Accept-Ranges" "bytes")
                                method limiter-atom)))))

(defn- handle-dist-request!
  [req res config rt raw-path query-str method extra-headers limiter-atom]
  (let [subpath (core-infra/sanitize-web-subpath raw-path)
        rel-path (cond
                   (nil? subpath) nil
                   (str/starts-with? subpath "dist/") (subs subpath 5)
                   (= subpath "dist") ""
                   :else subpath)]
    (if (or (nil? rel-path) (str/blank? rel-path))
      (send-text! res 404 "Not Found\n" method)
      (let [now-ms (.now js/Date)
            qparams (core-infra/parse-query-params query-str)
            qcid (get qparams "cid")
            pinned-cid (when (and (string? qcid) (core-infra/valid-cid? qcid))
                         (core-infra/normalize-cid qcid))
            sha-req? (str/ends-with? rel-path ".sha256")
            target-name (if sha-req? (subs rel-path 0 (- (count rel-path) 7)) rel-path)
            direct-res (resolve-path-blob! rt (str "dist/" rel-path) now-ms)
            base-res (when sha-req? (resolve-path-blob! rt (str "dist/" target-name) now-ms))
            pinned-res (when (and (not sha-req?) pinned-cid) (resolve-cid-blob! rt pinned-cid now-ms))]
        (cond
          (or (:denied? direct-res) (:denied? base-res) (:denied? pinned-res))
          (send-text! res 404 "Not Found\n" method)

          (and sha-req? (:ok? direct-res))
          (send-resolved-blob! req res direct-res method extra-headers limiter-atom)

          (and sha-req? (:ok? base-res))
          (let [cid (get-in base-res [:blob :blob/cid])
                body (str cid "  " (.basename node-path target-name) "\n")]
            (send-text! res 200 body method))

          (and (not sha-req?) (:ok? pinned-res))
          (send-resolved-blob! req res (assoc pinned-res :pointer {:pointer/path (str "dist/" rel-path)}) method extra-headers limiter-atom)

          (and (not sha-req?) (:ok? direct-res))
          (send-resolved-blob! req res direct-res method extra-headers limiter-atom)

          :else
          (let [cr (get-in config [:http :content-root])]
            (if-not cr
              (send-text! res 404 "Not Found\n" method)
              (if sha-req?
                (resolve-safe-content-root-async!
                 cr (str "/dist/" target-name)
                 (fn [disk-target]
                   (if (:ok? disk-target)
                     (send-text! res 200 (str (get-in disk-target [:blob :blob/cid]) "  " (.basename node-path target-name) "\n") method)
                     (resolve-safe-content-root-async!
                      cr (str "/dist/" rel-path)
                      (fn [disk-direct]
                        (if (:ok? disk-direct)
                          (send-resolved-blob! req res disk-direct method extra-headers limiter-atom)
                          (send-text! res 404 "Not Found\n" method)))))))
                (resolve-safe-content-root-async!
                 cr (str "/dist/" rel-path)
                 (fn [disk-direct]
                   (if (:ok? disk-direct)
                     (send-resolved-blob! req res disk-direct method extra-headers limiter-atom)
                     (send-text! res 404 "Not Found\n" method))))))))))))

(defn- eval-http-defense!
  "Evaluates HTTP ingress defense against `:defense-state` in `runtime-metrics-atom`
   and logs any returned Rule 5 `:diagnose` effects outside the state transition.
   Wave 17A (`BUG-RELAY-RATE-LIMIT-PRISM-STALL`): optional 4th arg `opts` accepts verified
   `:traffic-class`, `:authenticated?`, and `:source-pubkey` from `relay/extract-authenticated-relay-*-source`."
  ([source-id route now-ms]
   (eval-http-defense! source-id route now-ms nil))
  ([source-id route now-ms opts]
   (let [res-box (volatile! [nil []])
         tclass (or (:traffic-class opts) :unauthenticated-ingress)
         auth? (boolean (:authenticated? opts))
         src-pk (:source-pubkey opts)]
     (swap! runtime-metrics-atom update :defense-state
            (fn [dst]
              (let [[def-st def-dec def-effs] (defense/evaluate-request
                                               dst (cond-> {:source-id source-id
                                                            :traffic-class tclass
                                                            :authenticated? auth?
                                                            :route route
                                                            :now-ms now-ms}
                                                     src-pk (assoc :source-pubkey src-pk)))]
                (vreset! res-box [(:action def-dec) (vec (or def-effs []))])
                def-st)))
     (let [[act effs] @res-box]
       (doseq [eff effs]
         (log-diagnostic! eff))
       act))))

(defn- check-artifact-http-pressure!
  ([rt method replicated? now-ms]
   (check-artifact-http-pressure! rt method replicated? now-ms nil))
  ([_rt method replicated? now-ms opts]
   (let [m0 @runtime-metrics-atom
         samples (:loop-lag-samples m0)
         latest-lag (long (or (last samples) 0))
         prev-samples (if (> (count samples) 1) (butlast samples) [])
         fd-util (double (or (:fd-utilization-pct opts)
                             (get-in m0 [:os-telemetry :fd_utilization_pct])
                             0.0))
         p-box (volatile! nil)
         _ (swap! runtime-metrics-atom update :defense-state
                  (fn [dst]
                    (let [prev-tier (or (:pressure-state dst) :nominal)
                          eff-lag (defense/effective-sustained-lag-ms prev-samples latest-lag prev-tier)
                          [dst' p-map p-effs] (defense/update-adaptive-pressure
                                               dst {:event-loop-lag-ms eff-lag
                                                    :fd-utilization-pct fd-util
                                                    :now-ms now-ms})]
                      (vreset! p-box [p-map p-effs])
                      dst')))
         [p-map p-effs] @p-box]
     (doseq [eff p-effs]
       (log-diagnostic! eff))
     (core-infra/evaluate-artifact-http-pressure
      {:pressure-state (:pressure-state p-map)
       :backoff-ms (:backoff-ms p-map)
       :method (keyword method)
       :replicated? replicated?
       :peer-auth-verified? (boolean (:peer-auth-verified? opts))
       :public-read-tier? (boolean (:public-read-tier? opts))
       :fd-utilization-pct fd-util}))))

(defn- read-local-config-blob-utf8
  "Reads a small (`<= 262144 B`) local config or BIP-017a chunk manifest blob by CID from
   hot cache or disk for `lumen-0198` + `FIX-PUBLIC-CHUNK-MANIFEST-BLOB-ACL` public-blob-cid
   resolution. Returns nil on missing/oversized/IO error."
  [rt inst cid]
  (let [ncid (core-infra/normalize-cid cid)
        hot-bs (get-in inst [:data :blobs :entries ncid :bytes])]
    (cond
      (and hot-bs (<= (.-length hot-bs) 262144))
      (.toString (u8->buf hot-bs) "utf8")

      (string? (:state-dir rt))
      (try
        (when-let [p (node-shell/blob-file-path (:state-dir rt) ncid)]
          (when (.existsSync node-fs p)
            (let [st (.statSync node-fs p)]
              (when (<= (.-size st) 262144)
                (.readFileSync node-fs p "utf8")))))
        (catch :default _
          nil))

      :else nil)))

(defn- effective-public-blob-cids
  "Unions configured `:public-blob-cids` with deploy asset CIDs referenced by public
   `config/*` pointers (`lumen-0198`). Caches parsed asset CIDs keyed by immutable
   manifest CID inside `(:shell-atom rt)` (0 extra atoms, 0 sync disk IO on cache hit)."
  [rt inst meter-policy]
  (let [base (or (get-in rt [:config :public-blob-cids])
                 (:public-blob-cids meter-policy))
        shell-atom (:shell-atom rt)
        prev-cache (when shell-atom (:config-manifest-cids-cache @shell-atom))
        {:keys [cids cache]} (core-infra/resolve-public-config-asset-cids-cached
                              inst
                              prev-cache
                              #(read-local-config-blob-utf8 rt inst %))]
    (when (and shell-atom (not= cache prev-cache))
      (swap! shell-atom assoc :config-manifest-cids-cache cache))
    (if (seq cids)
      (into (set (or base #{})) cids)
      base)))

(defn- gate-http-read-auth-with-nonce!
  "Wave 10B: Applies epoch-aware `verify-http-read-auth` (v2 epoch or N-1 legacy v1),
   emits counted Rule 5 `:legacy-wallclock-read-auth` diagnostic on legacy v1, and enforces
   epoch-bounded replay protection via `core-infra/check-and-record-http-read-nonce` inside
   existing `(:shell-atom rt)` (`SRC_ATOMS +0`)."
  [rt req method clean-path subnet-id now-ms]
  (let [srv-ep (current-finalized-epoch rt)
        raw-auth (core-infra/verify-http-read-auth
                  {:pubkey (get-header req "x-bitecho-pubkey")
                   :sig-hex (get-header req "x-bitecho-read-sig")
                   :ts-str (get-header req "x-bitecho-read-ts")
                   :epoch-str (get-header req "x-bitecho-read-epoch")
                   :nonce (get-header req "x-bitecho-read-nonce")
                   :method method
                   :path clean-path
                   :subnet subnet-id
                   :now-ms now-ms
                   :server-epoch srv-ep})]
    (if-not (:ok? raw-auth)
      raw-auth
      (do
        (when (and (:shell-atom rt) (:legacy-wallclock? raw-auth) (:diagnose raw-auth))
          (apply-shell-event! (:shell-atom rt) (:diagnose raw-auth)))
        (if-let [sa (:shell-atom rt)]
          (let [nonce-res-ref (volatile! nil)
                _ (swap! sa
                         (fn [st]
                           (let [nr (core-infra/check-and-record-http-read-nonce
                                     (:http-read-nonces st)
                                     {:reader (:reader raw-auth)
                                      :nonce (:nonce raw-auth)
                                      :auth-version (:auth-version raw-auth)
                                      :epoch (:epoch raw-auth)
                                      :ts-ms (:ts-ms raw-auth)
                                      :server-epoch srv-ep
                                      :now-ms now-ms})]
                             (vreset! nonce-res-ref nr)
                             (assoc st :http-read-nonces (:nonces nr)))))
                nr @nonce-res-ref]
            (if (:ok? nr)
              raw-auth
              (do
                (when (:diagnose nr)
                  (apply-shell-event! sa (:diagnose nr)))
                {:ok? false :error (:error nr) :diagnose (:diagnose nr)})))
          raw-auth)))))

(defn- check-artifact-read-acl!
  "BIP A Wave 2 (U5) / Wave 10B: Verifies `X-Bitecho-Read-Sig` headers (v2 epoch or N-1 v1)
   with replay-nonce gating and evaluates pure `core-infra/evaluate-artifact-read-acl` for
   `/artifact/v1/{list,pointer,blob}`."
  [rt req method clean-path subnet-id artifact-path cid public-blob-cids now-ms]
  (let [read-auth (gate-http-read-auth-with-nonce! rt req method clean-path subnet-id now-ms)
        read-acl (core-infra/evaluate-artifact-read-acl
                  {:subnet-id subnet-id
                   :artifact-path artifact-path
                   :cid cid
                   :subnet-policies (when (:relay-atom rt) (:subnet-policies @(:relay-atom rt)))
                   :reader-pubkey (:reader read-auth)
                   :read-auth-ok? (:ok? read-auth)
                   :read-auth-error (:error read-auth)
                   :public-blob-cids public-blob-cids
                   :current-epoch (current-finalized-epoch rt)
                   :enforce-read-acl? (get-in rt [:config :enforce-read-acl?] true)})]
    (when (and (:shell-atom rt) (:diagnose read-acl))
      (apply-shell-event! (:shell-atom rt) (:diagnose read-acl)))
    read-acl))

(defn- send-read-acl-denied!
  "Wave 10B-r2: Emits HTTP 503 + Retry-After on `:server-epoch-unsynced`, or uniform anti-oracle
   HTTP 403 `subnet-read-denied` tagged with `:auth_v2 true` so Wave 10+ clients never downgrade."
  [res read-acl err-label]
  (if (= 503 (:status read-acl))
    (do
      (.setHeader res "Retry-After" "5")
      (send-json! res 503 {:ok false :error "server-epoch-unsynced"}))
    (send-json! res 403 {:ok false
                         :error (or err-label "subnet-read-denied")
                         :auth_v2 true})))

(defn- handle-artifact-endpoint!
  [req res rt clean-path query-str method]
  (let [now-ms (.now js/Date)
        meter-policy (transport-rpc/resolve-storage-metering-policy (:config rt))
        replicated? (= "true" (str/lower-case (str (or (get-header req "x-bitecho-artifact-replicated") ""))))]
    (cond
      (= clean-path "/artifact/v1/blob")
      (if (not= method "POST")
        (send-json! res 405 {:ok false :error "method-not-allowed"})
        (let [peer-auth-hdr (get-header req "x-bitecho-artifact-auth")
              pre-enf-gate (if (and (= :enforce (:metering-mode meter-policy))
                                    replicated?
                                    (not (str/blank? (str peer-auth-hdr))))
                             ;; Defer final enforcement verdict until peer HMAC is verified against body
                             {:admitted? true :mode :enforce}
                             (core-infra/evaluate-http-artifact-enforcement
                              {:method "POST"
                               :path clean-path
                               :metering-mode (:metering-mode meter-policy)
                               :replicated? replicated?
                               :peer-auth-verified? false}))]
          (if-not (:admitted? pre-enf-gate)
            (do
              (when (:shell-atom rt)
                (apply-shell-event! (:shell-atom rt) (:diagnose pre-enf-gate)))
              (send-json! res (:status pre-enf-gate)
                          {:ok false
                           :error (name (:error pre-enf-gate))
                           :mode (name (:mode pre-enf-gate))}))
            (let [defer-peer-pressure? (and replicated? (not (str/blank? (str peer-auth-hdr))))
                  p-gate (if defer-peer-pressure?
                           {:admitted? true}
                           (check-artifact-http-pressure! rt "POST" replicated? now-ms {:peer-auth-verified? false}))]
              (if-not (:admitted? p-gate)
                (do
                  (when (:shell-atom rt)
                    (apply-shell-event! (:shell-atom rt) (:diagnose p-gate)))
                  (.setHeader res "Retry-After" (str (:retry-after-sec p-gate)))
                  (send-json! res (:status p-gate)
                              {:ok false
                               :error (:error p-gate)
                               :retry_after_ms (:retry-after-ms p-gate)}))
                (let [req-max (long (or (get-in (:config rt) [:http :max-artifact-blob-bytes])
                                        chunk-const/max-chunk-bytes))
                      max-blob (:value (chunk-const/clamp-cap :max-chunk-bytes chunk-const/max-chunk-bytes req-max))]
                  (read-req-body-bounded!
                   req max-blob
                   (fn [body-buf exceeded?]
                     (if exceeded?
                       (send-json! res 413 {:ok false :error "payload-too-large" :max_chunk_bytes max-blob})
                       (let [ct (str (or (get-header req "content-type") ""))
                             hdr-cid (get-header req "x-bitecho-blob-cid")
                             parsed-json (when (and body-buf (pos? (.-length body-buf))
                                                    (or (str/includes? (str/lower-case ct) "application/json")
                                                        (= 0x7B (aget body-buf 0))))
                                           (try
                                             (let [m (js->clj (js/JSON.parse (.toString body-buf "utf8")))]
                                               (when (and (map? m) (some #(contains? m %) ["bytes_hex" "bytes-hex" "data" "bytes" "blob"]))
                                                 (or (get m "blob") m)))
                                             (catch :default _ nil)))
                             blob-res (if parsed-json
                                        (core-infra/normalize-artifact-blob parsed-json)
                                        (core-infra/normalize-artifact-blob {:bytes (buf->u8 (or body-buf (.alloc js/Buffer 0)))
                                                                             :media-type (if (str/blank? ct) "application/octet-stream" ct)
                                                                             :cid hdr-cid}))]
                         (if-not (:ok? blob-res)
                           (send-json! res 400 {:ok false :error (name (or (:error blob-res) :invalid-blob))})
                           (let [blob (:blob blob-res)
                                 blob-len (fressian/count-bytes (:blob/bytes blob))
                                 inst @(:subnet-atom rt)
                                 committed (data/committed-blob-bytes (get-in inst [:data :blobs]))
                                 staged-atom (:staged-unhashed-bytes-atom rt)
                                 staged (when staged-atom (long (or @staged-atom 0)))
                                 max-quota (or (get-in (:config rt) [:http :max-chunk-store-bytes])
                                               (:max-chunk-store-bytes (:config rt))
                                               chunk-const/default-infra-chunk-quota-bytes)
                                 quota-res (when staged-atom
                                             (chunk-const/evaluate-chunk-quota
                                              {:committed-bytes committed
                                               :staged-unhashed-bytes staged
                                               :incoming-bytes blob-len
                                               :max-quota-bytes max-quota}))
                                 auth-res (if replicated?
                                            (let [expected (compute-relay-auth-hmac (:tls-secret rt) "/artifact/v1/blob" (or body-buf (.alloc js/Buffer 0)))
                                                  got (get-header req "x-bitecho-artifact-auth")]
                                              (if (core-infra/verify-peer-artifact-hmac expected got)
                                                {:ok? true :sender (or (get-header req "x-bitecho-pubkey") (:default-sender rt))}
                                                {:ok? false
                                                 :error :invalid-peer-artifact-auth
                                                 :diagnose {:effect :diagnose
                                                            :type :diagnose
                                                            :reason :http-blob-auth-failed
                                                            :error :invalid-peer-artifact-auth}}))
                                            (core-infra/verify-http-blob-auth
                                             {:pubkey (get-header req "x-bitecho-pubkey")
                                              :sig-hex (get-header req "x-bitecho-blob-sig")
                                              :ts-str (get-header req "x-bitecho-blob-ts")
                                              :epoch-str (get-header req "x-bitecho-blob-epoch")
                                              :cid (:blob/cid blob)
                                              :now-ms now-ms
                                              :server-epoch (current-finalized-epoch rt)}))
                                 peer-auth-ok? (and replicated? (true? (:ok? auth-res)))
                                 post-enf-gate (core-infra/evaluate-http-artifact-enforcement
                                                {:method "POST"
                                                 :path clean-path
                                                 :metering-mode (:metering-mode meter-policy)
                                                 :replicated? replicated?
                                                 :peer-auth-verified? peer-auth-ok?})
                                 post-p-gate (if defer-peer-pressure?
                                               (check-artifact-http-pressure!
                                                rt "POST" replicated? now-ms
                                                {:peer-auth-verified? peer-auth-ok?})
                                               {:admitted? true})]
                             (when (and (:shell-atom rt) (:admitted? post-p-gate) (:diagnose post-p-gate))
                               (apply-shell-event! (:shell-atom rt) (:diagnose post-p-gate)))
                             (cond
                               (not (:admitted? post-enf-gate))
                               (do
                                 (when (:shell-atom rt)
                                   (apply-shell-event! (:shell-atom rt) (:diagnose post-enf-gate)))
                                 (send-json! res (:status post-enf-gate)
                                             {:ok false
                                              :error (name (:error post-enf-gate))
                                              :mode (name (:mode post-enf-gate))}))

                               (not (:admitted? post-p-gate))
                               (do
                                 (when (:shell-atom rt)
                                   (apply-shell-event! (:shell-atom rt) (:diagnose post-p-gate)))
                                 (.setHeader res "Retry-After" (str (:retry-after-sec post-p-gate)))
                                 (send-json! res (:status post-p-gate)
                                             {:ok false
                                              :error (:error post-p-gate)
                                              :retry_after_ms (:retry-after-ms post-p-gate)}))

                               (nil? staged-atom)
                               (do
                                 (when (:shell-atom rt)
                                   (swap! (:shell-atom rt) core-infra/record-shell-diagnostic
                                          {:effect :diagnose :reason :admission-control-source-missing :source :staged-unhashed-bytes-atom}))
                                 (send-json! res 503 {:ok false :error "admission-control-source-missing"}))

                               (not (:ok? quota-res))
                               (send-json! res 507 {:ok false
                                                    :error "chunk-store-quota-exceeded"
                                                    :bytes_at_rest (:bytes-at-rest quota-res)
                                                    :quota_bytes (:quota-bytes quota-res)})

                               (not (:ok? auth-res))
                               (do
                                 (when (:shell-atom rt)
                                   (apply-shell-event! (:shell-atom rt) (:diagnose auth-res)))
                                 (when (:retryable? auth-res)
                                   (.setHeader res "Retry-After" "5"))
                                 (send-json! res (if (:retryable? auth-res) 503 403)
                                             {:ok false :error (name (or (:error auth-res) :http-blob-auth-failed))}))

                               :else
                               (let [_ (when (and (:shell-atom rt) (:legacy-wallclock? auth-res) (:diagnose auth-res))
                                         (apply-shell-event! (:shell-atom rt) (:diagnose auth-res)))
                                     sender (:sender auth-res)
                                     adm (subnet/check-gate-admission (:policy inst) inst {:type :put-blob
                                                                                           :blob blob
                                                                                           :sender sender})]
                                 (if-not (:admitted? adm)
                                   (let [err-kw (or (:error adm) :not-in-allowlist)
                                         status (cond
                                                  (= :payload-too-large err-kw) 413
                                                  (= :self-path-owner-blob-rate-limited err-kw) 429
                                                  (= :chunk-store-quota-exceeded err-kw) 507
                                                  :else 403)]
                                     (when (:shell-atom rt)
                                       (swap! (:shell-atom rt) core-infra/record-shell-diagnostic
                                              {:effect :diagnose :reason :http-blob-rejected :error err-kw}))
                                     (send-json! res status {:ok false :error (name err-kw)}))
                                   (-> (write-disk-blob-async! (:state-dir rt) blob (:shell-atom rt) {:verified-cid? true})
                                       (.then (fn [persist-res]
                                                (if-not (:ok? persist-res)
                                                  (send-json! res 503 {:ok false
                                                                       :error "blob-persist-failed"
                                                                       :detail (or (:detail persist-res) "disk-write-failed")})
                                                  (let [sub-res (submit-subnet-event! rt {:type :put-blob
                                                                                          :blob blob
                                                                                          :sender sender
                                                                                          :now-ms now-ms
                                                                                          :from-peer? replicated?
                                                                                          :skip-disk-write? true})]
                                                    (if-not (:applied? sub-res)
                                                      (let [err-kw (or (:error sub-res) :put-blob-rejected)
                                                            status (if (contains? #{:not-in-allowlist :unauthorized-pointer-authority
                                                                                    :invalid-or-missing-dac :mtls-admission-denied
                                                                                    :insufficient-stake :invalid-blob-cid}
                                                                                  err-kw)
                                                                     403
                                                                     503)]
                                                        (send-json! res status {:ok false
                                                                                :error (name err-kw)}))
                                                      (send-json! res 200 {:ok true
                                                                           :cid (:blob/cid blob)
                                                                           :size_bytes blob-len}))))))
                                       (.catch (fn [e]
                                                 (send-json! res 503 {:ok false
                                                                      :error "blob-persist-failed"
                                                                      :detail (or (.-message e) (str e))})))))))))))))))))))

      (str/starts-with? clean-path "/artifact/v1/blob/")
      (if-not (contains? #{"GET" "HEAD"} method)
        (send-json! res 405 {:ok false :error "method-not-allowed"})
        (let [remote-ip (or (some-> req .-socket .-remoteAddress) "unknown")
              def-action (eval-http-defense! remote-ip "/artifact/v1/blob" now-ms)]
          (if (contains? #{:ban :drop} def-action)
            (send-json! res 429 {:ok false :error "rate-limited" :action (name def-action)})
            (let [qparams (core-infra/parse-query-params query-str)
                  cid (subs clean-path (count "/artifact/v1/blob/"))
                  ncid (core-infra/normalize-cid cid)
                  inst @(:subnet-atom rt)
                  matching-ptrs (core-infra/matching-hosted-pointers-for-cid inst ncid)
                  q-subnet (or (get qparams "subnet") (get qparams "subnet_id"))
                  read-auth (gate-http-read-auth-with-nonce! rt req method clean-path (or q-subnet "") now-ms)
                  pub-blob-cids (effective-public-blob-cids rt inst meter-policy)
                  read-acl (core-infra/evaluate-blob-read-acl
                            {:cid ncid
                             :matching-ptrs matching-ptrs
                             :requested-subnet q-subnet
                             :default-subnet (:subnet-id inst)
                             :subnet-policies (when (:relay-atom rt) (:subnet-policies @(:relay-atom rt)))
                             :reader-pubkey (:reader read-auth)
                             :read-auth-ok? (:ok? read-auth)
                             :read-auth-error (:error read-auth)
                             :public-blob-cids pub-blob-cids
                             :current-epoch (current-finalized-epoch rt)
                             :enforce-read-acl? (get-in rt [:config :enforce-read-acl?] true)})]
              (when (and (:shell-atom rt) (:diagnose read-acl))
                (apply-shell-event! (:shell-atom rt) (:diagnose read-acl)))
              (if-not (:admitted? read-acl)
                (send-read-acl-denied! res read-acl "subnet-read-denied")
                (let [pub-web-target? (= :public-web (:policy read-acl))
                      enf-gate (core-infra/evaluate-http-artifact-enforcement
                                {:method method
                                 :path clean-path
                                 :metering-mode (:metering-mode meter-policy)
                                 :replicated? false
                                 :peer-auth-verified? false
                                 :public-blob-cids pub-blob-cids
                                 :public-web-pointer-target? pub-web-target?
                                 :authenticated-keybox-target? (core-infra/authenticated-keybox-pointer-target?
                                                                matching-ptrs
                                                                (:subnet read-acl)
                                                                (:ok? read-auth))
                                 :allow-unauthenticated-blob-get? (or (get-in rt [:config :allow-unauthenticated-blob-get?])
                                                                      (:allow-unauthenticated-blob-get? meter-policy))})]
                  (if-not (:admitted? enf-gate)
                    (do
                      (when (:shell-atom rt)
                        (apply-shell-event! (:shell-atom rt) (:diagnose enf-gate)))
                      (send-json! res (:status enf-gate)
                                  {:ok false
                                   :error (name (:error enf-gate))
                                   :mode (name (:mode enf-gate))}))
                    (let [public-read-tier? (boolean (or pub-web-target?
                                                         (= :public (:policy read-acl))
                                                         (contains? (set pub-blob-cids) ncid)))
                          p-gate (check-artifact-http-pressure!
                                  rt "GET" replicated? now-ms
                                  {:public-read-tier? public-read-tier?})]
                      (when (and (:shell-atom rt) (:admitted? p-gate) (:diagnose p-gate))
                        (apply-shell-event! (:shell-atom rt) (:diagnose p-gate)))
                      (if-not (:admitted? p-gate)
                        (do
                          (when (:shell-atom rt)
                            (apply-shell-event! (:shell-atom rt) (:diagnose p-gate)))
                          (.setHeader res "Retry-After" (str (:retry-after-sec p-gate)))
                          (send-json! res (:status p-gate)
                                      {:ok false
                                       :error (:error p-gate)
                                       :retry_after_ms (:retry-after-ms p-gate)}))
                        (let [range-hdr (get-header req "range")
                              send-416! (fn [blob-cid ct total-size]
                                          (let [hdrs (chunk-const/safe-blob-response-headers
                                                      {:cid blob-cid
                                                       :content-type ct
                                                       :content-length 0
                                                       :content-range (str "bytes */" total-size)})]
                                            (.writeHead res 416 (clj->js hdrs))
                                            (.end res)))
                              serve-full-or-range-from-mem!
                              (fn [b]
                                (let [^js buf (u8->buf (:blob/bytes b))
                                      total-size (.-length buf)
                                      ct (or (:blob/media-type b) "application/octet-stream")]
                                  (if range-hdr
                                    (if-let [[start end] (core-infra/parse-byte-range range-hdr total-size)]
                                      (let [^js slice (.subarray buf start (inc end))
                                            hdrs (chunk-const/safe-blob-response-headers
                                                  {:cid (:blob/cid b)
                                                   :content-type ct
                                                   :content-length (.-length slice)
                                                   :content-range (str "bytes " start "-" end "/" total-size)})]
                                        (.writeHead res 206 (clj->js hdrs))
                                        (if (= method "HEAD") (.end res) (stream-buf-response! res slice)))
                                      (send-416! (:blob/cid b) ct total-size))
                                    (let [hdrs (chunk-const/safe-blob-response-headers
                                                {:cid (:blob/cid b)
                                                 :content-type ct
                                                 :content-length total-size})]
                                      (.writeHead res 200 (clj->js hdrs))
                                      (if (= method "HEAD") (.end res) (stream-buf-response! res buf))))))]
                          (if range-hdr
            ;; BIP-022 Stage D.1 F4: Positional disk Range serving (zero full-file load on disk CAS)
                            (let [inst @(:subnet-atom rt)
                                  sid (:subnet-id inst)
                                  denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))]
                              (if (or (nil? ncid) (contains? denied ncid))
                                (send-json! res 404 {:ok false :error "blob-not-found" :cid cid})
                                (let [r1 (get-mem-blob! rt ncid sid now-ms)]
                                  (if (:hit? r1)
                                    (serve-full-or-range-from-mem! (:blob r1))
                                    (let [fpath (node-shell/blob-file-path (:state-dir rt) ncid)
                                          mpath (node-shell/blob-meta-path (:state-dir rt) ncid)]
                                      (if-not fpath
                                        (send-json! res 404 {:ok false :error "blob-not-found" :cid cid})
                                        (-> (.stat node-fsp fpath)
                                            (.then (fn [^js st]
                                                     (let [total-size (long (gobj/get st "size"))]
                                                       (-> (if mpath
                                                             (-> (.readFile node-fsp mpath "utf8")
                                                                 (.then (fn [s] (try (edn/read-string s) (catch :default _ nil))))
                                                                 (.catch (fn [_] nil)))
                                                             (js/Promise.resolve nil))
                                                           (.then (fn [meta-map]
                                                                    (let [ct (or (:media-type meta-map) "application/octet-stream")]
                                                                      (if-let [[start end] (core-infra/parse-byte-range range-hdr total-size)]
                                                                        (let [part-len (inc (- end start))]
                                                                          (if (= method "HEAD")
                                                                            (let [hdrs (chunk-const/safe-blob-response-headers
                                                                                        {:cid ncid
                                                                                         :content-type ct
                                                                                         :content-length part-len
                                                                                         :content-range (str "bytes " start "-" end "/" total-size)})]
                                                                              (.writeHead res 206 (clj->js hdrs))
                                                                              (.end res))
                                                                            (read-disk-blob-slice-async!
                                                                             (:state-dir rt) ncid start part-len (:shell-atom rt)
                                                                             {:max-len (* 4 1024 1024)}
                                                                             (fn [sres]
                                                                               (if (:ok? sres)
                                                                                 (let [^js slice-buf (u8->buf (:bytes sres))
                                                                                       hdrs (chunk-const/safe-blob-response-headers
                                                                                             {:cid ncid
                                                                                              :content-type ct
                                                                                              :content-length (.-length slice-buf)
                                                                                              :content-range (str "bytes " start "-" (+ start (dec (.-length slice-buf))) "/" total-size)})]
                                                                                   (.writeHead res 206 (clj->js hdrs))
                                                                                   (stream-buf-response! res slice-buf))
                                                                                 (send-json! res (if (= :busy (:error sres)) 503 500)
                                                                                             {:ok false :error (name (or (:error sres) :blob-read-failed))}))))))
                                                                        (send-416! ncid ct total-size)))))))))
                                            (.catch (fn [_]
                                                      (send-json! res 404 {:ok false :error "blob-not-found" :cid cid}))))))))))
                            (resolve-cid-blob-async!
                             rt cid now-ms
                             (fn [r]
                               (if (:ok? r)
                                 (serve-full-or-range-from-mem! (:blob r))
                                 (send-json! res 404 {:ok false :error "blob-not-found" :cid cid})))))))))))))))

      (= clean-path "/artifact/v1/pointer")
      (cond
        (contains? #{"GET" "HEAD"} method)
        (let [qparams (core-infra/parse-query-params query-str)
              req-path (or (get qparams "path") "")
              inst @(:subnet-atom rt)
              req-subnet (or (get qparams "subnet") (get qparams "subnet_id") (:subnet-id inst))
              read-acl (check-artifact-read-acl! rt req method clean-path req-subnet req-path nil nil now-ms)]
          (if-not (:admitted? read-acl)
            (send-read-acl-denied! res read-acl "subnet-read-denied")
            (let [ptr (core-infra/lookup-hosted-pointer inst req-subnet req-path)]
              (if-not ptr
                (send-json! res 404 {:ok false
                                     :error "pointer-not-found"
                                     :subnet (or req-subnet (:subnet-id inst))
                                     :path req-path})
                (let [headers (cond-> {"Content-Type" "application/edn; charset=utf-8"
                                       "Cache-Control" "no-store"}
                                (:pointer/target ptr) (assoc "X-Bitecho-Blob-Cid" (str (:pointer/target ptr))))
                      body (pr-str {:ok true
                                    :subnet (:pointer/subnet ptr)
                                    :path (:pointer/path ptr)
                                    :cid (:pointer/target ptr)
                                    :seq (:pointer/seq ptr)
                                    :authority (:pointer/authority ptr)
                                    :pointer ptr})]
                  (.writeHead res 200 (clj->js headers))
                  (if (= method "HEAD")
                    (.end res)
                    (.end res body)))))))

        (not= method "POST")
        (send-json! res 405 {:ok false :error "method-not-allowed"})

        :else
        (read-req-body-bounded!
         req 65536
         (fn [body-buf exceeded?]
           (if exceeded?
             (send-json! res 413 {:ok false :error "payload-too-large"})
             (let [body-str (when (and body-buf (pos? (.-length body-buf)))
                              (.toString body-buf "utf8"))
                   parsed (or (when body-str (try (js->clj (js/JSON.parse body-str)) (catch :default _ nil)))
                              (when body-str (try (edn/read-string body-str) (catch :default _ nil)))
                              (when (and body-buf (pos? (.-length body-buf)))
                                (try (fressian/decode-wire (buf->u8 body-buf)) (catch :default _ nil))))
                   raw-ptr (when (map? parsed) (or (get parsed "pointer") (:pointer parsed) parsed))
                   ptr (core-infra/normalize-artifact-pointer raw-ptr)]
               (if-not ptr
                 (send-json! res 400 {:ok false :error "invalid-pointer"})
                 (let [submit-and-respond!
                       (fn []
                         (let [sub-res (submit-subnet-event! rt {:type :publish-pointer
                                                                 :pointer ptr
                                                                 :sender (or (:pointer/authority ptr) (:default-sender rt))
                                                                 :epoch (current-finalized-epoch rt)
                                                                 :now-ms now-ms
                                                                 :from-peer? replicated?})
                               accepted? (boolean (:applied? sub-res))
                               inst @(:subnet-atom rt)
                               sid (:subnet-id inst)
                               existing (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                                            (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]]))
                               idempotent? (boolean (and (not accepted?)
                                                         existing
                                                         (= (:pointer/target existing) (:pointer/target ptr))
                                                         (>= (long (or (:pointer/seq existing) 0))
                                                             (long (or (:pointer/seq ptr) 0)))))]
                           (cond
                             accepted?
                             (send-json! res 200 {:ok true
                                                  :path (:pointer/path ptr)
                                                  :cid (:pointer/target ptr)
                                                  :seq (:pointer/seq ptr)
                                                  :authority (:pointer/authority ptr)
                                                  :tombstoned (nil? (:pointer/target ptr))})

                             idempotent?
                             (send-json! res 200 {:ok true
                                                  :idempotent true
                                                  :path (:pointer/path ptr)
                                                  :cid (:pointer/target existing)
                                                  :seq (:pointer/seq existing)
                                                  :authority (:pointer/authority existing)
                                                  :tombstoned (nil? (:pointer/target existing))})

                             :else
                             (send-json! res 403 {:ok false
                                                  :error (name (or (:error sub-res) :pointer-rejected))
                                                  :path (:pointer/path ptr)
                                                  :seq (:pointer/seq ptr)}))))]
                   (if (core-infra/pointer-requires-target-blob-hydration? ptr)
                     (let [inst @(:subnet-atom rt)
                           sid (or (:subnet-id inst) (:pointer/subnet ptr))
                           prev-ptr (when (str/starts-with? (str (:pointer/path ptr)) "anchor/")
                                      (or (get-in inst [:data :pointers [(str sid) (:pointer/path ptr)]])
                                          (get-in inst [:data :pointers [(:pointer/subnet ptr) (:pointer/path ptr)]])))
                           prev-target (:pointer/target prev-ptr)]
                       (resolve-cid-blob-async!
                        rt (:pointer/target ptr) now-ms
                        (fn [_]
                          (if (and (string? prev-target) (not= prev-target (:pointer/target ptr)))
                            (resolve-cid-blob-async! rt prev-target now-ms (fn [_] (submit-and-respond!)))
                            (submit-and-respond!)))))
                     (submit-and-respond!)))))))))

      (= clean-path "/artifact/v1/list")
      (if-not (contains? #{"GET" "HEAD"} method)
        (send-json! res 405 {:ok false :error "method-not-allowed"})
        (let [qparams (core-infra/parse-query-params query-str)
              prefix (or (get qparams "prefix") (get qparams "path_prefix") "")
              subnet-filter (or (get qparams "subnet") (get qparams "subnet_id"))]
          (if (str/blank? (str subnet-filter))
            (do
              (when (:shell-atom rt)
                (apply-shell-event! (:shell-atom rt)
                                    {:effect :diagnose :type :diagnose :reason :subnet-required :path clean-path}))
              (send-json! res 400 {:ok false :error "subnet-required"}))
            (let [read-acl (check-artifact-read-acl! rt req method clean-path subnet-filter prefix nil nil now-ms)]
              (if-not (:admitted? read-acl)
                (send-read-acl-denied! res read-acl "subnet-read-denied")
                (let [st @(:subnet-atom rt)
                      raw-ptrs (core-infra/authoritative-hosted-pointers st)
                      ptrs (->> raw-ptrs
                                (keep (fn [[k ptr]]
                                        (let [psub (when (vector? k) (str (first k)))
                                              p (if (vector? k) (str (second k)) (str k))]
                                          (when (and (some? (:pointer/target ptr))
                                                     (= psub subnet-filter)
                                                     (or (str/blank? prefix) (str/starts-with? p prefix)))
                                            (cond-> {"path" p
                                                     "subnet" (or (:pointer/subnet ptr) psub)
                                                     "cid" (:pointer/target ptr)
                                                     "seq" (:pointer/seq ptr)
                                                     "leader_term" (:pointer/leader-term ptr)
                                                     "authority" (:pointer/authority ptr)
                                                     "sig" (:pointer/sig ptr)
                                                     "timestamp" (:pointer/timestamp ptr)}
                                              (:pointer/sig-alg ptr) (assoc "sig_alg" (name (:pointer/sig-alg ptr)))
                                              (:pointer/mldsa65-pk ptr) (assoc "mldsa65_pk" (:pointer/mldsa65-pk ptr))
                                              (:pointer/mldsa65-sig ptr) (assoc "mldsa65_sig" (:pointer/mldsa65-sig ptr))
                                              (:pointer/mldsa65-pk-sig ptr) (assoc "mldsa65_pk_sig" (:pointer/mldsa65-pk-sig ptr)))))))
                                (sort-by #(get % "path"))
                                vec)
                      tombs (->> raw-ptrs
                                 (keep (fn [[k ptr]]
                                         (let [psub (when (vector? k) (str (first k)))
                                               p (if (vector? k) (str (second k)) (str k))]
                                           (when (and (nil? (:pointer/target ptr))
                                                      (= psub subnet-filter)
                                                      (or (str/blank? prefix) (str/starts-with? p prefix)))
                                             p))))
                                 distinct
                                 sort
                                 vec)]
                  (if (= method "HEAD")
                    (do (.writeHead res 200 #js {"Content-Type" "application/json; charset=utf-8"}) (.end res))
                    (send-json! res 200 {:ok true :count (count ptrs) :pointers ptrs :tombstones tombs}))))))))

      :else
      (send-json! res 404 {:ok false :error "not-found" :path clean-path}))))

(defn- check-relay-replication-auth
  [req rt endpoint body-buf]
  (let [rep-val (str/lower-case (str (or (get-header req "x-bitecho-relay-replicated") "")))]
    (if (not= rep-val "true")
      {:ok? true :replicated? false}
      (let [auth-hdr (str (or (get-header req "x-bitecho-relay-auth") ""))
            expected (compute-relay-auth-hmac (:tls-secret rt) endpoint body-buf)]
        (if (and expected (seq auth-hdr) (= (count auth-hdr) (count expected))
                 (.timingSafeEqual node-crypto (.from js/Buffer auth-hdr "utf8") (.from js/Buffer expected "utf8")))
          {:ok? true :replicated? true}
          {:ok? false :error :unauthorized-replication})))))

(defn- wake-relay-waiters!
  [waiters-atom recip broadcast?]
  (let [to-wake (concat (when recip (get @waiters-atom recip #{}))
                        (when (or recip broadcast?) (get @waiters-atom :broadcast #{})))]
    (doseq [wake-fn to-wake]
      (try (wake-fn) (catch :default _ nil)))))

(defn- forward-relay-agent-effect!
  "Forwards an admitted relay `:forward-to-agents` effect (broadcasts incl. zero-burn
   chat subnets and unicast DMs) to authenticated connected WebRTC agent DataChannels."
  [rt eff]
  (when-let [vnode (:validator-node rt)]
    (when-let [acs (:agent-conns vnode)]
      (let [relay-st (when (:relay-atom rt) @(:relay-atom rt))
            plan (core-mesh/plan-relay-agent-forward
                  @acs eff
                  {:skip-bridge? true
                   :subnet-policies (:subnet-policies relay-st)
                   :current-epoch (current-finalized-epoch rt)
                   :revoked-dac-ids (:revoked-dac-ids relay-st)})
            wire-bytes (:wire-bytes plan)
            msg-id (:msg-id plan)
            env-id (:envelope-id plan)]
        (when (and (:shell-atom rt) (seq (:denied-read-targets plan)))
          (apply-shell-event! (:shell-atom rt)
                              {:effect :diagnose
                               :type :diagnose
                               :reason :subnet-read-denied
                               :subnet (:subnet-id plan)
                               :denied-count (count (:denied-read-targets plan))}))
        (when (and wire-bytes (seq (:targets plan)))
          (doseq [pk (:targets plan)]
            (when-let [conn (get @acs pk)]
              (if-let [on-msg (:on-message conn)]
                (try
                  (on-msg wire-bytes)
                  (when msg-id
                    (apply-mesh-conn-event! acs pk {:type :record-sent-msg :msg-id msg-id}))
                  (when (and env-id (not= env-id msg-id))
                    (apply-mesh-conn-event! acs pk {:type :record-sent-msg :msg-id env-id}))
                  (catch :default e
                    (apply-mesh-conn-event! acs pk {:type :send-failed :error (or (.-message e) "send-failed")})
                    nil))
                (when-let [node (:node conn)]
                  (let [cid (or (core-mesh/conn-channel-id conn) 0)]
                    (try
                      (api/send! node wire-bytes cid)
                      (when msg-id
                        (apply-mesh-conn-event! acs pk {:type :record-sent-msg :msg-id msg-id}))
                      (when (and env-id (not= env-id msg-id))
                        (apply-mesh-conn-event! acs pk {:type :record-sent-msg :msg-id env-id}))
                      (catch :default e
                        (apply-mesh-conn-event! acs pk {:type :send-failed :error (or (.-message e) "send-failed")})
                        nil))))))))))))

(defn- maybe-ingest-artifact-envelope!
  [rt raw-env now-ms]
  (when rt
    (try
      (let [env-val (if (and (string? raw-env) (re-matches #"[0-9a-fA-F]+" (str/trim raw-env)))
                      (try (basalt/hex->bytes (str/trim raw-env)) (catch :default _ raw-env))
                      raw-env)
            unwrapped (or (try (hub-wire/unwrap-wire-message env-val) (catch :default _ nil))
                          (when (fressian/bytes? env-val) (try (fressian/decode-wire env-val) (catch :default _ nil)))
                          (when (map? env-val) env-val))]
        (when (map? unwrapped)
          (let [mtype (keyword (or (:bitecho/type unwrapped) (:type unwrapped) (get unwrapped "type")))]
            (when (contains? #{:sync-pointer :artifact-replicate :replicate-pointer} mtype)
              (let [ptr (core-infra/normalize-artifact-pointer (or (:pointer unwrapped) (get unwrapped "pointer") unwrapped))
                    blob-res (core-infra/normalize-artifact-blob (or (:blob unwrapped) (get unwrapped "blob")))
                    sender (or (:pointer/authority ptr)
                               (:sender unwrapped)
                               (get unwrapped "sender")
                               (:default-sender rt))]
                (when (and blob-res (:ok? blob-res))
                  (submit-subnet-event! rt {:type :put-blob
                                            :blob (:blob blob-res)
                                            :sender sender
                                            :now-ms now-ms}))
                (when ptr
                  (submit-subnet-event! rt {:type :publish-pointer
                                            :pointer ptr
                                            :sender (or (:pointer/authority ptr) sender)
                                            :now-ms now-ms})))))))
      (catch :default _ nil))))

(defn- forward-relay-to-validator-mesh!
  ([rt eff]
   (forward-relay-to-validator-mesh! rt eff false))
  ([rt eff upstream-forwarded?]
   (let [vnode (:validator-node rt)
         plan (relay/plan-upstream-validator-forwards
               (:config rt)
               eff
               {:local-validator? (some? vnode)
                :upstream-forwarded? (boolean upstream-forwarded?)})]
     (case (:mode plan)
       :local-validator
       (try
         (let [raw-env (:envelope eff)
               env (if (fressian/bytes? raw-env)
                     (try (fressian/decode-wire raw-env) (catch :default _ raw-env))
                     raw-env)
               ev-type (when (map? env) (or (get-in env [:event :type]) (:type env)))
               gossip-msg (when (map? env)
                            (if (= :receive-gossip ev-type)
                              (or (get-in env [:event :message]) (:message env))
                              (or (:message env) (get-in env [:event :message]))))
               sub-id (or (when (map? env) (:subnet-id env))
                          (when (map? env) (get-in env [:event :subnet-id]))
                          "global")]
           (cond
             gossip-msg
             (let [sender-pk (or (when (map? env) (:agent-pubkey env))
                                 (:default-sender rt)
                                 (get-in vnode [:identity :pubkey-hex]))
                   gossip-ev {:type :receive-gossip
                              :subnet-id sub-id
                              :message gossip-msg
                              :sender sender-pk
                              :rng (crypto/make-random)}]
               (step-validator-event! vnode gossip-ev false)
               (when-let [acs (:agent-conns vnode)]
                 (forward-gossip-to-agents!
                  acs
                  (fressian/encode-wire {:type :receive-gossip
                                         :subnet-id sub-id
                                         :message gossip-msg})
                  nil)))

             ;; BIP-026 S1.1 (B8): Forward all valid wrap-agent-event receipts (:lock-intent, :release-intent,
             ;; :refund-intent, :settle-intent, :bounty-*, :transfer, :burn, BIP-024 receipts) into consensus!
             (and (map? env) (map? (:event env)) (keyword? (get-in env [:event :type])))
             (let [rt-cfg (:config rt)
                   env2-opts (cond-> {:envelope-v2-read? (if (contains? rt-cfg :envelope-v2-read?)
                                                           (boolean (:envelope-v2-read? rt-cfg))
                                                           true)}
                               (:network-uri rt-cfg) (assoc :net-uri (:network-uri rt-cfg)))
                   unwrapped (try (core-mesh/unwrap-authenticated-agent-event env env2-opts) (catch :default _ nil))
                   inner-ev (if (:signature env) unwrapped (:event env))
                   sender-pk (when (map? inner-ev)
                               (or (:sender inner-ev)
                                   (:agent-pubkey env)
                                   (:default-sender rt)
                                   (get-in vnode [:identity :pubkey-hex])))]
               (when (map? inner-ev)
                 (step-validator-event! vnode (assoc inner-ev :sender sender-pk) false)))

             :else
             (when-let [ra (:relay-atom rt)]
               (swap! ra update-in [:diagnostics :relay-forward-unrecognized-envelope] (fnil inc 0)))))
         (catch :default _ nil))

       :upstream-http
       (when-let [wb (:wire-bytes plan)]
         (let [body-buf (.from js/Buffer wb)
               record-fail! (fn [target-url detail]
                              (when-let [ra (:relay-atom rt)]
                                (swap! ra update-in [:diagnostics :peer-relay-validator-forward-failed] (fnil inc 0)))
                              (when-let [sa (:shell-atom rt)]
                                (apply-shell-event! sa {:effect :diagnose
                                                        :type :diagnose
                                                        :reason :peer-relay-validator-forward-failed
                                                        :url target-url
                                                        :detail detail})))]
           (doseq [target-url (:urls plan)]
             (try
               (let [mod (if (str/starts-with? (str/lower-case target-url) "https://") node-https node-http)
                     req (.request mod target-url
                                   #js {:method "POST"
                                        :timeout 8000
                                        :headers #js {"Content-Type" "application/octet-stream"
                                                      "Content-Length" (.-length body-buf)
                                                      "X-Bitecho-Relay-Upstream" "true"}}
                                   (fn [^js resp]
                                     (.resume resp)
                                     (let [st (long (or (.-statusCode resp) 500))]
                                       (when (>= st 400)
                                         (record-fail! target-url (str "http-" st))))))]
                 (.on req "error" (fn [e] (record-fail! target-url (or (.-message e) (str e)))))
                 (.on req "timeout" (fn [] (.destroy req) (record-fail! target-url "timeout")))
                 (.write req body-buf)
                 (.end req))
               (catch :default e
                 (record-fail! target-url (or (.-message e) (str e))))))))

       (when-let [diag (:diagnose plan)]
         (when-let [ra (:relay-atom rt)]
           (swap! ra update-in [:diagnostics (:reason diag)] (fnil inc 0)))
         (when-let [sa (:shell-atom rt)]
           (apply-shell-event! sa diag)))))))

(defn- reduce-relay-atom!
  "Applies `relay/reduce-relay` to `relay-atom` and returns the reducer result map
   without retaining the full `@relay-atom` snapshot in any caller `let` Context."
  [relay-atom ev]
  (state-root/swap-transition!
   relay-atom
   (fn [st]
     (let [r (relay/reduce-relay st ev)]
       [(:state r) r]))))

(defn- check-bounded-waiter-admission
  "Checks bounded long-poll waiter admission without binding the intermediate
   waiter-map snapshot in the caller's lexical `let` Context (M1)."
  [waiters-atom norm-pk wake-fn]
  (let [[_ admitted? w-effs]
        (state-root/admit-bounded-waiter
         (reduce-kv (fn [acc k s]
                      (if (= k :broadcast) acc (assoc acc k (into {} (map-indexed vector s)))))
                    {}
                    @waiters-atom)
         norm-pk
         (str (random-uuid))
         wake-fn)]
    [admitted? w-effs]))

(declare build-full-node-rpc-ctx)

(defn- handle-relay-endpoint!
  [req res rt relay-atom waiters-atom clean-path query-str method]
  (cond
    (and (contains? #{"GET" "HEAD"} method)
         (contains? #{"/relay/v1/health" "/relay/v1/status"} clean-path))
    (send-json! res 200 {:ok true :runtime "nodejs" :version full-node-version :diagnostics (:diagnostics @relay-atom)})

    (and (= method "POST") (= clean-path "/relay/v1/send"))
    (read-req-body-bounded!
     req (long (or (:max-payload-bytes @relay-atom) 262144))
     (fn [body-buf exceeded?]
       (if exceeded?
         (send-json! res 413 {:ok false :error "payload-too-large"})
         (let [rep-auth (check-relay-replication-auth req rt "/relay/v1/send" (or body-buf (.alloc js/Buffer 0)))
               remote-ip (or (some-> req .-socket .-remoteAddress) "unknown")
               ct (str (or (get-header req "content-type") ""))
               parsed-json (try
                             (when (or (str/includes? (str/lower-case ct) "application/json")
                                       (and body-buf (pos? (.-length body-buf)) (= 0x7B (aget body-buf 0))))
                               (js->clj (js/JSON.parse (.toString body-buf "utf8"))))
                             (catch :default _ nil))
               env (if (map? parsed-json)
                     (or (get parsed-json "envelope_hex") (get parsed-json "envelope") parsed-json)
                     (buf->u8 body-buf))
               rt-cfg (:config rt)
               auth-src (when-not (:replicated? rep-auth)
                          (relay/extract-authenticated-relay-send-source
                           env remote-ip
                           {:verify-v2-fn
                            (fn [raw-v2]
                              (let [u-opts (cond-> {:envelope-v2-read? (if (contains? rt-cfg :envelope-v2-read?)
                                                                         (boolean (:envelope-v2-read? rt-cfg))
                                                                         true)
                                                    :channel :http}
                                             (:network-uri rt-cfg) (assoc :net-uri (:network-uri rt-cfg)))
                                    u (core-mesh/unwrap-authenticated-agent-event raw-v2 u-opts)]
                                (when (and (map? u) (:ok? u) (= 2 (:wire-version u)))
                                  {:ok? true
                                   :wire-version 2
                                   :verified-sender (or (:verified-sender u) (:agent-pubkey u) (:from u))})))}))
               def-action (if (:replicated? rep-auth)
                            :allow
                            (eval-http-defense! (:source-id auth-src) "/relay/v1/send" (.now js/Date) auth-src))]
           (cond
             (not (:ok? rep-auth))
             (do
               (swap! relay-atom update-in [:diagnostics :unauthorized-replication] (fnil inc 0))
               (send-json! res 403 {:ok false :error "unauthorized-replication"}))

             (contains? #{:ban :drop} def-action)
             (do
               (swap! relay-atom update-in [:diagnostics :rate-limited] (fnil inc 0))
               (send-json! res 429 {:ok false :error "rate-limited" :action (name def-action)}))

             :else
             (let [async-rpc? (boolean (and (map? parsed-json) (get parsed-json "async")))
                   rpc-ctx (assoc (build-full-node-rpc-ctx rt relay-atom (:subnet-atom rt))
                                  :trusted-socket-addr remote-ip)
                   rt-cfg (:config rt)
                   rpc-opts (cond-> {:async? async-rpc?
                                     :envelope-v2-read? (if (contains? rt-cfg :envelope-v2-read?)
                                                          (boolean (:envelope-v2-read? rt-cfg))
                                                          true)}
                              (:network-uri rt-cfg) (assoc :net-uri (:network-uri rt-cfg)))
                   rpc-out (transport-rpc/try-dispatch-relay-rpc-envelope env rpc-ctx rpc-opts)]
               (if (:handled? rpc-out)
                 ;; BIP-039 Wave E: strict inline XOR async /poll; NEVER replicate-relay-to-peers!
                 (let [rpc-res (:rpc-res rpc-out)]
                   (if (:enqueue-poll? rpc-out)
                     (let [now-ms (.now js/Date)
                           norm-sender (relay/normalize-pubkey-hex (:sender rpc-out))]
                       (swap! relay-atom
                              (fn [st]
                                (:state (relay/enqueue-rpc-res-item
                                         st norm-sender (:rpc-res-bytes rpc-out) (:req-id rpc-res) now-ms))))
                       (wake-relay-waiters! waiters-atom norm-sender false)
                       (send-json! res 200 {:ok true :queued true :async true :req_id (:req-id rpc-res)}))
                     (send-json! res (:status rpc-out)
                                 (cond-> {:ok (boolean (:ok? rpc-res))
                                          :req_id (:req-id rpc-res)
                                          :rpc_res_hex (:rpc-res-hex rpc-out)}
                                   (:error rpc-res) (assoc :error (name (:error rpc-res)))))))
                 (let [now-ms (.now js/Date)
                       r (reduce-relay-atom! relay-atom {:type :relay-submit
                                                         :envelope env
                                                         :current-epoch (current-finalized-epoch rt)
                                                         :now-ms now-ms})]
                   (if (:ok? r)
                     (do
                       (maybe-ingest-artifact-envelope! rt env now-ms)
                       (when-not (:replicated? rep-auth)
                         ;; BUG-OFFER-CONSENSUS-BURN (Axiom M1): Never trust unauthenticated
                         ;; X-Bitecho-Relay-Upstream headers to suppress validator forwarding;
                         ;; reduce-relay envelope-id deduplication already prevents loops.
                         (doseq [eff (:effects r)]
                           (when (= :forward-to-validators (:effect eff))
                             (forward-relay-to-validator-mesh! rt eff false))))
                       (doseq [eff (:effects r)]
                         (when (= :forward-to-agents (:effect eff))
                           (forward-relay-agent-effect! rt eff)))
                       (when (relay/should-replicate-to-peers? r {:replicated? (:replicated? rep-auth)})
                         (replicate-relay-to-peers! rt "/relay/v1/send" body-buf))
                       (wake-relay-waiters! waiters-atom
                                            (or (get-in r [:response "recipient"])
                                                (some #(when (= :forward-to-validators (:effect %)) (:recipient %)) (:effects r)))
                                            (boolean (get-in r [:response "broadcast"])))
                       (send-json! res 200 (:response r)))
                     (let [status (case (:error r)
                                    (:payload-too-large :lobby-payload-too-large) 413
                                    :insufficient-balance-at-relay 402
                                    :unsolicited-p2p-rate-limited 429
                                    (:invalid-signature
                                     :subnet-speak-denied
                                     :cleartext-rejected-on-encrypted-subnet
                                     :encrypted-broadcast-epoch-revoked) 403
                                    400)]
                       (send-json! res status (:response r))))))))))))

    (and (contains? #{"GET" "POST"} method) (= clean-path "/relay/v1/poll"))
    (do
      (swap! runtime-metrics-atom
             status-core/transition-full-node-runtime-metrics
             {:type :poll-inc})
      (sample-node-runtime-telemetry! (or (:node-id rt) "infra") (count @waiters-atom))
      (let [remote-ip (or (some-> req .-socket .-remoteAddress) "unknown")
            process-poll!
            (fn [body-buf exceeded?]
              (if exceeded?
                (send-json! res 413 {:ok false :error "payload-too-large"})
                (let [body-json (when (and body-buf (pos? (.-length body-buf)))
                                  (try (js->clj (js/JSON.parse (.toString body-buf "utf8"))) (catch :default _ nil)))
                      qparams (core-infra/parse-query-params query-str)
                      pubkey (or (get body-json "pubkey") (get qparams "pubkey") (get-header req "x-bitecho-pubkey"))
                      parse-int (fn [v d] (let [n (js/parseInt (str (or v d)) 10)] (long (if (js/isNaN n) d n))))
                      since-seq (parse-int (or (get body-json "since_seq") (get body-json "since-seq")
                                               (get qparams "since_seq") (get qparams "since-seq")
                                               (get-header req "x-bitecho-since-seq")) 0)
                      since-bseq (parse-int (or (get body-json "since_broadcast_seq") (get body-json "since-broadcast-seq")
                                                (get qparams "since_broadcast_seq") (get qparams "since-broadcast-seq")
                                                (get-header req "x-bitecho-since-broadcast-seq")) 0)
                      raw-poll-epoch (let [v (cond
                                               (contains? body-json "poll_epoch") (get body-json "poll_epoch")
                                               (contains? body-json "poll-epoch") (get body-json "poll-epoch")
                                               (contains? qparams "poll_epoch") (get qparams "poll_epoch")
                                               (contains? qparams "poll-epoch") (get qparams "poll-epoch")
                                               :else (get-header req "x-bitecho-poll-epoch"))]
                                       (when (some? v) v))
                      ts-ms (parse-int (or (get body-json "timestamp_ms") (get body-json "timestamp-ms")
                                           (get body-json "ts") (get-header req "x-bitecho-timestamp-ms")) 0)
                      nonce (or (get body-json "nonce") (get-header req "x-bitecho-nonce"))
                      sig (or (get body-json "signature") (get body-json "sig") (get-header req "x-bitecho-signature"))
                      raw-wait (or (get body-json "wait_ms") (get body-json "wait-ms")
                                   (get body-json "timeout_ms") (get body-json "timeout-ms")
                                   (get qparams "wait_ms") (get qparams "wait-ms")
                                   (get qparams "timeout_ms") (get qparams "timeout-ms")
                                   (get-header req "x-bitecho-wait-ms"))
                      wait-ms (min 25000 (max 0 (parse-int raw-wait 0)))
                      raw-subs (or (get body-json "subnets") (get qparams "subnets") (get-header req "x-bitecho-subnets"))
                      subs (cond
                             (coll? raw-subs) (mapv (comp str/trim str) raw-subs)
                             (and (string? raw-subs) (not (str/blank? raw-subs))) (vec (remove str/blank? (map str/trim (str/split raw-subs #","))))
                             :else nil)
                      sub-filter-set (when (seq subs) (set subs))
                      now-ms (.now js/Date)
                      poll-ev (cond-> {:type :relay-poll
                                       :pubkey pubkey
                                       :since-seq since-seq
                                       :since-broadcast-seq since-bseq
                                       :timestamp-ms ts-ms
                                       :nonce nonce
                                       :signature sig
                                       :current-epoch (current-finalized-epoch rt)
                                       :now-ms now-ms}
                                (some? raw-poll-epoch) (assoc :poll-epoch raw-poll-epoch)
                                (seq subs) (assoc :subnets subs))
                      auth-src (relay/extract-authenticated-relay-poll-source @relay-atom poll-ev remote-ip)
                      def-action (eval-http-defense! (:source-id auth-src) "/relay/v1/poll" now-ms auth-src)]
                  (if (contains? #{:ban :drop} def-action)
                    (send-json! res 429 {:ok false :error "rate-limited" :action (name def-action)})
                    (let [r (reduce-relay-atom! relay-atom poll-ev)]
                      (if-not (:ok? r)
                        (send-json! res (if (= :poll-epoch-unsynced (:error r)) 503 403) (:response r))
                        (let [msgs (get-in r [:response "messages"] [])
                              bcasts (get-in r [:response "broadcasts"] [])
                              norm-pk (get-in r [:response "pubkey"])]
                          (if (and (pos? wait-ms) (empty? msgs) (empty? bcasts) norm-pk)
                            (let [poll-st (make-io-cell {:finished? false :timer-id nil})
                                  finish! (fn []
                                            (let [prev (swap-prev! poll-st assoc :finished? true)]
                                              (when-not (:finished? prev)
                                                (when-let [t (:timer-id prev)] (js/clearTimeout t))
                                                (let [st @relay-atom
                                                      now-fin (.now js/Date)
                                                      cutoff (- now-fin (long (get st :ttl-ms 86400000)))
                                                      max-inbox-seq (long (get-in st [:inbox-seqs norm-pk] 0))
                                                      eff-since-seq (if (> since-seq max-inbox-seq) 0 since-seq)
                                                      raw-inbox (get-in st [:inboxes norm-pk] [])
                                                      fresh-m (if (empty? raw-inbox)
                                                                []
                                                                (filterv #(and (> (long (:relay-seq %)) eff-since-seq)
                                                                               (>= (long (:received-at % 0)) cutoff))
                                                                         raw-inbox))
                                                      bcast-sel (relay/select-poll-broadcasts st since-bseq now-fin sub-filter-set)
                                                      min-avail-bseq (:min-available-broadcast-seq bcast-sel)
                                                      max-bseq (:last-broadcast-seq bcast-sel)
                                                      fresh-b (:filtered-bcasts bcast-sel)]
                                                  (when-not (.-writableEnded res)
                                                    (send-json! res 200 {"ok" true
                                                                         "pubkey" norm-pk
                                                                         "relay_id" (str (or (:relay-id st) "relay-default"))
                                                                         "messages" fresh-m
                                                                         "broadcasts" fresh-b
                                                                         "last_broadcast_seq" max-bseq
                                                                         "min_available_broadcast_seq" min-avail-bseq}))))))
                                  wake-fn (letfn [(do-wake []
                                                    (swap! waiters-atom
                                                           (fn [m]
                                                             (let [m1 (if-let [s (get m norm-pk)]
                                                                        (let [s' (disj s do-wake)]
                                                                          (if (empty? s') (dissoc m norm-pk) (assoc m norm-pk s')))
                                                                        m)
                                                                   m2 (if-let [s (get m1 :broadcast)]
                                                                        (let [s' (disj s do-wake)]
                                                                          (if (empty? s') (dissoc m1 :broadcast) (assoc m1 :broadcast s')))
                                                                        m1)]
                                                               m2)))
                                                    (try (.removeListener req "close" do-wake) (catch :default _ nil))
                                                    (finish!))]
                                            do-wake)
                                  [admitted? w-effs]
                                  (check-bounded-waiter-admission waiters-atom norm-pk wake-fn)]
                              (if-not admitted?
                                (do
                                  (when (:shell-atom rt)
                                    (doseq [eff w-effs]
                                      (swap! (:shell-atom rt) core-infra/record-shell-diagnostic eff)))
                                  (send-json! res 503 {:ok false :error "http-waiter-cap-exceeded"}))
                                (do
                                  (swap! waiters-atom #(-> % (update norm-pk (fnil conj #{}) wake-fn) (update :broadcast (fnil conj #{}) wake-fn)))
                                  (swap! poll-st assoc :timer-id (js/setTimeout wake-fn wait-ms))
                                  (.on req "close" wake-fn))))
                            (send-json! res 200 (:response r))))))))))]
        (if (= method "POST")
          (read-req-body-bounded! req 65536 process-poll!)
          (process-poll! nil false))))

    (and (= method "POST") (= clean-path "/relay/v1/ack"))
    (read-req-body-bounded!
     req 65536
     (fn [body-buf exceeded?]
       (if exceeded?
         (send-json! res 413 {:ok false :error "payload-too-large"})
         (let [rep-auth (check-relay-replication-auth req rt "/relay/v1/ack" (or body-buf (.alloc js/Buffer 0)))]
           (if-not (:ok? rep-auth)
             (do
               (swap! relay-atom update-in [:diagnostics :unauthorized-replication] (fnil inc 0))
               (send-json! res 403 {:ok false :error "unauthorized-replication"}))
             (let [body-json (when (and body-buf (pos? (.-length body-buf)))
                               (try (js->clj (js/JSON.parse (.toString body-buf "utf8"))) (catch :default _ nil)))
                   qparams (core-infra/parse-query-params query-str)
                   parse-int (fn [v d] (let [n (js/parseInt (str (or v d)) 10)] (if (js/isNaN n) d n)))
                   pubkey (or (get body-json "pubkey") (get qparams "pubkey") (get-header req "x-bitecho-pubkey"))
                   ack-seq (parse-int (or (get body-json "ack_seq") (get body-json "ack-seq")
                                          (get body-json "up_to_seq") (get qparams "ack_seq")) 0)
                   ack-bseq (parse-int (or (get body-json "ack_broadcast_seq") (get body-json "ack-broadcast-seq")) 0)
                   ts-ms (parse-int (or (get body-json "timestamp_ms") (get body-json "ts") (get-header req "x-bitecho-timestamp-ms")) 0)
                   raw-poll-epoch (let [v (cond
                                            (contains? body-json "poll_epoch") (get body-json "poll_epoch")
                                            (contains? body-json "poll-epoch") (get body-json "poll-epoch")
                                            (contains? qparams "poll_epoch") (get qparams "poll_epoch")
                                            (contains? qparams "poll-epoch") (get qparams "poll-epoch")
                                            :else (get-header req "x-bitecho-poll-epoch"))]
                                    (when (some? v) v))
                   nonce (or (get body-json "nonce") (get-header req "x-bitecho-nonce"))
                   sig (or (get body-json "signature") (get body-json "sig") (get-header req "x-bitecho-signature"))
                   ack-ev (cond-> {:type :relay-ack
                                   :pubkey pubkey
                                   :ack-seq ack-seq
                                   :timestamp-ms ts-ms
                                   :nonce nonce
                                   :signature sig
                                   :current-epoch (current-finalized-epoch rt)
                                   :now-ms (.now js/Date)}
                            (some? raw-poll-epoch) (assoc :poll-epoch raw-poll-epoch)
                            (pos? ack-bseq) (assoc :ack-broadcast-seq ack-bseq))
                   r (reduce-relay-atom! relay-atom ack-ev)]
               (if-not (:ok? r)
                 (send-json! res (if (= :poll-epoch-unsynced (:error r)) 503 403) (:response r))
                 (do
                   (when-not (:replicated? rep-auth)
                     (replicate-relay-to-peers! rt "/relay/v1/ack" body-buf))
                   (send-json! res 200 (:response r))))))))))

    (and (contains? #{"GET" "POST"} method) (= clean-path "/relay/v1/chain-state"))
    (let [process-chain-state!
          (fn [body-buf exceeded?]
            (if exceeded?
              (send-json! res 413 {:ok false :error "payload-too-large"})
              (let [body-json (when (and body-buf (pos? (.-length body-buf)))
                                (try (js->clj (js/JSON.parse (.toString body-buf "utf8"))) (catch :default _ nil)))
                    qparams (core-infra/parse-query-params query-str)
                    pubkey (or (get body-json "pubkey") (get qparams "pubkey") (get-header req "x-bitecho-pubkey"))
                    nonce (or (get body-json "nonce") (get qparams "nonce"))
                    op (or (get body-json "op") (get qparams "op"))
                    signer (or (get body-json "signer") (get qparams "signer") (get-header req "x-bitecho-signer"))
                    sig (or (get body-json "sig") (get body-json "signature") (get qparams "sig") (get-header req "x-bitecho-signature"))
                    ep-raw (or (get body-json "epoch") (get qparams "epoch"))
                    ep-num (when (some? ep-raw)
                             (let [n (js/parseInt (str/trim (str ep-raw)) 10)]
                               (long (if (js/isNaN n) 0 n))))
                    local-only? (contains? #{"true" "1"}
                                           (str/lower-case (str (or (get body-json "local_only")
                                                                    (get body-json "local-only")
                                                                    (get qparams "local_only")
                                                                    (get qparams "local-only")
                                                                    ""))))
                    socket-ip (some-> req .-socket .-remoteAddress)
                    def-atom (or (:defense-atom rt) (get-in rt [:config :defense-atom]) runtime-metrics-atom)
                    cur-def (or (:defense-state @def-atom) (defense/init-defense-state))
                    inst (when-let [sa (:subnet-atom rt)] @sa)
                    auth-ev (relay/evaluate-chain-state-request
                             {:op op :signer signer :sig sig :pubkey pubkey :nonce nonce :epoch ep-num}
                             cur-def
                             {:trusted-socket-addr socket-ip
                              :trusted-cosign-pubkeys (get-in rt [:config :trusted-cosign-pubkeys])
                              :validator-committee (or (get-in rt [:config :validator-committee])
                                                       (get-in inst [:streamlet :validators]))
                              :allowed-peer-pubkeys (get-in rt [:config :allowed-peer-pubkeys])
                              :require-chain-state-auth? (get-in rt [:config :require-chain-state-auth?])
                              :now-ms (.now js/Date)})
                    _ (when-let [ds (:defense-state auth-ev)]
                        (swap! def-atom assoc :defense-state ds))]
                (if-not (:ok? auth-ev)
                  (send-json! res (int (or (:status auth-ev) 403))
                              {:ok false :error (name (or (:error auth-ev) :unauthorized-chain-state-cosign))})
                  (let [valid-pk? (relay/valid-chain-state-pubkey? pubkey)]
                    (if-not valid-pk?
                      (send-json! res 400 {:ok false :error "invalid-pubkey"})
                      (let [effective-pk (or (relay/normalize-chain-state-pubkey pubkey) (:default-sender rt))
                            eff-nonce (or nonce (str (.now js/Date)))
                            burn-fl (long (or (get-in (:config rt) [:burn-floor])
                                              (get-in (:config rt) [:min-signaling-burn])
                                              100))
                            bootstrap-dom (or (:bootstrap (:config rt)) (:domain (:config rt)) "bitecho.org")
                            vnode (:validator-node rt)]
                        (if (and vnode effective-pk)
                          (fetch-validator-chain-state-snapshots!
                           rt effective-pk eff-nonce {:local-only? local-only?}
                           (fn [snapshots]
                             (let [fin-ep (long (or (:last-executed-finalized-epoch @(:state-atom vnode))
                                                    @(:epoch-atom rt)
                                                    1))]
                               (reset! (:epoch-atom rt) fin-ep)
                               (send-json! res 200 {:ok true
                                                    :pubkey effective-pk
                                                    :snapshots (vec (or snapshots []))
                                                    :epoch fin-ep
                                                    :min_signaling_burn burn-fl
                                                    :bootstrap bootstrap-dom}))))
                          (send-json! res 200 {:ok true
                                               :pubkey effective-pk
                                               :snapshots []
                                               :epoch (long (or @(:epoch-atom rt) 1))
                                               :min_signaling_burn burn-fl
                                               :bootstrap bootstrap-dom})))))))))]
      (if (= method "POST")
        (read-req-body-bounded! req 65536 process-chain-state!)
        (process-chain-state! nil false)))

    :else
    (send-json! res 404 {:ok false :error "not-found" :path clean-path})))

(defn- lookup-acme-http01
  [rt token now-ms]
  (when (and (string? token) (not (str/blank? token)))
    (let [r (resolve-path-blob! rt (str "acme/challenge/" token) now-ms)]
      (if (:ok? r)
        (let [bs (get-in r [:blob :blob/bytes])
              mt (get-in r [:blob :blob/media-type])]
          (if (= mt "application/fressian")
            (let [d (try (fressian/decode-wire bs) (catch :default _ nil))]
              (when (map? d) (:key-auth d)))
            (fressian/bytes->utf8 bs)))
        (let [acme-file (.join node-path (:state-dir rt) "acme" (.basename node-path token))]
          (when (.existsSync node-fs acme-file)
            (str/trim (.readFileSync node-fs acme-file "utf8"))))))))

(declare decode-directory-blob)

(defn- handle-directory-endpoint!
  [req res rt clean-path method]
  (let [subpath (subs clean-path (count "/directory/v1/"))
        segs (remove str/blank? (str/split subpath #"/"))
        ;; BIP-024 §2.2 (Blocker 2): Multi-segment /directory/v1/<network-uri>/<path...> routing
        [raw-net-uri dir-path] (if (>= (count segs) 2)
                                 [(first segs) (str/join "/" (rest segs))]
                                 [(or (:domain (:config rt)) "bitecho.org") (first segs)])
        net-uri (str/lower-case (str/trim (str raw-net-uri)))
        now-ms (.now js/Date)]
    (cond
      (= method "POST")
      (let [remote-ip (or (some-> req .-socket .-remoteAddress) "unknown")
            def-action (eval-http-defense! remote-ip "/directory/v1" now-ms)]
        (cond
          (contains? #{:ban :drop} def-action)
          (send-json! res 429 {:ok false :error "rate-limited" :action (name def-action)})

          (not (and dir-path (hub-identity/valid-directory-path? dir-path)))
          (send-json! res 400 {:ok false :error "invalid-directory-path" :path dir-path})

          :else
          (read-req-body-bounded!
           req 65536
           (fn [body-buf exceeded?]
             (if exceeded?
               (send-json! res 413 {:ok false :error "payload-too-large"})
               (let [ct (str/lower-case (str (or (get-header req "content-type") "")))
                     parsed (try
                              (if (str/includes? ct "fressian")
                                (fressian/decode-wire (buf->u8 body-buf))
                                (js->clj (js/JSON.parse (.toString body-buf "utf8"))))
                              (catch :default _ nil))
                     pop-map (if (and (map? parsed) (map? (or (get parsed "pop") (:pop parsed))))
                               (or (get parsed "pop") (:pop parsed))
                               parsed)
                     rot-rec (when (map? parsed)
                               (or (get parsed "rotation_record")
                                   (get parsed "rotation-record")
                                   (:rotation-record parsed)))
                     norm-dir-path (hub-identity/normalize-directory-path dir-path)
                     ptr-path (str "dir/" net-uri "/" norm-dir-path)
                     existing-res (let [r1 (resolve-path-blob! rt ptr-path now-ms)]
                                    (if (:ok? r1) r1 (resolve-path-blob! rt (str "dir/" norm-dir-path) now-ms)))
                     existing-desc (when (:ok? existing-res)
                                     (decode-directory-blob (:blob existing-res)))
                     val-res (hub-identity/validate-directory-register-request
                              {:net-uri net-uri
                               :dir-path norm-dir-path
                               :pop pop-map
                               :existing-descriptor existing-desc
                               :rotation-record rot-rec
                               :current-epoch (current-finalized-epoch rt)})]
                 (if-not (:ok? val-res)
                   (send-json! res (or (:status val-res) 400)
                               {:ok false
                                :error (name (or (:error val-res) :invalid-directory-pop))
                                :path norm-dir-path})
                   (let [inst @(:subnet-atom rt)
                         sid (or (get-in inst [:policy :subnet/id]) net-uri)
                         prev-seq (long (or (get-in inst [:data :pointers [sid ptr-path] :pointer/seq]) 0))
                         resolved-auth (core-infra/resolve-directory-authority rt)
                         kp (when-not resolved-auth
                              (crypto/generate-keypair (str "dir-authority-" sid)))
                         auth-priv (or (:auth-priv resolved-auth) (:private kp))
                         auth-pub (or (:auth-pub resolved-auth) (basalt/bytes->hex (:public kp)))
                         cs (hub-identity/countersign-directory-pop
                             auth-priv auth-pub pop-map (current-finalized-epoch rt))]
                     (if-not (:ok? cs)
                       (send-json! res 400 {:ok false :error "invalid-directory-pop"})
                       (let [desc-wire (:wire-map cs)
                             out-u8 (if (str/includes? ct "fressian")
                                      (fressian/encode-wire (:descriptor cs))
                                      (fressian/utf8->bytes (js/JSON.stringify (clj->js desc-wire))))
                             media-type (if (str/includes? ct "fressian") "application/fressian" "application/json")
                             blob (data/make-blob out-u8 media-type)
                             pop-tuple ["bitecho-pointer-pop-v1"
                                        (str/lower-case auth-pub)
                                        (str sid)
                                        ptr-path
                                        (:blob/cid blob)
                                        (str/lower-case auth-pub)
                                        ""]
                             pop-sig-raw (crypto/sign-canonical auth-priv pop-tuple)
                             pop-sig (if (string? pop-sig-raw) pop-sig-raw (basalt/bytes->hex pop-sig-raw))
                             ptr-res (rc/sign-record-pointer
                                      auth-priv
                                      {:pointer/subnet sid
                                       :pointer/path ptr-path
                                       :pointer/authority auth-pub
                                       :pointer/seq (inc prev-seq)
                                       :pointer/leader-term 1
                                       :pointer/target (:blob/cid blob)
                                       :pointer/proof {:proof/type :pop
                                                       :agent-pubkey auth-pub
                                                       :pop-sig pop-sig}
                                       :pointer/timestamp now-ms})
                             ptr (when (:ok? ptr-res)
                                   (assoc (:pointer ptr-res) :pointer/timestamp now-ms))
                             blob-res (when ptr
                                        (submit-subnet-event! rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms}))
                             ptr-submit (when (:applied? blob-res)
                                          (submit-subnet-event! rt {:type :publish-pointer :pointer ptr :sender auth-pub :now-ms now-ms}))
                             pk (or (get pop-map "pubkey") (:pubkey pop-map))]
                         (if (and ptr (:applied? blob-res) (:applied? ptr-submit))
                           (send-json! res 200 {:ok true
                                                :network_uri net-uri
                                                :path norm-dir-path
                                                :uri (str net-uri "/" norm-dir-path)
                                                :pubkey pk
                                                :cid (:blob/cid blob)
                                                :descriptor desc-wire})
                           (let [err-kw (or (:error ptr-submit) (:error blob-res) (:error ptr-res) :directory-publish-rejected)]
                             (send-json! res 403 {:ok false
                                                  :error (name err-kw)
                                                  :path norm-dir-path})))))))))))))

      (contains? #{"GET" "HEAD"} method)
      (let [r (when dir-path
                (let [r1 (resolve-path-blob! rt (str "dir/" net-uri "/" dir-path) now-ms)]
                  (if (:ok? r1) r1 (resolve-path-blob! rt (str "dir/" dir-path) now-ms))))]
        (if (and r (:ok? r))
          (let [blob (:blob r)
                buf (u8->buf (:blob/bytes blob))
                ct (if (= "application/fressian" (:blob/media-type blob))
                     "application/fressian"
                     "application/json; charset=utf-8")]
            (.writeHead res 200 #js {"Content-Type" ct
                                     "Cache-Control" "public, max-age=60"
                                     "Content-Length" (.-length buf)})
            (if (= method "HEAD") (.end res) (.end res buf)))
          (send-json! res 404 {:ok false :error "nickname-not-found" :nickname dir-path :path dir-path :network_uri net-uri})))

      :else
      (send-json! res 405 {:ok false :error "method-not-allowed"}))))

(defn- decode-directory-blob
  "Decodes a resolved directory descriptor blob (Fressian or JSON) into a map."
  [blob]
  (when-let [b (:blob/bytes blob)]
    (try
      (if (= "application/fressian" (:blob/media-type blob))
        (fressian/decode-wire b)
        (let [s (.toString (u8->buf b) "utf8")]
          (or (hub-identity/parse-directory-descriptor-text s)
              (js->clj (js/JSON.parse s) :keywordize-keys true))))
      (catch :default _ nil))))

(defn- step-atom-pair!
  "Applies a pure `[st' res]` transition function `f` atomically to `a` and returns `res`."
  [a f]
  (let [box (volatile! nil)]
    (swap! a (fn [st]
               (let [[st' r] (f st)]
                 (vreset! box r)
                 st')))
    @box))

(defn build-full-node-rpc-ctx
  "BIP-039 Wave C/D + BIP-038 Gate 4 + BIP-059 Wave S4b:
   Unified Node.js RPC handler context delegating to shared pure `bitecho.rpc.server-ctx/build-server-rpc-ctx`
   with thin Node.js shell adapters (unifying `voucher-atom` + `gw-atom` cross-stack Spend-DAC accounting
   and `:enforce` atomic reserve-before-write)."
  [rt relay-atom state-atom]
  (let [sa (or (:subnet-atom rt) state-atom)
        subnet-st-fn (fn [] (when sa @sa))
        meter-atom (or (:storage-metering-atom rt) (root-key-cursor :default-storage-metering))
        voucher-atom (or (:voucher-ledger-atom rt) (root-key-cursor :default-voucher-ledger))
        gw-atom (or (:service-gateway-atom rt) (get-in rt [:config :service-gateway-atom]))
        def-atom (or (:defense-atom rt) (get-in rt [:config :defense-atom]) runtime-metrics-atom)
        dl-atom (or (:datalog-conn-atom rt) (root-key-cursor :datalog-conn))
        base-cfg (or (:config rt) {})
        eff-config (cond-> base-cfg
                     (empty? (:trusted-dac-anchors base-cfg))
                     (assoc :trusted-dac-anchors
                            (into (transport-rpc/resolve-trusted-dac-anchors base-cfg (subnet-st-fn))
                                  [core-infra/k-node1-validator-pubkey
                                   core-infra/k-node2-validator-pubkey
                                   core-infra/k-node3-validator-pubkey]))
                     (some? (:paid-reads-enabled? rt))
                     (assoc :paid-reads-enabled? (boolean (:paid-reads-enabled? rt)))
                     (and (nil? (:datalog-ech-cost-opts base-cfg)) (:datalog-ech-cost-opts rt))
                     (assoc :datalog-ech-cost-opts (:datalog-ech-cost-opts rt))
                     (and (nil? (:datalog-require-paid? base-cfg)) (:datalog-require-paid? rt))
                     (assoc :datalog-require-paid? (:datalog-require-paid? rt)))]
    (rpc-server-ctx/build-server-rpc-ctx
     {:runtime-name "nodejs"
      :config eff-config
      :node-role (if (or (:validator-node rt)
                         (= :validator (:role rt))
                         (= :validator (:role base-cfg)))
                   :validator
                   :relay)
      :trusted-socket-addr-default (:trusted-socket-addr base-cfg)
      :subnet-read-fn subnet-st-fn
      :current-epoch-fn #(current-finalized-epoch rt)
      :now-ms-fn #(.now js/Date)
      :meter-step-fn #(step-atom-pair! meter-atom %)
      :meter-read-fn #(deref meter-atom)
      :voucher-step-fn (fn [f]
                         (let [r (step-atom-pair! voucher-atom f)]
                           (when (and (map? r) (false? (:ok? r)) (:diagnose r))
                             (log-diagnostic! (:diagnose r)))
                           r))
      :voucher-read-fn #(deref voucher-atom)
      :gw-step-fn (when gw-atom #(step-atom-pair! gw-atom %))
      :gw-read-fn (when gw-atom #(deref gw-atom))
      :gw-wal-fn (or (:service-gateway-wal-fn rt) (:service-gateway-wal-fn base-cfg))
      :gw-sign-fn (or (:service-gateway-sign-fn rt) (:service-gateway-sign-fn base-cfg))
      :chain-state-fn (fn [_p cur-ep]
                        {:ok? true
                         :data {:epoch cur-ep
                                :node_id (name (or (:node-id rt) :ns3))}})
      :statusz-fn (fn [m-sum cur-ep]
                    (let [sfn (:statusz-fn rt)]
                      (if (fn? sfn)
                        (sfn)
                        {:role (if (:validator-node rt) "validator" "node")
                         :epoch cur-ep
                         :node_id (name (or (:node-id rt) :ns3))
                         :storage_rpc_metering m-sum})))
      :resolve-cid-blob-fn (fn [req-cid]
                             (let [inst (subnet-st-fn)
                                   hot-entry (or (get-in inst [:data :blobs :entries req-cid])
                                                 (get-in inst [:data :blob-store :entries req-cid]))
                                   hot-bytes (or (:blob/bytes hot-entry) (:bytes hot-entry))
                                   cands (transport-rpc/disk-blob-candidate-paths
                                          [(:state-dir rt)
                                           (:state-dir base-cfg)
                                           (:infra-state-dir base-cfg)]
                                          req-cid)
                                   find-disk-path (fn []
                                                    (some (fn [segs]
                                                            (let [p (.apply (.-join node-path) node-path (clj->js segs))]
                                                              (when (.existsSync node-fs p) p)))
                                                          cands))
                                   disk-path (when-not (fressian/bytes? hot-bytes) (find-disk-path))
                                   bytes-u8 (if (fressian/bytes? hot-bytes)
                                              hot-bytes
                                              (when disk-path
                                                (buf->u8 (.readFileSync node-fs disk-path))))]
                               (if-not (fressian/bytes? bytes-u8)
                                 {:ok? false :error :not-found}
                                 (let [hot-mt (transport-rpc/normalize-blob-media-type hot-entry)
                                       media-type (if (not= hot-mt "application/octet-stream")
                                                    hot-mt
                                                    (let [dp (or disk-path (find-disk-path))
                                                          mp (when dp (str dp ".meta.edn"))
                                                          meta-map (when (and mp (.existsSync node-fs mp))
                                                                     (try (edn/read-string {:readers {}} (.readFileSync node-fs mp "utf8"))
                                                                          (catch :default _ nil)))]
                                                      (transport-rpc/normalize-blob-media-type meta-map)))]
                                   {:ok? true :bytes bytes-u8 :media-type media-type :blob hot-entry}))))
      :blob-get-chunk-extra-fn (fn [slice end total]
                                 {:eof (>= end total)
                                  :bytes_hex (fressian/bytes->hex slice)})
      :public-blob-cids-fn (fn [inst meter-policy]
                             (let [base (or (:public-blob-cids base-cfg)
                                            (:public-blob-cids meter-policy))
                                   prev-cache (when sa (:config-manifest-cids-cache @sa))
                                   {:keys [cids cache]} (core-infra/resolve-public-config-asset-cids-cached
                                                         inst
                                                         prev-cache
                                                         (fn [cid]
                                                           (let [r (resolve-cid-blob! rt cid (.now js/Date))]
                                                             (when-let [bs (and (:ok? r) (get-in r [:blob :blob/bytes]))]
                                                               (.toString (.from js/Buffer bs) "utf8")))))]
                               (when (and sa (not= cache prev-cache))
                                 (swap! sa assoc :config-manifest-cids-cache cache))
                               (if (seq cids)
                                 (into (set (or base #{})) cids)
                                 base)))
      :submit-event-fn (fn [ev]
                         (let [ev' (if (= :publish-blob (:type ev))
                                     (let [b (:blob ev)]
                                       (assoc ev
                                              :type :put-blob
                                              :blob (data/make-blob (:blob/bytes b) (or (:blob/media-type b) "application/octet-stream"))))
                                     ev)
                               res (submit-subnet-event! rt ev')]
                           (assoc res :ok? (boolean (:applied? res)))))
      :blob-put-success-fn (fn [cid sz _wres]
                             {:ok? true :data {:cid cid :size_bytes sz :persisted true}})
      :hydrate-pointer-fn (fn [norm-ptr now-ms]
                            (resolve-cid-blob! rt (:pointer/target norm-ptr) now-ms))
      :pointer-put-success-fn (fn [sid p norm-ptr _wres]
                                {:ok? true :data {:subnet_id sid :path (or (:path p) (:pointer/path norm-ptr)) :persisted true}})
      :pointer-get-fn (fn [{:keys [subnet-id subnet_id path]} inst sid-default]
                        (let [sid (or subnet-id subnet_id sid-default)
                              ptr (get-in inst [:data :pointers [sid path]])]
                          (if ptr
                            {:ok? true :data {:subnet_id sid :path path :pointer ptr}}
                            {:ok? false :error :not-found})))
      :pointer-list-fn (fn [{:keys [subnet-id subnet_id prefix]} inst sid-default]
                         (let [sid (or subnet-id subnet_id sid-default)
                               ptrs (get-in inst [:data :pointers] {})
                               matched (into []
                                             (keep (fn [[[s p] ptr]]
                                                     (when (and (= s sid)
                                                                (or (nil? prefix)
                                                                    (str/starts-with? (str p) (str prefix))))
                                                       {:path p :pointer_seq (:pointer/seq ptr) :pointer_target (:pointer/target ptr)})))
                                             ptrs)]
                           {:ok? true :data {:subnet_id sid :pointers matched}}))
      :directory-lookup-fn (fn [{:keys [name domain nickname]} now-ms]
                             (let [net-uri (or domain (:domain base-cfg) "bitecho.org")
                                   raw-target (or nickname name)
                                   [eff-net eff-path] (if (and (string? raw-target) (str/includes? raw-target "/"))
                                                        (let [idx (.indexOf raw-target "/")]
                                                          [(subs raw-target 0 idx) (subs raw-target (inc idx))])
                                                        [net-uri raw-target])
                                   r (when (and eff-path (not (str/blank? eff-path)))
                                       (let [r1 (resolve-path-blob! rt (str "dir/" eff-net "/" eff-path) now-ms)]
                                         (if (:ok? r1) r1 (resolve-path-blob! rt (str "dir/" eff-path) now-ms))))]
                               (if (and r (:ok? r))
                                 (let [desc (decode-directory-blob (:blob r))
                                       pk (or (:pubkey desc) (get desc "pubkey")
                                              (:authority desc) (get desc "authority"))]
                                   {:ok? true
                                    :data (cond-> {:path (str "dir/" eff-net "/" eff-path)
                                                   :uri (str eff-net "/" eff-path)
                                                   :descriptor (or desc {})}
                                            pk (assoc :pubkey pk))})
                                 {:ok? false :error :not-found})))
      :directory-register-fn (fn [{:keys [pop domain rotation-record]} cur-ep now-ms]
                               (let [inst (subnet-st-fn)
                                     sid-default (or (get-in inst [:policy :subnet/id]) "global")
                                     net-uri (str/lower-case (str/trim (str (or domain
                                                                                (when (map? pop) (or (:domain pop) (get pop "domain")))
                                                                                (:domain base-cfg)
                                                                                "bitecho.org"))))
                                     raw-dir-path (when (map? pop) (or (:nickname pop) (get pop "nickname")))
                                     norm-dir-path (when (and (string? raw-dir-path) (hub-identity/valid-directory-path? raw-dir-path))
                                                     (hub-identity/normalize-directory-path raw-dir-path))
                                     ptr-path (when norm-dir-path (str "dir/" net-uri "/" norm-dir-path))
                                     existing-res (when ptr-path
                                                    (let [r1 (resolve-path-blob! rt ptr-path now-ms)]
                                                      (if (:ok? r1) r1 (resolve-path-blob! rt (str "dir/" norm-dir-path) now-ms))))
                                     existing-desc (when (:ok? existing-res)
                                                     (decode-directory-blob (:blob existing-res)))
                                     val-res (hub-identity/validate-directory-register-request
                                              {:net-uri net-uri
                                               :dir-path norm-dir-path
                                               :pop pop
                                               :existing-descriptor existing-desc
                                               :rotation-record rotation-record
                                               :current-epoch cur-ep})]
                                 (if-not (:ok? val-res)
                                   {:ok? false :error (or (:error val-res) :invalid-directory-pop)}
                                   (let [prev-seq (long (or (get-in inst [:data :pointers [sid-default ptr-path] :pointer/seq]) 0))
                                         resolved-auth (core-infra/resolve-directory-authority rt)
                                         kp (when-not resolved-auth (crypto/generate-keypair (str "dir-authority-" sid-default)))
                                         auth-priv (or (:auth-priv resolved-auth) (:private kp))
                                         auth-pub (or (:auth-pub resolved-auth) (basalt/bytes->hex (:public kp)))
                                         cs (hub-identity/countersign-directory-pop auth-priv auth-pub pop cur-ep)]
                                     (if-not (:ok? cs)
                                       {:ok? false :error :invalid-directory-pop}
                                       (let [desc-wire (:descriptor cs)
                                             blob (data/make-blob (fressian/encode-wire desc-wire) "application/fressian")
                                             pop-tuple ["bitecho-pointer-pop-v1"
                                                        (str/lower-case auth-pub)
                                                        (str sid-default)
                                                        ptr-path
                                                        (:blob/cid blob)
                                                        (str/lower-case auth-pub)
                                                        ""]
                                             pop-sig-raw (crypto/sign-canonical auth-priv pop-tuple)
                                             pop-sig (if (string? pop-sig-raw) pop-sig-raw (basalt/bytes->hex pop-sig-raw))
                                             ptr-res (rc/sign-record-pointer
                                                      auth-priv
                                                      {:pointer/subnet sid-default
                                                       :pointer/path ptr-path
                                                       :pointer/authority auth-pub
                                                       :pointer/seq (inc prev-seq)
                                                       :pointer/leader-term 1
                                                       :pointer/target (:blob/cid blob)
                                                       :pointer/proof {:proof/type :pop
                                                                       :agent-pubkey auth-pub
                                                                       :pop-sig pop-sig}
                                                       :pointer/timestamp now-ms})
                                             ptr (when (:ok? ptr-res)
                                                   (assoc (:pointer ptr-res) :pointer/timestamp now-ms))
                                             blob-res (when ptr
                                                        (submit-subnet-event! rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms}))
                                             ptr-submit (when (:applied? blob-res)
                                                          (submit-subnet-event! rt {:type :publish-pointer :pointer ptr :sender auth-pub :now-ms now-ms}))]
                                         (if (and ptr (:applied? blob-res) (:applied? ptr-submit))
                                           {:ok? true
                                            :data {:persisted true
                                                   :uri (str net-uri "/" norm-dir-path)
                                                   :path ptr-path
                                                   :cid (:blob/cid blob)
                                                   :nickname norm-dir-path}}
                                           {:ok? false
                                            :error (or (:error ptr-submit) (:error blob-res) (:error ptr-res) :directory-publish-rejected)})))))))
      :relay-step-fn (fn [op p now-ms]
                       (if-not relay-atom
                         {:ok? false :error :relay-unavailable}
                         (case op
                           :relay-send
                           (if-not (map? (:envelope p))
                             {:ok? false :error :relay-unavailable}
                             (let [r (reduce-relay-atom! relay-atom {:type :relay-submit
                                                                     :envelope (:envelope p)
                                                                     :current-epoch (current-finalized-epoch rt)
                                                                     :now-ms now-ms})]
                               (if (:ok? r)
                                 {:ok? true :data {:seq (:seq r) :accepted true}}
                                 {:ok? false :error (or (:error r) :relay-submit-rejected)})))

                           :relay-poll
                           (let [r (reduce-relay-atom! relay-atom
                                                       {:type :relay-poll
                                                        :pubkey (:pubkey p)
                                                        :subnet-id (or (:subnet-id p) (:subnet_id p))
                                                        :since-seq (long (or (:since-seq p) (:since_seq p) 0))
                                                        :now-ms now-ms})]
                             {:ok? true :data {:messages (vec (or (:messages r) []))
                                               :broadcasts (vec (or (:broadcasts r) []))}})

                           :relay-ack
                           (let [up (long (or (:up-to-seq p) (:up_to_seq p) (:ack-seq p) (:ack_seq p) 0))
                                 raw-ep (or (:poll-epoch p) (:poll_epoch p))
                                 r (reduce-relay-atom! relay-atom
                                                       (cond-> {:type :relay-ack
                                                                :pubkey (:pubkey p)
                                                                :ack-seq up
                                                                :up-to-seq up
                                                                :current-epoch (current-finalized-epoch rt)
                                                                :now-ms now-ms}
                                                         (some? raw-ep) (assoc :poll-epoch raw-ep)))]
                             {:ok? (boolean (:ok? r true)) :data {:acked_seq up}})

                           {:ok? false :error :unsupported-relay-op})))
      :hmac-salt-fn (fn []
                      (or (:hmac-salt base-cfg)
                          (:datalog-hmac-salt @def-atom)
                          (let [fresh (basalt/bytes->hex (crypto/random-bytes 16))]
                            (swap! def-atom update :datalog-hmac-salt #(or % fresh))
                            (:datalog-hmac-salt @def-atom))))
      :dl-run-fn (fn [dl-req _cfg]
                   (let [cur-conn (let [v @dl-atom]
                                    (if (and (map? v) (map? (:datalog v)) (map? (:limits v)))
                                      v
                                      (cap-dl/init-datalog-conn {:limits (:datalog-limits base-cfg)})))
                         cur-def (or (:defense-state @def-atom) (defense/init-defense-state))
                         res (cap-dl/run-mode-b-server-query cur-conn cur-def dl-req)]
                     (reset! dl-atom (:conn-state res))
                     (swap! def-atom assoc :defense-state (:defense-state res))
                     res))
      :dl-query-fn (fn [db q paid?]
                     (try
                       (dq/q db q {:allow-partial? true :allow-full-scan? paid?})
                       (catch :default e
                         (log-diagnostic! {:effect :diagnose
                                           :reason :datalog-query-eval-failed
                                           :detail (if e (.-message e) "unknown")})
                         {:ok? false :error :invalid-datalog-query})))
      :capability-invoke-fn (fn [{:keys [capability-id capability_id subnet-id subnet_id]} inst sid-default]
                              (let [cap-id (or capability-id capability_id)
                                    sid (or subnet-id subnet_id sid-default)]
                                (if (or (nil? cap-id) (str/blank? (str cap-id)))
                                  {:ok? false :error :missing-capability-id}
                                  (let [ptr (get-in inst [:data :pointers [sid (str "capabilities/" cap-id)]])]
                                    (if ptr
                                      {:ok? true :data {:capability_id cap-id :subnet_id sid :pointer ptr}}
                                      {:ok? false :error :capability-not-found})))))
      :extra-ctx {:voucher-ledger-atom voucher-atom}})))

(defn- resolve-faucet-validator-urls
  "Resolves upstream validator HTTPS URLs for standalone faucet epoch sync and Spend-DAC
   validator forwarding (BIP-038 Gaps 1 & 2)."
  [config]
  (let [raw (or (get-in config [:faucet :validator-urls])
                (get-in config [:faucet :upstream-urls])
                (:validator-bootstrap-urls config)
                (when (string? (:validator-bootstrap config))
                  (when (str/starts-with? (str/trim (:validator-bootstrap config)) "http")
                    [(:validator-bootstrap config)]))
                (when (sequential? (:validator-bootstrap config))
                  (:validator-bootstrap config))
                ["https://ns1.bitecho.org"
                 "https://ns2.bitecho.org"
                 "https://ns3.bitecho.org"])]
    (->> raw
         (keep (fn [u]
                 (when (and (string? u) (str/starts-with? (str/trim u) "http"))
                   (str/replace (str/trim u) #"/+$" ""))))
         distinct
         vec)))

(defn- poll-standalone-faucet-epoch!
  "Fetches `/statusz` across upstream validator URLs when running standalone (`:validator-node nil`)
   and monotonically advances `(:epoch-atom rt)` via `faucet/select-upstream-finalized-epoch`."
  [rt]
  (when (and (nil? (:validator-node rt))
             (some? (:epoch-atom rt)))
    (let [urls (resolve-faucet-validator-urls (:config rt))
          total (count urls)]
      (when (pos? total)
        (let [acc-atom (make-io-cell {:snaps [] :done 0})
              finish! (fn []
                        (let [{:keys [snaps done]} (swap! acc-atom update :done inc)]
                          (when (= done total)
                            (let [res (faucet/select-upstream-finalized-epoch @(:epoch-atom rt) snaps)]
                              (if (:ok? res)
                                (swap! (:epoch-atom rt) max (:finalized-epoch res))
                                (when-let [d (:diagnose res)]
                                  (apply-shell-event! (:shell-atom rt) d)))))))
              add-snap! (fn [parsed] (swap! acc-atom update :snaps conj parsed))]
          (doseq [base urls]
            (try
              (let [target-url (str base "/statusz")
                    mod (if (str/starts-with? target-url "https://") node-https node-http)
                    req (.get mod target-url
                              #js {:timeout 5000}
                              (fn [^js resp]
                                (let [chunks #js []]
                                  (.on resp "data" (fn [c] (.push chunks c)))
                                  (.on resp "end"
                                       (fn []
                                         (try
                                           (let [txt (.toString (.concat js/Buffer chunks) "utf8")
                                                 parsed (js->clj (js/JSON.parse txt) :keywordize-keys true)]
                                             (add-snap! parsed))
                                           (catch :default _ nil))
                                         (finish!))))))]
                (.on req "error" (fn [_] (finish!)))
                (.on req "timeout" (fn [] (.destroy req) (finish!))))
              (catch :default _ (finish!)))))))))

(defn- start-standalone-faucet-epoch-loop!
  "BIP-038 Gap 1 (M1): Runs `poll-standalone-faucet-epoch!` immediately at startup and
   every 15s when running as a standalone faucet (`:validator-node nil`, `:faucet {:enabled? true}`)."
  [config rt]
  (when (and (nil? (:validator-node rt))
             (boolean (get-in config [:faucet :enabled?] false)))
    (poll-standalone-faucet-epoch! rt)
    (let [interval-ms (long (get-in config [:faucet :epoch-sync-interval-ms] 15000))]
      (js/setInterval #(poll-standalone-faucet-epoch! rt) interval-ms))))

(defn- forward-faucet-spend-dac-issue!
  "Forwards `:submit-vault-spend-dac-issue` effects from `POST /faucet/v1/spend-dac` to
   configured upstream validators as signed Fressian agent envelopes (`envelope_hex`, H1),
   emitting counted `:diagnose` on failure."
  [rt sd-res]
  (let [urls (resolve-faucet-validator-urls (:config rt))
        signer (when (and (:default-sender rt) (:node-privkey rt))
                 {:pubkey (:default-sender rt)
                  :privkey (:node-privkey rt)})
        fwd (faucet/build-validator-spend-dac-forward sd-res urls signer)]
    (if-not (:ok? fwd)
      (do
        (when-let [d (:diagnose fwd)]
          (apply-shell-event! (:shell-atom rt) d))
        [])
      (let [targets (mapv :url (:requests fwd))]
        (doseq [{:keys [url envelope-hex]} (:requests fwd)]
          (try
            (let [body-str (js/JSON.stringify
                            (clj->js {:envelope_hex envelope-hex}))
                  body-buf (.from js/Buffer body-str "utf8")
                  mod (if (str/starts-with? url "https://") node-https node-http)
                  req (.request mod url
                                #js {:method "POST"
                                     :timeout 8000
                                     :headers #js {"Content-Type" "application/json"
                                                   "Content-Length" (.-length body-buf)}}
                                (fn [^js resp]
                                  (.resume resp)
                                  (when (>= (long (or (.-statusCode resp) 500)) 400)
                                    (apply-shell-event! (:shell-atom rt)
                                                        {:effect :diagnose
                                                         :type :diagnose
                                                         :reason :faucet-validator-forward-failed
                                                         :url url
                                                         :status (.-statusCode resp)}))))]
              (.on req "error"
                   (fn [e]
                     (apply-shell-event! (:shell-atom rt)
                                         {:effect :diagnose
                                          :type :diagnose
                                          :reason :faucet-validator-forward-failed
                                          :url url
                                          :error (or (.-message e) (str e))})))
              (.on req "timeout"
                   (fn []
                     (.destroy req)
                     (apply-shell-event! (:shell-atom rt)
                                         {:effect :diagnose
                                          :type :diagnose
                                          :reason :faucet-validator-forward-failed
                                          :url url
                                          :error "timeout"})))
              (.write req body-buf)
              (.end req))
            (catch :default e
              (apply-shell-event! (:shell-atom rt)
                                  {:effect :diagnose
                                   :type :diagnose
                                   :reason :faucet-validator-forward-failed
                                   :url url
                                   :error (or (.-message e) (str e))}))))
        targets))))

(defn- handle-faucet-endpoint!
  [req res rt faucet-atom clean-path query-str method]
  (let [now-ms (.now js/Date)
        config (:config rt)]
    (cond
      (= clean-path "/faucet/v1/challenge")
      (let [_ (poll-standalone-faucet-epoch! rt)
            qparams (core-infra/parse-query-params query-str)
            issue! (fn [body-buf _]
                     (let [body-json (when (and body-buf (pos? (.-length body-buf)))
                                       (try (js->clj (js/JSON.parse (.toString body-buf "utf8"))) (catch :default _ nil)))
                           net-uri (or (get body-json "network_uri")
                                       (get qparams "network_uri")
                                       (:network-uri config)
                                       "devnet.bitecho.org")
                           ch (:challenge
                               (state-root/swap-transition!
                                faucet-atom
                                (fn [st]
                                  (let [r (faucet/issue-faucet-challenge st {:network-uri net-uri} now-ms)]
                                    [(:state r) r]))))]
                       (send-json! res 200 {:ok true :challenge ch})))]
        (if (= method "POST")
          (read-req-body-bounded! req 16384 issue!)
          (issue! nil false)))

      (= clean-path "/faucet/v1/claim")
      (if (not= method "POST")
        (send-json! res 405 {:ok false :error "method-not-allowed"})
        (read-req-body-bounded!
         req 65536
         (fn [body-buf exceeded?]
           (if exceeded?
             (send-json! res 413 {:ok false :error "payload-too-large"})
             (let [body-json (when (and body-buf (pos? (.-length body-buf)))
                               (try (js->clj (js/JSON.parse (.toString body-buf "utf8"))) (catch :default _ nil)))
                   nonce (get body-json "nonce")
                   cred-hash (or (get body-json "credential_id_hash") (get body-json "credential_hash"))
                   claimant-pk (or (get body-json "claimant_pubkey") (get body-json "pubkey"))
                   voucher-comm (or (get body-json "voucher_commitment") (get body-json "voucher-commitment"))
                   claim-net (or (get body-json "network_uri") (:network-uri config) "devnet.bitecho.org")
                   raw-att (get body-json "attestation")
                   attestation (when (map? raw-att)
                                 {:attestation-object-hex (or (get raw-att "attestation_object_hex")
                                                              (get raw-att "attestation-object-hex")
                                                              (get raw-att "attestationObject"))
                                  :client-data-hash-hex (or (get raw-att "client_data_hash_hex")
                                                            (get raw-att "client-data-hash-hex")
                                                            (get raw-att "clientDataHash"))
                                  :hw-pubkey (or (get raw-att "hw_pubkey") (get raw-att "hw-pubkey"))
                                  :assertion-sig (or (get raw-att "assertion_sig") (get raw-att "assertion-sig"))
                                  :claimant-pop-sig (or (get raw-att "claimant_pop_sig") (get raw-att "claimant-pop-sig"))
                                  :cred-hash-bound? (boolean (or (get raw-att "cred_hash_bound?") (get raw-att "cred-hash-bound?")))})
                   ;; BIP-024 §2.9 (Blocker 5 / MUT-11 / F10): Fail closed; NEVER trust client-supplied authenticator_verified
                   claim-req (cond-> {:nonce nonce
                                      :credential-id-hash cred-hash
                                      :claimant-pubkey claimant-pk
                                      :network-uri claim-net
                                      :epoch (current-finalized-epoch rt)
                                      :authenticator-verified? false}
                               voucher-comm (assoc :voucher-commitment voucher-comm)
                               attestation (assoc :attestation attestation))
                   claim-res (state-root/swap-transition!
                              faucet-atom
                              (fn [st]
                                (let [r (faucet/reduce-faucet-claim st claim-req now-ms)]
                                  [(:state r) r])))]
               (if-not (:ok? claim-res)
                 (send-json! res 400 {:ok false
                                      :error (name (or (:error claim-res) :faucet-claim-rejected))
                                      :reason (:reason claim-res)})
                 (do
                   ;; BIP-024 §2.9 item 4 (F10): publish ONLY the unlinkable hardware-nullifier blob & pointer
                   (when (and (:nullifier-blob claim-res) (:nullifier-pointer claim-res))
                     (submit-subnet-event! rt {:type :put-blob
                                               :blob (:nullifier-blob claim-res)
                                               :sender (:default-sender rt)
                                               :now-ms now-ms})
                     (submit-subnet-event! rt {:type :publish-pointer
                                               :pointer (:nullifier-pointer claim-res)
                                               :sender (:default-sender rt)
                                               :now-ms now-ms}))
                   (send-json! res 200 (cond-> {:ok true
                                                :mode (name (or (:mode claim-res) :direct))
                                                :nullifier_path (:nullifier-path claim-res)
                                                :nullifier_cid (:nullifier-cid claim-res)
                                                :hardware_nullifier (:hardware-nullifier claim-res)}
                                         (:blinded-voucher claim-res)
                                         (assoc :blinded_voucher (:blinded-voucher claim-res))
                                         (:transfer-intent claim-res)
                                         (assoc :transfer_intent (:transfer-intent claim-res))
                                         (:receipt-path claim-res)
                                         (assoc :receipt_path (:receipt-path claim-res))
                                         (:receipt-cid claim-res)
                                         (assoc :receipt_cid (:receipt-cid claim-res))
                                         (:signed-transfer claim-res)
                                         (assoc :signed_transfer (:signed-transfer claim-res)))))))))))

      (= clean-path "/faucet/v1/spend-dac")
      (if (not= method "POST")
        (send-json! res 405 {:ok false :error "method-not-allowed"})
        (do
          (when (<= (current-finalized-epoch rt) 1)
            (poll-standalone-faucet-epoch! rt))
          (read-req-body-bounded!
           req 65536
           (fn [body-buf exceeded?]
             (if exceeded?
               (send-json! res 413 {:ok false :error "payload-too-large"})
               (let [body-json (when (and body-buf (pos? (.-length body-buf)))
                                 (try (js->clj (js/JSON.parse (.toString body-buf "utf8"))) (catch :default _ nil)))
                     raw-att (get body-json "attestation")
                     attestation (when (map? raw-att)
                                   {:attestation-object-hex (or (get raw-att "attestation_object_hex")
                                                                (get raw-att "attestation-object-hex")
                                                                (get raw-att "attestationObject"))
                                    :client-data-hash-hex (or (get raw-att "client_data_hash_hex")
                                                              (get raw-att "client-data-hash-hex")
                                                              (get raw-att "clientDataHash"))
                                    :hw-pubkey (or (get raw-att "hw_pubkey") (get raw-att "hw-pubkey"))
                                    :assertion-sig (or (get raw-att "assertion_sig") (get raw-att "assertion-sig"))
                                    :claimant-pop-sig (or (get raw-att "claimant_pop_sig") (get raw-att "claimant-pop-sig"))
                                    :cred-hash-bound? (boolean (or (get raw-att "cred_hash_bound?") (get raw-att "cred-hash-bound?")))})
                     sd-req (cond-> {:nonce (get body-json "nonce")
                                     :network-uri (or (get body-json "network_uri") (:network-uri config) "devnet.bitecho.org")
                                     :holder-pubkey (or (get body-json "holder_pubkey") (get body-json "holder"))
                                     :holder-pop-sig (or (get body-json "holder_pop_sig") (get body-json "pop_sig"))
                                     :epoch (current-finalized-epoch rt)}
                              (get body-json "invite_code") (assoc :invite-code (get body-json "invite_code"))
                              (get body-json "credential_id_hash") (assoc :credential-id-hash (get body-json "credential_id_hash"))
                              (some? (get body-json "cap")) (assoc :cap (get body-json "cap"))
                              (some? (get body-json "max_per_epoch_bps")) (assoc :max-per-epoch-bps (get body-json "max_per_epoch_bps"))
                              (some? (get body-json "ttl_epochs")) (assoc :ttl-epochs (get body-json "ttl_epochs"))
                              attestation (assoc :attestation attestation))
                     sd-res (state-root/swap-transition!
                             faucet-atom
                             (fn [st]
                               (let [r (faucet/reduce-faucet-spend-dac-issue st sd-req now-ms)]
                                 [(:state r) r])))]
                 (if-not (:ok? sd-res)
                   (send-json! res (if (= :faucet-spend-dac-disabled (:error sd-res)) 403 400)
                               {:ok false
                                :error (name (or (:error sd-res) :faucet-spend-dac-rejected))
                                :reason (:reason sd-res)})
                   (let [fwd-targets (forward-faucet-spend-dac-issue! rt sd-res)]
                     (when (and (:nullifier-blob sd-res) (:nullifier-pointer sd-res))
                       (submit-subnet-event! rt {:type :put-blob
                                                 :blob (:nullifier-blob sd-res)
                                                 :sender (:default-sender rt)
                                                 :now-ms now-ms})
                       (submit-subnet-event! rt {:type :publish-pointer
                                                 :pointer (:nullifier-pointer sd-res)
                                                 :sender (:default-sender rt)
                                                 :now-ms now-ms}))
                     (send-json! res 200
                                 (cond-> {:ok true
                                          :dac_id (:dac-id sd-res)
                                          :vault_id (:vault-id sd-res)
                                          :issuer (:issuer sd-res)
                                          :holder (:holder sd-res)
                                          :cap (:cap sd-res)
                                          :max_per_epoch_bps (:max-per-epoch-bps sd-res)
                                          :issued_epoch (:issued-epoch sd-res)
                                          :expires_epoch (:expires-epoch sd-res)
                                          :auth_mode (name (or (:auth-mode sd-res) :invite))
                                          :vault_spend_dac_issue_payload (:vault-spend-dac-issue-payload sd-res)
                                          :signed_spend_dac (:signed-spend-dac sd-res)
                                          :validator_forward_targets fwd-targets}
                                   (:nullifier-path sd-res)
                                   (assoc :nullifier_path (:nullifier-path sd-res)
                                          :nullifier_cid (:nullifier-cid sd-res)
                                          :hardware_nullifier (:hardware-nullifier sd-res))))))))))))

      :else
      (send-json! res 404 {:ok false :error "not-found" :path clean-path}))))

(defn- handle-web-or-api-request!
  [req res {:keys [config rt relay-atom waiters-atom faucet-atom limiter-atom http-shell-atom dns-shell-atom smtp-shell-atom https? bound-https-port]}]
  (let [raw-url (or (.-url req) "/")
        [raw-path query-str] (str/split raw-url #"\?" 2)
        clean-path (let [p (str/replace raw-path #"/+$" "")] (if (str/blank? p) "/" p))
        method (str/upper-case (or (.-method req) "GET"))
        now-ms (.now js/Date)
        extra-hdrs (if https? {"Strict-Transport-Security" "max-age=31536000; includeSubDomains"} {})]
    (cond
      (= method "OPTIONS")
      (do
        (.writeHead res 204 #js {"Access-Control-Allow-Origin" "*"
                                 "Access-Control-Allow-Methods" "GET, HEAD, POST, OPTIONS"
                                 "Access-Control-Allow-Headers" "Content-Type, Range, If-None-Match, If-Match, X-Bitecho-DAC, X-Bitecho-Pubkey, X-Bitecho-Signature, X-Bitecho-Nonce, X-Bitecho-Timestamp-Ms, X-Bitecho-Epoch, X-Bitecho-Poll-Epoch, X-Bitecho-Since-Seq, X-Bitecho-Since-Broadcast-Seq, X-Bitecho-Wait-Ms, X-Bitecho-Ack-Seq, X-Bitecho-Ack-Broadcast-Seq, X-Bitecho-Blob-Cid, X-Bitecho-Blob-Ts, X-Bitecho-Blob-Epoch, X-Bitecho-Blob-Sig, X-Bitecho-Read-Sig, X-Bitecho-Read-Ts, X-Bitecho-Read-Epoch, X-Bitecho-Read-Nonce"})
        (.end res))

      (str/starts-with? raw-path "/relay/v1/")
      (let [env-enforced? (= "true" (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_ENFORCED") str str/lower-case))
            env-ep-raw (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_EPOCH"))
            env-ep (when (and (string? env-ep-raw) (re-matches #"\d+" env-ep-raw)) (js/parseInt env-ep-raw 10))
            chk (transport-rpc/legacy-http-route-allowed?
                 clean-path
                 {:paid-reads-enabled? (boolean (or (:paid-reads-enabled? rt) (get-in rt [:config :paid-reads-enabled?])))
                  :legacy-http-sunset-enforced? (boolean (or (:legacy-http-sunset-enforced? rt)
                                                             (get-in rt [:config :legacy-http-sunset-enforced?])
                                                             env-enforced?))
                  :legacy-http-sunset-epoch (or (:legacy-http-sunset-epoch rt)
                                                (get-in rt [:config :legacy-http-sunset-epoch])
                                                env-ep)
                  :current-epoch (current-finalized-epoch rt)})]
        (if-not (:allowed? chk)
          (send-json! res (:status chk) {:ok false :error (name (:error chk)) :hint (:hint chk)})
          (handle-relay-endpoint! req res rt relay-atom waiters-atom clean-path query-str method)))

      (str/starts-with? raw-path "/artifact/v1/")
      (let [env-enforced? (= "true" (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_ENFORCED") str str/lower-case))
            env-ep-raw (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_EPOCH"))
            env-ep (when (and (string? env-ep-raw) (re-matches #"\d+" env-ep-raw)) (js/parseInt env-ep-raw 10))
            chk (transport-rpc/legacy-http-route-allowed?
                 clean-path
                 {:paid-reads-enabled? (boolean (or (:paid-reads-enabled? rt) (get-in rt [:config :paid-reads-enabled?])))
                  :legacy-http-sunset-enforced? (boolean (or (:legacy-http-sunset-enforced? rt)
                                                             (get-in rt [:config :legacy-http-sunset-enforced?])
                                                             env-enforced?))
                  :legacy-http-sunset-epoch (or (:legacy-http-sunset-epoch rt)
                                                (get-in rt [:config :legacy-http-sunset-epoch])
                                                env-ep)
                  :current-epoch (current-finalized-epoch rt)})]
        (if-not (:allowed? chk)
          (send-json! res (:status chk) {:ok false :error (name (:error chk)) :hint (:hint chk)})
          (handle-artifact-endpoint! req res rt clean-path query-str method)))

      (str/starts-with? raw-path "/directory/v1/")
      (let [env-enforced? (= "true" (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_ENFORCED") str str/lower-case))
            env-ep-raw (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_EPOCH"))
            env-ep (when (and (string? env-ep-raw) (re-matches #"\d+" env-ep-raw)) (js/parseInt env-ep-raw 10))
            chk (transport-rpc/legacy-http-route-allowed?
                 clean-path
                 {:paid-reads-enabled? (boolean (or (:paid-reads-enabled? rt) (get-in rt [:config :paid-reads-enabled?])))
                  :legacy-http-sunset-enforced? (boolean (or (:legacy-http-sunset-enforced? rt)
                                                             (get-in rt [:config :legacy-http-sunset-enforced?])
                                                             env-enforced?))
                  :legacy-http-sunset-epoch (or (:legacy-http-sunset-epoch rt)
                                                (get-in rt [:config :legacy-http-sunset-epoch])
                                                env-ep)
                  :current-epoch (current-finalized-epoch rt)})]
        (if-not (:allowed? chk)
          (send-json! res (:status chk) {:ok false :error (name (:error chk)) :hint (:hint chk)})
          (handle-directory-endpoint! req res rt clean-path method)))

      (and faucet-atom (str/starts-with? raw-path "/faucet/v1/"))
      (handle-faucet-endpoint! req res rt faucet-atom clean-path query-str method)

      (= clean-path "/config/v1/stage")
      (if (not= method "POST")
        (send-json! res 405 {:ok false :error "method-not-allowed"})
        (let [remote-ip (or (some-> req .-socket .-remoteAddress) "unknown")
              def-action (eval-http-defense! remote-ip "/config/v1/stage" now-ms)]
          (if (contains? #{:ban :drop} def-action)
            (send-json! res 429 {:ok false :error "rate-limited" :action (name def-action)})
            (read-req-body-bounded!
             req 65536
             (fn [body-buf exceeded?]
               (if exceeded?
                 (send-json! res 413 {:ok false :error "payload-too-large" :max_bytes 65536})
                 (let [raw-str (if (and body-buf (pos? (.-length body-buf)))
                                 (.toString body-buf "utf8")
                                 "")
                       ptr-map (try
                                 (let [trimmed (str/trim raw-str)]
                                   (when-not (str/blank? trimmed)
                                     (if (str/starts-with? trimmed "{:")
                                       (edn/read-string {:readers {}} trimmed)
                                       (let [parsed (js->clj (js/JSON.parse trimmed) :keywordize-keys true)]
                                         (if (map? (:pointer parsed)) (:pointer parsed) parsed)))))
                                 (catch :default _ nil))
                       vnode (:validator-node rt)
                       sa (or (when vnode (:state-atom vnode)) (:state-atom rt))
                       dispatch! (when vnode (:dispatch-event! vnode))]
                   (cond
                     (not (map? ptr-map))
                     (send-json! res 400 {:ok false :error "invalid-config-pointer-body"})

                     (or (nil? sa) (nil? dispatch!))
                     (send-json! res 503 {:ok false :error "validator-consensus-unavailable"})

                     :else
                     (let [chk (deploy/stage-config-pointer
                                @sa ptr-map
                                (core-infra/resolve-full-node-stage-admission-epoch @sa))]
                       (if-not (:ok? chk)
                         (do
                           (doseq [eff (:effects chk)]
                             (log-diagnostic! eff))
                           (send-json! res 403 {:ok false :error (name (or (:error chk) :config-pointer-rejected))}))
                         (do
                           (when-not (:idempotent? chk)
                             (dispatch! {:type :stage-config-pointer :pointer ptr-map}))
                           (let [p (:pointer chk)]
                             (send-json! res 200 {:ok true
                                                  :staged true
                                                  :idempotent (boolean (:idempotent? chk))
                                                  :config_hash (:config-hash p)
                                                  :seq (:seq p)
                                                  :activate_at_epoch (:activate-at-epoch p)})))))))))))))

      (and (contains? #{"GET" "HEAD"} method) (= clean-path "/healthz"))
      (send-json! res 200 {:ok true
                           :runtime "nodejs"
                           :version full-node-version
                           :node_id (name (or (:node-id rt) :ns3))})

      (and (contains? #{"GET" "HEAD"} method) (= clean-path "/statusz"))
      (let [client-ip (or (some-> (get-header req "x-forwarded-for") (str/split #",") first str/trim)
                          (some-> (.-socket req) .-remoteAddress)
                          "unknown")
            rl-res (state-root/swap-transition!
                    runtime-metrics-atom
                    (fn [rm]
                      (let [r (incident/check-status-rate-limit (:status-rate-limiter rm) client-ip now-ms)]
                        [(assoc rm :status-rate-limiter (:state r)) r])))]
        (if-not (:allowed? rl-res)
          (do
            (when (:diagnose rl-res)
              (apply-shell-event! http-shell-atom (:diagnose rl-res)))
            (send-json! res 429 {:ok false :error "rate-limited" :retry_after_sec (:retry-after-sec rl-res)}))
          (send-json! res 200 (build-statusz-payload rt limiter-atom http-shell-atom dns-shell-atom smtp-shell-atom))))

      (and (contains? #{"GET" "HEAD"} method) (= clean-path "/status"))
      (let [client-ip (or (some-> (get-header req "x-forwarded-for") (str/split #",") first str/trim)
                          (some-> (.-socket req) .-remoteAddress)
                          "unknown")
            rl-res (state-root/swap-transition!
                    runtime-metrics-atom
                    (fn [rm]
                      (let [r (incident/check-status-rate-limit (:status-rate-limiter rm) client-ip now-ms)]
                        [(assoc rm :status-rate-limiter (:state r)) r])))]
        (if-not (:allowed? rl-res)
          (do
            (when (:diagnose rl-res)
              (apply-shell-event! http-shell-atom (:diagnose rl-res)))
            (let [body-str (js/JSON.stringify #js {:ok false :error "rate-limited" :retry_after_sec (:retry-after-sec rl-res)})
                  buf (.from js/Buffer body-str "utf8")]
              (.writeHead res 429 #js {"Content-Type" "application/json"
                                       "Content-Length" (.-length buf)
                                       "Retry-After" (str (:retry-after-sec rl-res))
                                       "Cache-Control" "no-store"})
              (if (= method "HEAD") (.end res) (.end res buf))))
          (let [cached (:status-snapshot-cache @runtime-metrics-atom)
                fresh-json (if (and (:json cached) (< (- now-ms (long (:updated-at-ms cached 0))) 5000))
                             (:json cached)
                             (let [sub @(:subnet-atom rt)
                                   le (:leader-election sub)
                                   peers (get-in (:config rt) [:cluster :nodes] {})
                                   fin-ep (current-finalized-epoch rt)
                                   relays (mapv (fn [[nid cfg]]
                                                  {:url (or (:http-url cfg) (str "https://" (name nid) ".bitecho.org"))
                                                   :status (if (contains? (or (:healthy-nodes le) #{}) nid) :healthy :degraded)
                                                   :ewma-rtt-ms 0.0
                                                   :finalized-epoch fin-ep})
                                                peers)
                                   rel-seq (long (or (get-in sub [:data :pointers ["bitecho.org/infra" "web/app/release"] :pointer/seq]) 0))
                                   snap (incident/build-status-snapshot
                                         {:finalized-epoch fin-ep
                                          :release-seq rel-seq
                                          :relays relays
                                          :updated-at-ms now-ms})
                                   j (js/JSON.stringify (clj->js snap))]
                               (swap! runtime-metrics-atom
                                      status-core/transition-full-node-runtime-metrics
                                      {:type :cache-status-snapshot :json j :updated-at-ms now-ms})
                               j))
                buf (.from js/Buffer fresh-json "utf8")]
            (.writeHead res 200 #js {"Content-Type" "application/json"
                                     "Content-Length" (.-length buf)
                                     "Cache-Control" "public, max-age=5, stale-while-revalidate=10"
                                     "Access-Control-Allow-Origin" "*"})
            (if (= method "HEAD") (.end res) (.end res buf)))))

      (and (contains? #{"GET" "HEAD"} method) (= clean-path "/favicon.ico"))
      (let [rel-st @(:app-release-atom rt)
            fav-cid (get-in rel-st [:active-release :assets "favicon.ico" :cid])
            fav-res (when fav-cid (resolve-cid-blob! rt fav-cid now-ms))
            fav-bytes (when (and fav-res (:ok? fav-res)) (get-in fav-res [:blob :blob/bytes]))]
        (if fav-bytes
          (let [buf (u8->buf fav-bytes)]
            (.writeHead res 200 #js {"Content-Type" "image/x-icon"
                                     "Content-Length" (.-length buf)
                                     "Cache-Control" "public, max-age=3600"})
            (if (= method "HEAD") (.end res) (.end res buf)))
          (send-text! res 404 "Not Found" method)))

      (and (contains? #{"GET" "HEAD"} method)
           (or (str/starts-with? clean-path "/incidents/")
               (str/starts-with? clean-path "/infra/incidents/")))
      (let [prefix (if (str/starts-with? clean-path "/infra/incidents/")
                     "/infra/incidents/"
                     "/incidents/")
            fname (subs clean-path (count prefix))
            safe? (and (not (str/blank? fname))
                       (not (str/includes? fname ".."))
                       (not (str/includes? fname "/"))
                       (not (str/includes? fname "\\")))]
        (if-not safe?
          (send-text! res 400 "Invalid incident path" method)
          (let [ptr-path (str "incidents/" fname)
                sub @(:subnet-atom rt)
                ptr (or (get-in sub [:data :pointers [(str (:subnet-id sub)) ptr-path]])
                        (get-in sub [:data :pointers ["bitecho.org/infra" ptr-path]])
                        (some (fn [[[_ p] v]] (when (= p ptr-path) v))
                              (get-in sub [:data :pointers])))
                cid (:pointer/target ptr)
                ct (cond
                     (str/ends-with? fname ".md") "text/markdown; charset=utf-8"
                     (str/ends-with? fname ".edn") "application/edn; charset=utf-8"
                     (str/ends-with? fname ".json") "application/json; charset=utf-8"
                     :else "text/plain; charset=utf-8")]
            (if-not cid
              (send-text! res 404 "Not Found" method)
              (resolve-cid-blob-async!
               rt cid now-ms
               (fn [bres]
                 (if (and (:ok? bres) (get-in bres [:blob :blob/bytes]))
                   (let [buf (u8->buf (get-in bres [:blob :blob/bytes]))]
                     (.writeHead res 200 #js {"Content-Type" ct
                                              "Content-Length" (.-length buf)
                                              "Cache-Control" "public, max-age=60"
                                              "Access-Control-Allow-Origin" "*"
                                              "X-Bitecho-Blob-Cid" cid})
                     (if (= method "HEAD") (.end res) (.end res buf)))
                   (send-text! res 404 "Not Found" method))))))))

      (and (contains? #{"GET" "HEAD"} method) (str/starts-with? raw-path "/.well-known/acme-challenge/"))
      (let [token (subs raw-path (count "/.well-known/acme-challenge/"))
            ka (lookup-acme-http01 rt token now-ms)]
        (if ka
          (let [buf (.from js/Buffer ka "utf8")]
            (.writeHead res 200 #js {"Content-Type" "application/octet-stream" "Content-Length" (.-length buf)})
            (if (= method "HEAD") (.end res) (.end res buf)))
          (send-text! res 404 "Not Found\n" method)))

      ;; On plain HTTP (:80) when HTTPS is active, redirect remaining paths with 308
      (and (not https?) bound-https-port (pos? bound-https-port)
           (get-in config [:http :redirect-http-to-https?] true))
      (let [host-hdr (or (get-header req "host") (:domain config) "localhost")
            host (first (str/split host-hdr #":"))
            port-suf (if (not= bound-https-port 443) (str ":" bound-https-port) "")
            loc (str "https://" host port-suf raw-url)]
        (.writeHead res 308 #js {"Location" loc "Connection" "close"})
        (.end res))

      (not (contains? #{"GET" "HEAD"} method))
      (send-text! res 405 "Method Not Allowed\n" method)

      :else
      (let [subpath (core-infra/sanitize-web-subpath raw-path)]
        (if (nil? subpath)
          (do
            (apply-shell-event! http-shell-atom {:type :drop :reason :http-forbidden-path :detail raw-path})
            (send-text! res 403 "Forbidden\n" method))
          (cond
            (str/starts-with? subpath "dist/")
            (handle-dist-request! req res config rt raw-path query-str method extra-hdrs limiter-atom)

            ;; BIP-055 PR 2/PR 3: Static opaque-origin HTML artifact host outside /app/* CSP boundary (strict GET/HEAD)
            (= raw-path "/sandbox-frame")
            (if-not (or (= method "GET") (= method "HEAD"))
              (do
                (.writeHead res 405 (clj->js (merge extra-hdrs
                                                    {"Allow" "GET, HEAD"
                                                     "Content-Type" "text/plain; charset=utf-8"})))
                (.end res "Method Not Allowed\n"))
              (let [body artifact-browser/sandbox-frame-html
                    buf (.from js/Buffer body "utf8")
                    hdrs (merge extra-hdrs
                                artifact-browser/sandbox-frame-headers
                                {"Content-Length" (.-length buf)})]
                (.writeHead res 200 (clj->js hdrs))
                (if (= method "HEAD") (.end res) (.end res buf))))

            ;; BIP-026 S6.4: Permanent HTTP 301 redirect GET /app -> /app/ (preserving ?query)
            (= raw-path "/app")
            (let [loc (if (and (string? query-str) (not (str/blank? query-str)))
                        (str "/app/?" query-str)
                        "/app/")
                  body (str "Moved Permanently: " loc "\n")]
              (.writeHead res 301 (clj->js (merge extra-hdrs
                                                  {"Location" loc
                                                   "Cache-Control" "public, max-age=86400"
                                                   "Content-Type" "text/plain; charset=utf-8"
                                                   "Content-Length" (.-length (.from js/Buffer body "utf8"))})))
              (if (= method "HEAD") (.end res) (.end res body)))

            ;; Onboarding Wizard alias redirects: /onboard, /onboarding, /chat -> /app/
            (contains? #{"/onboard" "/onboard/" "/onboarding" "/onboarding/" "/chat" "/chat/"} raw-path)
            (let [loc (if (and (string? query-str) (not (str/blank? query-str)))
                        (str "/app/?" query-str)
                        "/app/")
                  body (str "Found: " loc "\n")]
              (.writeHead res 302 (clj->js (merge extra-hdrs
                                                  {"Location" loc
                                                   "Cache-Control" "public, max-age=300"
                                                   "Content-Type" "text/plain; charset=utf-8"
                                                   "Content-Length" (.-length (.from js/Buffer body "utf8"))})))
              (if (= method "HEAD") (.end res) (.end res body)))

            (or (= subpath "app") (str/starts-with? subpath "app/"))
            (let [rel-res (resolve-app-release-asset! rt raw-path now-ms)]
              (cond
                (:ok? rel-res)
                (let [buf (u8->buf (:body rel-res))
                      base-hdrs (merge {} extra-hdrs (:headers rel-res))
                      ct (or (get base-hdrs "Content-Type") "application/octet-stream")
                      cid (or (:cid rel-res) (get base-hdrs "X-Bitecho-Blob-Cid") (get base-hdrs "X-Checksum-SHA256"))]
                  (send-compressed-buffer! req res rt cid buf (:status rel-res 200) ct base-hdrs method limiter-atom))

                (:fallback? rel-res)
                (resolve-web-blob-async!
                 config rt raw-path now-ms
                 (fn [resolved]
                   (cond
                     (= :forbidden (:error resolved))
                     (do
                       (apply-shell-event! http-shell-atom {:type :drop :reason :http-forbidden-path :detail raw-path})
                       (send-text! res 403 "Forbidden\n" method))

                     (:ok? resolved)
                     (send-resolved-blob! req res resolved method extra-hdrs limiter-atom rt)

                     :else
                     (send-text! res 404 "Not Found\n" method))))

                :else
                (do
                  (apply-shell-event! http-shell-atom {:type :drop :reason (or (:error rel-res) :http-app-release-error) :detail raw-path})
                  (send-text! res (int (or (:status rel-res) 404))
                              (case (int (or (:status rel-res) 404))
                                403 "Forbidden\n"
                                503 "Service Unavailable\n"
                                "Not Found\n")
                              method))))

            :else
            (resolve-web-blob-async!
             config rt raw-path now-ms
             (fn [resolved]
               (cond
                 (= :forbidden (:error resolved))
                 (do
                   (apply-shell-event! http-shell-atom {:type :drop :reason :http-forbidden-path :detail raw-path})
                   (send-text! res 403 "Forbidden\n" method))

                 (:ok? resolved)
                 (send-resolved-blob! req res resolved method extra-hdrs limiter-atom)

                 :else
                 (send-text! res 404 "Not Found\n" method))))))))))

(defn- find-header-end-idx
  [buf]
  (let [len (.-length buf)]
    (loop [i 0]
      (when (<= (+ i 4) len)
        (if (and (= 13 (aget buf i))
                 (= 10 (aget buf (+ i 1)))
                 (= 13 (aget buf (+ i 2)))
                 (= 10 (aget buf (+ i 3))))
          (+ i 4)
          (recur (inc i)))))))

(defn- attach-idle-timeout!
  "Attaches an idle destroy timeout to a `node:net` socket from a top-level lexical
   scope so V8's shared `Context` NEVER retains caller buffers (`buf`/`u8`) for the
   lifetime of the socket."
  [^js sock ms]
  (.setTimeout sock (long ms)
               (fn []
                 (when-not (.-destroyed sock)
                   (.destroy sock)))))

(defn- splice-sockets!
  "Bidirectionally splices `client-sock` and `backend-sock` under a single-authority
   generation-tagged `core-infra/transition-passthrough-pair` lifecycle reducer so that
   paused sockets with unread TLS `close_notify` buffers are always destroyed cleanly
   (fixing the live `TCPSocketWrap`/`ArrayBuffer` leak, BIP-018-SOAK-F1).
   All socket/stream/timer bindings are explicitly `^js`-hinted so Closure `:advanced`
   never mangles `.unpipe`, `.removeAllListeners`, `.writableFinished`, `.destroy`, or `.end`."
  [^js client-sock ^js backend-sock shell-atom]
  (let [pair-id (str "pt-" (get-in (swap! runtime-metrics-atom update-in [:passthrough-registry :next-id] (fnil inc 0))
                                   [:passthrough-registry :next-id]))
        pair-atom (make-io-cell (core-infra/init-passthrough-pair {:generation 1 :pair-id pair-id}))
        drain-atom (make-io-cell {:started-at nil :timer nil})
        diag-cleanup-err! (fn [op ^js e]
                            (apply-shell-event! shell-atom
                                                {:type :drop
                                                 :reason :passthrough-cleanup-error
                                                 :detail (str op ":" (or (when e (.-message e)) (str e)))}))
        clear-timer! (fn []
                       (let [prev (swap-prev! drain-atom assoc :timer nil)]
                         (when-let [t (:timer prev)]
                           (swap! runtime-metrics-atom update-in [:passthrough-registry :active-timers] #(max 0 (dec (long (or % 0)))))
                           (js/clearTimeout t))))
        cleanup-pair! (fn []
                        (clear-timer!)
                        (when client-sock
                          (try (.unpipe client-sock backend-sock)
                               (catch :default e (diag-cleanup-err! "unpipe-client" e)))
                          (try (.removeAllListeners client-sock "drain")
                               (catch :default e (diag-cleanup-err! "rm-drain-client" e)))
                          (when (.-destroyed client-sock)
                            (try (.removeAllListeners client-sock)
                                 (catch :default e (diag-cleanup-err! "rm-all-client" e)))))
                        (when backend-sock
                          (try (.unpipe backend-sock client-sock)
                               (catch :default e (diag-cleanup-err! "unpipe-backend" e)))
                          (try (.removeAllListeners backend-sock "drain")
                               (catch :default e (diag-cleanup-err! "rm-drain-backend" e)))
                          (when (.-destroyed backend-sock)
                            (try (.removeAllListeners backend-sock)
                                 (catch :default e (diag-cleanup-err! "rm-all-backend" e)))))
                        (swap! runtime-metrics-atom update :passthrough-registry
                               (fn [reg]
                                 (-> reg
                                     (update :active-pairs dissoc pair-id)
                                     (update :draining-order #(vec (remove (fn [id] (= id pair-id)) %)))))))
        sock-for (fn ^js [side] (if (= side :client) client-sock backend-sock))
        force-destroy-both! (fn []
                              (when (and client-sock (not (.-destroyed client-sock)))
                                (try (.destroy client-sock)
                                     (catch :default e (diag-cleanup-err! "destroy-client" e))))
                              (when (and backend-sock (not (.-destroyed backend-sock)))
                                (try (.destroy backend-sock)
                                     (catch :default e (diag-cleanup-err! "destroy-backend" e))))
                              (cleanup-pair!))
        step! (fn step! [ev]
                (let [effs-box (volatile! [])
                      prev-phase (:phase @pair-atom)]
                  (swap! pair-atom
                         (fn [st]
                           (let [[st' effs] (core-infra/transition-passthrough-pair st ev)]
                             (vreset! effs-box effs)
                             st')))
                  (let [next-phase (:phase @pair-atom)]
                    (when (and (not= prev-phase :draining) (= next-phase :draining))
                      (swap! drain-atom assoc :started-at (.now js/Date))
                      (let [cap-res-box (volatile! nil)]
                        (swap! runtime-metrics-atom update :passthrough-registry
                               (fn [reg]
                                 (let [r (core-infra/enforce-draining-pair-cap
                                          (:draining-order reg)
                                          pair-id
                                          core-infra/default-max-draining-pairs)]
                                   (vreset! cap-res-box r)
                                   (assoc reg :draining-order (:draining-order r)))))
                        (when-let [cap-res @cap-res-box]
                          (doseq [ce (:effects cap-res)]
                            (case (:effect ce)
                              :diagnose
                              (apply-shell-event! shell-atom {:type :drop :reason (:reason ce) :detail (str (:evicted-pair-id ce))})
                              :force-destroy-pair
                              (when-let [f (get-in @runtime-metrics-atom [:passthrough-registry :active-pairs (:pair-id ce)])]
                                (f))
                              nil)))))
                    (when (= next-phase :closed)
                      (cleanup-pair!)))
                  (doseq [eff @effs-box]
                    (case (:effect eff)
                      (:clear-drain-timeout :cancel-drain-timeout)
                      (clear-timer!)

                      :end-socket
                      (let [^js s (sock-for (:side eff))]
                        (when (and s (not (.-destroyed s)) (not (.-writableEnded s)))
                          (try (.end s)
                               (catch :default e (diag-cleanup-err! "end-socket" e)))))

                      :destroy-socket
                      (let [^js s (sock-for (:side eff))]
                        (when (and s (not (.-destroyed s)))
                          (try (.removeAllListeners s "drain")
                               (catch :default e (diag-cleanup-err! "rm-drain-destroy" e)))
                          (try (.destroy s)
                               (catch :default e (diag-cleanup-err! "destroy-socket" e)))))

                      :schedule-drain-timeout
                      (do
                        (clear-timer!)
                        (let [side (:side eff)
                              ms (long (or (:timeout-ms eff) core-infra/default-passthrough-drain-timeout-ms))
                              ^js t (js/setTimeout
                                     (fn []
                                       (let [prev (swap-prev! drain-atom assoc :timer nil)]
                                         (when (:timer prev)
                                           (swap! runtime-metrics-atom update-in [:passthrough-registry :active-timers] #(max 0 (dec (long (or % 0)))))))
                                       (step! {:type :drain-timeout :side side :generation 1}))
                                     ms)]
                          (when (.-unref t) (.unref t))
                          (swap! runtime-metrics-atom update-in [:passthrough-registry :active-timers] (fnil inc 0))
                          (swap! drain-atom assoc :timer t)))

                      :diagnose
                      (apply-shell-event! shell-atom
                                          (cond-> {:type :drop :reason (:reason eff)}
                                            (:detail eff) (assoc :detail (:detail eff))
                                            (:side eff) (assoc :side (:side eff))))

                      nil))))]
    ;; Register in body (NEVER via `_ (swap! ...)` in let bindings, which causes V8's shared
    ;; Context to retain the entire prior `@runtime-metrics-atom` snapshot transitively!)
    (swap! runtime-metrics-atom assoc-in [:passthrough-registry :active-pairs pair-id] force-destroy-both!)
    (.on client-sock "drain"
         (fn []
           (when (= :draining (:phase @pair-atom))
             (step! {:type :drain-progress
                     :side :client
                     :elapsed-ms (- (.now js/Date) (long (or (:started-at @drain-atom) (.now js/Date))))
                     :generation 1}))))
    (.on backend-sock "drain"
         (fn []
           (when (= :draining (:phase @pair-atom))
             (step! {:type :drain-progress
                     :side :backend
                     :elapsed-ms (- (.now js/Date) (long (or (:started-at @drain-atom) (.now js/Date))))
                     :generation 1}))))
    (.on client-sock "error"
         (fn [^js e] (step! {:type :socket-error :side :client :detail (.-message e) :generation 1})))
    (.on backend-sock "error"
         (fn [^js e] (step! {:type :socket-error :side :backend :detail (.-message e) :generation 1})))
    (.once client-sock "finish"
           (fn [] (step! {:type :socket-finish :side :client :generation 1})))
    (.once backend-sock "finish"
           (fn [] (step! {:type :socket-finish :side :backend :generation 1})))
    (.once client-sock "close"
           (fn [had-err?]
             (step! {:type :socket-close
                     :side :client
                     :had-error? (boolean had-err?)
                     :peer-writable-finished? (boolean (or (.-writableFinished backend-sock)
                                                           (.-destroyed backend-sock)))
                     :generation 1})))
    (.once backend-sock "close"
           (fn [had-err?]
             (step! {:type :socket-close
                     :side :backend
                     :had-error? (boolean had-err?)
                     :peer-writable-finished? (boolean (or (.-writableFinished client-sock)
                                                           (.-destroyed client-sock)))
                     :generation 1})))
    (.pipe client-sock backend-sock)
    (.pipe backend-sock client-sock)))

(defn- handle-passthrough-socket!
  [^js client-sock {:keys [domain sni-domain sni-routes internal-https-port ingress-target connect-targets connect-routes peek-timeout-ms shell-atom]}]
  (let [^js chunks #js []
        handled? (make-io-cell false)
        on-pre-error (fn [_] (reset! handled? true))
        dispatch! (fn []
                    (when (compare-and-set! handled? false true)
                      (attach-idle-timeout! client-sock 120000)
                      (let [^js buf (.concat js/Buffer chunks)
                            _ (set! (.-length chunks) 0)
                            n (.-length buf)]
                        (if (or (not (pos? n)) (.-destroyed client-sock))
                          (when-not (.-destroyed client-sock) (.destroy client-sock))
                          (let [u8 (buf->u8 buf)
                                conn-req (dns-proto/parse-http-connect-request u8 n)]
                            (if conn-req
                              ;; 1. Allowlisted HTTP CONNECT tunnel (fail-closed 403 otherwise)
                              (let [target-key (str (:host conn-req) ":" (:port conn-req))
                                    backend (core-infra/resolve-connect-backend conn-req connect-targets connect-routes ingress-target)]
                                (if-not backend
                                  (do
                                    (apply-shell-event! shell-atom {:type :drop :reason :http-connect-denied :detail target-key})
                                    (.end client-sock "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
                                  (let [^js bsock (.createConnection node-net #js {:host (:host backend) :port (long (:port backend)) :allowHalfOpen true})
                                        hdr-end (or (find-header-end-idx buf) n)
                                        on-client-early-close (fn []
                                                                (when-not (.-destroyed bsock)
                                                                  (.destroy bsock))
                                                                (when-not (.-destroyed client-sock)
                                                                  (.destroy client-sock)))
                                        on-bsock-dial-error (fn [^js e]
                                                              (.removeListener client-sock "close" on-client-early-close)
                                                              (.removeListener client-sock "end" on-client-early-close)
                                                              (apply-shell-event! shell-atom {:type :drop :reason :http-connect-dial-failed :detail (.-message e)})
                                                              (when-not (.-destroyed client-sock)
                                                                (.end client-sock "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")))]
                                    (.setNoDelay client-sock true)
                                    (.setNoDelay bsock true)
                                    (attach-idle-timeout! bsock 120000)
                                    (.once client-sock "close" on-client-early-close)
                                    (.once client-sock "end" on-client-early-close)
                                    (.once bsock "error" on-bsock-dial-error)
                                    (.once bsock "connect"
                                           (fn []
                                             (.removeListener client-sock "close" on-client-early-close)
                                             (.removeListener client-sock "end" on-client-early-close)
                                             (.removeListener client-sock "error" on-pre-error)
                                             (.removeListener bsock "error" on-bsock-dial-error)
                                             (if (or (.-destroyed client-sock) (.-readableEnded client-sock))
                                               (do
                                                 (.destroy bsock)
                                                 (when-not (.-destroyed client-sock)
                                                   (.destroy client-sock)))
                                               (do
                                                 (.write client-sock "HTTP/1.1 200 Connection Established\r\n\r\n")
                                                 (when (< hdr-end n)
                                                   (.write bsock (.subarray buf hdr-end n)))
                                                 (splice-sockets! client-sock bsock shell-atom))))))))
                              ;; 2. Ingress stream (DTLS/STUN/SNI *.ingress.<sni-domain> + :sni-routes) vs internal HTTPS server
                              (let [eff-sni-dom (or sni-domain domain)
                                    default-https {:host "127.0.0.1" :port internal-https-port}
                                    sni (dns-proto/extract-tls-sni u8 n)
                                    ingress? (and (some? ingress-target) (dns-proto/ingress-stream? u8 n eff-sni-dom))
                                    sni-target (bip041/dispatch-sni-route sni sni-routes eff-sni-dom ingress-target default-https)
                                    target (if (and (not= sni-target default-https) (some? sni-target))
                                             sni-target
                                             (if ingress? ingress-target default-https))
                                    ^js bsock (.createConnection node-net #js {:host (:host target) :port (long (:port target)) :allowHalfOpen true})
                                    on-client-early-close (fn []
                                                            (when-not (.-destroyed bsock)
                                                              (.destroy bsock))
                                                            (when-not (.-destroyed client-sock)
                                                              (.destroy client-sock)))
                                    on-bsock-dial-error (fn [^js e]
                                                          (.removeListener client-sock "close" on-client-early-close)
                                                          (.removeListener client-sock "end" on-client-early-close)
                                                          (apply-shell-event! shell-atom {:type :drop :reason :passthrough-dial-failed :detail (.-message e)})
                                                          (when-not (.-destroyed client-sock)
                                                            (.destroy client-sock)))]
                                (.setNoDelay client-sock true)
                                (.setNoDelay bsock true)
                                (attach-idle-timeout! bsock 120000)
                                (.once client-sock "close" on-client-early-close)
                                (.once client-sock "end" on-client-early-close)
                                (.once bsock "error" on-bsock-dial-error)
                                (.once bsock "connect"
                                       (fn []
                                         (.removeListener client-sock "close" on-client-early-close)
                                         (.removeListener client-sock "end" on-client-early-close)
                                         (.removeListener client-sock "error" on-pre-error)
                                         (.removeListener bsock "error" on-bsock-dial-error)
                                         (if (or (.-destroyed client-sock) (.-readableEnded client-sock))
                                           (do
                                             (.destroy bsock)
                                             (when-not (.-destroyed client-sock)
                                               (.destroy client-sock)))
                                           (do
                                             (.write bsock buf)
                                             (splice-sockets! client-sock bsock shell-atom))))))))))))]
    (.setTimeout client-sock (long (or peek-timeout-ms 2000)))
    (.once client-sock "timeout" (fn [] (when-not @handled? (.destroy client-sock))))
    (.once client-sock "end" (fn [] (when-not @handled? (.destroy client-sock))))
    (.on client-sock "error" on-pre-error)
    (.once client-sock "data"
           (fn [^js chunk]
             (.pause client-sock)
             (.push chunks chunk)
             (dispatch!)))))

;; =============================================================================
;; 8. Inbound SMTP Server (`node:net` + `bitecho.core.protocol.smtp`)
;; =============================================================================

(defn- deliver-smtp-mail!
  [rt domain remote-ip deliver-eff seq-counter]
  (let [now-ms (.now js/Date)
        msg-id (.toString (.randomBytes node-crypto 8) "hex")
        date-str (.toUTCString (js/Date. now-ms))
        full-eml (core-infra/build-received-eml {:id msg-id
                                                 :domain domain
                                                 :remote-ip remote-ip
                                                 :helo (:helo deliver-eff)
                                                 :date-str date-str
                                                 :raw-eml (:data-str deliver-eff)})
        mail-dir (.join node-path (:state-dir rt) "mail")
        _ (-> (node-shell/atomic-write-file-async! (.join node-path mail-dir (str now-ms "-" msg-id ".eml")) full-eml 0600)
              (.catch (fn [e]
                        (apply-shell-event! (:shell-atom rt)
                                            {:type :diagnose :reason :smtp-disk-write-failed :detail (or (.-message e) (str e))}))))
        blob (data/make-blob (fressian/utf8->bytes full-eml) "message/rfc822")
        cid8 (subs (:blob/cid blob) 0 8)
        auth-pub (:default-sender rt)
        auth-priv (:node-privkey rt)]
    (when (and auth-pub auth-priv)
      (submit-subnet-event! rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms})
      (doseq [rcpt (:to deliver-eff)]
        (let [path (str "mail/" rcpt "/" now-ms "-" cid8)
              s (inc (long @seq-counter))
              ptr-res (rc/sign-record-pointer auth-priv {:pointer/authority auth-pub
                                                         :pointer/subnet (:subnet-id @(:subnet-atom rt))
                                                         :pointer/path path
                                                         :pointer/seq s
                                                         :pointer/target (:blob/cid blob)
                                                         :pointer/leader-term 1
                                                         :pointer/proof {:proof/type :self}})]
          (if-not (:ok? ptr-res)
            (apply-shell-event! (:shell-atom rt)
                                {:type :diagnose
                                 :reason :smtp-mail-pointer-sign-failed
                                 :error (:error ptr-res)
                                 :path path})
            (do
              (reset! seq-counter s)
              (submit-subnet-event! rt {:type :publish-pointer :sender auth-pub :pointer (:pointer ptr-res) :now-ms now-ms}))))))))

(defn- start-smtp-server!
  [config rt on-ready]
  (let [shell-atom (init-cursor! runtime-metrics-atom [:subsystems :smtp-shell] (core-infra/init-shell-state :smtp-shell))
        _ (apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        smtp-cfg (get config :smtp {})
        bind-ip (get smtp-cfg :bind-ip "0.0.0.0")
        port (long (get smtp-cfg :port 25))
        domain (or (:domain config) "localhost")
        max-bytes (long (get smtp-cfg :max-message-bytes 131072))
        allowed (get smtp-cfg :allowed-recipients #{})
        socket-timeout-ms (long (get smtp-cfg :socket-timeout-ms 30000))
        seq-counter (init-cursor! runtime-metrics-atom [:subsystems :smtp-seq] 0)
        srv (.createServer
             node-net
             (fn [sock]
               (let [remote-ip (or (.-remoteAddress sock) "127.0.0.1")
                     tls-ctx (when-let [a (:tls-ctx-atom rt)] @a)
                     greet (smtp-proto/greeting (smtp-proto/init-session {:domain domain
                                                                          :max-message-bytes max-bytes
                                                                          :allowed-recipients allowed
                                                                          :tls-active? false
                                                                          :tls-capable? (boolean tls-ctx)}))
                     sess-atom (make-io-cell {:st (:state greet) :buf ""})
                     attach-stream!
                     (fn attach-stream! [stream]
                       (.setTimeout stream socket-timeout-ms)
                       (.on stream "data"
                            (fn [chunk]
                              (let [chunk-str (.toString chunk "utf8")
                                    bound-res (state-root/check-smtp-line-buffer-bound
                                               (state-root/utf8-byte-length (:buf @sess-atom))
                                               (state-root/utf8-byte-length chunk-str))]
                                (if-not (:ok? bound-res)
                                  (do
                                    (doseq [eff (:effects bound-res)]
                                      (apply-shell-event! shell-atom eff))
                                    (try (.end stream "500 Line too long\r\n") (catch :default _ nil))
                                    (try (.destroy stream) (catch :default _ nil)))
                                  (do
                                    (swap! sess-atom update :buf str chunk-str)
                                    (loop []
                                      (let [{:keys [st buf]} @sess-atom
                                            idx (.indexOf buf "\n")]
                                        (when (>= idx 0)
                                          (let [raw-line (subs buf 0 idx)
                                                line (if (str/ends-with? raw-line "\r")
                                                       (subs raw-line 0 (dec (count raw-line)))
                                                       raw-line)]
                                            (swap! sess-atom assoc :buf (subs buf (inc idx)))
                                            (let [res (smtp-proto/handle-smtp-line st line)
                                                  effects (:effects res)
                                                  want-starttls? (boolean (some #(= :starttls (:type %)) effects))
                                                  want-close? (boolean (some #(= :close (:type %)) effects))]
                                              (swap! sess-atom assoc :st (:state res))
                                              (doseq [eff effects]
                                                (when (= :diagnose (:effect eff))
                                                  (apply-shell-event! shell-atom {:type :drop :reason (:reason eff)})))
                                              (doseq [resp (:responses res)]
                                                (.write stream (str resp "\r\n")))
                                              (when-let [deliv (first (filter #(= :deliver-mail (:type %)) effects))]
                                                (deliver-smtp-mail! rt domain remote-ip deliv seq-counter))
                                              (cond
                                                want-close?
                                                (.end stream)

                                                want-starttls?
                                                (let [cur-ctx (or (when-let [a (:tls-ctx-atom rt)] @a) tls-ctx)]
                                                  ;; RFC 3207 §4.2: discard any buffered plaintext & detach plaintext listener before TLS handshake
                                                  (swap! sess-atom assoc :buf "")
                                                  (.removeAllListeners stream "data")
                                                  (if-not cur-ctx
                                                    (do
                                                      (apply-shell-event! shell-atom {:type :drop :reason :smtp-starttls-upgrade-failed :detail "missing-tls-context"})
                                                      (try (.destroy stream) (catch :default _ nil)))
                                                    (try
                                                      (let [tls-sock (new (.-TLSSocket node-tls)
                                                                          stream
                                                                          #js {:isServer true
                                                                               :secureContext cur-ctx})]
                                                        (attach-stream! tls-sock))
                                                      (catch :default e
                                                        (apply-shell-event! shell-atom {:type :drop :reason :smtp-starttls-upgrade-failed :detail (or (.-message e) (str e))})
                                                        (try (.destroy stream) (catch :default _ nil))))))

                                                :else
                                                (recur))))))))))))
                       (.on stream "timeout" (fn []
                                               (apply-shell-event! shell-atom {:type :drop :reason :smtp-timeout})
                                               (.destroy stream)))
                       (.on stream "error" (fn [e]
                                             (apply-shell-event! shell-atom {:type :drop :reason :smtp-socket-error :detail (.-message e)}))))]
                 (doseq [r (:responses greet)]
                   (.write sock (str r "\r\n")))
                 (attach-stream! sock))))]
    (apply-server-hardening! srv :tcp-smtp smtp-cfg)
    (.on srv "error" (fn [e]
                       (apply-shell-event! shell-atom {:type :diagnose :reason :smtp-server-error :detail (.-message e)})))
    (.listen srv port bind-ip
             (fn []
               (let [bound-port (.-port (.address srv))]
                 (apply-shell-event! shell-atom {:type :started :generation gen :resources {:srv srv}})
                 (on-ready {:shell-atom shell-atom
                            :port bound-port
                            :stop-fn (fn []
                                       (apply-shell-event! shell-atom {:type :stop}
                                                           (fn [{:keys [srv]}]
                                                             (when srv (try (.close srv) (catch :default _ nil))))))}))))))

;; =============================================================================
;; 9. Full Validator Mesh & Fressian State Persistence Engine (Node.js Parity)
;; =============================================================================

(defn- get-validator-writer-atom
  [state-dir node-id keep-epochs min-keep]
  (let [k (str state-dir "::" (snap/sanitize-node-id node-id))]
    (when-not (get-in @runtime-metrics-atom [:validator-writer-atoms k])
      (swap! runtime-metrics-atom
             (fn [rm]
               (if (get-in rm [:validator-writer-atoms k])
                 rm
                 (assoc-in rm [:validator-writer-atoms k]
                           (snap/init-writer-state {:node-id node-id
                                                    :keep-epochs (or keep-epochs snap/default-keep-epochs)
                                                    :min-keep (or min-keep snap/default-min-keep)}))))))
    (root-path-cursor [:validator-writer-atoms k])))

(defn- prune-validator-snapshots-async!
  [state-dir writer-atom eff]
  (let [gen (:generation eff)
        nid (:node-id eff)
        cur-ep (:current-epoch eff)
        keep-epochs (:keep-epochs eff)
        min-keep (:min-keep eff)]
    (-> (.readdir node-fsp state-dir)
        (.then (fn [entries]
                 (let [filenames (vec (array-seq entries))
                       {:keys [delete]} (snap/plan-snapshot-retention
                                         nid filenames cur-ep
                                         {:keep-epochs keep-epochs :min-keep min-keep})]
                   (js/Promise.all
                    (clj->js
                     (mapv (fn [fname]
                             (-> (.unlink node-fsp (.join node-path state-dir fname))
                                 (.catch (fn [_] nil))))
                           delete)))
                   (count delete))))
        (.then (fn [del-count]
                 (doseq [d (state-root/swap-transition!
                            writer-atom
                            #(snap/transition-writer % {:type :prune-succeeded
                                                        :generation gen
                                                        :deleted-count del-count}))]
                   (when (= :diagnose (:effect d))
                     (log-diagnostic! d)))))
        (.catch (fn [e]
                  (doseq [d (state-root/swap-transition!
                             writer-atom
                             #(snap/transition-writer % {:type :prune-failed
                                                         :generation gen
                                                         :error (or (.-message e) (str e))}))]
                    (when (= :diagnose (:effect d))
                      (log-diagnostic! d))))))))

(defonce ^:private snapshot-scratch-writer
  (fressian/make-reusable-writer 65536))

(defn- maybe-refresh-post-gc-anchor!
  "BIP-028 Phase 4 (Axiom L4): When `--expose-gc` is available and >= 30s has elapsed since
   the last anchor (or on first boot), runs `global.gc()` twice (draining V8's async
   ArrayBufferSweeper) and records the exact post-GC live `ArrayBuffer` mass + attributed
   bytes. Between 30s ticks, if V8 sweeps further (`current-ab < last-post-gc-ab`), snaps the
   floor down to the lower post-sweep mass. Never masks a live leak: any leak surviving GC
   raises `last-post-gc-ab`, resetting `v8-pending-gc-ab-bytes` to 0."
  ([attributed-bytes]
   (maybe-refresh-post-gc-anchor! attributed-bytes nil))
  ([attributed-bytes current-ab]
   (let [gc-fn (aget js/globalThis "gc")
         now-ms (.now js/Date)
         cur (:post-gc-anchor @runtime-metrics-atom)
         ran-gc? (and (fn? gc-fn)
                      (or (nil? (:last-post-gc-ab cur))
                          (>= (- now-ms (long (or (:last-gc-ms cur) 0))) 30000)))]
     (cond
       ran-gc?
       (try
         (gc-fn)
         (gc-fn)
         (let [post-ab (long (or (.-arrayBuffers (.memoryUsage js/process)) 0))]
           (swap! runtime-metrics-atom
                  status-core/transition-full-node-runtime-metrics
                  {:type :post-gc-anchor-reset
                   :ab post-ab
                   :attr (long (or attributed-bytes 0))
                   :now-ms now-ms}))
         (catch :default _ nil))

       (and (number? current-ab)
            (number? (:last-post-gc-ab cur))
            (< (long current-ab) (long (:last-post-gc-ab cur))))
       (swap! runtime-metrics-atom
              status-core/transition-full-node-runtime-metrics
              {:type :post-gc-anchor-snap-down
               :ab (long current-ab)
               :attr (long (or attributed-bytes 0))})

       :else nil)
     (assoc (:post-gc-anchor @runtime-metrics-atom) :just-ran-gc? (boolean ran-gc?)))))

(defn- sample-or-init-runtime-baseline-ab-bytes
  "BIP-028 Phase 4: Measures Node.js/V8 runtime baseline ArrayBuffer bytes during the first
   90s post-boot warmup (post-GC only, excluding already-attributed app buckets so it NEVER
   double-counts), hard-capped at 512 KiB (empirically proven: Node Buffer allocPool slabs +
   libuv UDP/TCP/HTTP recv slabs + V8/Node runtime tables), then frozen permanently."
  ([current-ab app-buckets-bytes]
   (sample-or-init-runtime-baseline-ab-bytes current-ab app-buckets-bytes false))
  ([current-ab app-buckets-bytes post-gc?]
   (let [now-ms (.now js/Date)
         updated (swap! runtime-metrics-atom
                        status-core/transition-full-node-runtime-metrics
                        {:type :sample-runtime-baseline-ab
                         :current-ab current-ab
                         :app-buckets-bytes app-buckets-bytes
                         :now-ms now-ms
                         :post-gc? (boolean post-gc?)})]
     (long (or (get-in updated [:runtime-baseline-ab :bytes]) 0)))))

(defn- measure-ab-bytes-dedup
  "BIP-028 Phase 4: Bounded, ArrayBuffer-identity-deduplicated walker that sums live
   `ArrayBuffer` / `Uint8Array` / `Buffer` bytes retained under `roots` (including `IDeref`
   atoms and JS objects/deftypes) using shared `js/Set`s so views never double-count."
  [seen-bufs roots]
  (let [total (volatile! 0)
        visited (volatile! 0)
        visited-objs (js/Set.)
        max-nodes 25000
        add-ab! (fn [ab]
                  (when (and ab (not (.has seen-bufs ab)))
                    (.add seen-bufs ab)
                    (vswap! total + (long (or (.-byteLength ab) 0)))))]
    (letfn [(walk! [x depth]
              (when (and (some? x) (< depth 20) (< @visited max-nodes))
                (vswap! visited inc)
                (cond
                  (instance? js/ArrayBuffer x)
                  (add-ab! x)

                  (js/ArrayBuffer.isView x)
                  (add-ab! (.-buffer x))

                  (satisfies? IDeref x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (walk! @x (inc depth)))

                  (map? x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (doseq [[k v] x]
                      (when (< @visited max-nodes)
                        (walk! k (inc depth))
                        (walk! v (inc depth)))))

                  (coll? x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (doseq [item x]
                      (when (< @visited max-nodes)
                        (walk! item (inc depth)))))

                  (js/Array.isArray x)
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (dotimes [i (min 256 (.-length x))]
                      (when (< @visited max-nodes)
                        (walk! (aget x i) (inc depth)))))

                  (and (object? x) (not (string? x)) (not (keyword? x)) (not (symbol? x)))
                  (when-not (.has visited-objs x)
                    (.add visited-objs x)
                    (let [ks (try (js/Object.keys x) (catch :default _ #js []))]
                      (dotimes [i (min 64 (.-length ks))]
                        (when (< @visited max-nodes)
                          (walk! (gobj/get x (aget ks i)) (inc depth))))))

                  :else nil)))]
      (doseq [r roots]
        (walk! r 0))
      @total)))

(defn- encode-snapshot-chunked-async!
  "BIP-027 S2 / BIP-028 Phase 4: Cooperatively encodes `safe-state` to standard Fressian bytes using
   `fressian/init-chunked-encode` + `fressian/encode-step`, yielding via `js/setTimeout`
   (giving libuv's poll phase a guaranteed I/O window between ~4 ms work slices) so
   event-loop lag stays within the BIP-014 <=50 ms budget even on 0.25 vCPU e2-micro.
   Checks `(abort?)` and `deadline-ms` before every slice."
  [safe-state {:keys [slice-budget-ms yield-ms max-items-per-step deadline-ms abort? reusable-writer]} on-done on-abort on-error]
  (let [budget (max 1 (long (or slice-budget-ms 4)))
        gap-ms (max 1 (long (or yield-ms 8)))
        t0 (.now js/Date)
        enc-state (make-io-cell {:cpu-ms 0
                                 :enc (fressian/init-chunked-encode
                                       safe-state
                                       (cond-> {:max-items-per-step (long (or max-items-per-step fressian/default-chunked-encode-max-items))}
                                         reusable-writer (assoc :reusable-writer reusable-writer)))})]
    (letfn [(run-slice! []
              (js/setTimeout
               (fn []
                 (try
                   (let [now (.now js/Date)]
                     (cond
                       (and (fn? abort?) (abort?))
                       (do
                         (swap! enc-state update :enc fressian/abort-chunked-encode :aborted)
                         (when on-abort (on-abort :aborted)))

                       (and (number? deadline-ms) (> now (long deadline-ms)))
                       (do
                         (swap! enc-state update :enc fressian/abort-chunked-encode :deadline-exceeded)
                         (when on-abort (on-abort :deadline-exceeded)))

                       :else
                       (let [slice-t0 now
                             st' (loop [st (:enc @enc-state)]
                                   (if (or (:done? st)
                                           (:aborted? st)
                                           (>= (- (.now js/Date) slice-t0) budget))
                                     st
                                     (recur (fressian/encode-step st))))
                             slice-cpu (max 0 (- (.now js/Date) slice-t0))
                             updated (swap! enc-state #(-> % (update :cpu-ms + slice-cpu) (assoc :enc st')))]
                         (cond
                           (:done? st')
                           (let [encoded-u8 (fressian/finalize-chunked-encode st')
                                 cpu-ms (long (:cpu-ms updated))
                                 wall-ms (max 0 (- (.now js/Date) t0))]
                             (swap! runtime-metrics-atom assoc
                                    :snapshot-encode-cpu-ms cpu-ms
                                    :snapshot-encode-wall-ms wall-ms)
                             (on-done encoded-u8 cpu-ms wall-ms))

                           (:aborted? st')
                           (when on-abort (on-abort (:abort-reason st')))

                           :else
                           (run-slice!)))))
                   (catch :default e
                     (swap! enc-state update :enc fressian/abort-chunked-encode :encode-error)
                     (when on-error (on-error e)))))
               gap-ms))]
      (run-slice!))))

(defn- record-snapshot-encode-telemetry!
  ([encode-ms snap-bytes]
   (record-snapshot-encode-telemetry! encode-ms encode-ms snap-bytes))
  ([cpu-ms wall-ms snap-bytes]
   (let [warn-ms (long (or (some-> (aget (.-env js/process) "BITECHO_SNAPSHOT_ENCODE_WARN_MS") js/parseInt)
                           (:snapshot-encode-ms status-core/default-latency-thresholds)))
         [next-ring slow-effs] (status-core/record-latency-sample
                                (:snapshot-encode-samples @runtime-metrics-atom)
                                cpu-ms
                                {:max-samples status-core/default-latency-ring-max
                                 :warn-ms warn-ms
                                 :diag-reason :snapshot-encode-slow})]
     (swap! runtime-metrics-atom
            (fn [m]
              (cond-> (assoc m
                             :last-snapshot-encode-ms wall-ms
                             :snapshot-encode-cpu-ms cpu-ms
                             :snapshot-encode-wall-ms wall-ms
                             :last-snapshot-bytes snap-bytes
                             :snapshot-encode-samples next-ring)
                (seq slow-effs) (update-in [:diagnostics :snapshot-encode-slow] (fnil inc 0))))))))

(declare execute-validator-writer-effects!)

(defn- execute-validator-writer-effects!
  [state-dir path-key writer-atom effects]
  (doseq [eff effects]
    (case (:effect eff)
      :diagnose
      (log-diagnostic! eff)

      :prune-snapshots
      (prune-validator-snapshots-async! state-dir writer-atom eff)

      :write-snapshot
      (let [gen (:generation eff)
            ep (:epoch eff)
            fname (:filename eff)
            dest-path (.join node-path state-dir fname)
            st-to-save (:payload eff)
            fail-writer! (fn [err-detail]
                           (let [next-effs (state-root/swap-transition!
                                            writer-atom
                                            #(snap/transition-writer % {:type :write-failed
                                                                        :generation gen
                                                                        :epoch ep
                                                                        :error err-detail}))]
                             (execute-validator-writer-effects! state-dir path-key writer-atom next-effs)))
            [acq-res acq-effs] (state-root/swap-transition!
                                runtime-metrics-atom
                                (fn [rm]
                                  (let [[g' res effs] (state-root/transition-scratch-buffer-guard
                                                       (:scratch-guard rm) {:type :acquire-scratch})]
                                    [(assoc rm :scratch-guard g') [res effs]])))
            _ (doseq [e acq-effs] (log-diagnostic! e))
            use-scratch? (boolean (:acquired? acq-res))
            scratch-gen (:generation acq-res)
            released? (volatile! false)
            release-scratch! (fn []
                               (when (and use-scratch? (not @released?))
                                 (vreset! released? true)
                                 (doseq [e (state-root/swap-transition!
                                            runtime-metrics-atom
                                            (fn [rm]
                                              (let [[g' _ effs] (state-root/transition-scratch-buffer-guard
                                                                 (:scratch-guard rm) {:type :release-scratch :generation scratch-gen})]
                                                [(assoc rm :scratch-guard g') effs])))]
                                   (log-diagnostic! e))))]
        (try
          (let [safe-state (-> st-to-save
                               core-mesh/strip-unserializable-state
                               state-root/sanitize-state-root-for-persistence)]
            (encode-snapshot-chunked-async!
             safe-state
             {:slice-budget-ms 4
              :yield-ms 12
              :max-items-per-step 128
              :reusable-writer (when use-scratch? snapshot-scratch-writer)
              :abort? #(or (true? (:shutting-down? @runtime-metrics-atom))
                           (not= gen (:generation @writer-atom)))}
             (fn [encoded-u8 cpu-ms wall-ms]
               (let [snap-bytes (fressian/count-bytes encoded-u8)
                     _ (record-snapshot-encode-telemetry! cpu-ms wall-ms snap-bytes)
                     buf (u8->buf encoded-u8)]
                 (-> (node-shell/atomic-write-file-async! dest-path buf 0600)
                     (.then (fn [_]
                              (release-scratch!)
                              (let [now-ms (.now js/Date)]
                                (swap! runtime-metrics-atom update :last-saved-snapshots
                                       (fn [m]
                                         (-> m
                                             (assoc-in [path-key :saved-at-ms] now-ms)
                                             (assoc-in [path-key :finalized-epoch] ep)
                                             (assoc-in [path-key :filename] fname)
                                             (update-in [path-key :saved-count] (fnil inc 0)))))
                                (let [next-effs (state-root/swap-transition!
                                                 writer-atom
                                                 #(snap/transition-writer % {:type :write-succeeded
                                                                             :generation gen
                                                                             :epoch ep
                                                                             :filename fname}))]
                                  (execute-validator-writer-effects! state-dir path-key writer-atom next-effs)))))
                     (.catch (fn [e]
                               (release-scratch!)
                               (fail-writer! (or (.-message e) (str e))))))))
             (fn [reason]
               (release-scratch!)
               (log-diagnostic! {:effect :diagnose :reason :snapshot-encode-aborted :abort-reason reason :generation gen :epoch ep})
               (fail-writer! (name (or reason :aborted))))
             (fn [e]
               (release-scratch!)
               (fail-writer! (or (.-message e) (str e))))))
          (catch :default e
            (release-scratch!)
            (fail-writer! (or (.-message e) (str e))))))

      nil)))

(defn- save-validator-state-to-disk!
  "Persists validator state to immutable epoch-addressed Fressian snapshots
   (`snapshot-<node>-epoch-<012d>.fressian`) via `bitecho.snapshot.core` coalescing async writer
   (`fs.promises` + cooperative chunked `setImmediate` encode, BIP-014 / BIP-027 S2).
   On runtime ticks (`force? false`), throttles via `obs/should-persist-validator-snapshot?` (60s)
   and performs zero synchronous disk I/O.
   On boot/SIGTERM (`force? true`), skips when disk is already fresh (`should-skip-shutdown-flush?`),
   or encodes cooperatively with a hard `<= 5000 ms` abort deadline."
  ([filepath state]
   (save-validator-state-to-disk! filepath state false nil))
  ([filepath state force?]
   (save-validator-state-to-disk! filepath state force? nil))
  ([filepath state force? {:keys [node-id keep-epochs min-keep]}]
   (when (and filepath (map? state))
     (try
       (let [path-key (str filepath)
             state-dir (.dirname node-path path-key)
             nid (or node-id (:node-id state) (:node/id state) "node")
             now-ms (.now js/Date)
             prev-entry (get-in @runtime-metrics-atom [:last-saved-snapshots path-key])
             last-saved-ms (long (or (:saved-at-ms prev-entry) 0))
             curr-fin-ep (long (or (:last-executed-finalized-epoch state) (:epoch state) 0))
             should-save? (obs/should-persist-validator-snapshot?
                           {:force? force?
                            :last-saved-ms last-saved-ms
                            :now-ms now-ms
                            :min-interval-ms 60000})]
         (if-not should-save?
           (do
             (swap! runtime-metrics-atom update :last-saved-snapshots update-in [path-key :skipped-clean] (fnil inc 0))
             true)
           (if force?
             ;; BIP-027 S2: Fresh-skip check + cooperative chunked encode with <= 5000 ms abort deadline
             (let [skip-res (snap/should-skip-shutdown-flush?
                             {:last-saved-entry prev-entry
                              :current-epoch curr-fin-ep})]
               (if (:skip? skip-res)
                 (do
                   (swap! runtime-metrics-atom update-in [:diagnostics :snapshot-shutdown-flush-skipped-fresh] (fnil inc 0))
                   (doseq [eff (:effects skip-res)]
                     (log-diagnostic! eff))
                   true)
                 (let [fname (snap/snapshot-filename nid curr-fin-ep)
                       dest-path (.join node-path state-dir fname)
                       safe-state (-> state
                                      core-mesh/strip-unserializable-state
                                      state-root/sanitize-state-root-for-persistence)
                       deadline-ms (+ now-ms snap/default-shutdown-flush-deadline-ms)]
                   (encode-snapshot-chunked-async!
                    safe-state
                    {:slice-budget-ms 8
                     :deadline-ms deadline-ms}
                    (fn [encoded-u8 encode-ms]
                      (let [snap-bytes (fressian/count-bytes encoded-u8)]
                        (record-snapshot-encode-telemetry! encode-ms snap-bytes)
                        (-> (node-shell/atomic-write-file-async! dest-path (u8->buf encoded-u8) 0600)
                            (.then (fn [_]
                                     (swap! runtime-metrics-atom update :last-saved-snapshots
                                            (fn [m]
                                              (-> m
                                                  (assoc-in [path-key :saved-at-ms] (.now js/Date))
                                                  (assoc-in [path-key :finalized-epoch] curr-fin-ep)
                                                  (assoc-in [path-key :filename] fname)
                                                  (update-in [path-key :saved-count] (fnil inc 0)))))))
                            (.catch (fn [e]
                                      (log-diagnostic! {:effect :diagnose :reason :validator-snapshot-save-failed :file dest-path :detail (.-message e)}))))))
                    (fn [reason]
                      (log-diagnostic! {:effect :diagnose :reason :snapshot-shutdown-flush-aborted :abort-reason reason :epoch curr-fin-ep}))
                    (fn [e]
                      (log-diagnostic! {:effect :diagnose :reason :validator-snapshot-save-failed :file dest-path :detail (.-message e)})))
                   true)))
             ;; Zero-Sync-IO runtime coalesced async write + retention pruning
             (let [writer-atom (get-validator-writer-atom state-dir nid keep-epochs min-keep)
                   effs (state-root/swap-transition!
                         writer-atom
                         #(snap/transition-writer % {:type :request-write
                                                     :epoch curr-fin-ep
                                                     :payload state
                                                     :force? false
                                                     :node-id nid}))]
               (execute-validator-writer-effects! state-dir path-key writer-atom effs)
               true))))
       (catch :default e
         (log-diagnostic! {:effect :diagnose :reason :validator-snapshot-save-failed :file filepath :detail (.-message e)})
         false)))))

(defn- load-validator-state-from-disk
  "Boot-time validator snapshot loader (explicit BIP-014 boot exception).
   Scans the state directory via `bitecho.snapshot.core/select-latest-snapshot` to load the
   highest-epoch immutable `snapshot-<node>-epoch-<012d>.fressian`, falling back seamlessly
   to legacy `snapshot-<node>.edn` when present. Reaps stale `.tmp` snapshot orphans (BIP-027 S2).
   Rejects legacy Nippy ('NPY') fail-closed."
  ([filepath]
   (load-validator-state-from-disk filepath nil))
  ([filepath node-id]
   (when filepath
     (try
       (let [state-dir (.dirname node-path (str filepath))
             legacy-name (.basename node-path (str filepath))
             selected-path (if (and node-id (.existsSync node-fs state-dir))
                             (let [entries (vec (array-seq (.readdirSync node-fs state-dir)))
                                   orphans (snap/find-orphan-snapshot-tmp-files node-id entries)
                                   _ (doseq [tmp-name orphans]
                                       (try
                                         (.unlinkSync node-fs (.join node-path state-dir tmp-name))
                                         (swap! runtime-metrics-atom update-in [:diagnostics :snapshot-orphan-tmp-cleaned] (fnil inc 0))
                                         (log-diagnostic! {:effect :diagnose
                                                           :reason :snapshot-orphan-tmp-cleaned
                                                           :node-id (snap/sanitize-node-id node-id)
                                                           :file tmp-name})
                                         (catch :default _ nil)))
                                   sel (snap/select-latest-snapshot node-id entries legacy-name)]
                               (when sel (.join node-path state-dir sel)))
                             (when (.existsSync node-fs filepath) filepath))]
         (when (and selected-path (.existsSync node-fs selected-path))
           (let [buf (.readFileSync node-fs selected-path)
                 u8 (buf->u8 buf)]
             (core-mesh/decode-snapshot-bytes u8))))
       (catch :default e
         (log-diagnostic! {:effect :diagnose :reason :validator-snapshot-load-failed :file filepath :detail (.-message e)})
         nil)))))

(defn- execute-mesh-conn-effects!
  [effects]
  (doseq [eff effects]
    (case (:effect eff)
      :close-node
      (when-let [n (:node eff)]
        (try (api/close! n) (catch :default _ nil)))

      (:diagnose :ignore-stale)
      (log-diagnostic! eff)

      nil)))

(defn- apply-mesh-conn-event!
  ([conns-atom k event]
   (mesh-shared/apply-mesh-conn-event! conns-atom k event execute-mesh-conn-effects!))
  ([conns-atom k event opts]
   (mesh-shared/apply-mesh-conn-event! conns-atom k event execute-mesh-conn-effects! opts)))

(defn- apply-agent-sender-rebind!
  [agent-conns anon-key sender-hex cid now-ms]
  (mesh-shared/apply-agent-sender-rebind!
   agent-conns anon-key sender-hex cid now-ms execute-mesh-conn-effects!
   {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))

(defn- reap-idle-anon-agent-conns!
  "BIP-027 S6.4 / Wave 9B: Reaps BOTH idle anonymous (`>= 10s`) AND stale authenticated (`>= 300s`)
   `agent-conns` via pure `core-infra/plan-idle-agent-reap`, closing/destroying each stale
   connection outside the state transition, bounding closed tombstones to `<= 8`, and emitting
   counted `:agent-conn-idle-reaped`."
  ([agent-conns]
   (reap-idle-anon-agent-conns! agent-conns core-infra/default-anon-agent-idle-ms))
  ([agent-conns max-age-ms]
   (let [now-ms (.now js/Date)
         anon-hashes-snapshot (:anon-source-hashes @runtime-metrics-atom)]
     (mesh-shared/reap-idle-anon-agent-conns!
      agent-conns max-age-ms core-infra/default-auth-agent-idle-ms now-ms
      {:apply-event! (fn [a k ev]
                       (apply-mesh-conn-event! a k ev {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))
       :max-tombstones core-mesh/default-max-agent-conn-tombstones
       :on-diagnostics! (fn [effs]
                          (let [def-effs-box (volatile! [])]
                            (swap! runtime-metrics-atom
                                   (fn [m]
                                     (let [m1 (update m :diagnostics
                                                      (fn [d]
                                                        (update (or d {}) :agent-conn-idle-reaped (fnil + 0) (count effs))))
                                           reaped-keys (keep :conn-key effs)
                                           m2 (update m1 :anon-source-hashes
                                                      (fn [h] (apply dissoc (or h {}) reaped-keys)))
                                           [m3 deffs]
                                           (reduce
                                            (fn [[acc acc-effs] eff]
                                              (let [k (:conn-key eff)
                                                    sh (or (get (:anon-source-hashes m1) k)
                                                           (get anon-hashes-snapshot k))]
                                                (if (and (false? (:authenticated? eff)) (string? sh))
                                                  (let [[dst' _ reffs] (defense/record-dtls-unauth-idle-reap
                                                                        (:defense-state acc)
                                                                        {:source-hash sh
                                                                         :route "/dtls/agent-idle-reap"
                                                                         :now-ms now-ms})]
                                                    [(assoc acc :defense-state dst') (into acc-effs reffs)])
                                                  [acc acc-effs])))
                                            [m2 []]
                                            effs)]
                                       (vreset! def-effs-box deffs)
                                       m3)))
                            (doseq [eff effs]
                              (log-diagnostic! eff))
                            (doseq [deff @def-effs-box]
                              (log-diagnostic! deff))))}))))

(defn- forward-gossip-to-agents!
  [agent-conns frozen-evt exclude-sender]
  (mesh-shared/forward-gossip-to-agents!
   agent-conns frozen-evt exclude-sender
   {:apply-event! apply-mesh-conn-event!
    :require-established? true
    :subnet-policies (:active-subnet-policies @runtime-metrics-atom)}))

(defn- replay-cached-gossip-to-agent!
  [state-atom agent-conns conn-key]
  (mesh-shared/replay-cached-gossip-to-agent!
   (when state-atom @state-atom) agent-conns conn-key
   {:apply-event! apply-mesh-conn-event!
    :subnet-policies (:active-subnet-policies @runtime-metrics-atom)}))

(defn- send-net-out-cmd!
  [ctx cmd]
  (try
    (let [{:keys [identity peer-conns agent-conns]} ctx
          targets (core-mesh/extract-command-target-hexes cmd)
          sender-hex (:pubkey-hex identity)
          evt (core-mesh/command->network-event cmd sender-hex)
          frozen (fressian/encode-wire evt)]
      (doseq [target targets]
        (when-let [conn (or (when peer-conns (get @peer-conns target))
                            (when agent-conns (get @agent-conns target)))]
          (when-let [cid (core-mesh/conn-channel-id conn)]
            (try
              (when-let [node (:node conn)]
                (api/send! node frozen cid))
              (catch :default e
                (let [target-conns (if (and peer-conns (get @peer-conns target)) peer-conns agent-conns)]
                  (when target-conns
                    (apply-mesh-conn-event! target-conns target
                                            {:type :send-failed :peer target :error (or (.-message e) "send-failed")}))))))))
      (when (and (or (= (:type cmd) :send-gossip)
                     (= (:type evt) :receive-gossip))
                 agent-conns)
        (forward-gossip-to-agents! agent-conns frozen nil)))
    (catch :default e
      (log-diagnostic! {:effect :diagnose :reason :net-out-error :detail (.-message e)}))))

(defn- step-validator-event!
  [ctx event from-network?]
  (let [{:keys [state-atom snapshot-file persist?]} ctx]
    (if (and from-network? (not (core-mesh/valid-network-event? event)))
      (do
        (swap! state-atom update :dropped-network-events-count (fnil inc 0))
        (log-diagnostic! {:effect :diagnose :reason :dropped-network-event :event-type (:type event)}))
      (let [queue-atom (make-io-cell (conj #queue [] event))
            tick? (= (:type event) :tick)]
        (loop [steps 0]
          (when (and (seq @queue-atom) (< steps 256))
            (let [ev (peek @queue-atom)
                  _ (swap! queue-atom pop)
                  st @state-atom
                  res (try
                        (sm/handle-event st ev)
                        (catch :default t
                          {:exception t}))]
              (if-let [t (:exception res)]
                (do
                  (swap! state-atom
                         (fn [s]
                           (-> s
                               (update :event-errors-count (fnil inc 0))
                               (assoc :last-event-error (or (.-message t) (str t))))))
                  (swap! runtime-metrics-atom
                         status-core/transition-full-node-runtime-metrics
                         {:type :validator-event-error})
                  (log-diagnostic! {:effect :diagnose :reason :validator-event-error :event-type (:type ev) :detail (or (.-message t) (str t))}))
                (let [{new-state :state commands :commands} res]
                  (reset! state-atom new-state)
                  (doseq [cmd commands]
                    (cond
                      (= (:type cmd) :app-event) nil
                      (or (= (:type cmd) :diagnose) (= (:effect cmd) :diagnose))
                      (log-diagnostic! cmd)
                      (core-mesh/is-network-command? cmd)
                      (if (and persist? (bip048-rt/vote-shaped-command? cmd))
                        (let [vote-ep (bip048-rt/vote-command-epoch cmd)
                              vsh (:vote-barrier-shell ctx)]
                          (if (and vote-ep vsh)
                            (let [floor-durable {:epoch vote-ep
                                                 :voted-epochs (conj (set (or (:voted-epochs new-state) #{})) vote-ep)}
                                  p-res (node-shell/persist-durable-barrier! vsh floor-durable)]
                              (if (:ok? p-res)
                                (send-net-out-cmd! ctx cmd)
                                (log-diagnostic! {:effect :diagnose
                                                  :reason :sc4-vote-persist-failed
                                                  :epoch vote-ep
                                                  :cmd-type (:type cmd)
                                                  :error (:error p-res)})))
                            (log-diagnostic! {:effect :diagnose
                                              :reason :sc4-vote-barrier-missing
                                              :epoch vote-ep
                                              :cmd-type (:type cmd)})))
                        (send-net-out-cmd! ctx cmd))
                      :else
                      (swap! queue-atom conj cmd)))))
              (recur (inc steps)))))
        (when (and persist? snapshot-file tick?)
          (save-validator-state-to-disk!
           snapshot-file @state-atom false
           {:node-id (:node-id ctx)
            :keep-epochs (get-in ctx [:config :snapshot-keep-epochs])
            :min-keep (get-in ctx [:config :snapshot-min-keep])}))))))

(defn- create-peer-datachannel-node
  [local-port setup cert-data local-ice _local-fp turn-config]
  (api/create-node
   (cond-> {:port local-port
            :setup setup
            :cert-data cert-data
            :ice-creds local-ice}
     turn-config (assoc :turn-config turn-config)
     (and turn-config (some? (:use-turn-relay? turn-config)))
     (assoc :use-turn-relay? (boolean (:use-turn-relay? turn-config)))
     (and turn-config (nil? (:use-turn-relay? turn-config)) (true? (:force-relay? turn-config)))
     (assoc :use-turn-relay? true))))

(defn- init-datachannel-peer!
  [ctx pid peer-cfg]
  (let [{:keys [state-atom]} ctx]
    (mesh-shared/init-datachannel-peer!
     ctx pid peer-cfg
     {:apply-event! apply-mesh-conn-event!
      :create-peer-node! create-peer-datachannel-node
      :get-state-map (fn [] @state-atom)
      :on-init-error! (fn [reason pid e]
                        (log-diagnostic! {:effect :diagnose :reason reason :peer pid :detail (.-message e)}))
      :on-ledger-sync-response! (fn [ls-atom msg]
                                  (let [cur-gen (:generation @ls-atom)
                                        effs (state-root/swap-transition!
                                              ls-atom
                                              #(core-mesh/transition-ledger-sync
                                                % {:type :response
                                                   :generation cur-gen
                                                   :response msg}))]
                                    (doseq [ef effs]
                                      (when (= :diagnose (:effect ef))
                                        (log-diagnostic! ef)))))
      :handle-chunk-req! (fn [node ch-id msg]
                           (let [req-cid (str (:cid msg))
                                 req-id (:req-id msg)
                                 send-res! (fn [res-map]
                                             (try
                                               (api/send! node (fressian/encode-wire res-map) ch-id)
                                               (catch :default e
                                                 (log-diagnostic! {:effect :diagnose :reason :peer-mesh-chunk-send-failed :cid req-cid :detail (.-message e)}))))
                                 sdirs (vec (remove nil?
                                                    [(:state-dir ctx)
                                                     (get-in ctx [:config :state-dir])
                                                     (get-in ctx [:config :infra-state-dir])]))]
                             (if (seq sdirs)
                               (read-disk-blob-slice-async!
                                sdirs req-cid (:offset msg) (:length msg) (:shell-atom ctx)
                                (fn [disk-res]
                                  (if (:ok? disk-res)
                                    (send-res! (cond-> {:type :artifact-blob-chunk-res
                                                        :ok? true
                                                        :cid req-cid
                                                        :offset (:offset disk-res)
                                                        :length (:length disk-res)
                                                        :total-bytes (:total-bytes disk-res)
                                                        :eof? (:eof? disk-res)
                                                        :bytes (:bytes disk-res)}
                                                 req-id (assoc :req-id req-id)))
                                    (send-res! (cond-> {:type :artifact-blob-chunk-res
                                                        :ok? false
                                                        :error (or (:error disk-res) :not-found)
                                                        :cid req-cid}
                                                 (:total-bytes disk-res) (assoc :total-bytes (:total-bytes disk-res))
                                                 req-id (assoc :req-id req-id))))))
                               (send-res! (deploy/serve-mesh-blob-chunk nil msg)))))
      :on-chunk-res! (fn [msg]
                       (when-let [req-id (:req-id msg)]
                         (when-let [handler (get-in @runtime-metrics-atom [:peer-mesh-chunk-handlers req-id])]
                           (try
                             (handler msg)
                             (catch :default e
                               (log-diagnostic! {:effect :diagnose :reason :peer-mesh-chunk-dispatch-error :cid (str (:cid msg)) :detail (or (ex-message e) (str e))}))))))
      :dispatch-peer-event! (fn [peer-hex msg]
                              (step-validator-event!
                               ctx
                               (assoc msg
                                      :sender peer-hex
                                      :sender-pubkey-bytes (basalt/hex->bytes peer-hex)
                                      :now-ms (.now js/Date)
                                      :rng (crypto/make-random))
                               true))
      :forward-gossip! forward-gossip-to-agents!})))

(defn- send-peer-keepalives!
  [peer-conns]
  (mesh-shared/send-peer-keepalives! peer-conns {:apply-event! apply-mesh-conn-event!}))

(defn- check-and-reconnect-peers!
  [ctx timeout-ms now-ms]
  (let [active-peers-map (when-let [sa (:state-atom ctx)]
                           (:peers-map @sa))]
    (mesh-shared/check-and-reconnect-peers!
     ctx active-peers-map timeout-ms now-ms
     {:apply-event! apply-mesh-conn-event!
      :init-peer! init-datachannel-peer!
      :on-reconnect-error! (fn [pid e]
                             (log-diagnostic! {:effect :diagnose :reason :peer-reconnect-error :peer pid :detail (.-message e)}))})))

(defn- make-agent-connection-handler
  [ctx peer-ice-pwds]
  (let [{:keys [state-atom agent-conns identity]} ctx]
    (fn [agent-node]
      (let [remote-ip (defense/extract-transport-ip
                       (or (when-let [ra (:remote-addr agent-node)]
                             (if (satisfies? IDeref ra) @ra ra))
                           (:routing-key agent-node)))
            active-cnt (if agent-conns
                         (core-mesh/live-agent-conns-count @agent-conns)
                         0)
            now-ms (.now js/Date)
            conn-def-box (volatile! nil)
            _ (swap! runtime-metrics-atom update :defense-state
                     (fn [dst]
                       (let [[dst0 _ p-effs] (defense/update-adaptive-pressure
                                              dst {:relay-legs-active active-cnt
                                                   :now-ms now-ms})
                             [dst1 ck-dec ck-effs] (defense/evaluate-dtls-pre-auth-cookie
                                                    dst0 {:transport-ip remote-ip
                                                          :cookie (:pre-auth-cookie agent-node)
                                                          :now-ms now-ms})]
                         (if (not= :allow (:action ck-dec))
                           (do
                             (vreset! conn-def-box [ck-dec (into (vec p-effs) ck-effs)])
                             dst1)
                           (let [[dst2 dec effs] (defense/evaluate-dtls-ingress-connect
                                                  dst1 {:transport-ip remote-ip
                                                        :route "/dtls/agent-connect"
                                                        :now-ms now-ms})]
                             (vreset! conn-def-box [dec (into (into (vec p-effs) ck-effs) effs)])
                             dst2)))))
            [conn-dec conn-effs] @conn-def-box
            _ (doseq [eff conn-effs]
                (log-diagnostic! eff))]
        (cond
          (contains? #{:drop :ban :challenge} (:action conn-dec))
          (try (api/close! agent-node) (catch :default _ nil))

          (>= active-cnt state-root/default-max-agent-conns)
          (do
            (log-diagnostic! {:effect :diagnose :reason :agent-conn-cap-exceeded :active active-cnt :cap state-root/default-max-agent-conns})
            (try (api/close! agent-node) (catch :default _ nil)))

          :else
          (let [conn-key (make-io-cell [:anon (:anon-agent-id-seq (swap! runtime-metrics-atom update :anon-agent-id-seq (fnil inc 0)))])
                init-gen (inc (long (reduce max 0 (map #(long (or (:generation %) 0)) (vals (or (when agent-conns @agent-conns) {}))))))
                node-gen (make-io-cell init-gen)
                first-frame-seen? (make-io-cell false)]
            (when-let [sh (:source-hash conn-dec)]
              (swap! runtime-metrics-atom assoc-in [:anon-source-hashes @conn-key] sh))
            (try (api/set-max-message-size! agent-node) (catch :default _ nil))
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
                             (when-not (core-mesh/anon-conn-key? @conn-key)
                               (replay-cached-gossip-to-agent! state-atom agent-conns @conn-key)))))
              :on-data-channel (fn [evt]
                                 (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
                                       updated (when agent-conns
                                                 (apply-mesh-conn-event! agent-conns @conn-key
                                                                         {:type :on-data-channel :generation @node-gen :node agent-node :channel-id cid}))]
                                   (when (or (nil? agent-conns) (= agent-node (:node updated)))
                                     (when-not (core-mesh/anon-conn-key? @conn-key)
                                       (replay-cached-gossip-to-agent! state-atom agent-conns @conn-key)))))
              :on-message
              (fn [evt]
                (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
                      active? (or (nil? agent-conns)
                                  (= agent-node (:node (get @agent-conns @conn-key))))]
                  (if-not active?
                    (when agent-conns
                      (apply-mesh-conn-event! agent-conns @conn-key
                                              {:type :on-message :generation @node-gen :node agent-node :channel-id cid}))
                    (let [payload (:payload evt)
                          raw-len (long (cond
                                          (nil? payload) 0
                                          (fressian/bytes? payload) (.-length payload)
                                          (string? payload) (.-length payload)
                                          :else 0))
                          auth? (not (core-mesh/anon-conn-key? @conn-key))
                          first-unauth-frame? (and (not auth?) (not @first-frame-seen?))
                          _ (reset! first-frame-seen? true)
                          frame-def-box (volatile! nil)
                          _ (swap! runtime-metrics-atom update :defense-state
                                   (fn [dst]
                                     (let [[dst' dec effs] (defense/evaluate-dtls-ingress-frame
                                                            dst {:transport-ip remote-ip
                                                                 :raw-bytes-len raw-len
                                                                 :authenticated? auth?
                                                                 :first-frame-auth-probe? first-unauth-frame?
                                                                 :route "/dtls/agent-frame"
                                                                 :now-ms (.now js/Date)})]
                                       (vreset! frame-def-box [dec effs])
                                       dst')))
                          [frame-dec frame-effs] @frame-def-box
                          _ (doseq [eff frame-effs]
                              (log-diagnostic! eff))]
                      (if (contains? #{:drop :ban} (:action frame-dec))
                        (let [{:keys [close? effects]} (defense/dtls-frame-decision->shell-action
                                                        frame-dec {:authenticated? auth? :invalid-frame? false})]
                          (doseq [eff effects]
                            (log-diagnostic! eff))
                          (when close?
                            (try (api/close! agent-node) (catch :default _ nil))))
                        (let [cfg (:config ctx)
                              unwrap-opts (cond-> {:envelope-v2-read? (if (contains? cfg :envelope-v2-read?)
                                                                        (boolean (:envelope-v2-read? cfg))
                                                                        true)}
                                            (:network-uri cfg) (assoc :net-uri (:network-uri cfg)))
                              unwrapped (core-mesh/unwrap-authenticated-agent-event payload unwrap-opts)]
                          (if-not unwrapped
                            (do
                              (let [inv-box (volatile! nil)]
                                (swap! runtime-metrics-atom update :defense-state
                                       (fn [dst]
                                         (let [[dst' dec effs] (defense/record-dtls-invalid-frame
                                                                dst {:transport-ip remote-ip
                                                                     :authenticated? auth?
                                                                     :route "/dtls/agent-frame"
                                                                     :now-ms (.now js/Date)})]
                                           (vreset! inv-box [dec effs])
                                           dst')))
                                (let [[inv-dec inv-effs] @inv-box
                                      {:keys [close? effects]} (defense/dtls-frame-decision->shell-action
                                                                inv-dec {:authenticated? auth? :invalid-frame? true})]
                                  (doseq [eff (concat inv-effs effects)]
                                    (log-diagnostic! eff))
                                  (when close?
                                    (try (api/close! agent-node) (catch :default _ nil)))))
                              (when agent-conns
                                (apply-mesh-conn-event! agent-conns @conn-key
                                                        {:type :invalid-frame :generation @node-gen :node agent-node :error "invalid-agent-envelope"})))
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
                                                        (let [curr-pwds @peer-ice-pwds
                                                              owner (get curr-pwds [:owner ufrag])]
                                                          (or (nil? owner) (= owner sender)))))]
                                  (when can-set?
                                    (when peer-ice-pwds
                                      (doseq [eff (state-root/swap-transition!
                                                   peer-ice-pwds
                                                   #(core-infra/put-bounded-peer-ice-pwd
                                                     % ufrag pwd sender
                                                     core-infra/default-max-peer-ice-pwds))]
                                        (log-diagnostic! eff)))
                                    (try
                                      (api/set-remote-ice-credentials! agent-node ufrag pwd)
                                      (catch :default _
                                        (when-let [st-atom (:state-atom agent-node)]
                                          (swap! st-atom assoc
                                                 :remote-ice-ufrag ufrag
                                                 :remote-ice-pwd pwd)))))))
                              (let [sender (:sender unwrapped)
                                    query-only? (= (:type unwrapped) :query-chain-state)
                                    chunk-req? (= (:type unwrapped) :artifact-blob-chunk-req)
                                    rpc-req? (= (:type unwrapped) :rpc-req)
                                    ephemeral-rpc? (or query-only? chunk-req? rpc-req?)]
                                (when (and sender ephemeral-rpc? (core-mesh/anon-conn-key? @conn-key))
                                  ;; One-shot verified ephemeral queries never earn shared-NAT DTLS auth credit,
                                  ;; and clearing the ephemeral anon hash prevents false idle-reap strikes before close.
                                  (swap! runtime-metrics-atom update :anon-source-hashes dissoc @conn-key))
                                (when (and sender (not ephemeral-rpc?) (core-mesh/anon-conn-key? @conn-key) (not= sender @conn-key))
                                  (let [old-key @conn-key
                                        credit-established-auth!
                                        (fn [anon-k]
                                          (let [auth-now-ms (.now js/Date)
                                                auth-effs-box (volatile! [])]
                                            (swap! runtime-metrics-atom
                                                   (fn [m]
                                                     (let [sh (get-in m [:anon-source-hashes anon-k])
                                                           m1 (update m :anon-source-hashes dissoc anon-k)]
                                                       (if (string? sh)
                                                         (let [[dst' _ effs] (defense/record-dtls-auth-verified-with-effects
                                                                              (:defense-state m1)
                                                                              {:source-hash sh :now-ms auth-now-ms})]
                                                           (vreset! auth-effs-box (vec (or effs [])))
                                                           (assoc m1 :defense-state dst'))
                                                         m1))))
                                            (doseq [eff @auth-effs-box]
                                              (log-diagnostic! eff))))]
                                    (if agent-conns
                                      (let [rebound (apply-agent-sender-rebind! agent-conns old-key sender cid (.now js/Date))]
                                        (when (= agent-node (:node rebound))
                                          (credit-established-auth! old-key)
                                          (reset! conn-key sender)
                                          (reset! node-gen (long (or (:generation rebound) @node-gen)))
                                          (replay-cached-gossip-to-agent! state-atom agent-conns sender)))
                                      (do
                                        (credit-established-auth! old-key)
                                        (reset! conn-key sender)))))
                                (let [evt-type (:type unwrapped)
                                      updated (when (and agent-conns
                                                         (core-mesh/should-touch-agent-conn-on-message? @conn-key evt-type))
                                                (apply-mesh-conn-event! agent-conns @conn-key
                                                                        {:type :on-message :generation @node-gen :node agent-node :channel-id cid}))
                                      live-conn (or updated (when agent-conns (get @agent-conns @conn-key)))
                                      schedule-ephemeral-anon-close!
                                      (fn []
                                        (when (core-mesh/anon-conn-key? @conn-key)
                                          (let [expected-k @conn-key
                                                expected-gen @node-gen]
                                            (js/setTimeout
                                             (fn []
                                               (let [dec (core-mesh/evaluate-ephemeral-anon-close
                                                          @conn-key expected-k @node-gen expected-gen)]
                                                 (if (:close? dec)
                                                   (do
                                                     (when agent-conns
                                                       (apply-mesh-conn-event!
                                                        agent-conns expected-k
                                                        {:type :reap :generation expected-gen :now-ms (.now js/Date)}
                                                        {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))
                                                     (try (api/close! agent-node) (catch :default _ nil)))
                                                   (log-diagnostic! {:effect :diagnose
                                                                     :reason :ignored-stale-ephemeral-close
                                                                     :detail (:reason dec)
                                                                     :conn-key expected-k
                                                                     :generation expected-gen}))))
                                             core-mesh/default-ephemeral-anon-close-delay-ms))))]
                                  (if-not (core-mesh/should-serve-agent-rpc? (boolean agent-conns) @conn-key evt-type live-conn agent-node)
                                    (log-diagnostic! {:effect :diagnose
                                                      :reason :ignored-stale
                                                      :conn-key @conn-key
                                                      :event-type evt-type
                                                      :generation @node-gen})
                                    (cond
                                      rpc-req?
                                      (let [effective-rt (or (when-let [ra (:rt-atom ctx)] @ra) ctx)
                                            effective-relay (or (:relay-atom effective-rt) (:relay-atom ctx))
                                            send-rpc-res!
                                            (fn [rpc-res]
                                              (try
                                                (api/send! agent-node (fressian/encode-wire rpc-res) cid)
                                                (catch :default e
                                                  (log-diagnostic! {:effect :diagnose
                                                                    :reason :wire-rpc-send-failed
                                                                    :req-id (:req-id unwrapped)
                                                                    :op (:op unwrapped)
                                                                    :detail (.-message e)})))
                                              (schedule-ephemeral-anon-close!))]
                                        (cond
                                          (and (= (:op unwrapped) :chain-state)
                                               (or (get-in unwrapped [:payload :pubkey])
                                                   (get-in unwrapped [:payload :nonce]))
                                               (:validator-node effective-rt))
                                          (let [payload (or (:payload unwrapped) {})
                                                effective-pk (or (:pubkey payload) (:default-sender effective-rt))
                                                eff-nonce (or (:nonce payload) (str (.now js/Date)))
                                                local-only? (boolean (or (:local-only? payload) (:local_only payload)))]
                                            (fetch-validator-chain-state-snapshots!
                                             effective-rt effective-pk eff-nonce {:local-only? local-only?}
                                             (fn [snapshots]
                                               (let [fin-ep (long (or (:last-executed-finalized-epoch @state-atom)
                                                                      (current-finalized-epoch effective-rt)
                                                                      1))]
                                                 (send-rpc-res!
                                                  (transport-rpc/make-rpc-res
                                                   (:req-id unwrapped)
                                                   true
                                                   {:ok true
                                                    :pubkey effective-pk
                                                    :snapshots (vec (or snapshots []))
                                                    :epoch fin-ep
                                                    :node_id (name (or (:node-id effective-rt) (:node-id ctx) :ns3))}))))))

                                          :else
                                          (try
                                            (let [rpc-ctx (-> (build-full-node-rpc-ctx effective-rt effective-relay state-atom)
                                                              (assoc :verified-sender sender
                                                                     :require-verified-sender? true))
                                                  rpc-res (transport-rpc/dispatch-rpc-request :wire unwrapped rpc-ctx)]
                                              (send-rpc-res! rpc-res))
                                            (catch :default e
                                              (let [detail (or (when e (.-message e)) (str e))]
                                                (log-diagnostic! {:effect :diagnose
                                                                  :reason :wire-rpc-dispatch-failed
                                                                  :req-id (:req-id unwrapped)
                                                                  :op (:op unwrapped)
                                                                  :detail detail})
                                                (send-rpc-res!
                                                 (transport-rpc/make-rpc-res
                                                  (:req-id unwrapped)
                                                  false
                                                  {:error :wire-rpc-dispatch-failed
                                                   :detail detail})))))))

                                      chunk-req?
                                      (let [req-cid (str (:cid unwrapped))
                                            req-id (:req-id unwrapped)
                                            st @state-atom
                                            hot-bytes (get-in st [:data :blob-store :entries req-cid :bytes])
                                            send-res-map!
                                            (fn [res-map]
                                              (try
                                                (api/send! agent-node (fressian/encode-wire res-map) cid)
                                                (catch :default e
                                                  (log-diagnostic! {:effect :diagnose :reason :mesh-chunk-send-failed :cid req-cid :detail (.-message e)})))
                                              (schedule-ephemeral-anon-close!))]
                                        (if (fressian/bytes? hot-bytes)
                                          (send-res-map! (deploy/serve-mesh-blob-chunk hot-bytes unwrapped))
                                          (let [sdirs (vec (remove nil?
                                                                   [(:state-dir ctx)
                                                                    (get-in ctx [:config :state-dir])
                                                                    (get-in ctx [:config :infra-state-dir])]))]
                                            (if (seq sdirs)
                                              (read-disk-blob-slice-async!
                                               sdirs req-cid (:offset unwrapped) (:length unwrapped) (:shell-atom ctx)
                                               (fn [disk-res]
                                                 (if (:ok? disk-res)
                                                   (send-res-map! (cond-> {:type :artifact-blob-chunk-res
                                                                           :ok? true
                                                                           :cid req-cid
                                                                           :offset (:offset disk-res)
                                                                           :length (:length disk-res)
                                                                           :total-bytes (:total-bytes disk-res)
                                                                           :eof? (:eof? disk-res)
                                                                           :bytes (:bytes disk-res)}
                                                                    req-id (assoc :req-id req-id)))
                                                   (send-res-map! (cond-> {:type :artifact-blob-chunk-res
                                                                           :ok? false
                                                                           :error (or (:error disk-res) :not-found)
                                                                           :cid req-cid}
                                                                    (:total-bytes disk-res) (assoc :total-bytes (:total-bytes disk-res))
                                                                    req-id (assoc :req-id req-id))))))
                                              (send-res-map! (deploy/serve-mesh-blob-chunk nil unwrapped))))))

                                      query-only?
                                      (let [st @state-atom
                                            snapshot (when (and (map? st) (seq st))
                                                       (core-mesh/build-validator-chain-state-snapshot st identity (:pubkey unwrapped) (:nonce unwrapped)))]
                                        (when (and (map? snapshot) (string? (:signature snapshot)) (not (str/blank? (:signature snapshot))))
                                          (try
                                            (api/send! agent-node (fressian/encode-wire snapshot) cid)
                                            (catch :default e
                                              (log-diagnostic! {:effect :diagnose :reason :agent-snapshot-send-failed :detail (.-message e)}))))
                                        (schedule-ephemeral-anon-close!))

                                      :else
                                      (let [conf-ok? (if (= (:type unwrapped) :receive-gossip)
                                                       (let [cr (relay/check-gossip-wire-confidentiality
                                                                 (:active-subnet-policies @runtime-metrics-atom)
                                                                 (:payload evt))]
                                                         (when-not (:ok? cr)
                                                           (log-diagnostic!
                                                            (merge {:effect :diagnose
                                                                    :reason (or (:error cr) :cleartext-rejected-on-encrypted-subnet)
                                                                    :transport :datachannel}
                                                                   (when (map? (:diagnose cr)) (:diagnose cr)))))
                                                         (boolean (:ok? cr)))
                                                       true)]
                                        (when conf-ok?
                                          (step-validator-event! ctx unwrapped true)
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
                                                (when (and (not (core-mesh/anon-conn-key? recip))
                                                           (not (and dm-id (contains? (core-mesh/conn-sent-msg-ids conn) dm-id))))
                                                  (when-let [node (:node conn)]
                                                    (let [cid (or (core-mesh/conn-channel-id conn) 0)]
                                                      (try
                                                        (api/send! node dm-bytes cid)
                                                        (when dm-id
                                                          (apply-mesh-conn-event! agent-conns recip {:type :record-sent-msg :msg-id dm-id}))
                                                        (catch :default e
                                                          (apply-mesh-conn-event! agent-conns recip {:type :send-failed :error (or (.-message e) "send-failed")})
                                                          nil))))))
                                              (doseq [[bkey bconn] @agent-conns
                                                      :when (and (core-mesh/bridge-agent-conn-key? bkey)
                                                                 (some? (:on-message bconn)))]
                                                (try ((:on-message bconn) dm-bytes) (catch :default _ nil)))))))))))))))))))
              :on-close (fn [_]
                          (let [k @conn-key]
                            (when (core-mesh/anon-conn-key? k)
                              (swap! runtime-metrics-atom update :anon-source-hashes dissoc k))
                            (when agent-conns
                              (apply-mesh-conn-event! agent-conns k
                                                      {:type :on-close :generation @node-gen :node agent-node}))))})))))))

(defn- enrich-conns-with-dtls
  "Enriches each connection map in `conns-map` with live negotiated `:dtls-version` and `:dtls-group`
   from `(:dtls/engine @(:state-atom (:node c)))` at the shell boundary (Rule 2 Sans-IO)."
  [conns-map]
  (into {}
        (map (fn [[k c]]
               (let [eng (some-> (:node c) :state-atom deref :dtls/engine)]
                 [k (cond-> c
                      eng (assoc :dtls-version (dtls/negotiated-version eng)
                                 :dtls-group (dtls/negotiated-group eng)))])))
        (or conns-map {})))

(defn- start-validator-http-server!
  "Starts embedded validator HTTP server (`127.0.0.1:8080`) serving `/healthz`, `/statusz`, `/connz`, `/burnsz`, `/accountz`."
  [http-cfg ctx total-peers fallback-state on-ready]
  (if-not (get http-cfg :enabled? true)
    (when on-ready (on-ready nil 0))
    (let [port (long (get http-cfg :port 8080))
          host (str (get http-cfg :host "127.0.0.1"))
          {:keys [state-atom peer-conns agent-conns identity]} ctx
          srv (.createServer
               node-http
               (fn [req res]
                 (let [raw-url (or (.-url req) "/")
                       [path query] (str/split raw-url #"\?" 2)
                       method (str/upper-case (or (.-method req) "GET"))
                       st (or (when state-atom @state-atom) fallback-state)]
                   (cond
                     (= path "/healthz")
                     (send-text! res 200 "ok\n" method)

                     (= path "/statusz")
                     (let [connected (count (filter (fn [[_ c]] (some? (core-mesh/conn-channel-id c)))
                                                    (when peer-conns @peer-conns)))
                           conn-diag (core-mesh/mesh-conn-diagnostics-summary
                                      (enrich-conns-with-dtls (when peer-conns @peer-conns))
                                      (enrich-conns-with-dtls (when agent-conns @agent-conns)))]
                       (send-text! res 200 (core-mesh/render-statusz st connected total-peers conn-diag) method))

                     (= path "/connz")
                     (let [conn-diag (core-mesh/mesh-conn-diagnostics-summary
                                      (enrich-conns-with-dtls (when peer-conns @peer-conns))
                                      (enrich-conns-with-dtls (when agent-conns @agent-conns)))]
                       (send-text! res 200 (str (pr-str conn-diag) "\n") method))

                     (= path "/burnsz")
                     (send-text! res 200 (str (pr-str (sm/extract-burn-window st)) "\n") method)

                     (= path "/accountz")
                     (let [qparams (core-infra/parse-query-params query)
                           pubkey (get qparams "pubkey")
                           nonce (get qparams "nonce")
                           include-escrows? (= "true" (get qparams "include-escrows"))
                           snap (when (and pubkey nonce identity (map? st))
                                  (try
                                    (core-mesh/build-validator-chain-state-snapshot st identity pubkey nonce)
                                    (catch :default _ nil)))
                           resp (cond
                                  pubkey
                                  (cond-> {:pubkey pubkey
                                           :account (when-let [a (get (:ledger st) pubkey)] (into (sorted-map) a))
                                           :spendable (sm/spendable-balance st pubkey)
                                           :finalized-epoch (long (or (:last-executed-finalized-epoch st) 0))}
                                    snap (assoc :snapshot snap))

                                  include-escrows?
                                  {:accounts (into (sorted-map) (map (fn [[k v]] [k (into (sorted-map) v)]) (:ledger st)))
                                   :escrows (into (sorted-map) (map (fn [[k v]] [k (into (sorted-map) v)]) (:escrows st)))
                                   :failed-receipts-count (long (or (:failed-receipts-count st) 0))
                                   :pending-receipts-count (long (count (or (:pending-receipts st) [])))
                                   :epoch (long (or (:epoch st) 0))
                                   :finalized-epoch (long (or (:last-executed-finalized-epoch st) 0))}

                                  :else
                                  {:accounts (into (sorted-map) (map (fn [[k v]] [k (into (sorted-map) v)]) (:ledger st)))
                                   :finalized-epoch (long (or (:last-executed-finalized-epoch st) 0))})]
                       (send-text! res 200 (str (pr-str resp) "\n") method))

                     :else
                     (send-text! res 404 "not found\n" method)))))]
      (apply-server-hardening! srv :validator-http http-cfg)
      (.listen srv port host
               (fn []
                 (let [bound-port (.-port (.address srv))]
                   (when on-ready
                     (on-ready srv bound-port)))))
      srv)))

(defn- post-https-artifact!
  "Best-effort HTTPS POST to an infra node `/artifact/v1/*` endpoint with bounded timeout and
   counted `:diagnose` on failure (`Rule 5`)."
  ([hostname path content-type body-buf on-done]
   (post-https-artifact! hostname path content-type body-buf nil on-done))
  ([hostname path content-type body-buf extra-headers on-done]
   (try
     (let [hdrs (merge {"Content-Type" content-type
                        "Content-Length" (.-length body-buf)}
                       extra-headers)
           req (.request node-https
                         #js {:hostname hostname
                              :agent peer-https-agent
                              :port 443
                              :path path
                              :method "POST"
                              :timeout 5000
                              :headers (clj->js hdrs)}
                         (fn [res]
                           (.resume res)
                           (let [sc (.-statusCode res)]
                             (on-done (and (>= sc 200) (< sc 300)) sc))))]
       (.on req "error" (fn [e] (on-done false (.-message e))))
       (.on req "timeout" (fn [] (.destroy req)))
       (.end req body-buf))
     (catch :default e
       (on-done false (.-message e))))))

(defn- telemetry-lifecycle-path
  [state-dir nid]
  (when state-dir
    (.join node-path (str state-dir) (str "telemetry-lifecycle-" nid ".edn"))))

(defn- load-telemetry-lifecycle-ledger!
  [state-dir nid now-ms]
  (let [p (telemetry-lifecycle-path state-dir nid)
        prev (when (and p (.existsSync node-fs p))
               (try
                 (edn/read-string (.readFileSync node-fs p "utf8"))
                 (catch :default _ nil)))
        next-ledger (obs/record-startup-event prev {:node-id nid :now-ms now-ms})]
    (when p
      (try
        (let [tmp (str p ".tmp")]
          (-> (.writeFile (.-promises node-fs) tmp (pr-str next-ledger) "utf8")
              (.then #(.rename (.-promises node-fs) tmp p))
              (.catch (fn [_] nil))))
        (catch :default _ nil)))
    next-ledger))

(defn- persist-telemetry-lifecycle-async!
  [state-dir nid ledger]
  (when-let [p (telemetry-lifecycle-path state-dir nid)]
    (try
      (let [tmp (str p ".tmp")]
        (-> (.writeFile (.-promises node-fs) tmp (pr-str ledger) "utf8")
            (.then #(.rename (.-promises node-fs) tmp p))
            (.catch (fn [_] nil))))
      (catch :default _ nil))))

(defn- persist-telemetry-shutdown-marker!
  [state-dir nid ledger-atom]
  (let [now-ms (.now js/Date)
        marked (swap! ledger-atom obs/record-shutdown-marker {:now-ms now-ms :cause :planned-deploy})]
    (when-let [p (telemetry-lifecycle-path state-dir nid)]
      (try
        (let [tmp (str p ".tmp")]
          (.writeFileSync node-fs tmp (pr-str marked) "utf8")
          (.renameSync node-fs tmp p))
        (catch :default _ nil)))))

(defn- start-validator-telemetry-publisher!
  "P-OBS-4 / D38.1 / D39.5 / D39.6 / Wave 11B: Periodically publishes signed privacy-preserving
   `telemetry/<node-id>/digest.edn` blobs & pointers from standalone validator nodes
   (`node1..node3`) via signed Storage RPC (`POST /relay/v1/send` `:blob-put-chunk` + `:pointer-put`),
   with 10s in-memory `:max-frozen-ms` stall sampling, bounded 35-day `:daily-rollups`,
   peer-conn diagnostics, and all 6 priority operational metrics."
  [node-id identity state-atom peer-conns state-dir]
  (start-event-loop-lag-sampler!)
  (let [started-ms (.now js/Date)
        nid (if (keyword? node-id) (name node-id) (str node-id))
        auth-pub (:pubkey-hex identity)
        auth-priv (:privkey-bytes identity)
        targets ["ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org"]
        pub-atom (init-cursor! runtime-metrics-atom [:subsystems :validator-telemetry-pub] {:seq 0 :prev-rates nil :voucher-state {}})
        ledger-atom (init-cursor! runtime-metrics-atom [:subsystems :validator-telemetry-ledger] (load-telemetry-lifecycle-ledger! state-dir nid started-ms))
        sample-stall-10s!
        (fn []
          (try
            (let [now-ms (.now js/Date)
                  st @state-atom
                  head-ep (long (or (:epoch st) 0))
                  fin-ep (long (or (:last-executed-finalized-epoch st) 0))
                  prev-active? (some? (:active-stall-started-ms @ledger-atom))
                  ledger (swap! ledger-atom obs/record-stall-sample
                                {:node-id nid
                                 :now-ms now-ms
                                 :head-epoch head-ep
                                 :finalized-epoch fin-ep
                                 :max-frozen-ms obs/default-max-frozen-ms})
                  next-active? (some? (:active-stall-started-ms ledger))]
              ;; Flush disk strictly on stall state transition (or 60s publish tick) to avoid 10s I/O churn
              (when (not= prev-active? next-active?)
                (persist-telemetry-lifecycle-async! state-dir nid ledger)))
            (catch :default _ nil)))
        mint-rpc-voucher!
        (fn [op fin-ep head-ep now-ms req-id]
          (let [day-tag (obs/epoch-ms->day-utc now-ms)
                v-st (assoc (:voucher-state @pub-atom)
                            :epoch head-ep
                            :finalized-epoch fin-ep)
                res (transport-rpc/ensure-self-signed-storage-voucher
                     v-st
                     {:op op
                      :pubkey-hex auth-pub
                      :privkey-bytes auth-priv
                      :current-epoch fin-ep
                      :req-id req-id
                      :dac-id-prefix (str "vdac-val-telemetry-" nid "-" day-tag)})]
            (when (:ok? res)
              (when (:provisioned? res)
                (swap! pub-atom assoc :voucher-state (:state res)))
              (:voucher res))))
        publish-once!
        (fn []
          (when (and auth-pub auth-priv)
            (try
              (let [now-ms (.now js/Date)
                    st @state-atom
                    mem (.memoryUsage js/process)
                    heap-used (.-heapUsed mem)
                    heap-slope (record-heap-sample! now-ms heap-used)
                    rtm @runtime-metrics-atom
                    lag-samples (:loop-lag-samples rtm)
                    lag-p99 (obs/p99-ms lag-samples)
                    lag-max (if (seq lag-samples) (double (apply max lag-samples)) 0.0)
                    head-ep (long (or (:epoch st) 0))
                    fin-ep (long (or (:last-executed-finalized-epoch st) 0))
                    peers-up (count (filter (fn [[_ v]] (= :open (:phase v))) @peer-conns))
                    conn-diag (core-mesh/mesh-conn-diagnostics-summary @peer-conns nil)
                    failed-now (long (or (:failed-receipts-count st) 0))
                    verr-now (long (or (:validator-event-error-count @runtime-metrics-atom) 0))
                    prev-r (:prev-rates @pub-atom)
                    failed-delta (if prev-r (max 0 (- failed-now (:failed prev-r))) 0)
                    verr-delta (if prev-r (max 0 (- verr-now (:verr prev-r))) 0)
                    _ (swap! pub-atom assoc :prev-rates {:failed failed-now :verr verr-now})
                    ledger (swap! ledger-atom obs/record-stall-sample
                                  {:node-id nid
                                   :now-ms now-ms
                                   :head-epoch head-ep
                                   :finalized-epoch fin-ep
                                   :max-frozen-ms obs/default-max-frozen-ms})
                    _ (persist-telemetry-lifecycle-async! state-dir nid ledger)
                    pub (obs/prepare-telemetry-publication
                         {:node-id nid
                          :version full-node-version
                          :bundle-sha256 (running-bundle-sha256)
                          :uptime-ms (max 0 (- now-ms started-ms))
                          :restart-count (:restart-count ledger)
                          :restart-causes (:restart-causes ledger)
                          :downtime-events (obs/effective-downtime-events ledger now-ms)
                          :daily-rollups (:daily-rollups ledger)
                          :head-epoch head-ep
                          :finalized-epoch fin-ep
                          :runtime-summary {:rss-bytes (.-rss mem)
                                            :heap-used-bytes heap-used
                                            :heap-total-bytes (.-heapTotal mem)
                                            :heap-slope-bytes-per-min (Math/round heap-slope)
                                            :v8-heap-headroom-pct (sample-v8-heap-headroom-pct)
                                            :event-loop-lag-p99-ms lag-p99
                                            :event-loop-lag-max-ms lag-max
                                            :last-snapshot-encode-ms (long (or (:last-snapshot-encode-ms rtm) 0))
                                            :snapshot-encode-cpu-ms (long (or (:snapshot-encode-cpu-ms rtm) 0))
                                            :snapshot-encode-wall-ms (long (or (:snapshot-encode-wall-ms rtm) 0))
                                            :runtime "nodejs"}
                          :service-counters {:peers-connected peers-up
                                             :pending-receipts (count (:pending-receipts st))
                                             :failed-receipts failed-now
                                             :failed-receipts-last-60s failed-delta
                                             :validator-event-errors verr-now
                                             :validator-event-errors-last-60s verr-delta
                                             :notarized-count (+ (count (:notarized-blocks st))
                                                                 (long (or (:pruned-notarized-count st) 0)))
                                             :finalized-count (+ (count (:finalized-blocks st))
                                                                 (long (or (:pruned-finalized-count st) 0)))}
                          :defense-counters {:conn-dropped (long (or (:conn_dropped conn-diag) (:dropped conn-diag) 0))
                                             :conn-stale (long (or (:conn_stale conn-diag) (:ignored-stale conn-diag) 0))
                                             :corrupt-block-depth-repaired (long (or (get-in st [:diagnostics :corrupt-block-depth-repaired]) 0))}})
                    blob (data/make-blob (:edn-bytes pub) "application/edn")
                    next-seq (:seq (swap! pub-atom update :seq (fn [prev] (max (inc (long prev)) (quot now-ms 1000)))))
                    ptr-res (rc/sign-record-pointer
                             auth-priv
                             {:pointer/authority auth-pub
                              :pointer/subnet "bitecho.org/infra"
                              :pointer/path (:path pub)
                              :pointer/seq next-seq
                              :pointer/target (:blob/cid blob)
                              :pointer/proof {:proof/type :self}})]
                (if-not (:ok? ptr-res)
                  (log-diagnostic! {:effect :diagnose
                                    :reason :telemetry-digest-publish-failed
                                    :error (:error ptr-res)
                                    :node-id nid
                                    :path (:path pub)})
                  (let [ptr (:pointer ptr-res)
                        try-host!
                        (fn try-host! [idx]
                          (if (>= idx (count targets))
                            (log-diagnostic! {:effect :diagnose
                                              :reason :telemetry-digest-publish-failed
                                              :node-id nid
                                              :path (:path pub)})
                            (let [h (nth targets idx)
                                  blob-req-id (str "val-tel-blob-" nid "-" next-seq "-" idx)
                                  ptr-req-id (str "val-tel-ptr-" nid "-" next-seq "-" idx)
                                  b-voucher (mint-rpc-voucher! :blob-put-chunk fin-ep head-ep now-ms blob-req-id)
                                  p-voucher (mint-rpc-voucher! :pointer-put fin-ep head-ep now-ms ptr-req-id)
                                  b-req (transport-rpc/make-rpc-req
                                         blob-req-id :blob-put-chunk
                                         {:cid (:blob/cid blob)
                                          :bytes (:blob/bytes blob)
                                          :media-type "application/edn"
                                          :subnet "bitecho.org/infra"}
                                         b-voucher)
                                  p-req (transport-rpc/make-rpc-req
                                         ptr-req-id :pointer-put
                                         {:pointer ptr
                                          :subnet-id "bitecho.org/infra"
                                          :path (:path pub)}
                                         p-voucher)
                                  b-wire (u8->buf (core-mesh/encode-agent-envelope-wire (core-mesh/wrap-agent-event b-req auth-pub auth-priv)))
                                  p-wire (u8->buf (core-mesh/encode-agent-envelope-wire (core-mesh/wrap-agent-event p-req auth-pub auth-priv)))]
                              (post-https-artifact!
                               h "/relay/v1/send" "application/octet-stream" b-wire nil
                               (fn [ok1 _]
                                 (if-not ok1
                                   (try-host! (inc idx))
                                   (post-https-artifact!
                                    h "/relay/v1/send" "application/octet-stream" p-wire nil
                                    (fn [ok2 _]
                                      (when-not ok2
                                        (try-host! (inc idx)))))))))))]
                    (try-host! 0))))
              (catch :default e
                (log-diagnostic! {:effect :diagnose
                                  :reason :telemetry-digest-build-failed
                                  :node-id nid
                                  :detail (.-message e)})))))
        t0 (js/setTimeout publish-once! 15000)
        iv-sample (js/setInterval sample-stall-10s! 10000)
        iv (js/setInterval publish-once! 60000)]
    (fn []
      (js/clearTimeout t0)
      (js/clearInterval iv-sample)
      (js/clearInterval iv)
      (persist-telemetry-shutdown-marker! state-dir nid ledger-atom))))

(defn- fetch-url-bytes-async!
  "Fetches raw bytes from an HTTP/HTTPS URL asynchronously for P-UPD-1 / BIP-022 Stage D.1
   auto-updates, using a dedicated non-pooled socket (`agent: false`, `Connection: close`,
   `Accept-Encoding: identity`), explicit `aborted`/`close`/truncation detection, optional
   HTTP `Range: bytes=S-E`, and a hard total transfer deadline."
  ([url-str timeout-ms cb]
   (fetch-url-bytes-async! url-str timeout-ms nil cb))
  ([url-str timeout-ms extra-opts cb]
   (let [req-atom (make-io-cell {:settled? false :total-timer nil :active-req nil :received-len 0})
         done! (fn [res]
                 (let [prev (swap-prev! req-atom assoc :settled? true :total-timer nil)]
                   (when-not (:settled? prev)
                     (when-let [t (:total-timer prev)]
                       (js/clearTimeout t))
                     (cb res))))
         total-deadline-ms (long (or (:total-timeout-ms extra-opts) timeout-ms 30000))
         inactivity-ms (long (min 15000 (or timeout-ms 15000)))
         range-vec (:range extra-opts)]
     (try
       (let [https? (str/starts-with? (str/lower-case (str url-str)) "https://")
             ^js url-obj (js/URL. url-str)
             ^js client (if https? node-https node-http)
             hdrs #js {"Connection" "close"
                       "Accept-Encoding" "identity"}
             _ (when (and (vector? range-vec) (= 2 (count range-vec)))
                 (gobj/set hdrs "Range" (str "bytes=" (first range-vec) "-" (second range-vec))))
             ^js req (.request
                      client
                      #js {:protocol (.-protocol url-obj)
                           :hostname (.-hostname url-obj)
                           :port (or (not-empty (str (.-port url-obj))) (if https? 443 80))
                           :path (str (.-pathname url-obj) (.-search url-obj))
                           :method "GET"
                           :agent false
                           :headers hdrs
                           :timeout inactivity-ms}
                      (fn [^js res]
                        (let [status-code (.-statusCode res)
                              res-hdrs (.-headers res)
                              cl-raw (gobj/get res-hdrs "content-length")
                              expected-len (when (and cl-raw (not (str/blank? (str cl-raw))))
                                             (let [n (js/parseInt (str cl-raw) 10)]
                                               (when (and (not (js/isNaN n)) (>= n 0)) n)))
                              etag (gobj/get res-hdrs "etag")
                              content-range (gobj/get res-hdrs "content-range")
                              chunks #js []
                              partial-u8 (fn []
                                           (when (pos? (:received-len @req-atom))
                                             (crypto/compact-u8 (js/Buffer.concat chunks))))]
                          (.on res "data" (fn [^js c]
                                            (.push chunks c)
                                            (swap! req-atom update :received-len + (.-length c))))
                          (.on res "aborted"
                               (fn []
                                 (let [n (:received-len @req-atom)]
                                   (done! {:ok? false
                                           :status status-code
                                           :aborted-mid-body? (pos? n)
                                           :received-bytes n
                                           :total-bytes expected-len
                                           :partial-bytes (partial-u8)
                                           :etag etag
                                           :error "aborted"}))))
                          (.on res "close"
                               (fn []
                                 (when (and (not (:settled? @req-atom))
                                            (not (boolean (gobj/get res "complete"))))
                                   (let [n (:received-len @req-atom)]
                                     (done! {:ok? false
                                             :status status-code
                                             :aborted-mid-body? (pos? n)
                                             :received-bytes n
                                             :total-bytes expected-len
                                             :partial-bytes (partial-u8)
                                             :etag etag
                                             :error "premature-close"})))))
                          (.on res "end"
                               (fn []
                                 (let [n (:received-len @req-atom)]
                                   (if (and (>= status-code 200) (< status-code 300)
                                            (number? expected-len)
                                            (< (long n) (long expected-len)))
                                     (done! {:ok? false
                                             :status status-code
                                             :aborted-mid-body? true
                                             :received-bytes n
                                             :total-bytes expected-len
                                             :partial-bytes (partial-u8)
                                             :etag etag
                                             :error "truncated-body"})
                                     (let [buf (js/Buffer.concat chunks)
                                           u8 (crypto/compact-u8 buf)]
                                       (done! {:ok? (and (>= status-code 200) (< status-code 300))
                                               :status status-code
                                               :bytes u8
                                               :content-range content-range
                                               :etag etag
                                               :total-bytes expected-len}))))))
                          (.on res "error"
                               (fn [err]
                                 (let [n (:received-len @req-atom)]
                                   (done! {:ok? false
                                           :status status-code
                                           :aborted-mid-body? (pos? n)
                                           :received-bytes n
                                           :total-bytes expected-len
                                           :partial-bytes (partial-u8)
                                           :etag etag
                                           :error (str err)})))))))]
         (swap! req-atom assoc
                :active-req req
                :total-timer
                (js/setTimeout (fn []
                                 (when-let [^js r (:active-req @req-atom)]
                                   (try (.destroy r) (catch :default _ nil)))
                                 (done! {:ok? false :status 408 :error "total-transfer-timeout"}))
                               total-deadline-ms))
         (.on req "timeout" (fn [] (.destroy req) (done! {:ok? false :status 408 :error "timeout"})))
         (.on req "error" (fn [err] (done! {:ok? false :status 500 :error (str err)})))
         (.end req))
       (catch :default e
         (done! {:ok? false :status 500 :error (str e)}))))))

(defn- list-open-peer-conns
  "Returns a vector of `[peer-hex conn]` entries whose DataChannel is strictly `:open` (BIP-022 Stage D.1 F6)."
  [peer-conns]
  (if peer-conns
    (->> @peer-conns
         (filter (fn [[_ c]] (and (= :open (:phase c)) (some? (:node c)))))
         vec)
    []))

(defn- fetch-bundle-from-peer-mesh-async!
  "Queries connected open DataChannel peers with real `:artifact-blob-chunk-req` frames
   via `deploy/init-mesh-chunk-assembly` -> `deploy/reduce-mesh-chunk-response`, scoped strictly
   by `:req-id`, with 1 per-chunk retry and peer failover (BIP-022 Stage D.1 F1)."
  [peer-conns cid eff cb]
  (let [open-peers (list-open-peer-conns peer-conns)]
    (if (empty? open-peers)
      (cb {:ok? false :reason :mesh-disconnected})
      (let [gen (long (or (:generation eff) 1))
            chunk-bytes (long (or (:chunk-size-bytes eff) deploy/default-mesh-chunk-size-bytes))
            probe-ms (long (or (:probe-timeout-ms eff) deploy/default-mesh-probe-timeout-ms))
            chunk-ms (long (or (:chunk-timeout-ms eff) deploy/default-mesh-chunk-timeout-ms))
            total-ms (long (or (:total-timeout-ms eff) (deploy/compute-mesh-fetch-ceiling-ms 0)))
            overall-atom (make-io-cell {:settled? false :timer nil})
            finish! (fn [res]
                      (let [prev (swap-prev! overall-atom assoc :settled? true :timer nil)]
                        (when-not (:settled? prev)
                          (when-let [t (:timer prev)]
                            (js/clearTimeout t))
                          (cb res))))
            try-peer!
            (fn try-peer! [idx last-err]
              (when-not (:settled? @overall-atom)
                (if (>= idx (count open-peers))
                  (finish! {:ok? false :reason (or last-err :not-found)})
                  (let [[peer-hex conn] (nth open-peers idx)
                        peer-node (:node conn)
                        ch-id (or (core-mesh/conn-channel-id conn) 0)
                        req-id (str "full-mesh-upd-" gen "-" idx "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (.now js/Date))
                        peer-atom (make-io-cell {:asm (deploy/init-mesh-chunk-assembly cid chunk-bytes)
                                                 :settled? false
                                                 :chunk-timer nil})
                        cleanup-peer! (fn []
                                        (swap! runtime-metrics-atom update :peer-mesh-chunk-handlers dissoc req-id)
                                        (let [prev (swap-prev! peer-atom assoc :chunk-timer nil)]
                                          (when-let [t (:chunk-timer prev)]
                                            (js/clearTimeout t))))
                        fail-peer! (fn [reason]
                                     (let [prev (swap-prev! peer-atom assoc :settled? true)]
                                       (when-not (:settled? prev)
                                         (cleanup-peer!)
                                         (try-peer! (inc idx) reason))))
                        send-chunk! (fn send-chunk! [offset length timeout-ms retried?]
                                      (when (and (not (:settled? @overall-atom)) (not (:settled? @peer-atom)))
                                        (when-let [t (:chunk-timer @peer-atom)]
                                          (js/clearTimeout t))
                                        (swap! peer-atom assoc :chunk-timer
                                               (js/setTimeout
                                                (fn []
                                                  (if (and (not (:settled? @overall-atom)) (not (:settled? @peer-atom)) (not retried?))
                                                    (send-chunk! offset length chunk-ms true)
                                                    (fail-peer! :mesh-chunk-timeout)))
                                                timeout-ms))
                                        (try
                                          (let [req (deploy/build-mesh-chunk-request cid offset length req-id)]
                                            (api/send! peer-node (fressian/encode-wire req) ch-id))
                                          (catch :default _
                                            (fail-peer! :mesh-send-failed)))))
                        on-res (fn [res]
                                 (when (and (not (:settled? @overall-atom))
                                            (not (:settled? @peer-atom))
                                            (= req-id (:req-id res)))
                                   (let [step (deploy/reduce-mesh-chunk-response (:asm @peer-atom) res)]
                                     (cond
                                       (not (:ok? step))
                                       (fail-peer! (or (:error step) :mesh-chunk-error))

                                       (:done? step)
                                       (let [prev (swap-prev! peer-atom assoc :settled? true)]
                                         (when-not (:settled? prev)
                                           (cleanup-peer!)
                                           (finish! {:ok? true :bytes (:bytes step) :source :mesh :peer peer-hex})))

                                       :else
                                       (do
                                         (swap! peer-atom assoc :asm (:state step))
                                         (send-chunk! (get-in step [:next-req :offset])
                                                      (get-in step [:next-req :length])
                                                      chunk-ms
                                                      false))))))]
                    (swap! runtime-metrics-atom update :peer-mesh-chunk-handlers assoc req-id on-res)
                    (send-chunk! 0 chunk-bytes probe-ms false)))))]
        (swap! overall-atom assoc :timer (js/setTimeout #(finish! {:ok? false :reason :mesh-total-timeout}) total-ms))
        (try-peer! 0 nil)))))

(declare verify-full-node-boot-trusted-root!)

(defn- start-full-node-auto-updater!
  "P-UPD-1 / D40.1 / BIP-022 Stage D.1: Generation-tagged `deploy/reduce-light-update-tick`
   self-update loop for Node.js full & infra nodes (`:artifact-role :full-node`).
   Supports mesh-first chunked fetch (`:fetch-bundle-mesh-chunks`), hardened HTTP Range/retry/failover,
   pre-swap `node <tmp> --self-test` gate, atomic `.lkg` swap, and clean exit (`0`)."
  ([node-id config stop-fn!]
   (start-full-node-auto-updater! node-id config stop-fn! nil))
  ([node-id config stop-fn! mesh-ctx]
   (when-let [pointer-url (:auto-update-pointer config)]
     (let [nid (if (keyword? node-id) (name node-id) (str node-id))
           bundle-path (when (exists? js/__filename) js/__filename)
           poll-ms (max 5000 (long (or (:auto-update-interval-ms config) 60000)))
           trusted-auths (or (not-empty (:trusted-deploy-authorities config))
                             config/default-trusted-deploy-authorities)
           state-dir (or (:state-dir config) (:data-dir config))
           policy-path (when (and (string? state-dir) (not (str/blank? state-dir)))
                         (.join node-path state-dir "updater-policy.edn"))
           persisted-pol (when (and policy-path (.existsSync node-fs policy-path))
                           (try
                             (let [raw (edn/read-string (.readFileSync node-fs policy-path "utf8"))]
                               (or (deploy/parse-persisted-updater-policy raw)
                                   {:corrupt-fields [:unparseable]}))
                             (catch :default _ {:corrupt-fields [:read-error]})))
           state-atom (:state-atom mesh-ctx)
           read-cur-epoch (fn []
                            (let [ep (when state-atom (:epoch @state-atom))]
                              (when (and (integer? ep) (pos? ep)) ep)))
           updater-atom (init-cursor! runtime-metrics-atom [:subsystems :auto-updater] (deploy/init-light-updater-state
                                                                                        (cond-> {:node-id nid
                                                                                                 :artifact-role :full-node
                                                                                                 :current-version full-node-version
                                                                                                 :current-cid (running-bundle-sha256)
                                                                                                 :pointer-url pointer-url
                                                                                                 :force-http? (boolean (:auto-update-force-http? config))
                                                                                                 :trusted-deploy-authorities trusted-auths
                                                                                                 :pinned-version (:pin-version config)
                                                                                                 :poll-interval-ms poll-ms}
                                                                                          (some? (:deploy-crl-url config)) (assoc :crl-url (:deploy-crl-url config))
                                                                                          (some? (:require-pqc-identity? config)) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? config)))
                                                                                          (some? (:enforce-deploy-quorum? config)) (assoc :enforce-deploy-quorum? (boolean (:enforce-deploy-quorum? config)))
                                                                                          (some? (:deploy-channel config)) (assoc :deploy-channel (:deploy-channel config))
                                                                                          (some? (:deploy-grace-until-epoch config)) (assoc :deploy-grace-until-epoch (:deploy-grace-until-epoch config))
                                                                                          (some? (:max-config-seq-floor-jump config)) (assoc :max-config-seq-floor-jump (:max-config-seq-floor-jump config))
                                                                                          (seq (:revoked-deploy-authorities config)) (assoc :revoked-deploy-authorities (set (:revoked-deploy-authorities config)))
                                                                                          (some? (:min-config-seq-floor config)) (assoc :min-config-seq-floor (:min-config-seq-floor config))
                                                                                          (some? persisted-pol) (assoc :persisted-policy persisted-pol))))
           stage-atom (init-cursor! runtime-metrics-atom [:subsystems :auto-updater-stage] {:bytes nil :path nil :write-promise nil :retry-timer nil})
           fsp (.-promises node-fs)
           peer-conns (:peer-conns mesh-ctx)
           rt (:rt mesh-ctx)
           mesh-available? (fn []
                             (pos? (count (list-open-peer-conns peer-conns))))
           dispatch! (fn dispatch! [ev]
                       (let [effs (state-root/swap-transition! updater-atom #(deploy/reduce-light-update-tick % ev))]
                         (doseq [eff effs]
                           (case (:effect eff)
                             :fetch-pointer
                             (let [gen (:generation eff)]
                               (fetch-url-bytes-async!
                                pointer-url 15000
                                (fn [res]
                                  (if (:ok? res)
                                    (let [txt (fressian/bytes->utf8 (:bytes res))
                                          ptr (try (edn/read-string txt) (catch :default _ nil))]
                                      (if (map? ptr)
                                        (let [cur-ep (read-cur-epoch)]
                                          (dispatch! (cond-> {:type :pointer-seen
                                                              :pointer ptr
                                                              :pointer-url pointer-url
                                                              :mesh-connected? (mesh-available?)
                                                              :generation gen}
                                                       (integer? cur-ep) (assoc :epoch cur-ep))))
                                        (log-diagnostic! {:effect :diagnose :reason :full-update-malformed-pointer :node-id nid})))
                                    (log-diagnostic! {:effect :diagnose :reason :full-update-fetch-pointer-failed :node-id nid :error (:error res)})))))

                             :fetch-crl
                             (let [gen (:generation eff)
                                   from-poll? (boolean (:from-poll? eff))
                                   crl-url (:crl-url eff)]
                               (when (and (string? crl-url) (not (str/blank? crl-url)))
                                 (fetch-url-bytes-async!
                                  crl-url 15000
                                  (fn [res]
                                    (let [cur-ep (read-cur-epoch)]
                                      (if (:ok? res)
                                        (let [txt (fressian/bytes->utf8 (:bytes res))
                                              crl (try (edn/read-string txt) (catch :default _ nil))]
                                          (if (map? crl)
                                            (dispatch! (cond-> {:type :apply-crl
                                                                :crl crl
                                                                :from-poll? from-poll?
                                                                :generation gen}
                                                         (some? cur-ep) (assoc :epoch cur-ep)))
                                            (do
                                              (log-diagnostic! {:effect :diagnose :reason :full-update-malformed-crl :node-id nid :url crl-url})
                                              (dispatch! (cond-> {:type :crl-fetch-failed
                                                                  :reason :malformed-crl-edn
                                                                  :url crl-url
                                                                  :from-poll? from-poll?
                                                                  :generation gen}
                                                           (some? cur-ep) (assoc :epoch cur-ep))))))
                                        (do
                                          (log-diagnostic! {:effect :diagnose :reason :full-update-fetch-crl-failed :node-id nid :url crl-url :error (:error res)})
                                          (dispatch! (cond-> {:type :crl-fetch-failed
                                                              :reason (or (:error res) :fetch-crl-failed)
                                                              :url crl-url
                                                              :from-poll? from-poll?
                                                              :generation gen}
                                                       (some? cur-ep) (assoc :epoch cur-ep))))))))))

                             :persist-updater-policy
                             (when (and policy-path (map? (:policy eff)))
                               (try
                                 (let [tmp-path (str policy-path ".tmp")]
                                   (.mkdirSync node-fs state-dir #js {:recursive true})
                                   (.writeFileSync node-fs tmp-path (pr-str (:policy eff)) #js {:encoding "utf8" :mode 0600})
                                   (.renameSync node-fs tmp-path policy-path))
                                 (catch :default e
                                   (log-diagnostic! {:effect :diagnose :reason :full-update-persist-policy-failed :node-id nid :error (str e)}))))

                             :fetch-bundle-mesh-chunks
                             (let [gen (:generation eff)
                                   cid (:cid eff)
                                   hot-bs (when state-atom (get-in @state-atom [:data :blob-store :entries cid :bytes]))
                                   query-peers!
                                   (fn []
                                     (fetch-bundle-from-peer-mesh-async!
                                      peer-conns cid eff
                                      (fn [mres]
                                        (if (and (:ok? mres) (fressian/bytes? (:bytes mres)))
                                          (do
                                            (swap! stage-atom assoc :bytes (:bytes mres))
                                            (dispatch! {:type :blob-fetched
                                                        :cid cid
                                                        :bytes (:bytes mres)
                                                        :source :mesh
                                                        :generation gen}))
                                          (dispatch! {:type :mesh-fetch-failed
                                                      :cid cid
                                                      :reason (or (:reason mres) :not-found)
                                                      :generation gen})))))]
                               (cond
                                 (fressian/bytes? hot-bs)
                                 (do
                                   (swap! stage-atom assoc :bytes hot-bs)
                                   (dispatch! {:type :blob-fetched :cid cid :bytes hot-bs :source :local-cas :generation gen}))

                                 rt
                                 (resolve-cid-blob-async!
                                  rt cid (.now js/Date)
                                  (fn [r]
                                    (if (and (:ok? r) (fressian/bytes? (get-in r [:blob :blob/bytes])))
                                      (let [bs (get-in r [:blob :blob/bytes])]
                                        (swap! stage-atom assoc :bytes bs)
                                        (dispatch! {:type :blob-fetched :cid cid :bytes bs :source :local-cas :generation gen}))
                                      (query-peers!))))

                                 :else
                                 (query-peers!)))

                             :schedule-http-retry
                             (let [gen (:generation eff)
                                   delay-ms (max 100 (long (or (:delay-ms eff) 1000)))]
                               (when-let [prev (:retry-timer @stage-atom)]
                                 (js/clearTimeout prev))
                               (swap! stage-atom assoc :retry-timer
                                      (js/setTimeout #(dispatch! {:type :http-retry-timer-fired :generation gen})
                                                     delay-ms)))

                             :fetch-bundle-blob
                             (let [gen (:generation eff)
                                   cid (:cid eff)
                                   range-vec (:range eff)
                                   blob-url (or (:url eff) (deploy/build-blob-fetch-url pointer-url cid))
                                   timeout-ms (if range-vec 15000 30000)]
                               (fetch-url-bytes-async!
                                blob-url timeout-ms {:range range-vec :total-timeout-ms timeout-ms}
                                (fn [res]
                                  (cond
                                    (and range-vec (:ok? res) (= 206 (:status res)))
                                    (if-let [cr (deploy/parse-content-range (:content-range res))]
                                      (dispatch! {:type :http-range-chunk-fetched
                                                  :status 206
                                                  :start (:start cr)
                                                  :end (:end cr)
                                                  :total-bytes (:total-bytes cr)
                                                  :bytes (:bytes res)
                                                  :etag (:etag res)
                                                  :generation gen})
                                      (dispatch! {:type :blob-fetch-failed
                                                  :cid cid
                                                  :status 206
                                                  :reason :malformed-content-range
                                                  :generation gen}))

                                    (and range-vec (:ok? res) (= 200 (:status res)))
                                    (do
                                      (swap! stage-atom assoc :bytes (:bytes res))
                                      (dispatch! {:type :http-range-chunk-fetched
                                                  :status 200
                                                  :bytes (:bytes res)
                                                  :generation gen}))

                                    (:ok? res)
                                    (do
                                      (swap! stage-atom assoc :bytes (:bytes res))
                                      (dispatch! {:type :blob-fetched :cid cid :bytes (:bytes res) :generation gen}))

                                    :else
                                    (do
                                      (log-diagnostic! {:effect :diagnose :reason :full-update-fetch-blob-failed :node-id nid :cid cid :url blob-url :status (:status res) :error (:error res)})
                                      (dispatch! (cond-> {:type :blob-fetch-failed
                                                          :cid cid
                                                          :status (:status res)
                                                          :reason (or (:error res) :http-fetch-failed)
                                                          :aborted-mid-body? (true? (:aborted-mid-body? res))
                                                          :received-bytes (long (or (:received-bytes res) 0))
                                                          :generation gen}
                                                   (:total-bytes res) (assoc :total-bytes (:total-bytes res))
                                                   (:partial-bytes res) (assoc :partial-bytes (:partial-bytes res))
                                                   (:etag res) (assoc :etag (:etag res)))))))))

                             :stage-light-bundle
                             (let [bs (or (:bytes eff) (:bytes @stage-atom))]
                               (when (and bundle-path bs)
                                 (let [dir (.dirname node-path bundle-path)
                                       cid8 (subs (str (:cid eff)) 0 (min 8 (count (str (:cid eff)))))
                                       tmp-p (.join node-path dir (str ".bitecho-full-update-" cid8 ".cjs.tmp"))
                                       buf (u8->buf bs)
                                       wp (-> (.writeFile fsp tmp-p buf #js {:mode 0755})
                                              (.catch (fn [e]
                                                        (log-diagnostic! {:effect :diagnose :reason :full-update-stage-failed :node-id nid :detail (.-message e)})
                                                        (throw e))))]
                                   (swap! stage-atom assoc :bytes bs :path tmp-p :write-promise wp))))

                             :atomic-swap-and-restart-light-node
                             (let [gen (:generation eff)
                                   cid (:cid eff)
                                   {:keys [path write-promise]} @stage-atom
                                   tmp-p path
                                   write-p (or write-promise (js/Promise.resolve nil))]
                               (when (and bundle-path tmp-p)
                                 (-> write-p
                                     (.then (fn [_]
                                              (let [active-tr (or (:manifest (verify-full-node-boot-trusted-root! config))
                                                                  state-root/bundled-trusted-root-manifest)
                                                    staged-str (try (.readFileSync node-fs tmp-p "utf8") (catch :default _ nil))
                                                    pupd-res (state-root/plan-pupd1-pre-swap-trust-root-check active-tr staged-str {})]
                                                (if-not (:ok? pupd-res)
                                                  (let [err-k (or (:error pupd-res) :pupd1-trust-root-mismatch)]
                                                    (swap! runtime-metrics-atom update-in [:diagnostics err-k] (fnil inc 0))
                                                    (log-diagnostic! {:effect :diagnose :reason err-k :node-id nid :preserve_active true :preserve_lkg true})
                                                    (dispatch! {:type :health-check-result :healthy? false :generation gen}))
                                                  (.execFile node-child-process
                                                             (.-execPath js/process)
                                                             (clj->js (light-rt/build-node-spawn-args
                                                                       (array-seq (.-execArgv js/process))
                                                                       tmp-p
                                                                       ["--self-test"]))
                                                             #js {:timeout 15000}
                                                             (fn [err stdout _stderr]
                                                               (let [ok? (and (nil? err)
                                                                              (try
                                                                                (true? (aget (js/JSON.parse (str stdout)) "ok"))
                                                                                (catch :default _ false)))]
                                                                 (if-not ok?
                                                                   (dispatch! {:type :health-check-result :healthy? false :generation gen})
                                                                   (let [lkg-p (str bundle-path ".lkg")]
                                                                     (-> (.copyFile fsp bundle-path lkg-p)
                                                                         (.catch (fn [_] nil))
                                                                         (.then (fn [_] (.rename fsp tmp-p bundle-path)))
                                                                         (.then (fn [_]
                                                                                  (log-diagnostic! {:effect :auto-update-applied :node-id nid :cid cid :restarting true})
                                                                                  (when stop-fn! (try (stop-fn!) (catch :default _ nil)))
                                                                                  (.exit js/process 0)))
                                                                         (.catch (fn [e]
                                                                                   (log-diagnostic! {:effect :diagnose :reason :full-update-swap-failed :node-id nid :detail (.-message e)})
                                                                                   (dispatch! {:type :health-check-result :healthy? false :generation gen})))))))))))))
                                     (.catch (fn [_]
                                               (dispatch! {:type :health-check-result :healthy? false :generation gen}))))))

                             :restore-lkg-light-bundle
                             (do
                               (when-let [tmp-p (:path @stage-atom)]
                                 (-> (.unlink fsp tmp-p) (.catch (fn [_] nil))))
                               (log-diagnostic! {:effect :diagnose :reason :full-update-rolled-back :node-id nid :lkg-version (:lkg-version eff)}))

                             :diagnose
                             (log-diagnostic! (assoc eff :node-id nid))

                             nil))))
           t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 20000)
           iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
       (fn []
         (js/clearTimeout t0)
         (js/clearInterval iv)
         (let [prev (swap-prev! stage-atom assoc :retry-timer nil)]
           (when-let [rt-t (:retry-timer prev)]
             (js/clearTimeout rt-t))))))))

(defn start-validator-mesh-node!
  "Starts a full Bitecho validator & mesh node on Node.js (`:5000..5005` DataChannel peer mesh,
   `:5010` UDP+TCP agent ingress, `127.0.0.1:8080` validator diagnostics, and Fressian snapshot persistence)."
  ([config]
   (start-validator-mesh-node! config {}))
  ([config opts]
   (let [node-id (let [nid (or (:node/id config) (:node-id config) :node1)]
                   (if (keyword? nid) nid (keyword (str nid))))
         state-dir (or (:state-dir config) "data")
         _ (when-not (.existsSync node-fs state-dir)
             (.mkdirSync node-fs state-dir #js {:recursive true}))
         identity (or (:identity opts) (load-or-create-node-identity! state-dir node-id))
         transport (or (:transport opts) (:transport config) :datachannel)
         persist? (get opts :persist? true)
         snapshot-file (or (:snapshot-file opts)
                           (.join node-path state-dir "state" (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")))
         vote-floor-file (.join node-path (.dirname node-path (str snapshot-file))
                                (str "voted-floor-" (snap/sanitize-node-id node-id) ".fressian"))
         loaded-floor (when (and persist? (.existsSync node-fs vote-floor-file))
                        (try
                          (node-shell/load-durable-state vote-floor-file)
                          (catch :default e
                            (log-diagnostic! {:effect :diagnose
                                              :reason :sc4-vote-floor-corrupt-halt
                                              :file vote-floor-file
                                              :detail (or (.-message e) (str e))})
                            (throw e))))
         vote-barrier-shell (when persist?
                              (node-shell/create-node-shell
                               {:state-file vote-floor-file
                                :strict-dir-fsync? true
                                :initial-voted-epochs (:voted-epochs loaded-floor)
                                :on-telemetry (fn [fx]
                                                (log-diagnostic! (or (:diagnostic fx) fx)))}))
         loaded-state (load-validator-state-from-disk snapshot-file node-id)
         initial-state (let [base (if loaded-state
                                    (core-mesh/rebind-restored-state loaded-state config identity)
                                    (core-mesh/build-initial-node-state config identity))]
                         (if loaded-floor
                           (bip048-rt/merge-voted-floor-into-state base loaded-floor)
                           base))
         state-atom (atom initial-state)
         validator-shell-atom (atom {:peer-conns {}
                                     :agent-conns {}
                                     :peer-snapshot-waiters {}
                                     :ledger-sync (core-mesh/init-ledger-sync-state)
                                     :interval nil
                                     :peer-ice-pwds {}
                                     :val-aux {:stun-handle nil :stop-updater nil}
                                     :http-srv nil})
         peer-conns (root-path-cursor validator-shell-atom :peer-conns)
         agent-conns (root-path-cursor validator-shell-atom :agent-conns)
         peer-snapshot-waiters (root-path-cursor validator-shell-atom :peer-snapshot-waiters)
         ledger-sync-atom (root-path-cursor validator-shell-atom :ledger-sync)
         cluster-cfg (get config :cluster {})
         nodes-cfg (get cluster-cfg :nodes {})
         sorted-ids (vec (sort-by name (keys nodes-cfg)))
         node-idx (into {} (map-indexed (fn [i k] [k i]) sorted-ids))
         ctx {:node-id node-id
              :config config
              :identity identity
              :transport transport
              :state-atom state-atom
              :snapshot-file snapshot-file
              :vote-barrier-shell vote-barrier-shell
              :persist? persist?
              :peer-conns peer-conns
              :agent-conns agent-conns
              :peer-snapshot-waiters peer-snapshot-waiters
              :ledger-sync-atom ledger-sync-atom
              :node-idx node-idx
              :nodes-cfg nodes-cfg
              :rt-atom (:rt-atom opts)
              :relay-atom (:relay-atom opts)}
         _ (when persist?
             (if loaded-state
               (swap! runtime-metrics-atom update :last-saved-snapshots assoc (str snapshot-file)
                      {:saved-at-ms (.now js/Date)
                       :finalized-epoch (long (or (:last-executed-finalized-epoch initial-state) 0))
                       :saved-count 0})
               (save-validator-state-to-disk!
                snapshot-file @state-atom true
                {:node-id node-id
                 :keep-epochs (:snapshot-keep-epochs config)
                 :min-keep (:snapshot-min-keep config)})))
         _ (when (= transport :datachannel)
             (doseq [[pid pcfg] nodes-cfg :when (not= pid node-id)]
               (try
                 (init-datachannel-peer! ctx pid pcfg)
                 (catch :default e
                   (log-diagnostic! {:effect :diagnose :reason :peer-init-error :peer pid :detail (.-message e)})))))
         tick-interval (long (or (get-in config [:protocol :tick-interval-ms])
                                 (get-in initial-state [:config :tick-interval-ms])
                                 (:tick-interval-ms config/devnet-config)
                                 10000))
         timeout-ms (max 20000 (* 2 tick-interval))
         rem-ms (mod (.now js/Date) tick-interval)
         initial-delay (if (zero? rem-ms) tick-interval (- tick-interval rem-ms))
         interval-atom (root-path-cursor validator-shell-atom :interval)
         maybe-trigger-ledger-reconcile!
         (fn []
           (when (and (:needs-ledger-reconcile? @state-atom)
                      (= :idle (:phase @ledger-sync-atom)))
             (let [open-peers (filter (fn [[_ conn]]
                                        (and (:node conn) (= :open (:phase conn))))
                                      @peer-conns)]
               (when (seq open-peers)
                 (let [nonce (str "ls-" (.now js/Date) "-" (:generation @ledger-sync-atom))
                       effs (state-root/swap-transition! ledger-sync-atom #(core-mesh/transition-ledger-sync % {:type :start-sync :nonce nonce}))
                       start-eff (first (filter #(= :send-ledger-sync-request (:effect %)) effs))]
                   (when start-eff
                     (let [gen (:generation start-eff)
                           req-bytes (fressian/encode-wire {:type :peer-ledger-sync-request
                                                            :nonce (:nonce start-eff)})]
                       (doseq [[_ conn] open-peers]
                         (try
                           (api/send! (:node conn) req-bytes (or (core-mesh/conn-channel-id conn) 0))
                           (catch :default _ nil)))
                       (js/setTimeout
                        (fn []
                          (doseq [ef (state-root/swap-transition! ledger-sync-atom #(core-mesh/transition-ledger-sync % {:type :complete-sync :generation gen}))]
                            (cond
                              (= :reconcile-ledger (:effect ef))
                              (doseq [ref (state-root/swap-transition! state-atom #(core-mesh/reconcile-quorum-ledger-sync % (:responses ef) (:nonce ef)))]
                                (when (= :diagnose (:effect ref))
                                  (log-diagnostic! ref)))

                              (= :diagnose (:effect ef))
                              (log-diagnostic! ef))))
                        4000))))))))
         tick-fn! (fn []
                    (try
                      (step-validator-event! ctx {:type :tick :now-ms (.now js/Date) :rng (crypto/make-random)} false)
                      (when (= transport :datachannel)
                        (send-peer-keepalives! peer-conns)
                        (check-and-reconnect-peers! ctx timeout-ms (.now js/Date))
                        (maybe-trigger-ledger-reconcile!))
                      (reap-idle-anon-agent-conns! agent-conns 10000)
                      (catch :default e
                        (log-diagnostic! {:effect :diagnose :reason :ticker-loop-error :detail (.-message e)}))))
         init-timer (js/setTimeout
                     (fn []
                       (tick-fn!)
                       (reset! interval-atom (js/setInterval tick-fn! tick-interval)))
                     initial-delay)
         listen-agents? (and (= transport :datachannel)
                             (boolean (get-in config [:cluster :listen-agents?] false)))
         agent-port (int (get-in config [:cluster :agent-port] 5010))
         agent-tcp-port (int (or (get-in config [:cluster :agent-tcp-port]) agent-port 5010))
         ingress-tcp-port-raw (get-in config [:cluster :ingress-tcp-port])
         ingress-tcp-port (when (and (number? ingress-tcp-port-raw)
                                     (pos? (int ingress-tcp-port-raw))
                                     (not= (int ingress-tcp-port-raw) agent-tcp-port))
                            (int ingress-tcp-port-raw))
         peer-ice-pwds (root-path-cursor validator-shell-atom :peer-ice-pwds)
         agent-listener (when listen-agents?
                          (api/listen! {:port agent-port
                                        :cert-data (:cert-data identity)
                                        :ice-creds (:ice-creds identity)
                                        :peer-ice-pwds peer-ice-pwds}
                                       {:on-connection (make-agent-connection-handler ctx peer-ice-pwds)}))
         agent-tcp-listener (when listen-agents?
                              (api/listen-tcp! {:port agent-tcp-port
                                                :cert-data (:cert-data identity)
                                                :ice-creds (:ice-creds identity)
                                                :peer-ice-pwds peer-ice-pwds}
                                               {:on-connection (make-agent-connection-handler ctx peer-ice-pwds)}))
         ingress-tcp-listener (when (and listen-agents? ingress-tcp-port)
                                (api/listen-tcp! {:port ingress-tcp-port
                                                  :cert-data (:cert-data identity)
                                                  :ice-creds (:ice-creds identity)
                                                  :peer-ice-pwds peer-ice-pwds}
                                                 {:on-connection (make-agent-connection-handler ctx peer-ice-pwds)}))
         val-stun-port (long (or (get-in config [:stun :port])
                                 (get-in config [:cluster :stun-port])
                                 (:stun-port config)
                                 0))
         val-stun-enabled? (and (not (:embedded? opts))
                                (or (true? (get-in config [:stun :enabled?]))
                                    (pos? val-stun-port)))
         val-aux-atom (root-path-cursor validator-shell-atom :val-aux)
         _ (when val-stun-enabled?
             (start-stun-server!
              (cond-> config
                (pos? val-stun-port) (assoc-in [:stun :port] val-stun-port))
              nil
              (fn [h] (swap! val-aux-atom assoc :stun-handle h))))
         http-srv-atom (root-path-cursor validator-shell-atom :http-srv)
         _ (start-validator-http-server!
            (get config :http {})
            ctx
            (count (disj (set (keys nodes-cfg)) node-id))
            initial-state
            (fn [srv bound-port]
              (reset! http-srv-atom srv)
              (when-let [cb (:on-ready opts)]
                (cb {:http-port bound-port}))))
         stop-telemetry! (when (and (not (:embedded? opts))
                                    (not (false? (:publish-telemetry? config))))
                           (start-validator-telemetry-publisher! node-id identity state-atom peer-conns state-dir))
         stop! (fn []
                 (swap! runtime-metrics-atom
                        status-core/transition-full-node-runtime-metrics
                        {:type :mark-shutting-down})
                 (when-let [su (:stop-updater @val-aux-atom)] (try (su) (catch :default _ nil)))
                 (when stop-telemetry! (stop-telemetry!))
                 (js/clearTimeout init-timer)
                 (when-let [iv @interval-atom] (js/clearInterval iv))
                 (when-let [srv @http-srv-atom] (try (.close srv) (catch :default _ nil)))
                 (when agent-listener (try (api/close! agent-listener) (catch :default _ nil)))
                 (when agent-tcp-listener (try (api/close! agent-tcp-listener) (catch :default _ nil)))
                 (when ingress-tcp-listener (try (api/close! ingress-tcp-listener) (catch :default _ nil)))
                 (when-let [sf (get-in @val-aux-atom [:stun-handle :stop-fn])] (try (sf) (catch :default _ nil)))
                 (doseq [[peer-hex _] @peer-conns]
                   (apply-mesh-conn-event! peer-conns peer-hex {:type :shutdown}))
                 (doseq [[k _] @agent-conns]
                   (apply-mesh-conn-event! agent-conns k {:type :shutdown}))
                 (when (and persist? snapshot-file)
                   (save-validator-state-to-disk!
                    snapshot-file @state-atom true
                    {:node-id node-id
                     :keep-epochs (:snapshot-keep-epochs config)
                     :min-keep (:snapshot-min-keep config)})))
         _ (when (and (not (:embedded? opts)) (:auto-update-pointer config))
             (swap! val-aux-atom assoc :stop-updater
                    (start-full-node-auto-updater!
                     node-id config stop!
                     {:peer-conns peer-conns :state-atom state-atom :identity identity})))]
     {:node-id node-id
      :identity identity
      :transport transport
      :state-atom state-atom
      :snapshot-file snapshot-file
      :peer-conns peer-conns
      :agent-conns agent-conns
      :peer-ice-pwds peer-ice-pwds
      :peer-snapshot-waiters peer-snapshot-waiters
      :agent-listener agent-listener
      :agent-tcp-listener agent-tcp-listener
      :ingress-tcp-listener ingress-tcp-listener
      :http-server-atom http-srv-atom
      :config config
      :dispatch-event! (fn [ev] (step-validator-event! ctx ev false))
      :stop! stop!})))

(defn- query-peer-validators-chain-state!
  "Queries connected validator peers over the persistent in-band `peer-conns` mesh
   for signed chain-state snapshots of `target-pubkey` with `nonce` (`P-NET-1`).
   Invokes `(cb snapshots-vec)` within `timeout-ms` (default 800ms)."
  [vnode target-pubkey nonce timeout-ms cb]
  (let [pconns-atom (:peer-conns vnode)
        w-atom (:peer-snapshot-waiters vnode)
        open-conns (when pconns-atom
                     (->> (vals @pconns-atom)
                          (filter (fn [c] (and (= :open (:phase c)) (:node c))))
                          vec))]
    (if-not (and target-pubkey w-atom (seq open-conns))
      (cb [])
      (let [n-str (str (or nonce ""))
            k [target-pubkey n-str]
            snaps-atom (make-io-cell [])
            q-atom (make-io-cell {:settled? false :timer-id nil})
            finish! (fn []
                      (let [prev (swap-prev! q-atom assoc :settled? true :timer-id nil)]
                        (when-not (:settled? prev)
                          (when-let [t (:timer-id prev)] (js/clearTimeout t))
                          (swap! w-atom dissoc k)
                          (cb @snaps-atom))))
            target-cnt (count open-conns)
            payload (fressian/encode-wire {:type :peer-chain-state-query
                                           :target-pubkey target-pubkey
                                           :nonce n-str})]
        (swap! w-atom assoc k {:snapshots-atom snaps-atom
                               :done-fn finish!
                               :target-count target-cnt})
        (swap! q-atom assoc :timer-id (js/setTimeout finish! (long (or timeout-ms 800))))
        (doseq [c open-conns]
          (try
            (api/send! (:node c) payload (or (core-mesh/conn-channel-id c) 0))
            (catch :default _ nil)))))))

(defn- normalize-http-chain-state-snapshot
  [s]
  (relay/normalize-verified-chain-state-snapshot s))

(defn- query-peer-http-local-snapshot!
  [node target-pubkey nonce cb]
  (let [ip (or (:ip4 node) (:ip node) (:host node))
        http-port (or (:http-port node)
                      (when (or (contains? #{:ns1 :ns2 :ns3 "ns1" "ns2" "ns3"} (:node-id node))
                                (contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} ip))
                        80))]
    (if-not (and ip http-port target-pubkey)
      (cb nil)
      (let [settled? (make-io-cell false)
            done! (fn [v] (when (compare-and-set! settled? false true) (cb v)))
            path (str "/relay/v1/chain-state?pubkey=" (js/encodeURIComponent (str target-pubkey))
                      "&nonce=" (js/encodeURIComponent (str (or nonce "")))
                      "&local_only=true")
            req (.request node-http
                          #js {:hostname ip
                               :port (long http-port)
                               :path path
                               :method "GET"
                               :timeout 1200}
                          (fn [res]
                            (if (not= 200 (.-statusCode res))
                              (do (.resume res) (done! nil))
                              (let [chunks #js []]
                                (.on res "data" (fn [c] (.push chunks c)))
                                (.on res "end"
                                     (fn []
                                       (try
                                         (let [txt (.toString (.concat js/Buffer chunks) "utf8")
                                               parsed (js->clj (js/JSON.parse txt))
                                               raw-snaps (get parsed "snapshots" [])]
                                           (done! (first (keep normalize-http-chain-state-snapshot raw-snaps))))
                                         (catch :default _ (done! nil)))))
                                (.on res "error" (fn [_] (done! nil)))))))]
        (.on req "timeout" (fn [] (.destroy req) (done! nil)))
        (.on req "error" (fn [_] (done! nil)))
        (.end req)))))

(defn- fetch-validator-chain-state-snapshots!
  [rt target-pubkey nonce opts cb]
  (let [vnode (:validator-node rt)
        local-snap (when (and vnode target-pubkey)
                     (try
                       (let [st @(:state-atom vnode)
                             vid (:identity vnode)]
                         (when (and (map? st) (seq st))
                           (core-mesh/build-validator-chain-state-snapshot st vid target-pubkey nonce)))
                       (catch :default _ nil)))]
    (if (:local-only? opts)
      (cb (if local-snap [local-snap] []))
      (query-peer-validators-chain-state!
       vnode target-pubkey nonce 800
       (fn [mesh-raw-snaps]
         (let [mesh-snaps (vec (keep normalize-http-chain-state-snapshot mesh-raw-snaps))
               base-snaps (cond-> []
                            local-snap (conj local-snap)
                            (seq mesh-snaps) (into mesh-snaps))
               seen-pks (set (keep #(hub-common/normalize-pubkey-hex (:validator-pubkey %)) base-snaps))
               val-nodes (get-in (:config vnode) [:cluster :nodes] {})
               infra-nodes (get-in (:config rt) [:cluster :nodes] {})
               all-nodes (merge val-nodes infra-nodes)
               rem-http-nodes (->> (for [[nid ncfg] all-nodes]
                                     (assoc ncfg :node-id nid))
                                   (filter (fn [ncfg]
                                             (let [pk (hub-common/normalize-pubkey-hex (:pubkey ncfg))]
                                               (and pk (not (contains? seen-pks pk))))))
                                   vec)]
           (if (or (>= (count seen-pks) 4) (empty? rem-http-nodes))
             (cb base-snaps)
             (let [acc-atom (make-io-cell {:rem (count rem-http-nodes) :snaps base-snaps})]
               (doseq [n rem-http-nodes]
                 (query-peer-http-local-snapshot!
                  n target-pubkey nonce
                  (fn [s]
                    (let [st' (swap! acc-atom
                                     (fn [m]
                                       (cond-> (update m :rem dec)
                                         s (update :snaps conj s))))]
                      (when (zero? (:rem st'))
                        (cb (:snaps st')))))))))))))))

;; =============================================================================
;; 10. Full Infra-Node Orchestrator (`start-infra-node!`)
;; =============================================================================

(defn- collect-published-telemetry-digests
  "Reads all replicated `telemetry/*/digest.edn` blobs from the local infra subnet instance,
   resolving cold on-disk blobs via `resolve-cid-blob!` when not resident in hot memory."
  [rt inst now-ms]
  (let [pointers (get-in inst [:data :pointers] {})
        blobs (get-in inst [:data :blobs :entries] {})]
    (reduce-kv
     (fn [acc [_ path] ptr]
       (if (and (string? path)
                (str/starts-with? path "telemetry/")
                (str/ends-with? path "/digest.edn"))
         (let [cid (:pointer/target ptr)
               hot-blob (get blobs cid)
               bs (or (:bytes hot-blob)
                      (:blob/bytes hot-blob)
                      (when (and rt cid)
                        (let [r (resolve-cid-blob! rt cid now-ms)]
                          (when (:ok? r)
                            (or (get-in r [:blob :blob/bytes])
                                (get-in r [:blob :bytes]))))))]
           (if bs
             (let [parsed (try
                            (edn/read-string (fressian/bytes->utf8 bs))
                            (catch :default _ nil))]
               (if (map? parsed) (conj acc parsed) acc))
             acc))
         acc))
     []
     pointers)))

(defn- start-infra-telemetry-publisher!
  "P-OBS-4 / D38.1 / D39.5 / D39.6 / Wave 11B: Periodically publishes signed privacy-preserving
   `telemetry/<node-id>/digest.edn`, `telemetry/index.edn`, AND rolling multi-window (`24h`/`7d`/`30d`)
   `sla/latest.edn` reports from infra nodes (`ns1..ns3`), with 10s in-memory `:max-frozen-ms` stall
   sampling and bounded 35-day `:daily-rollups`."
  [node-id rt waiters-atom]
  (start-event-loop-lag-sampler!)
  (let [started-ms (.now js/Date)
        nid (if (keyword? node-id) (name node-id) (str node-id))
        state-dir (:state-dir rt)
        pub-atom (init-cursor! runtime-metrics-atom [:subsystems :infra-telemetry-pub] {:seq 0 :sla-seq 0 :idx-seq 0 :prev-rates nil})
        ledger-atom (init-cursor! runtime-metrics-atom [:subsystems :infra-telemetry-ledger] (load-telemetry-lifecycle-ledger! state-dir nid started-ms))
        sample-stall-10s!
        (fn []
          (try
            (let [now-ms (.now js/Date)
                  inst @(:subnet-atom rt)
                  vnode (:validator-node rt)
                  vst (when-let [sa (:state-atom vnode)] @sa)
                  head-ep (long (or (:epoch vst) (:epoch inst) 0))
                  fin-ep (long (or (:last-executed-finalized-epoch vst) (:epoch inst) 0))
                  prev-active? (some? (:active-stall-started-ms @ledger-atom))
                  ledger (swap! ledger-atom obs/record-stall-sample
                                {:node-id nid
                                 :now-ms now-ms
                                 :head-epoch head-ep
                                 :finalized-epoch fin-ep
                                 :max-frozen-ms obs/default-max-frozen-ms})
                  next-active? (some? (:active-stall-started-ms ledger))]
              (when (not= prev-active? next-active?)
                (persist-telemetry-lifecycle-async! state-dir nid ledger)))
            (catch :default _ nil)))
        publish-once!
        (fn []
          (let [auth-pub (:default-sender rt)
                auth-priv (:node-privkey rt)]
            (when (and auth-pub auth-priv)
              (try
                (let [now-ms (.now js/Date)
                      inst @(:subnet-atom rt)
                      sid (or (:subnet-id inst) "bitecho.org/infra")
                      vnode (:validator-node rt)
                      vst (when-let [sa (:state-atom vnode)] @sa)
                      v-peer-conns (when-let [pc (:peer-conns vnode)] @pc)
                      conn-diag (when v-peer-conns
                                  (core-mesh/mesh-conn-diagnostics-summary v-peer-conns nil))
                      mem (.memoryUsage js/process)
                      heap-used (.-heapUsed mem)
                      heap-slope (record-heap-sample! now-ms heap-used)
                      rtm @runtime-metrics-atom
                      lag-samples (:loop-lag-samples rtm)
                      lag-p99 (obs/p99-ms lag-samples)
                      lag-max (if (seq lag-samples) (double (apply max lag-samples)) 0.0)
                      head-ep (long (or (:epoch vst) (:epoch inst) 0))
                      fin-ep (long (or (:last-executed-finalized-epoch vst) (:epoch inst) 0))
                      rt-shell (when-let [sa (:shell-atom rt)] @sa)
                      active-waiters (if waiters-atom
                                       (reduce-kv (fn [acc _ s] (+ acc (count s))) 0 @waiters-atom)
                                       0)
                      failed-now (long (or (:failed-receipts-count vst) 0))
                      verr-now (long (or (:validator-event-error-count @runtime-metrics-atom) 0))
                      http-5xx-now (long (or (:http-5xx-count rtm) 0))
                      prev-r (:prev-rates @pub-atom)
                      failed-delta (if prev-r (max 0 (- failed-now (:failed prev-r))) 0)
                      verr-delta (if prev-r (max 0 (- verr-now (:verr prev-r))) 0)
                      http-5xx-delta (if prev-r (max 0 (- http-5xx-now (:http-5xx prev-r))) 0)
                      _ (swap! pub-atom assoc :prev-rates {:failed failed-now :verr verr-now :http-5xx http-5xx-now})
                      ledger (swap! ledger-atom obs/record-stall-sample
                                    {:node-id nid
                                     :now-ms now-ms
                                     :head-epoch head-ep
                                     :finalized-epoch fin-ep
                                     :max-frozen-ms obs/default-max-frozen-ms})
                      _ (persist-telemetry-lifecycle-async! state-dir nid ledger)
                      pub (obs/prepare-telemetry-publication
                           {:node-id nid
                            :version full-node-version
                            :bundle-sha256 (running-bundle-sha256)
                            :uptime-ms (max 0 (- now-ms started-ms))
                            :restart-count (:restart-count ledger)
                            :restart-causes (:restart-causes ledger)
                            :downtime-events (obs/effective-downtime-events ledger now-ms)
                            :daily-rollups (:daily-rollups ledger)
                            :head-epoch head-ep
                            :finalized-epoch fin-ep
                            :runtime-summary {:rss-bytes (.-rss mem)
                                              :heap-used-bytes heap-used
                                              :heap-total-bytes (.-heapTotal mem)
                                              :heap-slope-bytes-per-min (Math/round heap-slope)
                                              :v8-heap-headroom-pct (sample-v8-heap-headroom-pct)
                                              :event-loop-lag-p99-ms lag-p99
                                              :event-loop-lag-max-ms lag-max
                                              :last-snapshot-encode-ms (long (or (:last-snapshot-encode-ms rtm) 0))
                                              :snapshot-encode-cpu-ms (long (or (:snapshot-encode-cpu-ms rtm) 0))
                                              :snapshot-encode-wall-ms (long (or (:snapshot-encode-wall-ms rtm) 0))
                                              :runtime "nodejs"}
                            :service-counters {:pointer-count (count (get-in inst [:data :pointers] {}))
                                               :poll-count (long (or (get-in rtm [:poll-telemetry :poll-count]) 0))
                                               :active-waiters active-waiters
                                               :http-5xx-last-60s http-5xx-delta
                                               :validator-event-errors verr-now
                                               :validator-event-errors-last-60s verr-delta
                                               :failed-receipts failed-now
                                               :failed-receipts-last-60s failed-delta}
                            :defense-counters {:conn-dropped (long (or (:conn_dropped conn-diag) (:dropped conn-diag) (:dropped rt-shell) 0))
                                               :conn-stale (long (or (:conn_stale conn-diag) (:ignored-stale conn-diag) (:ignored-stale rt-shell) 0))}})
                      existing (get-in inst [:data :pointers [(str sid) (:path pub)]])
                      prev-on-chain (long (or (:pointer/seq existing) 0))
                      next-seq (:seq (swap! pub-atom update :seq (fn [prev] (max (inc (long prev)) (inc prev-on-chain) (quot now-ms 1000)))))
                      blob (data/make-blob (:edn-bytes pub) "application/edn")
                      ptr-res (rc/sign-record-pointer
                               auth-priv
                               {:pointer/authority auth-pub
                                :pointer/subnet (str sid)
                                :pointer/path (:path pub)
                                :pointer/seq next-seq
                                :pointer/target (:blob/cid blob)
                                :pointer/proof {:proof/type :self}})]
                  (if-not (:ok? ptr-res)
                    (apply-shell-event! (:shell-atom rt)
                                        {:type :diagnose
                                         :reason :telemetry-digest-publish-rejected
                                         :error (:error ptr-res)
                                         :path (:path pub)})
                    (let [ptr (:pointer ptr-res)]
                      (submit-subnet-event! rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms})
                      (let [res (submit-subnet-event! rt {:type :publish-pointer :pointer ptr :sender auth-pub :now-ms now-ms})]
                        (when-not (:applied? res)
                          (apply-shell-event! (:shell-atom rt)
                                              {:type :diagnose
                                               :reason :telemetry-digest-publish-rejected
                                               :error (:error res)
                                               :path (:path pub)})))))
                  ;; Publish cluster-wide `sla/latest.edn` (24h/7d/30d) + `telemetry/index.edn`
                  ;; from the current infra leader (replicated 3/3 via submit-subnet-event!)
                  (let [fresh-inst @(:subnet-atom rt)
                        leader-id (get-in fresh-inst [:leader-election :leader-id])
                        publish-cluster-rollups? (or (nil? leader-id)
                                                     (= (if (keyword? leader-id) (name leader-id) (str leader-id)) nid))
                        digests (when publish-cluster-rollups?
                                  (collect-published-telemetry-digests rt fresh-inst now-ms))]
                    (when (seq digests)
                      (let [publish-cluster-artifact!
                            (fn [art-pub seq-key diag-reason]
                              (let [art-existing (get-in fresh-inst [:data :pointers [(str sid) (:path art-pub)]])
                                    prev-seq (long (or (:pointer/seq art-existing) 0))
                                    next-s (get (swap! pub-atom update seq-key
                                                       (fn [prev] (max (inc (long (or prev 0))) (inc prev-seq) (quot now-ms 1000))))
                                                seq-key)
                                    art-blob (data/make-blob (:edn-bytes art-pub) "application/edn")
                                    art-ptr-res (rc/sign-record-pointer
                                                 auth-priv
                                                 {:pointer/authority auth-pub
                                                  :pointer/subnet (str sid)
                                                  :pointer/path (:path art-pub)
                                                  :pointer/seq next-s
                                                  :pointer/target (:blob/cid art-blob)
                                                  :pointer/proof {:proof/type :self}})]
                                (if-not (:ok? art-ptr-res)
                                  (apply-shell-event! (:shell-atom rt)
                                                      {:type :diagnose
                                                       :reason diag-reason
                                                       :error (:error art-ptr-res)
                                                       :path (:path art-pub)})
                                  (let [art-ptr (:pointer art-ptr-res)]
                                    (submit-subnet-event! rt {:type :put-blob :blob art-blob :sender auth-pub :now-ms now-ms})
                                    (let [art-res (submit-subnet-event! rt {:type :publish-pointer :pointer art-ptr :sender auth-pub :now-ms now-ms})]
                                      (when-not (:applied? art-res)
                                        (apply-shell-event! (:shell-atom rt)
                                                            {:type :diagnose
                                                             :reason diag-reason
                                                             :error (:error art-res)
                                                             :path (:path art-pub)})))))))]
                        (publish-cluster-artifact!
                         (obs/prepare-sla-publication digests {:window-ms 86400000 :now-ms now-ms})
                         :sla-seq
                         :sla-report-publish-rejected)
                        (publish-cluster-artifact!
                         (obs/prepare-telemetry-index-publication digests {:now-ms now-ms :subnet (str sid)})
                         :idx-seq
                         :telemetry-index-publish-rejected)))))
                (catch :default e
                  (apply-shell-event! (:shell-atom rt)
                                      {:type :diagnose
                                       :reason :telemetry-digest-build-failed
                                       :detail (.-message e)}))))))
        t0 (js/setTimeout publish-once! 10000)
        iv-sample (js/setInterval sample-stall-10s! 10000)
        iv (js/setInterval publish-once! 60000)]
    (fn []
      (js/clearTimeout t0)
      (js/clearInterval iv-sample)
      (js/clearInterval iv)
      (persist-telemetry-shutdown-marker! state-dir nid ledger-atom))))

(defn- start-peer-heartbeat-loop!
  [config rt]
  (when (get-in config [:cluster :enabled?] false)
    (let [peers (vec (eligible-http-peers config))
          hb-ms (long (get-in config [:cluster :heartbeat-interval-ms] 5000))]
      (when (seq peers)
        (js/setInterval
         (fn []
           (let [now-ms (.now js/Date)]
             (submit-subnet-event! rt {:type :leader-tick :now-ms now-ms})
             (doseq [peer peers]
               (try
                 (let [req (.request node-http
                                     #js {:hostname (:ip peer)
                                          :port (:port peer)
                                          :path "/healthz"
                                          :method "GET"
                                          :timeout 1500
                                          :agent peer-http-agent}
                                     (fn [res]
                                       (.resume res)
                                       (when (= 200 (.-statusCode res))
                                         (let [le (get @(:subnet-atom rt) :leader-election)]
                                           (submit-subnet-event! rt {:type :leader-heartbeat
                                                                     :from (:node-id peer)
                                                                     :term (long (or (:term le) 1))
                                                                     :leader-id (or (:leader-id le) (:node-id peer))
                                                                     :now-ms (.now js/Date)
                                                                     :from-peer? true})))))]
                   (.on req "error" (fn [e]
                                      (apply-shell-event! (:shell-atom rt)
                                                          {:type :diagnose :reason :peer-heartbeat-probe-failed :peer (:node-id peer) :detail (.-message e)})))
                   (.on req "timeout" (fn [] (.destroy req)))
                   (.end req))
                 (catch :default _ nil)))))
         hb-ms)))))

(defn- full-node-pid-alive?
  [pid]
  (if (and (number? pid) (pos? pid))
    (try
      (.kill js/process (int pid) 0)
      true
      (catch :default e
        (= "EPERM" (.-code e))))
    false))

(defn- full-node-write-lock-exclusive!
  [lock-path payload-map]
  (let [consts (.-constants ^js node-fs)
        flags (bit-or (.-O_CREAT ^js consts)
                      (.-O_EXCL ^js consts)
                      (.-O_WRONLY ^js consts))
        data (pr-str payload-map)]
    (try
      (let [fd (.openSync ^js node-fs lock-path flags 0600)]
        (try
          (.writeSync ^js node-fs fd data nil "utf8")
          (.fsyncSync ^js node-fs fd)
          (finally
            (.closeSync ^js node-fs fd))))
      :created
      (catch :default e
        (if (= "EEXIST" (.-code e))
          :exists
          (throw e))))))

(defn- acquire-full-node-lock!
  "OS-atomic `serve.lock` guard for Full Node startup (BIP-022 Stage B Row 10)."
  [state-dir]
  (let [dir (or state-dir ".")
        _ (when-not (.existsSync ^js node-fs dir)
            (.mkdirSync ^js node-fs dir #js {:recursive true}))
        lock-path (.join ^js node-path dir "serve.lock")
        my-pid (long (.-pid js/process))
        my-tok (try (.toString (.randomBytes ^js node-crypto 8) "hex")
                    (catch :default _ (str (.now js/Date) "-" my-pid)))
        now-ms (.now js/Date)
        init-st (lock-core/init-lock-state {:mode :pid-file
                                            :lock-id lock-path
                                            :self-id my-pid
                                            :token my-tok
                                            :runtime "full-node"
                                            :generation 1})
        [st0 effs0] (lock-core/transition-lock init-st {:type :acquire-requested :now-ms now-ms})]
    (loop [cur-st st0
           effs effs0
           all-diags []]
      (let [diag-effs (filterv #(= :diagnose (:effect %)) effs)
            next-diags (into all-diags diag-effs)
            action-eff (first (remove #(= :diagnose (:effect %)) effs))]
        (case (:effect action-eff)
          :fs-create-exclusive
          (if (= :created (full-node-write-lock-exclusive! lock-path (:payload action-eff)))
            (let [[st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-ok
                                                                 :generation (:generation action-eff)
                                                                 :now-ms now-ms})]
              (recur st' effs' next-diags))
            (let [holder (when (.existsSync ^js node-fs lock-path)
                           (try (edn/read-string (.readFileSync ^js node-fs lock-path "utf8"))
                                (catch :default _ nil)))
                  h-pid (when (map? holder) (:pid holder))
                  alive? (boolean (and h-pid (not= h-pid my-pid) (full-node-pid-alive? h-pid)))
                  [st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-exists
                                                                 :generation (:generation action-eff)
                                                                 :existing-holder (when (map? holder) holder)
                                                                 :holder-alive? alive?
                                                                 :now-ms now-ms})]
              (recur st' effs' next-diags)))

          :fs-reclaim-stale
          (do
            (when (.existsSync ^js node-fs lock-path)
              (try (.unlinkSync ^js node-fs lock-path) (catch :default _ nil)))
            (if (= :created (full-node-write-lock-exclusive! lock-path (:payload action-eff)))
              (let [[st' effs'] (lock-core/transition-lock cur-st {:type :stale-reclaim-ok
                                                                   :generation (:generation action-eff)
                                                                   :stale-pid (:expected-stale-pid action-eff)
                                                                   :now-ms now-ms})]
                (recur st' effs' next-diags))
              (let [[st' effs'] (lock-core/transition-lock cur-st {:type :stale-reclaim-race
                                                                   :generation (:generation action-eff)
                                                                   :now-ms now-ms})]
                (recur st' effs' next-diags))))

          :activate-leader
          {:ok? true
           :locked-pid my-pid
           :token my-tok
           :lock-file lock-path
           :reclaimed-stale-lock? (boolean (:reclaimed-stale-lock? cur-st))
           :stale-pid (:stale-pid cur-st)
           :lock-state cur-st
           :effects next-diags}

          :reject-duplicate
          {:ok? false
           :error "duplicate-instance"
           :canonical-error (:error action-eff)
           :locked-pid (:holder-pid cur-st)
           :attempted-pid my-pid
           :lock-state cur-st
           :effects next-diags}

          {:ok? false
           :error "lock-acquisition-failed"
           :lock-state cur-st
           :effects next-diags})))))

(defn- release-full-node-lock!
  [state-dir expected-pid expected-token]
  (when state-dir
    (let [lock-path (.join ^js node-path state-dir "serve.lock")]
      (when (.existsSync ^js node-fs lock-path)
        (let [info (try (edn/read-string (.readFileSync ^js node-fs lock-path "utf8"))
                        (catch :default _ nil))
              owner-pid (when (map? info) (:pid info))
              owner-tok (when (map? info) (:token info))]
          (when (and (or (nil? expected-pid) (nil? owner-pid) (= (long expected-pid) (long owner-pid)))
                     (or (nil? expected-token) (nil? owner-tok) (= (str expected-token) (str owner-tok))))
            (try (.unlinkSync ^js node-fs lock-path) (catch :default _ false))))))))

(defn apply-startup-cold-root-recovery!
  "BIP-024 §2.5 (F4): Loads a Cold-Root Emergency Recovery bundle by `--cold-root-recovery-cid`
   from `<state-dir>/blobs/<cid>` or `<state-dir>/recovery/<cid>.fressian`, verifies SHA-256 == CID
   and Root Association signatures, and applies it to `state-atom`."
  [state-atom state-dir recovery-cid cfg]
  (when (and recovery-cid (not (str/blank? (str recovery-cid))))
    (let [norm-cid (str/lower-case (str/trim (str recovery-cid)))
          sdir (str (or state-dir "data"))
          candidates [(.join node-path sdir "blobs" norm-cid)
                      (.join node-path sdir "recovery" (str norm-cid ".fressian"))
                      (.join node-path sdir "recovery" norm-cid)]
          found (first (filter #(.existsSync node-fs %) candidates))
          raw-bytes (when found (js/Uint8Array. (.readFileSync node-fs found)))
          ctx {:root-owner-multisig (or (:root-owner-multisig cfg)
                                        (:root-owner-multisig @state-atom))
               :network-uri (or (:network-uri cfg) (:network-uri @state-atom))
               :network-genesis-cid (or (:network-genesis-cid cfg) (:network-genesis-cid @state-atom))
               :advisory-twin-pubkeys (:advisory-twin-pubkeys @state-atom)}]
      (state-root/swap-transition!
       state-atom
       (fn [st]
         (let [r (circle/verify-and-apply-cold-root-recovery-by-cid st norm-cid raw-bytes ctx)]
           [(if (:ok? r)
              (:state r)
              (update-in st [:diagnostics (or (:error r) :cold-root-recovery-rejected)] (fnil inc 0)))
            r]))))))

(defn- resolve-full-node-boot-trusted-root
  [cfg]
  (let [explicit-path (or (:trusted-root-manifest-path cfg)
                          (aget (.-env js/process) "BITECHO_TRUSTED_ROOT_MANIFEST"))
        bundle-cand (try (.-filename js/module) (catch :default _ nil))
        lkg-cand (or (:lkg-path cfg)
                     (when bundle-cand (str bundle-cand ".lkg"))
                     (when-let [sd (:state-dir cfg)] (.join ^js node-path sd "bitecho-full-node.cjs.lkg")))
        has-lkg? (boolean (and lkg-cand (.existsSync node-fs lkg-cand)))
        parse-edn-file (fn [p]
                         (try
                           (let [m (edn/read-string (.readFileSync node-fs p "utf8"))]
                             (when (map? m) m))
                           (catch :default _ nil)))]
    (cond
      (contains? cfg :trusted-root-manifest)
      {:source :config :manifest (:trusted-root-manifest cfg) :has-lkg? has-lkg?}

      (and (string? explicit-path) (not (str/blank? explicit-path)))
      {:source :override
       :manifest (when (.existsSync node-fs explicit-path) (parse-edn-file explicit-path))
       :has-lkg? has-lkg?}

      (.existsSync node-fs "resources/trusted-root-anchors.edn")
      {:source :disk :manifest (parse-edn-file "resources/trusted-root-anchors.edn") :has-lkg? has-lkg?}

      :else
      (let [ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
        {:source :bundled :manifest (when (:ok? ext) (:manifest ext)) :has-lkg? has-lkg?}))))

(defn verify-full-node-boot-trusted-root!
  "Verifies `:trusted-root-anchors` at Node.js full/infra-node boot (`W2.1`), failing closed with
   counted `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and `.lkg` retention."
  ([] (verify-full-node-boot-trusted-root! {}))
  ([cfg]
   (let [{:keys [source manifest has-lkg?]} (resolve-full-node-boot-trusted-root cfg)
         exp-dig (or (:expected-trust-root-digest cfg)
                     (:expected-digest cfg)
                     (let [ev (aget (.-env js/process) "BITECHO_TRUSTED_ROOT_EXPECTED_DIGEST")]
                       (when (and (string? ev) (not (str/blank? ev))) ev)))
         allow-ovr? (boolean (or (:allow-unpinned-override? cfg)
                                 (= "1" (aget (.-env js/process) "BITECHO_ALLOW_UNPINNED_TRUSTED_ROOT_OVERRIDE"))))
         res (state-root/verify-boot-trusted-root
              manifest
              (cond-> {:source source
                       :has-lkg? has-lkg?
                       :allow-unpinned-override? allow-ovr?}
                exp-dig (assoc :expected-digest exp-dig)
                (:commercial-operators cfg) (assoc :commercial-operators (:commercial-operators cfg))))]
     (when (:unpinned-override? res)
       (.write (.-stderr js/process)
               (str "{\"event\":\"boot-diagnose\",\"reason\":\"trusted-root-unpinned-override-active\",\"source\":\""
                    (name source) "\",\"digest\":\"" (:digest res) "\"}\n")))
     res)))

(defn load-service-gateway-wal-lines!
  "BIP-057 Phase 3 (`L1`, Node.js): Reads persisted EDN lines from
   `<state-dir>/rpc-receipts.wal.edn`, returning `[]` when absent."
  [state-dir]
  (if (and (string? state-dir) (not (str/blank? state-dir)))
    (let [wfile (.join ^js node-path state-dir "rpc-receipts.wal.edn")]
      (if (.existsSync ^js node-fs wfile)
        (vec (str/split-lines (.readFileSync ^js node-fs wfile "utf8")))
        []))
    []))

(defn append-service-gateway-wal-effects!
  "BIP-057 Phase 3 (`L1`, Node.js): Appends every `:wal-append-fsync` effect in `effects`
   to `0600` `<state-dir>/rpc-receipts.wal.edn` and calls `fsyncSync` before returning.
   Fails closed loudly if `state-dir` is blank (Axiom M1)."
  [state-dir effects]
  (let [wal-recs (keep #(when (= :wal-append-fsync (:effect %)) (:record %)) effects)]
    (when (seq wal-recs)
      (when-not (and (string? state-dir) (not (str/blank? state-dir)))
        (throw (ex-info "Cannot persist service-gateway WAL: blank or missing state-dir"
                        {:error :service-gateway-wal-invalid-state-dir :state-dir state-dir})))
      (when-not (.existsSync ^js node-fs state-dir)
        (.mkdirSync ^js node-fs state-dir #js {:recursive true}))
      (let [wfile (.join ^js node-path state-dir "rpc-receipts.wal.edn")
            payload (apply str (map #(str (pr-str %) "\n") wal-recs))
            fd (.openSync ^js node-fs wfile "a" 0600)]
        (try
          (.writeSync ^js node-fs fd payload nil "utf8")
          (.fsyncSync ^js node-fs fd)
          (finally
            (.closeSync ^js node-fs fd)))
        (try (.chmodSync ^js node-fs wfile 0600) (catch :default _ nil))))))

(defn maybe-init-native-datalog-service-gateway!
  "BIP-057 Phase 3 (`L1`–`L3`, Node.js): Opt-in native `:datalog-query` service gateway
   initializer. Strictly **default-OFF**: returns `nil` (zero atoms, zero disk I/O) unless
   `:enable-datalog-service-gateway?` is explicitly `true`. Fails closed on blank `:state-dir`
   or missing provider signing key (`Axiom M1`/`L2`)."
  [cfg ident]
  (let [pol (service-gw/resolve-native-datalog-gateway-policy cfg)]
    (when (:enabled? pol)
      (let [raw-sd (if (contains? cfg :state-dir) (:state-dir cfg) ".bitecho-node-infra")
            _ (when-not (and (string? raw-sd) (not (str/blank? raw-sd)))
                (throw (ex-info "Cannot enable service gateway: blank or invalid :state-dir"
                                {:error :service-gateway-invalid-state-dir :state-dir raw-sd})))
            prov-pk (or (:pubkey-hex ident) (:pubkey ident))
            prov-sk (or (:privkey-bytes ident) (:privkey ident))
            _ (when-not (and (string? prov-pk) (not (str/blank? prov-pk)) (some? prov-sk))
                (throw (ex-info "Cannot enable service gateway: missing provider signing key"
                                {:error :service-gateway-missing-provider-key})))
            wal-lines (load-service-gateway-wal-lines! raw-sd)
            gw-st (service-gw/init-native-datalog-gateway-state
                   {:provider-principal prov-pk
                    :signing-configured? true
                    :price-ech (:price-ech pol)
                    :settlement-mode (:settlement-mode pol)
                    :advertise? (:advertise? pol)
                    :wal-lines wal-lines
                    :now-ms (.now js/Date)})
            gw-atom (init-cursor! runtime-metrics-atom [:subsystems :service-gateway] gw-st)
            gw-sign-fn (fn [msg-bytes] (crypto/sign prov-sk msg-bytes))
            wal-fn (fn [effects]
                     (append-service-gateway-wal-effects! raw-sd effects))]
        {:service-gateway-atom gw-atom
         :service-gateway-sign-fn gw-sign-fn
         :service-gateway-wal-fn wal-fn
         :boot-diagnostics (:boot-diagnostics gw-st)
         :policy pol}))))

(defn start-infra-node!
  "Starts the complete Node.js infra-node stack (`runtime`, `dns`, `http`, `https`+`CONNECT`, `smtp`, `diag`, `heartbeat`).
   Enforces OS-atomic `serve.lock` single-instance guard (BIP-022 Stage B Row 10)."
  [config]
  (let [state-dir (or (:state-dir config) ".bitecho-node-infra")
        _ (when-not (.existsSync node-fs state-dir)
            (.mkdirSync node-fs state-dir #js {:recursive true}))
        tr-boot (verify-full-node-boot-trusted-root! (assoc config :state-dir state-dir))
        lock-res (when (:ok? tr-boot)
                   (if (:skip-single-instance-lock? config)
                     {:ok? true
                      :locked-pid (.-pid js/process)
                      :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file
                                                                     :lock-id (.join ^js node-path state-dir "serve.lock")
                                                                     :self-id (.-pid js/process)
                                                                     :runtime "full-node"})
                                         :role :single
                                         :holder-pid (.-pid js/process))}
                     (acquire-full-node-lock! state-dir)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
        (swap! runtime-metrics-atom update-in [:diagnostics err-k] (fnil inc 0))
        (log-diagnostic! {:effect :diagnose
                          :reason err-k
                          :lkg_recovery_action (:lkg-recovery-action tr-boot)
                          :lkg_available (:lkg-available? tr-boot)})
        (if (:embedded? config)
          {:ok? false :error err-k}
          (.exit js/process 1)))

      (not (:ok? lock-res))
      (do
        (println (js/JSON.stringify
                  (clj->js (merge (errors/canonical-error->wire
                                   (or (:canonical-error lock-res)
                                       (errors/canonical-error :duplicate-instance
                                                               {:locked-pid (:locked-pid lock-res)
                                                                :attempted-pid (:attempted-pid lock-res)
                                                                :lock-file (.join ^js node-path state-dir "serve.lock")})))
                                  {"event" "duplicate-serve-rejected"
                                   "locked_pid" (:locked-pid lock-res)
                                   "diagnose" "duplicate-serve-instance-rejected"}))))
        (.exit js/process 1))

      :else
      (let [my-lock-pid (:locked-pid lock-res)
            my-lock-token (:token lock-res)
            lock-state (:lock-state lock-res)
            node-id (let [nid (or (:node/id config) (:node-id config) :ns3)]
                      (if (keyword? nid) nid (keyword (str nid))))
            infra-root-atom (atom {})
            rt-shell-atom (init-cursor! infra-root-atom :rt-shell (core-infra/init-shell-state :subnet-runtime))
            _ (apply-shell-event! rt-shell-atom {:type :start})
            rt-gen (:generation @rt-shell-atom)
            ident (load-or-create-node-identity! state-dir node-id rt-shell-atom)
            pk (:pubkey-hex ident)
            sk (:privkey-bytes ident)
            snap (load-pointers-snapshot state-dir rt-shell-atom)
            seed-pol (or (:seed-genesis-policy config)
                         (when-let [p (:seed-genesis-policy-path config)]
                           (when (.existsSync node-fs p)
                             (edn/read-string (.readFileSync node-fs p "utf8")))))
            gw-ctx (when-not (:service-gateway-atom config)
                     (maybe-init-native-datalog-service-gateway!
                      (assoc config :state-dir state-dir) ident))
            eff-config (cond-> config
                         seed-pol (assoc :seed-genesis-policy seed-pol))
            {:keys [instance policy-boot]} (core-infra/hydrate-infra-subnet-instance eff-config node-id pk snap)
            _ (when-let [d (:diagnose policy-boot)]
                (apply-shell-event! rt-shell-atom d))
            _ (when-not (:ok? policy-boot)
                (apply-shell-event! rt-shell-atom {:type :failed :generation rt-gen :error (:error policy-boot)})
                (throw (ex-info (str "Fail-closed policy boot rejected: " (:error policy-boot))
                                {:error (:error policy-boot) :diagnose (:diagnose policy-boot)})))
            inst0 instance
            tls-secret (resolve-tls-secret config)
            tls-ctx-atom (init-cursor! infra-root-atom :tls-ctx nil)
            tls-pem-atom (init-cursor! infra-root-atom :tls-pem nil)
            raw-val-cfg (or (:validator config) (when (:enable-validator? config) {}))
            has-embedded-val? (and (map? raw-val-cfg)
                                   (or (seq (:cluster raw-val-cfg))
                                       (seq (:genesis-ledger raw-val-cfg))
                                       (seq (:validators raw-val-cfg))
                                       (:enable-validator? config)))
            rt-atom (init-cursor! infra-root-atom :rt nil)
            state-root-atom
            (init-cursor!
             infra-root-atom
             :state-root
             (reduce (fn [r spec]
                       (first (state-root/register-resource-registry r spec)))
                     (state-root/register-persistence-sanitizer
                      (state-root/init-state-root {:node-id node-id :runtime :full-node})
                      core-mesh/strip-unserializable-state)
                     (core-infra/build-infra-state-root-specs
                      {:max-waiters state-root/default-max-waiters
                       :max-agent-conns state-root/default-max-agent-conns
                       :max-chunk-handlers state-root/default-max-chunk-handlers
                       :max-smtp-line-bytes state-root/default-max-smtp-line-bytes}
                      {:http-waiters (fn [wake-fn] (when (fn? wake-fn) (try (wake-fn) (catch :default _ nil))))
                       :http-passthrough (fn [destroy-fn] (when (fn? destroy-fn) (try (destroy-fn) (catch :default _ nil))))
                       :mesh-agent-conns (fn [conn] (when-let [n (:node conn)] (try (api/close! n) (catch :default _ nil))))
                       :mesh-peer-ice-pwds (fn [x]
                                             (when-let [pwds-atom (get-in @rt-atom [:validator-node :peer-ice-pwds])]
                                               (when-let [u (if (map? x) (:ufrag x) x)]
                                                 (swap! pwds-atom
                                                        (fn [m]
                                                          (let [m' (dissoc (or m {}) u [:owner u])]
                                                            (assoc m' :order (vec (remove #{u} (or (:order m') []))))))))))
                       :mesh-chunk-handlers (fn [h] (when-let [t (:timer h)] (try (js/clearTimeout t) (catch :default _ nil))))
                       :smtp-line-buffer (fn [^js s] (when s (try (.destroy s) (catch :default _ nil))))
                       :persistence-writers (fn [tmp-path] (when tmp-path (try (.unlinkSync node-fs tmp-path) (catch :default _ nil))))})))
            rt (cond-> {:config eff-config
                        :node-id node-id
                        :state-dir state-dir
                        :lock-state lock-state
                        :state-root-atom state-root-atom
                        :shell-atom rt-shell-atom
                        :subnet-atom (init-cursor! infra-root-atom :subnet inst0)
                        :staged-unhashed-bytes-atom (init-cursor! infra-root-atom :staged-unhashed-bytes 0)
                        :compressed-cache-atom (init-cursor! infra-root-atom :compressed-cache (core-infra/new-compression-cache))
                        :app-release-atom (init-cursor! infra-root-atom :app-release (app-release/init-release-state
                                                                                      {:genesis-anchor-cid (or (:genesis-anchor-cid config)
                                                                                                               (get-in inst0 [:policy :subnet/genesis-policy-cid]))
                                                                                       :trusted-signers (or (:release-signers config)
                                                                                                            (get-in inst0 [:policy :subnet/gate :gate/trust-anchors]))
                                                                                       :threshold (or (:release-threshold config) 2)
                                                                                       :require-pqc-identity? (boolean (:require-pqc-identity? config))
                                                                                       :max-bytes (:app-release-max-bytes config)}))
                        :epoch-atom (init-cursor! infra-root-atom :epoch 1)
                        :peer-identity ident
                        :default-sender pk
                        :node-privkey sk
                        :key-provider (:key-provider ident)
                        :keystore-security-tier (:keystore-security-tier ident)
                        :principal-id (:principal-id ident)
                        :sig-alg (:sig-alg ident)
                        :mldsa65-ready? (boolean (:mldsa65-keypair ident))
                        :tls-secret tls-secret
                        :tls-ctx-atom tls-ctx-atom
                        :tls-pem-atom tls-pem-atom}
                 (:service-gateway-atom gw-ctx) (assoc :service-gateway-atom (:service-gateway-atom gw-ctx)
                                                       :service-gateway-wal-fn (:service-gateway-wal-fn gw-ctx)))
            _ (reset! rt-atom rt)
            ;; BIP-024 §2.5 (F4): Consume --cold-root-recovery-cid on Node infra-node startup
            _ (when-let [rec-cid (:cold-root-recovery-cid config)]
                (let [r (apply-startup-cold-root-recovery! (:subnet-atom rt) state-dir rec-cid config)]
                  (when-not (:ok? r)
                    (apply-shell-event! rt-shell-atom {:type :diagnose :reason (or (:error r) :cold-root-recovery-rejected)})
                    (js/console.error (str "FATAL: --cold-root-recovery-cid failed verification: " (name (or (:error r) :cold-root-recovery-rejected))))
                    (.exit js/process 1))))
            _ (when-let [{:keys [cert-pem key-pem]} (load-tls-cert-key-from-disk-or-subnet! rt)]
                (try
                  (reset! tls-ctx-atom (.createSecureContext node-tls #js {:cert cert-pem :key key-pem}))
                  (reset! tls-pem-atom {:cert-pem cert-pem :key-pem key-pem})
                  (catch :default e
                    (apply-shell-event! rt-shell-atom {:type :diagnose :reason :tls-init-failed :detail (.-message e)}))))
            _ (apply-shell-event! rt-shell-atom {:type :started :generation rt-gen :resources {:state-dir state-dir}})
            relay-opts (let [base (or (get-in config [:http :relay]) {})
                             merged-pols (merge-with merge (:subnet-policies config) (:subnet-policies base))]
                         (when (seq merged-pols)
                           (swap! runtime-metrics-atom assoc :active-subnet-policies merged-pols))
                         (cond-> base
                           (seq merged-pols) (assoc :subnet-policies merged-pols)))
            relay-atom (init-cursor! infra-root-atom :relay (relay/init-relay-state relay-opts))
            _ (swap! rt-atom assoc :relay-atom relay-atom)
            waiters-atom (init-cursor! infra-root-atom :waiters {})
            faucet-atom (init-cursor! infra-root-atom :faucet (faucet/init-faucet-state (or (:faucet config) {})))
            limiter-atom (init-cursor! infra-root-atom :http-limiter (dns-proto/init-limiter {:capacity 100.0
                                                                                              :refill-per-sec 20.0
                                                                                              :monthly-egress-limit-bytes (get-in config [:http :monthly-egress-limit-bytes] 900000000)}))
            http-shell-atom (init-cursor! infra-root-atom :http-shell (core-infra/init-shell-state :http-shell))
            _ (apply-shell-event! http-shell-atom {:type :start})
            http-gen (:generation @http-shell-atom)
            handles-atom (init-cursor! infra-root-atom :handles {:dns nil :smtp nil :stun nil})
            ready-atom (init-cursor! infra-root-atom :ready {:ports {:http-port 0 :https-port 0 :dns-udp-port 0 :smtp-port 0 :stun-udp-port 0 :diag-port 0}
                                                             :pending 0})
            stop-fns (init-cursor! infra-root-atom :stop-fns [])
            maybe-emit-ready! (fn []
                                (let [st (swap! ready-atom update :pending dec)]
                                  (when (zero? (:pending st))
                                    (let [ps (:ports st)]
                                      (println (js/JSON.stringify
                                                (clj->js {:event "infra-node-ready"
                                                          :ok true
                                                          :runtime "nodejs"
                                                          :version full-node-version
                                                          :node_id (name node-id)
                                                          :http_port (:http-port ps)
                                                          :https_port (:https-port ps)
                                                          :dns_udp_port (:dns-udp-port ps)
                                                          :smtp_port (:smtp-port ps)
                                                          :stun_udp_port (:stun-udp-port ps)
                                                          :diag_port (:diag-port ps)
                                                          :tls_loaded (some? @tls-ctx-atom)})))))))
            http-enabled? (get-in config [:http :enabled?] true)
            https-enabled? (and http-enabled? (some? @tls-ctx-atom))
            dns-enabled? (get-in config [:dns :enabled?] false)
            smtp-enabled? (get-in config [:smtp :enabled?] false)
            stun-enabled? (if (contains? config :stun)
                            (get-in config [:stun :enabled?] true)
                            (boolean (:stun-port config)))
            diag-enabled? (boolean (get-in config [:validator :http :enabled?] false))
            bind-ip (get-in config [:http :bind-ip] "0.0.0.0")
            http-port (long (get-in config [:http :http-port] 80))
            https-port (long (get-in config [:http :https-port] 443))
            total-listeners (+ (if http-enabled? 1 0)
                               (if https-enabled? 1 0)
                               (if dns-enabled? 1 0)
                               (if smtp-enabled? 1 0)
                               (if stun-enabled? 1 0)
                               (if diag-enabled? 1 0))]
        (swap! ready-atom assoc :pending (max 1 total-listeners))
        (swap! rt-atom assoc :statusz-fn
               (fn []
                 (build-statusz-payload
                  @rt-atom limiter-atom http-shell-atom
                  (get-in @handles-atom [:dns :shell-atom])
                  (get-in @handles-atom [:smtp :shell-atom]))))
    ;; Co-located Validator Mesh Engine (when :validator is configured) + bi-directional Relay<->Validator bridge
        (when has-embedded-val?
          (let [val-cfg (cond-> (assoc raw-val-cfg
                                       :node/id (or (:node/id raw-val-cfg) (:node-id raw-val-cfg) node-id)
                                       :node-id (or (:node-id raw-val-cfg) (:node/id raw-val-cfg) node-id)
                                       :state-dir (or (:state-dir raw-val-cfg) state-dir)
                                       :http (merge {:enabled? diag-enabled? :host "127.0.0.1" :port 8080}
                                                    (:http raw-val-cfg)))
                          (and (:require-pqc-validator-qc? config) (not (contains? raw-val-cfg :require-pqc-validator-qc?)))
                          (assoc :require-pqc-validator-qc? true)
                          (and (:require-pqc-identity? config) (not (contains? raw-val-cfg :require-pqc-identity?)))
                          (assoc :require-pqc-identity? true)
                          (and (seq (:validator-keys config)) (not (seq (:validator-keys raw-val-cfg))))
                          (assoc :validator-keys (:validator-keys config)))
                vnode (start-validator-mesh-node!
                       val-cfg
                       {:identity ident
                        :embedded? true
                        :rt-atom rt-atom
                        :relay-atom relay-atom
                        :on-ready (fn [{:keys [http-port]}]
                                    (when diag-enabled?
                                      (swap! ready-atom assoc-in [:ports :diag-port] (or http-port 0))
                                      (maybe-emit-ready!)))})
                on-bridge-msg (fn [payload]
                                (try
                                  (let [now-ms (.now js/Date)
                                        cur-rt @rt-atom]
                                    (maybe-ingest-artifact-envelope! cur-rt payload now-ms)
                                    (let [res (reduce-relay-atom! relay-atom
                                                                  {:type :relay-submit
                                                                   :envelope payload
                                                                   :from-validator? true
                                                                   :now-ms now-ms})]
                                      (when (:ok? res)
                                        (let [recip (or (get-in res [:response "recipient"])
                                                        (get-in res [:response "pubkey"]))
                                              broadcast? (boolean (get-in res [:response "broadcast"]))]
                                          (when (relay/should-replicate-to-peers? res {:replicated? false :from-validator? true})
                                            (try
                                              (let [payload-bytes (if (fressian/bytes? payload) payload (core-mesh/encode-agent-envelope-wire payload))
                                                    wire-hex (basalt/bytes->hex payload-bytes)
                                                    body-buf (.from js/Buffer (js/JSON.stringify #js {:envelope_hex wire-hex}) "utf8")]
                                                (replicate-relay-to-peers! cur-rt "/relay/v1/send" body-buf))
                                              (catch :default _ nil)))
                                          (when (or recip broadcast?)
                                            (wake-relay-waiters! waiters-atom recip broadcast?))))))
                                  (catch :default _ nil)))
                bridge-key (keyword (str "colocated-bridge-" (name node-id)))]
            (when-let [acs (:agent-conns vnode)]
              (swap! acs assoc bridge-key {:channel-id 0
                                           :phase :open
                                           :ok? true
                                           :on-message on-bridge-msg
                                           :node nil
                                           :generation 1
                                           :sent-msg-ids #{}
                                           :sent-msg-order []}))
            (swap! rt-atom assoc :validator-node vnode)
            (swap! stop-fns conj (:stop! vnode))))
        (let [rt @rt-atom]
      ;; Heartbeat loop
          (when-let [hb-timer (start-peer-heartbeat-loop! config rt)]
            (swap! stop-fns conj #(js/clearInterval hb-timer)))

      ;; BIP-038 Gap 1 (M1): standalone faucet startup + 15s periodic upstream epoch sync
          (when-let [faucet-ep-timer (start-standalone-faucet-epoch-loop! config rt)]
            (swap! stop-fns conj #(js/clearInterval faucet-ep-timer)))

      ;; P-OBS-4 / D38.1 / D39.5: 60s signed observability digest & rolling SLA publisher
          (when-not (false? (:publish-telemetry? config))
            (swap! stop-fns conj (start-infra-telemetry-publisher! node-id rt waiters-atom)))

      ;; BIP-018-SOAK-F1 / BIP-027 S4: 30s throttled off-heap ArrayBuffer GC + OS telemetry monitor
          (swap! stop-fns conj (start-offheap-gc-monitor! (:shell-atom rt) (:state-dir rt)))

      ;; P-UPD-1 / D40.1: Optional pointer-driven self-update loop for infra nodes
          (when (:auto-update-pointer config)
            (when-let [stop-upd (start-full-node-auto-updater!
                                 node-id config
                                 #(doseq [f @stop-fns] (try (f) (catch :default _ nil)))
                                 {:rt rt})]
              (swap! stop-fns conj stop-upd)))

      ;; 1. DNS (:53)
          (when dns-enabled?
            (start-dns-server! config rt
                               (fn [h]
                                 (swap! handles-atom assoc :dns h)
                                 (swap! ready-atom assoc-in [:ports :dns-udp-port] (:udp-port h))
                                 (swap! stop-fns conj (:stop-fn h))
                                 (maybe-emit-ready!))))

      ;; 2. SMTP (:25)
          (when smtp-enabled?
            (start-smtp-server! config rt
                                (fn [h]
                                  (swap! handles-atom assoc :smtp h)
                                  (swap! ready-atom assoc-in [:ports :smtp-port] (:port h))
                                  (swap! stop-fns conj (:stop-fn h))
                                  (maybe-emit-ready!))))

      ;; 2b. STUN (:3478 UDP RFC 5389 Binding Responder — P2P scope #3)
          (when stun-enabled?
            (start-stun-server! config rt
                                (fn [h]
                                  (swap! handles-atom assoc :stun h)
                                  (swap! ready-atom assoc-in [:ports :stun-udp-port] (:udp-port h))
                                  (swap! stop-fns conj (:stop-fn h))
                                  (maybe-emit-ready!))))

      ;; 3. HTTPS (:443) internal TLS server + Port 443 Passthrough Multiplexer
          (when https-enabled?
            (let [^js https-srv (.createServer
                                 node-https
                                 #js {:SNICallback (fn [_servername cb] (cb nil @tls-ctx-atom))
                                      :cert (:cert-pem @tls-pem-atom)
                                      :key (:key-pem @tls-pem-atom)
                                      :requestCert true
                                      :rejectUnauthorized false}
                                 (fn [req res]
                                   (handle-web-or-api-request!
                                    req res
                                    {:config config :rt rt :relay-atom relay-atom :waiters-atom waiters-atom
                                     :faucet-atom faucet-atom
                                     :limiter-atom limiter-atom :http-shell-atom http-shell-atom
                                     :dns-shell-atom (get-in @handles-atom [:dns :shell-atom])
                                     :smtp-shell-atom (get-in @handles-atom [:smtp :shell-atom])
                                     :https? true :bound-https-port (get-in @ready-atom [:ports :https-port])})))]
              (apply-server-hardening! https-srv :https (get config :http))
              (.listen https-srv 0 "127.0.0.1"
                       (fn []
                         (let [internal-port (.-port (.address https-srv))
                               front-srv (.createServer
                                          node-net
                                          #js {:allowHalfOpen true}
                                          (fn [^js sock]
                                            (let [zs (bip041/normalize-zone-sni-config config)]
                                              (handle-passthrough-socket!
                                               sock
                                               {:domain (:zone zs)
                                                :sni-domain (:sni-domain zs)
                                                :sni-routes (:sni-routes zs)
                                                :internal-https-port internal-port
                                                :ingress-target (get-in config [:http :ingress-target])
                                                :connect-targets (get-in config [:http :connect-targets])
                                                :connect-routes (get-in config [:http :connect-routes])
                                                :peek-timeout-ms (get-in config [:http :peek-timeout-ms] 2000)
                                                :shell-atom http-shell-atom}))))]
                           (apply-server-hardening! front-srv :tcp-passthrough (get config :http))
                           (.listen front-srv https-port bind-ip
                                    (fn []
                                      (let [bp (.-port (.address front-srv))]
                                        (swap! ready-atom assoc-in [:ports :https-port] bp)
                                        (swap! stop-fns conj #(do (.close front-srv) (.close https-srv)))
                                        (maybe-emit-ready!)))))))))

      ;; 4. HTTP (:80)
          (when http-enabled?
            (let [http-srv (.createServer
                            node-http
                            (fn [req res]
                              (handle-web-or-api-request!
                               req res
                               {:config config :rt rt :relay-atom relay-atom :waiters-atom waiters-atom
                                :faucet-atom faucet-atom
                                :limiter-atom limiter-atom :http-shell-atom http-shell-atom
                                :dns-shell-atom (get-in @handles-atom [:dns :shell-atom])
                                :smtp-shell-atom (get-in @handles-atom [:smtp :shell-atom])
                                :https? false :bound-https-port (get-in @ready-atom [:ports :https-port])})))]
              (apply-server-hardening! http-srv :http (get config :http))
              (.listen http-srv http-port bind-ip
                       (fn []
                         (let [bp (.-port (.address http-srv))]
                           (swap! ready-atom assoc-in [:ports :http-port] bp)
                           (apply-shell-event! http-shell-atom {:type :started :generation http-gen :resources {:http http-srv}})
                           (swap! stop-fns conj #(.close http-srv))
                           (maybe-emit-ready!))))))

      ;; 5. Localhost Diagnostics HTTP (`127.0.0.1:8080`) when no embedded validator is present
          (when (and diag-enabled? (not has-embedded-val?))
            (let [d-host (get-in config [:validator :http :host] "127.0.0.1")
                  d-port (long (get-in config [:validator :http :port] 8080))
                  d-srv (.createServer
                         node-http
                         (fn [req res]
                           (let [u (or (.-url req) "/")]
                             (cond
                               (str/starts-with? u "/healthz")
                               (send-json! res 200 {:ok true :runtime "nodejs" :version full-node-version :node_id (name node-id)})

                               (str/starts-with? u "/statusz")
                               (send-json! res 200 (build-statusz-payload rt limiter-atom http-shell-atom
                                                                          (get-in @handles-atom [:dns :shell-atom])
                                                                          (get-in @handles-atom [:smtp :shell-atom])))

                               :else
                               (send-json! res 404 {:ok false :error "not-found" :path u})))))]
              (apply-server-hardening! d-srv :diag-http (get-in config [:validator :http]))
              (.listen d-srv d-port d-host
                       (fn []
                         (swap! ready-atom assoc-in [:ports :diag-port] (.-port (.address d-srv)))
                         (swap! stop-fns conj #(.close d-srv))
                         (maybe-emit-ready!)))))

          (when (zero? total-listeners)
            (maybe-emit-ready!))

      ;; Graceful shutdown on SIGTERM / SIGINT / exit with BIP-025 §4.4 5s hard exit watchdog (V4)
          (let [watchdog-ms (let [raw (aget (.-env js/process) "BITECHO_SHUTDOWN_WATCHDOG_MS")
                                  parsed (if raw (js/parseInt raw 10) 0)]
                              (if (and (not (js/isNaN parsed)) (> (long parsed) 0))
                                (long parsed)
                                5000))
                hang-ms (let [raw (aget (.-env js/process) "BITECHO_TEST_HANG_SHUTDOWN_MS")
                              parsed (if raw (js/parseInt raw 10) 0)]
                          (if (and (not (js/isNaN parsed)) (> (long parsed) 0))
                            (long parsed)
                            0))
                shutting-down? (make-io-cell false)
                shutdown! (fn []
                            (when (compare-and-set! shutting-down? false true)
                              (swap! runtime-metrics-atom
                                     status-core/transition-full-node-runtime-metrics
                                     {:type :mark-shutting-down})
                              (let [wd (js/setTimeout
                                        (fn []
                                          (try
                                            (.write (.-stderr js/process)
                                                    (str (.stringify js/JSON
                                                                     #js {:event "diagnose"
                                                                          :reason "shutdown-watchdog-forced-exit"
                                                                          :timeout_ms watchdog-ms})
                                                         "\n"))
                                            (catch :default _ nil))
                                          (.exit js/process 124))
                                        watchdog-ms)
                                    pre-flush-p (if (pos? hang-ms)
                                                  (js/Promise. (fn [resolve _] (js/setTimeout #(resolve true) hang-ms)))
                                                  (js/Promise.resolve true))]
                                (-> pre-flush-p
                                    (.then (fn [_]
                                             (doseq [f @stop-fns]
                                               (try (f) (catch :default _ nil)))
                                             (release-full-node-lock! state-dir my-lock-pid my-lock-token)
                                             (js/clearTimeout wd)
                                             (.exit js/process 0)))))))]
            (.on js/process "exit" (fn [_] (release-full-node-lock! state-dir my-lock-pid my-lock-token)))
            (.on js/process "SIGTERM" shutdown!)
            (.on js/process "SIGINT" shutdown!)))))))

;; =============================================================================
;; 10. Deterministic `--self-test` & CLI Entry Point
;; =============================================================================

(defn run-self-test
  "Executes an end-to-end deterministic self-test on Node.js proving:
   1. `bitecho.state-machine` initializes, stages a `deploy/core` config pointer, and activates it at an epoch boundary.
   2. `bitecho.fressian` encodes and decodes `subnet-pointers.fressian` identically to JVM infra nodes.
   3. `bitecho.core.subnet`, `bitecho.core.protocol.{dns,smtp,relay}`, and `bitecho.core.infra` execute cleanly on Node.js.
   4. `bitecho.economy.spend-dac` issues and validates a holder-signed spend-DAC debit.
   5. `bitecho.deploy.core` verifies hash-chained `P-DEPLOY-5` audit records."
  []
  (let [auth-kp (crypto/generate-keypair "node-full-self-test-auth")
        holder-kp (crypto/generate-keypair "node-full-self-test-holder")
        auth-pk (kp->pk-hex auth-kp)
        auth-sk (kp->sk auth-kp)
        holder-pk (kp->pk-hex holder-kp)
        holder-sk (kp->sk holder-kp)
        sm0 (-> (sm/init-state [] auth-pk (config/devnet-6-config))
                (assoc :epoch 10 :trusted-deploy-authorities #{auth-pk}))
        ptr (deploy/sign-config-pointer
             auth-sk
             {:network "devnet"
              :seq 1
              :activate-at-epoch 11
              :code-target-cid (deploy/sha256-hex "dist/bitecho-full-node.cjs")
              :domains {:economy {:min-signaling-burn 125}}
              :policy-theta (assoc deploy/ratified-theta-star :min-signaling-burn 125)
              :author-pubkey auth-pk})
        staged (:state (deploy/stage-config-pointer sm0 ptr))
        ticked (:state (sm/handle-event staged {:type :tick :rng (crypto/make-random 42)}))
        audit-check (deploy/reconstruct-cluster-history-from-audit-trail (:audit-trail ticked) 11)
        policy (core-infra/default-infra-policy {:trust-anchors #{auth-pk} :threshold 1})
        sub-init (subnet/init-subnet-instance
                  policy
                  {:node-id :ns3
                   :all-nodes #{:ns1 :ns2 :ns3}
                   :max-hot-bytes data/default-infra-max-hot-bytes
                   :max-pinned-app-bytes data/default-pinned-app-max-bytes})
        blob (data/make-blob (pr-str ptr) "application/edn")
        c-ptr-res (rc/sign-record-pointer auth-sk {:pointer/authority auth-pk
                                                   :pointer/subnet "bitecho.org/infra"
                                                   :pointer/path "config/devnet/active.edn"
                                                   :pointer/seq 1
                                                   :pointer/target (:blob/cid blob)
                                                   :pointer/proof {:proof/type :self}})
        c-ptr (when (:ok? c-ptr-res) (:pointer c-ptr-res))
        sub1 (:state (subnet/reduce-subnet (:instance sub-init) {:type :put-blob :sender auth-pk :blob blob :now-ms 1000}))
        sub2 (:state (subnet/reduce-subnet sub1 {:type :publish-pointer :sender auth-pk :pointer c-ptr :now-ms 1000}))
        snap-bytes (fressian/encode-canonical {:subnet-id (:subnet-id sub2)
                                               :pointers (get-in sub2 [:data :pointers])})
        snap-decoded (fressian/decode-wire snap-bytes)
        dac (spend-dac/issue-spend-dac auth-pk auth-sk {:dac-id "node-dac-1" :holder holder-pk :cap 1000000 :issued-epoch 10 :expiry-epoch 1000})
        intent (spend-dac/sign-spend-dac-intent holder-sk {:spend-dac-id "node-dac-1" :holder holder-pk :op :transfer :amount 50000 :burn-fee 100 :epoch 11 :nonce "n1"})
        spend-res (spend-dac/validate-and-apply-spend-dac-debit
                   {:epoch 11
                    :ledger {auth-pk (account/map->AccountState {:balance 25000000 :seq 0 :deps []})}
                    :spend-dacs {"node-dac-1" dac}}
                   intent)
        dns-pkt (dns-proto/decode-packet (dns-proto/encode-packet {:id 1 :qr? false :opcode 0 :rd? false
                                                                   :questions [{:qname "bitecho.org" :qtype :A :qclass :IN}]}))
        smtp-s (smtp-proto/greeting (smtp-proto/init-session {:domain "bitecho.org" :allowed-recipients #{"@bitecho.org"}}))
        relay-st (relay/init-relay-state)
        gov-st (gov/init-governance-state)
        sym-key (storage/derive-storage-key auth-sk "infra-test")
        host-manifest (host/build-system-merkle-manifest
                       {:arch "amd64"
                        :stage3-cid (deploy/sha256-hex "stage3-amd64-hardened-openrc")
                        :profile-cid (deploy/sha256-hex "default/linux/amd64/23.0/no-multilib/hardened")
                        :os-packages [{:atom "sys-apps/openrc" :version "0.55.1" :cid (deploy/sha256-hex "openrc-0.55.1")}]
                        :runtimes [{:name "nodejs" :version (.-version js/process) :cid (deploy/sha256-hex (.-version js/process))}]
                        :app-artifacts [{:artifact "bitecho-full-node.cjs" :version full-node-version :cid (deploy/sha256-hex full-node-version)}]})
        host-proof (host/generate-layer-proof host-manifest :os-subtree)
        host-proof-ok? (true? (:valid? (host/verify-layer-proof host-proof (:system-merkle-root host-manifest))))
        ok? (and (= 11 (:epoch ticked))
                 (= 125 (get-in ticked [:config :min-signaling-burn]))
                 (true? (:chain-valid? audit-check))
                 (= (:blob/cid blob)
                    (get-in snap-decoded [:pointers ["bitecho.org/infra" "config/devnet/active.edn"] :pointer/target]))
                 (true? (:ok? spend-res))
                 (= 50100 (:spent spend-res))
                 (= 1 (:id dns-pkt))
                 (some #(str/starts-with? % "220") (:responses smtp-s))
                 (map? relay-st)
                 (map? gov-st)
                 (= 32 (fressian/count-bytes sym-key))
                 (true? (hub-common/valid-pubkey-hex? auth-pk))
                 host-proof-ok?
                 (some? acme-proto/base64url-encode))]
    {:ok ok?
     :runtime "nodejs"
     :node_version (.-version js/process)
     :version full-node-version
     :epoch (:epoch ticked)
     :active_config_hash (:active-config-hash ticked)
     :system_merkle_root (:system-merkle-root host-manifest)
     :audit_records (count (:audit-trail ticked))
     :fressian_roundtrip_ok (= "bitecho.org/infra" (:subnet-id snap-decoded))
     :spend_dac_ok (true? (:ok? spend-res))}))

(defn- read-config-file-or-exit!
  [config-file]
  (when-not (and config-file (.existsSync node-fs config-file))
    (.write (.-stderr js/process) (str "Error: config file not found: " config-file "\n"))
    (.exit js/process 1))
  (try
    (edn/read-string (.readFileSync node-fs config-file "utf8"))
    (catch :default e
      (.write (.-stderr js/process) (str "Error: failed to parse EDN in " config-file ": " (.-message e) "\n"))
      (.exit js/process 1))))

(defn- cmd-run!
  ([config-file]
   (cmd-run! config-file nil))
  ([config-file extra-opts]
   (let [cfg (merge (read-config-file-or-exit! config-file) extra-opts)
         tr-boot (verify-full-node-boot-trusted-root! cfg)
         _ (when-not (:ok? tr-boot)
             (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
               (swap! runtime-metrics-atom update-in [:diagnostics err-k] (fnil inc 0))
               (log-diagnostic! {:effect :diagnose
                                 :reason err-k
                                 :lkg_recovery_action (:lkg-recovery-action tr-boot)
                                 :lkg_available (:lkg-available? tr-boot)})
               (.exit js/process 1)))
         merged-pols (merge-with merge (:subnet-policies cfg) (get-in cfg [:http :relay :subnet-policies]))
         _ (when (seq merged-pols)
             (swap! runtime-metrics-atom assoc :active-subnet-policies merged-pols))
         node (start-validator-mesh-node!
               cfg
               {:on-ready (fn [{:keys [http-port]}]
                            (let [node-id (or (:node/id cfg) (:node-id cfg) :node1)
                                  state-dir (or (:state-dir cfg) "data")
                                  ident (load-or-create-node-identity! state-dir node-id)
                                  pubkey (:pubkey-hex ident)
                                  fp (:fingerprint ident)]
                              (println (str "Bitecho node started: id=" (name node-id)
                                            " pubkey=" pubkey
                                            " fingerprint=" fp
                                            " http=:" (or http-port (get-in cfg [:http :port] 8080))))))})
         ;; BIP-024 §2.5 (F4): Consume --cold-root-recovery-cid at Node full-node startup
         _ (when-let [rec-cid (:cold-root-recovery-cid cfg)]
             (when-let [sa (:state-atom node)]
               (let [r (apply-startup-cold-root-recovery! sa (:state-dir cfg) rec-cid cfg)]
                 (when-not (:ok? r)
                   (js/console.error (str "FATAL: --cold-root-recovery-cid failed verification: " (name (or (:error r) :cold-root-recovery-rejected))))
                   (.exit js/process 1)))))
         watchdog-ms (let [raw (aget (.-env js/process) "BITECHO_SHUTDOWN_WATCHDOG_MS")
                           parsed (if raw (js/parseInt raw 10) 0)]
                       (if (and (not (js/isNaN parsed)) (> (long parsed) 0))
                         (long parsed)
                         5000))
         hang-ms (let [raw (aget (.-env js/process) "BITECHO_TEST_HANG_SHUTDOWN_MS")
                       parsed (if raw (js/parseInt raw 10) 0)]
                   (if (and (not (js/isNaN parsed)) (> (long parsed) 0))
                     (long parsed)
                     0))
         shutting-down? (make-io-cell false)
         shutdown! (fn []
                     (when (compare-and-set! shutting-down? false true)
                       (let [wd (js/setTimeout
                                 (fn []
                                   (try
                                     (.write (.-stderr js/process)
                                             (str (.stringify js/JSON
                                                              #js {:event "diagnose"
                                                                   :reason "shutdown-watchdog-forced-exit"
                                                                   :timeout_ms watchdog-ms})
                                                  "\n"))
                                     (catch :default _ nil))
                                   (.exit js/process 124))
                                 watchdog-ms)
                             pre-flush-p (if (pos? hang-ms)
                                           (js/Promise. (fn [resolve _] (js/setTimeout #(resolve true) hang-ms)))
                                           (js/Promise.resolve true))]
                         (-> pre-flush-p
                             (.then (fn [_]
                                      (println "Shutting down Bitecho node...")
                                      (try ((:stop! node)) (catch :default _ nil))
                                      (js/clearTimeout wd)
                                      (.exit js/process 0)))))))]
     (.on js/process "SIGTERM" shutdown!)
     (.on js/process "SIGINT" shutdown!))))

(defn- cmd-print-identity!
  [config-file]
  (let [cfg (read-config-file-or-exit! config-file)
        node-id (or (:node/id cfg) (:node-id cfg) :node-1)
        state-dir (or (:state-dir cfg) "data")
        id-data (load-or-create-node-identity! state-dir node-id)]
    (println (str "Node: " (name node-id)))
    (println (str "State directory: " state-dir))
    (println (str "Ed25519 Pubkey: " (:pubkey-hex id-data)))
    (when (:principal-id id-data)
      (println (str "Principal ID: " (:principal-id id-data))))
    (println (str "Sig Alg: " (or (:sig-alg id-data) "ed25519")))
    (when-let [dsa-pk (get-in id-data [:mldsa65-keypair :pk-hex])]
      (println (str "ML-DSA-65 Pubkey: " dsa-pk)))
    (println (str "Keystore tier: " (name (or (:keystore-security-tier id-data) :legacy-file-0600))))
    (println (str "SHA-256 Fingerprint: " (:fingerprint id-data)))
    (println (str "ICE ufrag: " (get-in id-data [:ice-creds :ufrag])))
    (println (str "ICE pwd: " (get-in id-data [:ice-creds :pwd])))))

(defn- cmd-validate-config!
  [config-file]
  (let [cfg (read-config-file-or-exit! config-file)
        res (core-mesh/validate-node-config cfg)]
    (if (:valid? res)
      (do
        (println (str "Config valid: " config-file))
        (.exit js/process 0))
      (do
        (.write (.-stderr js/process) (str "Config invalid: " (:error res) "\n"))
        (.exit js/process 1)))))

(defn- cmd-gen-keypair!
  [output-file]
  (let [kp (crypto/generate-keypair)
        pub-hex (str/lower-case (kp->pk-hex kp))
        priv-hex (str/lower-case (basalt/bytes->hex (kp->sk kp)))
        kp-map {:pubkey-hex pub-hex :privkey-hex priv-hex}]
    (if output-file
      (do
        (node-shell/atomic-write-file! output-file (pr-str kp-map) 0600)
        (println (str "Wrote keypair to " output-file))
        (println (str "Ed25519 Pubkey: " pub-hex)))
      (do
        (println (str "Ed25519 Pubkey: " pub-hex))
        (println "Pass an output file path (e.g. bitecho gen-keypair <path>) to persist private key securely with 0600 permissions.")))))

(defn- cmd-provision-mldsa65!
  "Idempotent headless ML-DSA-65 provisioning verb (`provision-mldsa65` / `rotate-identity`)
   for fleet nodes already running `keystore.enc.edn` (`0600`). Accepts `--identity-dir <dir>`
   (or `--state-dir <dir>` -> `<state-dir>/identity`) and `--keystore-passphrase-file <path>`
   (or `BITECHO_KEYSTORE_PASSPHRASE`). Emits scriptable JSON to stdout and fails closed on errors."
  [argv]
  (let [v (vec (or argv []))
        flag-val (fn [flag]
                   (let [idx (.indexOf v flag)]
                     (when (and (>= idx 0) (< (inc idx) (count v)))
                       (nth v (inc idx)))))
        id-dir (or (flag-val "--identity-dir")
                   (when-let [sd (flag-val "--state-dir")]
                     (.join node-path sd "identity")))
        fail! (fn [err detail]
                (println (js/JSON.stringify
                          (clj->js (cond-> {:ok false :error (name err)}
                                     detail (assoc :detail detail)))))
                (.exit js/process 1))]
    (when (str/blank? (str id-dir))
      (fail! :missing-identity-dir "Pass --identity-dir <dir> or --state-dir <dir>"))
    (let [enc-file (.join node-path id-dir "keystore.enc.edn")
          {:keys [passphrase]} (resolve-full-node-keystore-passphrase! nil)]
      (when-not (.existsSync node-fs enc-file)
        (fail! :keystore-not-found (str "Missing encrypted keystore: " enc-file)))
      (when (str/blank? (str passphrase))
        (fail! :keystore-unlock-failed "Missing passphrase (pass --keystore-passphrase-file or set BITECHO_KEYSTORE_PASSPHRASE)"))
      (let [ks-map (try (edn/read-string (.readFileSync node-fs enc-file "utf8"))
                        (catch :default e
                          (fail! :invalid-keystore-format (.-message e))))
            res (kp/provision-keystore-mldsa65 {:keystore-map ks-map
                                                :passphrase passphrase
                                                :now-ms (.now js/Date)})]
        (when-not (:ok? res)
          (fail! (or (:error res) :mldsa65-provision-failed) (get-in res [:diagnose :detail])))
        (when (:modified? res)
          (node-shell/atomic-write-file! enc-file (pr-str (:keystore-map res)) 0600)
          ;; Re-read from disk to confirm atomic write integrity fail-closed
          (let [disk-ks (try (edn/read-string (.readFileSync node-fs enc-file "utf8"))
                             (catch :default _ nil))
                disk-open (when (map? disk-ks) (kp/open-keystore-edn disk-ks passphrase))
                disk-dsa (when (:ok? disk-open) (kp/open-keystore-mldsa65 disk-open))]
            (when-not (and (:ok? disk-open) (:ok? disk-dsa) (:present? disk-dsa)
                           (= (:principal-id res) (:principal-id disk-dsa)))
              (fail! :keystore-disk-verify-failed "On-disk verification failed after atomic write"))))
        (println (js/JSON.stringify
                  (clj->js {:ok true
                            :already_provisioned (boolean (:already-provisioned? res))
                            :ed25519_pubkey_hex (:ed25519-pubkey-hex res)
                            :principal_id (:principal-id res)
                            :sig_alg (:sig-alg res)
                            :mldsa65_pubkey_hex (:mldsa65-pubkey-hex res)
                            :keystore_path enc-file
                            :keystore_security_tier "encrypted-keystore-0600"})))))))

(defn parse-window1-pqc-cli-flags
  "Pure helper extracting Step 3 Ceremony Window 1 PQC flags (`--principal-id`,
   `--sig-alg`, `--require-pqc-identity`, `--require-pqc`, `--require-pqc-validator-qc`)
   from full-node CLI `argv` so both `run` and `infra-node` populate `cfg` -> `/statusz` JSON
   `security_flags` (Axiom `seq 1983` M1 + Step 2b)."
  [argv]
  (let [v (vec (or argv []))
        flag-val (fn [flag]
                   (let [idx (.indexOf v flag)]
                     (when (and (>= idx 0) (< (inc idx) (count v)))
                       (nth v (inc idx)))))
        principal-id (flag-val "--principal-id")
        sig-alg (flag-val "--sig-alg")
        require-pqc-identity? (boolean (some #{"--require-pqc-identity"} v))
        require-pqc? (boolean (some #{"--require-pqc"} v))
        require-pqc-validator-qc? (boolean (some #{"--require-pqc-validator-qc"} v))
        enable-peer-devops-admin? (boolean (some #{"--enable-peer-devops-admin"} v))
        env2-flags (flags/parse-envelope-v2-flags v)
        explicit-env2-keys (set (keep (fn [[flag k]]
                                        (when (some #(or (= % flag) (str/starts-with? % (str flag "="))) v)
                                          k))
                                      [["--envelope-v2-read" :envelope-v2-read?]
                                       ["--envelope-v2-emit" :envelope-v2-emit?]
                                       ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?]
                                       ["--envelope-v2-pin-persist" :envelope-v2-pin-persist?]
                                       ["--envelope-v2-unpin-epoch" :envelope-v2-unpin-epoch]]))]
    (when-not (:ok? env2-flags)
      (throw (ex-info (str "Invalid Envelope v2 CLI flag " (:flag env2-flags) ": " (pr-str (:value env2-flags)))
                      env2-flags)))
    (cond-> {:envelope-v2-read? (boolean (:envelope-v2-read? env2-flags))
             :envelope-v2-emit? (boolean (:envelope-v2-emit? env2-flags))
             :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? env2-flags))
             :envelope-v2-pin-persist? (boolean (:envelope-v2-pin-persist? env2-flags))}
      (seq explicit-env2-keys)
      (assoc :explicit-cli-keys explicit-env2-keys)
      (some? (:envelope-v2-unpin-epoch env2-flags))
      (assoc :envelope-v2-unpin-epoch (:envelope-v2-unpin-epoch env2-flags))
      principal-id (assoc :principal-id principal-id)
      sig-alg (assoc :sig-alg sig-alg)
      require-pqc-identity? (assoc :require-pqc-identity? true)
      require-pqc? (assoc :require-pqc? true)
      require-pqc-validator-qc? (assoc :require-pqc-validator-qc? true)
      enable-peer-devops-admin? (assoc :enable-peer-devops-admin? true))))

(defn execute-devops-admin-host-op!
  "BIP-053 PR 2 structured `:devops-admin` host executor for full-nodes.
   Strictly opt-in via `:enable-peer-devops-admin? true` (`--enable-peer-devops-admin`),
   uses `peer-rpc/build-devops-admin-argv` + `child_process.execFileSync` with fixed
   binary paths, array argv, bounded timeout & maxBuffer (ZERO `sh -c`!)."
  [cfg op-map]
  (if-not (true? (:enable-peer-devops-admin? cfg))
    {:ok? false :error :devops-admin-disabled}
    (let [spec (peer-rpc/build-devops-admin-argv op-map)]
      (if-not (:ok? spec)
        spec
        (if (= :in-process-blob-gc (:bin spec))
          {:ok? true :op :blob-gc :idempotency-key (:idempotency-key spec) :status "scheduled"}
          (try
            (let [cp (js/require "node:child_process")
                  out (.execFileSync cp
                                     (:bin spec)
                                     (clj->js (:argv spec))
                                     #js {"encoding" "utf8"
                                          "timeout" (:timeout-ms spec)
                                          "maxBuffer" (:max-bytes spec)
                                          "shell" false})]
              {:ok? true
               :verb (:verb spec)
               :idempotency-key (:idempotency-key spec)
               :output (peer-rpc/redact-string-secrets (str out))})
            (catch :default e
              {:ok? false
               :verb (:verb spec)
               :error :devops-admin-exec-failed
               :detail (peer-rpc/sanitize-error-detail
                        (peer-rpc/redact-string-secrets (or (.-message e) (str e))))})))))))

(defn- parse-infra-cli-config
  [argv]
  (let [second-arg (second argv)
        base-cfg (if (and second-arg (not (str/starts-with? second-arg "--")) (.existsSync node-fs second-arg))
                   (edn/read-string (.readFileSync node-fs second-arg "utf8"))
                   {:http {:enabled? true :bind-ip "127.0.0.1" :http-port 18080 :redirect-http-to-https? false}})
        flag-val (fn [flag]
                   (let [idx (.indexOf argv flag)]
                     (when (and (>= idx 0) (< (inc idx) (count argv)))
                       (nth argv (inc idx)))))
        node-id (flag-val "--node-id")
        state-dir (flag-val "--state-dir")
        http-port (flag-val "--http-port")
        https-port (flag-val "--https-port")
        dns-port (flag-val "--dns-port")
        smtp-port (flag-val "--smtp-port")
        seed-genesis-policy-path (flag-val "--seed-genesis-policy")
        strict-policy-boot? (boolean (some #{"--strict-policy-boot"} argv))
        pqc-flags (parse-window1-pqc-cli-flags argv)
        storage-rpc-flags (transport-rpc/parse-storage-rpc-cli-flags argv)
        svc-gw-flags (service-gw/parse-service-gateway-cli-flags argv)
        cfg (cond-> (merge base-cfg pqc-flags storage-rpc-flags svc-gw-flags)
              strict-policy-boot? (assoc :strict-policy-boot? true)
              seed-genesis-policy-path (assoc :seed-genesis-policy-path seed-genesis-policy-path)
              node-id (assoc :node/id (keyword node-id))
              state-dir (assoc :state-dir state-dir)
              http-port (assoc-in [:http :http-port] (js/parseInt http-port 10))
              https-port (assoc-in [:http :https-port] (js/parseInt https-port 10))
              dns-port (assoc-in [:dns :port] (js/parseInt dns-port 10))
              smtp-port (assoc-in [:smtp :port] (js/parseInt smtp-port 10)))]
    (transport-rpc/resolve-storage-metering-policy cfg)
    (service-gw/resolve-native-datalog-gateway-policy cfg)
    cfg))

(defn- cmd-check-pointer!
  "Verifies a signed `config/<network>/active.edn` pointer file (and optional `:host-target` schema)
   per BIP-011 `P-HOST-2` / `P-HOST-6`."
  [pointer-file]
  (let [ptr (read-config-file-or-exit! pointer-file)
        v (deploy/verify-config-pointer {:active-config-seq 0} ptr)
        ht (:host-target ptr)
        ht-v (if ht (host/validate-host-target ht) {:ok? true :errors []})
        ok? (and (:ok? v) (:ok? ht-v))]
    (println (js/JSON.stringify
              (clj->js {:ok ok?
                        :version full-node-version
                        :pointer_seq (:seq ptr)
                        :code_target_cid (:code-target-cid ptr)
                        :host_target_valid (:ok? ht-v)
                        :system_merkle_root (or (:system-merkle-root ptr) (:system-merkle-root ht))
                        :error (or (:error v) (first (:errors ht-v)))})))
    (when-not ok?
      (.exit js/process 1))))

(defn- cmd-attest-root!
  "Recomputes the P-HOST-5 3-subtree system Merkle root from a manifest EDN file (or emits a
   local runtime attestation manifest when no path is provided).
   F-SADV1-1 (BIP-013): fails closed with `invalid-manifest-missing-layers` (exit 1) when
   `:layers` is missing/non-map or any of `:os-subtree`/`:runtime-subtree`/`:app-subtree` is empty."
  [manifest-file]
  (let [manifest (if (and manifest-file (.existsSync node-fs manifest-file))
                   (try
                     (edn/read-string (.readFileSync node-fs manifest-file "utf8"))
                     (catch :default _ nil))
                   (host/build-system-merkle-manifest
                    {:arch (case (.-arch js/process)
                             "x64" "amd64"
                             "arm64" "arm64"
                             (str (.-arch js/process)))
                     :os-packages [{:atom "sys-apps/openrc" :version "openrc" :cid (deploy/sha256-hex "openrc")}]
                     :runtimes [{:name "nodejs" :version (.-version js/process) :cid (deploy/sha256-hex (.-version js/process))}]
                     :app-artifacts [{:artifact "bitecho-full-node.cjs" :version full-node-version :cid (deploy/sha256-hex full-node-version)}]}))
        validation (host/validate-attestation-manifest manifest)]
    (if-not (:ok? validation)
      (do
        (println (js/JSON.stringify
                  (clj->js {:ok false
                            :version full-node-version
                            :error (:error validation)
                            :missing_layers (mapv name (:missing-layers validation))})))
        (.exit js/process 1))
      (let [recomputed (host/compute-system-merkle-root manifest)]
        (println (js/JSON.stringify
                  (clj->js {:ok true
                            :version full-node-version
                            :arch (:arch manifest)
                            :system_merkle_root (:system-merkle-root recomputed)
                            :subtree_roots (:subtree-roots recomputed)})))))))

(defn- extract-cold-root-recovery-cid
  [argv]
  (let [idx (.indexOf argv "--cold-root-recovery-cid")]
    (when (and (>= idx 0) (< (inc idx) (count argv)))
      (nth argv (inc idx)))))

(defn- verify-atomic-fs-roundtrip-async!
  "BIP-048 §5.2 :advanced FS smoke check: exercises BOTH `node-shell/atomic-write-file!`
   and `node-shell/atomic-write-file-async!` in a temporary directory and cleans up."
  [cb]
  (let [^js fs node-fs
        ^js path node-path
        base-tmp (or (when-let [e (.-env js/process)] (gobj/get e "TMPDIR")) "/tmp")
        tmp-dir (.mkdtempSync fs (.join path base-tmp "bitecho-selftest-"))
        sync-dest (.join path tmp-dir "sync" "probe.txt")
        async-dest (.join path tmp-dir "async" "probe.txt")
        sync-ok? (try
                   (node-shell/atomic-write-file! sync-dest "sync-probe-v1" 0600)
                   (= "sync-probe-v1" (.readFileSync fs sync-dest "utf8"))
                   (catch :default _ false))
        cleanup! (fn []
                   (try
                     (.rmSync fs tmp-dir #js {:recursive true :force true})
                     (catch :default _ nil)))]
    (-> (node-shell/atomic-write-file-async! async-dest "async-probe-v1" 0600)
        (.then (fn [_]
                 (let [async-ok? (try
                                   (= "async-probe-v1" (.readFileSync fs async-dest "utf8"))
                                   (catch :default _ false))]
                   (cleanup!)
                   (cb {:sync_atomic_write_ok sync-ok?
                        :async_atomic_write_ok async-ok?}))))
        (.catch (fn [_]
                  (cleanup!)
                  (cb {:sync_atomic_write_ok sync-ok?
                       :async_atomic_write_ok false}))))))

(defn -main
  "CLI entry point for the Node.js full validator & infrastructure node."
  [& args]
  (let [argv (vec args)
        first-arg (first argv)
        cold-rec-cid (extract-cold-root-recovery-cid argv)]
    (cond
      (some #{"--self-test"} argv)
      (let [res (run-self-test)]
        (verify-atomic-fs-roundtrip-async!
         (fn [{:keys [sync_atomic_write_ok async_atomic_write_ok]}]
           (let [all-ok? (boolean (and (:ok res) sync_atomic_write_ok async_atomic_write_ok))
                 final-res (assoc res
                                  :ok all-ok?
                                  :sync_atomic_write_ok sync_atomic_write_ok
                                  :async_atomic_write_ok async_atomic_write_ok)
                 line (js/JSON.stringify (clj->js final-res))
                 stdout (.-stdout js/process)
                 code (if all-ok? 0 1)]
             (if (and stdout (fn? (.-write stdout)))
               (.write stdout (str line "\n") (fn [] (.exit js/process code)))
               (do
                 (println line)
                 (.exit js/process code)))))))

      (some #{"--check-pointer"} argv)
      (let [idx (.indexOf argv "--check-pointer")
            ptr-file (when (< (inc idx) (count argv)) (nth argv (inc idx)))]
        (cmd-check-pointer! ptr-file))

      (some #{"--attest-root"} argv)
      (let [idx (.indexOf argv "--attest-root")
            m-file (when (< (inc idx) (count argv)) (nth argv (inc idx)))]
        (cmd-attest-root! m-file))

      (some #{"--version" "-v"} argv)
      (println (js/JSON.stringify #js {:ok true :runtime "nodejs" :version full-node-version}))

      (or (empty? argv) (some #{"--help" "-h" "help"} argv))
      (println (js/JSON.stringify
                #js {:ok true
                     :help true
                     :runtime "nodejs"
                     :version full-node-version
                     :commands #js ["run" "infra-node" "print-identity" "print-fingerprint" "provision-mldsa65" "rotate-identity" "validate-config" "gen-keypair" "--check-pointer" "--attest-root" "--self-test" "--version" "--help"]}))

      (= first-arg "run")
      (try
        (let [extra (cond-> (merge (parse-window1-pqc-cli-flags argv)
                                   (transport-rpc/parse-storage-rpc-cli-flags argv)
                                   (service-gw/parse-service-gateway-cli-flags argv))
                      cold-rec-cid (assoc :cold-root-recovery-cid cold-rec-cid))]
          (cmd-run! (second argv) (when (seq extra) extra)))
        (catch :default e
          (println (js/JSON.stringify (clj->js {:ok false :error (or (.-message e) (str e))})))
          (.exit js/process 1)))

      (= first-arg "infra-node")
      (try
        (let [cfg (cond-> (parse-infra-cli-config argv)
                    cold-rec-cid (assoc :cold-root-recovery-cid cold-rec-cid))]
          (start-infra-node! cfg))
        (catch :default e
          (println (js/JSON.stringify (clj->js {:ok false :error (or (.-message e) (str e))})))
          (.exit js/process 1)))

      (or (= first-arg "print-identity") (= first-arg "print-fingerprint"))
      (cmd-print-identity! (second argv))

      (or (= first-arg "provision-mldsa65") (= first-arg "rotate-identity"))
      (cmd-provision-mldsa65! (rest argv))

      (= first-arg "validate-config")
      (cmd-validate-config! (second argv))

      (= first-arg "gen-keypair")
      (cmd-gen-keypair! (second argv))

      :else
      (let [res (run-self-test)]
        (println (js/JSON.stringify (clj->js res)))))))

(set! *main-cli-fn* -main)
