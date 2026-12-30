(ns bitecho.shell.jvm
  "BIP-048 Wave 2: `JvmShell` implementing `bitecho.fx/IShell` across all 6
   canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`).
   - `<= 1` root atom per `JvmShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Durable `:fx/persist` fails closed on missing `:state-file` (`M1`), enforces
     `runtime/sanitize-persist-durable`, writes canonical Fressian bytes to a unique
     sibling temp file (`L1`) with `FileChannel.force(true)`, atomically renames via
     `Files/move` (`ATOMIC_MOVE`, `REPLACE_EXISTING`), and fsyncs the parent
     directory (`M2`) before delivering `:persist/saved`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.core.record :as core-record]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.discovery :as discovery]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls])
  (:import [java.io ByteArrayOutputStream PrintWriter RandomAccessFile]
           [java.lang ProcessHandle]
           [java.net DatagramPacket DatagramSocket InetAddress StandardSocketOptions URI]
           [java.net.http HttpClient HttpClient$Redirect HttpClient$Version HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio ByteBuffer]
           [java.nio.channels DatagramChannel FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file AtomicMoveNotSupportedException FileAlreadyExistsException Files LinkOption Paths StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute BasicFileAttributes FileAttribute PosixFilePermission PosixFilePermissions]
           [java.security SecureRandom]
           [java.time Duration]
           [java.util Arrays]
           [java.util.concurrent Executors LinkedBlockingQueue ThreadFactory TimeUnit]))

(defn- fsync-parent-dir!
  "Fsyncs `parent-path` after `ATOMIC_MOVE` so rename durability survives power loss (`M2`).
   Returns `{:ok? true}` or `{:ok? false :detail ...}` (never silently swallowed, `M1`)."
  [^java.nio.file.Path parent-path]
  (if-not parent-path
    {:ok? true}
    (try
      (with-open [dir-ch (FileChannel/open parent-path
                                           (into-array StandardOpenOption [StandardOpenOption/READ]))]
        (.force dir-ch true))
      {:ok? true}
      (catch Throwable t
        {:ok? false :detail (or (.getMessage t) (str t))}))))

(defn write-atomic-fsync!
  "BIP-048 §5.2 shared JVM atomic persistence helper (`SC-4`):
   Writes `byte-arr` to `target-path` via unique sibling temp file (`L1`) +
   `FileChannel.force(true)` + `0600` POSIX permissions + `ATOMIC_MOVE`
   (with `REPLACE_EXISTING` fallback) + parent-dir fsync (`M2`).
   Returns the parent-dir fsync result map `{:ok? ...}`."
  [^String target-path ^bytes byte-arr]
  (let [dst-path (.toAbsolutePath (Paths/get target-path (make-array String 0)))
        parent-path (.getParent dst-path)
        _ (when parent-path (Files/createDirectories parent-path (make-array FileAttribute 0)))
        tmp-path (Files/createTempFile parent-path
                                       (str (.getFileName dst-path) ".")
                                       ".tmp"
                                       (make-array FileAttribute 0))
        open-opts (into-array StandardOpenOption
                              [StandardOpenOption/WRITE
                               StandardOpenOption/TRUNCATE_EXISTING])]
    (try
      (with-open [ch (FileChannel/open tmp-path open-opts)]
        (let [buf (ByteBuffer/wrap byte-arr)]
          (while (.hasRemaining buf)
            (.write ch buf))
          (.force ch true)))
      (try
        (Files/setPosixFilePermissions tmp-path (PosixFilePermissions/fromString "rw-------"))
        (catch UnsupportedOperationException _ nil))
      (try
        (Files/move tmp-path
                    dst-path
                    (into-array StandardCopyOption
                                [StandardCopyOption/ATOMIC_MOVE
                                 StandardCopyOption/REPLACE_EXISTING]))
        (catch AtomicMoveNotSupportedException _
          (Files/move tmp-path
                      dst-path
                      (into-array StandardCopyOption
                                  [StandardCopyOption/REPLACE_EXISTING]))))
      (fsync-parent-dir! parent-path)
      (catch Throwable t
        (try (Files/deleteIfExists tmp-path) (catch Throwable _ nil))
        (throw t)))))

(defn load-durable-state
  "Loads, decodes, and sanitizes a canonical Fressian `state.fressian` file from disk.
   Returns nil when `state-file` is nil/blank or absent, or throws if forbidden secret keys are present."
  [state-file]
  (when (schema/non-blank-str? state-file)
    (let [f (io/file state-file)]
      (when (.exists f)
        (let [decoded (fressian/decode-canonical (Files/readAllBytes (.toPath f)))
              san (runtime/sanitize-persist-durable decoded)]
          (if (:ok? san)
            (:durable san)
            (throw (ex-info "Forbidden keys found in durable state on disk" san))))))))

(defn- execute-jvm-effect!
  [jvm-atom fx enqueue-events!]
  (case (:fx/type fx)
    :fx/stream
    (do
      (when-let [f (:on-stream-send @jvm-atom)]
        (f fx))
      (swap! jvm-atom update :sent-stream-frames schema/conj-bounded fx))

    :fx/cas
    (if-let [f (:on-cas @jvm-atom)]
      (f fx)
      (do
        (swap! jvm-atom
               (fn [st]
                 (case (:op fx)
                   :put-chunk (assoc-in st [:cas (:cid fx)] (:bytes fx))
                   :delete-chunk (update st :cas dissoc (:cid fx))
                   (update st :cas-ops schema/conj-bounded fx))))
        nil))

    :fx/persist
    (let [st @jvm-atom
          state-file (:state-file st)
          allow-mem? (boolean (:allow-memory-only? st))
          has-path? (schema/non-blank-str? state-file)
          san (runtime/sanitize-persist-durable (:durable fx))
          fail! #(enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen fx) :seq (:seq fx) :error %}])]
      (cond
        (not (:ok? san)) (fail! (:code san))
        (and (not has-path?) (not allow-mem?)) (fail! :missing-state-file)
        :else
        (try
          (let [^bytes encoded (fressian/encode-canonical (:durable san))
                dir-res (when has-path? (write-atomic-fsync! state-file encoded))
                dir-failed? (and (map? dir-res) (false? (:ok? dir-res)))]
            (when dir-failed?
              (let [diag-fx {:fx/type :fx/diagnose
                             :code :parent-dir-fsync-failed :detail (:detail dir-res)}]
                (when-let [f (:on-telemetry @jvm-atom)] (f diag-fx))
                (swap! jvm-atom update :telemetry schema/conj-bounded diag-fx)))
            (if (and dir-failed? (boolean (:strict-dir-fsync? @jvm-atom)))
              (fail! :parent-dir-fsync-failed)
              (do
                (when-let [f (:on-persist @jvm-atom)] (f fx))
                (swap! jvm-atom assoc :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (alength encoded)})
                (enqueue-events! [{:op :persist/saved :ingress :shell :generation (:gen fx) :seq (:seq fx)}]))))
          (catch Throwable _ (fail! :persist-io-failed)))))

    :fx/crypto
    (do
      (swap! jvm-atom update :crypto-requests schema/conj-bounded fx)
      (let [st @jvm-atom
            ev (env2/execute-crypto-effect (:key-provider st) fx {:dsa-provider (:dsa-provider st)})]
        (when (fn? enqueue-events!)
          (enqueue-events! [ev]))))

    :fx/timer
    (do
      (when-let [f (:on-timer @jvm-atom)]
        (f fx))
      (swap! jvm-atom update :timers schema/conj-bounded fx))

    (:fx/emit :fx/diagnose)
    (do
      (when-let [f (:on-telemetry @jvm-atom)]
        (f fx))
      (swap! jvm-atom update :telemetry schema/conj-bounded fx))

    nil))

(defrecord ^{:doc "JVM `IShell` implementation with atomic `FileChannel.force` + `ATOMIC_MOVE` + parent-dir fsync persistence."}
 JvmShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects]
      (execute-jvm-effect! state-atom fx enqueue-events!))))

(defn create-jvm-shell
  "Creates a `JvmShell` instance with a single root atom (`SC-1`).
   Options:
   - `:state-file` — path to atomic `state.fressian` file on disk (required for `:fx/persist` unless `:allow-memory-only? true`)
   - `:allow-memory-only?` — explicit opt-in for in-memory test runs without `:state-file`
   - `:key-provider` — `IKeyProvider` / `IHybridKeyProvider` for `:fx/crypto` (never raw `:signer-sk`)
   - `:on-cas` — optional `(fn [fx])` hook for `:fx/cas` disk/cache integration
   - `:on-persist` — optional `(fn [fx])` hook for `:fx/persist` integration
   - `:on-timer` — optional `(fn [fx])` hook for `:fx/timer` scheduling integration
   - `:on-stream-send` — optional `(fn [fx])` hook for live transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for telemetry sink integration"
  ([]
   (create-jvm-shell {}))
  ([opts]
   (->JvmShell
    (atom {:state-file (:state-file opts)
           :allow-memory-only? (boolean (:allow-memory-only? opts))
           :strict-dir-fsync? (boolean (:strict-dir-fsync? opts))
           :key-provider (:key-provider opts)
           :dsa-provider (:dsa-provider opts)
           :on-cas (:on-cas opts)
           :on-persist (:on-persist opts)
           :on-timer (:on-timer opts)
           :on-stream-send (:on-stream-send opts)
           :on-telemetry (:on-telemetry opts)
           :voted-epochs-floor #{}
           :barrier-seq 0
           :last-persist-meta nil
           :sent-stream-frames []
           :cas {}
           :cas-ops []
           :crypto-requests []
           :timers []
           :telemetry []}))))

(defn sent-stream-frames
  "Returns the vector of outbound `:fx/stream` effects emitted through `JvmShell`."
  [jvm-shell]
  (:sent-stream-frames @(:state-atom jvm-shell)))

(defn exec-cas-op!
  "BIP-061 Wave 4A/4B (Lumen 1029): Executes a single `:fx/cas` effect through `jvm-shell`
   and returns the `:on-cas` result directly (no shared-atom read race)."
  [jvm-shell cas-fx]
  (execute-jvm-effect! (:state-atom jvm-shell) (assoc cas-fx :fx/type :fx/cas) (fn [_] nil)))

(defn persist-jvm-barrier!
  "Synchronously executes an `SC-4` `:fx/persist` barrier through `jvm-shell`,
   monotonically unioning `:voted-epochs` with `:voted-epochs-floor` (bounded to 1024 epochs)
   and committing `:voted-epochs-floor` ONLY after `:persist/saved`."
  [jvm-shell durable-map]
  (let [a (:state-atom jvm-shell)
        st0 (swap! a update :barrier-seq (fnil inc 0))
        bounded (runtime/merge-bounded-voted-floor (:voted-epochs-floor st0) (:voted-epochs durable-map))
        durable' (cond-> durable-map (contains? durable-map :voted-epochs) (assoc :voted-epochs bounded))
        outcome (promise)]
    (execute-jvm-effect!
     a
     {:fx/type :fx/persist :op :save-root :gen 1 :seq (:barrier-seq st0) :durable durable'}
     (fn [[ev]]
       (when ev
         (if (= :persist/saved (:op ev))
           (do (swap! a assoc :voted-epochs-floor bounded) (deliver outcome {:ok? true}))
           (deliver outcome {:ok? false :error (or (:error ev) :persist-failed)})))))
    (if (realized? outcome) @outcome {:ok? false :error :persist-no-outcome})))

;; =============================================================================
;; Extracted from `bitecho.shell.light-node` (BIP-069 Wave 2)

(defonce ^{:doc "BIP-048 §5.2 Slice B1: Single-authority JVM light-node process runtime root atom
  consolidating mesh-chunk handlers, async snapshot writers, storage/latency telemetry,
  state-load diagnostics, and events-out error counts (5 top-level atoms -> 1)."}
  jvm-light-runtime-atom
  (atom {:mesh-chunk-handlers {}
         :state-writers {}
         :telemetry {:state-save-ms []
                     :ctl-ms []
                     :event-loop-lag-ms []
                     :state-bytes 0
                     :cache-index (cache/init-cache-index)
                     :cache-budget-bytes cache/default-max-cache-bytes
                     :events-log-bytes 0
                     :events-log-max-bytes cli/default-max-events-log-bytes
                     :warn-thresholds status-core/default-latency-thresholds
                     :diagnostics {}}
         :load-diagnostics {}
         :events-out-error-count 0}))

(defonce ^{:doc "Internal helper."} light-state-save-lock (Object.))
(defonce ^{:doc "Internal helper."} events-out-write-lock (Object.))
(defonce ^{:doc "Internal helper."} single-instance-lock-guard (Object.))

;; =============================================================================

(def inc0 "Internal helper." (fnil inc 0))

(defn parse-json-safe "Internal helper." [s] (try (json/read-str s) (catch Exception _ nil)))

(defn slurp-json-safe "Internal helper." [f] (try (json/read-str (slurp f)) (catch Exception _ nil)))

(defn err-json! "Internal helper." [m] (binding [*out* *err*] (println (json/write-str m))))

(defn call-sync-cb! "Internal helper." [f]
  (let [box (volatile! nil)] (f #(vreset! box %)) @box))

(defn try-dispatch-jvm-mesh-chunk-res!
  "Intercepts inbound `:artifact-blob-chunk-res` frames strictly by `:req-id` (BIP-022 Stage D.1)."
  [payload]
  (let [handlers (:mesh-chunk-handlers @jvm-light-runtime-atom)]
    (when (seq handlers)
      (let [decoded (conn-core/try-nil hub-pers/thaw-payload payload)]
        (when (and (map? decoded) (= :artifact-blob-chunk-res (:type decoded)))
          (when-let [req-id (:req-id decoded)]
            (when-let [^LinkedBlockingQueue q (get handlers req-id)]
              (.offer q decoded)
              true)))))))

(defn daemon-thread-factory
  "Internal helper."
  [^String tname]
  (reify ThreadFactory
    (newThread [_ r]
      (doto (Thread. ^Runnable r) (.setName tname) (.setDaemon true)))))

(def ^:private shared-http-executor
  (delay (Executors/newCachedThreadPool (daemon-thread-factory "bitecho-shared-http-client"))))

(def ^:private shared-http-client
  (delay
    (-> (HttpClient/newBuilder)
        (.connectTimeout (Duration/ofMillis 5000))
        (.followRedirects HttpClient$Redirect/NORMAL)
        (.executor @shared-http-executor)
        (.build))))

(def shared-http11-client
  "Internal helper."
  (delay
    (-> (HttpClient/newBuilder)
        (.version HttpClient$Version/HTTP_1_1)
        (.connectTimeout (Duration/ofMillis 5000))
        (.followRedirects HttpClient$Redirect/NORMAL)
        (.executor @shared-http-executor)
        (.build))))

(defn default-http-client
  "Returns the process-wide shared `java.net.http.HttpClient` instance (`BUG-SOAK-01`)."
  ^HttpClient []
  @shared-http-client)

(defn default-http11-client
  "Returns the process-wide shared HTTP/1.1 `java.net.http.HttpClient` instance (`BUG-SOAK-01`)."
  ^HttpClient []
  @shared-http11-client)

(defn http-send!
  "Shared JVM `java.net.http.HttpClient` request builder & sender."
  [{:keys [client url method headers body timeout-ms as]
    :or {method :get timeout-ms 15000 as :string}}]
  (let [bldr (-> (HttpRequest/newBuilder (URI/create (str url)))
                 (.timeout (Duration/ofMillis (long timeout-ms))))]
    (doseq [[k v] headers :when (some? v)]
      (.header bldr (str k) (str v)))
    (case method
      :get (.GET bldr)
      :post (.POST bldr (cond
                          (bytes? body) (HttpRequest$BodyPublishers/ofByteArray ^bytes body)
                          (string? body) (HttpRequest$BodyPublishers/ofString ^String body StandardCharsets/UTF_8)
                          :else (HttpRequest$BodyPublishers/noBody)))
      (.GET bldr))
    (.send ^HttpClient (or client (default-http-client))
           (.build bldr)
           (if (= :bytes as)
             (HttpResponse$BodyHandlers/ofByteArray)
             (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8)))))

(def default-udp-rcvbuf-bytes
  "Default 4 MB UDP socket receive buffer size (`DIAG-SOAK-03`)."
  4194304)

(defn configure-udp-receive-buffer!
  "Configures `SO_RCVBUF` on a `DatagramChannel`, `DatagramSocket`, or `clj-datachannel` node map
   to `buf-bytes` (default 4 MB / `4194304` bytes, `DIAG-SOAK-03`). Never throws."
  ([target]
   (configure-udp-receive-buffer! target default-udp-rcvbuf-bytes))
  ([target ^long buf-bytes]
   (let [sz (int (max 65536 buf-bytes))]
     (try
       (cond
         (instance? DatagramChannel target)
         (do (.setOption ^DatagramChannel target StandardSocketOptions/SO_RCVBUF (Integer/valueOf sz))
             true)

         (instance? java.net.DatagramSocket target)
         (do (.setReceiveBufferSize ^java.net.DatagramSocket target sz)
             true)

         (and (map? target) (instance? clojure.lang.IDeref (:channel target)) @(:channel target))
         (configure-udp-receive-buffer! @(:channel target) sz)

         (and (map? target) (:channel target))
         (configure-udp-receive-buffer! (:channel target) sz)

         :else false)
       (catch Throwable _ false)))))

(def build-one-shot-cmd-map
  "Constructs a JSON command map from parsed CLI arguments via shared `bitecho.light-node.args`."
  (fn [verb args]
    (light-args/build-one-shot-cmd-map
     verb args
     {:parse-json parse-json-safe
      :file-exists? #(.exists (io/file %))
      :read-utf8! (partial conn-core/try-nil slurp)
      :read-hex! #(try (basalt/bytes->hex (Files/readAllBytes (.toPath (io/file %)))) (catch Exception _ nil))})))

(def parse-light-node-args
  "Parses light-node command line arguments via shared `bitecho.light-node.args`."
  (fn
    ([args]
     (parse-light-node-args args #(System/getenv %)))
    ([args getenv-fn]
     (light-args/parse-light-node-args
      args
      {:getenv getenv-fn
       :default-state-dir (str (System/getProperty "user.home") "/.bitecho/light-node")
       :build-cmd-map-fn build-one-shot-cmd-map
       :default-verb "get"}))))

(def light-state-async-executor
  "Internal helper."
  (delay (Executors/newSingleThreadExecutor (daemon-thread-factory "bitecho-light-state-async-io"))))

(defn record-state-save-latency!
  "BIP-025 §5.3 / F3: Records `save-ms` and `state-bytes` into `jvm-light-runtime-atom` `:telemetry`,
   emitting counted `:state-save-slow` diagnostic when exceeding threshold."
  ([save-ms state-bytes] (record-state-save-latency! save-ms state-bytes nil))
  ([save-ms state-bytes state-atom]
   (let [tm (:telemetry @jvm-light-runtime-atom)
         warn-ms (schema/long0 (get-in tm [:warn-thresholds :state-save-ms]) (:state-save-ms status-core/default-latency-thresholds))
         [next-ring effs] (status-core/record-latency-sample
                           (:state-save-ms tm)
                           save-ms
                           {:max-samples status-core/default-latency-ring-max
                            :warn-ms warn-ms
                            :diag-reason :state-save-slow})]
     (swap! jvm-light-runtime-atom
            update :telemetry
            (fn [m]
              (cond-> (assoc m :state-save-ms next-ring :state-bytes (schema/long0 state-bytes))
                (seq effs) (fx/record-diag :state-save-slow))))
     (when (and state-atom (seq effs))
       (conn-core/inc-diag! state-atom :state-save-slow))
     effs)))

(def record-ctl-latency!
  "Delegates to canonical `bitecho.shell.light-node-shared/record-ctl-latency!`."
  (fn
    ([ctl-ms] (ln-shared/record-ctl-latency! jvm-light-runtime-atom ctl-ms nil nil))
    ([ctl-ms state-atom] (ln-shared/record-ctl-latency! jvm-light-runtime-atom ctl-ms state-atom nil))
    ([ctl-ms state-atom warn-ms-override]
     (ln-shared/record-ctl-latency! jvm-light-runtime-atom ctl-ms state-atom warn-ms-override))))

(defn sample-jvm-os-fd-telemetry
  "Samples current process open FD count (`/proc/self/fd`) and soft NOFILE limit
   (`/proc/self/limits`) on Linux, returning `{:open_fds n :fd_limit_soft m :fd_utilization_pct pct}`
   or `nil` when unavailable."
  []
  (let [open-fds (try
                   (let [f (io/file "/proc/self/fd")]
                     (when (.isDirectory f)
                       (let [entries (.list f)]
                         (when entries (alength entries)))))
                   (catch Exception _ nil))
        limits-txt (try
                     (let [f (io/file "/proc/self/limits")]
                       (when (.exists f) (slurp f)))
                     (catch Exception _ nil))
        fd-limit-soft (:soft (status-core/parse-proc-self-limits-nofile limits-txt))
        fd-util (status-core/compute-fd-utilization-pct open-fds fd-limit-soft)]
    (when (or (number? open-fds) (number? fd-limit-soft))
      {:open_fds open-fds
       :fd_limit_soft fd-limit-soft
       :fd_utilization_pct fd-util})))

(defn check-jvm-fd-pressure!
  "Evaluates live process FD utilization via `ln-shared/check-fd-pressure!`."
  [state-atom event-out]
  (ln-shared/check-fd-pressure! jvm-light-runtime-atom [:telemetry] state-atom event-out (sample-jvm-os-fd-telemetry)))

(def ^:private process-binary-sha256
  "BIP-059 Phase A Hygiene (Prism 145): Cached SHA-256 of the running JVM uberjar file
   computed once on first `ctl status` call (0 atoms, 0 per-request disk I/O)."
  (delay
    (try
      (when-let [loc (some-> (class (fn [])) .getProtectionDomain .getCodeSource .getLocation)]
        (let [f (io/file (.toURI loc))]
          (when (and (.exists f) (.isFile f))
            (let [md (java.security.MessageDigest/getInstance "SHA-256")
                  buf (byte-array 65536)]
              (with-open [in (io/input-stream f)]
                (loop []
                  (let [n (.read in buf)]
                    (when (pos? n)
                      (.update md buf 0 n)
                      (recur)))))
              (basalt/bytes->hex (.digest md))))))
      (catch Exception _ nil))))

(def build-light-runtime-ctx
  "BIP-025 F3 / BIP-026 S6.1: Projects live `jvm-light-runtime-atom` `:telemetry` into
   `runtime-ctx` for `status-core/render-status` (`bitecho.status/v1`)."
  (fn []
    (let [tm (:telemetry @jvm-light-runtime-atom)
          state-dir (or (:state-dir tm) ".")
          disk-idx-bytes (try
                           (let [f (io/file (str state-dir) "cache" "index.fressian")]
                             (when (.exists f) (.length f)))
                           (catch Exception _ nil))
          host-free (try (.getUsableSpace (io/file state-dir)) (catch Exception _ nil))]
      (assoc (light-rt/build-base-storage-telemetry
              tm
              {:disk-idx-bytes disk-idx-bytes
               :host-free-bytes (when (integer? host-free) host-free)
               :os-fd (sample-jvm-os-fd-telemetry)
               :binary-sha256 @process-binary-sha256})
             :runtime-root {:runtime :jvm
                            :phase (or (:conn-phase tm) :idle)
                            :generation (schema/long0 (:conn-generation tm) 1)
                            :pending_rpc_count (schema/long0 (:pending-rpc-count tm))}))))

(defn jvm-http-rpc-sender!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: JVM HTTP sender for signed binary Fressian
   storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
   `conn-core/decode-http-rpc-response`."
  [relay-endpoint ^bytes wire-bytes _rpc-req on-done]
  (try
    (let [resp (http-send! {:client @shared-http11-client :url relay-endpoint :method :post :timeout-ms 30000
                            :headers {"Content-Type" "application/octet-stream"} :body wire-bytes})]
      (on-done (conn-core/decode-http-rpc-response {:status (.statusCode resp) :body-map (parse-json-safe (.body resp))})))
    (catch Exception e
      (on-done (conn-core/decode-http-rpc-response {:error (.getMessage e)})))))

(defn synced-epoch-from-state
  "Returns positive synced consensus epoch from a light-node state map or atom, else nil."
  [state-or-atom]
  (when state-or-atom
    (let [st (if (instance? clojure.lang.IDeref state-or-atom) @state-or-atom state-or-atom)
          ep (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0)]
      (when (and (integer? ep) (pos? ep))
        (long ep)))))

(defn cold-epoch!
  "Internal helper."
  [client state-atom url]
  (discovery/fetch-cold-jvm-epoch!
   url
   {:client client
    :state-atom state-atom
    :on-diagnose! (if (instance? clojure.lang.IAtom state-atom)
                    #(conn-core/inc-diag! state-atom (:reason %))
                    discovery/log-cold-epoch-diag!)}))

(defn- apply-jvm-read-auth-headers
  "Signs strict v2 `X-Bitecho-Read-Epoch` + `X-Bitecho-Read-Sig` headers onto a
   `HttpRequest$Builder` when `rpc-pk`, `rpc-sk`, and positive `epoch` are available."
  ([^java.net.http.HttpRequest$Builder bldr rpc-pk rpc-sk method path subnet]
   (apply-jvm-read-auth-headers bldr rpc-pk rpc-sk method path subnet nil))
  ([^java.net.http.HttpRequest$Builder bldr rpc-pk rpc-sk method path subnet epoch]
   (when (and epoch (schema/non-blank-str? rpc-pk) (bytes? rpc-sk))
     (let [ts (System/currentTimeMillis)
           nonce (str ts "-" (java.util.UUID/randomUUID))
           hdrs (core-infra/sign-http-read-auth
                 rpc-sk rpc-pk
                 {:method method
                  :path path
                  :subnet subnet
                  :epoch epoch
                  :nonce nonce})]
       (doseq [[k v] hdrs]
         (.header bldr (str k) (str v)))))
   bldr))

(defn send-jvm-signed-get!
  "Sends a signed HTTP GET with strict v2 `X-Bitecho-Read-Epoch` auth (cold-boot fetches
   epoch from `/statusz?format=json` when unsynced)."
  [^HttpClient client state-atom url rpc-pk rpc-sk path subnet timeout-ms body-handler]
  (let [has-creds? (and (schema/non-blank-str? rpc-pk) (bytes? rpc-sk))
        ep (or (synced-epoch-from-state state-atom)
               (when has-creds? (cold-epoch! client state-atom url)))
        bldr (-> (HttpRequest/newBuilder (URI/create url))
                 (.timeout (Duration/ofMillis (long timeout-ms)))
                 (.GET))]
    (apply-jvm-read-auth-headers bldr rpc-pk rpc-sk "GET" path subnet ep)
    (.send client (.build bldr) body-handler)))

(def save-light-state!
  "Persists sanitized light-node state via cross-platform Fressian (`state.fressian`)
   with atomic move and 0600 permissions, delegating to `conn-core/save-light-state-sync!`."
  (fn [state-file state]
    (conn-core/save-light-state-sync!
     state-file state
     {:on-deferred! #(swap! jvm-light-runtime-atom update :telemetry fx/record-diag :state-save-deferred-pending-migration)
      :write-atomic! (fn [sf ^bytes encoded]
                       (locking light-state-save-lock
                         (let [t0 (System/currentTimeMillis)]
                           (write-atomic-fsync! (.getAbsolutePath (io/file sf)) encoded)
                           (record-state-save-latency! (max 0 (- (System/currentTimeMillis) t0)) (alength encoded)))))})))

(defn get-light-state-load-diagnostics
  "Returns counted diagnostic counters recorded during light-node state loading."
  []
  (:load-diagnostics @jvm-light-runtime-atom))

(defn cache-blobs-root
  "Internal helper."
  [state-dir]
  (io/file (str state-dir) "cache" "blobs"))

(defn- cache-index-file
  [state-dir]
  (io/file (str state-dir) "cache" "index.fressian"))

(def ^:private jvm-sync-cache-io
  {:join-blob-path (fn [sd s c] (.getAbsolutePath (io/file (cache-blobs-root sd) s c)))
   :join-index-path (fn [sd] (.getAbsolutePath (cache-index-file sd)))
   :exists? #(.exists (io/file %))
   :file-size #(.length (io/file %))
   :read-bytes! #(Files/readAllBytes (.toPath (io/file %)))
   :write-atomic! (fn [p ^bytes bs] (write-atomic-fsync! (str p) bs))
   :delete-file! (fn [p] (let [f (io/file p)] (when (.exists f) (io/delete-file f true) true)))})

(def write-cache-blob!
  "BIP-025 §2.1: Atomically writes raw blob bytes to `<state-dir>/cache/blobs/<2>/<cid>` (`0600`)
   via `light-rt/write-cache-blob-sync!`."
  (fn [state-dir cid ^bytes bs]
    (light-rt/write-cache-blob-sync! state-dir cid bs jvm-sync-cache-io)))

(def save-cache-index!
  "BIP-025 §2.2 (Axiom A2): Atomically persists `<state-dir>/cache/index.fressian` (`0600`)
   via `light-rt/save-cache-index-sync!`."
  (fn [state-dir cache-index]
    (light-rt/save-cache-index-sync! state-dir cache-index jvm-sync-cache-io)))

(def delete-cache-blob!
  "BIP-025 F1: Unlinks an evicted CID from `<state-dir>/cache/blobs/<2>/<cid>` via `light-rt/delete-cache-blob-sync!`."
  (fn [state-dir cid]
    (when-let [r (light-rt/delete-cache-blob-sync! state-dir cid jvm-sync-cache-io)]
      (select-keys r [:ok? :cid]))))

(defn exec-jvm-cas!
  "Internal helper."
  [default-state-dir fx]
  (case (:op fx)
    :put-chunk (write-cache-blob! (or (:state-dir fx) default-state-dir) (:cid fx) (:bytes fx))
    :delete-chunk (delete-cache-blob! (or (:state-dir fx) default-state-dir) (:cid fx))
    nil))

(defn- post-jvm-json-15s!
  [url body-map done]
  (done
   (try
     (let [resp (http-send! {:client @shared-http11-client :url url :method :post
                             :headers {"Content-Type" "application/json"} :body (json/write-str body-map)})]
       {:status (.statusCode resp) :body (.body resp)})
     (catch Exception e
       {:error (or (.getMessage e) "faucet-http-error")}))))

(defn handle-jvm-faucet-claim!
  "BIP-038 onboarding DX (JVM): Delegates to `conn-core/handle-faucet-claim!`."
  [cmd-map state-atom identity]
  (call-sync-cb!
   #(conn-core/handle-faucet-claim!
     cmd-map state-atom identity {:post-json! post-jvm-json-15s! :parse-json json/read-str} %)))

(defn post-directory-register!
  "BIP-037 Wave 3 F4 (JVM): Delegates to `conn-core/post-directory-register!`."
  [eff relay-url]
  (call-sync-cb!
   #(conn-core/post-directory-register!
     eff relay-url {:post-json! post-jvm-json-15s! :parse-json json/read-str} %)))

(defn load-or-rebuild-cache-index!
  "BIP-025 §2.2 (Axiom A2): Loads `<state-dir>/cache/index.fressian` or, if missing/corrupt,
   scans `<state-dir>/cache/blobs/<2>/<cid>`, invokes pure `cache/rebuild-index-from-disk`,
   writes a fresh `cache/index.fressian`, and returns `{:cache-index idx :effects [...]}`."
  ([state-dir core-state] (load-or-rebuild-cache-index! state-dir core-state nil))
  ([state-dir core-state _opts]
   (let [idx-f (cache-index-file state-dir)
         pinned (set (or (:pinned-cids core-state) #{}))
         active (core-record/collect-state-pinned-cids core-state)
         loaded (when (.exists idx-f)
                  (try
                    (let [raw (Files/readAllBytes (.toPath idx-f))
                          dec-idx (when (pos? (alength raw)) (fressian/decode-local-persistence-wire raw))]
                      (when (and (map? dec-idx)
                                 (= cache/cache-index-schema-version (:schema dec-idx))
                                 (map? (:entries dec-idx)))
                        dec-idx))
                    (catch Exception _ nil)))]
     (if loaded
       {:cache-index (cache/reclassify-tiers loaded pinned active) :effects []}
       (let [root (cache-blobs-root state-dir)
             disk-entries (if (.exists root)
                            (for [^java.io.File f (file-seq root)
                                  :when (.isFile f)
                                  :when (not (str/ends-with? (.getName f) ".tmp"))]
                              {:cid (.getName f)
                               :size-bytes (.length f)
                               :mtime-ms (.lastModified f)})
                            [])
             rebuilt (cache/rebuild-index-from-disk (vec disk-entries)
                                                    {:pinned-cids pinned
                                                     :active-pointer-cids active})]
         (try (save-cache-index! state-dir (:cache-index rebuilt)) (catch Exception _ nil))
         rebuilt)))))

(def migrate-legacy-state-file!
  "BIP-025 §2.4: Crash-safe, idempotent extract-before-compact migration of legacy bloated `state.fressian`,
   delegating to `light-rt/migrate-legacy-state-file!`."
  (fn
    ([state-file decoded-state] (migrate-legacy-state-file! state-file decoded-state nil))
    ([state-file decoded-state opts]
     (light-rt/migrate-legacy-state-file!
      state-file decoded-state opts
      {:parent-dir #(or (.getParent (io/file %)) ".")
       :host-free-bytes #(try (.getUsableSpace (io/file %)) (catch Exception _ nil))
       :bytes-length (fn [^bytes bs] (alength bs))
       :file-size (fn [sf] (let [f (io/file sf)] (if (.exists f) (.length f) 0)))
       :write-cache-blob! write-cache-blob!
       :save-cache-index! save-cache-index!
       :write-state-atomic! (fn [sf bs] (write-atomic-fsync! (str sf) bs))
       :inc-diag! (fn [k] (swap! jvm-light-runtime-atom update-in [:load-diagnostics k] inc0))}))))

(def load-or-create-light-identity!
  "Loads or creates persistent light-node identity in state-dir via `conn-core/normalize-keystore-opts`."
  (fn
    ([state-dir] (load-or-create-light-identity! state-dir {}))
    ([state-dir opts]
     (let [id-data (identity/load-key-provider-identity! state-dir :light-node (conn-core/normalize-keystore-opts opts))]
       (when (false? (:ok? id-data))
         (let [err (or (:error id-data) :keystore-unlock-failed)
               hint (:hint id-data)]
           (throw (ex-info (str "Keystore load failed: " (name err) (when hint (str " — " hint)))
                           (cond-> {:error err
                                    :diagnostics (:diagnostics id-data)}
                             (:detail id-data) (assoc :detail (:detail id-data))
                             hint (assoc :hint hint))))))
       (assoc id-data :privkey-bytes (if-let [kp-m (:keypair id-data)]
                                       (:private kp-m)
                                       (basalt/hex->bytes (:privkey-hex id-data))))))))

(defn jvm-artifact-base-url
  "Internal helper."
  [relay-base-url]
  (-> (str (or relay-base-url "https://ns1.bitecho.org"))
      (str/replace #"/relay/v1/?$" "")
      (str/replace #"/+$" "")))

(defn restore-encrypted-backup!
  "Row 6 encrypted backup restore helper via `conn-core/restore-encrypted-backup`."
  [opts]
  (conn-core/restore-encrypted-backup opts))

(defn apply-jvm-startup-diagnostics!
  "Internal helper."
  [initial-state identity load-diags]
  (let [{:keys [all-diags state]} (light-rt/apply-startup-diagnostics-to-state initial-state identity load-diags)]
    (doseq [d all-diags]
      (err-json! {"event" "diagnostic"
                  "reason" (name (or (:reason d) :unknown))
                  "detail" (or (:detail d) (:path d) "")}))
    state))

(defn jvm-relay-opts-and-cbs
  "Internal helper."
  [client relay-url opts extra-cbs]
  (let [sa (:state-atom opts)
        poll-ep (or (:poll-epoch opts) (:poll_epoch opts)
                    (when sa (synced-epoch-from-state sa))
                    (cold-epoch! client sa relay-url))]
    [(cond-> (or opts {}) poll-ep (assoc :poll-epoch poll-ep))
     (merge {:bytes-pred bytes?
             :bytes->hex basalt/bytes->hex
             :now-ms #(System/currentTimeMillis)
             :gen-nonce #(basalt/bytes->hex (crypto/random-bytes 16))}
            extra-cbs)]))

(defn- jvm-oneshot-dc-io
  [make-callbacks-fn]
  (let [res-promise (promise)]
    {:build-node-config (fn [id n o] (light-rt/build-validator-node-config id n o (crypto/generate-random-ice-creds)))
     :create-node api/create-node
     :build-remote-sdp (fn [n o] (light-rt/build-validator-remote-sdp n o identity/normalize-fingerprint #(light-args/resolve-proxy-url nil)))
     :make-callbacks (fn [client-node _settle!] (make-callbacks-fn client-node #(deliver res-promise %)))
     :start-tcp! api/start-tcp!
     :start-udp! (fn [n sdp cbs] (api/start! n sdp cbs) (configure-udp-receive-buffer! n))
     :set-max-message-size! api/set-max-message-size!
     :close! api/close!
     :await-result! (fn [ms] (try (deref res-promise (long ms) nil) (catch InterruptedException _ nil)))}))

(def query-validator-chain-state!
  "Dials a single validator node over Port 5010/DTLS via `light-rt/dial-validator-oneshot-dc!`."
  (fn [identity node pubkey privkey-bytes opts]
    (let [nonce (or (:nonce opts) (str (System/currentTimeMillis) "-" (java.util.UUID/randomUUID)))]
      (call-sync-cb!
       (fn [done]
         (light-rt/dial-validator-oneshot-dc!
          identity node opts
          (jvm-oneshot-dc-io
           (fn [client-node deliver-fn]
             (ln-shared/make-chain-state-query-callbacks
              client-node identity pubkey privkey-bytes nonce deliver-fn
              {:api-send! api/send! :bytes-pred bytes?
               :env2-wrap-opts (conn-core/build-outbound-env2-opts
                                (:state-atom opts) identity opts
                                {:peer-id (or (:id node) (:peer-id opts) (:relay-url opts) (:http-url opts))})})))
          done))))))

(def fetch-directory-descriptor!
  "Fetches and parses a directory descriptor for nickname under domain via `ln-shared/*`."
  (fn
    ([domain nickname] (fetch-directory-descriptor! domain nickname nil))
    ([domain nickname opts]
     (if-let [custom-fetcher (:directory-fetcher opts)]
       (light-rt/resolve-custom-directory-fetcher custom-fetcher domain nickname)
       (let [{eff-domain :domain eff-nick :nickname} (light-rt/resolve-directory-target domain nickname)
             client (or (:http-client opts) (default-http-client))]
         (ln-shared/fetch-directory-descriptor-http-fallback!
          eff-domain eff-nick opts
          {:http-get-string!
           (fn [^String u timeout-ms on-body]
             (on-body
              (try
                (let [resp (http-send! {:client client :url u :timeout-ms timeout-ms})]
                  (when (= 200 (.statusCode resp)) (.body resp)))
                (catch Exception _ nil))))
           :read-local-file (fn [nick]
                              (let [f (io/file "devnet/directory" (str nick ".json"))]
                                (when (.exists f) (slurp f))))}
          clojure.core/identity))))))

(defn infer-bootstrap-relay-url
  "Internal helper."
  [bootstrap opts]
  (when (and (nil? (:inband-snapshot-fetcher opts))
             (nil? (:accountz-fetcher opts))
             (not (false? (:use-relay-fast-path? opts))))
    (let [u (or (:relay-url bootstrap)
                (get-in bootstrap [:relay :url])
                (first (:https-relay-urls bootstrap))
                (when (some #(contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} (:ip %))
                            (vals (:nodes bootstrap)))
                  "https://ns1.bitecho.org"))]
      (when (schema/non-blank-str? u)
        u))))

(def query-validator-statusz!
  "Dials a single validator/relay node over Port 5010/DTLS on JVM via `light-rt/dial-validator-oneshot-dc!`."
  (fn [identity node req opts]
    (call-sync-cb!
     (fn [done]
       (light-rt/dial-validator-oneshot-dc!
        identity node opts
        (jvm-oneshot-dc-io
         (fn [client-node deliver-fn]
           (ln-shared/make-statusz-query-callbacks
            client-node identity req deliver-fn
            {:api-send! api/send! :bytes-pred bytes?
             :env2-wrap-opts (conn-core/build-outbound-env2-opts
                              (:state-atom opts) identity opts
                              {:peer-id (or (:id node) (:peer-id opts) (:relay-url opts) (:http-url opts))})})))
        done)))))

(def init-conn-state
  "Canonical alias for `conn-core/init-conn-state` bound to `:jvm-light-node`."
  (partial conn-core/init-conn-state :jvm-light-node))

(def apply-conn-event!
  "Canonical JVM light-node `apply-conn-event!` with lifecycle handlers wired (`Vector 2356`)."
  (ln-shared/make-light-node-apply-conn-event! :jvm-light-node #(api/close! %)))

(def discover-peer-transports!
  "Canonical alias for `bitecho.shell.light-node-shared/discover-peer-transports!` (`BIP-042` Stage 1)."
  (partial ln-shared/discover-peer-transports! apply-conn-event!))

(def conn-diagnostics-summary
  "Constructs diagnostic summary map from a connection state map via `light-rt/conn-diagnostics-summary`."
  (fn [conn]
    (light-rt/conn-diagnostics-summary
     conn
     (fn [eng]
       {:dtls-version (dtls/negotiated-version eng)
        :dtls-group (dtls/negotiated-group eng)}))))

(defn record-jvm-runtime-root-telemetry!
  "BIP-039 Wave D (L1): Records live JVM connection phase, generation, and in-flight
   RPC count into `jvm-light-runtime-atom` `:telemetry` so `build-light-runtime-ctx` projects live
   `:runtime-root` state instead of idle defaults."
  [{:keys [conn-phase conn-generation pending-rpc-count]}]
  (swap! jvm-light-runtime-atom
         update :telemetry
         (fn [tm]
           (cond-> (or tm {})
             (some? conn-phase) (assoc :conn-phase conn-phase)
             (some? conn-generation) (assoc :conn-generation (long conn-generation))
             (some? pending-rpc-count) (assoc :pending-rpc-count (long pending-rpc-count))))))

(def sync-conn-diagnostics!
  "Internal helper."
  (fn [state-atom conn-atom]
    (light-rt/sync-conn-diagnostics!
     state-atom conn-atom
     {:runtime :jvm
      :on-telemetry! record-jvm-runtime-root-telemetry!})))

(defn send-all-envelopes-async!
  "CPS-compatible envelope sender for `handle-serve-line!` (`BUG-JVM-CTL-PUT-RELAY-SEND-FAILED`).
   For `:http-relay` connections, preserves structured classification maps
   (`{:ok? false :permanent? true :error ... :status ...}`) so semantic 4xx rejections
   surface the upstream error without tearing down a healthy relay transport."
  [conn envs cb]
  (let [sfn (:send-fn conn)]
    (cond
      (or (nil? sfn) (empty? envs))
      (cb (boolean (light-rt/send-all-envelopes! sfn envs)))

      (or (= :http-relay (:transport conn))
          (= :http-relay (:validator-id conn)))
      (loop [rem (vec envs)
             all-ok? true
             first-err nil]
        (if (empty? rem)
          (cb (if all-ok?
                true
                (or first-err false)))
          (let [res (call-sync-cb!
                     (fn [done]
                       (try
                         (sfn (first rem) done)
                         (catch clojure.lang.ArityException _
                           (done {:ok? (boolean (sfn (first rem)))})))))
                ok? (if (map? res) (true? (:ok? res)) (true? res))
                perm? (and (map? res) (true? (:permanent? res)))]
            (if (and (not ok?) perm?)
              (cb res)
              (recur (rest rem)
                     (and all-ok? ok?)
                     (or first-err (when (and (not ok?) (map? res)) res)))))))

      :else
      (cb (boolean (light-rt/send-all-envelopes! sfn envs))))))

(defn attempt-proactive-reconnect!
  "Attempts reconnect-fn up to max-attempts times with bounded exponential backoff until successful or exhausted."
  [reconnect-fn opts]
  (let [max-attempts (schema/long0 (:reconnect-max-attempts opts) 3)
        backoff-ms (schema/long0 (:reconnect-backoff-ms opts))]
    (loop [attempt 0]
      (let [res (reconnect-fn)]
        (if (or (:ok? res) (>= (inc attempt) max-attempts))
          res
          (do
            (when (pos? backoff-ms)
              (let [sleep-ms (min (* backoff-ms (long (Math/pow 2 attempt))) 10000)]
                (try (Thread/sleep sleep-ms) (catch Exception _ nil))))
            (recur (inc attempt))))))))

(def append-event-jsonl!
  "Appends a single JSON object line to events-out-path with a monotonic timestamp_ms via `light-rt/enrich-event-jsonl-record`."
  (fn [events-out-path data]
    (when (and (some? events-out-path) (not (str/blank? (str events-out-path))) (map? data))
      (locking events-out-write-lock
        (let [f (io/file events-out-path)
              parent (.getParentFile f)
              _ (when parent (.mkdirs parent))
              enriched (light-rt/enrich-event-jsonl-record data (System/currentTimeMillis))]
          (spit f (str (json/write-str enriched) "\n") :append true))))))

(def emit-json-line!
  "Writes a data object as a JSON line to the dedicated print writer, and optionally mirrors to events-out-path."
  (fn
    ([^PrintWriter writer data] (emit-json-line! writer data nil nil))
    ([^PrintWriter writer data events-out-path] (emit-json-line! writer data events-out-path nil))
    ([^PrintWriter writer data events-out-path state-atom]
     (when writer
       (.println writer ^String (json/write-str data))
       (.flush writer))
     (ln-shared/emit-events-out-with-diagnostics!
      events-out-path data append-event-jsonl!
      #(swap! jvm-light-runtime-atom update :events-out-error-count inc0)
      state-atom
      (fn [^Exception e]
        (binding [*out* *err*]
          (println (str "WARN: append-event-jsonl! failed for " events-out-path ": " (.getMessage e)))))))))

(def read-new-cmd-file-lines!
  "Reads newly appended complete UTF-8 lines or balanced JSON objects from cmd-file-path
   starting at byte offset via `conn-core/read-new-cmd-file-lines!`."
  (fn [cmd-file-path ^long offset]
    (conn-core/read-new-cmd-file-lines!
     cmd-file-path offset
     {:exists? #(.exists (io/file %))
      :file-size #(.length (io/file %))
      :parse-chunk conn-core/parse-cmd-file-chunk
      :read-chunk! (fn [p safe-off rem]
                     (with-open [raf (RandomAccessFile. (io/file p) "r")]
                       (.seek raf (long safe-off))
                       (let [buf (byte-array (int rem))
                             read-n (.read raf buf 0 (int rem))]
                         {:read-n read-n
                          :byte-at #(aget buf (int %))
                          :slice-utf8 #(String. buf (int %1) (int (- %2 %1)) StandardCharsets/UTF_8)
                          :utf8-len #(alength (.getBytes ^String % StandardCharsets/UTF_8))})))})))

(defn jvm-file-key-and-size
  "Internal helper."
  [path-str]
  (let [f (io/file (str path-str))]
    (when (.exists f)
      (try
        (let [^BasicFileAttributes attrs (Files/readAttributes (.toPath f)
                                                               BasicFileAttributes
                                                               (into-array LinkOption []))]
          {:ino (.fileKey attrs)
           :size (.size attrs)})
        (catch Exception _
          {:ino nil :size (.length f)})))))

(defn jvm-read-cmd-file-lines-with-ino!
  "Internal helper."
  [cmd-file-path cursor]
  (cli/read-lines-with-ino-adapter!
   cmd-file-path cursor
   {:stat-meta jvm-file-key-and-size
    :read-lines! read-new-cmd-file-lines!}))

(def build-p2p-link-bind-envelope
  "Canonical alias for `bitecho.hub.messaging/build-p2p-link-bind-envelope`."
  hub-msg/build-p2p-link-bind-envelope)

(defn init-p2p-dial-cells!
  "Internal helper."
  []
  (let [r (rt-adapter/make-io-cell {:assigned-gen nil :on-close-fired? false})]
    (mapv #(rt-adapter/make-atom-cursor r [%]) [:assigned-gen :on-close-fired?])))

(defn put-bounded-light-ice-pwd!
  "BIP-028 Phase 3: Bounded FIFO (max 512) admission into light-node `peer-ice-pwds`."
  [pwds-atom ufrag pwd owner state-atom]
  (when pwds-atom
    (doseq [d (kernel-exec/swap-transition!
               pwds-atom
               #(core-infra/put-bounded-peer-ice-pwd % ufrag pwd owner 512))]
      (when (and state-atom (:reason d))
        (conn-core/inc-diag! state-atom (:reason d))))))

(defn sanitize-p2p-diagnostic-info
  "Pure Wave 14A sanitizer ensuring zero raw IPv4/IPv6 addresses enter JVM P2P/STUN diagnostics."
  [info]
  (let [redact-str (fn [s]
                     (-> (str s)
                         (str/replace #"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b" "[redacted-ip]")
                         (str/replace #"\[[0-9a-fA-F:]{2,}\](?::\d{1,5})?" "[redacted-ip]")
                         (str/replace #"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b" "[redacted-ip]")))]
    (if-not (map? info)
      {}
      (reduce-kv
       (fn [acc k v]
         (if (contains? #{:host :ip :address :remote-ip :transport-ip :srflx-ip :lan-ip} k)
           acc
           (assoc acc k (if (string? v) (redact-str v) v))))
       {}
       info))))

(defn resolve-p2p-ingress-ports
  "Pure Wave 14A port resolver (`GAP-JVM-P2P-UDP-ICE-LITE-PARITY`):
   Decouples `:p2p-udp-port` from `:ingress-tcp-port` (falling back to valid TCP port ONLY when
   `:p2p-udp-port` is nil), validates `[0..65535]`, and prevents collisions with `:reserved-udp-ports`
   / `:mesh-udp-port`. Returns `{:tcp-port int :udp-port int :diagnostics [...]}`."
  [opts]
  (let [raw-tcp (:ingress-tcp-port opts)
        raw-udp (:p2p-udp-port opts)
        reserved (into #{}
                       (filter #(and (integer? %) (pos? (long %))))
                       (concat (or (:reserved-udp-ports opts) [])
                               (when (some? (:mesh-udp-port opts)) [(:mesh-udp-port opts)])))
        [tcp-port tcp-diags]
        (cond
          (nil? raw-tcp) [0 []]
          (and (integer? raw-tcp) (<= 0 (long raw-tcp) 65535)) [(int raw-tcp) []]
          :else [0 [{:fx/type :fx/diagnose :reason :tcp-port-invalid :port raw-tcp}]])
        effective-raw-udp (if (some? raw-udp) raw-udp tcp-port)
        [udp-port udp-diags]
        (cond
          (nil? effective-raw-udp) [0 []]
          (not (and (integer? effective-raw-udp) (<= 0 (long effective-raw-udp) 65535)))
          [0 [{:fx/type :fx/diagnose :reason :udp-port-invalid :port effective-raw-udp}]]
          (and (pos? (long effective-raw-udp)) (contains? reserved (int effective-raw-udp)))
          [0 [{:fx/type :fx/diagnose :reason :udp-port-collision :port (int effective-raw-udp)}]]
          :else [(int effective-raw-udp) []])]
    {:tcp-port tcp-port
     :udp-port udp-port
     :diagnostics (into tcp-diags udp-diags)}))

(def probe-stun-srflx!
  "Probes Bitecho bootstrap STUN servers (`[{:host :port}]`) over UDP via `light-rt/probe-stun-srflx!`."
  (fn
    ([stun-servers opts] (probe-stun-srflx! stun-servers opts nil))
    ([stun-servers opts cb]
     (let [state-atom (:state-atom opts)
           rng (SecureRandom.)
           eff-opts (assoc opts :timeout-ms (int (max 50 (schema/long0 (:timeout-ms opts) 1500))))
           res (call-sync-cb!
                (fn [done]
                  (light-rt/probe-stun-srflx!
                   stun-servers eff-opts
                   {:probe-one!
                    (fn [{:keys [host port]} timeout-ms on-one]
                      (on-one
                       (try
                         (let [tx-id (byte-array 12)
                               _ (.nextBytes rng tx-id)
                               req-bytes ^bytes (stun-proto/encode-binding-request tx-id)]
                           (with-open [sock (DatagramSocket.)]
                             (.setSoTimeout sock (int timeout-ms))
                             (let [addr (InetAddress/getByName (str host))
                                   send-pkt (DatagramPacket. req-bytes (alength req-bytes) addr (int port))
                                   recv-buf (byte-array 512)
                                   recv-pkt (DatagramPacket. recv-buf (alength recv-buf))]
                               (.send sock send-pkt)
                               (.receive sock recv-pkt)
                               (let [resp-bytes (Arrays/copyOf (.getData recv-pkt) (.getLength recv-pkt))
                                     dec-res (stun-proto/decode-binding-response resp-bytes tx-id)]
                                 (if (:ok? dec-res)
                                   (assoc dec-res :server {:port (int port)})
                                   {:ok? false :error (or (:error dec-res) :stun-invalid-response)})))))
                         (catch Exception _ {:ok? false :error :stun-timeout}))))
                    :on-all-failed!
                    (fn [n]
                      (when state-atom
                        (light-rt/record-conn-diagnostic! state-atom :stun-gather-failed
                                                          (sanitize-p2p-diagnostic-info {:servers n}))))}
                   done)))]
       (when cb (cb res))
       res))))

(defn cps "Internal helper." [f] (fn [& args] ((last args) (apply f (butlast args)))))

(defn err-cps "Internal helper." [f] (fn [& args] (binding [*out* *err*] ((last args) (apply f (butlast args))))))

(defn extract-pid "Internal helper." []
  (try
    (let [ph-cls (Class/forName "java.lang.ProcessHandle")
          curr-m (.getMethod ph-cls "current" (into-array Class []))
          ph (.invoke curr-m nil (into-array Object []))
          pid-m (.getMethod ph-cls "pid" (into-array Class []))]
      (.invoke pid-m ph (into-array Object [])))
    (catch Exception _ 0)))

(defn normalize-ctl-request-map
  "Normalizes a control server request map, translating {\"argv\": [...]} into a command map."
  [req-map]
  (if-let [argv (let [a (schema/kget req-map "argv" :argv)] (when (sequential? a) a))]
    (let [raw-tokens (mapv str argv)
          global-valued #{"--state-dir" "--bootstrap" "--port" "--control-port"
                          "--ice-ufrag" "--ice-pwd" "--events-out" "--cmd-file" "--transport"}
          global-bool #{"--auto-sync" "--no-auto-sync" "--autonomous"
                        "--auto-register-home-set" "--no-auto-register-home-set"}
          cleaned (loop [in raw-tokens out []]
                    (if-let [t (first in)]
                      (cond
                        (or (and (empty? out) (#{"light-node" "ctl"} t)) (global-bool t)) (recur (rest in) out)
                        (global-valued t) (recur (drop 2 in) out)
                        :else (recur (rest in) (conj out t)))
                      out))
          subverb (first cleaned)
          subargs (vec (rest cleaned))]
      (cond
        (not (schema/non-blank-str? subverb)) {"error" "missing-subverb"}
        (= subverb "wait-event") (build-one-shot-cmd-map "wait" subargs)
        :else
        (let [sync-flag? (some #(light-args/has-bool-flag? raw-tokens %) ["--sync" "--auto-sync"])
              m (build-one-shot-cmd-map subverb subargs)]
          (if (and sync-flag? (not (contains? m "sync")) (not (contains? m :sync))
                   (#{"account" "escrows"} (get m "cmd")))
            (assoc m "sync" true)
            m))))
    req-map))

(defn jvm-post-ctl-http!
  "Internal helper."
  [port token payload-map timeout-ms on-res]
  (try
    (let [resp (http-send! {:client (default-http11-client)
                            :url (str "http://127.0.0.1:" port "/ctl")
                            :method :post
                            :timeout-ms (max 1000 (schema/long0 timeout-ms 10000))
                            :headers {"Authorization" (str "Bearer " token)
                                      "Content-Type" "application/json"}
                            :body (json/write-str payload-map)})]
      (on-res {:ok? true :status (.statusCode resp) :body (.body resp)}))
    (catch Exception e
      (on-res {:ok? false :error (.getMessage e)}))))

(defn jvm-read-control-json
  "Internal helper."
  [state-dir]
  (let [cf (when state-dir (io/file state-dir "control.json"))]
    (when (and cf (.exists cf))
      (slurp-json-safe cf))))

(def detect-lan-ipv4
  "Finds the first up, non-loopback IPv4 host address, preferring site-local addresses, falling back to 127.0.0.1."
  (fn []
    (try
      (let [ifaces (enumeration-seq (java.net.NetworkInterface/getNetworkInterfaces))
            valid-addrs (for [iface ifaces
                              :when (and (.isUp iface) (not (.isLoopback iface)))
                              addr (enumeration-seq (.getInetAddresses iface))
                              :when (and (instance? java.net.Inet4Address addr) (not (.isLoopbackAddress addr)))]
                          addr)
            chosen (or (first (filter #(.isSiteLocalAddress ^java.net.InetAddress %) valid-addrs)) (first valid-addrs))]
        (if chosen (.getHostAddress ^java.net.InetAddress chosen) "127.0.0.1"))
      (catch Exception _ "127.0.0.1"))))

(defn default-pid-alive?
  "Internal helper."
  [pid]
  (try
    (when (and pid (pos? (long pid)))
      (let [ph (ProcessHandle/of (long pid))]
        (and (.isPresent ph) (.isAlive ^ProcessHandle (.get ph)))))
    (catch Exception _ false)))

(defn current-jvm-pid
  "Internal helper."
  ^long []
  (try
    (.pid (ProcessHandle/current))
    (catch Exception _ 1)))

(defn generate-lock-token
  "Internal helper."
  []
  (let [bytes (byte-array 8)]
    (.nextBytes (java.security.SecureRandom.) bytes)
    (apply str (map #(format "%02x" (bit-and % 0xff)) bytes))))

(defn- write-lock-exclusive!
  "OS-atomic CREATE_NEW write with POSIX 0600 permissions and fsync (`force(true)`).
   Returns `:created` or `:exists`."
  [^java.io.File lock-file payload-map]
  (let [path (.toPath lock-file)
        bytes (.getBytes (pr-str payload-map) StandardCharsets/UTF_8)]
    (try
      (with-open [ch (FileChannel/open path
                                       (into-array java.nio.file.OpenOption
                                                   [StandardOpenOption/CREATE_NEW
                                                    StandardOpenOption/WRITE]))]
        (try
          (Files/setPosixFilePermissions path (PosixFilePermissions/fromString "rw-------"))
          (catch UnsupportedOperationException _ nil))
        (let [buf (ByteBuffer/wrap bytes)]
          (while (.hasRemaining buf)
            (.write ch buf)))
        (.force ch true))
      :created
      (catch FileAlreadyExistsException _
        :exists))))

(defn- read-existing-lock-holder
  [lock-path ctrl-path]
  (let [lf (io/file lock-path)
        cf (io/file ctrl-path)]
    (ln-shared/read-existing-lock-holder
     (when (.exists lf) (try (edn/read-string (slurp lf)) (catch Exception _ nil)))
     (when (.exists cf) (slurp-json-safe cf)))))

(def jvm-serve-lock-io
  "Internal helper."
  {:ensure-dir! (fn [d] (let [f (io/file d)] (when-not (.exists f) (.mkdirs f))))
   :lock-path (fn [d] (.getAbsolutePath (io/file d "serve.lock")))
   :ctrl-path (fn [d] (.getAbsolutePath (io/file d "control.json")))
   :exists? (fn [p] (.exists (io/file p)))
   :read-lock-holder read-existing-lock-holder
   :read-edn (fn [p] (try (edn/read-string (slurp (io/file p))) (catch Exception _ nil)))
   :write-exclusive! (fn [p payload] (write-lock-exclusive! (io/file p) payload))
   :delete-file! (fn [p] (.delete (io/file p)))})

(def release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if owned by `expected-pid` (and `expected-token` when provided)."
  (fn
    ([state-dir] (release-serve-lock! state-dir nil nil))
    ([state-dir expected-pid] (release-serve-lock! state-dir expected-pid nil))
    ([state-dir expected-pid expected-token]
     (locking single-instance-lock-guard
       (rt-adapter/release-serve-lock! state-dir expected-pid expected-token jvm-serve-lock-io)))))

(defn inspect-lkg-recovery-marker-jvm
  "Verifies `<state-dir>/lkg-recovery.marker` hygiene (`Prism seq 51 L2`): non-symlink regular file,
   strict POSIX `0600` (`rw-------`), and syncable file descriptor + parent directory."
  [state-dir]
  (let [marker-file (io/file state-dir (:marker-filename state-root/lkg-recovery-marker-spec))
        marker-path (.toPath marker-file)
        nofollow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])]
    (if-not (Files/exists marker-path nofollow)
      {:present? false :marker-mode nil :marker-fsynced? false :marker-file marker-file}
      (let [regular? (Files/isRegularFile marker-path nofollow)
            symlink? (Files/isSymbolicLink marker-path)
            perms (try (Files/getPosixFilePermissions marker-path nofollow)
                       (catch Exception _ nil))
            mode-ok? (and regular?
                          (not symlink?)
                          (= perms #{PosixFilePermission/OWNER_READ PosixFilePermission/OWNER_WRITE}))
            fsync-ok? (try
                        (when mode-ok?
                          (with-open [ch (FileChannel/open marker-path
                                                           (into-array StandardOpenOption
                                                                       [StandardOpenOption/READ StandardOpenOption/WRITE]))]
                            (.force ch true))
                          true)
                        (catch Exception _ false))]
        {:present? true
         :marker-mode (if mode-ok? "0600" (if perms (PosixFilePermissions/toString perms) "non-regular"))
         :marker-fsynced? (boolean fsync-ok?)
         :marker-file marker-file}))))

(defn run-bounded-devops-process!
  "Executes a structured devops `plan` (`{:bin :argv :timeout-ms :max-bytes}`) via
   `ProcessBuilder` with a scrubbed minimal environment (`peer-rpc/scrub-subprocess-env`)
   and concurrent bounded stdout/stderr pipe draining to prevent >64 KiB pipe deadlocks (V-HH4-3)."
  [plan]
  (let [^java.util.List cmd-list (into [(:bin plan)] (:argv plan))
        pb (doto (ProcessBuilder. cmd-list) (.redirectErrorStream true))
        env-map (.environment pb)
        scrubbed (peer-rpc/scrub-subprocess-env (into {} env-map))
        _ (do (.clear env-map)
              (doseq [[k v] scrubbed] (.put env-map ^String k ^String v)))
        proc (.start pb)
        max-bytes (int (min 65536 (max 1 (schema/long0 (:max-bytes plan) 65536))))
        timeout-ms (schema/long0 (:timeout-ms plan) 10000)
        baos (ByteArrayOutputStream.)
        is (.getInputStream proc)
        close-is! #(try (.close is) (catch Exception _))
        reader-fut (future
                     (try
                       (let [buf (byte-array 4096)]
                         (loop [kept 0]
                           (let [n (.read is buf)]
                             (when-not (neg? n)
                               (let [rem (- max-bytes kept)
                                     take-n (if (pos? rem) (min n rem) 0)]
                                 (when (pos? take-n) (locking baos (.write baos buf 0 take-n)))
                                 (recur (+ kept take-n)))))))
                       (catch Exception _)
                       (finally (close-is!))))
        finished? (.waitFor proc timeout-ms TimeUnit/MILLISECONDS)]
    (if-not finished?
      (do (.destroyForcibly proc)
          (close-is!)
          (try (deref reader-fut 500 nil) (catch Exception _))
          {:ok? false :timeout? true})
      (let [drained? (try (not= ::timeout (deref reader-fut 2000 ::timeout))
                          (catch Exception _ false))
            _ (when-not drained? (close-is!))
            ^bytes raw-bytes (locking baos (.toByteArray baos))
            out (String. raw-bytes StandardCharsets/UTF_8)
            exit-code (.exitValue proc)]
        (if (zero? exit-code)
          {:ok? true :output out}
          {:ok? false :exit-code exit-code :output out})))))

(defn read-bounded-http-body
  "Reads UTF-8 HTTP request body up to `max-bytes`. Returns `{:ok? true :body str}` or `{:ok? false :bytes n}`."
  [^java.io.InputStream is max-bytes]
  (let [buf (byte-array 8192)
        baos (java.io.ByteArrayOutputStream.)]
    (loop [total 0]
      (let [n (.read is buf)]
        (cond
          (neg? n)
          {:ok? true :body (String. (.toByteArray baos) StandardCharsets/UTF_8)}

          (> (+ total n) max-bytes)
          {:ok? false :bytes (+ total n)}

          :else
          (do
            (.write baos buf 0 n)
            (recur (+ total n))))))))
