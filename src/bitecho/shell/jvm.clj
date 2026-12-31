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
  (:require [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.shell.driver :as driver]
            [clojure.java.io :as io])
  (:import [java.net URI]
           [java.net.http HttpClient HttpClient$Redirect HttpClient$Version HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file AtomicMoveNotSupportedException Files Paths StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute FileAttribute PosixFilePermissions]
           [java.time Duration]
           [java.util.concurrent Executors ThreadFactory]))

(defn daemon-thread-factory
  "Creates a daemon `ThreadFactory` naming threads `tname`."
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

(def ^:private shared-http11-client
  (delay
    (-> (HttpClient/newBuilder)
        (.version HttpClient$Version/HTTP_1_1)
        (.connectTimeout (Duration/ofMillis 5000))
        (.followRedirects HttpClient$Redirect/NORMAL)
        (.executor @shared-http-executor)
        (.build))))

(defn shared-http-client!
  "Returns the process-wide shared `java.net.http.HttpClient` instance."
  ^HttpClient []
  @shared-http-client)

(defn shared-http11-client!
  "Returns the process-wide shared HTTP/1.1 `java.net.http.HttpClient` instance."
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
    (if (= :post method)
      (.POST bldr (cond
                    (bytes? body) (HttpRequest$BodyPublishers/ofByteArray ^bytes body)
                    (string? body) (HttpRequest$BodyPublishers/ofString ^String body StandardCharsets/UTF_8)
                    :else (HttpRequest$BodyPublishers/noBody)))
      (.GET bldr))
    (.send ^HttpClient (or client (shared-http-client!))
           (.build bldr)
           (case as
             :bytes (HttpResponse$BodyHandlers/ofByteArray)
             :stream (HttpResponse$BodyHandlers/ofInputStream)
             (HttpResponse$BodyHandlers/ofString StandardCharsets/UTF_8)))))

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

(defn- jvm-persist!
  [jvm-atom fx enqueue-events! barrier?]
  (driver/shell-persist-durable!
   jvm-atom fx enqueue-events! barrier?
   (fn [state-file ^bytes encoded]
     (if-let [f (and (not barrier?) (:on-async-persist @jvm-atom))]
       (f state-file encoded fx)
       (write-atomic-fsync! state-file encoded)))))

(defn- execute-jvm-effect!
  [jvm-atom fx enqueue-events!]
  (case (:fx/type fx)
    (:fx/stream :fx/send) (do (when-let [f (:on-stream-send @jvm-atom)] (f fx))
                              (swap! jvm-atom update :sent-stream-frames schema/conj-bounded fx))
    :fx/cas (driver/shell-cas-op! jvm-atom fx)
    :fx/persist (jvm-persist! jvm-atom fx enqueue-events! (boolean (if (contains? fx :barrier?) (:barrier? fx) true)))
    :fx/crypto (driver/shell-crypto-op! jvm-atom fx enqueue-events!)
    :fx/timer (do (when-let [f (:on-timer @jvm-atom)] (f fx))
                  (swap! jvm-atom update :timers schema/conj-bounded fx))
    (:fx/host :fx/exec) (driver/shell-host-control! jvm-atom fx enqueue-events!)
    (:fx/emit :fx/diagnose) (do (when-let [f (:on-telemetry @jvm-atom)] (f fx))
                                (swap! jvm-atom update :telemetry schema/conj-bounded fx))
    nil))

(defrecord ^{:doc "JVM `IShell` implementation with atomic `FileChannel.force` + `ATOMIC_MOVE` + parent-dir fsync persistence."}
 JvmShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects] (execute-jvm-effect! state-atom fx enqueue-events!)))
  (write-barrier-fsync! [_ req enqueue-events!]
    (jvm-persist! state-atom req enqueue-events! true))
  (write-async-atomic! [_ req enqueue-events!]
    (jvm-persist! state-atom req enqueue-events! false))
  (http-request! [_ req enqueue-events!]
    (driver/shell-http-request! state-atom req enqueue-events! 16))
  (host-control! [_ fx enqueue-events!]
    (driver/shell-host-control! state-atom fx enqueue-events!))
  (shell-capabilities [_] (driver/shell-caps true 16)))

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
    (atom (merge {:voted-epochs-floor #{} :barrier-seq 0 :last-persist-meta nil
                  :sent-stream-frames [] :cas {} :cas-ops [] :crypto-requests [] :timers [] :telemetry []}
                 (select-keys opts [:state-file :key-provider :dsa-provider :on-cas :on-persist
                                    :on-async-persist :on-http-request :on-host-control
                                    :on-timer :on-stream-send :on-telemetry])
                 {:allow-memory-only? (boolean (:allow-memory-only? opts))
                  :strict-dir-fsync? (boolean (:strict-dir-fsync? opts))})))))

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
