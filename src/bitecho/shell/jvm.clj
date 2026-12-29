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
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [clojure.java.io :as io]
            [clojure.string :as str])
  (:import [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.file AtomicMoveNotSupportedException Files Paths StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute FileAttribute PosixFilePermissions]))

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
  (when (and (string? state-file) (not (str/blank? state-file)))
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
          has-path? (and (string? state-file) (not (str/blank? state-file)))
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
              (let [diag-fx {:fx/type :fx/telemetry :op :diagnose
                             :diagnostic {:code :parent-dir-fsync-failed :detail (:detail dir-res)}}]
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

    (:fx/telemetry :fx/emit)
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
