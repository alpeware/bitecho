(ns bitecho.shell.jvm
  "BIP-048 Wave 2: `JvmShell` implementing `bitecho.shell/IShell` across all 6
   canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`).
   - `<= 1` root atom per `JvmShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Durable `:fx/persist` enforces `runtime/sanitize-persist-durable`, writes
     canonical Fressian bytes to `<state-file>.tmp` via `FileChannel.force(true)`,
     and atomically renames via `Files/move` (`ATOMIC_MOVE`, `REPLACE_EXISTING`)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.runtime :as runtime]
            [bitecho.shell :as shell]
            [clojure.java.io :as io])
  (:import [java.nio ByteBuffer]
           [java.nio.channels FileChannel]
           [java.nio.file Files Paths StandardCopyOption StandardOpenOption]))

(defn- write-atomic-fsync!
  "Writes `byte-arr` to `target-path` via sibling `.tmp` + `FileChannel.force(true)` + `ATOMIC_MOVE`."
  [^String target-path ^bytes byte-arr]
  (let [target-file (io/file target-path)
        parent (.getParentFile target-file)
        _ (when parent (.mkdirs parent))
        tmp-path (Paths/get (str target-path ".tmp") (make-array String 0))
        dst-path (Paths/get target-path (make-array String 0))
        open-opts (into-array StandardOpenOption
                              [StandardOpenOption/CREATE
                               StandardOpenOption/WRITE
                               StandardOpenOption/TRUNCATE_EXISTING])]
    (with-open [ch (FileChannel/open tmp-path open-opts)]
      (let [buf (ByteBuffer/wrap byte-arr)]
        (while (.hasRemaining buf)
          (.write ch buf))
        (.force ch true)))
    (Files/move tmp-path
                dst-path
                (into-array StandardCopyOption
                            [StandardCopyOption/ATOMIC_MOVE
                             StandardCopyOption/REPLACE_EXISTING]))))

(defn load-durable-state
  "Loads and decodes a canonical Fressian `state.fressian` file from disk, or nil if absent."
  [^String state-file]
  (let [f (io/file state-file)]
    (when (.exists f)
      (fressian/decode-canonical (Files/readAllBytes (.toPath f))))))

(defn- execute-jvm-effect!
  [jvm-atom fx enqueue-events!]
  (case (:fx/type fx)
    :fx/stream
    (do
      (when-let [f (:on-stream-send @jvm-atom)]
        (f fx))
      (swap! jvm-atom update :sent-stream-frames conj fx))

    :fx/cas
    (case (:op fx)
      :put-chunk
      (swap! jvm-atom assoc-in [:cas (:cid fx)] (:bytes fx))
      :delete-chunk
      (swap! jvm-atom update :cas dissoc (:cid fx))
      (swap! jvm-atom update :cas-ops conj fx))

    :fx/persist
    (let [state-file (:state-file @jvm-atom)
          san (runtime/sanitize-persist-durable (:durable fx))]
      (if-not (:ok? san)
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen fx)
                           :seq (:seq fx)
                           :error (:code san)}])
        (try
          (let [^bytes encoded (fressian/encode-canonical (:durable san))]
            (when state-file
              (write-atomic-fsync! state-file encoded))
            (swap! jvm-atom assoc :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (alength encoded)})
            (enqueue-events! [{:op :persist/saved
                               :ingress :shell
                               :generation (:gen fx)
                               :seq (:seq fx)}]))
          (catch Throwable _
            (enqueue-events! [{:op :persist/failed
                               :ingress :shell
                               :generation (:gen fx)
                               :seq (:seq fx)
                               :error :persist-io-failed}])))))

    :fx/crypto
    (swap! jvm-atom update :crypto-requests conj fx)

    :fx/timer
    (swap! jvm-atom update :timers conj fx)

    :fx/telemetry
    (do
      (when-let [f (:on-telemetry @jvm-atom)]
        (f fx))
      (swap! jvm-atom update :telemetry conj fx))

    nil))

(defrecord ^{:doc "JVM `IShell` implementation with atomic `FileChannel.force` + `ATOMIC_MOVE` persistence."}
 JvmShell [state-atom]
  shell/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects]
      (execute-jvm-effect! state-atom fx enqueue-events!))))

(defn create-jvm-shell
  "Creates a `JvmShell` instance with a single root atom (`SC-1`).
   Options:
   - `:state-file` — path to atomic `state.fressian` file on disk
   - `:on-stream-send` — optional `(fn [fx])` hook for live transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for telemetry sink integration"
  ([]
   (create-jvm-shell {}))
  ([opts]
   (->JvmShell
    (atom {:state-file (:state-file opts)
           :on-stream-send (:on-stream-send opts)
           :on-telemetry (:on-telemetry opts)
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
