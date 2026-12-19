(ns bitecho.shell.node
  "BIP-048 Wave 2: Unified `NodeShell` implementing `bitecho.shell/IShell` across
   all 6 canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`, `SC-6`).
   - `<= 1` root atom per `NodeShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Durable `:fx/persist` fails closed on missing `:state-file`, enforces
     `runtime/sanitize-persist-durable`, writes canonical Fressian bytes to a unique
     sibling temp file (`0600`) with `fs.fsyncSync`, atomically renames via
     `fs.renameSync`, and fsyncs the parent directory before delivering `:persist/saved`."
  (:require [bitecho.fressian :as fressian]
            [bitecho.runtime :as runtime]
            [bitecho.shell :as shell]
            [clojure.string :as str]))

(def ^:private node-fs
  (when (exists? js/require)
    (try (js/require "node:fs") (catch :default _ nil))))

(def ^:private node-path
  (when (exists? js/require)
    (try (js/require "node:path") (catch :default _ nil))))

(defn- fsync-parent-dir!
  [parent-dir]
  (when (and node-fs parent-dir)
    (try
      (let [dfd (.openSync node-fs parent-dir "r")]
        (try
          (.fsyncSync node-fs dfd)
          (finally
            (.closeSync node-fs dfd))))
      (catch :default _
        nil))))

(defn- write-atomic-fsync!
  "Writes Uint8Array `byte-arr` to `target-path` via unique sibling temp file (`0600`) +
   `fs.fsyncSync` + `fs.renameSync` + parent-dir fsync."
  [target-path byte-arr tmp-seq]
  (when-not (and node-fs node-path)
    (throw (ex-info "Node.js fs module unavailable" {:error :fs-unavailable})))
  (let [abs-target (.resolve node-path target-path)
        parent-dir (.dirname node-path abs-target)
        _ (.mkdirSync node-fs parent-dir #js {:recursive true})
        pid (if (and (exists? js/process) (.-pid js/process)) (.-pid js/process) 0)
        tmp-path (str abs-target "." pid "." tmp-seq ".tmp")
        buf (js/Buffer.from byte-arr)]
    (try
      (let [fd (.openSync node-fs tmp-path "w" 0600)]
        (try
          (.writeSync node-fs fd buf 0 (.-length buf) 0)
          (.fsyncSync node-fs fd)
          (finally
            (.closeSync node-fs fd))))
      (.renameSync node-fs tmp-path abs-target)
      (fsync-parent-dir! parent-dir)
      (catch :default e
        (try (.unlinkSync node-fs tmp-path) (catch :default _ nil))
        (throw e)))))

(defn load-durable-state
  "Loads, decodes, and sanitizes a canonical Fressian `state.fressian` file from disk.
   Returns nil when `state-file` is nil/blank or absent, or throws if forbidden secret keys are present."
  [state-file]
  (when (and node-fs (string? state-file) (not (str/blank? state-file)) (.existsSync node-fs state-file))
    (let [buf (.readFileSync node-fs state-file)
          u8 (js/Uint8Array. (.-buffer buf) (.-byteOffset buf) (.-byteLength buf))
          decoded (fressian/decode-canonical u8)
          san (runtime/sanitize-persist-durable decoded)]
      (if (:ok? san)
        (:durable san)
        (throw (ex-info "Forbidden keys found in durable state on disk" san))))))

(defn- execute-node-effect!
  [node-atom fx enqueue-events!]
  (case (:fx/type fx)
    :fx/stream
    (do
      (when-let [f (:on-stream-send @node-atom)]
        (f fx))
      (swap! node-atom update :sent-stream-frames conj fx))

    :fx/cas
    (case (:op fx)
      :put-chunk
      (swap! node-atom assoc-in [:cas (:cid fx)] (:bytes fx))
      :delete-chunk
      (swap! node-atom update :cas dissoc (:cid fx))
      (swap! node-atom update :cas-ops conj fx))

    :fx/persist
    (let [st @node-atom
          state-file (:state-file st)
          allow-mem? (boolean (:allow-memory-only? st))
          has-path? (and (string? state-file) (not (str/blank? state-file)))
          san (runtime/sanitize-persist-durable (:durable fx))]
      (cond
        (not (:ok? san))
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen fx)
                           :seq (:seq fx)
                           :error (:code san)}])

        (and (not has-path?) (not allow-mem?))
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen fx)
                           :seq (:seq fx)
                           :error :missing-state-file}])

        :else
        (try
          (let [encoded (fressian/encode-canonical (:durable san))
                tmp-seq (:tmp-seq (swap! node-atom update :tmp-seq (fnil inc 0)))]
            (when has-path?
              (write-atomic-fsync! state-file encoded tmp-seq))
            (swap! node-atom assoc :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (.-length encoded)})
            (enqueue-events! [{:op :persist/saved
                               :ingress :shell
                               :generation (:gen fx)
                               :seq (:seq fx)}]))
          (catch :default _
            (enqueue-events! [{:op :persist/failed
                               :ingress :shell
                               :generation (:gen fx)
                               :seq (:seq fx)
                               :error :persist-io-failed}])))))

    :fx/crypto
    (swap! node-atom update :crypto-requests conj fx)

    :fx/timer
    (swap! node-atom update :timers conj fx)

    :fx/telemetry
    (do
      (when-let [f (:on-telemetry @node-atom)]
        (f fx))
      (swap! node-atom update :telemetry conj fx))

    nil))

(defrecord ^{:doc "Node.js `IShell` implementation with atomic `fs.fsyncSync` + `fs.renameSync` + parent-dir fsync persistence."}
 NodeShell [state-atom]
  shell/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects]
      (execute-node-effect! state-atom fx enqueue-events!))))

(defn create-node-shell
  "Creates a `NodeShell` instance with a single root atom (`SC-1`).
   Options:
   - `:state-file` — path to atomic `state.fressian` file on disk (required for `:fx/persist` unless `:allow-memory-only? true`)
   - `:allow-memory-only?` — explicit opt-in for in-memory test runs without `:state-file`
   - `:on-stream-send` — optional `(fn [fx])` hook for live transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for telemetry sink integration"
  ([]
   (create-node-shell {}))
  ([opts]
   (->NodeShell
    (atom {:state-file (:state-file opts)
           :allow-memory-only? (boolean (:allow-memory-only? opts))
           :on-stream-send (:on-stream-send opts)
           :on-telemetry (:on-telemetry opts)
           :tmp-seq 0
           :last-persist-meta nil
           :sent-stream-frames []
           :cas {}
           :cas-ops []
           :crypto-requests []
           :timers []
           :telemetry []}))))

(defn sent-stream-frames
  "Returns the vector of outbound `:fx/stream` effects emitted through `NodeShell`."
  [node-shell]
  (:sent-stream-frames @(:state-atom node-shell)))
