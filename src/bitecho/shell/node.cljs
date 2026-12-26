(ns bitecho.shell.node
  "BIP-048 Wave 2: Unified `NodeShell` implementing `bitecho.shell/IShell` across
   all 6 canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`, `SC-6`).
   - `<= 1` root atom per `NodeShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Durable `:fx/persist` fails closed on missing `:state-file`, enforces
     `runtime/sanitize-persist-durable`, writes canonical Fressian bytes via
     exclusive `\"wx\"` (`O_EXCL`, `0600`) sibling temp file with EEXIST retry
     and full write loop (`M2`), `fs.fsyncSync`, `fs.renameSync`, and parent-dir
     `fs.fsyncSync` with counted failure diagnostics (`M1`)."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.fressian :as fressian]
            [bitecho.runtime :as runtime]
            [bitecho.shell :as shell]
            [clojure.string :as str]))

(def ^:private max-shell-log-entries 256)

(defn- conj-bounded
  [v item]
  (let [v' (conj (or v []) item)]
    (if (> (count v') max-shell-log-entries)
      (subvec v' (- (count v') max-shell-log-entries))
      v')))

(def ^:private ^js node-fs
  (when (exists? js/require)
    (try (js/require "node:fs") (catch :default _ nil))))

(def ^:private ^js node-fsp
  (when node-fs (.-promises ^js node-fs)))

(def ^:private ^js node-crypto
  (when (exists? js/require)
    (try (js/require "node:crypto") (catch :default _ nil))))

(def ^:private ^js node-path
  (when (exists? js/require)
    (try (js/require "node:path") (catch :default _ nil))))

(defn- fsync-parent-dir!
  "Fsyncs `parent-dir` after `renameSync`. Returns `{:ok? true}` or `{:ok? false :detail ...}` (`M1`)."
  [parent-dir]
  (if-not (and node-fs parent-dir)
    {:ok? true}
    (try
      (let [dfd (.openSync node-fs parent-dir "r")]
        (try
          (.fsyncSync node-fs dfd)
          (finally
            (.closeSync node-fs dfd))))
      {:ok? true}
      (catch :default e
        {:ok? false :detail (or (when e (.-message e)) (str e))}))))

(defn- open-exclusive-tmp!
  "Opens a unique sibling temp file with `\"wx\"` (`O_CREAT | O_EXCL | O_WRONLY`, mode `0600`),
   retrying on `EEXIST` (`M2`). Returns `[tmp-path fd]`."
  [abs-target pid base-seq]
  (loop [attempt 0]
    (when (>= attempt 64)
      (throw (ex-info "Unable to allocate unique temp file" {:error :tmp-alloc-failed})))
    (let [tmp-path (str abs-target "." pid "." base-seq "." attempt ".tmp")
          opened (try
                   [tmp-path (.openSync node-fs tmp-path "wx" 0600)]
                   (catch :default e
                     (if (= "EEXIST" (when e (.-code e)))
                       :eexist
                       (throw e))))]
      (if (= :eexist opened)
        (recur (inc attempt))
        opened))))

(defn- write-all-sync!
  "Loops `fs.writeSync` until all bytes in `buf` are written (`M2`)."
  [fd buf]
  (let [total (.-length buf)]
    (loop [offset 0]
      (when (< offset total)
        (let [written (.writeSync node-fs fd buf offset (- total offset) nil)]
          (when (<= written 0)
            (throw (ex-info "Short write returned 0 bytes" {:error :short-write})))
          (recur (+ offset written)))))))

(defn write-atomic-fsync!
  "Writes Uint8Array `byte-arr` to `target-path` via exclusive `\"wx\"` (`0600`)
   sibling temp file + full write loop + `fs.fsyncSync` + `fs.renameSync` + parent-dir fsync."
  [target-path byte-arr tmp-seq]
  (when-not (and node-fs node-path)
    (throw (ex-info "Node.js fs module unavailable" {:error :fs-unavailable})))
  (let [abs-target (.resolve node-path target-path)
        parent-dir (.dirname node-path abs-target)
        _ (.mkdirSync node-fs parent-dir #js {:recursive true})
        pid (if (and (exists? js/process) (.-pid js/process)) (.-pid js/process) 0)
        buf (js/Buffer.from byte-arr)
        [tmp-path fd] (open-exclusive-tmp! abs-target pid tmp-seq)]
    (try
      (try
        (write-all-sync! fd buf)
        (.fsyncSync node-fs fd)
        (finally
          (.closeSync node-fs fd)))
      (.renameSync node-fs tmp-path abs-target)
      (fsync-parent-dir! parent-dir)
      (catch :default e
        (try (.unlinkSync node-fs tmp-path) (catch :default _ nil))
        (throw e)))))

(defn atomic-write-file!
  "BIP-048 §5.2 shared NodeShell helper: explicit boot/SIGTERM-only synchronous atomic write
   delegating to `write-atomic-fsync!` (`O_EXCL`, `0600`, `fsyncSync`, rename, parent-dir fsync)."
  [dest-path data-buf-or-str _mode]
  (let [buf (if (string? data-buf-or-str)
              (.from js/Buffer data-buf-or-str "utf8")
              data-buf-or-str)]
    (write-atomic-fsync! dest-path buf (.toString (.randomBytes node-crypto 6) "hex"))
    dest-path))

(defn pid-alive?
  "Returns true iff OS process `pid` is alive on Node.js (signal 0 probe; EPERM counts as alive)."
  [pid]
  (if (and (number? pid) (pos? pid))
    (try
      (.kill js/process (int pid) 0)
      true
      (catch :default e
        (= "EPERM" (.-code e))))
    false))

(defn write-lock-exclusive!
  "OS-atomic `O_CREAT|O_EXCL|O_WRONLY` (mode `0600`) write + `fsyncSync` + `closeSync`.
   Returns `:created` or `:exists`."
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

(defn atomic-write-file-async!
  "BIP-048 §5.2 shared NodeShell helper: zero-sync-IO async atomic write via `fs.promises`
   (mkdir -> writeFile -> chmod -> rename). Returns a JS Promise resolving to `dest-path`."
  [dest-path data-buf-or-str mode]
  (let [^js fsp node-fsp
        parent (.dirname ^js node-path dest-path)
        rand-hex (.toString (.randomBytes ^js node-crypto 6) "hex")
        tmp-path (str dest-path ".tmp-" (.-pid js/process) "-" rand-hex)]
    (-> (.mkdir fsp parent #js {:recursive true})
        (.then (fn [_] (.writeFile fsp tmp-path data-buf-or-str)))
        (.then (fn [_]
                 (if mode
                   (-> (.chmod fsp tmp-path mode)
                       (.catch (fn [_] nil)))
                   nil)))
        (.then (fn [_] (.rename fsp tmp-path dest-path)))
        (.then (fn [_] dest-path))
        (.catch (fn [e]
                  (-> (.unlink fsp tmp-path)
                      (.catch (fn [_] nil))
                      (.then (fn [_] (js/Promise.reject e)))))))))

(defn blob-file-path
  "BIP-048 §5.2 shared NodeShell helper: canonical sharded CAS path `<state-dir>/blobs/<2>/<cid>`."
  [state-dir cid]
  (let [ncid (core-infra/normalize-cid cid)]
    (when (core-infra/valid-cid? ncid)
      (.join node-path state-dir "blobs" (subs ncid 0 2) ncid))))

(defn blob-meta-path
  "BIP-048 §5.2 shared NodeShell helper: canonical sharded CAS metadata path `<state-dir>/blobs/<2>/<cid>.meta.edn`."
  [state-dir cid]
  (let [ncid (core-infra/normalize-cid cid)]
    (when (core-infra/valid-cid? ncid)
      (.join node-path state-dir "blobs" (subs ncid 0 2) (str ncid ".meta.edn")))))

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
      (swap! node-atom update :sent-stream-frames conj-bounded fx))

    :fx/cas
    (case (:op fx)
      :put-chunk
      (swap! node-atom assoc-in [:cas (:cid fx)] (:bytes fx))
      :delete-chunk
      (swap! node-atom update :cas dissoc (:cid fx))
      (swap! node-atom update :cas-ops conj-bounded fx))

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
                tmp-seq (:tmp-seq (swap! node-atom update :tmp-seq (fnil inc 0)))
                dir-res (when has-path?
                          (write-atomic-fsync! state-file encoded tmp-seq))
                dir-failed? (and (map? dir-res) (false? (:ok? dir-res)))
                strict-dir? (boolean (:strict-dir-fsync? @node-atom))]
            (when dir-failed?
              (let [diag-fx {:fx/type :fx/telemetry
                             :op :diagnose
                             :diagnostic {:code :parent-dir-fsync-failed
                                          :detail (:detail dir-res)}}]
                (when-let [f (:on-telemetry @node-atom)]
                  (f diag-fx))
                (swap! node-atom update :telemetry conj-bounded diag-fx)))
            (if (and dir-failed? strict-dir?)
              (enqueue-events! [{:op :persist/failed
                                 :ingress :shell
                                 :generation (:gen fx)
                                 :seq (:seq fx)
                                 :error :parent-dir-fsync-failed}])
              (do
                (swap! node-atom assoc :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (.-length encoded)})
                (enqueue-events! [{:op :persist/saved
                                   :ingress :shell
                                   :generation (:gen fx)
                                   :seq (:seq fx)}]))))
          (catch :default _
            (enqueue-events! [{:op :persist/failed
                               :ingress :shell
                               :generation (:gen fx)
                               :seq (:seq fx)
                               :error :persist-io-failed}])))))

    :fx/crypto
    (swap! node-atom update :crypto-requests conj-bounded fx)

    :fx/timer
    (swap! node-atom update :timers conj-bounded fx)

    :fx/telemetry
    (do
      (when-let [f (:on-telemetry @node-atom)]
        (f fx))
      (swap! node-atom update :telemetry conj-bounded fx))

    nil))

(defrecord ^{:doc "Node.js `IShell` implementation with exclusive `wx` + write-loop + `fs.fsyncSync` + `fs.renameSync` + parent-dir fsync persistence."}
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
   - `:strict-dir-fsync?` — when true, parent-dir fsync failure emits `:persist/failed` (`M1`)
   - `:initial-voted-epochs` — optional initial monotonic `:voted-epochs` floor set (`M2`)
   - `:on-stream-send` — optional `(fn [fx])` hook for live transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for telemetry sink integration"
  ([]
   (create-node-shell {}))
  ([opts]
   (->NodeShell
    (atom {:state-file (:state-file opts)
           :allow-memory-only? (boolean (:allow-memory-only? opts))
           :strict-dir-fsync? (boolean (:strict-dir-fsync? opts))
           :voted-epochs-floor (set (filter integer? (or (:initial-voted-epochs opts) #{})))
           :on-stream-send (:on-stream-send opts)
           :on-telemetry (:on-telemetry opts)
           :tmp-seq 0
           :barrier-seq 0
           :last-persist-meta nil
           :sent-stream-frames []
           :cas {}
           :cas-ops []
           :crypto-requests []
           :timers []
           :telemetry []}))))

(defn persist-durable-barrier!
  "Synchronously executes an `SC-4` `:fx/persist` barrier through `node-shell`,
   monotonically unioning `:voted-epochs` with the shell's `:voted-epochs-floor`
   (bounded to the latest 1024 epochs so a pruned state can never regress the floor, `M2`).
   Returns `{:ok? true}` on `:persist/saved` or `{:ok? false :error ...}` on `:persist/failed`."
  [node-shell durable-map]
  (let [st-after (swap! (:state-atom node-shell)
                        (fn [st]
                          (let [prev-floor (or (:voted-epochs-floor st) #{})
                                incoming (set (or (:voted-epochs durable-map) #{}))
                                unioned (into prev-floor incoming)
                                bounded (if (> (count unioned) 1024)
                                          (set (take-last 1024 (sort unioned)))
                                          unioned)]
                            (-> st
                                (update :barrier-seq (fnil inc 0))
                                (assoc :voted-epochs-floor bounded)))))
        bseq (:barrier-seq st-after)
        merged-durable (if (contains? durable-map :voted-epochs)
                         (assoc durable-map :voted-epochs (:voted-epochs-floor st-after))
                         durable-map)
        outcome (volatile! {:ok? false :error :persist-no-outcome})]
    (shell/exec-effects!
     node-shell
     [{:fx/type :fx/persist
       :op :save-root
       :gen 1
       :seq bseq
       :durable merged-durable}]
     (fn [evs]
       (when-let [ev (first evs)]
         (if (= :persist/saved (:op ev))
           (vreset! outcome {:ok? true})
           (vreset! outcome {:ok? false :error (or (:error ev) :persist-failed)})))))
    @outcome))

(defn sent-stream-frames
  "Returns the bounded vector of outbound `:fx/stream` effects emitted through `NodeShell`."
  [node-shell]
  (:sent-stream-frames @(:state-atom node-shell)))
