(ns bitecho.shell.browser-shell
  "BIP-048 Wave 2: `BrowserShell` implementing `bitecho.shell/IShell` across all 6
   canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`).
   - `<= 1` root atom per `BrowserShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Durable `:fx/persist` fails closed on missing `:storage-key` (unless
     `:allow-memory-only? true`), enforces `runtime/sanitize-persist-durable`,
     encodes canonical Fressian bytes, persists via pluggable `:persist-adapter`
     (or `js/globalThis.localStorage` hex fallback), and delivers `:persist/saved`
     or `:persist/failed`."
  (:require [bitecho.fressian :as fressian]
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

(defn- default-browser-storage-adapter
  "Default Browser `localStorage` hex-encoded byte adapter (returns nil when unavailable)."
  []
  (when (and (exists? js/globalThis) (some? (.-localStorage js/globalThis)))
    (let [ls (.-localStorage js/globalThis)]
      {:save! (fn [k u8]
                (.setItem ls (str k) (fressian/bytes->hex u8)))
       :load (fn [k]
               (when-let [hex (.getItem ls (str k))]
                 (fressian/hex->bytes hex)))})))

(defn load-durable-state
  "Loads, decodes, and sanitizes durable state from `browser-shell`'s configured
   `:persist-adapter` (or default browser `localStorage`) under `:storage-key`.
   Returns nil when key/adapter is absent or no record exists; throws if forbidden
   secret keys are present."
  [browser-shell]
  (let [st @(:state-atom browser-shell)
        storage-key (:storage-key st)
        adapter (or (:persist-adapter st) (default-browser-storage-adapter))]
    (when (and adapter
               (fn? (:load adapter))
               (string? storage-key)
               (not (str/blank? storage-key)))
      (when-let [raw-bytes ((:load adapter) storage-key)]
        (let [decoded (fressian/decode-canonical raw-bytes)
              san (runtime/sanitize-persist-durable decoded)]
          (if (:ok? san)
            (:durable san)
            (throw (ex-info "Forbidden keys found in durable browser state" san))))))))

(defn- execute-browser-effect!
  [browser-atom fx enqueue-events!]
  (case (:fx/type fx)
    :fx/stream
    (do
      (when-let [f (:on-stream-send @browser-atom)]
        (f fx))
      (swap! browser-atom update :sent-stream-frames conj-bounded fx))

    :fx/cas
    (case (:op fx)
      :put-chunk
      (swap! browser-atom assoc-in [:cas (:cid fx)] (:bytes fx))
      :delete-chunk
      (swap! browser-atom update :cas dissoc (:cid fx))
      (swap! browser-atom update :cas-ops conj-bounded fx))

    :fx/persist
    (let [st @browser-atom
          storage-key (:storage-key st)
          allow-mem? (boolean (:allow-memory-only? st))
          has-key? (and (string? storage-key) (not (str/blank? storage-key)))
          adapter (or (:persist-adapter st) (default-browser-storage-adapter))
          san (runtime/sanitize-persist-durable (:durable fx))]
      (cond
        (not (:ok? san))
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen fx)
                           :seq (:seq fx)
                           :error (:code san)}])

        (and (not has-key?) (not allow-mem?))
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen fx)
                           :seq (:seq fx)
                           :error :missing-storage-key}])

        (and has-key? (not (and adapter (fn? (:save! adapter)))))
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen fx)
                           :seq (:seq fx)
                           :error :storage-adapter-unavailable}])

        :else
        (try
          (let [encoded (fressian/encode-canonical (:durable san))]
            (when has-key?
              ((:save! adapter) storage-key encoded))
            (swap! browser-atom assoc :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (.-length encoded)})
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
    (swap! browser-atom update :crypto-requests conj-bounded fx)

    :fx/timer
    (swap! browser-atom update :timers conj-bounded fx)

    :fx/telemetry
    (do
      (when-let [f (:on-telemetry @browser-atom)]
        (f fx))
      (swap! browser-atom update :telemetry conj-bounded fx))

    nil))

(defrecord ^{:doc "Browser `IShell` implementation with pluggable IndexedDB/OPFS/localStorage persistence."}
 BrowserShell [state-atom]
  shell/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects]
      (execute-browser-effect! state-atom fx enqueue-events!))))

(defn create-browser-shell
  "Creates a `BrowserShell` instance with a single root atom (`SC-1`).
   Options:
   - `:storage-key` — persistence key for durable browser state (required unless `:allow-memory-only? true`)
   - `:persist-adapter` — optional `{:save! (fn [k u8]) :load (fn [k])}` adapter (defaults to `localStorage`)
   - `:allow-memory-only?` — explicit opt-in for in-memory test runs without `:storage-key`
   - `:on-stream-send` — optional `(fn [fx])` hook for live WebRTC/fetch transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for `onEvent`/`BroadcastChannel` telemetry"
  ([]
   (create-browser-shell {}))
  ([opts]
   (->BrowserShell
    (atom {:storage-key (:storage-key opts)
           :persist-adapter (:persist-adapter opts)
           :allow-memory-only? (boolean (:allow-memory-only? opts))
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
  "Returns the bounded vector of outbound `:fx/stream` effects emitted through `BrowserShell`."
  [browser-shell]
  (:sent-stream-frames @(:state-atom browser-shell)))
