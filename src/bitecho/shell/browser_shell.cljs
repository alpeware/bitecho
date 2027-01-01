(ns bitecho.shell.browser-shell
  "BIP-048 Wave 2: `BrowserShell` implementing `bitecho.fx/IShell` across all 6
   canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`).
   - `<= 1` root atom per `BrowserShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Synchronous persistence contract: `:persist-adapter` `:save!` MUST be synchronous
     (e.g. Worker OPFS `FileSystemSyncAccessHandle` or `localStorage` hex fallback).
     Returning a Promise/thenable fails closed with `:async-adapter-unsupported` so an
     async adapter can never emit `:persist/saved` before durable commit (`SC-4`).
   - Monotonic 1024-bounded `:voted-epochs-floor` union prevents shrunk durable snapshots
     from regressing the `SC-4` voted-epoch floor.
   - Hook exceptions (`:on-stream-send` / `:on-telemetry`) and unknown `:fx/type` are
     isolated and recorded as counted `:diagnose` telemetry entries (Zero Silent Failures)."
  (:require [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.shell.driver :as driver]
            [clojure.string :as str]))

(def ^:private max-cas-entries 256)

(defn- thenable? [v]
  (and (some? v) (or (instance? js/Promise v) (fn? (.-then ^js v)))))

(defn- merge-voted-epochs
  [a b]
  (let [m (into (set (filter integer? a)) (filter integer? b))]
    (if (> (count m) 1024) (set (take 1024 (sort > m))) m)))

(defn principal-storage-key
  "Derives a per-principal namespaced browser storage key for durable `SC-4` state.
   Validates safe charset `[A-Za-z0-9._:-]+` and returns nil fail-closed otherwise."
  [principal-id]
  (when (schema/non-blank-str? principal-id)
    (let [trimmed (str/trim principal-id)]
      (when (re-matches #"^[A-Za-z0-9._:-]+$" trimmed)
        (str "bitecho.sc4.durable." trimmed)))))

(defn- record-diagnose!
  [browser-atom cause detail]
  (let [diag {:fx/type :fx/diagnose
              :level :diagnose
              :cause cause
              :detail detail}]
    (swap! browser-atom update :telemetry schema/conj-bounded diag)
    (when-let [f (:on-telemetry @browser-atom)]
      (try
        (f diag)
        (catch :default _
          nil)))))

(defn- put-cas-bounded
  [st cid payload]
  (let [cas (or (:cas st) {})
        order (or (:cas-order st) [])
        already? (contains? cas cid)
        order' (if already? order (conj order cid))]
    (if (and (not already?) (> (count order') max-cas-entries))
      (let [evict-cid (first order')]
        (-> st
            (assoc :cas (assoc (dissoc cas evict-cid) cid payload))
            (assoc :cas-order (subvec order' 1))
            (update :telemetry schema/conj-bounded {:fx/type :fx/diagnose
                                                    :level :diagnose
                                                    :cause :browser-shell-cas-evicted
                                                    :detail evict-cid})))
      (-> st
          (assoc :cas (assoc cas cid payload))
          (assoc :cas-order order')))))

(defn- default-browser-storage-adapter
  "Default Browser `localStorage` hex-encoded synchronous byte adapter (returns nil when unavailable)."
  []
  (when (and (exists? js/globalThis) (some? (.-localStorage js/globalThis)))
    (let [ls (.-localStorage js/globalThis)]
      {:save! (fn [k u8]
                (.setItem ls (str k) (fressian/bytes->hex u8))
                nil)
       :load (fn [k]
               (when-let [hex (.getItem ls (str k))]
                 (fressian/hex->bytes hex)))})))

(defn load-durable-state
  "Loads, decodes, and sanitizes durable state from `browser-shell`'s configured
   `:persist-adapter` (or default browser `localStorage`) under `:storage-key`.
   Seeds `:voted-epochs-floor` from any loaded `:voted-epochs`.
   Returns nil when key/adapter is absent or no record exists; records a `:diagnose`
   entry and throws if decode fails or forbidden secret keys are present."
  [browser-shell]
  (let [browser-atom (:state-atom browser-shell)
        st @browser-atom
        storage-key (:storage-key st)
        adapter (or (:persist-adapter st) (default-browser-storage-adapter))]
    (when (and adapter
               (fn? (:load adapter))
               (schema/non-blank-str? storage-key))
      (try
        (when-let [raw-bytes ((:load adapter) storage-key)]
          (let [decoded (fressian/decode-canonical raw-bytes)
                san (kernel/sanitize-persist-durable decoded)]
            (if (:ok? san)
              (let [durable (:durable san)]
                (when (seq (:voted-epochs durable))
                  (swap! browser-atom update :voted-epochs-floor merge-voted-epochs (:voted-epochs durable)))
                durable)
              (throw (ex-info "Forbidden keys found in durable browser state"
                              (assoc san :browser-shell-forbidden-keys? true))))))
        (catch :default ex
          (let [data (ex-data ex)
                detail (if (:browser-shell-forbidden-keys? data)
                         (:code data)
                         (ex-message ex))]
            (record-diagnose! browser-atom :browser-shell-load-durable-failed detail))
          (throw ex))))))

(defn- refuse-browser-barrier!
  [browser-atom req enqueue-events!]
  (record-diagnose! browser-atom :durable-barrier-unsupported
                    {:reason :durable-barrier-unsupported :gen (:gen req) :seq (:seq req)})
  (when (fn? enqueue-events!)
    (enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen req) :seq (:seq req)
                       :error :durable-barrier-unsupported}])))

(defn- browser-persist!
  [browser-atom fx enqueue-events!]
  (if (:barrier? fx)
    (refuse-browser-barrier! browser-atom fx enqueue-events!)
    (let [st @browser-atom
          storage-key (:storage-key st)
          allow-mem? (boolean (:allow-memory-only? st))
          has-key? (schema/non-blank-str? storage-key)
          adapter (or (:persist-adapter st) (default-browser-storage-adapter))
          san (kernel/sanitize-persist-durable (:durable fx))
          fail! #(when (fn? enqueue-events!)
                   (enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen fx) :seq (:seq fx) :error %}]))]
      (cond
        (not (:ok? san)) (fail! (:code san))
        (and (not has-key?) (not allow-mem?)) (fail! :missing-storage-key)
        (and has-key? (not (and adapter (fn? (:save! adapter))))) (fail! :storage-adapter-unavailable)
        :else
        (try
          (let [d (:durable san)
                merged-floor (merge-voted-epochs (:voted-epochs-floor st) (:voted-epochs d))
                durable-to-save (if (or (contains? d :voted-epochs) (seq merged-floor))
                                  (assoc d :voted-epochs merged-floor)
                                  d)
                encoded (fressian/encode-canonical durable-to-save)
                save-ret (when has-key? ((:save! adapter) storage-key encoded))]
            (if (thenable? save-ret)
              (do
                (record-diagnose! browser-atom :browser-shell-async-adapter-rejected
                                  "BrowserShell :save! must be synchronous; Promise/thenable rejected fail-closed")
                (fail! :async-adapter-unsupported))
              (do
                (when-let [f (:on-persist @browser-atom)]
                  (try (f fx)
                       (catch :default ex (record-diagnose! browser-atom :on-persist-hook-failed (ex-message ex)))))
                (swap! browser-atom assoc
                       :voted-epochs-floor merged-floor
                       :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :bytes (.-length encoded)})
                (when (fn? enqueue-events!)
                  (enqueue-events! [{:op :persist/saved :ingress :shell :generation (:gen fx) :seq (:seq fx)}])))))
          (catch :default _ (fail! :persist-io-failed)))))))

(defn- execute-browser-effect!
  [browser-atom fx enqueue-events!]
  (case (:fx/type fx)
    (:fx/stream :fx/send)
    (do
      (when-let [f (:on-stream-send @browser-atom)]
        (try (f fx) (catch :default ex (record-diagnose! browser-atom :on-stream-send-hook-failed (ex-message ex)))))
      (swap! browser-atom update :sent-stream-frames schema/conj-bounded fx))

    :fx/http (driver/shell-http-request! browser-atom fx enqueue-events! 6)

    :fx/cas
    (if-let [f (:on-cas @browser-atom)]
      (try (f fx) (catch :default ex (record-diagnose! browser-atom :on-cas-hook-failed (ex-message ex)) nil))
      (do
        (case (:op fx)
          (:put :put-chunk) (swap! browser-atom put-cas-bounded (:cid fx) (:bytes fx))
          (:delete :delete-chunk) (swap! browser-atom
                                         #(-> %
                                              (update :cas dissoc (:cid fx))
                                              (update :cas-order (fn [ord] (vec (remove #{(:cid fx)} (or ord [])))))))
          (swap! browser-atom update :cas-ops schema/conj-bounded fx))
        nil))

    :fx/persist (browser-persist! browser-atom fx enqueue-events!)
    :fx/crypto (driver/shell-crypto-op! browser-atom fx enqueue-events!)

    :fx/timer
    (do
      (when-let [f (:on-timer @browser-atom)]
        (try (f fx) (catch :default ex (record-diagnose! browser-atom :on-timer-hook-failed (ex-message ex)))))
      (swap! browser-atom update :timers schema/conj-bounded fx))

    :fx/host (driver/shell-host-control! browser-atom fx enqueue-events!)

    (:fx/emit :fx/diagnose)
    (do
      (swap! browser-atom update :telemetry schema/conj-bounded fx)
      (when-let [f (:on-telemetry @browser-atom)]
        (try (f fx)
             (catch :default ex
               (swap! browser-atom update :telemetry schema/conj-bounded
                      {:fx/type :fx/diagnose :level :diagnose :cause :on-telemetry-hook-failed :detail (ex-message ex)})))))

    (record-diagnose! browser-atom :unknown-fx-type (pr-str (:fx/type fx)))))

(defrecord ^{:doc "Browser `IShell` implementation with synchronous pluggable storage persistence."}
 BrowserShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects] (execute-browser-effect! state-atom fx enqueue-events!)))
  (write-barrier-fsync! [_ req enqueue-events!]
    (refuse-browser-barrier! state-atom req enqueue-events!))
  (write-async-atomic! [_ req enqueue-events!]
    (browser-persist! state-atom (assoc req :barrier? false) enqueue-events!))
  (http-request! [_ req enqueue-events!]
    (driver/shell-http-request! state-atom req enqueue-events! 6))
  (host-control! [_ fx enqueue-events!]
    (driver/shell-host-control! state-atom fx enqueue-events!))
  (shell-capabilities [_] (driver/shell-caps false 6 {:idb-durability "strict"})))

(defn create-browser-shell
  "Creates a `BrowserShell` instance with a single root atom (`SC-1`).
   Options:
   - `:storage-key` — persistence key for durable browser state (required unless `:principal-id` or `:allow-memory-only? true`)
   - `:principal-id` — optional principal ID to derive namespaced `:storage-key` (`bitecho.sc4.durable.<principal-id>`)
   - `:initial-voted-epochs` — optional initial integer set to seed monotonic `:voted-epochs-floor`
   - `:persist-adapter` — optional synchronous `{:save! (fn [k u8]) :load (fn [k])}` adapter (defaults to `localStorage`)
   - `:allow-memory-only?` — explicit opt-in for in-memory test runs without `:storage-key`
   - `:key-provider` — `IKeyProvider` / `IHybridKeyProvider` for `:fx/crypto` (never raw `:signer-sk`)
   - `:on-cas` — optional `(fn [fx])` hook for `:fx/cas` IDB/cache integration
   - `:on-persist` — optional `(fn [fx])` hook for `:fx/persist` integration
   - `:on-timer` — optional `(fn [fx])` hook for `:fx/timer` scheduling integration
   - `:on-stream-send` — optional `(fn [fx])` hook for live WebRTC/fetch transport integration
   - `:on-telemetry` — optional `(fn [fx])` hook for `onEvent`/`BroadcastChannel` telemetry"
  ([]
   (create-browser-shell {}))
  ([opts]
   (->BrowserShell
    (atom (merge {:last-persist-meta nil :sent-stream-frames [] :cas {} :cas-order []
                  :cas-ops [] :crypto-requests [] :http-requests [] :host-ops [] :host-handles {} :timers [] :telemetry []}
                 (select-keys opts [:persist-adapter :key-provider :dsa-provider
                                    :on-cas :on-persist :on-timer :on-stream-send
                                    :on-http-request :on-host-control :on-telemetry])
                 {:storage-key (or (when (schema/non-blank-str? (:storage-key opts)) (str/trim (:storage-key opts)))
                                   (principal-storage-key (:principal-id opts)))
                  :allow-memory-only? (boolean (:allow-memory-only? opts))
                  :voted-epochs-floor (merge-voted-epochs #{} (:initial-voted-epochs opts))})))))

(defn exec-browser-cas!
  "BIP-061 Wave 4C: Executes a single `:fx/cas` effect through `browser-shell`
   and returns the `:on-cas` result directly (no shared-atom read race)."
  [browser-shell cas-fx]
  (execute-browser-effect! (:state-atom browser-shell) (assoc cas-fx :fx/type :fx/cas) (constantly nil)))

(defn sent-stream-frames
  "Returns the bounded vector of outbound `:fx/stream` effects emitted through `BrowserShell`."
  [browser-shell]
  (:sent-stream-frames @(:state-atom browser-shell)))
