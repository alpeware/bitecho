(ns bitecho.shell.sim
  "BIP-048 Wave 2: Deterministic `SimShell` implementing `bitecho.fx/IShell`
   across all 6 canonical `:fx/*` effect families (`SC-1`, `SC-4`, `SC-4a`, `SC-5`).
   - `<= 1` root atom per `SimShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Serializes ONLY `:durable` via `bitecho.fressian/encode-canonical` (`SC-4a`).
   - Supports `:auto` and `:manual` persist modes for deterministic crash/restart
     and failure-injection testing."
  (:require [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]))

(defn- try-encode-durable
  "SC-4a + L2: Enforces `runtime/sanitize-persist-durable` and catches Fressian
   encoding errors so persist boundaries fail closed with typed `:error` codes."
  [durable-map]
  (let [san (runtime/sanitize-persist-durable durable-map)]
    (if-not (:ok? san)
      {:ok? false :error (:code san)}
      (try
        {:ok? true :bytes (fressian/encode-canonical (:durable san))}
        (catch #?(:clj Throwable :cljs :default) _
          {:ok? false :error :persist-encode-failed})))))

(defn- execute-single-effect!
  [sim-atom fx enqueue-events!]
  (case (:fx/type fx)
    :fx/stream
    (swap! sim-atom update :sent-stream-frames conj fx)

    :fx/cas
    (case (:op fx)
      :put-chunk
      (swap! sim-atom assoc-in [:cas (:cid fx)] (:bytes fx))
      :delete-chunk
      (swap! sim-atom update :cas dissoc (:cid fx))
      (swap! sim-atom update :cas-ops conj fx))

    :fx/persist
    (let [mode (:persist-mode @sim-atom)]
      (if (= :auto mode)
        (let [enc (try-encode-durable (:durable fx))]
          (if (:ok? enc)
            (do
              (swap! sim-atom assoc :disk-bytes (:bytes enc) :last-persist-meta {:gen (:gen fx) :seq (:seq fx)})
              (enqueue-events! [{:op :persist/saved
                                 :ingress :shell
                                 :generation (:gen fx)
                                 :seq (:seq fx)}]))
            (enqueue-events! [{:op :persist/failed
                               :ingress :shell
                               :generation (:gen fx)
                               :seq (:seq fx)
                               :error (:error enc)}])))
        (swap! sim-atom update :pending-persists conj fx)))

    :fx/crypto
    (do
      (swap! sim-atom update :crypto-requests conj fx)
      (let [st @sim-atom
            ev (env2/execute-crypto-effect (:key-provider st) fx {:dsa-provider (:dsa-provider st)})]
        (when (fn? enqueue-events!)
          (enqueue-events! [ev]))))

    :fx/timer
    (swap! sim-atom update :timers conj fx)

    (:fx/emit :fx/diagnose)
    (swap! sim-atom update :telemetry conj fx)

    nil))

(defrecord ^{:doc "Deterministic `IShell` implementation for VOPR/Hive and SC-4 fault injection."}
 SimShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects]
      (execute-single-effect! state-atom fx enqueue-events!))))

(defn create-sim-shell
  "Creates a deterministic `SimShell` instance with a single root state atom.
   Options:
   - `:persist-mode` — `:auto` (default) or `:manual` (queues `:fx/persist` for
     explicit `complete-next-persist!` or `clear-pending-persists!` crash injection)."
  ([]
   (create-sim-shell {}))
  ([opts]
   (->SimShell
    (atom {:persist-mode (or (:persist-mode opts) :auto)
           :key-provider (:key-provider opts)
           :dsa-provider (:dsa-provider opts)
           :disk-bytes nil
           :last-persist-meta nil
           :pending-persists []
           :sent-stream-frames []
           :cas {}
           :cas-ops []
           :crypto-requests []
           :timers []
           :telemetry []}))))

(defn last-persisted-bytes
  "Returns the last durably written `state.fressian` byte buffer on simulated disk (or nil)."
  [sim-shell]
  (:disk-bytes @(:state-atom sim-shell)))

(defn sent-stream-frames
  "Returns the vector of all outbound `:fx/stream` effects ever emitted through `SimShell`."
  [sim-shell]
  (:sent-stream-frames @(:state-atom sim-shell)))

(defn pending-persists
  "Returns the vector of queued `:fx/persist` effects awaiting completion in `:manual` mode."
  [sim-shell]
  (:pending-persists @(:state-atom sim-shell)))

(defn clear-pending-persists!
  "Simulates an abrupt crash before pending disk writes complete."
  [sim-shell]
  (swap! (:state-atom sim-shell) assoc :pending-persists []))

(defn complete-next-persist!
  "Completes the head queued `:fx/persist` effect in `:manual` mode.
   `outcome` is `{:ok? true}` (sanitizes via `runtime/sanitize-persist-durable`,
   writes canonical Fressian bytes to simulated disk, and delivers `:persist/saved`,
   or `:persist/failed` on secret/encode error) or `{:ok? false :error kw}`
   (leaves disk untouched and delivers `:persist/failed`)."
  [sim-shell enqueue-events! {:keys [ok? error]}]
  (let [[old-st _] (swap-vals!
                    (:state-atom sim-shell)
                    (fn [st]
                      (if (first (:pending-persists st))
                        (update st :pending-persists #(vec (rest %)))
                        st)))
        p (first (:pending-persists old-st))]
    (when p
      (if ok?
        (let [enc (try-encode-durable (:durable p))]
          (if (:ok? enc)
            (do
              (swap! (:state-atom sim-shell)
                     assoc
                     :disk-bytes (:bytes enc)
                     :last-persist-meta {:gen (:gen p) :seq (:seq p)})
              (enqueue-events! [{:op :persist/saved
                                 :ingress :shell
                                 :generation (:gen p)
                                 :seq (:seq p)}]))
            (enqueue-events! [{:op :persist/failed
                               :ingress :shell
                               :generation (:gen p)
                               :seq (:seq p)
                               :error (:error enc)}])))
        (enqueue-events! [{:op :persist/failed
                           :ingress :shell
                           :generation (:gen p)
                           :seq (:seq p)
                           :error (or error :disk-error)}])))))
