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
            [bitecho.kernel :as kernel]
            [bitecho.shell.driver :as driver]))

(defn- try-encode-durable
  "SC-4a + L2: Enforces `kernel/sanitize-persist-durable` and catches Fressian
   encoding errors so persist boundaries fail closed with typed `:error` codes."
  [durable-map]
  (let [san (kernel/sanitize-persist-durable durable-map)]
    (if-not (:ok? san)
      {:ok? false :error (:code san)}
      (try
        {:ok? true :bytes (fressian/encode-canonical (:durable san))}
        (catch #?(:clj Throwable :cljs :default) _
          {:ok? false :error :persist-encode-failed})))))

(defn- sim-persist!
  [sim-atom fx enqueue-events! barrier?]
  (let [st @sim-atom
        durable-ok? (if (contains? st :durable-barrier?) (:durable-barrier? st) true)]
    (cond
      (and barrier? (not durable-ok?))
      (let [diag {:fx/type :fx/diagnose :code :durable-barrier-unsupported :reason :durable-barrier-unsupported
                  :phase :persist :generation (:gen fx) :seq (:seq fx)}]
        (swap! sim-atom update :telemetry conj diag)
        (when (fn? enqueue-events!)
          (enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen fx) :seq (:seq fx)
                             :error :durable-barrier-unsupported}])))

      (= :auto (:persist-mode st))
      (let [enc (try-encode-durable (:durable fx))]
        (if (:ok? enc)
          (do
            (swap! sim-atom (fn [s]
                              (cond-> (assoc s :disk-bytes (:bytes enc)
                                             :last-persist-meta {:gen (:gen fx) :seq (:seq fx) :barrier? (boolean barrier?)})
                                barrier? (assoc :last-fsync-seq (:seq fx))
                                (not barrier?) (update :async-writes conj fx))))
            (when (fn? enqueue-events!)
              (enqueue-events! [{:op :persist/saved :ingress :shell :generation (:gen fx) :seq (:seq fx)}])))
          (when (fn? enqueue-events!)
            (enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen fx) :seq (:seq fx) :error (:error enc)}]))))

      :else
      (swap! sim-atom update :pending-persists conj (assoc fx :barrier? (boolean barrier?))))))

(defn- execute-single-effect!
  [sim-atom fx enqueue-events!]
  (case (:fx/type fx)
    (:fx/stream :fx/send) (swap! sim-atom update :sent-stream-frames conj fx)
    :fx/http (driver/shell-http-request! sim-atom fx enqueue-events! 16)
    :fx/cas (driver/shell-cas-op! sim-atom fx)
    :fx/persist (sim-persist! sim-atom fx enqueue-events! (boolean (:barrier? fx)))
    :fx/crypto (driver/shell-crypto-op! sim-atom fx enqueue-events!)
    :fx/timer (swap! sim-atom update :timers conj fx)
    :fx/host (driver/shell-host-control! sim-atom fx enqueue-events!)
    (:fx/emit :fx/diagnose) (swap! sim-atom update :telemetry conj fx)
    nil))

(defrecord ^{:doc "Deterministic `IShell` implementation for VOPR/Hive and SC-4 fault injection."}
 SimShell [state-atom]
  fx/IShell
  (exec-effects! [_ effects enqueue-events!]
    (doseq [fx effects] (execute-single-effect! state-atom fx enqueue-events!)))
  (write-barrier-fsync! [_ req enqueue-events!]
    (sim-persist! state-atom req enqueue-events! true))
  (write-async-atomic! [_ req enqueue-events!]
    (sim-persist! state-atom req enqueue-events! false))
  (http-request! [_ req enqueue-events!]
    (driver/shell-http-request! state-atom req enqueue-events! 16))
  (host-control! [_ fx enqueue-events!]
    (driver/shell-host-control! state-atom fx enqueue-events!))
  (shell-capabilities [_]
    (let [st @state-atom]
      (driver/shell-caps (if (contains? st :durable-barrier?) (:durable-barrier? st) true) 16))))

(defn create-sim-shell
  "Creates a deterministic `SimShell` instance with a single root state atom.
   Options:
   - `:persist-mode` — `:auto` (default) or `:manual` (queues `:fx/persist` for
     explicit `complete-next-persist!` or `clear-pending-persists!` crash injection)
   - `:profile` — `:node`/`:jvm` (default) or `:browser` (refuses `:barrier? true` loudly)
   - `:durable-barrier?` — explicit boolean override for barrier durability support."
  ([] (create-sim-shell {}))
  ([opts]
   (->SimShell
    (atom (merge {:persist-mode :auto :disk-bytes nil :last-fsync-seq 0 :last-persist-meta nil
                  :pending-persists [] :async-writes [] :http-requests [] :host-ops [] :host-handles {}
                  :sent-stream-frames [] :cas {} :cas-ops [] :crypto-requests [] :timers [] :telemetry []}
                 (select-keys opts [:persist-mode :key-provider :dsa-provider :on-http-request :on-host-control])
                 {:durable-barrier? (if (contains? opts :durable-barrier?)
                                      (boolean (:durable-barrier? opts))
                                      (not= :browser (:profile opts)))})))))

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
                     (fn [s]
                       (cond-> (assoc s :disk-bytes (:bytes enc)
                                      :last-persist-meta {:gen (:gen p) :seq (:seq p) :barrier? (boolean (:barrier? p))})
                         (:barrier? p) (assoc :last-fsync-seq (max (long (or (:last-fsync-seq s) 0)) (long (or (:seq p) 0)))))))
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
