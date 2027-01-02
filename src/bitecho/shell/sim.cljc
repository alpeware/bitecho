(ns bitecho.shell.sim
  "Deterministic `SimShell` implementing `bitecho.shell/IShell` (`exec-fx!`) across all 8
   canonical `bitecho.schema/effect-catalog` families (and legacy `bitecho.schema/IShell`
   during Waves 1–5).
   - `<= 1` root atom per `SimShell` instance.
   - Zero wall-clock calls, zero unseeded randomness.
   - Serializes ONLY `:durable` via `bitecho.fressian/encode-canonical` (`SC-4a`).
   - Supports `:auto`/`:manual` persist modes and `:barrier-fault` injection
     (`:fail-map`, `:fail-false`, `:throw`) for deterministic SC-4 rollback testing."
  (:require [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.shell :as shell]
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

(defn- cas-loaded-event
  [{:keys [req-id cid scope generation]} bs]
  (cond-> {:op :cas/loaded
           :ingress :shell
           :req-id req-id
           :cid cid
           :generation (long (or generation 0))}
    scope (assoc :scope scope)
    bs (assoc :bytes bs)
    (nil? bs) (assoc :error :not-found)))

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
                             :error :durable-barrier-unsupported}]))
        {:ok? false :error :durable-barrier-unsupported})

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
              (enqueue-events! [{:op :persist/saved :ingress :shell :generation (:gen fx) :seq (:seq fx)}]))
            {:ok? true})
          (do
            (when (fn? enqueue-events!)
              (enqueue-events! [{:op :persist/failed :ingress :shell :generation (:gen fx) :seq (:seq fx) :error (:error enc)}]))
            {:ok? false :error (:error enc)})))

      :else
      (do
        (swap! sim-atom update :pending-persists conj (assoc fx :barrier? (boolean barrier?)))
        {:ok? true}))))

(defn- execute-single-effect!
  ([sim-atom fx enqueue-events!]
   (execute-single-effect! sim-atom fx enqueue-events! false))
  ([sim-atom fx enqueue! catalog-mode?]
   (if-not catalog-mode?
     (case (:fx/type fx)
       (:fx/stream :fx/send :fx/net) (swap! sim-atom update :sent-stream-frames conj fx)
       :fx/http (driver/shell-http-request! sim-atom fx enqueue! 16)
       :fx/cas (driver/shell-cas-op! sim-atom fx)
       :fx/persist (sim-persist! sim-atom fx enqueue! (or (boolean (:barrier? fx)) (= :barrier (:op fx))))
       :fx/crypto (driver/shell-crypto-op! sim-atom fx enqueue!)
       :fx/timer (swap! sim-atom update :timers conj fx)
       :fx/host (driver/shell-host-control! sim-atom fx enqueue!)
       (:fx/emit :fx/diagnose) (swap! sim-atom update :telemetry conj fx)
       nil)
     (if (and (= :fx/persist (:fx/type fx)) (= :barrier (:op fx)))
       (let [st @sim-atom
             fault (:barrier-fault st)
             durable-ok? (if (contains? st :durable-barrier?) (:durable-barrier? st) true)]
         (cond
           (= :fail-map fault)
           (do (swap! sim-atom dissoc :barrier-fault)
               {:ok? false :error :simulated-barrier-failure})

           (= :fail-false fault)
           (do (swap! sim-atom dissoc :barrier-fault)
               false)

           (= :throw fault)
           (do (swap! sim-atom dissoc :barrier-fault)
               (throw (ex-info "Simulated barrier failure" {:error :simulated-barrier-throw})))

           (not durable-ok?)
           {:ok? false :error :durable-barrier-unsupported}

           (contains? fx :durable)
           (let [res (sim-persist! sim-atom fx enqueue! true)]
             (when (:ok? res)
               (swap! sim-atom update :exec-log conj fx))
             res)

           :else
           (do (swap! sim-atom (fn [s]
                                 (-> s
                                     (update :exec-log conj fx)
                                     (assoc-in [:disk (or (:key fx) :durable)] (:payload fx)))))
               {:ok? true})))
       (do
         (swap! sim-atom update :exec-log conj fx)
         (case (:fx/type fx)
           :fx/net
           (case (:op fx)
             (:send :listen :open :close)
             (swap! sim-atom (fn [s]
                               (-> s
                                   (update :sent-stream-frames conj fx)
                                   (update :network-queue conj fx))))
             nil)

           :fx/cas
           (case (:op fx)
             :get (let [bs (get-in @sim-atom [:cas (:cid fx)])]
                    (swap! sim-atom update :cas-ops conj fx)
                    (when (and (:req-id fx) (fn? enqueue!))
                      (enqueue! [(cas-loaded-event fx bs)])))
             :put (swap! sim-atom (fn [s]
                                    (-> s
                                        (assoc-in [:cas (:cid fx)] (:bytes fx))
                                        (update :cas-ops conj fx))))
             :delete (swap! sim-atom (fn [s]
                                       (-> s
                                           (update :cas dissoc (:cid fx))
                                           (update :cas-ops conj fx))))
             :stat (swap! sim-atom update :cas-ops conj fx)
             nil)

           :fx/persist
           (case (:op fx)
             (:async :prune) (swap! sim-atom update :async-writes conj fx)
             nil)

           :fx/http
           (case (:op fx)
             (:request :respond) (driver/shell-http-request! sim-atom fx enqueue! 16)
             nil)

           :fx/crypto
           (case (:op fx)
             (:sign :agree :prf) (driver/shell-crypto-op! sim-atom fx enqueue!)
             nil)

           :fx/timer
           (case (:op fx)
             (:set :cancel) (swap! sim-atom update :timers conj fx)
             nil)

           :fx/emit
           (case (:op fx)
             (:event :reply :sink) (swap! sim-atom update :telemetry conj fx)
             nil)

           :fx/host
           (case (:op fx)
             (:activate-bundle :spawn :kill) (driver/shell-host-control! sim-atom fx enqueue!)
             nil)

           nil))))))

(defrecord ^{:doc "Deterministic `IShell` implementation for VOPR/Hive and SC-4 fault injection."}
 SimShell [state-atom]
  shell/IShell
  (exec-fx! [_ fx enqueue!]
    (execute-single-effect! state-atom fx enqueue! true))
  schema/IShell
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
  "Creates a deterministic `SimShell` instance with a single root state atom."
  ([] (create-sim-shell {}))
  ([opts]
   (->SimShell
    (atom (merge {:persist-mode :auto :disk-bytes nil :disk {} :last-fsync-seq 0 :last-persist-meta nil
                  :pending-persists [] :async-writes [] :http-requests [] :host-ops [] :host-handles {}
                  :sent-stream-frames [] :network-queue [] :exec-log []
                  :cas {} :cas-ops [] :crypto-requests [] :timers [] :telemetry []}
                 (select-keys opts [:persist-mode :key-provider :dsa-provider :on-http-request :on-host-control])
                 {:durable-barrier? (if (contains? opts :durable-barrier?)
                                      (boolean (:durable-barrier? opts))
                                      (not= :browser (:profile opts)))})))))

(defn last-persisted-bytes
  "Returns the last durably written `state.fressian` byte buffer on simulated disk (or nil)."
  [sim-shell]
  (:disk-bytes @(:state-atom sim-shell)))

(defn sent-stream-frames
  "Returns the vector of all outbound `:fx/stream` / `:fx/net` effects ever emitted through `SimShell`."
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
  "Completes the head queued `:fx/persist` effect in `:manual` mode."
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
