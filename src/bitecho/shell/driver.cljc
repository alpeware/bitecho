(ns bitecho.shell.driver
  "BIP-080A1: Single canonical, declarative cross-platform (`.cljc`) shell driver,
   effect executor, SC-4 global FIFO persistence barrier fence, bounded inbound
   event queue, and coalescing diagnostic aggregator (`AGENTS.md` Rules 2, 4, 5).
   - 0 local atoms (`create-driver` reuses `runtime/create-runtime`'s single root atom).
   - Strictly closed over the 10 registered `:fx/*` families (`bitecho.fx/effect-families`).
   - Zero silent drops: every unknown effect, throwing handler, stale callback,
     barrier failure, or inbound-queue overflow emits a counted `:fx/diagnose`."
  (:require [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.runtime :as runtime]
            [bitecho.schema :as schema]
            [bitecho.state.root :as state-root]
            [clojure.string :as str]))

(def ^:const default-max-depth "Default recursive effect-dispatch depth ceiling." 32)
(def ^:const default-max-inbound-queue "Default bounded inbound event queue capacity." 256)

(def ^:private outbound-send-tags
  #{:fx/send :send :broadcast :net-envelope :net/send-envelopes
    :relay-send :http/replicate-pointer :http/replicate-blob :broadcast-heartbeat})

(def ^:private reply-emit-ops
  #{:rpc-reply :mealy-rpc-reply :send-peer-rpc-res :response :complete-rpc
    :light/command-result :send-plugin-describe})

(def ^:private default-barrier-persist-ops
  #{:save-root :wal-append-fsync})

(defn- raw-tag-of [fx]
  (when (map? fx) (or (:fx/type fx) (:effect fx) (:type fx) (:kind fx))))

(defn- err-message [e]
  (or #?(:clj (.getMessage ^Throwable e) :cljs (.-message e)) (str e)))

(defn- diag-map [code extra]
  (assoc extra :fx/type :fx/diagnose :code code :reason code :severity :error))

(defn outbound-send-effect?
  "Returns true iff `[raw-eff norm-eff]` represents an outbound network/send effect
   that must be gated behind `:persist-barrier-fn` when provided."
  [raw-eff norm-eff]
  (let [rt (raw-tag-of raw-eff)
        nt (:fx/type norm-eff)]
    (boolean
     (or (outbound-send-tags rt)
         (outbound-send-tags nt)
         (and (keyword? rt) (str/starts-with? (name rt) "send-"))
         (and (= :fx/stream nt) (= :send (:op norm-eff)))))))

(defn network-visible-effect?
  "Returns true iff canonical `fx` is externally visible (`:fx/send`, `:fx/stream`,
   or reply `:fx/emit`) and therefore MUST be held in global FIFO behind any pending
   SC-4 `:barrier? true` persist."
  [fx]
  (let [ft (:fx/type fx)]
    (boolean
     (or (= :fx/send ft)
         (= :fx/stream ft)
         (and (= :fx/emit ft) (contains? reply-emit-ops (:op fx)))))))

(defn barrier-persist-effect?
  "Returns true iff `fx` is an SC-4 `:fx/persist` barrier (`:barrier? true`, or a
   default barrier op such as `:save-root`/`:wal-append-fsync` when `:barrier?` is not false)."
  [fx]
  (and (= :fx/persist (:fx/type fx))
       (if (contains? fx :barrier?)
         (boolean (:barrier? fx))
         (contains? default-barrier-persist-ops (:op fx)))))

(defn barrier-pending?
  "Returns true iff `state` currently has an in-flight SC-4 persistence barrier."
  [state]
  (= :persisting (get-in state [:ephemeral :persist :phase])))

;; =============================================================================
;; Pure Coalescing Diagnostic Aggregator & Bounded Inbound Queue (Rule 5)
;; =============================================================================

(defn record-coalesced-diagnostic
  "Pure coalescing diagnostic aggregator keyed on `[phase generation reason]`.
   Preserves exact `:count` across reconnect/ICE storms without dropping diagnostics."
  [state diag]
  (let [phase (or (:phase diag) :driver)
        gen (long (or (:generation diag) (:gen diag) (get-in state [:ephemeral :persist :gen]) 0))
        reason (or (:reason diag) (:code diag) :unknown-diagnostic)
        k [phase gen reason]]
    (-> state
        (update-in [:ephemeral :driver :diag-agg k]
                   (fn [prev]
                     {:phase phase :generation gen :reason reason
                      :count (inc (long (or (:count prev) 0)))
                      :last diag}))
        (fx/record-diag reason))))

(defn driver-diagnostics
  "Returns the coalesced diagnostic map `{[phase generation reason] {:count ...}}` from `state`."
  [state]
  (or (get-in state [:ephemeral :driver :diag-agg]) {}))

(defn enqueue-inbound
  "Pure bounded inbound event queue insertion (Rule 5).
   When at `:max-inbound-queue` capacity, fails closed without dropping silently:
   increments `[:ingress gen :inbound-queue-backpressure]` and emits `:fx/diagnose`."
  [state event]
  (let [drv (or (get-in state [:ephemeral :driver]) {})
        q (or (:inbound-queue drv) [])
        max-q (long (or (:max-inbound-queue drv) default-max-inbound-queue))
        gen (long (or (get-in state [:ephemeral :persist :gen]) 0))]
    (if (< (count q) max-q)
      [(assoc-in state [:ephemeral :driver :inbound-queue] (conj q event)) []]
      (let [diag (diag-map :inbound-queue-backpressure
                           {:phase :ingress :generation gen :queue-size (count q) :max-queue max-q})]
        [(record-coalesced-diagnostic state diag) [diag]]))))

;; =============================================================================
;; Pure SC-4 Global FIFO Persistence Barrier Fence
;; =============================================================================

(defn fence-effects
  "Pure SC-4 global FIFO persistence barrier fence over `[state effects]`.
   While ANY `:barrier? true` persist is pending in `[:ephemeral :persist]`, holds ALL
   later network-visible effects (`:fx/send`, `:fx/stream`, reply `:fx/emit`) in global
   FIFO order until `:persist/saved`, or drops them on `:persist/failed` rollback."
  [state effects]
  (reduce
   (fn [[st out] raw-fx]
     (let [fx (fx/normalize-effect raw-fx)
           p (get-in st [:ephemeral :persist])]
       (cond
         (= :fx/diagnose (:fx/type fx)) [(record-coalesced-diagnostic st fx) (conj out fx)]

         (barrier-persist-effect? fx)
         (let [gen (long (or (:gen p) 1))
               seq' (inc (long (or (:seq p) 0)))
               dur (or (:durable fx) (:durable st))]
           [(-> st
                (assoc :durable dur)
                (assoc-in [:ephemeral :persist]
                          (assoc p :phase :persisting :gen gen :seq seq'
                                 :committed (or (:committed p) (:durable st))
                                 :inflight (assoc (or (:inflight p) {}) seq' dur)
                                 :pending-sends (vec (:pending-sends p)))))
            (conj out (assoc fx :barrier? true :gen gen :seq seq' :durable dur))])

         (and (barrier-pending? st) (network-visible-effect? fx))
         [(update-in st [:ephemeral :persist :pending-sends] (fnil conj [])
                     (assoc fx ::barrier-seq (long (or (:seq p) 0)))) out]

         :else [st (conj out fx)])))
   [state []]
   (or effects [])))

(defn handle-persist-callback
  "Pure SC-4 persistence completion handler for `:persist/saved` and `:persist/failed`.
   - Rejects stale generations (`gen != current`) with counted `:stale-generation-ignored`.
   - On `:persist/saved`: commits `:durable`, advances `:last-fsync-seq`, and releases
     all held global-FIFO `:pending-sends` in exact FIFO order.
   - On `:persist/failed`: rolls `:durable` back cleanly to `:committed`, aborts all
     held `:pending-sends`, increments `:gen` to fence late callbacks, and emits
     counted `:persist-barrier-failed` diagnostic."
  [state ev]
  (let [p (get-in state [:ephemeral :persist])
        cur-gen (long (or (:gen p) 1))
        ev-gen (:generation ev)
        op (:op ev)]
    (cond
      (or (not (integer? ev-gen)) (not= (long ev-gen) cur-gen))
      (let [d (diag-map :stale-generation-ignored {:phase :persist :generation cur-gen :actual-generation ev-gen :op op})]
        [(-> state (update-in [:ephemeral :persist :ignored-stale] (fnil inc 0)) (record-coalesced-diagnostic d)) [d]])

      (= :persist/saved op)
      (let [last-fsync (long (or (:last-fsync-seq p) 0))
            ev-seq (long (or (:seq ev) (:seq p) 0))
            acked-seqs (cond-> (set (:acked-seqs p)) (> ev-seq last-fsync) (conj ev-seq))
            inflight (or (:inflight p) {})
            acked (if (seq inflight)
                    (reduce (fn [cur s] (if (contains? acked-seqs s) (long s) (reduced cur)))
                            last-fsync (sort (keys inflight)))
                    (if (or (= ev-seq (inc last-fsync)) (= ev-seq (long (or (:seq p) 0))))
                      (max last-fsync ev-seq)
                      last-fsync))
            rem-acked (into #{} (filter #(> (long %) acked)) acked-seqs)
            committed (if (> acked last-fsync) (get inflight acked (:durable state)) (or (:committed p) (:durable state)))
            {rel true held false} (group-by #(<= (long (or (::barrier-seq %) 0)) acked) (:pending-sends p))]
        [(assoc-in state [:ephemeral :persist]
                   (assoc p :phase (if (< acked (long (or (:seq p) 0))) :persisting :idle)
                          :committed committed
                          :inflight (into {} (remove #(<= (long (key %)) acked) inflight))
                          :acked-seqs rem-acked
                          :pending-sends (vec held) :last-fsync-seq acked))
         (mapv #(dissoc % ::barrier-seq) rel)])

      (= :persist/failed op)
      (let [ng (inc cur-gen)
            committed (or (:committed p) {})
            d (diag-map :persist-barrier-failed {:phase :persist :generation ng
                                                 :aborted-sends (count (:pending-sends p))
                                                 :error (or (:error ev) :persist-failed)})]
        [(-> state
             (assoc :durable committed)
             (assoc-in [:ephemeral :persist] (assoc p :phase :idle :gen ng :committed committed :inflight {} :acked-seqs #{} :pending-sends []))
             (record-coalesced-diagnostic d))
         [d]])

      :else [state []])))

;; =============================================================================
;; Canonical 10-Family Effect Op Dispatch Table (IShell Boundary)
;; =============================================================================

(defn- ishell-exec-one! [shell fx enq!] (fx/exec-effects! shell [fx] enq!))
(defn- ishell-barrier! [shell fx enq!] (fx/write-barrier-fsync! shell fx enq!))
(defn- ishell-async-persist! [shell fx enq!] (fx/write-async-atomic! shell fx enq!))
(defn- ishell-http-ctrl! [shell fx enq!] (fx/http-request! shell (assoc fx :pool (or (:pool fx) :control)) enq!))
(defn- ishell-http-bulk! [shell fx enq!] (fx/http-request! shell (assoc fx :pool :bulk-replication) enq!))
(defn- ishell-host! [shell fx enq!] (fx/host-control! shell fx enq!))

(def canonical-op-handlers
  "Complete canonical dispatch table mapping every emitted `(:fx/type, :op)` pair
   across all registered `:fx/*` families to real `bitecho.fx/IShell` handlers."
  {;; :fx/cas
   :cache-delete ishell-exec-one!
   :cache-put ishell-exec-one!
   :fetch-blob ishell-exec-one!
   :get-chunk ishell-exec-one!
   :put ishell-exec-one!
   :put-cache-blob ishell-exec-one!
   :put-chunk ishell-exec-one!
   :write-cold-blob ishell-exec-one!
   ;; :fx/crypto
   :sign-and-emit ishell-exec-one!
   :sign-envelope-v2 ishell-exec-one!
   ;; :fx/emit
   :accept-config-update ishell-exec-one!
   :accept-offer ishell-exec-one!
   :accept-pointer-move ishell-exec-one!
   :accept-rollback-move ishell-exec-one!
   :audit ishell-exec-one!
   :audit-record ishell-exec-one!
   :auto-update-applied ishell-exec-one!
   :broadcast-channel ishell-exec-one!
   :complete-rpc ishell-exec-one!
   :emit ishell-exec-one!
   :emit-event ishell-exec-one!
   :gate-synced ishell-exec-one!
   :leader-elected ishell-exec-one!
   :lifecycle-phase ishell-exec-one!
   :mealy-rpc-reply ishell-exec-one!
   :obs-record ishell-exec-one!
   :persist-committed ishell-exec-one!
   :policy-updated ishell-exec-one!
   :regression-seed-capture ishell-exec-one!
   :reject-duplicate ishell-exec-one!
   :response ishell-exec-one!
   :return-cached-devops-response ishell-exec-one!
   :rpc-reply ishell-exec-one!
   :send-peer-rpc-res ishell-exec-one!
   :send-plugin-describe ishell-exec-one!
   :stdout-event ishell-exec-one!
   :write-sink ishell-exec-one!
   :light/command-result ishell-exec-one!
   ;; :fx/exec
   :cancel-datalog-session ishell-host!
   :execute-mealy-turn ishell-host!
   :execute-peer-rpc ishell-host!
   :execute-plugin-invoke ishell-host!
   :kill-mealy-process ishell-host!
   :reconcile-ledger ishell-host!
   :run-auto-sync ishell-host!
   :submit-vault-spend-dac-issue ishell-host!
   :vcs-export-git ishell-host!
   :vcs-materialize-checkout ishell-host!
   ;; :fx/host
   :activate-leader ishell-host!
   :apply-binpkgs ishell-host!
   :apply-host-binpkgs ishell-host!
   :atomic-swap-and-restart-light-node ishell-host!
   :cold-reboot ishell-host!
   :create-btrfs-snapshot ishell-host!
   :enter-secondary ishell-host!
   :exit-75-respawn ishell-host!
   :kexec-reboot ishell-host!
   :restore-lkg-light-bundle ishell-host!
   :restore-lkg-node-bundle ishell-host!
   :restore-pre-migration-snapshot ishell-host!
   :restore-rootfs-snapshot ishell-host!
   :revert-config-pointer ishell-host!
   :stage-light-bundle ishell-host!
   :swap-full-node-bundle ishell-host!
   :take-rootfs-snapshot ishell-host!
   :caretaker/stop ishell-host!
   ;; :fx/persist
   :fs-create-exclusive ishell-barrier!
   :fs-reclaim-stale ishell-barrier!
   :fs-release-lock ishell-barrier!
   :persist-plugin-pins ishell-async-persist!
   :persist-updater-policy ishell-async-persist!
   :pointer-put ishell-async-persist!
   :prune-snapshots ishell-async-persist!
   :release-sends ishell-exec-one!
   :save ishell-async-persist!
   :save-root ishell-barrier!
   :wal-append-fsync ishell-barrier!
   :web-lock-request ishell-async-persist!
   :write-snapshot ishell-async-persist!
   ;; :fx/send
   :anchor-to-parent ishell-http-ctrl!
   :broadcast-dac-revocation ishell-exec-one!
   :broadcast-heartbeat ishell-exec-one!
   :dispatch-peer-replication ishell-http-bulk!
   :eager-push-blob ishell-http-bulk!
   :fanout-intent ishell-exec-one!
   :fetch-bundle-blob ishell-http-bulk!
   :fetch-bundle-mesh-chunks ishell-exec-one!
   :fetch-crl ishell-http-ctrl!
   :fetch-pointer ishell-http-ctrl!
   :fetch-quorum-sync ishell-http-ctrl!
   :forward-to-agents ishell-exec-one!
   :forward-to-validators ishell-exec-one!
   :net-envelope ishell-exec-one!
   :replicate-pointer ishell-http-bulk!
   :send-ledger-sync-request ishell-exec-one!
   :send-transport ishell-exec-one!
   :transmit-rpc ishell-exec-one!
   :http/fetch-keybox-bundle ishell-http-ctrl!
   :http/post-directory ishell-http-ctrl!
   :http/replicate-pointer ishell-http-bulk!
   :net/send-envelopes ishell-exec-one!
   ;; :fx/stream
   :close ishell-exec-one!
   :close-node ishell-exec-one!
   :close-p2p-peer ishell-exec-one!
   :close-peer ishell-exec-one!
   :close-resources ishell-exec-one!
   :destroy-socket ishell-exec-one!
   :dial ishell-exec-one!
   :downgrade-to-mesh ishell-exec-one!
   :end-socket ishell-exec-one!
   :force-destroy-pair ishell-exec-one!
   :open ishell-exec-one!
   :p2p-dial ishell-exec-one!
   :send ishell-exec-one!
   ;; :fx/timer
   :cancel-auto-sync-timer ishell-exec-one!
   :cancel-drain-timeout ishell-exec-one!
   :cancel-timer ishell-exec-one!
   :clear-drain-timeout ishell-exec-one!
   :reschedule-auto-sync ishell-exec-one!
   :reschedule-timer ishell-exec-one!
   :schedule-drain-timeout ishell-exec-one!
   :schedule-http-retry ishell-exec-one!})

(defn dispatch-canonical-op!
  "Dispatches a single normalized canonical `:fx/*` effect through `canonical-op-handlers`
   against `shell` (implementing `bitecho.fx/IShell`)."
  [shell fx enqueue-events!]
  (let [nfx (fx/normalize-effect fx)
        h (get canonical-op-handlers (:op nfx))]
    (cond
      (and (= :fx/persist (:fx/type nfx)) (contains? nfx :barrier?))
      (if (:barrier? nfx)
        (fx/write-barrier-fsync! shell nfx enqueue-events!)
        (fx/write-async-atomic! shell nfx enqueue-events!))

      (fn? h) (h shell nfx enqueue-events!)
      :else (fx/exec-effects! shell [nfx] enqueue-events!))))

;; =============================================================================
;; Shared IShell Adapter Helpers (Zero Duplication Across JVM/Node/Browser/Sim)
;; =============================================================================

(defn shell-caps
  "Builds canonical `IShell/shell-capabilities` map."
  ([durable-barrier? ctrl-max] (shell-caps durable-barrier? ctrl-max nil))
  ([durable-barrier? ctrl-max extra]
   (merge {:durable-barrier? (boolean durable-barrier?)
           :http-pools {:control {:max-sockets ctrl-max} :bulk-replication {:max-sockets 2}}}
          extra)))

(defn shell-http-request!
  "Shared partitioned-pool (`:control` vs `:bulk-replication`, `maxSockets: 2`) HTTP helper.
   Strips `:body` buffers and callback closures (`:on-response`, `:on-error`, any `fn?` values)
   from the retained `[:http-requests]` log entry while passing the full request to `:on-http-request`."
  [state-atom req enqueue-events! ctrl-max]
  (let [pool (if (= :bulk-replication (:pool req)) :bulk-replication :control)
        entry (assoc req :pool pool :max-sockets (if (= :bulk-replication pool) 2 ctrl-max))
        log-entry (into {} (remove (fn [[k v]] (or (#{:body :on-response :on-error} k) (fn? v)))) entry)]
    (swap! state-atom update :http-requests schema/conj-bounded log-entry)
    (when-let [f (:on-http-request @state-atom)] (f entry enqueue-events!))))

(defn shell-host-control!
  "Shared `:fx/host` / `:fx/exec` adapter helper."
  [state-atom fx enqueue-events!]
  (swap! state-atom update :host-ops schema/conj-bounded fx)
  (when-let [f (:on-host-control @state-atom)] (f fx enqueue-events!)))

(defn shell-crypto-op!
  "Shared `:fx/crypto` adapter helper delegating strictly to `IKeyProvider`."
  [state-atom fx enqueue-events!]
  (swap! state-atom update :crypto-requests schema/conj-bounded fx)
  (let [st @state-atom
        ev (env2/execute-crypto-effect (:key-provider st) fx {:dsa-provider (:dsa-provider st)})]
    (when (fn? enqueue-events!) (enqueue-events! [ev]))))

(defn shell-cas-op!
  "Shared `:fx/cas` adapter helper with optional `:on-cas` hook."
  [state-atom fx]
  (if-let [f (:on-cas @state-atom)]
    (f fx)
    (do
      (swap! state-atom
             #(case (:op fx)
                :put-chunk (assoc-in % [:cas (:cid fx)] (:bytes fx))
                :delete-chunk (update % :cas dissoc (:cid fx))
                (update % :cas-ops schema/conj-bounded fx)))
      nil)))

(defn shell-persist-durable!
  "Shared JVM/Node `:fx/persist` helper enforcing `sanitize-persist-durable`, fail-closed
   `:missing-state-file`, `write-fn`, parent-dir fsync diagnostics, and `:persist/saved`/`:persist/failed`."
  [state-atom fx enqueue-events! barrier? write-fn]
  (let [st @state-atom
        sf (or (:path fx) (:state-file st))
        has-p? (schema/non-blank-str? sf)
        san (runtime/sanitize-persist-durable (:durable fx))
        emit! #(when (fn? enqueue-events!) (enqueue-events! [(merge {:ingress :shell :generation (:gen fx) :seq (:seq fx)} %)]))]
    (cond
      (not (:ok? san)) (emit! {:op :persist/failed :error (:code san)})
      (and (not has-p?) (not (:allow-memory-only? st))) (emit! {:op :persist/failed :error :missing-state-file})
      :else
      (try
        (let [enc (fressian/encode-canonical (:durable san))
              dr (when has-p? (write-fn sf enc))
              df? (and (map? dr) (false? (:ok? dr)))]
          (when df?
            (let [dfx {:fx/type :fx/diagnose :code :parent-dir-fsync-failed :detail (:detail dr)}]
              (when-let [f (:on-telemetry @state-atom)] (f dfx))
              (swap! state-atom update :telemetry schema/conj-bounded dfx)))
          (if (and df? (:strict-dir-fsync? @state-atom))
            (emit! {:op :persist/failed :error :parent-dir-fsync-failed})
            (do
              (when-let [f (:on-persist @state-atom)] (f fx))
              (swap! state-atom assoc :last-persist-meta
                     {:gen (:gen fx) :seq (:seq fx) :bytes #?(:clj (alength ^bytes enc) :cljs (.-length enc)) :barrier? (boolean barrier?)})
              (emit! {:op :persist/saved}))))
        (catch #?(:clj Throwable :cljs :default) _ (emit! {:op :persist/failed :error :persist-io-failed}))))))

;; =============================================================================
;; Single-Root-Atom Declarative Shell Driver Coordinator (Rule 4)
;; =============================================================================

(defn swap-transition!
  "Single-authority reducer swap helper: applies pure `(step-fn st) -> [st' res]`
   to atom or cursor `a`, stores `st'`, and returns `res` (`0` extra atoms).
   Under JVM `swap!` retries, `step-fn` MUST be strictly pure and side-effect-free."
  [a step-fn]
  (let [out (volatile! nil)]
    (swap! a (fn [st]
               (let [[st' res] (step-fn st)]
                 (vreset! out res)
                 st')))
    @out))

(defn create-driver
  "Creates a single-root-atom declarative shell driver bound to `shell` (`IShell`)
   and pure `(step-fn state event) -> [state' fx]`. Zero local atoms (delegates to
   `runtime/create-runtime`)."
  ([initial-durable shell step-fn] (create-driver initial-durable shell step-fn nil))
  ([initial-durable shell step-fn {:keys [max-inbound-queue state-atom]}]
   (let [rt (runtime/create-runtime initial-durable shell {:state-atom state-atom})
         sa (:state-atom rt)]
     (swap! sa (fn [st]
                 (-> st
                     (assoc-in [:ephemeral :driver]
                               {:inbound-queue []
                                :max-inbound-queue (long (or max-inbound-queue default-max-inbound-queue))
                                :diag-agg {}})
                     (update-in [:ephemeral :persist]
                                #(merge {:phase :idle :gen 1 :seq 0 :last-fsync-seq 0 :acked-seqs #{}
                                         :committed (:durable st) :pending-sends [] :ignored-stale 0}
                                        %)))))
     {:state-atom sa :shell shell :step-fn step-fn})))

(defn driver-state
  "Returns the current root state snapshot of `driver`."
  [driver]
  @(:state-atom driver))

(defn dispatch-driver-event!
  "Atomically steps `driver` with `event` (enforcing SC-4 global FIFO persistence
   barrier fencing and stale-generation callback rejection) and executes resulting
   effects via `dispatch-canonical-op!`."
  [driver event]
  (let [sa (:state-atom driver)
        shell (:shell driver)
        step-fn (:step-fn driver)
        effs (swap-transition!
              sa
              (fn [st]
                (if (#{:persist/saved :persist/failed} (:op event))
                  (handle-persist-callback st event)
                  (let [[st1 raw-fx] (fx/normalize-step-result st (step-fn st event))]
                    (fence-effects st1 raw-fx)))))]
    (when (seq effs)
      (let [enq! (fn [evs] (doseq [ev evs] (dispatch-driver-event! driver ev)))]
        (run! #(dispatch-canonical-op! shell % enq!) effs)))
    effs))

(defn enqueue-driver-event!
  "Enqueues `event` into `driver`'s bounded inbound queue. Fails closed with counted
   `:inbound-queue-backpressure` diagnostic when full."
  [driver event]
  (let [diags (swap-transition! (:state-atom driver) #(enqueue-inbound % event))]
    (when (seq diags)
      (fx/exec-effects! (:shell driver) diags (fn [_] nil)))
    {:accepted? (empty? diags) :diagnostics diags}))

(defn drain-driver-queue!
  "Drains all currently queued inbound events from `driver` in FIFO order."
  [driver]
  (let [batch (swap-transition!
               (:state-atom driver)
               (fn [st]
                 (let [q (vec (or (get-in st [:ephemeral :driver :inbound-queue]) []))]
                   [(assoc-in st [:ephemeral :driver :inbound-queue] []) q])))]
    (doseq [ev batch]
      (dispatch-driver-event! driver ev))
    (count batch)))

;; =============================================================================
;; Canonical Effect Executor & Bounded Step-and-Exec (Drop-in kernel-exec API)
;; =============================================================================

(defn- run-persist-barrier! [barrier-fn]
  (try
    (let [r (barrier-fn)]
      (cond
        (false? r) {:ok? false :error :persist-barrier-returned-false}
        (and (map? r) (false? (:ok? r))) {:ok? false :error (or (:error r) :persist-barrier-failed)}
        :else {:ok? true :result r}))
    (catch #?(:clj Throwable :cljs :default) e {:ok? false :error (err-message e)})))

(defn- resolve-handler [handlers raw-eff norm-eff raw-tag unk? default-h]
  (let [nt (:fx/type norm-eff) op (:op norm-eff)
        h #(when (fn? %1) [%1 %2])]
    (or (when-not unk? (h (get handlers [nt op]) norm-eff))
        (when (and (not unk?) (some? op)) (h (get handlers op) norm-eff))
        (h (get handlers raw-tag) (if (and (fx/effect-families raw-tag) (not= :fx/diagnose raw-tag)) norm-eff raw-eff))
        (when-not unk? (h (get handlers nt) (if (= :fx/diagnose nt) raw-eff norm-eff)))
        (when (and (= :fx/diagnose nt) (not unk?)) (h (get handlers :diagnose) raw-eff))
        (h default-h raw-eff))))

(defn- emit-diag! [on-diag! diag]
  (if (fn? on-diag!)
    (try (on-diag! diag) [diag nil]
         (catch #?(:clj Throwable :cljs :default) e
           [diag (diag-map :on-diagnose-handler-threw
                           {:original-code (or (:code diag) (:reason diag)) :error (err-message e)})]))
    [diag nil]))

(defn- record-exec-diag [acc counter-k on-diag! diag]
  (let [[d err-d] (emit-diag! on-diag! diag)]
    (cond-> (-> acc (update counter-k inc) (update :diagnosed inc) (update :diagnostics conj d))
      err-d (-> (update :errors inc) (update :diag-callback-errors (fnil inc 0)) (update :diagnostics conj err-d)))))

(defn exec-effects!
  "Canonical cross-platform effect executor (`AGENTS.md` Rules 2, 4, 5)."
  ([effects handlers] (exec-effects! effects handlers nil))
  ([effects handlers {:keys [on-diagnose! default-handler persist-barrier-fn on-barrier-rollback!]}]
   (let [raw-vec (vec effects)
         pairs (mapv vector raw-vec (fx/normalize-effects raw-vec))
         hmap (if (map? handlers) handlers {})
         out? #(outbound-send-effect? (first %) (second %))
         init-bst (if (and (fn? persist-barrier-fn) (some out? pairs)) :pending :ok)
         disp! (fn [acc raw norm rt nt unk?]
                 (if-let [[hfn payload] (resolve-handler hmap raw norm rt unk? default-handler)]
                   (try
                     (let [res (hfn payload)
                           fevs (when (map? res) (or (:follow-up-events res) (:events res)))]
                       (cond-> (update acc :executed inc) (sequential? fevs) (update :follow-up-events into fevs)))
                     (catch #?(:clj Throwable :cljs :default) e
                       (record-exec-diag acc :errors on-diagnose!
                                         (diag-map :effect-handler-threw {:effect-type (or rt nt) :effect-op (:op norm) :error (err-message e) :raw raw}))))
                   (if (and (= :fx/diagnose nt) (not unk?) (fn? on-diagnose!))
                     (record-exec-diag acc :executed on-diagnose! raw)
                     (record-exec-diag acc :unknown on-diagnose!
                                       (diag-map :unknown-effect-type {:effect-type (or rt nt) :effect-op (:op norm) :raw raw})))))]
     (dissoc
      (reduce
       (fn [acc [raw norm]]
         (let [rt (raw-tag-of raw) nt (:fx/type norm)
               unk? (and (= :fx/diagnose nt) (= :unknown-effect-kind (:code norm)))]
           (if (outbound-send-effect? raw norm)
             (let [acc1 (if (= :pending (:barrier-st acc))
                          (let [bres (run-persist-barrier! persist-barrier-fn)]
                            (if (:ok? bres)
                              (assoc acc :barrier-st :ok)
                              (do
                                (when (fn? on-barrier-rollback!)
                                  (try (on-barrier-rollback! bres) (catch #?(:clj Throwable :cljs :default) _ nil)))
                                (record-exec-diag (assoc acc :barrier-st :failed :barrier-failed? true)
                                                  :aborted-sends on-diagnose!
                                                  (diag-map :persist-barrier-failed {:aborted-sends (count (filter out? pairs)) :error (:error bres)})))))
                          acc)]
               (if (= :ok (:barrier-st acc1))
                 (disp! acc1 raw norm rt nt unk?)
                 (if (and (= :pending (:barrier-st acc)) (= :failed (:barrier-st acc1)))
                   acc1
                   (update acc1 :aborted-sends inc))))
             (disp! acc raw norm rt nt unk?))))
       {:executed 0 :errors 0 :unknown 0 :diagnosed 0 :aborted-sends 0 :diag-callback-errors 0
        :barrier-failed? false :follow-up-events [] :diagnostics [] :barrier-st init-bst}
       pairs)
      :barrier-st))))

(defn step-and-exec!
  "Atomically steps `root-atom` with native `(step-fn state event) -> [state' fx]`,
   executes emitted effects via `exec-effects!`, and drains follow-up events up to `:max-depth`."
  ([root-atom step-fn event handlers] (step-and-exec! root-atom step-fn event handlers nil))
  ([root-atom step-fn event handlers opts]
   (let [max-d (long (or (:max-depth opts) default-max-depth))
         sum-ks [:executed :errors :unknown :diagnosed :aborted-sends]]
     (loop [q [event] d 0 diags [] totals {:executed 0 :errors 0 :unknown 0 :diagnosed 0 :aborted-sends 0}]
       (cond
         (empty? q)
         {:state @root-atom :steps d :cap-exceeded? false :dropped-events 0 :diagnostics diags :summary totals}

         (>= d max-d)
         (let [[dg err-d] (emit-diag! (:on-diagnose! opts)
                                      (diag-map :kernel-exec-drain-cap-exceeded {:max-depth max-d :depth d :dropped-events (count q)}))]
           {:state @root-atom :steps d :cap-exceeded? true :dropped-events (count q)
            :diagnostics (cond-> (conj diags dg) err-d (conj err-d))
            :summary (cond-> (update totals :diagnosed inc)
                       err-d (-> (update :errors inc) (update :diag-callback-errors (fnil inc 0))))})

         :else
         (let [res (exec-effects! (swap-transition! root-atom #(fx/normalize-step-result % (step-fn % (first q)))) handlers opts)]
           (recur (into (subvec q 1) (:follow-up-events res)) (inc d)
                  (into diags (:diagnostics res)) (merge-with + totals (select-keys res sum-ks)))))))))

(defn exec-conn-effects!
  "Shared Rule 4/5 connection-transition effect runner (`:close-node`, `:diagnose`, `:ignore-stale`)."
  [effects {:keys [close-node! on-diagnose! diagnose-fn diagnostics-atom]}]
  (let [dfn (or on-diagnose! diagnose-fn)
        diag! #(do (when (fn? dfn) (dfn %))
                   (when (and diagnostics-atom
                              #?(:clj (instance? clojure.lang.IAtom diagnostics-atom)
                                 :cljs (satisfies? IAtom diagnostics-atom)))
                     (swap! diagnostics-atom (fn [c] (vec (take-last 64 (conj (vec c) %)))))))]
    (exec-effects! effects {:close-node #(when (and (:node %) close-node!) (close-node! (:node %)))
                            :fx/diagnose diag! :diagnose diag! :ignore-stale diag!})))

(defn exec-writer-effects!
  "Shared snapshot-writer effect runner (`:write-snapshot`, `:prune-snapshots`, `:fx/diagnose`)."
  [effects {:keys [write-snapshot! prune-snapshots! on-diagnose!]}]
  (exec-effects! effects
                 (cond-> {}
                   (fn? write-snapshot!) (assoc :write-snapshot write-snapshot!)
                   (fn? prune-snapshots!) (assoc :prune-snapshots prune-snapshots!)
                   (fn? on-diagnose!) (assoc :fx/diagnose on-diagnose! :diagnose on-diagnose!))))

(defn run-writer-step!
  "Drains bounded snapshot-writer follow-up transitions via `exec-writer-effects!`,
   returning `[final-writer-state ok-res wrote?]`."
  [transition-fn init-wst init-effs handlers]
  (loop [wst init-wst effs init-effs ok-res {:ok? true} wrote? false depth 0]
    (if (or (empty? effs) (>= depth 8))
      [wst ok-res wrote?]
      (let [{:keys [unknown follow-up-events]} (exec-writer-effects! effs handlers)
            fail-ev (first (filter #(false? (:ok? %)) follow-up-events))
            ok1 (cond (pos? (long (or unknown 0))) {:ok? false :error :no-snapshot-effect-executed}
                      fail-ev {:ok? false :error (or (:error fail-ev) :snapshot-write-failed)}
                      :else ok-res)
            [wst' next-effs] (reduce (fn [[w acc] ev]
                                       (let [[w' e'] (transition-fn w (dissoc ev :ok? :wrote?))]
                                         [w' (into acc e')]))
                                     [wst []] follow-up-events)]
        (recur wst' next-effs ok1 (or wrote? (boolean (some :wrote? follow-up-events))) (inc depth))))))

(defn exec-wal-effects!
  "Shared gateway WAL effect runner (`:append-wal`, `:fx/diagnose`) backed by `exec-effects!`."
  [effects {:keys [append-wal! on-diagnose!]}]
  (exec-effects! effects
                 (cond-> {}
                   (fn? append-wal!) (assoc :append-wal append-wal! [:fx/persist :append-wal] append-wal!)
                   (fn? on-diagnose!) (assoc :fx/diagnose on-diagnose! :diagnose on-diagnose!))
                 (when (fn? on-diagnose!) {:on-diagnose! on-diagnose!})))

(defn exec-mesh-conn-effects!
  "Shared validator mesh connection effect runner (`:close-node`, `:fx/diagnose`, `:ignore-stale`)
   backed by `exec-effects!`."
  [effects {:keys [close-node! on-diagnose!]}]
  (let [c #(when (:node %) (close-node! (:node %)))]
    (exec-effects! effects
                   (cond-> {}
                     (fn? close-node!) (assoc :close-node c [:fx/stream :close-node] c)
                     (fn? on-diagnose!) (assoc :fx/diagnose on-diagnose! :diagnose on-diagnose! :ignore-stale on-diagnose!))
                   (when (fn? on-diagnose!) {:on-diagnose! on-diagnose!}))))

(defn dispatch-updater-effect!
  "Shared IO-injected effect dispatcher for `reduce-light-update-tick` across Node light-node,
   Node full-node, browser, and JVM updater shells, backed by `exec-effects!`."
  [eff io dispatch!]
  (let [opt (fn [k & args] (when-let [f (get io k)] (apply f args)))
        http! (:fetch-http! io)]
    (exec-effects!
     [eff]
     {:fetch-pointer
      #(let [u (:pointer-url io)]
         (http! u {:proxy-url (:proxy-url %) :timeout-ms 15000}
                (fn [res]
                  (let [c (state-root/classify-updater-pointer-response
                           {:res res :pointer-url u :trusted-deploy-authorities (:trusted-deploy-authorities io)
                            :mesh-connected? (boolean (opt :mesh-connected?)) :epoch (opt :read-epoch) :generation (:generation %)})]
                    (if (:ok? c) (do (opt :on-pointer-ok! c) (dispatch! (:event c))) (opt :on-pointer-error! c))))))
      :fetch-crl
      #(when (schema/non-blank-str? (:crl-url %))
         (http! (:crl-url %) {:proxy-url (:proxy-url %) :timeout-ms 15000}
                (fn [res]
                  (let [c (state-root/classify-updater-crl-response
                           {:res res :crl-url (:crl-url %) :from-poll? (:from-poll? %) :epoch (opt :read-epoch) :generation (:generation %)})]
                    (when-not (:ok? c) (opt :on-crl-error! c))
                    (dispatch! (:event c))))))
      :persist-updater-policy #(when (map? (:policy %)) (opt :persist-policy! (:policy %)))
      :fetch-bundle-mesh-chunks #(opt :fetch-mesh-chunks! % dispatch!)
      :schedule-http-retry #(opt :schedule-retry! (max 100 (long (or (:delay-ms %) 1000)))
                                 (fn [] (dispatch! {:type :http-retry-timer-fired :generation (:generation %)})))
      :fetch-bundle-blob
      #(let [u (or (:url %) (state-root/build-blob-fetch-url (:pointer-url io) (:cid %)))]
         (http! u {:proxy-url (:proxy-url %) :timeout-ms (if (:range %) 15000 30000) :range (:range %)}
                (fn [res]
                  (let [c (state-root/classify-updater-blob-response
                           {:res res :cid (:cid %) :range-vec (:range %) :generation (:generation %) :url u})]
                    (when (:stage-bytes? c) (opt :set-staged-bytes! (:bytes c)))
                    (when (:diagnose? c) (opt :on-blob-error! (:diagnose-detail c)))
                    (dispatch! (:event c))))))
      :stage-light-bundle #(opt :stage-bundle! %)
      :atomic-swap-and-restart-light-node #(opt :atomic-swap! % dispatch!)
      :restore-lkg-light-bundle #(opt :restore-lkg! %)
      :diagnose #(opt :on-diagnose! %)
      :obs-record #(opt :on-obs-record! %)})))

(defn make-shell-exec-handlers
  "Builds a canonical cross-platform `step-and-exec!` handler map delegating all
   10 `:fx/*` families to any `bitecho.fx/IShell` instance."
  [shell]
  (let [delegate! (fn [eff]
                    #?(:clj
                       (let [fevs (java.util.ArrayList.)]
                         (dispatch-canonical-op! shell eff #(doseq [ev %] (.add fevs ev)))
                         {:follow-up-events (vec fevs)})
                       :cljs
                       (let [fevs #js []]
                         (dispatch-canonical-op! shell eff #(doseq [ev %] (.push fevs ev)))
                         {:follow-up-events (vec (array-seq fevs))})))]
    (zipmap fx/effect-families (repeat delegate!))))
