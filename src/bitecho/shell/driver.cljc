(ns bitecho.shell.driver
  "BIP-080A1: Single canonical, declarative cross-platform (`.cljc`) shell driver,
   effect executor, SC-4 global FIFO persistence barrier fence, bounded inbound
   event queue, and coalescing diagnostic aggregator (`AGENTS.md` Rules 2, 4, 5).
   - 0 local atoms (`create-driver` reuses `runtime/create-runtime`'s single root atom).
   - Strictly closed over the 10 registered `:fx/*` families (`bitecho.fx/effect-families`).
   - Zero silent drops: every unknown effect, throwing handler, stale callback,
     barrier failure, or inbound-queue overflow emits a counted `:fx/diagnose`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.kernel :as kernel]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.storage.app-release :as app-rel]
            [clojure.string :as str]
            #?(:cljs [goog.object :as gobj])))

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
   Preserves exact `:count` across reconnect/ICE storms without dropping diagnostics.
   When `fold-kernel?` is true (default, for driver-originated diagnostics), also folds
   into `[:diagnostics]` via `kernel/fold-diagnostics`."
  ([state diag] (record-coalesced-diagnostic state diag true))
  ([state diag fold-kernel?]
   (let [phase (or (:phase diag) :driver)
         gen (long (or (:generation diag) (:gen diag) (get-in state [:ephemeral :persist :gen]) 0))
         reason (or (:reason diag) (:code diag) :unknown-diagnostic)
         k [phase gen reason]
         st1 (update-in state [:ephemeral :driver :diag-agg k]
                        (fn [prev]
                          {:phase phase :generation gen :reason reason
                           :count (inc (long (or (:count prev) 0)))
                           :last diag}))]
     (if fold-kernel?
       (first (kernel/fold-diagnostics st1 [(assoc diag :fx/type :fx/diagnose :code reason)]))
       st1))))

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
         (= :fx/diagnose (:fx/type fx)) [(record-coalesced-diagnostic st fx false) (conj out fx)]

         (barrier-persist-effect? fx)
         (let [gen (long (or (:gen p) 1))
               raw-dur (or (:durable fx) (:durable st))
               san (kernel/sanitize-persist-durable raw-dur)]
           (if-not (:ok? san)
             (let [d (diag-map (:code san) {:phase :persist :generation gen :forbidden-keys (:forbidden-keys san)})]
               [(record-coalesced-diagnostic st d) (conj out d)])
             (let [seq' (inc (long (or (:seq p) 0)))
                   dur (:durable san)]
               [(-> st
                    (assoc :durable dur)
                    (assoc-in [:ephemeral :persist]
                              (assoc p :phase :persisting :gen gen :seq seq'
                                     :committed (or (:committed p) (:durable st))
                                     :inflight (assoc (or (:inflight p) {}) seq' dur)
                                     :pending-sends (vec (:pending-sends p)))))
                (conj out (assoc fx :barrier? true :gen gen :seq seq' :durable dur))])))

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

      (and (contains? ev :seq) (not (integer? (:seq ev))))
      (let [d (diag-map :unmatched-persist-seq {:phase :persist :generation cur-gen :actual-seq (:seq ev) :op op})]
        [(record-coalesced-diagnostic state d) [d]])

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
   :agree ishell-exec-one!
   :prf ishell-exec-one!
   :sign ishell-exec-one!
   :sign-and-emit ishell-exec-one!
   :sign-envelope-v2 ishell-exec-one!
   :sign-mldsa65 ishell-exec-one!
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
   :send-frame ishell-exec-one!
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

(defn exec-shell-effect!
  "Shared `IShell` effect dispatcher for `JvmShell` and `NodeShell`."
  [state-atom fx enqueue-events! persist-fn]
  (case (:fx/type fx)
    (:fx/stream :fx/send) (do (when-let [f (:on-stream-send @state-atom)] (f fx))
                              (swap! state-atom update :sent-stream-frames schema/conj-bounded fx))
    :fx/cas (shell-cas-op! state-atom fx)
    :fx/persist (persist-fn state-atom fx enqueue-events! (boolean (if (contains? fx :barrier?) (:barrier? fx) true)))
    :fx/crypto (shell-crypto-op! state-atom fx enqueue-events!)
    :fx/timer (do (when-let [f (:on-timer @state-atom)] (f fx))
                  (swap! state-atom update :timers schema/conj-bounded fx))
    (:fx/host :fx/exec) (shell-host-control! state-atom fx enqueue-events!)
    (:fx/emit :fx/diagnose) (do (when-let [f (:on-telemetry @state-atom)] (f fx))
                                (swap! state-atom update :telemetry schema/conj-bounded fx))
    nil))

(defn shell-persist-durable!
  "Shared JVM/Node `:fx/persist` helper enforcing `sanitize-persist-durable`, fail-closed
   `:missing-state-file`, `write-fn`, parent-dir fsync diagnostics, and `:persist/saved`/`:persist/failed`."
  [state-atom fx enqueue-events! barrier? write-fn]
  (let [st @state-atom
        sf (or (:path fx) (:state-file st))
        has-p? (schema/non-blank-str? sf)
        san (kernel/sanitize-persist-durable (:durable fx))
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
   and pure `(step-fn state event) -> [state' fx]` (defaulting to `kernel/step-one`).
   Owns the single canonical root atom when `:state-atom` is not provided."
  ([initial-durable shell] (create-driver initial-durable shell kernel/step-one nil))
  ([initial-durable shell step-fn-or-opts]
   (if (map? step-fn-or-opts)
     (create-driver initial-durable shell kernel/step-one step-fn-or-opts)
     (create-driver initial-durable shell step-fn-or-opts nil)))
  ([initial-durable shell step-fn {:keys [max-inbound-queue state-atom root-extras]}]
   (let [init-st (kernel/init-runtime-state initial-durable)
         sa (or state-atom
                (atom (if (map? root-extras) (merge root-extras init-st) init-st)))]
     (swap! sa (fn [st]
                 (let [st0 (cond-> st
                             (not (contains? st :durable)) (assoc :durable (:durable init-st))
                             (not (contains? st :ephemeral)) (assoc :ephemeral (:ephemeral init-st))
                             (not (contains? st :diagnostics)) (assoc :diagnostics (:diagnostics init-st)))]
                   (-> st0
                       (assoc-in [:ephemeral :driver]
                                 {:inbound-queue []
                                  :max-inbound-queue (long (or max-inbound-queue default-max-inbound-queue))
                                  :diag-agg {}})
                       (update-in [:ephemeral :persist]
                                  #(merge {:phase :idle :gen 1 :seq 0 :last-fsync-seq 0 :acked-seqs #{}
                                           :committed (:durable st0) :inflight {} :pending-sends [] :ignored-stale 0}
                                          %))))))
     {:state-atom sa :shell shell :step-fn (or step-fn kernel/step-one)})))

(defn init-ishell-state
  "Builds the canonical initial state map for `JvmShell` and `NodeShell`."
  [opts]
  (merge {:voted-epochs-floor (set (filter integer? (or (:initial-voted-epochs opts) #{})))
          :tmp-seq 0 :barrier-seq 0 :last-persist-meta nil :host-handles {}
          :sent-stream-frames [] :http-requests [] :host-ops []
          :cas {} :cas-ops [] :crypto-requests [] :timers [] :telemetry []}
         (select-keys opts [:state-file :key-provider :dsa-provider :on-cas :on-persist
                            :on-async-persist :on-http-request :on-host-control
                            :on-timer :on-stream-send :on-telemetry])
         {:allow-memory-only? (boolean (:allow-memory-only? opts))
          :strict-dir-fsync? (boolean (:strict-dir-fsync? opts))}))

;; =============================================================================
;; IShell Host-Handle Registry (BIP-081 CC-1.3 — Domain Code Never Touches It)
;; =============================================================================

(defn- resolve-shell-atom
  [shell-or-atom]
  (if (and (map? shell-or-atom) (:state-atom shell-or-atom))
    (:state-atom shell-or-atom)
    shell-or-atom))

(defn register-host-handle!
  "Registers an opaque host handle (socket, timer, peer connection, file channel) under `k`
   inside `IShell`'s single owned `:host-handles` registry (0 extra atoms).
   Optional `close-fn` is invoked by `remove-host-handle!` / `close-all-host-handles!`
   (and on any prior handle replaced at key `k`)."
  ([shell k handle] (register-host-handle! shell k handle nil))
  ([shell k handle close-fn]
   (when-let [sa (resolve-shell-atom shell)]
     (let [prev (swap-transition!
                 sa
                 (fn [st]
                   (let [old (get-in st [:host-handles k])]
                     [(assoc-in st [:host-handles k] {:handle handle :close-fn close-fn}) old])))]
       (when-let [cf (:close-fn prev)]
         (try (cf (:handle prev)) (catch #?(:clj Throwable :cljs :default) _ nil)))
       handle))))

(defn get-host-handle
  "Returns the registered host handle for `k` from `IShell`'s `:host-handles` registry, or nil."
  [shell k]
  (when-let [sa (resolve-shell-atom shell)]
    (:handle (get-in @sa [:host-handles k]))))

(defn host-handle-keys
  "Returns the set of currently registered host-handle keys owned by `shell`."
  [shell]
  (if-let [sa (resolve-shell-atom shell)]
    (set (keys (:host-handles @sa)))
    #{}))

(defn remove-host-handle!
  "Removes host handle `k` from `IShell`'s registry and invokes its `:close-fn` (if any)
   outside `swap!`, returning `{:removed? bool :error ...}`."
  [shell k]
  (if-let [sa (resolve-shell-atom shell)]
    (let [entry (swap-transition!
                 sa
                 (fn [st]
                   (let [e (get-in st [:host-handles k])]
                     [(update st :host-handles dissoc k) e])))]
      (if-not entry
        {:removed? false}
        (if-let [cf (:close-fn entry)]
          (try (cf (:handle entry)) {:removed? true}
               (catch #?(:clj Throwable :cljs :default) e
                 {:removed? true :error (err-message e)}))
          {:removed? true})))
    {:removed? false}))

(defn close-all-host-handles!
  "Atomically drains all registered host handles owned by `shell` and closes each outside
   `swap!`, returning `{:closed N :errors [...]}` (Rule 5: never silently swallows close errors)."
  [shell]
  (if-let [sa (resolve-shell-atom shell)]
    (let [entries (swap-transition! sa (fn [st] [(assoc st :host-handles {}) (or (:host-handles st) {})]))]
      (reduce-kv
       (fn [acc k {:keys [handle close-fn]}]
         (if (fn? close-fn)
           (try (close-fn handle) (update acc :closed inc)
                (catch #?(:clj Throwable :cljs :default) e
                  (update acc :errors conj {:key k :error (err-message e)})))
           (update acc :closed inc)))
       {:closed 0 :errors []}
       entries))
    {:closed 0 :errors []}))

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
  "Atomically steps `root-atom` with native `(step-fn state event) -> [state' fx]` (or `[state' fx result]`),
   executes emitted effects via `exec-effects!`, and drains follow-up events up to `:max-depth`."
  ([root-atom step-fn event handlers] (step-and-exec! root-atom step-fn event handlers nil))
  ([root-atom step-fn event handlers opts]
   (let [max-d (long (or (:max-depth opts) default-max-depth))
         sum-ks [:executed :errors :unknown :diagnosed :aborted-sends]]
     (loop [q [event] d 0 diags [] totals {:executed 0 :errors 0 :unknown 0 :diagnosed 0 :aborted-sends 0} first-res nil]
       (let [ret #(cond-> % (some? first-res) (assoc :result first-res))]
         (cond
           (empty? q)
           (ret {:state @root-atom :steps d :cap-exceeded? false :dropped-events 0 :diagnostics diags :summary totals})

           (>= d max-d)
           (let [[dg err-d] (emit-diag! (:on-diagnose! opts)
                                        (diag-map :kernel-exec-drain-cap-exceeded {:max-depth max-d :depth d :dropped-events (count q)}))]
             (ret {:state @root-atom :steps d :cap-exceeded? true :dropped-events (count q)
                   :diagnostics (cond-> (conj diags dg) err-d (conj err-d))
                   :summary (cond-> (update totals :diagnosed inc)
                              err-d (-> (update :errors inc) (update :diag-callback-errors (fnil inc 0))))}))

           :else
           (let [[fx step-r] (swap-transition! root-atom
                                               (fn [st]
                                                 (let [raw (step-fn st (first q))
                                                       [st' effs] (fx/normalize-step-result st raw)
                                                       extra (when (vector? raw) (nth raw 2 nil))]
                                                   [st' [effs extra]])))
                 res (exec-effects! fx handlers opts)]
             (recur (into (subvec q 1) (:follow-up-events res)) (inc d)
                    (into diags (:diagnostics res)) (merge-with + totals (select-keys res sum-ks))
                    (if (zero? d) step-r first-res)))))))))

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
                  (let [c (app-rel/classify-updater-pointer-response
                           {:res res :pointer-url u :trusted-deploy-authorities (:trusted-deploy-authorities io)
                            :mesh-connected? (boolean (opt :mesh-connected?)) :epoch (opt :read-epoch) :generation (:generation %)})]
                    (if (:ok? c) (do (opt :on-pointer-ok! c) (dispatch! (:event c))) (opt :on-pointer-error! c))))))
      :fetch-crl
      #(when (schema/non-blank-str? (:crl-url %))
         (http! (:crl-url %) {:proxy-url (:proxy-url %) :timeout-ms 15000}
                (fn [res]
                  (let [c (app-rel/classify-updater-crl-response
                           {:res res :crl-url (:crl-url %) :from-poll? (:from-poll? %) :epoch (opt :read-epoch) :generation (:generation %)})]
                    (when-not (:ok? c) (opt :on-crl-error! c))
                    (dispatch! (:event c))))))
      :persist-updater-policy #(when (map? (:policy %)) (opt :persist-policy! (:policy %)))
      :fetch-bundle-mesh-chunks #(opt :fetch-mesh-chunks! % dispatch!)
      :schedule-http-retry #(opt :schedule-retry! (max 100 (long (or (:delay-ms %) 1000)))
                                 (fn [] (dispatch! {:type :http-retry-timer-fired :generation (:generation %)})))
      :fetch-bundle-blob
      #(let [u (or (:url %) (app-rel/build-blob-fetch-url (:pointer-url io) (:cid %)))]
         (http! u {:proxy-url (:proxy-url %) :timeout-ms (if (:range %) 15000 30000) :range (:range %)}
                (fn [res]
                  (let [c (app-rel/classify-updater-blob-response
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

;; =============================================================================
;; Shell Lifecycle State Machine & Role-Agnostic Shell Helpers
;; (Consolidated from deleted `bitecho.shell.runtime-adapter` in BIP-081 W2)
;; =============================================================================

(def ^:private inc0 (fnil inc 0))

(defn step-atom-in!
  "Applies a pure `[v' res]` transition function `f` atomically at nested `path` inside `a`
   and returns `res`."
  [a path f]
  (let [p (vec path)]
    (swap-transition!
     a
     (fn [st]
       (let [[v' r] (f (get-in st p))]
         [(assoc-in st p v') r])))))

(defn make-atom-cursor
  "Zero-atom `IDeref`/`IAtom` (JVM) or `IDeref`/`IReset`/`ISwap` (CLJS) lens into a
   single-authority root atom at nested `path` (for exported dynamic test/UI vars only)."
  [root-atom path]
  (let [p (vec path)
        sw (fn [f & args]
             (get-in (swap! root-atom #(assoc-in % p (apply f (get-in % p) args))) p))]
    #?(:clj
       (reify
         clojure.lang.IDeref
         (deref [_] (get-in @root-atom p))
         clojure.lang.IAtom
         (reset [_ v] (swap! root-atom assoc-in p v) v)
         (swap [_ f] (sw f))
         (swap [_ f a] (sw f a))
         (swap [_ f a b] (sw f a b))
         (swap [_ f x y args] (apply sw f x y args))
         (compareAndSet [_ o n]
           (swap-transition! root-atom #(if (= (get-in % p) o) [(assoc-in % p n) true] [% false]))))
       :cljs
       (reify
         IDeref
         (-deref [_] (get-in @root-atom p))
         IReset
         (-reset! [_ v] (swap! root-atom assoc-in p v) v)
         ISwap
         (-swap! [_ f] (sw f))
         (-swap! [_ f a] (sw f a))
         (-swap! [_ f a b] (sw f a b))
         (-swap! [_ f a b xs] (apply sw f a b xs))))))

(defn init-shell-lifecycle
  "Initializes a single-authority generation-tagged shell connection/persist lifecycle map."
  ([] (init-shell-lifecycle {}))
  ([{:keys [peer-id] :or {peer-id :default}}]
   {:peer-id peer-id :phase :idle :generation 0 :pending-persist nil :last-error nil
    :ignored-stale 0 :dial-failures 0 :close-count 0 :dropped 0}))

(defn connected?
  "Derived liveness predicate over single-authority lifecycle state."
  [state]
  (= :open (:phase state)))

(defn- classify-generation-error
  [state event]
  (let [cur-gen (long (or (:generation state) 0))
        ev-gen (:generation event)]
    (cond
      (not (integer? ev-gen)) :missing-or-stale-generation
      (not= (long ev-gen) cur-gen) :stale-generation-ignored
      :else nil)))

(defn- reject-stale-generation
  [st cur-gen op event err-code]
  [(-> st (update :ignored-stale inc0) (update :dropped inc0))
   [{:fx/type :fx/diagnose :code err-code :op op
     :expected-generation cur-gen :actual-generation (:generation event)}]])

(defn transition-shell-lifecycle
  "Pure single-authority reducer `(transition-shell-lifecycle state event) -> [state' fx]`."
  [state event]
  (let [st (if (map? state) state (init-shell-lifecycle))
        op (:op event)
        cur-gen (long (or (:generation st) 0))
        pid (:peer-id st)
        with-gen (fn [f]
                   (if-let [ec (classify-generation-error st event)]
                     (reject-stale-generation st cur-gen op event ec)
                     (f)))]
    (case op
      :dial-start
      (let [ng (inc cur-gen)]
        [(assoc st :phase :dialing :generation ng :last-error nil)
         [{:fx/type :fx/stream :op :dial :peer-id pid :generation ng}]])
      :reconnect
      (let [ng (inc cur-gen)]
        [(-> st (assoc :phase :dialing :generation ng :last-error nil) (update :close-count inc0))
         [{:fx/type :fx/stream :op :close-node :peer-id pid :generation cur-gen}
          {:fx/type :fx/stream :op :dial :peer-id pid :generation ng}]])
      :dial-open
      (with-gen #(vector (assoc st :phase :open :last-error nil)
                         [{:fx/type :fx/emit :op :lifecycle-phase :peer-id pid :phase :open :generation cur-gen}]))
      :dial-fail
      (with-gen #(let [err (or (:error event) :dial-failed)]
                   [(-> st (assoc :phase :degraded :last-error err) (update :dial-failures inc0) (update :dropped inc0))
                    [{:fx/type :fx/diagnose :code :shell-dial-failed :error err :peer-id pid :generation cur-gen}]]))
      :close
      (with-gen #(vector (-> st (assoc :phase :closed :last-error (:reason event)) (update :close-count inc0))
                         [{:fx/type :fx/stream :op :close-node :peer-id pid :generation cur-gen}
                          {:fx/type :fx/emit :op :lifecycle-phase :peer-id pid :phase :closed :generation cur-gen}]))
      :persist-start
      (let [rid (:req-id event)]
        [(assoc st :pending-persist {:req-id rid :generation cur-gen})
         [{:fx/type :fx/persist :op :save :req-id rid :generation cur-gen}]])
      :persist-ack
      (with-gen #(let [exp (get-in st [:pending-persist :req-id])
                       act (:req-id event)]
                   (if (and (some? (:pending-persist st)) (= act exp))
                     [(assoc st :pending-persist nil :last-error nil)
                      [{:fx/type :fx/emit :op :persist-committed :req-id act :generation cur-gen}]]
                     [(update st :dropped inc0)
                      [{:fx/type :fx/diagnose :code :persist-ack-req-id-mismatch
                        :expected-req-id exp :actual-req-id act :generation cur-gen}]])))
      :persist-fail
      (with-gen #(let [err (or (:error event) :persist-failed)]
                   [(-> st (assoc :pending-persist nil :last-error err) (update :dropped inc0))
                    [{:fx/type :fx/diagnose :code :shell-persist-failed :error err
                      :req-id (:req-id event) :generation cur-gen}]]))
      [(update st :dropped inc0) [{:fx/type :fx/diagnose :code :unknown-shell-lifecycle-op :op op}]])))

(defn dial-shell-lifecycle!
  "Advances `:shell-lifecycle` on `node-atom` with `:dial-start` and routes `:fx/diagnose` to `on-diag!`."
  [node-atom on-diag!]
  (let [lfx (swap-transition!
             node-atom
             #(let [[nlc e] (transition-shell-lifecycle
                             (or (:shell-lifecycle %) (init-shell-lifecycle {:peer-id (:peer-id %)}))
                             {:op :dial-start})]
                [(assoc % :shell-lifecycle nlc) e]))]
    (run! #(when (and (fn? on-diag!) (fx/diagnose? %)) (on-diag! %)) lfx)))

(defn build-node-spawn-args
  "Pure helper constructing Node.js child-process argv (`[...exec-argv script ...subcommand-args]`)."
  [exec-argv script subcommand-args]
  (let [flags (into [] (comp (remove nil?) (map str) (remove str/blank?)) exec-argv)]
    (into (conj flags (str script)) (or subcommand-args []))))

(defn acquire-serve-lock!
  "Shared cross-platform OS-atomic single-instance `serve.lock` state-machine runner."
  [state-dir opts io]
  (let [dir (or state-dir ".")
        _ ((:ensure-dir! io) dir)
        lp ((:lock-path io) dir)
        cp (when-let [f (:ctrl-path io)] (f dir))
        my-pid (long (:current-pid opts))
        my-tok (:token opts)
        alive? #(boolean (and % (not= % my-pid) ((:pid-alive-fn opts) %)))
        now-ms (schema/long0 (:timestamp-ms opts))
        ctrl-h (when (and cp (not ((:exists? io) lp)) ((:exists? io) cp)) ((:read-lock-holder io) lp cp))
        [st0 effs0] (lock-core/transition-lock
                     (lock-core/init-lock-state {:mode :pid-file :lock-id lp :self-id my-pid
                                                 :token my-tok :runtime (or (:runtime opts) "light-node") :generation 1})
                     {:type :acquire-requested :now-ms now-ms})]
    (loop [st st0 effs effs0 diags []]
      (let [diags' (into diags (filter fx/diagnose? effs))
            act (first (remove fx/diagnose? effs))
            step #(lock-core/transition-lock st (assoc % :generation (:generation act) :now-ms now-ms))]
        (case (:op act)
          :fs-create-exclusive
          (if (= :created (if (alive? (:pid ctrl-h)) :exists ((:write-exclusive! io) lp (:payload act))))
            (let [[s' e'] (step {:type :create-exclusive-ok})] (recur s' e' diags'))
            (let [h (or ((:read-lock-holder io) lp cp) ctrl-h)
                  [s' e'] (step {:type :create-exclusive-exists :existing-holder h :holder-alive? (alive? (:pid h))})]
              (recur s' e' diags')))
          :fs-reclaim-stale
          (do (when ((:exists? io) lp) (try ((:delete-file! io) lp) (catch #?(:clj Exception :cljs :default) _ nil)))
              (let [[s' e'] (step (if (= :created ((:write-exclusive! io) lp (:payload act)))
                                    {:type :stale-reclaim-ok :stale-pid (:expected-stale-pid act)}
                                    {:type :stale-reclaim-race}))]
                (recur s' e' diags')))
          :activate-leader
          (let [rec? (boolean (:reclaimed-stale-lock? st))]
            (cond-> {:ok? true :locked-pid my-pid :token my-tok :lock-file lp
                     :reclaimed-stale-lock? rec? :lock-state st :effects diags'}
              rec? (assoc :stale-pid (:stale-pid st))))
          :reject-duplicate
          (let [lpid (:holder-pid st)
                diag (or (first (filter #(= :duplicate-serve-instance-rejected (:reason %)) diags'))
                         (when (:include-fallback-diag? opts)
                           {:fx/type :fx/diagnose :reason :duplicate-serve-instance-rejected
                            :locked-pid lpid :attempted-pid my-pid :state-dir (or (:state-dir-abs opts) dir)}))
                st' (when (:track-state-diags? opts)
                      (update (or (:state opts) {}) :diagnostics #(update (or % {}) :duplicate-serve-instance-rejected inc0)))]
            (cond-> {:ok? false :error (or (:duplicate-error opts) "duplicate-instance")
                     :canonical-error (:error act) :locked-pid lpid :attempted-pid my-pid
                     :lock-state st :diagnose diag :effects diags'}
              st' (assoc :diagnostics (:diagnostics st') :state st')))
          {:ok? false :error "lock-acquisition-failed" :lock-state st :effects diags'})))))

(defn release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match expected owner."
  [state-dir expected-pid expected-token io]
  (when state-dir
    (let [lock-path ((:lock-path io) state-dir)]
      (when ((:exists? io) lock-path)
        (let [info ((:read-edn io) lock-path)
              owner-pid (when (map? info) (:pid info))
              owner-tok (when (map? info) (:token info))]
          (when (and (or (nil? expected-pid) (nil? owner-pid) (= (long expected-pid) (long owner-pid)))
                     (or (nil? expected-token) (nil? owner-tok) (= (str expected-token) (str owner-tok))))
            (try ((:delete-file! io) lock-path)
                 (catch #?(:clj Exception :cljs :default) _ false))))))))

(defn dissoc-peer-ice-pwd
  "Pure updater removing ufrag `u` and `[:owner u]` from bounded `:peer-ice-pwds` map + `:order` vector."
  [m u]
  (let [m' (dissoc (or m {}) u [:owner u])]
    (assoc m' :order (vec (remove #{u} (or (:order m') []))))))

;; =============================================================================
;; Shared Keystore Unlock, PQC/KEM Hydration & Identity Helpers
;; =============================================================================

(defn load-or-create-keystore-identity!
  "Shared cross-platform `.cljc` keystore identity loader/creator implementing all 4
   `kp/resolve-keystore-load-mode` branches (`:ephemeral-memory`, `:unlock-encrypted`,
   `:migrate-legacy-to-encrypted`, `:create-encrypted`) plus fail-closed error handling.
   0 atoms, 0 direct I/O, 0 wall-clock calls (all disk/time/cert/ICE ops injected via `io`)."
  [{:keys [has-encrypted? has-legacy-plaintext? passphrase ephemeral-keystore?
           kdf-iterations initial-diagnostics enc-file-path legacy-file-path
           legacy-map require-legacy-dtls-ice? generate-pqc-on-create?
           preserve-legacy-meta-on-ephemeral? now-ms]}
   {:keys [ensure-dir! read-encrypted-keystore! write-encrypted-keystore! on-diag!] :as io}]
  (let [plan (kp/resolve-keystore-load-mode {:has-encrypted? (boolean has-encrypted?)
                                             :has-legacy-plaintext? (boolean has-legacy-plaintext?)
                                             :passphrase passphrase
                                             :ephemeral-keystore? (boolean ephemeral-keystore?)})
        base-diags (vec initial-diagnostics)
        kdf-iters (when kdf-iterations (long kdf-iterations))
        emit! #(when on-diag! (on-diag! %))
        fail! (fn [msg err ds extra]
                (doseq [d ds] (emit! d))
                (throw (ex-info msg (merge {:error err :diagnostics (into base-diags ds)} extra))))
        seal-opts #(cond-> {:pubkey %1 :seed-bytes %2 :passphrase passphrase :created-ms (long (or now-ms 0)) :metadata %3}
                     kdf-iters (assoc :iterations kdf-iters))
        mk-ed (fn [tier]
                (let [{:keys [public private] :as km} (crypto/generate-keypair)
                      seed (kp/extract-ed25519-seed private)
                      prov (kp/make-memory-key-provider seed tier)]
                  {:key-provider prov :tier tier :raw-pubkey-hex (kp/public-key prov)
                   :pubkey-hex (str/lower-case (fressian/bytes->hex public))
                   :privkey-hex (str/lower-case (fressian/bytes->hex private))
                   :pubkey-bytes public :privkey-bytes private :keypair km :seed seed}))]
    (when-not (:ok? plan)
      (fail! (str "Keystore load failed: " (name (:error plan)) (when (:hint plan) (str " — " (:hint plan))))
             (:error plan) (:diagnostics plan) (select-keys plan [:detail :hint])))
    (case (:mode plan)
      :ephemeral-memory
      (let [eph (kp/generate-ephemeral-pqc-and-kem)]
        (when-not (:ok? eph)
          (let [e (or (:error eph) :mldsa65-keygen-failed)]
            (fail! (str "Ephemeral PQC/KEM keygen failed: " (name e)) e (:diagnostics eph) nil)))
        (merge (dissoc (mk-ed :ephemeral-memory) :seed)
               (kp/resolve-dtls-and-ice (when preserve-legacy-meta-on-ephemeral? legacy-map) io)
               (select-keys eph [:mldsa65-keypair :pqc-live :kem-live])
               {:mode :ephemeral-memory :ephemeral-keystore? true :diagnostics base-diags}))

      :unlock-encrypted
      (do
        (when ensure-dir! (ensure-dir!))
        (let [res (kp/unlock-encrypted-keystore-map (read-encrypted-keystore!) passphrase)]
          (when-not (:ok? res)
            (let [err (or (:error res) :keystore-unlock-failed)
                  det (or (:detail res) :invalid-passphrase-or-corrupt)]
              (emit! {:fx/type :fx/diagnose :reason err :detail (name det)})
              (throw (ex-info (if (= err :mldsa65-keystore-corrupt) "ML-DSA-65 keystore material corrupt" (str "Keystore unlock failed: " (name det)))
                              {:error err :detail det :diagnostics (into base-diags (:diagnostics res))}))))
          (let [mr (:mldsa65-res res) kr (:kem-res res)]
            (merge (select-keys res [:key-provider :raw-pubkey-hex :pubkey-hex :privkey-hex
                                     :pubkey-bytes :privkey-bytes :keypair :metadata
                                     :mldsa65-keypair :principal-id :sig-alg :archival-keyboxes])
                   {:mode :unlock-encrypted :tier :encrypted-keystore-0600 :diagnostics base-diags
                    :pqc-live (when (:present? mr)
                                {:principal-id (:principal-id mr) :sig-alg (:sig-alg mr)
                                 :mldsa65-pk-hex (:pk-hex mr) :mldsa65-privkey-bytes (:private-key mr)})
                    :kem-live (when (:present? kr) {:kem-keys (:kem-keys kr) :kem-member-keys (:member-keys kr)})}
                   (kp/resolve-dtls-and-ice (merge legacy-map (:metadata res)) io)))))

      :migrate-legacy-to-encrypted
      (do
        (when ensure-dir! (ensure-dir!))
        (when (and require-legacy-dtls-ice?
                   (not (and (map? legacy-map) (every? #(get legacy-map %) [:pubkey-hex :privkey-hex :cert-pem :key-pem :fingerprint :ice-creds]))))
          (throw (ex-info "Corrupt node-identity.edn file: missing required fields" {:file legacy-file-path})))
        (let [pk-hex (str/lower-case (str/trim (:pubkey-hex legacy-map)))
              sk-hex (str/lower-case (str/trim (:privkey-hex legacy-map)))
              pub-b (fressian/hex->bytes pk-hex) priv-b (fressian/hex->bytes sk-hex)
              seed (kp/extract-ed25519-seed priv-b)
              dtls-ice (kp/resolve-dtls-and-ice legacy-map io)
              _ (write-encrypted-keystore! (kp/seal-keystore-edn (seal-opts pk-hex seed (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds]))))]
          (when-not (:ok? (kp/open-keystore-edn (read-encrypted-keystore!) passphrase))
            (throw (ex-info "Keystore migration verification failed" {:error :keystore-unlock-failed})))
          (let [mig-diag {:fx/type :fx/diagnose :reason :keystore-migrated-to-encrypted :path enc-file-path}
                prov (kp/make-memory-key-provider seed :encrypted-keystore-0600)]
            (emit! mig-diag)
            (merge {:mode :migrate-legacy-to-encrypted :key-provider prov :tier :encrypted-keystore-0600
                    :raw-pubkey-hex (kp/public-key prov) :pubkey-hex pk-hex :privkey-hex sk-hex
                    :pubkey-bytes pub-b :privkey-bytes priv-b :keypair {:public pub-b :private priv-b}
                    :diagnostics (conj base-diags mig-diag)}
                   dtls-ice))))

      (do
        (when ensure-dir! (ensure-dir!))
        (let [fresh (when generate-pqc-on-create? (kp/generate-ephemeral-pqc-and-kem))]
          (when (and generate-pqc-on-create? (not (:ok? fresh)))
            (fail! "ML-DSA-65/KEM key generation failed during fresh encrypted keystore birth"
                   (:error fresh) (:diagnostics fresh) nil))
          (let [ed (mk-ed :encrypted-keystore-0600)
                dtls-ice (kp/resolve-dtls-and-ice (when-not generate-pqc-on-create? legacy-map) io)
                meta-m (merge (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds]) (:metadata-patch fresh))]
            (when-not (str/blank? (str passphrase))
              (write-encrypted-keystore! (kp/seal-keystore-edn (seal-opts (:pubkey-hex ed) (:seed ed) meta-m))))
            (merge (dissoc ed :seed) dtls-ice (select-keys fresh [:mldsa65-keypair :pqc-live :kem-live])
                   {:mode :create-encrypted :diagnostics base-diags})))))))

(defn identity->server-mldsa65-signer
  "Extracts `{:signer-alg :mldsa65 :signer-pk ... :signer-sk ... :principal-id ...}`
   from a server identity/runtime map, or `nil` for legacy Ed25519-only identities."
  [ident]
  (when (map? ident)
    (let [kp (or (:mldsa65-keypair ident)
                 (get-in ident [:peer-identity :mldsa65-keypair])
                 (when (= :mldsa65 (:signer-alg ident)) ident))
          pk (when (map? kp) (or (:public-key kp) (:signer-pk kp)))
          sk (when (map? kp) (or (:private-key kp) (:signer-sk kp)))
          pid (or (when (map? kp) (:principal-id kp))
                  (:principal-id ident)
                  (get-in ident [:peer-identity :principal-id]))]
      (when (and pk sk)
        (cond-> {:signer-alg :mldsa65 :signer-pk pk :signer-sk sk}
          (schema/non-blank-str? pid) (assoc :principal-id pid))))))

(defn resolve-key-provider
  "BIP-061 Wave 4A/4B (`Lumen 1023` L2): Resolves an `IKeyProvider` from an identity map
   (preferring an existing `:key-provider`, or wrapping `:privkey-bytes` in an in-memory
   provider so `IShell` implementations never hold raw `:signer-sk` maps)."
  [identity]
  (or (:key-provider identity)
      (when (:privkey-bytes identity)
        (kp/make-memory-key-provider
         (:privkey-bytes identity)
         (or (:keystore-security-tier identity) :ephemeral-memory)))))

(defn apply-cold-root-recovery!
  "Shared BIP-024 §2.5 Cold-Root Emergency Recovery loader for JVM (`main.clj`) and Node (`full_node_main.cljs`)."
  [state-atom recovery-cid cfg {:keys [read-raw-bytes! verify-fn]}]
  (when (schema/non-blank-str? (str recovery-cid))
    (let [norm-cid (str/lower-case (str/trim (str recovery-cid)))
          raw-bytes (read-raw-bytes! norm-cid)
          st0 @state-atom
          ctx {:root-owner-multisig (or (:root-owner-multisig cfg) (:root-owner-multisig st0))
               :network-uri (or (:network-uri cfg) (:network-uri st0))
               :network-genesis-cid (or (:network-genesis-cid cfg) (:network-genesis-cid st0))
               :advisory-twin-pubkeys (:advisory-twin-pubkeys st0)}]
      (swap-transition!
       state-atom
       (fn [st]
         (let [r (verify-fn st norm-cid raw-bytes ctx)]
           [(if (:ok? r) (:state r) (fx/record-diag st (or (:error r) :cold-root-recovery-rejected))) r]))))))

(defn alloc-root-slot!
  "Allocates an ephemeral sub-map slot under `[:rt-slots group id]` inside a single `root-atom`."
  [root-atom group init-val]
  (swap-transition!
   root-atom
   (fn [st]
     (let [id (inc (schema/long0 (get-in st [:rt-slots :next-id])))
           p [:rt-slots group id]]
       [(-> st (assoc-in [:rt-slots :next-id] id) (assoc-in p init-val)) p]))))

(defn free-root-slot!
  "Removes an ephemeral slot allocated by `alloc-root-slot!` from `root-atom`."
  [root-atom path]
  (swap! root-atom update-in (pop path) dissoc (peek path)))

(defn claim-root-slot!
  "Atomically claims `done-key` on `path` in `root-atom` (optionally freeing `path`).
   Returns the prior slot map if unclaimed, or `nil` if already claimed/absent."
  ([root-atom path done-key] (claim-root-slot! root-atom path done-key true))
  ([root-atom path done-key free?]
   (swap-transition!
    root-atom
    (fn [st]
      (let [m (get-in st path)]
        (if (or (nil? m) (get m done-key))
          [st nil]
          [(if free?
             (update-in st (pop path) dissoc (peek path))
             (assoc-in st (conj path done-key) true))
           m]))))))

#?(:cljs
   (do
     (defn make-node-http-agent "Constructs a bounded Node.js `http(s).Agent`." [^js mod cfg]
       (let [A (.-Agent mod)]
         (new A #js {:keepAlive (:keep-alive? cfg) :maxSockets (:max-sockets cfg)
                     :maxFreeSockets (:max-free-sockets cfg) :timeout (:timeout-ms cfg)})))
     (defn node-err-json! "Writes a JSON line to Node.js stderr." [m] (.write (.-stderr js/process) (str (.stringify js/JSON (clj->js m)) "\n")))
     (defn env-pos-int "Reads a positive integer from `process.env[k]` or `default-v`." [k default-v]
       (let [p (js/parseInt (or (aget (.-env js/process) k) "0") 10)]
         (if (and (not (js/isNaN p)) (> (long p) 0)) (long p) default-v)))
     (defn node-buf->u8 "Zero-copy view of a Node.js `Buffer` as `Uint8Array`." [^js b] (js/Uint8Array. (.-buffer b) (.-byteOffset b) (.-byteLength b)))
     (defn destroy-quiet! "Best-effort `.destroy` on a Node.js socket/stream." [s] (when s (try (.destroy ^js s) (catch :default _ nil))))
     ;; =============================================================================
     ;; Shared Node.js HTTP Byte-Stream & V8 Memory Helpers
     ;; (Consolidated from deleted `bitecho.shell.runtime-adapter` in BIP-081 W2)
     ;; =============================================================================

     (defn attach-node-http-byte-response-handlers!
       "Shared Node.js HTTP byte-stream response handler for full & light nodes."
       [^js res {:keys [settled?-fn done! compact-chunks-fn max-bytes on-too-large! include-headers?]}]
       (let [st (.-statusCode res)
             hdrs (.-headers res)
             cl (gobj/get hdrs "content-length")
             exp-len (when (and cl (not (str/blank? (str cl))))
                       (let [n (js/parseInt (str cl) 10)] (when (and (not (js/isNaN n)) (>= n 0)) n)))
             etag (gobj/get hdrs "etag")
             chunks #js []
             rx (volatile! 0)
             fail! (fn [err ab?]
                     (let [n @rx]
                       (done! {:ok? false :status st :aborted-mid-body? (if (some? ab?) ab? (pos? n))
                               :received-bytes n :total-bytes exp-len
                               :partial-bytes (when (pos? n) (compact-chunks-fn chunks)) :etag etag :error err})))
             too-big! (fn [ab? n]
                        (when on-too-large! (on-too-large!))
                        (done! {:ok? false :status st :aborted-mid-body? ab? :received-bytes n
                                :total-bytes exp-len :bytes-limit (long max-bytes) :etag etag :error "response-too-large"}))]
         (if (and max-bytes (number? exp-len) (> (long exp-len) (long max-bytes)))
           (too-big! false 0)
           (do
             (.on res "data" #(when-not (settled?-fn)
                                (let [nl (+ @rx (.-length ^js %))]
                                  (if (and max-bytes (> nl (long max-bytes)))
                                    (too-big! true nl)
                                    (do (.push chunks %) (vreset! rx nl))))))
             (.on res "aborted" #(fail! "aborted" nil))
             (.on res "close" #(when (and (not (settled?-fn)) (not (boolean (gobj/get res "complete"))))
                                 (fail! "premature-close" nil)))
             (.on res "end" #(if (and (<= 200 st 299) (number? exp-len) (< (long @rx) (long exp-len)))
                               (fail! "truncated-body" true)
                               (done! (cond-> {:ok? (<= 200 st 299) :status st :bytes (compact-chunks-fn chunks)
                                               :content-range (gobj/get hdrs "content-range") :etag etag :total-bytes exp-len}
                                        include-headers? (assoc :headers (js->clj hdrs))))))
             (.on res "error" #(fail! (str %) nil))))))

     (defn sample-v8-heap-spaces
       "Samples V8 heap space statistics from `node:v8` (returns keyword or string keys)."
       [^js node-v8 string-keys?]
       (try
         (when (and node-v8 (fn? (.-getHeapSpaceStatistics ^js node-v8)))
           (mapv (fn [sp]
                   (let [k #(if string-keys? % (keyword %))
                         g #(schema/long0 (gobj/get sp %))]
                     {(k "space_name") (str (gobj/get sp "space_name"))
                      (k "space_size") (g "space_size")
                      (k "space_used_size") (g "space_used_size")
                      (k "space_available_size") (g "space_available_size")
                      (k "physical_space_size") (g "physical_space_size")}))
                 (array-seq (.getHeapSpaceStatistics ^js node-v8))))
         (catch :default _ nil)))

     (defn refresh-post-gc-anchor!
       "Shared Node.js passive post-GC ArrayBuffer anchor refresher for full & light nodes."
       [read-anchor-fn reset-anchor! snap-down! attributed-bytes current-ab now-ms]
       (let [cur (read-anchor-fn)
             ab0 (:last-post-gc-ab cur)]
         (cond
           (nil? ab0) (reset-anchor! (schema/long0 current-ab) (schema/long0 attributed-bytes) now-ms)
           (and (number? current-ab) (number? ab0) (< (long current-ab) (long ab0)))
           (snap-down! (long current-ab) (schema/long0 attributed-bytes))
           :else nil)
         (assoc (read-anchor-fn) :just-ran-gc? false)))

     (defn measure-ab-bytes-dedup
       "Shared bounded, ArrayBuffer-identity-deduplicated walker for Node.js full & light nodes."
       ([seen-bufs roots] (measure-ab-bytes-dedup seen-bufs roots 25000))
       ([^js seen-bufs roots max-nodes]
        (let [total (volatile! 0)
              visited (volatile! 0)
              ^js seen-o (js/Set.)
              add-ab! #(when (and % (not (.has ^js seen-bufs %)))
                         (.add ^js seen-bufs %)
                         (vswap! total + (schema/long0 (.-byteLength ^js %))))
              visit! #(when-not (.has seen-o %1) (.add seen-o %1) (%2))]
          (letfn [(walk! [x d]
                    (when (and (some? x) (< d 20) (< @visited max-nodes))
                      (vswap! visited inc)
                      (let [d' (inc d)]
                        (cond
                          (instance? js/ArrayBuffer x) (add-ab! x)
                          (js/ArrayBuffer.isView x) (add-ab! (.-buffer ^js x))
                          (satisfies? IDeref x) (visit! x #(walk! @x d'))
                          (map? x) (visit! x #(doseq [[k v] x :while (< @visited max-nodes)] (walk! k d') (walk! v d')))
                          (coll? x) (visit! x #(doseq [i x :while (< @visited max-nodes)] (walk! i d')))
                          (js/Array.isArray x) (visit! x #(dotimes [i (min 256 (.-length ^js x))]
                                                            (when (< @visited max-nodes) (walk! (aget x i) d'))))
                          (and (object? x) (not (or (string? x) (keyword? x) (symbol? x))))
                          (visit! x #(let [^js ks (try (js/Object.keys x) (catch :default _ #js []))]
                                       (dotimes [i (min 64 (.-length ks))]
                                         (when (< @visited max-nodes) (walk! (gobj/get x (aget ks i)) d')))))))))]
            (doseq [r roots] (walk! r 0))
            @total))))))
