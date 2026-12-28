(ns bitecho.hub.dispatch
  "Unified pure-command dispatch and outer-shell compat hub (BIP-059-S6-final).
   Houses the remaining light-node command orchestration, subnet reconciliation,
   reoffer backoff helpers, and peer-RPC correlation helpers so
   `bitecho.light-node.core` is reduced to a zero-logic pure `def` compat shim."
  (:require [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.correlate :as rpc-correlate]
            [bitecho.rpc.service-gateway :as service-gw]
            [clojure.string :as str]))

(defn- now-utc-ms []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn- with-default-now-ms
  [m]
  (if (and (map? m)
           (nil? (:now-ms m))
           (nil? (get m "now_ms"))
           (nil? (:timestamp m))
           (nil? (get m "timestamp")))
    (assoc m :now-ms (now-utc-ms))
    m))

(declare handle-wire-payload enqueue-actionable-events dispatch-multiplexed-command)

;; -----------------------------------------------------------------------------
;; Principal Rotation & Subnet Reconciliation Helpers
;; -----------------------------------------------------------------------------

(defn wrap-agent-event-with-opts
  "Threads Envelope v2 opts into `wrap-fn` (`core-mesh/wrap-agent-event` or `hub-common/wrap-agent-event`).
   Safety Gate 0B (N4): unconditionally enforces `:envelope-v2-emit? true`."
  ([wrap-fn event pubkey privkey]
   (wrap-agent-event-with-opts wrap-fn event pubkey privkey nil nil))
  ([wrap-fn event pubkey privkey dac opts]
   (wrap-fn event pubkey privkey dac (assoc (when (map? opts) opts) :envelope-v2-emit? true))))

(def ^:private routing-hint-keys
  [:p2p-direct? :p2p-peer :p2p-session-id :p2p-broadcast? :mesh-broadcast?])

(defn env-routing-hint
  "Reads a P2P/mesh routing hint from `env` map keys or Clojure metadata (Wave 49 H2),
   allowing `:v 2` wire envelopes to carry in-memory routing hints without polluting outer wire keys."
  [env k]
  (when (map? env)
    (if (contains? env k)
      (get env k)
      (get (meta env) k))))

(defn unwrap-p2p-link-bind-frame
  "Gate G-A (Wave 49b): Pure `:p2p-link-bind` detector/unwrapper. Accepts signed `:v 2`
   (`:bitecho.env2/agent-event`) frames; unconditionally marks retired `:v 1` binds invalid
   with `:error :env2-v1-wire-retired`. Returns `nil` when `decoded` is not a `:p2p-link-bind`."
  [decoded]
  (when (map? decoded)
    (cond
      (and (= 2 (:v decoded))
           (= :bitecho.env2/agent-event (get-in decoded [:body :op]))
           (= :p2p-link-bind (get-in decoded [:body :payload :event :type])))
      (let [u-res (core-mesh/unwrap-authenticated-agent-event-detailed decoded {:envelope-v2-read? true})
            u (:event u-res)
            ok? (and (:ok? u-res) (map? u) (= 2 (:envelope-version u)))]
        (cond-> {:v2? true :valid-v2? ok? :event (when ok? u) :effects (:effects u-res)}
          (not ok?) (assoc :error (:error u-res) :diagnose (:diagnose u-res))))

      :else
      (let [ev (if (map? (:event decoded)) (:event decoded) decoded)]
        (when (and (map? ev) (= :p2p-link-bind (or (:type ev) (:bitecho/type ev))))
          {:v2? false :valid-v2? false :error :env2-v1-wire-retired :event ev})))))

(defn maybe-upgrade-command-envelopes
  "Safety Gate 0B (N4) + N8 (P1-2B): Counts already-signed `:v 2` envelopes in `:env2-tx-count`
   exact once without re-signing, drops fail-closed `:v2-failed?` envelopes with `:env2-sign-failed`
   diagnostics, and upgrades any remaining non-deferred outbound `:net-envelopes` via
   `:envelope-v2-encoder` while preserving routing hints on Clojure metadata. NEVER emits `:v 1`."
  [state envs privkey-bytes opts]
  (if-not (and (map? opts)
               (or (fn? (:envelope-v2-encoder opts))
                   (true? (:envelope-v2-emit? opts)))
               (seq envs))
    {:state state :net-envelopes envs}
    (let [enc-fn (:envelope-v2-encoder opts)
          fail-env (fn [st net-envs m]
                     (let [reason (or (get-in m [:diagnose :reason]) (:error m) (:reason m))]
                       {:state (cond-> (hub-common/bump-diag st :env2-sign-failed)
                                 (keyword? reason) (hub-common/bump-diag reason))
                        :net-envelopes net-envs}))]
      (reduce (fn [{:keys [state net-envelopes]} env]
                (let [raw-bind? (and (map? env)
                                     (= :p2p-link-bind (or (:type env) (:bitecho/type env)))
                                     (string? (:sender env)))]
                  (cond
                    (and (map? env) (= 2 (:v env)) (map? (:proof env)))
                    (if (:bitecho.env2/tx-counted? (meta env))
                      {:state state :net-envelopes (conj net-envelopes env)}
                      {:state (hub-common/bump-diag state :env2-tx-count)
                       :net-envelopes (conj net-envelopes (vary-meta env assoc :bitecho.env2/tx-counted? true))})

                    (and (map? env) (:v2-failed? env))
                    (fail-env state net-envelopes env)

                    (and (map? env) (fn? enc-fn) (not= 2 (:v env)) (not (:crypto-effect env))
                         (or (map? (:event env)) raw-bind?))
                    (let [w (enc-fn (if raw-bind? env (:event env))
                                    (if raw-bind? (:sender env) (:agent-pubkey env))
                                    privkey-bytes (:dac env) opts)]
                      (if (and (map? w) (= :v2 (:wire-version w)) (map? (:envelope w)))
                        (let [rm (merge (select-keys (meta env) routing-hint-keys)
                                        (select-keys env routing-hint-keys))]
                          {:state (hub-common/bump-diag state :env2-tx-count)
                           :net-envelopes (conj net-envelopes (vary-meta (:envelope w) merge rm {:bitecho.env2/tx-counted? true}))})
                        (fail-env state net-envelopes w)))

                    :else
                    {:state state :net-envelopes (conj net-envelopes env)})))
              {:state state :net-envelopes []}
              envs))))

(defn build-principal-rotate-envelope
  "Builds and signs a `:principal-rotate` agent envelope carrying a §2.4 dual-PoP rotation record.
   Slice P6-A (`N9`): unconditionally delegates to `core-mesh/wrap-agent-event-detailed` with
   `:envelope-v2-emit? true` (no retired v1 fallback), returning `{:ok? true :envelope ...}` or
   fail-closed `{:ok? false :envelope nil :error ... :diagnose ...}`."
  ([sender-pub-hex sender-priv-bytes subnet-id record]
   (build-principal-rotate-envelope sender-pub-hex sender-priv-bytes subnet-id record nil))
  ([sender-pub-hex sender-priv-bytes subnet-id record opts]
   (let [ev {:type :principal-rotate
             :subnet-id (str (or subnet-id "devnet.bitecho.org"))
             :record record}]
     (core-mesh/wrap-agent-event-detailed
      ev sender-pub-hex sender-priv-bytes nil
      (assoc (when (map? opts) opts) :envelope-v2-emit? true)))))

(defn effective-subscribed-subnets
  "Returns the set of subnets a light node accepts broadcasts for."
  [state]
  (let [expected-subnet (str (or (:subnet-id state) "global"))
        active-net-uri (or (:network-uri state)
                           (config/resolve-network-uri (:bootstrap state))
                           "devnet.bitecho.org")
        explicit (into #{} (map str (or (:subscribed-subnets state) #{})))]
    (cond-> explicit
      expected-subnet (conj expected-subnet)
      (config/equivalent-subnet-id? "global" expected-subnet active-net-uri) (conj "global"))))

(def ^:private canonical-network-uri-set
  (set (vals config/network-uris)))

(defn- canonical-network-uri-for-subnet
  "Resolves canonical network URI strictly against `(vals config/network-uris)` (BIP-021 §2.1).
   Returns nil if `subnet-id` does not explicitly name a canonical network URI."
  [subnet-id]
  (when (and (string? subnet-id) (not (str/blank? subnet-id)))
    (let [s (str/trim subnet-id)]
      (cond
        (contains? canonical-network-uri-set s) s
        :else (some (fn [net-uri]
                      (when (str/starts-with? s (str net-uri "/"))
                        net-uri))
                    canonical-network-uri-set)))))

(defn reconcile-startup-subnet-id
  "Pure Sans-IO startup `subnet_id` reconciler (BIP-021 §2.1).
   - Preserves persisted `:subnet-id` with 0 spurious diagnostics when `explicit-subnet-id` is nil/blank or equal.
   - Refuses silent cross-network-URI switches (`devnet` <-> `testnet` <-> `mainnet`) with counted
     `[:diagnostics :cross-network-subnet-switch-blocked]` unless `:reset-network-state?` is true.
   - Within the same canonical network (or with `:reset-network-state? true`), updates `:subnet-id`,
     merges `explicit-subscribe-subnets` and the new `:subnet-id` into `:subscribed-subnets`,
     increments `[:diagnostics :subnet-id-reconciled]`, and emits a `subnet-id-reconciled` event."
  ([state explicit-subnet-id]
   (reconcile-startup-subnet-id state explicit-subnet-id nil nil))
  ([state explicit-subnet-id explicit-subscribe-subnets]
   (reconcile-startup-subnet-id state explicit-subnet-id explicit-subscribe-subnets nil))
  ([state explicit-subnet-id explicit-subscribe-subnets opts]
   (let [active-net (or (config/resolve-network-uri (:network-uri state))
                        (config/resolve-network-uri (:bootstrap state))
                        config/default-network-uri)
         persisted-sub (config/normalize-subnet-id (:subnet-id state) active-net)
         raw-explicit (when (and (some? explicit-subnet-id)
                                 (not (str/blank? (str explicit-subnet-id))))
                        (str/trim (str explicit-subnet-id)))
         persisted-global? (= persisted-sub "global")
         explicit-global? (= raw-explicit "global")
         blocked-res (fn [err reason extra]
                       {:ok? false :reconciled? false :blocked? true :error err
                        :state (hub-common/bump-diag state reason)
                        :effects [(merge {:effect :diagnose :type :diagnose :reason reason} extra)]
                        :stdout-events []})]
     (if (or persisted-global? explicit-global?)
       (blocked-res :legacy-global-subnet-retired :legacy-global-subnet-rejected
                    {:legacy-value "global" :source (if explicit-global? :explicit-flag :persisted-state)})
       (let [trimmed-explicit raw-explicit
             base-state (assoc state :subnet-id persisted-sub)
             extra-subs (->> (cond
                               (coll? explicit-subscribe-subnets) explicit-subscribe-subnets
                               (string? explicit-subscribe-subnets) (str/split explicit-subscribe-subnets #",")
                               :else [])
                             (map (comp str/trim str))
                             (remove str/blank?)
                             set)
             invalid-sub-flag? (and (some? explicit-subscribe-subnets) (empty? extra-subs))
             sub-diag (when invalid-sub-flag? {:effect :diagnose :type :diagnose :reason :subscribe-subnets-invalid :raw (str explicit-subscribe-subnets)})
             sub-ev (when invalid-sub-flag? {"event" "subscribe-subnets-invalid" "raw" (str explicit-subscribe-subnets)})
             merged-subs (into (into #{} (map str (or (:subscribed-subnets base-state) #{}))) extra-subs)]
         (if (or (nil? trimmed-explicit) (= trimmed-explicit persisted-sub))
           {:ok? true :reconciled? false :blocked? false
            :state (cond-> (assoc base-state :subscribed-subnets merged-subs
                                  :subnet-id-overridden? (boolean (:subnet-id-overridden? base-state false)))
                     invalid-sub-flag? (update-in [:diagnostics :subscribe-subnets-invalid] (fnil inc 0)))
            :effects (if sub-diag [sub-diag] [])
            :stdout-events (if sub-ev [sub-ev] [])}
           (let [old-net (or (canonical-network-uri-for-subnet (:network-uri state))
                             (canonical-network-uri-for-subnet persisted-sub)
                             "devnet.bitecho.org")
                 new-net (or (canonical-network-uri-for-subnet trimmed-explicit) old-net)
                 cross-net? (not= old-net new-net)
                 reset? (boolean (:reset-network-state? opts))]
             (if (and cross-net? (not reset?))
               (blocked-res :cross-network-subnet-switch-blocked :cross-network-subnet-switch-blocked
                            {:from old-net :to new-net :from-subnet persisted-sub :to-subnet trimmed-explicit})
               (let [evt (cond-> {"event" "subnet-id-reconciled" "from" persisted-sub "to" trimmed-explicit}
                           reset? (assoc "reset_network_state" true))
                     diag {:effect :diagnose :type :diagnose :reason :subnet-id-reconciled
                           :from persisted-sub :to trimmed-explicit}
                     st0 (-> base-state
                             (assoc :subnet-id trimmed-explicit :subnet-id-overridden? true
                                    :subscribed-subnets (conj merged-subs trimmed-explicit))
                             (cond-> cross-net? (assoc :network-uri new-net)
                                     (and cross-net? reset?)
                                     (assoc :account nil :chain-state-snapshots {} :sessions {}
                                            :pending-offers {} :relay-since-broadcast-seq 0 :relay-cursors {}))
                             (update-in [:diagnostics :subnet-id-reconciled] (fnil inc 0)))
                     st1 (enqueue-actionable-events st0 [evt])]
                 {:ok? true
                  :reconciled? true
                  :blocked? false
                  :state st1
                  :effects (vec (remove nil? [sub-diag diag]))
                  :stdout-events (vec (remove nil? [sub-ev evt]))})))))))))

;; -----------------------------------------------------------------------------
;; Discover, Reoffer Backoff & Silence Alerts
;; -----------------------------------------------------------------------------

(defn- cmd-get [m & ks] (some #(get m %) ks))

(defn- plain-res
  ([st resp] {:state st :response resp :net-envelopes [] :stdout-events []})
  ([st resp fx] {:state st :response resp :effects fx :net-envelopes [] :stdout-events []}))

(defn- exec-discover [state]
  (let [bs (:bootstrap state)
        opt-ks [[:agent-tcp-port "agent_tcp_port"] [:pubkey "pubkey"] [:ingress-host "ingress_host"] [:ingress-port "ingress_port"]]
        nodes (mapv (fn [[k v]]
                      (reduce (fn [m [src dst]] (if-let [x (get v src)] (assoc m dst x) m))
                              {"node_id" (name k) "ip" (:ip v) "port" (:port v)
                               "agent_port" (:agent-port v) "fingerprint" (:fingerprint v)}
                              opt-ks))
                    (or (:nodes bs) {}))]
    (plain-res state {"ok" true "network" (name (or (:network bs) :devnet))
                      "treasury_pubkey" (:treasury-pubkey bs) "custody_pubkey" (:custody-pubkey bs)
                      "validators" nodes})))

(defn- math-pow-2 [n]
  #?(:clj (long (Math/pow 2.0 (double n)))
     :cljs (long (js/Math.pow 2 n))))

(defn calculate-reconnect-backoff-ms
  "Calculates exponential backoff in milliseconds: min(30000, 1000 * 2^attempts)."
  [attempts]
  (min 30000 (long (* 1000 (math-pow-2 (min (long (or attempts 0)) 15))))))

(defn should-auto-reoffer?
  "Returns true if session `sess-or-sid` in `state` is eligible for an automatic P2P re-offer.
   Enforces:
   1. Single-owner re-dial: only session :initiator or higher-pubkey peer initiates.
   2. Hard cap at max-unanswered-p2p-offers = 3, latching :p2p-reoffer-exhausted.
   3. Mode gate: never re-offers in :shuttle mode.
   4. Exponential backoff: now-ms >= :next-reconnect-ms."
  ([state sess-or-sid]
   (should-auto-reoffer? state sess-or-sid (:epoch state 0) (:autonomous? state false)))
  ([state sess-or-sid now-ms]
   (should-auto-reoffer? state sess-or-sid now-ms (:autonomous? state false)))
  ([state sess-or-sid now-ms daemon-autonomous?]
   (let [sess (if (map? sess-or-sid) sess-or-sid (get-in state [:sessions sess-or-sid]))]
     (boolean
      (when sess
        (let [role (or (:role (get sess :p2p-meta {})) (:role (get sess :p2p {})) (:role sess))
              initiator? (= role :initiator)
              my-pk (str/lower-case (str (or (:pubkey state) "")))
              peer-pk (str/lower-case (str (or (:peer sess) "")))
              responder? (= role :responder)
              tie-breaker? (and (seq my-pk) (seq peer-pk) (neg? (compare my-pk peer-pk)))
              single-owner? (cond
                              initiator? true
                              responder? false
                              :else tie-breaker?)
              attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
              exhausted? (boolean (or (:p2p-reoffer-exhausted sess) (get-in sess [:p2p-meta :p2p-reoffer-exhausted])))
              cap-ok? (and (not exhausted?) (< attempts 3))]
          (when (and single-owner? cap-ok?)
            (let [p2p (get sess :p2p {})
                  p2p-meta (get sess :p2p-meta {})
                  sess-st (or (:state sess) (:phase sess))
                  has-p2p? (or (contains? sess :p2p) (contains? sess :p2p-meta))]
              (if-not has-p2p?
                true
                (let [reconnect-needed? (true? (:reconnect-needed? p2p-meta))
                      mode (or (:mode p2p-meta) (:mode p2p))
                      shuttle? (or (= mode :shuttle) (= mode "shuttle"))
                      autonomous-allowed? (and (not shuttle?)
                                               (or (= mode :autonomous)
                                                   (= mode "autonomous")
                                                   (true? daemon-autonomous?)
                                                   (true? (:autonomous? state))))
                      connected? (true? (:connected? p2p))
                      has-cands? (boolean (or (seq (:local-candidates p2p-meta))
                                              (seq (:preferred-candidates p2p-meta))
                                              (seq (:local-candidates p2p))
                                              (seq (:default-p2p-candidates state))))
                      now (long (or now-ms 0))
                      next-reconn (long (or (:next-reconnect-ms p2p-meta) 0))
                      backoff-ok? (>= now next-reconn)]
                  (and (or (= sess-st "open") (= sess-st :open))
                       reconnect-needed?
                       autonomous-allowed?
                       (not connected?)
                       has-cands?
                       backoff-ok?)))))))))))

(defn record-reoffer-attempt
  "Updates session `sid` in `state` after an autonomous re-offer attempt,
   incrementing :reconnect-attempts (and :reoffer-attempts), scheduling :next-reconnect-ms
   with exponential backoff, and latching :p2p-reoffer-exhausted after 3 attempts."
  ([state sess-or-sid]
   (record-reoffer-attempt state sess-or-sid (:epoch state 0)))
  ([state sess-or-sid now-ms]
   (let [sid (if (map? sess-or-sid) (or (:session-id sess-or-sid) (:session_id sess-or-sid)) sess-or-sid)
         sess (if (map? sess-or-sid)
                (merge (get-in state [:sessions sid]) sess-or-sid)
                (get-in state [:sessions sid]))
         now (long (or now-ms 0))
         attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
         new-attempts (inc attempts)
         exhausted? (>= new-attempts 3)
         backoff (calculate-reconnect-backoff-ms attempts)
         next-reconn (+ now backoff)
         updated-sess (-> sess
                          (assoc :session-id sid
                                 :reoffer-attempts new-attempts
                                 :p2p-reoffer-exhausted exhausted?)
                          (assoc-in [:p2p-meta :reconnect-attempts] new-attempts)
                          (assoc-in [:p2p-meta :p2p-reoffer-exhausted] exhausted?)
                          (assoc-in [:p2p-meta :next-reconnect-ms] next-reconn))]
     (cond-> (assoc-in state [:sessions sid] updated-sess)
       exhausted? (update-in [:diagnostics :p2p-reoffer-exhausted] (fnil inc 0))))))

(defn reset-reoffer-attempts
  "Resets reoffer attempts and exhausted state for session `sid`, updating :last-peer-activity-ms."
  ([state sid]
   (reset-reoffer-attempts state sid (:epoch state 0)))
  ([state sid now-ms]
   (let [now (long (or now-ms 0))]
     (update-in state [:sessions sid]
                (fn [sess]
                  (when sess
                    (-> sess
                        (assoc :reoffer-attempts 0
                               :p2p-reoffer-exhausted false
                               :last-peer-activity-ms now)
                        (assoc-in [:p2p-meta :reconnect-attempts] 0)
                        (assoc-in [:p2p-meta :p2p-reoffer-exhausted] false))))))))

(defn check-peer-silence-alerts
  "Emits a counted :peer-silence-alert diagnostic event when an open session has > 60 min of inactivity."
  ([state]
   (check-peer-silence-alerts state (:epoch state 0)))
  ([state now-ms]
   (let [now (long (or now-ms 0))
         silence-thresh (* 60 60 1000)]
     (reduce
      (fn [st [sid sess]]
        (let [phase (or (:state sess) (:phase sess))
              open? (or (= phase "open") (= phase :open))
              last-act (long (or (:last-peer-activity-ms sess) now))
              silent? (> (- now last-act) silence-thresh)
              alerted? (true? (:peer-silence-alerted? sess))]
          (if (and open? silent? (not alerted?))
            (-> st
                (assoc-in [:sessions sid :peer-silence-alerted?] true)
                (update-in [:diagnostics :peer-silence-alert] (fnil inc 0)))
            st)))
      state
      (:sessions state)))))

;; -----------------------------------------------------------------------------
;; Peer-RPC Correlation Helpers
;; -----------------------------------------------------------------------------

(defn- ensure-peer-rpc-correlate
  "Hydrates the single-authority `bitecho.rpc.correlate` client table from `:peer-rpc-correlate`
   (or seamlessly from legacy `:peer-rpc-pending`/`:peer-rpc-generation`/`:peer-rpc-session-generation`)."
  [state]
  (if (map? (:peer-rpc-correlate state))
    (:peer-rpc-correlate state)
    (let [g (long (or (:peer-rpc-generation state) 1))
          pgs (into {}
                    (map (fn [[k v]] [k (long (or v 1))]))
                    (or (:peer-rpc-session-generation state) {}))
          pend (reduce-kv
                (fn [acc req-id entry]
                  (let [sid (or (:session-id entry) "default")
                        sg (long (or (:session-generation entry) (get pgs sid 1)))
                        eg (long (or (:generation entry) g))
                        dl (or (:deadline-ms entry)
                               (when (integer? (:ts-ms entry))
                                 (+ (long (:ts-ms entry))
                                    (long (or (:timeout-ms entry) 30000))))
                               0)]
                    (assoc acc [sid req-id]
                           {:peer-key sid
                            :req-id req-id
                            :op (:op entry)
                            :gen-tuple [eg sg]
                            :sent-ms (long (or (:ts-ms entry) 0))
                            :deadline-ms (long dl)
                            :meta {:session-id sid
                                   :peer (:peer entry)
                                   :ts-ms (long (or (:ts-ms entry) 0))
                                   :timeout-ms (long (or (:timeout-ms entry) 30000))}})))
                {}
                (or (:peer-rpc-pending state) {}))]
      (assoc (rpc-correlate/init-correlate-state {:max-pending 256 :default-timeout-ms 30000})
             :generation g
             :peer-generations pgs
             :peer-gen-order (vec (keys pgs))
             :pending pend))))

(defn- sync-peer-rpc-correlate-view
  "Projects `bitecho.rpc.correlate` state back onto `:peer-rpc-correlate` and the legacy view keys."
  [state corr]
  (let [legacy-pend (reduce-kv
                     (fn [acc [sid req-id] entry]
                       (let [[eg sg] (:gen-tuple entry)
                             m (:meta entry)]
                         (assoc acc req-id
                                {:session-id (or (:session-id m) sid)
                                 :peer (:peer m)
                                 :op (:op entry)
                                 :ts-ms (or (:ts-ms m) (:sent-ms entry))
                                 :timeout-ms (or (:timeout-ms m) 30000)
                                 :deadline-ms (:deadline-ms entry)
                                 :generation eg
                                 :session-generation sg})))
                     {}
                     (:pending corr))]
    (assoc state
           :peer-rpc-correlate corr
           :peer-rpc-generation (:generation corr)
           :peer-rpc-session-generation (or (:peer-generations corr) {})
           :peer-rpc-pending legacy-pend)))

(def ^:private peer-rpc-correlate-ops
  {:ensure-fn ensure-peer-rpc-correlate
   :sync-fn sync-peer-rpc-correlate-view
   :transition-fn rpc-correlate/transition
   :peer-gen-fn rpc-correlate/peer-generation})

(defn bump-peer-rpc-generation
  "BIP-059 S0/S4a-2 (Rule 4 / Axiom L1): Advances the peer-RPC client correlation generation fence
   via `bitecho.rpc.correlate/bump-generation`."
  ([state]
   (let [corr (ensure-peer-rpc-correlate state)
         [corr' _] (rpc-correlate/bump-generation corr)]
     (sync-peer-rpc-correlate-view state corr')))
  ([state session-id]
   (let [corr (ensure-peer-rpc-correlate state)
         [corr' fx] (rpc-correlate/bump-generation corr session-id)
         aborted-n (count (filter #(= :rpc-pending-aborted-by-reset (:code %)) fx))
         st1 (sync-peer-rpc-correlate-view state corr')]
     (if (pos? aborted-n)
       (update-in st1 [:diagnostics :peer-rpc-session-closed] (fnil + 0) aborted-n)
       st1))))

;; -----------------------------------------------------------------------------
;; Account Sync & Hub Delegators (with default wall-clock injection)
;; -----------------------------------------------------------------------------

(defn- exec-sync-account [state cmd-map]
  (if-let [raw-snapshots (or (cmd-get cmd-map "snapshots" :snapshots)
                             (when-let [s (cmd-get cmd-map "snapshot" :snapshot)] [s]))]
    (let [snap-ep (reduce max 0 (map #(long (or (cmd-get % :finalized-epoch "finalized-epoch" "finalized_epoch") 0))
                                     (if (map? raw-snapshots) [raw-snapshots] raw-snapshots)))
          q-res (hub-sync/verify-chain-state-quorum
                 raw-snapshots
                 {:expected-pubkey (:pubkey state)
                  :trusted-validators (hub-sync/trusted-validators-for-epoch state snap-ep)
                  :min-finalized-epoch (get-in state [:account :finalized-epoch] 0)})]
      (if (:ok? q-res)
        (let [snap (:snapshot q-res)
              new-state (assoc-in (hub-sync/apply-verified-chain-state-snapshot state snap)
                                  [:chain-state-snapshots (:validator-pubkey snap)] snap)]
          (plain-res new-state
                     {"ok" true "synced" true "pubkey" (:pubkey state)
                      "balance" (:balance snap) "spendable" (:spendable snap)
                      "seq" (:seq snap) "deps" (vec (:deps snap))
                      "finalized_epoch" (:finalized-epoch snap)
                      "escrows_count" (count (:escrows snap))
                      "quorum_count" (:quorum-count q-res) "validators" (:validators q-res)}))
        (plain-res state {"ok" false "error" (:error q-res)})))
    (if (or (some #(contains? cmd-map %) ["balance" :balance "seq" :seq "spendable" :spendable])
            (map? (cmd-get cmd-map "account" :account)))
      (let [acct (or (when-let [a (cmd-get cmd-map "account" :account)] (when (map? a) a)) cmd-map)
            bal (long (or (cmd-get acct "balance" :balance) (get-in state [:account :balance]) 0))
            spendable (long (or (cmd-get cmd-map "spendable" :spendable) (cmd-get acct "spendable" :spendable) bal))
            seq-num (long (or (cmd-get acct "seq" :seq) (:transfer-seq state) 0))
            deps (mapv str (or (cmd-get acct "deps" :deps) (when-let [h (:last-transfer-hash state)] [h]) []))
            fin-ep (long (or (cmd-get cmd-map "finalized_epoch" :finalized-epoch) (get acct "finalized_epoch") (:epoch state) 0))
            new-state (cond-> (-> state
                                  (assoc :account {:balance bal :spendable spendable :seq seq-num :deps deps :finalized-epoch fin-ep}
                                         :transfer-seq seq-num :last-transfer-hash (last deps)
                                         :epoch (max (long (or (:epoch state) 0)) fin-ep))
                                  (update :credited-tx-ids #(into (or % #{}) (map str deps))))
                        (pos? fin-ep) (assoc :epoch-initialized? true))]
        (plain-res new-state {"ok" true "pubkey" (:pubkey state) "balance" bal "spendable" spendable
                              "seq" seq-num "deps" deps "finalized_epoch" fin-ep "synced" true}))
      (let [acct (:account state)
            bal (long (or (:balance acct) 0))]
        (plain-res state {"ok" true "pubkey" (:pubkey state) "balance" bal
                          "spendable" (long (or (:spendable acct) bal))
                          "seq" (long (or (:seq acct) (:transfer-seq state 0)))
                          "deps" (vec (or (:deps acct) (when-let [h (:last-transfer-hash state)] [h]) []))
                          "finalized_epoch" (long (or (:finalized-epoch acct) (:epoch state 0)))
                          "synced" (some? acct)})))))

(defn enqueue-actionable-events
  "Delegates to `bitecho.hub.ops/enqueue-actionable-events`, injecting `(now-utc-ms)` when `ts-ms` is omitted."
  ([state events]
   (hub-ops/enqueue-actionable-events state events (now-utc-ms)))
  ([state events ts-ms]
   (hub-ops/enqueue-actionable-events state events (or ts-ms (now-utc-ms)))))

(defn detect-relay-broadcast-gap
  "Delegated to `bitecho.hub.messaging/detect-relay-broadcast-gap`."
  [state relay-info]
  (hub-msg/detect-relay-broadcast-gap state relay-info enqueue-actionable-events))

(defn retransmit-unacked-outbox
  "Delegated to `bitecho.hub.session/retransmit-unacked-outbox`."
  ([state sid]
   (hub-session/retransmit-unacked-outbox state sid 0 0 nil {:enqueue-actionable-events-fn enqueue-actionable-events}))
  ([state sid now-ms rto-ms]
   (hub-session/retransmit-unacked-outbox state sid now-ms rto-ms nil {:enqueue-actionable-events-fn enqueue-actionable-events}))
  ([state sid now-ms rto-ms privkey-bytes]
   (hub-session/retransmit-unacked-outbox state sid now-ms rto-ms privkey-bytes {:enqueue-actionable-events-fn enqueue-actionable-events})))

(defn commit-delivery-outcome
  "Delegated to `bitecho.hub.session/commit-delivery-outcome`."
  [state intent outcome]
  (hub-session/commit-delivery-outcome state intent outcome {:enqueue-actionable-events-fn enqueue-actionable-events}))

(defn prepare-storage-put
  "Delegates to `bitecho.hub.storage/prepare-storage-put` (injecting wall-clock `:now-ms` when omitted)."
  [state cmd-map privkey-bytes default-subnet]
  (hub-storage/prepare-storage-put state (with-default-now-ms cmd-map) privkey-bytes default-subnet))

(defn prepare-artifact-put
  "Delegates to `bitecho.hub.storage/prepare-artifact-put` (injecting wall-clock `:now-ms` when omitted)."
  [state cmd-map privkey-bytes default-subnet]
  (hub-storage/prepare-artifact-put state (with-default-now-ms cmd-map) privkey-bytes default-subnet))

(defn exec-artifact-revoke
  "Delegates to `bitecho.hub.storage/exec-artifact-revoke` (injecting wall-clock `:now-ms` when omitted)."
  [state effective-map privkey-bytes sub-id]
  (hub-storage/exec-artifact-revoke state (with-default-now-ms effective-map) privkey-bytes sub-id))

(defn prepare-vcs-write
  "Delegates to `bitecho.hub.ops/prepare-vcs-write`, injecting `(now-utc-ms)` when `:now-ms` is omitted."
  [state req privkey-bytes default-sub]
  (hub-ops/prepare-vcs-write
   state
   (if (contains? req :now-ms) req (assoc req :now-ms (now-utc-ms)))
   privkey-bytes
   default-sub))

(defn sweep-expired-peer-rpc-pending
  "Delegates to `bitecho.hub.ops/sweep-expired-peer-rpc-pending`, injecting `peer-rpc-correlate-ops`."
  [state now-ms]
  (hub-ops/sweep-expired-peer-rpc-pending state now-ms peer-rpc-correlate-ops))

(defn- handle-peer-rpc-frame-in-session
  [state session-id sender msg-seq frame ack-env privkey-bytes transport-opts]
  (hub-ops/handle-peer-rpc-frame-in-session
   state session-id sender msg-seq frame ack-env privkey-bytes transport-opts
   {:send-fn hub-session/exec-send
    :correlate-ops peer-rpc-correlate-ops
    :now-ms (now-utc-ms)}))

;; -----------------------------------------------------------------------------
;; Canonical Command Dispatch
;; -----------------------------------------------------------------------------

(def ^:private signing-command-verbs
  "Set of protocol command verbs that require signing private key bytes.
   Invoking any of these with `nil` `privkey-bytes` fails closed with `keystore-locked`
   and a counted `:keystore-locked-write-rejected` `:diagnose` effect (Rule 5)."
  #{"register-home-set" "offer" "accept" "p2p-offer" "p2p-answer"
    "broadcast" "rendezvous-offer" "rendezvous-accept" "send" "close"
    "rpc" "repl" "rpc-respond"
    "transfer" "settle-intent" "lock-intent" "release-intent" "refund-intent"
    "htlc-lock" "htlc-claim" "htlc-refund"
    "query-chain-state" "submit-vouchers" "dac-attach" "dac-revoke"
    "vault-create" "spend-dac-issue" "spend-dac-spend" "spend-dac-revoke"
    "directory-register" "anchor-subnet" "epoch-tick"
    "export-poll" "export-offer" "export-reveal" "export-p2p-offer"
    "export-p2p-answer" "export-send" "ack" "export-ack" "faucet-claim"
    "storage-put" "artifact-put" "artifact-revoke" "capability-publish"
    "bip-submit" "bip-consent" "bip-object" "bounty-create" "bounty-settle"})

(defn handle-command
  "Dispatches a parsed JSON command map to its corresponding protocol verb reducer.
   Supports both flat command maps and nested {\"cmd\": ..., \"args\": {...}} maps,
   plus automatic 13-canonical-verb desugaring (`BIP-005` / `BIP-039 Wave B`).
   Tags outgoing envelopes with :subnet-id from state or command."
  ([state cmd-map privkey-bytes]
   (handle-command state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [nested-args (cmd-get cmd-map "args" :args)
         raw-effective (if (map? nested-args) (merge nested-args (dissoc cmd-map "args" :args)) cmd-map)
         raw-cmd (cmd-get raw-effective "cmd" :cmd)]
     (if (or (cli/help-requested? cmd-map) (cli/help-requested? raw-effective))
       (plain-res state (assoc (cli/public-help-payload (when (and (string? raw-cmd) (not= raw-cmd "help")) raw-cmd))
                               "verb" (str (or raw-cmd "help"))))
       (let [effective-map (if (contains? #{"put" "get" "list" "lock" "spend" "connect" "query" "wait-event"} (str raw-cmd))
                             (cli/desugar-cli-cmd-map raw-effective)
                             raw-effective)
             legacy-verb (or (get effective-map "legacy_verb")
                             (when (and (nil? (get raw-effective "canonical_cmd"))
                                        (string? raw-cmd)
                                        (contains? cli/legacy-verb-desugar-table raw-cmd)
                                        (not (contains? cli/canonical-cli-verbs-set raw-cmd)))
                               raw-cmd))
             legacy-diag (when legacy-verb
                           {:effect :diagnose :type :diagnose :reason :legacy-verb-used
                            :legacy-verb legacy-verb
                            :canonical-verb (or (get effective-map "canonical_cmd")
                                                (get-in cli/legacy-verb-desugar-table [legacy-verb :canonical]))})
             state (if legacy-verb (hub-common/bump-diag state :legacy-verb-used) state)
             cmd-name (cmd-get effective-map "cmd" :cmd)
             raw-min-balance (cmd-get effective-map "min_balance" "min-balance" :min-balance :min_balance)
             min-balance (when (some? raw-min-balance) (hub-common/parse-long-safe raw-min-balance nil))
             offer-action (when (= cmd-name "offer")
                            (when-let [raw-act (cmd-get effective-map "action" :action)]
                              (str/lower-case (str/trim (str raw-act)))))
             burn-bearing? (and (contains? #{"send" "broadcast" "offer" "rendezvous-offer" "transfer"} cmd-name)
                                (not (and (= cmd-name "offer")
                                          (some? offer-action)
                                          (not (contains? #{"" "offer" "create"} offer-action)))))
             sub-id-raw (or (cmd-get effective-map "subnet_id" "subnet-id" :subnet-id) (:subnet-id state))
             sub-id-str (when sub-id-raw (str sub-id-raw))
             spendable (long (or (get-in state [:account :spendable]) (get-in state [:account :balance]) 0))
             burn-arg (cmd-get effective-map "burn" :burn)
             required-burn (long (cond
                                   (= cmd-name "transfer") (or (hub-common/parse-long-safe burn-arg nil) 500)
                                   (= cmd-name "broadcast") (or (hub-common/parse-long-safe burn-arg nil)
                                                                (hub-msg/effective-broadcast-burn-floor state (or sub-id-str "global") false))
                                   :else (or (hub-common/parse-long-safe (or burn-arg (cmd-get effective-map "price" :price)) nil)
                                             (hub-common/effective-signaling-burn-floor state))))]
         (if (and burn-bearing? min-balance (< (- spendable required-burn) (long min-balance)))
           (let [ev {"event" "budget-floor-reached" "spendable" spendable
                     "required_burn" required-burn "min_balance" (long min-balance)}]
             {:state (enqueue-actionable-events (hub-common/bump-diag state :below-min-balance-rejected) [ev])
              :response (assoc (dissoc ev "event") "ok" false "error" "below-min-balance")
              :net-envelopes [] :stdout-events [ev]})
           (let [fallback-dispatch
                 (fn [state effective-map privkey-bytes opts]
                   (case (cmd-get effective-map "cmd" :cmd)
                     "discover" (exec-discover state)
                     ("account" "sync-account") (exec-sync-account state effective-map)
                     "query-chain-state" {:state state :response {"ok" true "query_sent" true}
                                          :net-envelopes [(hub-sync/build-chain-state-query-envelope (:pubkey state) privkey-bytes effective-map)]
                                          :stdout-events []}
                     "service"
                     (let [sub (str/lower-case (str (or (cmd-get effective-map "subcommand" :subcommand) "list")))
                           peer (cmd-get effective-map "peer" :peer)
                           sid (cmd-get effective-map "service_id" "service" :service-id)
                           op (cmd-get effective-map "op" :op)
                           sub-filter (cmd-get effective-map "subnet_id" "subnet-id" :subnet-id)
                           cur-ep (long (or (:finalized-epoch state) (:epoch state) 0))]
                       (case sub
                         "list" (let [svcs (service-gw/resolve-remote-rpc-services state {:peer peer :subnet-id sub-filter})]
                                  (plain-res state {"ok" true "count" (count svcs)
                                                    "services" (mapv #(service-gw/format-service-wire % {:advertise-override true}) svcs)}))
                         "quote" (plain-res state
                                            (service-gw/format-quote-response-wire
                                             (service-gw/dry-run-quote-remote-service
                                              state {:peer peer :service-id sid :op op :subnet-id sub-filter
                                                     :current-epoch cur-ep :ttl-epochs service-gw/max-quote-ttl-epochs})
                                             sid))
                         (plain-res state {"ok" false "error" "unknown-service-subcommand" "subcommand" sub})))
                     ("bounty-create" "bounty-publish")
                     ((if (hub-sync/generalized-bounty-create-cmd? effective-map)
                        hub-sync/exec-generalized-bounty-create
                        hub-sync/exec-bounty-create)
                      state (with-default-now-ms effective-map) privkey-bytes sub-id-str opts)
                     "bounty-settle"
                     ((if (hub-sync/generalized-bounty-settle-cmd? state effective-map sub-id-str)
                        hub-sync/exec-generalized-bounty-settle
                        hub-sync/exec-bounty-settle)
                      state (with-default-now-ms effective-map) privkey-bytes sub-id-str opts)
                     "unsupported-cli-flag"
                     (let [v (or (get effective-map "canonical_cmd") "get")
                           fl (or (get effective-map "unsupported_flag") "--domain")]
                       (plain-res (hub-common/bump-diag state :unsupported-cli-flag)
                                  {"ok" false "error" "unsupported-cli-flag" "verb" v "flag" fl
                                   "hint" (or (get effective-map "hint")
                                              "Directory lookup uses 'get --name <domain/nickname>'; '--domain' is only for 'put'.")}
                                  [{:effect :diagnose :reason :unsupported-cli-flag :verb v :flag fl}]))
                     "help" (plain-res state (cli/public-help-payload))
                     "faucet-claim" (dissoc (hub-sync/prepare-faucet-claim state effective-map) :ok?)
                     (plain-res (hub-common/bump-diag state :protocol-mismatch)
                                {"ok" false "error" "unknown-command" "failure_type" "protocol-mismatch"}
                                [{:effect :diagnose :type :diagnose :reason :protocol-mismatch
                                  :cmd (cmd-get effective-map "cmd" :cmd)}])))
                 res (if (and (nil? privkey-bytes) (contains? signing-command-verbs cmd-name))
                       (hub-econ/keystore-locked-result state cmd-name)
                       (let [[k0 gcid eff-scope eff-gen] (kernel/resolve-kernel-root
                                                          (or (:kernel opts) (:kernel state))
                                                          (:genesis-anchor-cid state)
                                                          (:scope opts)
                                                          (:generation opts))
                             eff-now (long (or (hub-common/parse-long-safe (cmd-get effective-map "now_ms" :now-ms) nil) (now-utc-ms)))
                             light-st-in (dissoc state :kernel)
                             [k1 kfx] (kernel/step-one
                                       k0
                                       (cond-> {:op :light/command
                                                :ingress (or (:ingress opts) :cli)
                                                :scope eff-scope
                                                :generation eff-gen
                                                :genesis-cid gcid
                                                :light-state light-st-in
                                                :cmd-map effective-map
                                                :privkey-bytes privkey-bytes
                                                :subnet-id sub-id-str
                                                :opts (assoc (if (map? opts) opts {})
                                                             :retransmit-fn retransmit-unacked-outbox
                                                             :sync-account-fn exec-sync-account
                                                             :encode-fn hub-pers/encode-light-state
                                                             :decode-fn hub-pers/decode-light-state
                                                             :send-fn hub-session/exec-send
                                                             :correlate-ops peer-rpc-correlate-ops
                                                             :handle-wire-payload handle-wire-payload
                                                             :effective-subscribed-subnets effective-subscribed-subnets
                                                             :enqueue-actionable-events-fn enqueue-actionable-events
                                                             :bump-peer-rpc-generation-fn bump-peer-rpc-generation
                                                             :dispatch-multiplexed-command dispatch-multiplexed-command)
                                                :now-ms eff-now
                                                :dispatch-fn fallback-dispatch}
                                         (integer? (:schema-version opts))
                                         (assoc :schema-version (long (:schema-version opts)))))
                             k1-clean (update k1 :ephemeral dissoc :light/last-state)
                             reply (some #(when (and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) (:payload %)) kfx)]
                         (if (some? reply)
                           (merge
                            (when (map? (:extra reply)) (:extra reply))
                            (cond-> {:state (assoc (or (get-in k1 [:ephemeral :light/last-state]) light-st-in) :kernel k1-clean)
                                     :kernel k1-clean
                                     :response (:response reply)
                                     :net-envelopes (vec (or (:net-envelopes reply) []))
                                     :stdout-events (vec (or (:stdout-events reply) []))}
                              (seq (:effects reply)) (assoc :effects (:effects reply))))
                           (let [diags (filterv #(= :fx/diagnose (:fx/type %)) kfx)
                                 c (name (or (:code (first diags)) :kernel-rejected))]
                             (assoc (plain-res (assoc light-st-in :kernel k1-clean) {"ok" false "error" c "code" c} diags)
                                    :kernel k1-clean)))))
                 res' (cond-> (if (seq (:net-envelopes res))
                                (let [tagged (mapv (fn [e]
                                                     (if (and (map? e)
                                                              (not= 2 (:v e))
                                                              (not (:v2-failed? e))
                                                              (or (nil? (:subnet-id e)) (= (:subnet-id e) "global")))
                                                       (assoc e :subnet-id (or sub-id-str (:subnet-id e) "global"))
                                                       e))
                                                   (:net-envelopes res))
                                      upgraded (maybe-upgrade-command-envelopes (:state res) tagged privkey-bytes opts)]
                                  (assoc res
                                         :state (:state upgraded)
                                         :net-envelopes (:net-envelopes upgraded)))
                                res)
                        legacy-diag (update :effects (fnil conj []) legacy-diag))]
             (if (seq (:stdout-events res'))
               (update res' :state enqueue-actionable-events (:stdout-events res'))
               res'))))))))

;; -----------------------------------------------------------------------------
;; Wire Ingress, JSONL, Federation & Anchor Wrappers
;; -----------------------------------------------------------------------------

(defn handle-wire-p2p-hub-relay-guarded
  "Delegated to `bitecho.hub.messaging/handle-wire-p2p-hub-relay-guarded`."
  ([state msg privkey-bytes]
   (hub-msg/handle-wire-p2p-hub-relay-guarded state msg privkey-bytes {:dispatch-wire-payload-fn handle-wire-payload}))
  ([state msg privkey-bytes opts]
   (hub-msg/handle-wire-p2p-hub-relay-guarded state msg privkey-bytes (assoc (or opts {}) :dispatch-wire-payload-fn handle-wire-payload))))

(defn handle-wire-p2p-link-bind
  "Delegated to `bitecho.hub.messaging/handle-wire-p2p-link-bind`."
  ([state msg]
   (hub-msg/handle-wire-p2p-link-bind state msg nil {:retransmit-fn retransmit-unacked-outbox}))
  ([state msg privkey-bytes]
   (hub-msg/handle-wire-p2p-link-bind state msg privkey-bytes {:retransmit-fn retransmit-unacked-outbox}))
  ([state msg privkey-bytes opts]
   (hub-msg/handle-wire-p2p-link-bind state msg privkey-bytes (assoc (or opts {}) :retransmit-fn retransmit-unacked-outbox))))

(defn commit-keybox-bundle-fetch-outcome
  "Delegated to `bitecho.hub.messaging/commit-keybox-bundle-fetch-outcome`."
  [state eff outcome]
  (hub-msg/commit-keybox-bundle-fetch-outcome state eff outcome {:enqueue-events-fn enqueue-actionable-events}))

(defn handle-wire-payload
  "Delegated to `bitecho.hub.wire-ingress/handle-wire-payload` with shell callback hooks."
  ([state raw-payload-or-event privkey-bytes]
   (handle-wire-payload state raw-payload-or-event privkey-bytes nil))
  ([state raw-payload-or-event privkey-bytes transport-opts]
   (hub-wire/handle-wire-payload
    state raw-payload-or-event privkey-bytes transport-opts
    {:check-wire-version-fn hub-pers/check-wire-version-compatibility
     :check-wire-format-fn hub-pers/check-wire-format-compatibility
     :effective-subscribed-subnets-fn effective-subscribed-subnets
     :effective-skew-limit-fn hub-pers/effective-wire-epoch-skew-limit
     :enqueue-events-fn enqueue-actionable-events
     :handle-peer-rpc-frame-fn handle-peer-rpc-frame-in-session
     :bump-peer-rpc-generation-fn bump-peer-rpc-generation
     :retransmit-fn retransmit-unacked-outbox
     :dispatch-wire-payload-fn handle-wire-payload})))

(defn process-jsonl-line
  "Delegated to `bitecho.hub.wire-ingress/process-jsonl-line`."
  [state line-str privkey-bytes]
  (hub-wire/process-jsonl-line state line-str privkey-bytes {:handle-command-fn handle-command}))

(defn route-multiplexed-envelope
  "Delegates to `hub-fed/route-multiplexed-envelope` with non-circular wire callback."
  ([mux envelope privkey-bytes] (route-multiplexed-envelope mux envelope privkey-bytes nil))
  ([mux envelope privkey-bytes opts]
   (hub-fed/route-multiplexed-envelope mux envelope privkey-bytes (merge {:handle-wire-payload handle-wire-payload} opts))))

(defn dispatch-multiplexed-command
  "Delegates to `hub-fed/dispatch-multiplexed-command` with non-circular command callback."
  ([mux subnet-id cmd-map privkey-bytes] (dispatch-multiplexed-command mux subnet-id cmd-map privkey-bytes nil))
  ([mux subnet-id cmd-map privkey-bytes opts]
   (hub-fed/dispatch-multiplexed-command mux subnet-id cmd-map privkey-bytes (merge {:handle-command handle-command} opts))))

(defn- demo-handle-command-v2
  [st cmd priv]
  (let [kp (when (hub-common/bytes? priv) (pqc/mldsa65-keygen-deterministic (crypto/sha256 priv)))
        signer (when (:ok? kp)
                 {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)
                  :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))})]
    (handle-command st cmd priv (cond-> {:envelope-v2-emit? true :envelope-v2-encoder core-mesh/wrap-agent-event-detailed}
                                  signer (assoc :mldsa65-signer signer)))))

(defn- demo-fed-opts []
  {:init-light-state hub-pers/init-light-state
   :handle-command demo-handle-command-v2
   :handle-wire-payload handle-wire-payload})

(defn run-zero-burn-team-subnet-demo
  "Delegates to `hub-fed/run-zero-burn-team-subnet-demo`."
  []
  (hub-fed/run-zero-burn-team-subnet-demo (demo-fed-opts)))

(defn run-two-domain-federation-demo
  "Delegates to `hub-fed/run-two-domain-federation-demo`."
  []
  (hub-fed/run-two-domain-federation-demo (demo-fed-opts)))

(defn run-three-way-p2p-broadcast-demo
  "Delegates to `hub-fed/run-three-way-p2p-broadcast-demo`."
  ([] (run-three-way-p2p-broadcast-demo config/default-network-uri))
  ([subnet-id] (hub-fed/run-three-way-p2p-broadcast-demo subnet-id (demo-fed-opts))))

(defn init-anchor-state
  "Delegates to `hub-fed/init-anchor-state`."
  ([] (init-anchor-state {} {}))
  ([identity-pub-map] (init-anchor-state identity-pub-map {}))
  ([identity-pub-map opts]
   (hub-fed/init-anchor-state identity-pub-map
                              (assoc (or opts {}) :init-light-state-fn hub-pers/init-light-state))))
