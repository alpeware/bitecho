(ns bitecho.hub.dispatch
  "Unified pure-command dispatch and outer-shell compat hub (BIP-059-S6-final).
   Houses the remaining light-node command orchestration, subnet reconciliation,
   reoffer backoff helpers, and peer-RPC correlation helpers so
   `bitecho.light-node.core` is reduced to a zero-logic pure `def` compat shim."
  (:require [bitecho.config :as config]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(defn- with-default-now-ms
  [state m]
  (if (and (map? m) (not (some m [:now-ms "now_ms" :timestamp "timestamp"])))
    (assoc m :now-ms (hub-common/state-default-now-ms state))
    m))

(declare handle-wire-payload)

;; -----------------------------------------------------------------------------
;; Principal Rotation & Subnet Reconciliation Helpers
;; -----------------------------------------------------------------------------

(defn wrap-agent-event-with-opts
  "Threads Envelope v2 opts into `wrap-fn` (`hub-common/wrap-agent-event`).
   Safety Gate 0B (N4): unconditionally enforces `:envelope-v2-emit? true`."
  ([wrap-fn event pubkey crypto-mode]
   (wrap-agent-event-with-opts wrap-fn event pubkey crypto-mode nil nil))
  ([wrap-fn event pubkey crypto-mode dac opts]
   (wrap-fn event pubkey crypto-mode dac (assoc (when (map? opts) opts) :envelope-v2-emit? true))))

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
      (let [u-res (env2/admit-wire-frame decoded {:mode :agent-event :envelope-v2-read? true})
            u (:event u-res)
            ok? (and (:ok? u-res) (map? u) (= 2 (:envelope-version u)))]
        (cond-> {:v2? true :valid-v2? ok? :event (when ok? u) :effects (:effects u-res)}
          (not ok?) (assoc :error (:error u-res) :diagnose (:diagnose u-res))))

      :else
      (let [ev (if (map? (:event decoded)) (:event decoded) decoded)]
        (when (and (map? ev) (= :p2p-link-bind (or (:type ev) (:bitecho/type ev))))
          {:v2? false :valid-v2? false :error :env2-v1-wire-retired :event ev})))))

(defn maybe-upgrade-command-envelopes
  "BIP-081 W3 (CC-7.1): Deferred-only Envelope v2 upgrade helper. Counts already-signed `:v 2`
   envelopes in `:env2-tx-count` exact once, drops fail-closed `:v2-failed?` envelopes with
   `:env2-sign-failed` diagnostics, and attaches deferred `:fx/crypto` `:sign-envelope-v2`
   to any remaining unsigned envelopes while preserving routing hints on Clojure metadata."
  [state envs crypto-mode opts]
  (let [proj (fn [[st out-envs]]
               (hub-common/fx-res st {:envelopes out-envs}))]
    (if-not (and (map? opts)
                 (or (fn? (:envelope-v2-encoder opts))
                     (true? (:envelope-v2-emit? opts)))
                 (seq envs))
      (proj [state envs])
      (let [fail-env (fn [st net-envs m]
                       (let [reason (or (get-in m [:diagnose :reason]) (:error m) (:reason m))]
                         [(cond-> (hub-common/bump-diag st :env2-sign-failed)
                            (keyword? reason) (hub-common/bump-diag reason))
                          net-envs]))]
        (proj
         (reduce (fn [[st net-envs] env]
                   (let [raw-bind? (and (map? env)
                                        (= :p2p-link-bind (or (:type env) (:bitecho/type env)))
                                        (string? (:sender env)))]
                     (cond
                       (and (map? env) (= 2 (:v env)) (map? (:proof env)))
                       (if (:bitecho.env2/tx-counted? (meta env))
                         [st (conj net-envs env)]
                         [(hub-common/bump-diag st :env2-tx-count)
                          (conj net-envs (vary-meta env assoc :bitecho.env2/tx-counted? true))])

                       (and (map? env) (:v2-failed? env))
                       (fail-env st net-envs env)

                       (and (map? env) (not= 2 (:v env))
                            (or (map? (:event env)) raw-bind?))
                       (let [already-counted? (true? (:bitecho.env2/tx-counted? (meta env)))
                             rm (merge (select-keys (meta env) routing-hint-keys)
                                       (select-keys env routing-hint-keys))
                             dip (get-in env [:crypto-effect :deferred-inner-payload])
                             dot (get-in env [:crypto-effect :deferred-on-deliver-transfer])
                             deferred (vary-meta
                                       (assoc env
                                              :crypto-effect
                                              (cond-> {:fx/type :fx/crypto
                                                       :op :sign-envelope-v2
                                                       :sender (if raw-bind? (:sender env) (:agent-pubkey env))
                                                       :event (if raw-bind? env (:event env))
                                                       :opts (select-keys opts [:net :net-uri :network-uri :subnet-id :epoch :to :allow-v0?])}
                                                dip (assoc :deferred-inner-payload dip)
                                                dot (assoc :deferred-on-deliver-transfer dot)))
                                       merge rm {:bitecho.env2/tx-counted? true})
                             enc-fn (:envelope-v2-encoder opts)
                             signer-opt (or (:mldsa65-signer opts) (:env2-signer opts) (:pqc-signer opts))
                             count-tx #(if already-counted? % (hub-common/bump-diag % :env2-tx-count))]
                         (cond
                           (and (fn? enc-fn) (not= :defer-crypto crypto-mode) (not (true? (:defer-crypto? opts))))
                           (let [enc-res (enc-fn (if raw-bind? env (:event env))
                                                 (if raw-bind? (:sender env) (:agent-pubkey env))
                                                 crypto-mode (:dac env) opts)]
                             (if (and (map? enc-res) (= :v2 (:wire-version enc-res)) (map? (:envelope enc-res)))
                               [(count-tx st) (conj net-envs (vary-meta (:envelope enc-res) merge rm {:bitecho.env2/tx-counted? true}))]
                               (fail-env st net-envs (assoc env :v2-failed? true :v2-error (or (:error enc-res) :env2-sign-failed)))))

                           (and (nil? crypto-mode) (nil? signer-opt) (not (fn? enc-fn)) (not (true? (:defer-crypto? opts))))
                           (fail-env st net-envs (assoc env :v2-failed? true :v2-error :env2-signer-missing))

                           :else
                           [(count-tx st)
                            (conj net-envs
                                  (if (and (or (some? crypto-mode) (some? signer-opt))
                                           (not= :defer-crypto crypto-mode)
                                           (not (true? (:defer-crypto? opts))))
                                    (env2/fulfill-deferred-value (or crypto-mode signer-opt) deferred opts)
                                    deferred))]))

                       :else
                       [st (conj net-envs env)])))
                 [state []]
                 envs))))))

(defn build-principal-rotate-envelope
  "BIP-081 W3 (CC-7.1): Builds a deferred-crypto `:principal-rotate` agent envelope carrying
   a §2.4 dual-PoP rotation record (fulfilled via `env2` when an outer signer is passed)."
  ([sender-pub-hex crypto-mode subnet-id record]
   (build-principal-rotate-envelope sender-pub-hex crypto-mode subnet-id record nil))
  ([sender-pub-hex crypto-mode subnet-id record opts]
   (let [ev {:type :principal-rotate
             :subnet-id (str (or subnet-id "devnet.bitecho.org"))
             :record record}
         env (hub-common/wrap-agent-event ev sender-pub-hex crypto-mode nil
                                          (assoc (when (map? opts) opts) :envelope-v2-emit? true))]
     (if (:v2-failed? env)
       {:ok? false :error (or (:v2-error env) :env2-pqc-signer-required)
        :diagnose {:fx/type :fx/diagnose :code (or (:v2-error env) :env2-pqc-signer-required)
                   :reason (or (:v2-error env) :env2-pqc-signer-required)}}
       {:ok? true :wire-version :v2 :envelope env}))))

(def ^:private canonical-network-uri-set
  (set (vals config/network-uris)))

(defn- canonical-network-uri-for-subnet
  "Resolves canonical network URI strictly against `(vals config/network-uris)` (BIP-021 §2.1).
   Returns nil if `subnet-id` does not explicitly name a canonical network URI."
  [subnet-id]
  (when (schema/non-blank-str? subnet-id)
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
                       (merge (hub-common/fx-res
                               (hub-common/bump-diag state reason)
                               {:extra [(merge {:fx/type :fx/diagnose :reason reason} extra)]})
                              {:ok? false :reconciled? false :blocked? true :error err}))]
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
             sub-diag (when invalid-sub-flag? {:fx/type :fx/diagnose :reason :subscribe-subnets-invalid :raw (str explicit-subscribe-subnets)})
             sub-ev (when invalid-sub-flag? {"event" "subscribe-subnets-invalid" "raw" (str explicit-subscribe-subnets)})
             merged-subs (into (into #{} (map str (or (:subscribed-subnets base-state) #{}))) extra-subs)]
         (if (or (nil? trimmed-explicit) (= trimmed-explicit persisted-sub))
           (merge (hub-common/fx-res
                   (cond-> (assoc base-state :subscribed-subnets merged-subs
                                  :subnet-id-overridden? (boolean (:subnet-id-overridden? base-state false)))
                     invalid-sub-flag? (hub-common/bump-diag :subscribe-subnets-invalid))
                   {:stdout (if sub-ev [sub-ev] []) :extra (if sub-diag [sub-diag] [])})
                  {:ok? true :reconciled? false :blocked? false})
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
                     diag {:fx/type :fx/diagnose :reason :subnet-id-reconciled
                           :from persisted-sub :to trimmed-explicit}
                     st0 (-> base-state
                             (assoc :subnet-id trimmed-explicit :subnet-id-overridden? true
                                    :subscribed-subnets (conj merged-subs trimmed-explicit))
                             (cond-> cross-net? (assoc :network-uri new-net)
                                     (and cross-net? reset?)
                                     (assoc :account nil :chain-state-snapshots {} :sessions {}
                                            :pending-offers {} :relay-since-broadcast-seq 0 :relay-cursors {}))
                             (hub-common/bump-diag :subnet-id-reconciled))
                     st1 (hub-common/enqueue-actionable-events st0 [evt])]
                 (merge (hub-common/fx-res
                         st1 {:stdout (vec (remove nil? [sub-ev evt]))
                              :extra (vec (remove nil? [sub-diag diag]))})
                        {:ok? true :reconciled? true :blocked? false}))))))))))

;; -----------------------------------------------------------------------------
;; Discover, Reoffer Backoff & Silence Alerts
;; -----------------------------------------------------------------------------

(defn- cmd-get [m & ks] (some #(get m %) ks))

(defn- plain-res
  ([st resp] (hub-common/fx-res st {:reply resp}))
  ([st resp fx] (hub-common/fx-res st {:reply resp :extra fx})))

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
   (boolean
    (when-let [sess (if (map? sess-or-sid) sess-or-sid (get-in state [:sessions sess-or-sid]))]
      (let [{:keys [p2p p2p-meta]} sess
            role (or (:role p2p-meta) (:role p2p) (:role sess))
            my-pk (str/lower-case (str (or (:pubkey state) "")))
            peer-pk (str/lower-case (str (or (:peer sess) "")))
            single-owner? (case role :initiator true :responder false (and (seq my-pk) (seq peer-pk) (neg? (compare my-pk peer-pk))))
            attempts (long (or (:reoffer-attempts sess) (:reconnect-attempts p2p-meta) 0))]
        (when (and single-owner? (not (or (:p2p-reoffer-exhausted sess) (:p2p-reoffer-exhausted p2p-meta))) (< attempts 3))
          (if-not (or (contains? sess :p2p) (contains? sess :p2p-meta))
            true
            (let [mode (or (:mode p2p-meta) (:mode p2p))]
              (and (contains? #{"open" :open} (or (:state sess) (:phase sess)))
                   (true? (:reconnect-needed? p2p-meta))
                   (not (contains? #{:shuttle "shuttle"} mode))
                   (or (contains? #{:autonomous "autonomous"} mode) (true? daemon-autonomous?) (true? (:autonomous? state)))
                   (not (true? (:connected? p2p)))
                   (boolean (some seq [(:local-candidates p2p-meta) (:preferred-candidates p2p-meta) (:local-candidates p2p) (:default-p2p-candidates state)]))
                   (>= (long (or now-ms 0)) (long (or (:next-reconnect-ms p2p-meta) 0))))))))))))

(defn record-reoffer-attempt
  "Updates session `sid` in `state` after an autonomous re-offer attempt,
   incrementing :reconnect-attempts (and :reoffer-attempts), scheduling :next-reconnect-ms
   with exponential backoff, and latching :p2p-reoffer-exhausted after 3 attempts."
  ([state sess-or-sid] (record-reoffer-attempt state sess-or-sid (:epoch state 0)))
  ([state sess-or-sid now-ms]
   (let [sid (if (map? sess-or-sid) (or (:session-id sess-or-sid) (:session_id sess-or-sid)) sess-or-sid)
         sess (if (map? sess-or-sid) (merge (get-in state [:sessions sid]) sess-or-sid) (get-in state [:sessions sid]))
         attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
         new-attempts (inc attempts)
         exhausted? (>= new-attempts 3)
         updated-sess (-> sess
                          (assoc :session-id sid :reoffer-attempts new-attempts :p2p-reoffer-exhausted exhausted?)
                          (update :p2p-meta assoc :reconnect-attempts new-attempts :p2p-reoffer-exhausted exhausted?
                                  :next-reconnect-ms (+ (long (or now-ms 0)) (calculate-reconnect-backoff-ms attempts))))]
     (cond-> (assoc-in state [:sessions sid] updated-sess)
       exhausted? (update-in [:diagnostics :p2p-reoffer-exhausted] (fnil inc 0))))))

(defn reset-reoffer-attempts
  "Resets reoffer attempts and exhausted state for session `sid`, updating :last-peer-activity-ms."
  ([state sid] (reset-reoffer-attempts state sid (:epoch state 0)))
  ([state sid now-ms]
   (update-in state [:sessions sid]
              #(when %
                 (-> %
                     (assoc :reoffer-attempts 0 :p2p-reoffer-exhausted false :last-peer-activity-ms (long (or now-ms 0)))
                     (update :p2p-meta assoc :reconnect-attempts 0 :p2p-reoffer-exhausted false))))))

(defn check-peer-silence-alerts
  "Emits a counted :peer-silence-alert diagnostic event when an open session has > 60 min of inactivity."
  ([state] (check-peer-silence-alerts state (:epoch state 0)))
  ([state now-ms]
   (let [now (long (or now-ms 0))]
     (reduce-kv
      (fn [st sid sess]
        (if (and (contains? #{"open" :open} (or (:state sess) (:phase sess)))
                 (> (- now (long (or (:last-peer-activity-ms sess) now))) 3600000)
                 (not (true? (:peer-silence-alerted? sess))))
          (-> st
              (assoc-in [:sessions sid :peer-silence-alerted?] true)
              (update-in [:diagnostics :peer-silence-alert] (fnil inc 0)))
          st))
      state (:sessions state)))))

;; -----------------------------------------------------------------------------
;; Peer-RPC Correlation & Hub Delegators
;; -----------------------------------------------------------------------------

(defn detect-relay-broadcast-gap
  "Delegated to `bitecho.hub.messaging/detect-relay-broadcast-gap`."
  [state relay-info]
  (let [c (hub-common/fx-res
           (hub-msg/detect-relay-broadcast-gap
            state relay-info
            (fn [st evts] (hub-common/enqueue-actionable-events st evts (:now-ms relay-info)))))
        resp (hub-common/fx-reply c)]
    (assoc c
           :gap-detected? (boolean (get resp "gap_detected"))
           :missed-slots (long (or (get resp "missed_slots") 0)))))

(defn retransmit-unacked-outbox
  "Delegated to `bitecho.hub.session/retransmit-unacked-outbox`."
  ([state sid] (retransmit-unacked-outbox state sid 0 0 nil))
  ([state sid now-ms rto-ms] (retransmit-unacked-outbox state sid now-ms rto-ms nil))
  ([state sid now-ms rto-ms crypto-mode]
   (let [c (hub-common/fx-res
            (hub-session/retransmit-unacked-outbox state sid now-ms rto-ms crypto-mode))
         resp (hub-common/fx-reply c)]
     (cond-> (assoc c :count (long (or (get resp "count") 0)))
       (true? (get resp "paused")) (assoc :paused? true)))))

(defn- fx-ok [res]
  (let [c (hub-common/fx-res res)]
    (assoc c :ok? (boolean (get (hub-common/fx-reply c) "ok")))))

(defn commit-delivery-outcome
  "Delegated to `bitecho.hub.session/commit-delivery-outcome`."
  [state intent outcome]
  (fx-ok (hub-session/commit-delivery-outcome state intent outcome)))

(defn- fx-pending [res]
  (let [c (hub-common/fx-res res)]
    (assoc c :ok? (or (true? (:ok? c)) (true? (get (hub-common/fx-reply c) "pending"))))))

(defn prepare-send-compat
  "Compat delegator to `bitecho.hub.session/prepare-send`."
  [state cmd-map crypto-mode]
  (fx-pending (hub-session/prepare-send state cmd-map crypto-mode)))

(defn- fulfill-if-live
  [crypto-mode val opts]
  (if (and (some? crypto-mode) (not= :defer-crypto crypto-mode) (not (true? (:defer-crypto? opts))))
    (env2/fulfill-deferred-value crypto-mode val opts)
    val))

(defn- offer-prf-root
  [crypto-mode _opts]
  (when (and (some? crypto-mode) (not= :defer-crypto crypto-mode))
    (env2/derive-domain-key-for-offer crypto-mode)))

(defn prepare-broadcast-compat
  "Compat delegator to `bitecho.hub.messaging/prepare-broadcast`."
  ([state cmd-map crypto-mode] (prepare-broadcast-compat state cmd-map crypto-mode nil))
  ([state cmd-map crypto-mode opts]
   (fulfill-if-live crypto-mode
                    (fx-pending (hub-msg/prepare-broadcast state cmd-map (when (some? crypto-mode) :defer-crypto) opts))
                    opts)))

(defn commit-storage-put-compat
  "Compat delegator to `bitecho.hub.storage/commit-storage-put-outcome`."
  [state intent outcome]
  (fx-ok (hub-storage/commit-storage-put-outcome state intent outcome)))

(defn commit-artifact-put-compat
  "Compat delegator to `bitecho.hub.storage/commit-artifact-put-outcome`."
  [state intent outcome]
  (fx-ok (hub-storage/commit-artifact-put-outcome state intent outcome)))

(defn commit-pointer-replication-compat
  "Compat delegator to `bitecho.hub.storage/commit-pointer-replication-outcome`."
  [state res outcome]
  (hub-common/fx-res (hub-storage/commit-pointer-replication-outcome state res outcome)))

(defn- prep-with-ts
  [f state cmd-map crypto-mode default-subnet]
  (let [c (fulfill-if-live crypto-mode
                           (hub-common/fx-res
                            (f state (with-default-now-ms state cmd-map)
                               (when (some? crypto-mode) :defer-crypto) default-subnet))
                           nil)]
    (if (contains? c :ok?) c (assoc c :ok? (boolean (get (hub-common/fx-reply c) "ok"))))))

(defn prepare-storage-put
  "Delegates to `bitecho.hub.storage/prepare-storage-put` (injecting logical `:now-ms` when omitted)."
  [state cmd-map crypto-mode default-subnet]
  (prep-with-ts hub-storage/prepare-storage-put state cmd-map crypto-mode default-subnet))

(defn prepare-artifact-put
  "Delegates to `bitecho.hub.storage/prepare-artifact-put` (injecting logical `:now-ms` when omitted)."
  [state cmd-map crypto-mode default-subnet]
  (prep-with-ts hub-storage/prepare-artifact-put state cmd-map crypto-mode default-subnet))

(defn exec-artifact-revoke
  "Delegates to `bitecho.hub.storage/exec-artifact-revoke` (injecting logical `:now-ms` when omitted)."
  [state effective-map crypto-mode sub-id]
  (prep-with-ts hub-storage/exec-artifact-revoke state effective-map crypto-mode sub-id))

(defn prepare-vcs-write
  "Delegates to `bitecho.hub.ops/prepare-vcs-write`, using `(hub-common/state-default-now-ms state)` when `:now-ms` is omitted."
  [state req crypto-mode default-sub]
  (fulfill-if-live crypto-mode
                   (hub-ops/prepare-vcs-write
                    state
                    (if (contains? req :now-ms) req (assoc req :now-ms (hub-common/state-default-now-ms state)))
                    (when (some? crypto-mode) :defer-crypto)
                    default-sub)
                   nil))

(defn sweep-expired-peer-rpc-pending
  "Delegates to `bitecho.hub.ops/sweep-expired-peer-rpc-pending`."
  [state now-ms]
  (hub-ops/sweep-expired-peer-rpc-pending state now-ms))

;; -----------------------------------------------------------------------------
;; Canonical Command Dispatch
;; -----------------------------------------------------------------------------

(def ^:private signing-command-verbs
  "Set of protocol command verbs that require signing private key bytes (derived from `schema/cli-verb-catalog`).
   Invoking any of these with `nil` `privkey-bytes` fails closed with `keystore-locked`
   and a counted `:keystore-locked-write-rejected` `:diagnose` effect (Rule 5)."
  (into #{} (keep (fn [[v e]] (when (:signing? e) v)) schema/cli-verb-catalog)))

(defn handle-command
  "BIP-081 W3 (CC-7.1 / CC-7.2): Dispatches a parsed JSON command map strictly via
   `kernel/dispatch-light-command-deferred` (zero private key bytes in `hub/*` or `kernel`,
   zero `:kernel` read/write in light state). Driver root owns `[:durable :light]` cleanly."
  ([state cmd-map]
   (handle-command state cmd-map :defer-crypto nil))
  ([state cmd-map crypto-mode]
   (if (map? crypto-mode)
     (handle-command state cmd-map :defer-crypto crypto-mode)
     (handle-command state cmd-map crypto-mode nil)))
  ([state cmd-map crypto-mode opts]
   (let [root-in? (kernel/kernel-root? state)
         orig-root (when root-in? state)
         state (dissoc (if root-in? (kernel/light-state state) state) :kernel)
         wrap-out (fn [r]
                    (let [clean-st (dissoc (:state r) :kernel)]
                      (if root-in?
                        (assoc r :state (kernel/with-light-state orig-root clean-st))
                        (assoc r :state clean-st))))
         nested-args (cmd-get cmd-map "args" :args)
         raw-effective (if (map? nested-args) (merge nested-args (dissoc cmd-map "args" :args)) cmd-map)
         raw-cmd (cmd-get raw-effective "cmd" :cmd)]
     (wrap-out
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
                            {:fx/type :fx/diagnose :reason :legacy-verb-used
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
                                              (hub-common/effective-signaling-burn-floor state))))
              eff-now (long (or (hub-common/parse-long-safe (cmd-get effective-map "now_ms" :now-ms) nil)
                                (:now-ms opts)
                                (:now-ms state)
                                (hub-common/state-default-now-ms state)))]
          (if (and burn-bearing? min-balance (< (- spendable required-burn) (long min-balance)))
            (let [ev {"event" "budget-floor-reached" "spendable" spendable
                      "required_burn" required-burn "min_balance" (long min-balance)}]
              (hub-common/fx-res
               (hub-common/enqueue-actionable-events (hub-common/bump-diag state :below-min-balance-rejected) [ev] eff-now)
               {:reply (assoc (dissoc ev "event") "ok" false "error" "below-min-balance")
                :stdout [ev]}))
            (let [locked? (and (or (nil? crypto-mode) (true? (:keystore-locked? opts)))
                               (not (true? (:defer-crypto? opts))))
                  res (if (and locked? (contains? signing-command-verbs cmd-name))
                        (hub-common/fx-res (hub-econ/keystore-locked-result state cmd-name))
                        (let [[k0 gcid eff-scope eff-gen] (kernel/resolve-kernel-root
                                                           (or orig-root (:kernel opts))
                                                           (:genesis-anchor-cid state)
                                                           (:scope opts)
                                                           (:generation opts))
                              k0-mounted (kernel/with-light-state k0 state)
                              mldsa-ks #{"mldsa65-signer" "mldsa65-privkey" "mldsa65-privkey-bytes"
                                         "mldsa65-sk" "mldsa65-sig-priv" "signer-sk"
                                         "pqc-signer" "principal-signer" "env2-signer" "has-mldsa65-signer?"}
                              has-mldsa? (boolean (and (map? opts) (some (fn [[k v]] (and v (mldsa-ks (name k)))) opts)))
                              clean-opts (cond-> (if (map? opts)
                                                   (into {} (remove (fn [[k _]]
                                                                      (let [kn (str/lower-case (name k))]
                                                                        (or (schema/forbidden-secret-key-names kn)
                                                                            (#{"key-provider" "env2-signer" "pqc-signer"} kn)))))
                                                         opts)
                                                   {})
                                           has-mldsa? (assoc :has-mldsa65-signer? true))
                              cmd-opts (cond-> (assoc clean-opts :now-ms eff-now :defer-crypto? true)
                                         locked? (assoc :keystore-locked? true)
                                         (= "offer" (get effective-map "cmd")) (assoc :offer-prf-root (offer-prf-root crypto-mode opts)))
                              [k1 kfx] (kernel/dispatch-light-command-deferred
                                        k0-mounted effective-map
                                        (cond-> (assoc cmd-opts :genesis-cid gcid :scope eff-scope :generation eff-gen)
                                          (schema/non-blank-str? sub-id-str) (assoc :subnet-id sub-id-str)))
                              new-light (dissoc (kernel/light-state k1) :kernel)
                              reply (some #(when (and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) (:payload %)) kfx)
                              crypto-fx (filter #(= :fx/crypto (:fx/type %)) kfx)]
                          (if (some? reply)
                            (assoc
                             (hub-common/project-canonical-fx-extras
                              (hub-common/fx-res
                               new-light
                               {:reply (:response reply)
                                :envelopes (vec (or (:net-envelopes reply) []))
                                :stdout (vec (or (:stdout-events reply) []))
                                :extra (into (vec (or (:effects reply) [])) crypto-fx)})
                              kfx)
                             :kernel k1)
                            (let [diags (filterv #(= :fx/diagnose (:fx/type %)) kfx)
                                  c (name (or (:code (first diags)) :kernel-rejected))]
                              (assoc (plain-res state {"ok" false "error" c "code" c} diags) :kernel k1)))))
                  res-envs (hub-common/fx-envelopes res)
                  res' (cond-> (if (seq res-envs)
                                 (let [tagged (mapv (fn [e]
                                                      (if (and (map? e)
                                                               (not= 2 (:v e))
                                                               (not (:v2-failed? e))
                                                               (or (nil? (:subnet-id e)) (= (:subnet-id e) "global")))
                                                        (assoc e :subnet-id (or sub-id-str (:subnet-id e) "global"))
                                                        e))
                                                    res-envs)
                                       v2-missing-pqc? (and (true? (:envelope-v2-emit? opts))
                                                            (not= :defer-crypto crypto-mode)
                                                            (not (true? (:defer-crypto? opts)))
                                                            (nil? (or (:mldsa65-signer opts) (:env2-signer opts) (:pqc-signer opts))))
                                       upgraded (maybe-upgrade-command-envelopes
                                                 (:state res) tagged
                                                 (if v2-missing-pqc? nil :defer-crypto)
                                                 opts)]
                                   (hub-common/update-fx-res res (:state upgraded) {:envelopes (hub-common/fx-envelopes upgraded)}))
                                 res)
                         legacy-diag (update :effects (fnil conj []) legacy-diag))
                  res'' (let [r0 (fulfill-if-live crypto-mode res' opts)
                              r (if (and (= "transfer" (get effective-map "cmd"))
                                         (true? (hub-common/fx-reply r0 "ok"))
                                         (not= (:effects res') (:effects r0)))
                                  (hub-econ/patch-signed-transfer-hash r0)
                                  r0)]
                          (if (and (not (identical? (:state res') (:state r)))
                                   (some? (hub-common/resolve-read-index-ops (:state r))))
                            (update r :state hub-common/hydrate-read-index-into-state)
                            r))
                  out-evts (hub-common/fx-stdout-events res'')]
              (if (seq out-evts)
                (update res'' :state hub-common/enqueue-actionable-events out-evts eff-now)
                res'')))))))))

;; -----------------------------------------------------------------------------
;; Wire Ingress, JSONL, Federation & Anchor Wrappers
;; -----------------------------------------------------------------------------

(defn handle-wire-p2p-hub-relay-guarded
  "Delegated to `bitecho.hub.messaging/handle-wire-p2p-hub-relay-guarded`."
  ([state msg crypto-mode] (handle-wire-p2p-hub-relay-guarded state msg crypto-mode nil))
  ([state msg crypto-mode opts]
   (hub-common/fx-res
    (hub-msg/handle-wire-p2p-hub-relay-guarded state msg crypto-mode (assoc (or opts {}) :dispatch-wire-payload-fn handle-wire-payload)))))

(defn handle-wire-p2p-link-bind
  "Delegated to `bitecho.hub.messaging/handle-wire-p2p-link-bind`."
  ([state msg] (handle-wire-p2p-link-bind state msg nil nil))
  ([state msg crypto-mode] (handle-wire-p2p-link-bind state msg crypto-mode nil))
  ([state msg crypto-mode opts]
   (hub-common/fx-res
    (hub-msg/handle-wire-p2p-link-bind state msg crypto-mode (assoc (or opts {}) :retransmit-fn retransmit-unacked-outbox)))))

(defn commit-keybox-bundle-fetch-outcome
  "Delegated to `bitecho.hub.messaging/commit-keybox-bundle-fetch-outcome`."
  [state eff outcome]
  (let [c (hub-common/fx-res
           (hub-msg/commit-keybox-bundle-fetch-outcome
            state eff outcome
            {:enqueue-events-fn
             (fn [st evts] (hub-common/enqueue-actionable-events st evts (or (:now-ms outcome) (:now-ms eff))))}))
        resp (hub-common/fx-reply c)]
    (cond-> (assoc c
                   :ok? (boolean (get resp "ok"))
                   :delivered-count (long (or (get resp "delivered_count") 0)))
      (contains? resp "error") (assoc :error (get resp "error"))
      (contains? resp "diagnose") (assoc :diagnose (get resp "diagnose")))))

(defn handle-wire-payload
  "Delegated to `bitecho.hub.wire-ingress/handle-wire-payload`."
  ([state raw-payload-or-event crypto-mode]
   (handle-wire-payload state raw-payload-or-event crypto-mode nil))
  ([state raw-payload-or-event crypto-mode transport-opts]
   (let [prf (offer-prf-root crypto-mode transport-opts)
         eff-opts (cond-> (or transport-opts {}) prf (assoc :offer-prf-root prf))
         res (hub-common/fx-res
              (hub-wire/handle-wire-payload state raw-payload-or-event
                                            (when (some? crypto-mode) :defer-crypto)
                                            eff-opts))]
     (fulfill-if-live crypto-mode res transport-opts))))

(defn process-jsonl-line
  "Delegated to `bitecho.hub.wire-ingress/process-jsonl-line`."
  [state line-str crypto-mode]
  (hub-common/fx-res
   (hub-wire/process-jsonl-line state line-str crypto-mode {:handle-command-fn handle-command})))

(defn route-multiplexed-envelope
  "Delegates to `hub-fed/route-multiplexed-envelope` with non-circular wire callback."
  ([mux envelope crypto-mode] (route-multiplexed-envelope mux envelope crypto-mode nil))
  ([mux envelope crypto-mode opts]
   (let [c (hub-common/fx-res
            (hub-fed/route-multiplexed-envelope mux envelope crypto-mode (merge {:handle-wire-payload handle-wire-payload} opts)))]
     (-> c (assoc :mux (:state c)) (dissoc :state)))))

(defn dispatch-multiplexed-command
  "Delegates to `hub-fed/dispatch-multiplexed-command` with non-circular command callback."
  ([mux subnet-id cmd-map crypto-mode] (dispatch-multiplexed-command mux subnet-id cmd-map crypto-mode nil))
  ([mux subnet-id cmd-map crypto-mode opts]
   (let [c (hub-common/fx-res
            (hub-fed/dispatch-multiplexed-command mux subnet-id cmd-map crypto-mode (merge {:handle-command handle-command} opts)))]
     (-> c (assoc :mux (:state c)) (dissoc :state)))))

(defn init-anchor-state
  "Delegates to `hub-fed/init-anchor-state`."
  ([] (init-anchor-state {} {}))
  ([identity-pub-map] (init-anchor-state identity-pub-map {}))
  ([identity-pub-map opts]
   (hub-fed/init-anchor-state identity-pub-map
                              (assoc (or opts {}) :init-light-state-fn hub-pers/init-light-state))))
