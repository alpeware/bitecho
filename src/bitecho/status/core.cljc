(ns bitecho.status.core
  "Single Canonical Sans-IO `ctl/status` & `/statusz` Renderer (BIP-022 Stage B, Row 4;
   Rules 2, 4, 5).
   Shared identically by Browser, Node.js Light, JVM Light, and Full Node shells.
   Uses `safe-map-get` throughout to prevent CLJS `sorted-map` `CompareError` on
   string-keyed maps (such as `:petnames`)."
  (:require [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.economy.account :as account]
            [bitecho.schema :as schema]
            [bitecho.sync.core :as sync-core]
            [clojure.string :as str]))

(def status-schema-version
  "Canonical BIP-022 Stage B status wire schema version."
  "bitecho.status/v1")

(def ^:private default-unacked-age-threshold-ms 30000)
(def ^:private default-delivery-ring-max-entries 200)

(defn- kw-or-str->name
  [v default-str]
  (cond
    (keyword? v) (name v)
    (symbol? v) (name v)
    (schema/non-blank-str? v) v
    :else default-str))

(defn- kw-or-str->snake
  [k]
  (-> (cond
        (keyword? k) (name k)
        (symbol? k) (name k)
        :else (str k))
      (str/replace "-" "_")))

(defn- map->snake-str-map
  [m]
  (if (map? m)
    (reduce-kv (fn [acc k v]
                 (assoc acc (kw-or-str->snake k) v))
               {}
               m)
    {}))

(defn- pubkey->petname
  [state pubkey]
  (when (and (string? pubkey) (map? (schema/safe-map-get state :petnames)))
    (some (fn [[pname pk]]
            (when (= pk pubkey) (str pname)))
          (schema/safe-map-get state :petnames))))

(defn- compute-unacked-aged-count
  [state now-ms]
  (let [now (schema/long0 now-ms)
        thresh (long (or (schema/safe-map-get state :unacked-age-threshold-ms) default-unacked-age-threshold-ms))
        sessions (schema/safe-map-get state :sessions)]
    (if (and (pos? now) (map? sessions))
      (reduce (fn [acc [_ s]]
                (let [outbox (schema/safe-map-get s :outbox)]
                  (if (map? outbox)
                    (+ acc
                       (count (filter (fn [[_ entry]]
                                        (let [ts (long (or (schema/safe-map-get entry :sent-at-ms)
                                                           (schema/safe-map-get entry :timestamp-ms)
                                                           0))]
                                          (and (pos? ts) (>= (- now ts) thresh))))
                                      outbox)))
                    acc)))
              0
              sessions)
      0)))

(defn- normalize-security-flags
  [state runtime-ctx]
  (let [provided (schema/safe-map-get runtime-ctx :security-flags)
        ptr-ov (schema/safe-map-get state :config-pointer-env2-override)
        explicit-keys (set (or (schema/safe-map-get state :envelope-v2-explicit-cli-keys) #{}))
        cli-env2 (into {} (keep #(let [v (schema/safe-map-get state %)] (when (some? v) [% (boolean v)])))
                       [:envelope-v2-read? :envelope-v2-pin-enforce?])
        eff-env2 (flags/resolve-effective-envelope-v2-policy
                  cli-env2
                  (cond-> {:explicit-cli-keys explicit-keys}
                    (map? ptr-ov) (assoc :config-pointer-override ptr-ov)))
        eff-read? (boolean (if (some? (:envelope-v2-read? eff-env2)) (:envelope-v2-read? eff-env2) true))
        eff-pin-enf? (boolean (if (some? (:envelope-v2-pin-enforce? eff-env2)) (:envelope-v2-pin-enforce? eff-env2) true))
        base-echo (if (map? provided)
                    (let [b (if (contains? provided :keystore-security-tier)
                              provided
                              (flags/build-security-flags-echo provided))]
                      (if (map? ptr-ov)
                        (assoc b :envelope-v2-read? eff-read? :envelope-v2-emit? true :envelope-v2-pin-enforce? eff-pin-enf?)
                        b))
                    (flags/build-security-flags-echo
                     (into {:subnet-id (or (schema/safe-map-get state :subnet-id) "global")
                            :keystore-security-tier (or (schema/safe-map-get state :keystore-security-tier) :ephemeral-memory)
                            :envelope-v2-read? eff-read?
                            :envelope-v2-emit? true
                            :envelope-v2-pin-enforce? eff-pin-enf?
                            :cell-shadow-mode (or (schema/safe-map-get runtime-ctx :cell-shadow-mode)
                                                  (account/resolve-cell-mode state))}
                           (concat
                            (map (fn [k] [k (schema/safe-map-get state k)])
                                 [:trusted-dac-anchors :trusted-dac-anchors-provenance
                                  :trusted-deploy-authorities :pin-version :auto-update-pointer
                                  :principal-id :sig-alg])
                            (map (fn [k] [k (boolean (schema/safe-map-get state k false))])
                                 [:subnet-id-overridden? :require-pqc-identity? :require-pqc?
                                  :require-pqc-validator-qc? :validator-pqc-qc-ready?
                                  :enable-peer-devops-admin?])))))
        wire (flags/security-flags->wire base-echo)]
    (assoc wire
           "subnet_override" (boolean (get wire "subnet_id_overridden"))
           "keystore_tier" (get wire "keystore_security_tier"))))

(defn- normalize-lock-status
  [lock-state]
  (let [ls (when (map? lock-state) lock-state)
        role (kw-or-str->name (or (schema/safe-map-get ls :role) (schema/safe-map-get ls "role")) "unlocked")
        lock-id (or (schema/safe-map-get ls :lock-id) (schema/safe-map-get ls "lock_id"))
        holder-pid (or (schema/safe-map-get ls :holder-pid) (schema/safe-map-get ls "holder_pid"))
        gen (max 0 (long (or (schema/safe-map-get ls :generation) (schema/safe-map-get ls "generation") 0)))
        reclaimed? (boolean (or (schema/safe-map-get ls :reclaimed-stale-lock?)
                                (schema/safe-map-get ls "reclaimed_stale_lock")
                                false))]
    {"role" role
     "lock_id" lock-id
     "holder_pid" holder-pid
     "generation" gen
     "reclaimed_stale_lock" reclaimed?}))

(defn- normalize-sync-status
  [state sync-state]
  (let [ss (when (map? sync-state) sync-state)
        st-net-gen (long (or (schema/safe-map-get state :network-generation) 1))
        ss-net-gen (long (or (schema/safe-map-get ss :network-generation) 1))
        eff-ss (when (and ss (not (> st-net-gen ss-net-gen))) ss)
        tracker (schema/safe-map-get state :auto-sync-stall-tracker)
        st-diags (schema/safe-map-get state :diagnostics)
        ss-diags (schema/safe-map-get ss :diagnostics)
        enabled? (if (and ss (contains? ss :enabled?)) (boolean (schema/safe-map-get ss :enabled?)) true)
        interval-ms (max sync-core/min-sync-interval-ms
                         (long (or (when ss (sync-core/effective-interval-ms ss))
                                   sync-core/default-sync-interval-ms)))
        in-flight? (boolean (schema/safe-map-get ss :in-flight? false))
        sync-gen (max 0 (long (or (schema/safe-map-get ss :generation) 0)))
        fin-ep (max 0 (long (or (schema/safe-map-get eff-ss :last-finalized-epoch)
                                (schema/safe-map-get tracker :last-finalized-epoch)
                                (schema/safe-map-get (schema/safe-map-get state :account) :finalized-epoch)
                                (schema/safe-map-get state :epoch)
                                0)))
        stalled? (if (and eff-ss (contains? eff-ss :stalled?))
                   (boolean (schema/safe-map-get eff-ss :stalled?))
                   (boolean (schema/safe-map-get tracker :stalled? false)))
        stall-dur (max 0 (long (or (when (and eff-ss (contains? eff-ss :stall-duration-ms))
                                     (schema/safe-map-get eff-ss :stall-duration-ms))
                                   (schema/safe-map-get tracker :stall-duration-ms)
                                   0)))
        stall-thresh (max 1 (long (or (schema/safe-map-get ss :stall-threshold-ms)
                                      sync-core/default-stall-threshold-ms)))
        stalled-cnt (max 0 (long (max (long (or (schema/safe-map-get ss-diags :auto-sync-stalled)
                                                (schema/safe-map-get ss-diags :finalized-epoch-stalled)
                                                0))
                                      (long (or (schema/safe-map-get st-diags :auto-sync-stalled)
                                                (schema/safe-map-get st-diags :finalized-epoch-stalled)
                                                0)))))
        last-err (or (schema/safe-map-get eff-ss :last-error)
                     (schema/safe-map-get state :auto-sync-last-error)
                     (schema/safe-map-get st-diags :auto-sync-last-error))
        last-adv (or (schema/safe-map-get eff-ss :last-advanced-ms)
                     (schema/safe-map-get tracker :last-advanced-ms))
        sleep-wake-gap? (boolean (or (schema/safe-map-get eff-ss :sleep-wake-gap-detected?)
                                     (schema/safe-map-get tracker :sleep-wake-gap-detected?)
                                     false))
        last-gap-ms (or (schema/safe-map-get eff-ss :last-sleep-wake-gap-ms)
                        (schema/safe-map-get tracker :last-sleep-wake-gap-ms))]
    {"enabled" enabled?
     "interval_ms" interval-ms
     "in_flight" in-flight?
     "generation" sync-gen
     "finalized_epoch" fin-ep
     "stalled" stalled?
     "stall_duration_ms" stall-dur
     "stall_threshold_ms" stall-thresh
     "stalled_count" stalled-cnt
     "last_error" last-err
     "last_advanced_ms" last-adv
     "sleep_wake_gap_detected" sleep-wake-gap?
     "last_sleep_wake_gap_ms" last-gap-ms}))

(defn- normalize-diagnostics
  [state runtime-ctx phase-str eff-gen last-err]
  (let [st-diags (or (schema/safe-map-get state :diagnostics) {})
        conn (schema/safe-map-get runtime-ctx :conn)
        conn-diags (or (schema/safe-map-get conn :diagnostics)
                       (schema/safe-map-get state :conn-diagnostics)
                       {})
        sync-diags (or (schema/safe-map-get (schema/safe-map-get runtime-ctx :sync-state) :diagnostics) {})
        lock-diags (or (schema/safe-map-get (schema/safe-map-get runtime-ctx :lock-state) :diagnostics) {})
        mesh-summary (schema/safe-map-get runtime-ctx :mesh-summary)
        extra-merged (merge (map->snake-str-map st-diags)
                            (map->snake-str-map conn-diags)
                            (map->snake-str-map sync-diags)
                            (map->snake-str-map lock-diags))
        dropped (+ (long (or (schema/safe-map-get mesh-summary :dropped)
                             (schema/safe-map-get conn-diags :dropped)
                             0))
                   (long (or (schema/safe-map-get st-diags :dropped) 0)))
        ignored-stale (+ (long (or (schema/safe-map-get mesh-summary :ignored-stale)
                                   (schema/safe-map-get conn-diags :ignored-stale)
                                   0))
                         (long (or (schema/safe-map-get sync-diags :ignored-stale) 0))
                         (long (or (schema/safe-map-get lock-diags :ignored-stale) 0))
                         (long (or (schema/safe-map-get st-diags :ignored-stale) 0)))
        auto-sync-stalled (max (long (or (schema/safe-map-get sync-diags :auto-sync-stalled) 0))
                               (long (or (schema/safe-map-get st-diags :auto-sync-stalled) 0))
                               (long (or (schema/safe-map-get st-diags :finalized-epoch-stalled) 0)))
        fin-ep-stalled (max (long (or (schema/safe-map-get sync-diags :finalized-epoch-stalled) 0))
                            (long (or (schema/safe-map-get st-diags :finalized-epoch-stalled) 0))
                            (long (or (schema/safe-map-get conn-diags :finalized-epoch-stalled) 0))
                            auto-sync-stalled)
        auto-sync-failed (max (long (or (schema/safe-map-get sync-diags :auto-sync-failed) 0))
                              (long (or (schema/safe-map-get conn-diags :auto-sync-failed) 0))
                              (long (or (schema/safe-map-get st-diags :auto-sync-failed) 0)))
        dup-rejected (max (long (or (schema/safe-map-get lock-diags :duplicate-serve-instance-rejected) 0))
                          (long (or (schema/safe-map-get st-diags :duplicate-serve-instance-rejected) 0)))
        stale-reclaimed (max (long (or (schema/safe-map-get lock-diags :stale-serve-lock-reclaimed) 0))
                             (long (or (schema/safe-map-get st-diags :stale-serve-lock-reclaimed) 0)))
        tab-handoff (max (long (or (schema/safe-map-get lock-diags :browser-tab-leader-handoff) 0))
                         (long (or (schema/safe-map-get st-diags :browser-tab-leader-handoff) 0)))]
    (merge extra-merged
           {"phase" phase-str
            "generation" (max 0 (long eff-gen))
            "last_error" last-err
            "dropped" (max 0 dropped)
            "ignored_stale" (max 0 ignored-stale)
            "auto_sync_stalled" (max 0 auto-sync-stalled)
            "finalized_epoch_stalled" (max 0 fin-ep-stalled)
            "auto_sync_failed" (max 0 auto-sync-failed)
            "duplicate_serve_instance_rejected" (max 0 dup-rejected)
            "stale_serve_lock_reclaimed" (max 0 stale-reclaimed)
            "browser_tab_leader_handoff" (max 0 tab-handoff)})))

(declare build-storage-telemetry build-latency-telemetry build-os-telemetry normalize-defense-summary-wire)

(declare normalize-off-heap-attribution-wire)

(defn monotonic-delta-ms
  "Pure helper (BIP-033 Item 9 / Gate 4). Converts a monotonic nanosecond delta `(t1-ns - t0-ns)`
   into whole milliseconds, clamping negative deltas to `0` so clock adjustments never produce
   spurious latency spikes."
  [t0-ns t1-ns]
  (if (and (number? t0-ns) (number? t1-ns))
    (max 0 (quot (long (- t1-ns t0-ns)) 1000000))
    0))

(defn ctl-latency-excluded-cmd?
  "Pure helper (BIP-033 Item 9 / Gate 4). Returns true for intentionally blocking long-poll
   `ctl` verbs (`wait`, `wait-event`) that must be excluded from `ctl_latency_ms` / `ctl_latency_high`."
  [cmd]
  (let [s (cond
            (keyword? cmd) (name cmd)
            (string? cmd) cmd
            :else "")]
    (contains? #{"wait" "wait-event"} s)))

(defn compute-transport-healthy?
  "Pure helper (BIP-033 Item 7 / Gate 3). Evaluates live transport liveness decoupled from
   historical `:last-error` (which stays visible in `diagnostics.last_error` for Rule 5 auditability)."
  [{:keys [connected? degraded? sync-stalled? open-count relay-fallback? phase]}]
  (boolean (and connected?
                (not degraded?)
                (not sync-stalled?)
                (or (pos? (schema/long0 open-count))
                    relay-fallback?
                    (= :open phase)
                    (= :connected phase)))))

(defn count-open-sessions
  "Pure helper (BIP-033 Item 8). Counts encrypted sessions whose `:state` is open/active/established."
  [sessions-map]
  (if (map? sessions-map)
    (count (filter (fn [[_ s]]
                     (let [st-val (schema/safe-map-get s :state)
                           st-name (kw-or-str->name st-val "")]
                       (contains? #{"open" "established" "active"} st-name)))
                   sessions-map))
    0))

(defn record-auto-update-check
  "Pure helper (BIP-033 Item 5 / M2). Updates `:last-check-ms` monotonically and sets or clears
   `:last-error` on an auto-updater telemetry map after each poll tick or fetch attempt."
  [au-map now-ms error-str]
  (let [base (if (map? au-map) au-map {})
        prev-ms (long (or (schema/safe-map-get base :last-check-ms) 0))
        cur-ms (if (number? now-ms) (long now-ms) prev-ms)
        err-val (when (and (some? error-str) (not (str/blank? (str error-str))))
                  (str error-str))]
    (assoc base
           :last-check-ms (max prev-ms cur-ms)
           :last-error err-val)))

(defn normalize-auto-update-wire
  "Pure helper (BIP-033 Item 5). Builds the explicit `auto_update` visibility block for `ctl status`."
  [st rctx]
  (let [au (or (schema/safe-map-get rctx :auto-update)
               (schema/safe-map-get st :auto-update)
               {})
        pointer (or (schema/safe-map-get au :pointer)
                    (schema/safe-map-get au "pointer")
                    (schema/safe-map-get st :auto-update-pointer))
        enabled? (boolean (if (contains? au :enabled?)
                            (schema/safe-map-get au :enabled?)
                            (if (contains? au "enabled")
                              (schema/safe-map-get au "enabled")
                              (boolean (schema/non-blank-str? pointer)))))
        auth-count (max 0 (long (or (schema/safe-map-get au :trusted-authorities-count)
                                    (schema/safe-map-get au "trusted_authorities_count")
                                    (count (or (schema/safe-map-get au :trusted-authorities)
                                               (schema/safe-map-get st :trusted-deploy-authorities)
                                               [])))))
        last-check (or (schema/safe-map-get au :last-check-ms)
                       (schema/safe-map-get au "last_check_ms"))
        last-err (or (schema/safe-map-get au :last-error)
                     (schema/safe-map-get au "last_error"))
        disabled-reason (when-not enabled?
                          (or (schema/safe-map-get au :disabled-reason)
                              (schema/safe-map-get au "disabled_reason")
                              "opt-in-flags-not-set"))]
    {"enabled" enabled?
     "pointer" pointer
     "trusted_authorities_count" auth-count
     "last_check_ms" (when (number? last-check) (long last-check))
     "last_error" last-err
     "disabled_reason" disabled-reason}))

(defn- extract-open-peer-ids
  "Pure helper extracting live peer ID strings from a peer map (`p2p-peers` / `ingress-peers`),
   using `safe-map-get` to remain safe on CLJS string-keyed `sorted-map`s."
  [peers-map]
  (if (map? peers-map)
    (vec (keep (fn [[k v]]
                 (let [pid (kw-or-str->name k nil)
                       v-phase (when (map? v) (schema/safe-map-get v :phase))
                       open-flag (if (map? v) (schema/safe-map-get v :open? ::missing) ::missing)
                       v-open? (if (not= ::missing open-flag)
                                 (boolean open-flag)
                                 (or (nil? v-phase)
                                     (contains? #{:open :connected "open" "connected"} v-phase)))]
                   (when (and (string? pid) (not (str/blank? pid)) v-open?)
                     pid)))
               peers-map))
    []))

(defn derive-node-mesh-summary
  "Pure projection deriving canonical `:mesh-summary` for Node.js (and non-browser) light-nodes
   from single-authority `conn` state plus live `p2p-peers` / `ingress-peers` maps.
   Counts both connected validator / HTTP-relay legs and open direct P2P / ingress peers
   (deduplicated) so `mesh_open_peers` and `peers` match the canonical browser status schema,
   while preserving historical `:last-error` for Rule 5 diagnostics."
  [{:keys [conn p2p-peers ingress-peers]}]
  (let [c (when (map? conn) conn)
        raw-phase (schema/safe-map-get c :phase)
        conn-open? (boolean (or (true? (schema/safe-map-get c :ok?))
                                (= :open raw-phase)
                                (= :connected raw-phase)
                                (= "open" raw-phase)
                                (= "connected" raw-phase)))
        vid-raw (schema/safe-map-get c :validator-id)
        tr-raw (schema/safe-map-get c :transport)
        vid-str (or (kw-or-str->name vid-raw nil)
                    (kw-or-str->name tr-raw nil))
        relay-conn? (boolean (and conn-open?
                                  (or (= :http-relay vid-raw)
                                      (= :http-relay tr-raw)
                                      (= "http-relay" vid-str))))
        conn-peer (when conn-open?
                    (if (schema/non-blank-str? vid-str)
                      vid-str
                      "validator"))
        p2p-ids (extract-open-peer-ids p2p-peers)
        ingress-ids (extract-open-peer-ids ingress-peers)
        open-peers (vec (distinct (concat (when conn-peer [conn-peer])
                                          p2p-ids
                                          ingress-ids)))
        dialing-peers (if (and (not conn-open?)
                               (contains? #{:dialing "dialing"} raw-phase)
                               (string? vid-str)
                               (not (str/blank? vid-str)))
                        [vid-str]
                        [])
        closed-peers (if (and (not conn-open?)
                              (contains? #{:down :failed :closed "down" "failed" "closed"} raw-phase)
                              (string? vid-str)
                              (not (str/blank? vid-str)))
                       [vid-str]
                       [])
        diag (schema/safe-map-get c :diagnostics)
        last-err (or (schema/safe-map-get c :last-error)
                     (schema/safe-map-get diag :last-error)
                     (schema/safe-map-get diag :last_error))
        eff-phase (or raw-phase (if (seq open-peers) :open :down))]
    {:phase eff-phase
     :generation (max 0 (long (or (schema/safe-map-get c :generation) 0)))
     :last-error last-err
     :dropped (max 0 (long (or (schema/safe-map-get c :dropped) 0)))
     :ignored-stale (max 0 (long (or (schema/safe-map-get c :ignored-stale) 0)))
     :open-peers open-peers
     :dialing-peers dialing-peers
     :closed-peers closed-peers
     :relay-fallback-active? relay-conn?
     :degraded? (contains? #{:degraded "degraded"} raw-phase)}))

(defn render-status
  "Single canonical Sans-IO status renderer shared by Browser, Node.js Light,
   and JVM Light nodes (plus canonical observability projection for Full Node).
   Reads runtime liveness exclusively from `runtime-ctx` (Rule 4) and never mutates
   or requires persisted `:connected?` / `:connection-error`.
   Returns canonical string-keyed wire map conforming to `bitecho.status/v1`."
  [state runtime-ctx]
  (let [st (or state {})
        rctx (or runtime-ctx {})
        runtime-str (kw-or-str->name (schema/safe-map-get rctx :runtime) "nodejs")
        now-ms (long (or (schema/safe-map-get rctx :now-ms) (schema/safe-map-get st :now-ms) 0))
        conn (schema/safe-map-get rctx :conn)
        mesh-summary (or (schema/safe-map-get rctx :mesh-summary)
                         (when (and conn (not= "browser" runtime-str))
                           (derive-node-mesh-summary {:conn conn
                                                      :p2p-peers (schema/safe-map-get rctx :p2p-peers)
                                                      :ingress-peers (schema/safe-map-get rctx :ingress-peers)})))
        lock-state (schema/safe-map-get rctx :lock-state)
        sync-state (schema/safe-map-get rctx :sync-state)
        lock-wire (normalize-lock-status lock-state)
        sync-wire (normalize-sync-status st sync-state)
        is-secondary? (= "secondary" (get lock-wire "role"))
        has-live-ctx? (boolean (or conn mesh-summary))
        mesh-open-peers (vec (or (schema/safe-map-get mesh-summary :open-peers) []))
        p2p-rctx-peers (vec (keep (fn [p]
                                    (cond
                                      (string? p) p
                                      (map? p) (or (schema/safe-map-get p :peer) (schema/safe-map-get p "peer"))
                                      :else nil))
                                  (or (schema/safe-map-get rctx :p2p-open-peers) [])))
        user-disconnected? (true? (or (schema/safe-map-get rctx :user-disconnected?)
                                      (schema/safe-map-get mesh-summary :user-disconnected?)))
        p2p-sess-peers (if user-disconnected?
                         []
                         (vec (keep (fn [[_ s]]
                                      (when (true? (schema/safe-map-get (schema/safe-map-get s :p2p) :connected?))
                                        (schema/safe-map-get s :peer)))
                                    (or (schema/safe-map-get st :sessions) {}))))
        open-peers (if user-disconnected?
                     []
                     (vec (distinct (concat mesh-open-peers p2p-rctx-peers p2p-sess-peers))))
        dialing-peers (if user-disconnected?
                        []
                        (vec (or (schema/safe-map-get mesh-summary :dialing-peers) [])))
        closed-peers (vec (or (schema/safe-map-get mesh-summary :closed-peers) []))
        open-count (if user-disconnected?
                     0
                     (if (or (some? mesh-summary) (seq open-peers))
                       (count open-peers)
                       (long (or (schema/safe-map-get rctx :mesh-open-peers)
                                 (schema/safe-map-get st :mesh-open-peers)
                                 0))))
        relay-fallback? (if user-disconnected?
                          false
                          (if (some? mesh-summary)
                            (boolean (schema/safe-map-get mesh-summary :relay-fallback-active? false))
                            (boolean (or (schema/safe-map-get rctx :relay-fallback-active?)
                                         (schema/safe-map-get st :relay-fallback-active?)
                                         false))))
        sessions-map (or (schema/safe-map-get st :sessions) {})
        session-open-count (if user-disconnected? 0 (count-open-sessions sessions-map))
        degraded? (and (not user-disconnected?)
                       (boolean (or (schema/safe-map-get mesh-summary :degraded?)
                                    (= :degraded (schema/safe-map-get conn :phase))
                                    false)))
        raw-phase-base (cond
                         user-disconnected? :closed
                         is-secondary? :standby
                         (some? (schema/safe-map-get mesh-summary :phase)) (schema/safe-map-get mesh-summary :phase)
                         (some? (schema/safe-map-get conn :phase)) (schema/safe-map-get conn :phase)
                         (and has-live-ctx? (pos? open-count)) :open
                         :else :idle)
        raw-phase (if (and (not user-disconnected?)
                           (not is-secondary?)
                           has-live-ctx?
                           (= :idle raw-phase-base)
                           (or (pos? open-count) relay-fallback? (pos? session-open-count)))
                    :open
                    raw-phase-base)
        phase-str (kw-or-str->name raw-phase "idle")
        eff-gen (max 0 (long (or (schema/safe-map-get mesh-summary :generation)
                                 (schema/safe-map-get conn :generation)
                                 (get lock-wire "generation")
                                 0)))
        diag-last-err (if has-live-ctx?
                        (or (schema/safe-map-get mesh-summary :last-error)
                            (schema/safe-map-get (schema/safe-map-get conn :diagnostics) :last-error)
                            (schema/safe-map-get (schema/safe-map-get conn :diagnostics) :last_error)
                            (schema/safe-map-get conn :last-error))
                        (schema/safe-map-get st :connection-error))
        connected? (cond
                     user-disconnected? false
                     is-secondary? false
                     (contains? rctx :connected?) (boolean (schema/safe-map-get rctx :connected?))
                     has-live-ctx? (boolean (or (pos? open-count)
                                                relay-fallback?
                                                (pos? session-open-count)
                                                (= :open raw-phase)
                                                (= :connected raw-phase)))
                     :else (boolean (schema/safe-map-get st :connected? false)))
        conn-err (if has-live-ctx?
                   (if (and (not degraded?)
                            (or connected? (= :open raw-phase) (= :connected raw-phase)))
                     nil
                     (or (schema/safe-map-get conn :error)
                         diag-last-err))
                   (schema/safe-map-get st :connection-error))
        sync-stalled? (boolean (get sync-wire "stalled"))
        transport-healthy? (cond
                             is-secondary? false
                             (contains? rctx :transport-healthy?) (boolean (schema/safe-map-get rctx :transport-healthy?))
                             has-live-ctx? (compute-transport-healthy?
                                            {:connected? connected?
                                             :degraded? degraded?
                                             :sync-stalled? sync-stalled?
                                             :open-count open-count
                                             :relay-fallback? relay-fallback?
                                             :phase raw-phase})
                             :else (if (contains? st :transport-healthy?)
                                     (boolean (schema/safe-map-get st :transport-healthy?))
                                     (and connected? (nil? conn-err))))
        diagnostics (normalize-diagnostics st rctx phase-str eff-gen diag-last-err)
        inbox-items (or (schema/safe-map-get st :inbox) [])
        sessions-summary (vec (for [[_ s] sessions-map
                                    :let [peer (schema/safe-map-get s :peer)
                                          pname (pubkey->petname st peer)]]
                                (cond-> (select-keys s [:session-id :peer :role :state :tx-seq :epoch :acked-seq :rx-high-seq :replays-deduped :outbox-evicted])
                                  true (assoc :unacked-count (count (or (schema/safe-map-get s :outbox) {})))
                                  pname (assoc :peer-petname pname :peer_petname pname))))
        sessions-detail (vec (for [[sid s] sessions-map
                                   :let [p2p (or (schema/safe-map-get s :p2p) {})
                                         p2p-conn? (boolean (schema/safe-map-get p2p :connected? false))
                                         transport (or (schema/safe-map-get p2p :transport)
                                                       (schema/safe-map-get p2p :remote-transport)
                                                       (schema/safe-map-get (schema/safe-map-get s :p2p-meta) :preferred-transport)
                                                       "mesh")]]
                               {"session_id" sid
                                "peer" (schema/safe-map-get s :peer)
                                "subnet_id" (or (schema/safe-map-get s :subnet-id) (schema/safe-map-get st :subnet-id) "global")
                                "status" (schema/safe-map-get s :state)
                                "p2p_connected" p2p-conn?
                                "p2p_transport" transport
                                "acked_seq" (long (or (schema/safe-map-get s :acked-seq) 0))
                                "unacked_count" (count (or (schema/safe-map-get s :outbox) {}))
                                "outbox_evicted" (long (or (schema/safe-map-get s :outbox-evicted) 0))
                                "tx_tainted" (boolean (schema/safe-map-get s :tx-tainted? false))
                                "rekey_required" (boolean (schema/safe-map-get s :rekey-required? false))
                                "reoffer_recommended" (boolean (schema/safe-map-get s :reoffer-recommended? false))}))
        petnames-raw (or (schema/safe-map-get st :petnames) {})
        petnames-sorted (try
                          (into (sorted-map) (map (fn [[k v]] [(str k) v]) petnames-raw))
                          (catch #?(:clj Exception :cljs :default) _
                            (sorted-map)))
        dt (or (schema/safe-map-get st :delivery-telemetry) {})
        unacked-aged (compute-unacked-aged-count st now-ms)
        delivery-telemetry-resp {"sent" (long (or (schema/safe-map-get dt :sent) 0))
                                 "acked" (long (or (schema/safe-map-get dt :acked) 0))
                                 "unacked_aged" unacked-aged
                                 "unacked_age_threshold_ms" (long (or (schema/safe-map-get st :unacked-age-threshold-ms)
                                                                      default-unacked-age-threshold-ms))
                                 "evicted_by_reason" (map->snake-str-map (schema/safe-map-get dt :evicted-by-reason))
                                 "received_but_not_emitted" (map->snake-str-map (schema/safe-map-get dt :received-but-not-emitted))
                                 "fanout" (map->snake-str-map (schema/safe-map-get dt :fanout))
                                 "ring_buffer_count" (count (or (schema/safe-map-get dt :ring-buffer) []))
                                 "ring_buffer_max" default-delivery-ring-max-entries}
        acct (schema/safe-map-get st :account)
        fin-ep (get sync-wire "finalized_epoch")
        epoch (max 0 (long (or (schema/safe-map-get st :epoch) fin-ep 0)))
        balance (max 0 (long (or (schema/safe-map-get acct :balance) (schema/safe-map-get st :balance) 0)))
        spendable (max 0 (long (or (schema/safe-map-get acct :spendable) balance 0)))
        wire-diag (or (schema/safe-map-get st :wire-version-diagnostics) {})
        wire-proto (or (schema/safe-map-get rctx :wire-protocol)
                       {"version" 2
                        "min_supported" 1
                        "max_supported" 2
                        "unsupported_dropped" (long (or (schema/safe-map-get wire-diag :unsupported-dropped) 0))
                        "last_unsupported_version" (schema/safe-map-get wire-diag :last-unsupported-version)
                        "wire_format" "fressian-v1"
                        "supported_formats" ["fressian-v1"]
                        "unsupported_format_dropped" (long (or (schema/safe-map-get wire-diag :unsupported-format-dropped) 0))
                        "last_unsupported_format" (schema/safe-map-get wire-diag :last-unsupported-format)})
        ver (str (or (schema/safe-map-get rctx :version) config/version))
        defense-wire (normalize-defense-summary-wire
                      (or (schema/safe-map-get rctx :defense)
                          (schema/safe-map-get st :defense-summary)))
        os-wire (build-os-telemetry (or (schema/safe-map-get rctx :os)
                                        (schema/safe-map-get st :os)))
        wire-kem (when-let [rk (or (schema/safe-map-get st :kem-keys)
                                   (schema/safe-map-get st "kem_keys")
                                   (schema/safe-map-get rctx :kem-keys)
                                   (schema/safe-map-get rctx "kem_keys"))]
                   (sb/kem-keys->wire-map rk))
        raw-bin-sha (or (schema/safe-map-get rctx :binary-sha256)
                        (schema/safe-map-get rctx "binary_sha256")
                        (schema/safe-map-get st :binary-sha256)
                        (schema/safe-map-get st "binary_sha256"))
        norm-bin-sha (when (and (string? raw-bin-sha)
                                (re-matches #"(?i)[0-9a-f]{64}" (str/trim raw-bin-sha)))
                       (str/lower-case (str/trim raw-bin-sha)))
        raw-commit (or (schema/safe-map-get rctx :build-commit)
                       (schema/safe-map-get rctx "build_commit")
                       (schema/safe-map-get st :build-commit)
                       (schema/safe-map-get st "build_commit"))
        norm-commit (when (schema/non-blank-str? raw-commit)
                      (str/trim raw-commit))
        net-gen (max 1 (long (or (schema/safe-map-get st :network-generation)
                                 (schema/safe-map-get rctx :network-generation)
                                 1)))
        raw-gcid (or (schema/safe-map-get st :network-genesis-cid)
                     (schema/safe-map-get (schema/safe-map-get st :bootstrap) :network-genesis-cid)
                     (schema/safe-map-get rctx :network-genesis-cid))
        net-gcid (when (schema/non-blank-str? raw-gcid)
                   (str/lower-case (str/trim raw-gcid)))]
    (cond-> (merge
             (cond-> {"ok" true
                      "schema_version" status-schema-version
                      "version" ver
                      "runtime" runtime-str
                      "pubkey" (schema/safe-map-get st :pubkey)
                      "subnet_id" (str (or (schema/safe-map-get st :subnet-id) "global"))
                      "subscribed_subnets" (vec (sort (map str (or (schema/safe-map-get st :subscribed-subnets) #{}))))
                      "connected" connected?
                      "transport_healthy" transport-healthy?
                      "phase" phase-str
                      "generation" eff-gen
                      "network_generation" net-gen
                      "network_genesis_cid" net-gcid
                      "finalized_epoch" fin-ep
                      "peers" {"open_count" (max 0 open-count)
                               "p2p_open_count" (max 0 open-count)
                               "session_open_count" (max 0 session-open-count)
                               "open" open-peers
                               "dialing" dialing-peers
                               "closed" closed-peers
                               "relay_fallback_active" relay-fallback?
                               "degraded" degraded?}
                      "auto_update" (normalize-auto-update-wire st rctx)
                      "sessions" sessions-summary
                      "sessions_detail" sessions-detail
                      "petnames_count" (count petnames-sorted)
                      "security_flags" (normalize-security-flags st rctx)
                      "kem_keys" wire-kem
                      "sync" sync-wire
                      "instance_lock" lock-wire
                      "delivery_telemetry" delivery-telemetry-resp
                      "diagnostics" diagnostics
              ;; Backwards-compatible top-level mirrors retained for existing scripts/tools:
                      "connection_error" conn-err
                      "stalled" (get sync-wire "stalled")
                      "stall_duration_ms" (get sync-wire "stall_duration_ms")
                      "finalized_epoch_stalled_count" (get sync-wire "stalled_count")
                      "auto_sync_last_error" (get sync-wire "last_error")
                      "mesh_open_peers" (max 0 open-count)
                      "relay_fallback_active" relay-fallback?
                      "epoch" epoch
                      "balance" balance
                      "spendable" spendable
                      "unread_events" (count (or (schema/safe-map-get st :event-queue) []))
                      "inbox_count" (count inbox-items)
                      "petnames" petnames-sorted
                      "wire_protocol" wire-proto
                      "storage" (build-storage-telemetry (or (schema/safe-map-get rctx :storage) (schema/safe-map-get st :storage)))
                      "latency" (build-latency-telemetry (or (schema/safe-map-get rctx :latency) (schema/safe-map-get st :latency)))}
               norm-bin-sha (assoc "binary_sha256" norm-bin-sha)
               norm-commit (assoc "build_commit" norm-commit))
             (when-let [raw-mem (or (schema/safe-map-get rctx :memory) (schema/safe-map-get st :memory))]
               {"memory" (if (map? raw-mem)
                           (let [nn-m (fn [& ks]
                                        (when-let [v (some #(let [x (schema/safe-map-get raw-mem %)] (when (number? x) x)) ks)]
                                          (max 0 (long v))))
                                 hs (or (schema/safe-map-get raw-mem :heap_spaces) (schema/safe-map-get raw-mem "heap_spaces"))]
                             (cond-> {}
                               (nn-m :rss_bytes :rss-bytes "rss_bytes" "rss-bytes")
                               (assoc "rss_bytes" (nn-m :rss_bytes :rss-bytes "rss_bytes" "rss-bytes"))
                               (nn-m :heap_used_bytes :heap-used-bytes "heap_used_bytes" "heap-used-bytes")
                               (assoc "heap_used_bytes" (nn-m :heap_used_bytes :heap-used-bytes "heap_used_bytes" "heap-used-bytes"))
                               (nn-m :heap_total_bytes :heap-total-bytes "heap_total_bytes" "heap-total-bytes")
                               (assoc "heap_total_bytes" (nn-m :heap_total_bytes :heap-total-bytes "heap_total_bytes" "heap-total-bytes"))
                               (nn-m :external_bytes :external-bytes "external_bytes" "external-bytes")
                               (assoc "external_bytes" (nn-m :external_bytes :external-bytes "external_bytes" "external-bytes"))
                               (nn-m :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes" "array-buffers-bytes")
                               (assoc "array_buffers_bytes" (nn-m :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes" "array-buffers-bytes"))
                               (some? hs)
                               (assoc "heap_spaces" hs)))
                           raw-mem)})
             (when-let [oha (normalize-off-heap-attribution-wire
                             (or (schema/safe-map-get rctx :off-heap-attribution)
                                 (schema/safe-map-get st :off_heap_attribution)
                                 (schema/safe-map-get st "off_heap_attribution")))]
               {"off_heap_attribution" oha}))
      (some? os-wire) (assoc "os" os-wire)
      (some? defense-wire) (assoc "defense" defense-wire))))

(defn normalize-defense-summary-wire
  "BIP-030 §2.4: Normalizes a `defense-status-summary` map into canonical snake_case
   wire format for light-node `ctl status` and full-node `/statusz`."
  [defense-summary]
  (when (map? defense-summary)
    {"enabled" (boolean (if (contains? defense-summary :enabled)
                          (schema/safe-map-get defense-summary :enabled)
                          (schema/safe-map-get defense-summary "enabled" true)))
     "policy_generation" (max 0 (long (or (schema/safe-map-get defense-summary :policy-generation)
                                          (schema/safe-map-get defense-summary :policy_generation)
                                          (schema/safe-map-get defense-summary "policy_generation")
                                          0)))
     "tracked_sources" (max 0 (long (or (schema/safe-map-get defense-summary :tracked-sources)
                                        (schema/safe-map-get defense-summary :tracked_sources)
                                        (schema/safe-map-get defense-summary "tracked_sources")
                                        0)))
     "max_tracked_sources" (max 1 (long (or (schema/safe-map-get defense-summary :max-tracked-sources)
                                            (schema/safe-map-get defense-summary :max_tracked_sources)
                                            (schema/safe-map-get defense-summary "max_tracked_sources")
                                            4096)))
     "active_bans" (max 0 (long (or (schema/safe-map-get defense-summary :active-bans)
                                    (schema/safe-map-get defense-summary :active_bans)
                                    (schema/safe-map-get defense-summary "active_bans")
                                    0)))
     "relay_legs_active" (max 0 (long (or (schema/safe-map-get defense-summary :relay-legs-active)
                                          (schema/safe-map-get defense-summary :relay_legs_active)
                                          (schema/safe-map-get defense-summary "relay_legs_active")
                                          0)))
     "relay_legs_max" (max 1 (long (or (schema/safe-map-get defense-summary :relay-legs-max)
                                       (schema/safe-map-get defense-summary :relay_legs_max)
                                       (schema/safe-map-get defense-summary "relay_legs_max")
                                       128)))
     "pressure_state" (kw-or-str->name (or (schema/safe-map-get defense-summary :pressure-state)
                                           (schema/safe-map-get defense-summary :pressure_state)
                                           (schema/safe-map-get defense-summary "pressure_state"))
                                       "nominal")
     "counters" (map->snake-str-map (or (schema/safe-map-get defense-summary :counters)
                                        (schema/safe-map-get defense-summary "counters")
                                        {}))
     "phase2" (map->snake-str-map (or (schema/safe-map-get defense-summary :phase2)
                                      (schema/safe-map-get defense-summary "phase2")
                                      {}))}))

(def default-latency-ring-max
  "BIP-025 §5.3: Bounded 60-sample ring buffer window for latency telemetry."
  60)

(def default-latency-thresholds
  "BIP-025 §5.3: Default threshold (ms) for loud Rule 5 latency diagnostics."
  {:state-save-ms 250
   :ctl-ms 200
   :event-loop-lag-ms 500
   :snapshot-encode-ms 250})

(defn record-latency-sample
  "BIP-025 §5.3: Purely appends `sample-ms` to a bounded latency ring buffer (default 60 samples).
   If `warn-ms` is exceeded, emits a counted Rule 5 `:diagnose` effect with `diag-reason`.
   Returns `[new-ring effects]`."
  ([ring sample-ms]
   (record-latency-sample ring sample-ms nil))
  ([ring sample-ms {:keys [max-samples warn-ms diag-reason]}]
   (let [cap (max 1 (long (or max-samples default-latency-ring-max)))
         val-ms (max 0 (schema/long0 sample-ms))
         v (conj (vec (or ring [])) val-ms)
         trimmed (if (> (count v) cap)
                   (subvec v (- (count v) cap))
                   v)
         effs (if (and (number? warn-ms) (> val-ms (long warn-ms)) (some? diag-reason))
                [{:fx/type :fx/diagnose
                  :reason diag-reason
                  :value-ms val-ms
                  :threshold-ms (long warn-ms)}]
                [])]
     [trimmed effs])))

(defn summarize-latency-ring
  "BIP-025 §5.3: Purely summarizes a latency sample sequence into `{\"last\" n \"p95\" n \"max\" n}`
   satisfying `0 <= last, p95 <= max`."
  [samples]
  (let [xs (mapv #(max 0 (long %)) (filter number? (or samples [])))]
    (if (empty? xs)
      {"last" 0 "p95" 0 "max" 0}
      (let [sorted (vec (sort xs))
            n (count sorted)
            p95-idx (min (dec n) (max 0 (dec (long #?(:clj (Math/ceil (* 0.95 (double n)))
                                                      :cljs (js/Math.ceil (* 0.95 (double n))))))))]
        {"last" (peek xs)
         "p95" (nth sorted p95-idx)
         "max" (peek sorted)}))))

(defn build-storage-telemetry
  "BIP-025 §5.3: Normalizes optional storage metrics into canonical snake_case wire map."
  [storage-ctx]
  (let [s (or storage-ctx {})
        by-tier (or (schema/safe-map-get s :cache-entries-by-tier)
                    (schema/safe-map-get s "cache_entries_by_tier")
                    {})]
    {"state_bytes" (max 0 (long (or (schema/safe-map-get s :state-bytes) (schema/safe-map-get s "state_bytes") 0)))
     "cache_bytes" (max 0 (long (or (schema/safe-map-get s :cache-bytes) (schema/safe-map-get s "cache_bytes") 0)))
     "cache_index_bytes" (max 0 (long (or (schema/safe-map-get s :cache-index-bytes) (schema/safe-map-get s "cache_index_bytes") 0)))
     "cache_entries" (max 0 (long (or (schema/safe-map-get s :cache-entries) (schema/safe-map-get s "cache_entries") 0)))
     "cache_entries_by_tier" {"pinned" (max 0 (long (or (schema/safe-map-get by-tier :pinned) (schema/safe-map-get by-tier "pinned") 0)))
                              "active_pointer" (max 0 (long (or (schema/safe-map-get by-tier :active-pointer) (schema/safe-map-get by-tier "active_pointer") 0)))
                              "historical_unreferenced" (max 0 (long (or (schema/safe-map-get by-tier :historical-unreferenced) (schema/safe-map-get by-tier "historical_unreferenced") 0)))}
     "cache_budget_bytes" (max 0 (long (or (schema/safe-map-get s :cache-budget-bytes) (schema/safe-map-get s "cache_budget_bytes") 0)))
     "events_log_bytes" (max 0 (long (or (schema/safe-map-get s :events-log-bytes) (schema/safe-map-get s "events_log_bytes") 0)))
     "events_log_max_bytes" (max 0 (long (or (schema/safe-map-get s :events-log-max-bytes) (schema/safe-map-get s "events_log_max_bytes") 0)))
     "host_free_disk_bytes" (let [hf (or (schema/safe-map-get s :host-free-disk-bytes) (schema/safe-map-get s "host_free_disk_bytes"))]
                              (when (number? hf) (max 0 (long hf))))}))

(defn build-latency-telemetry
  "BIP-025 §5.3: Normalizes latency ring buffers into canonical `last`/`p95`/`max` summaries."
  [latency-ctx]
  (let [l (or latency-ctx {})
        norm (fn [k-kw k-str]
               (let [v (or (schema/safe-map-get l k-kw) (schema/safe-map-get l k-str))]
                 (if (map? v)
                   {"last" (max 0 (long (or (schema/safe-map-get v "last") (schema/safe-map-get v :last) 0)))
                    "p95" (max 0 (long (or (schema/safe-map-get v "p95") (schema/safe-map-get v :p95) 0)))
                    "max" (max 0 (long (or (schema/safe-map-get v "max") (schema/safe-map-get v :max) 0)))}
                   (summarize-latency-ring v))))]
    {"state_save_latency_ms" (norm :state-save-ms "state_save_latency_ms")
     "ctl_latency_ms" (norm :ctl-ms "ctl_latency_ms")
     "event_loop_lag_ms" (norm :event-loop-lag-ms "event_loop_lag_ms")
     "snapshot_encode_ms" (norm :snapshot-encode-ms "snapshot_encode_ms")}))

(defn project-browser-status
  "Thin pure projection over `(render-status state runtime-ctx)` for Browser JS consumers:
   preserves ALL canonical snake_case keys verbatim at top level and projects backwards-compatible
   camelCase aliases so existing UI code continues working without schema drift."
  [canonical-status browser-extras]
  (let [canon (or canonical-status {})
        peers (or (get canon "peers") {})
        dt (or (get canon "delivery_telemetry") {})
        camel-aliases {"subnetId" (get canon "subnet_id")
                       "transportHealthy" (get canon "transport_healthy")
                       "meshConnected" (pos? (schema/long0 (get canon "mesh_open_peers")))
                       "meshOpenPeers" (schema/long0 (get canon "mesh_open_peers"))
                       "relayFallbackActive" (boolean (get canon "relay_fallback_active"))
                       "connectedNodes" (vec (or (get peers "open") []))
                       "closedNodes" (vec (or (get peers "closed") []))
                       "dialingNodes" (vec (or (get peers "dialing") []))
                       "degraded" (boolean (get peers "degraded"))
                       "deliveryTelemetry" {"sent" (schema/long0 (get dt "sent"))
                                            "acked" (schema/long0 (get dt "acked"))
                                            "unackedAged" (schema/long0 (get dt "unacked_aged"))
                                            "evictedByReason" (or (get dt "evicted_by_reason") {})
                                            "receivedButNotEmitted" (or (get dt "received_but_not_emitted") {})
                                            "fanout" (or (get dt "fanout") {})
                                            "ringBufferCount" (schema/long0 (get dt "ring_buffer_count"))}
                       "securityFlags" (get canon "security_flags")
                       "kemKeys" (get canon "kem_keys")
                       "instanceLock" (get canon "instance_lock")
                       "autoSync" (get canon "sync")}]
    (merge camel-aliases
           (or browser-extras {})
           canon)))

;; =============================================================================
;; BIP-027 S4: Pure OS Telemetry Parsers & Loud Threshold Hysteresis
;; =============================================================================

(defn parse-proc-net-tcp
  "BIP-027 S4: Purely parses Linux `/proc/net/tcp` (and optional `/proc/net/tcp6`) text into
   `{:established n :close_wait n :time_wait n :listen n :total n}`."
  ([tcp-content]
   (parse-proc-net-tcp tcp-content nil))
  ([tcp-content tcp6-content]
   (let [all-lines (concat (when (string? tcp-content) (str/split-lines tcp-content))
                           (when (string? tcp6-content) (str/split-lines tcp6-content)))]
     (reduce (fn [acc line]
               (let [trimmed (str/trim (or line ""))]
                 (if (or (str/blank? trimmed)
                         (str/starts-with? trimmed "sl"))
                   acc
                   (let [cols (str/split trimmed #"\s+")]
                     (if (>= (count cols) 4)
                       (let [st (str/upper-case (nth cols 3))
                             acc1 (update acc :total inc)]
                         (case st
                           "01" (update acc1 :established inc)
                           "08" (update acc1 :close_wait inc)
                           "06" (update acc1 :time_wait inc)
                           "0A" (update acc1 :listen inc)
                           acc1))
                       acc)))))
             {:established 0
              :close_wait 0
              :time_wait 0
              :listen 0
              :total 0}
             all-lines))))

(defn parse-proc-stat-cpu
  "BIP-027 S4: Purely parses the aggregate `cpu ` line from `/proc/stat` into a map of jiffies
   `{:user :nice :system :idle :iowait :irq :softirq :steal :total}` or `nil` if unparseable."
  [content]
  (when (string? content)
    (when-let [cpu-line (first (filter #(str/starts-with? (str/trim %) "cpu ")
                                       (str/split-lines content)))]
      (let [parts (rest (str/split (str/trim cpu-line) #"\s+"))
            nums (mapv #(or (schema/parse-long-safe %) 0) parts)]
        (when (>= (count nums) 4)
          (let [u (nth nums 0 0)
                ni (nth nums 1 0)
                sy (nth nums 2 0)
                id (nth nums 3 0)
                io (nth nums 4 0)
                irq (nth nums 5 0)
                sirq (nth nums 6 0)
                steal (nth nums 7 0)
                total (reduce + 0 nums)]
            {:user u
             :nice ni
             :system sy
             :idle id
             :iowait io
             :irq irq
             :softirq sirq
             :steal steal
             :total total}))))))

(defn- round-2dp
  [x]
  (let [clamped (max 0.0 (min 100.0 (double x)))]
    (/ (double #?(:clj (Math/round (* 100.0 clamped))
                  :cljs (js/Math.round (* 100.0 clamped))))
       100.0)))

(defn compute-cpu-usage-pct
  "BIP-027 S4: Purely computes `{:usage_pct x :steal_pct y}` in `[0.0..100.0]` from two
   `/proc/stat` CPU samples (either raw strings or parsed maps from `parse-proc-stat-cpu`)."
  [prev-sample curr-sample]
  (let [p (if (string? prev-sample) (parse-proc-stat-cpu prev-sample) prev-sample)
        c (if (string? curr-sample) (parse-proc-stat-cpu curr-sample) curr-sample)]
    (if (and (map? p) (map? c))
      (let [d-total (- (long (:total c 0)) (long (:total p 0)))
            d-idle (+ (- (long (:idle c 0)) (long (:idle p 0)))
                      (- (long (:iowait c 0)) (long (:iowait p 0))))
            d-steal (max 0 (- (long (:steal c 0)) (long (:steal p 0))))]
        (if (pos? d-total)
          {:usage_pct (round-2dp (* 100.0 (/ (double (max 0 (- d-total d-idle))) (double d-total))))
           :steal_pct (round-2dp (* 100.0 (/ (double d-steal) (double d-total))))}
          {:usage_pct 0.0 :steal_pct 0.0}))
      {:usage_pct 0.0 :steal_pct 0.0})))

(defn parse-proc-meminfo
  "BIP-027 S4: Purely parses `/proc/meminfo` into host RAM & swap byte metrics:
   `{:total_bytes n :free_bytes n :available_bytes n :swap_total_bytes n :swap_used_bytes n}`."
  [content]
  (let [kv (reduce (fn [acc line]
                     (let [trimmed (str/trim (or line ""))
                           parts (str/split trimmed #"\s+")]
                       (if (>= (count parts) 2)
                         (let [k (first parts)
                               v (schema/parse-long-safe (second parts))]
                           (if (some? v)
                             (assoc acc k (* (long v) 1024))
                             acc))
                         acc)))
                   {}
                   (when (string? content) (str/split-lines content)))
        swap-total (long (get kv "SwapTotal:" 0))
        swap-free (long (get kv "SwapFree:" 0))]
    {:total_bytes (long (get kv "MemTotal:" 0))
     :free_bytes (long (get kv "MemFree:" 0))
     :available_bytes (long (get kv "MemAvailable:" 0))
     :swap_total_bytes swap-total
     :swap_used_bytes (max 0 (- swap-total swap-free))}))

(defn parse-proc-self-limits-nofile
  "Purely parses Linux `/proc/self/limits` text for the `Max open files` row.
   Returns `{:soft <long|nil> :hard <long|nil>}`, normalizing `unlimited` or
   missing/malformed entries to `nil`."
  [content]
  (if-not (string? content)
    {:soft nil :hard nil}
    (let [line (some (fn [l]
                       (let [trimmed (str/trim (or l ""))]
                         (when (str/starts-with? trimmed "Max open files")
                           trimmed)))
                     (str/split-lines content))]
      (if-not line
        {:soft nil :hard nil}
        (let [rest-str (str/trim (subs line (count "Max open files")))
              parts (str/split rest-str #"\s+")
              soft-raw (first parts)
              hard-raw (second parts)]
          {:soft (schema/parse-long-safe soft-raw)
           :hard (schema/parse-long-safe hard-raw)})))))

(defn compute-fd-utilization-pct
  "Purely computes `(open_fds / fd_limit_soft) * 100.0` rounded to 2 decimal places.
   Returns `nil` if `open-fds` is nil/non-number or `fd-limit-soft` is nil/`<= 0`."
  [open-fds fd-limit-soft]
  (when (and (number? open-fds)
             (number? fd-limit-soft)
             (pos? (long fd-limit-soft)))
    (let [raw (* 100.0 (/ (double (max 0 (long open-fds)))
                          (double (long fd-limit-soft))))
          rounded (/ (double #?(:clj (Math/round (* raw 100.0))
                                :cljs (js/Math.round (* raw 100.0))))
                     100.0)]
      (max 0.0 rounded))))

(def default-os-thresholds
  "BIP-027 S4: Default loud threshold values & hysteresis window for host OS telemetry."
  {:close-wait-high 100
   :open-fds-high 512
   :fd-utilization-high-pct 75.0
   :fd-utilization-reset-pct 60.0
   :disk-free-low-bytes (* 512 1024 1024)
   :cpu-steal-high-pct 20.0
   :swap-used-high-bytes (* 256 1024 1024)
   :hysteresis-ticks 2})

(defn build-fd-pressure-event
  "Purely builds a structured `fd-pressure-high` JSONL event map for light-node
   `auto-sync` emission when `fd_utilization_pct >= threshold`, or `nil` otherwise."
  ([os-sample]
   (build-fd-pressure-event os-sample nil))
  ([os-sample thresholds]
   (let [cfg (merge default-os-thresholds thresholds)
         thresh (double (:fd-utilization-high-pct cfg 75.0))
         s (or os-sample {})
         fds (or (schema/safe-map-get s :open_fds) (schema/safe-map-get s "open_fds"))
         fd-limit (or (schema/safe-map-get s :fd_limit_soft) (schema/safe-map-get s "fd_limit_soft"))
         util (or (let [u (or (schema/safe-map-get s :fd_utilization_pct) (schema/safe-map-get s "fd_utilization_pct"))]
                    (when (number? u) (max 0.0 (double u))))
                  (compute-fd-utilization-pct fds fd-limit))]
     (when (and (number? util) (>= util thresh))
       {"event" "fd-pressure-high"
        "open_fds" (when (number? fds) (max 0 (long fds)))
        "fd_limit_soft" (when (number? fd-limit) (max 0 (long fd-limit)))
        "fd_utilization_pct" util
        "threshold_pct" thresh}))))

(defn init-os-threshold-state
  "BIP-027 S4: Initializes pure OS threshold hysteresis & diagnostic counter state."
  []
  {:streaks {:close_wait_high 0
             :cpu_steal_high 0}
   :counts {:close_wait_high 0
            :open_fds_high 0
            :fd_pressure_high 0
            :disk_free_low 0
            :cpu_steal_high 0
            :swap_used_high 0}
   :active {:close_wait_high false
            :open_fds_high false
            :fd_pressure_high false
            :disk_free_low false
            :cpu_steal_high false
            :swap_used_high false}})

(defn evaluate-os-thresholds
  "BIP-027 S4: Purely evaluates OS telemetry sample against loud thresholds with sustained-2-tick
   hysteresis for `:close_wait_high` and `:cpu_steal_high`, and immediate breach detection for
   `:open_fds_high`, `:fd-pressure-high` (`>= 75%` of `fd_limit_soft`), `:disk_free_low`, and
   `:swap_used_high`.
   Returns `[new-state effects]`."
  ([prev-state os-sample]
   (evaluate-os-thresholds prev-state os-sample nil))
  ([prev-state os-sample thresholds]
   (let [st (merge (init-os-threshold-state) prev-state)
         cfg (merge default-os-thresholds thresholds)
         hyst (max 1 (long (:hysteresis-ticks cfg 2)))
         s (or os-sample {})
         cw (long (or (schema/safe-map-get s :close_wait)
                      (schema/safe-map-get (schema/safe-map-get s :sockets) :close_wait)
                      0))
         steal (double (or (schema/safe-map-get s :cpu_steal_pct)
                           (schema/safe-map-get (schema/safe-map-get s :cpu) :steal_pct)
                           0.0))
         fds (or (schema/safe-map-get s :open_fds) (schema/safe-map-get s "open_fds"))
         fd-limit (or (schema/safe-map-get s :fd_limit_soft) (schema/safe-map-get s "fd_limit_soft"))
         fd-util (or (let [u (or (schema/safe-map-get s :fd_utilization_pct) (schema/safe-map-get s "fd_utilization_pct"))]
                       (when (number? u) (max 0.0 (double u))))
                     (compute-fd-utilization-pct fds fd-limit))
         disk-free (or (schema/safe-map-get s :disk_free_bytes)
                       (schema/safe-map-get (schema/safe-map-get s :disk) :free_bytes))
         swap-used (or (schema/safe-map-get s :swap_used_bytes)
                       (schema/safe-map-get (schema/safe-map-get s :swap) :used_bytes))
         cw-breach? (> cw (long (:close-wait-high cfg)))
         cw-streak (if cw-breach? (inc (long (get-in st [:streaks :close_wait_high] 0))) 0)
         cw-fire? (>= cw-streak hyst)
         steal-breach? (> steal (double (:cpu-steal-high-pct cfg)))
         steal-streak (if steal-breach? (inc (long (get-in st [:streaks :cpu_steal_high] 0))) 0)
         steal-fire? (>= steal-streak hyst)
         fds-fire? (and (number? fds) (> (long fds) (long (:open-fds-high cfg))))
         fd-pressure-thresh (double (:fd-utilization-high-pct cfg 75.0))
         fd-pressure-reset (double (:fd-utilization-reset-pct cfg 60.0))
         prev-fd-active? (boolean (get-in st [:active :fd_pressure_high] false))
         fd-pressure-active? (cond
                               (not (number? fd-util)) false
                               (>= (double fd-util) fd-pressure-thresh) true
                               (and prev-fd-active? (>= (double fd-util) fd-pressure-reset)) true
                               :else false)
         fd-pressure-fire? (and (not prev-fd-active?) fd-pressure-active?)
         disk-fire? (and (number? disk-free) (< (long disk-free) (long (:disk-free-low-bytes cfg))))
         swap-fire? (and (number? swap-used) (> (long swap-used) (long (:swap-used-high-bytes cfg))))
         effs (cond-> []
                cw-fire? (conj {:fx/type :fx/diagnose :reason :close_wait_high :value cw :threshold (:close-wait-high cfg)})
                fds-fire? (conj {:fx/type :fx/diagnose :reason :open_fds_high :value (long fds) :threshold (:open-fds-high cfg)})
                fd-pressure-fire? (conj {:fx/type :fx/diagnose
                                         :reason :fd-pressure-high
                                         :value (double fd-util)
                                         :open-fds (when (number? fds) (long fds))
                                         :fd-limit-soft (when (number? fd-limit) (long fd-limit))
                                         :threshold fd-pressure-thresh})
                disk-fire? (conj {:fx/type :fx/diagnose :reason :disk_free_low :value (long disk-free) :threshold (:disk-free-low-bytes cfg)})
                steal-fire? (conj {:fx/type :fx/diagnose :reason :cpu_steal_high :value steal :threshold (:cpu-steal-high-pct cfg)})
                swap-fire? (conj {:fx/type :fx/diagnose :reason :swap_used_high :value (long swap-used) :threshold (:swap-used-high-bytes cfg)}))
         st' (-> st
                 (assoc-in [:streaks :close_wait_high] cw-streak)
                 (assoc-in [:streaks :cpu_steal_high] steal-streak)
                 (assoc :active {:close_wait_high cw-fire?
                                 :open_fds_high fds-fire?
                                 :fd_pressure_high fd-pressure-active?
                                 :disk_free_low disk-fire?
                                 :cpu_steal_high steal-fire?
                                 :swap_used_high swap-fire?})
                 (cond-> cw-fire? (update-in [:counts :close_wait_high] (fnil inc 0)))
                 (cond-> fds-fire? (update-in [:counts :open_fds_high] (fnil inc 0)))
                 (cond-> fd-pressure-fire? (update-in [:counts :fd_pressure_high] (fnil inc 0)))
                 (cond-> disk-fire? (update-in [:counts :disk_free_low] (fnil inc 0)))
                 (cond-> steal-fire? (update-in [:counts :cpu_steal_high] (fnil inc 0)))
                 (cond-> swap-fire? (update-in [:counts :swap_used_high] (fnil inc 0))))]
     [st' effs])))

(defn build-os-telemetry
  "BIP-027 S4: Normalizes host OS telemetry into canonical `bitecho.status/v1` `os` wire map."
  [os-ctx]
  (when (map? os-ctx)
    (let [socks (or (schema/safe-map-get os-ctx :sockets) (schema/safe-map-get os-ctx "sockets") {})
          cpu (or (schema/safe-map-get os-ctx :cpu) (schema/safe-map-get os-ctx "cpu") {})
          mem (or (schema/safe-map-get os-ctx :memory) (schema/safe-map-get os-ctx "memory") {})
          swp (or (schema/safe-map-get os-ctx :swap) (schema/safe-map-get os-ctx "swap") {})
          dsk (or (schema/safe-map-get os-ctx :disk) (schema/safe-map-get os-ctx "disk") {})
          fds (or (schema/safe-map-get os-ctx :open_fds) (schema/safe-map-get os-ctx "open_fds"))
          fd-limit (or (schema/safe-map-get os-ctx :fd_limit_soft) (schema/safe-map-get os-ctx "fd_limit_soft"))
          fd-util (or (let [u (or (schema/safe-map-get os-ctx :fd_utilization_pct) (schema/safe-map-get os-ctx "fd_utilization_pct"))]
                        (when (number? u) (max 0.0 (double u))))
                      (compute-fd-utilization-pct fds fd-limit))
          thresh (or (schema/safe-map-get os-ctx :thresholds) (schema/safe-map-get os-ctx "thresholds"))
          fd-pressure (cond
                        (some? (schema/safe-map-get os-ctx :fd_pressure)) (boolean (schema/safe-map-get os-ctx :fd_pressure))
                        (some? (schema/safe-map-get os-ctx "fd_pressure")) (boolean (schema/safe-map-get os-ctx "fd_pressure"))
                        (and (map? thresh) (some? (schema/safe-map-get thresh :fd_pressure_high))) (boolean (schema/safe-map-get thresh :fd_pressure_high))
                        (and (map? thresh) (some? (schema/safe-map-get thresh "fd_pressure_high"))) (boolean (schema/safe-map-get thresh "fd_pressure_high"))
                        (number? fd-util) (>= (double fd-util) (double (:fd-utilization-high-pct default-os-thresholds)))
                        :else nil)
          nn-long (fn [m k1 k2] (max 0 (long (or (schema/safe-map-get m k1) (schema/safe-map-get m k2) 0))))
          nn-dbl (fn [m k1 k2] (max 0.0 (double (or (schema/safe-map-get m k1) (schema/safe-map-get m k2) 0.0))))]
      (cond-> {"sockets" {"established" (nn-long socks :established "established")
                          "close_wait" (nn-long socks :close_wait "close_wait")
                          "time_wait" (nn-long socks :time_wait "time_wait")
                          "listen" (nn-long socks :listen "listen")
                          "total" (nn-long socks :total "total")}
               "cpu" {"usage_pct" (nn-dbl cpu :usage_pct "usage_pct")
                      "steal_pct" (nn-dbl cpu :steal_pct "steal_pct")}
               "memory" {"total_bytes" (nn-long mem :total_bytes "total_bytes")
                         "free_bytes" (nn-long mem :free_bytes "free_bytes")
                         "available_bytes" (nn-long mem :available_bytes "available_bytes")}
               "swap" {"total_bytes" (nn-long swp :total_bytes "total_bytes")
                       "used_bytes" (nn-long swp :used_bytes "used_bytes")}
               "disk" {"free_bytes" (let [v (or (schema/safe-map-get dsk :free_bytes) (schema/safe-map-get dsk "free_bytes"))]
                                      (when (number? v) (max 0 (long v))))
                       "total_bytes" (let [v (or (schema/safe-map-get dsk :total_bytes) (schema/safe-map-get dsk "total_bytes"))]
                                       (when (number? v) (max 0 (long v))))}
               "open_fds" (when (number? fds) (max 0 (long fds)))
               "fd_limit_soft" (when (number? fd-limit) (max 0 (long fd-limit)))
               "fd_utilization_pct" fd-util
               "fd_pressure" fd-pressure}
        (map? thresh)
        (assoc "thresholds" (map->snake-str-map thresh))))))

(defn- normalize-off-heap-attribution-wire
  [raw]
  (when (map? raw)
    (let [nn-opt (fn [k1 k2]
                   (let [v (or (schema/safe-map-get raw k1) (schema/safe-map-get raw k2))]
                     (when (number? v) (max 0 (long v)))))
          dbl-opt (fn [k1 k2]
                    (let [v (or (schema/safe-map-get raw k1) (schema/safe-map-get raw k2))]
                      (when (number? v) (max 0.0 (double v)))))
          signed-opt (fn [k1 k2]
                       (let [v (or (schema/safe-map-get raw k1) (schema/safe-map-get raw k2))]
                         (when (number? v) (long v))))
          missing (or (schema/safe-map-get raw :missing-sources) (schema/safe-map-get raw "missing_sources"))
          gc-mode (or (schema/safe-map-get raw :gc-attribution-mode) (schema/safe-map-get raw "gc_attribution_mode"))]
      (cond-> {"agent_conns_count" (nn-opt :agent-conns-count "agent_conns_count")
               "peer_ice_pwds_count" (nn-opt :peer-ice-pwds-count "peer_ice_pwds_count")
               "passthrough_active_pairs" (nn-opt :passthrough-active-pairs "passthrough_active_pairs")
               "hot_blob_cache_bytes" (nn-opt :hot-blob-cache-bytes "hot_blob_cache_bytes")
               "relay_queue_bytes" (nn-opt :relay-queue-bytes "relay_queue_bytes")
               "datachannel_queue_bytes" (nn-opt :datachannel-queue-bytes "datachannel_queue_bytes")
               "snapshot_scratch_ab_bytes" (nn-opt :snapshot-scratch-ab-bytes "snapshot_scratch_ab_bytes")
               "state_machine_ab_bytes" (nn-opt :state-machine-ab-bytes "state_machine_ab_bytes")
               "datachannel_session_ab_bytes" (nn-opt :datachannel-session-ab-bytes "datachannel_session_ab_bytes")
               "tls_http_static_ab_bytes" (nn-opt :tls-http-static-ab-bytes "tls_http_static_ab_bytes")
               "node_runtime_baseline_ab_bytes" (nn-opt :node-runtime-baseline-ab-bytes "node_runtime_baseline_ab_bytes")
               "v8_pending_gc_ab_bytes" (nn-opt :v8-pending-gc-ab-bytes "v8_pending_gc_ab_bytes")
               "attributed_array_buffers_bytes" (nn-opt :attributed-array-buffers-bytes "attributed_array_buffers_bytes")
               "array_buffers_bytes" (nn-opt :array-buffers-bytes "array_buffers_bytes")
               "external_bytes" (nn-opt :external-bytes "external_bytes")
               "unattributed_array_buffers_bytes" (nn-opt :unattributed-array-buffers-bytes "unattributed_array_buffers_bytes")
               "unattributed_ab_pct" (dbl-opt :unattributed-ab-pct "unattributed_ab_pct")
               "unattributed_rss_bytes_heuristic" (signed-opt :unattributed-rss-bytes-heuristic "unattributed_rss_bytes_heuristic")}
        (some? gc-mode)
        (assoc "gc_attribution_mode" (kw-or-str->name gc-mode "no-expose-gc"))
        (seq missing)
        (assoc "missing_sources" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) missing))))))

(defn normalize-storage-rpc-metering-wire
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4: Normalizes a `storage-metering-status-summary`
   map into canonical bounded snake_case wire format for Full Node `/statusz` (Node + JVM).
   CLJS `sorted-map`-safe via `safe-map-get`."
  [m]
  (when (map? m)
    (let [raw-mode (or (schema/safe-map-get m :mode) (schema/safe-map-get m "mode"))
          mode-str (if (or (= raw-mode :enforce) (= raw-mode "enforce")) "enforce" "shadow")
          nn (fn [k1 k2]
               (let [v (or (schema/safe-map-get m k1) (schema/safe-map-get m k2))]
                 (max 0 (long (if (number? v) v 0)))))]
      (into {"mode" mode-str "enforce_enabled" (= mode-str "enforce")}
            (map (fn [k] [k (nn (keyword k) k)]))
            ["total_requests" "would_charge_count" "charged_count" "rejected_unpaid_count"
             "dedupe_hits" "dedupe_entries" "voucher_auth_ok" "voucher_auth_failed"
             "total_would_charge_ech" "total_charged_ech" "total_ech_metered"]))))

(defn merge-full-node-statusz-contract
  "Merges canonical Stage B observability keys (`schema_version`, `security_flags`,
   `instance_lock`, normalized `diagnostics`, BIP-027 `:os`, off-heap `memory` detail,
   and `off_heap_attribution`) into Full Node `/statusz` without breaking existing fleet
   monitoring fields (`node_id`, `role`, `leader`, `term`, `finalized_epoch`, `memory`, `passthrough`)."
  [base-statusz runtime-ctx]
  (let [base (or base-statusz {})
        rctx (or runtime-ctx {})
        kw-keys? (boolean (some keyword? (keys base)))
        sec-flags (or (schema/safe-map-get base :security_flags)
                      (schema/safe-map-get base "security_flags")
                      (normalize-security-flags {} rctx))
        sec-flags-norm (if (map? sec-flags)
                         (assoc sec-flags
                                "subnet_override" (boolean (or (get sec-flags "subnet_override")
                                                               (get sec-flags "subnet_id_overridden")
                                                               false))
                                "keystore_tier" (or (get sec-flags "keystore_tier")
                                                    (get sec-flags "keystore_security_tier")
                                                    "ephemeral-memory"))
                         (normalize-security-flags {} rctx))
        lock-wire (normalize-lock-status (schema/safe-map-get rctx :lock-state))
        existing-diag (or (schema/safe-map-get base :diagnostics)
                          (schema/safe-map-get base "diagnostics")
                          {})
        lock-diags (or (schema/safe-map-get (schema/safe-map-get rctx :lock-state) :diagnostics) {})
        os-thresh-counts (schema/safe-map-get rctx :os-threshold-counts)
        key-fn (if kw-keys? keyword name)
        merged-diag (cond-> (merge existing-diag
                                   {(key-fn :duplicate_serve_instance_rejected) (long (or (schema/safe-map-get lock-diags :duplicate-serve-instance-rejected) 0))
                                    (key-fn :stale_serve_lock_reclaimed) (long (or (schema/safe-map-get lock-diags :stale-serve-lock-reclaimed) 0))})
                      (map? os-thresh-counts)
                      (merge (into {} (map (fn [k] [(key-fn k) (long (or (schema/safe-map-get os-thresh-counts k) 0))])
                                           [:close_wait_high :open_fds_high :fd_pressure_high
                                            :disk_free_low :cpu_steal_high :swap_used_high]))))
        storage-wire (build-storage-telemetry (or (schema/safe-map-get rctx :storage)
                                                  (schema/safe-map-get base :storage)
                                                  (schema/safe-map-get base "storage")))
        latency-wire (build-latency-telemetry (or (schema/safe-map-get rctx :latency)
                                                  (schema/safe-map-get base :latency)
                                                  (schema/safe-map-get base "latency")))
        os-wire (build-os-telemetry (or (schema/safe-map-get rctx :os)
                                        (schema/safe-map-get base :os)
                                        (schema/safe-map-get base "os")))
        off-heap-wire (normalize-off-heap-attribution-wire
                       (or (schema/safe-map-get rctx :off-heap-attribution)
                           (schema/safe-map-get base :off_heap_attribution)
                           (schema/safe-map-get base "off_heap_attribution")))
        raw-mem (or (schema/safe-map-get base :memory) (schema/safe-map-get base "memory"))
        enriched-mem (when (map? raw-mem)
                       (let [ab (or (schema/safe-map-get raw-mem :array_buffers_bytes)
                                    (schema/safe-map-get raw-mem :array-buffers-bytes)
                                    (schema/safe-map-get raw-mem "array_buffers_bytes"))
                             ext (or (schema/safe-map-get raw-mem :external_bytes)
                                     (schema/safe-map-get raw-mem :external-bytes)
                                     (schema/safe-map-get raw-mem "external_bytes"))
                             max-old (or (schema/safe-map-get raw-mem :max_old_space_mb)
                                         (schema/safe-map-get raw-mem "max_old_space_mb")
                                         (schema/safe-map-get rctx :max-old-space-mb))
                             heap-spaces (or (schema/safe-map-get raw-mem :heap_spaces)
                                             (schema/safe-map-get raw-mem "heap_spaces")
                                             (schema/safe-map-get rctx :heap-spaces))
                             jvm-pools (or (schema/safe-map-get raw-mem :jvm_buffer_pools)
                                           (schema/safe-map-get raw-mem "jvm_buffer_pools")
                                           (schema/safe-map-get rctx :jvm-buffer-pools))]
                         (cond-> raw-mem
                           (number? ab) (assoc (key-fn :array_buffers_bytes) (max 0 (long ab)))
                           (number? ext) (assoc (key-fn :external_bytes) (max 0 (long ext)))
                           (number? max-old) (assoc (key-fn :max_old_space_mb) (max 0 (long max-old)))
                           (some? heap-spaces) (assoc (key-fn :heap_spaces) heap-spaces)
                           (some? jvm-pools) (assoc (key-fn :jvm_buffer_pools) jvm-pools))))
        defense-wire (normalize-defense-summary-wire
                      (or (schema/safe-map-get rctx :defense)
                          (schema/safe-map-get base :defense)
                          (schema/safe-map-get base "defense")))
        metering-wire (normalize-storage-rpc-metering-wire
                       (or (schema/safe-map-get rctx :storage-rpc-metering)
                           (schema/safe-map-get base :storage_rpc_metering)
                           (schema/safe-map-get base "storage_rpc_metering")))
        raw-net-gen (or (schema/safe-map-get rctx :network-generation)
                        (schema/safe-map-get base :network_generation)
                        (schema/safe-map-get base "network_generation")
                        1)
        net-gen (max 1 (long (if (number? raw-net-gen) raw-net-gen 1)))
        raw-gcid (or (schema/safe-map-get rctx :network-genesis-cid)
                     (schema/safe-map-get base :network_genesis_cid)
                     (schema/safe-map-get base "network_genesis_cid"))
        net-gcid (when (schema/non-blank-str? raw-gcid)
                   (str/lower-case (str/trim raw-gcid)))]
    (cond-> (assoc base
                   (key-fn :schema_version) status-schema-version
                   (key-fn :network_generation) net-gen
                   (key-fn :network_genesis_cid) net-gcid
                   (key-fn :security_flags) sec-flags-norm
                   (key-fn :instance_lock) lock-wire
                   (key-fn :diagnostics) merged-diag
                   (key-fn :storage) storage-wire
                   (key-fn :latency) latency-wire)
      (some? enriched-mem) (assoc (key-fn :memory) enriched-mem)
      (some? os-wire) (assoc (key-fn :os) os-wire)
      (some? off-heap-wire) (assoc (key-fn :off_heap_attribution) off-heap-wire)
      (some? defense-wire) (assoc (key-fn :defense) defense-wire)
      (some? metering-wire) (assoc (key-fn :storage_rpc_metering) metering-wire))))

(def default-ab-dedup-ttl-ms
  "Default TTL (10s) for cached off-heap ArrayBuffer dedup walks (`BUG-NS1-LEADER-CPU-STALL`).
   Prevents repeated 25k-node synchronous graph walks on every `/statusz` scrape while
   still bypassing the cache during first-boot `:runtime-baseline-ab` initialization."
  10000)

(defn active-conn-entries
  "Pure helper returning non-closed connection entries with a live `:node` from a
   connection registry map (e.g., `@agent-conns` or `@peer-conns`)."
  [conns-map]
  (if-not (map? conns-map)
    []
    (reduce-kv
     (fn [acc _ c]
       (if (and (map? c)
                (some? (:node c))
                (not= :closed (:phase c)))
         (conj acc c)
         acc))
     []
     conns-map)))

(defn resolve-ab-dedup-cache
  "Pure Sans-IO TTL lookup for cached `{:st-ab-bytes :dc-total-ab-bytes}` measurements
   in `full-node-runtime-metrics` (`BUG-NS1-LEADER-CPU-STALL`).
   Always misses on first boot (`nil? (:runtime-baseline-ab state)`), explicit `:bypass?`,
   empty cache, non-monotonic clock regression, or TTL expiry (`age >= ttl-ms`)."
  ([state now-ms]
   (resolve-ab-dedup-cache state now-ms nil))
  ([state now-ms {:keys [ttl-ms bypass?]}]
   (let [ttl (long (max 1 (long (or ttl-ms default-ab-dedup-ttl-ms))))
         now (schema/long0 now-ms)
         cache (:ab-dedup-cache state)
         st-b (:st-ab-bytes cache)
         dc-b (:dc-total-ab-bytes cache)
         measured-ms (schema/long0 (:measured-at-ms cache))]
     (cond
       (true? bypass?)
       {:hit? false :reason :bypassed}

       (nil? (:runtime-baseline-ab state))
       {:hit? false :reason :first-boot-baseline}

       (or (not (number? st-b))
           (not (number? dc-b))
           (<= measured-ms 0))
       {:hit? false :reason :empty}

       (< now measured-ms)
       {:hit? false :reason :clock-backwards}

       (>= (- now measured-ms) ttl)
       {:hit? false :reason :expired}

       :else
       {:hit? true
        :st-ab-bytes (max 0 (long st-b))
        :dc-total-ab-bytes (max 0 (long dc-b))
        :age-ms (- now measured-ms)}))))

(def default-cpu-wall-ratio-opts
  "Wave 37 (`axiom-217/218`): calibrated e2-micro CPU/wall throttle thresholds
   (observed healthy ~0.21-0.24 vs hypervisor-throttled 0.050-0.072)."
  {:min-ratio-wall-ms 20
   :min-throttle-wall-ms 200
   :throttle-threshold 0.12})

(defn- finite-number?
  [v]
  (and (number? v)
       (let [d (double v)]
         #?(:clj (Double/isFinite d)
            :cljs (js/Number.isFinite d)))))

(defn evaluate-cpu-wall-ratio
  "Pure Wave 37 (`axiom-217/218`) snapshot-encode CPU/wall ratio evaluator.
   Returns `{:ratio double-or-nil :cpu-throttle-suspected? bool :effects [...]}`.
   Guards zero/negative/non-finite inputs cleanly (`:ratio nil`, never throws or emits NaN)."
  ([cpu-ms wall-ms]
   (evaluate-cpu-wall-ratio cpu-ms wall-ms nil))
  ([cpu-ms wall-ms opts]
   (let [min-ratio-wall (double (or (:min-ratio-wall-ms opts) (:min-ratio-wall-ms default-cpu-wall-ratio-opts)))
         min-throttle-wall (double (or (:min-throttle-wall-ms opts) (:min-throttle-wall-ms default-cpu-wall-ratio-opts)))
         thresh (double (or (:throttle-threshold opts) (:throttle-threshold default-cpu-wall-ratio-opts)))]
     (if-not (and (finite-number? cpu-ms)
                  (finite-number? wall-ms)
                  (>= (double cpu-ms) 0.0)
                  (>= (double wall-ms) min-ratio-wall)
                  (pos? (double wall-ms)))
       {:ratio nil
        :cpu-throttle-suspected? false
        :effects []}
       (let [c (double cpu-ms)
             w (double wall-ms)
             raw (max 0.0 (min 1.0 (/ c w)))
             ratio (/ (double (Math/round (* 1000.0 raw))) 1000.0)
             suspected? (and (>= w min-throttle-wall) (< ratio thresh))]
         {:ratio ratio
          :cpu-throttle-suspected? suspected?
          :effects (if suspected?
                     [{:fx/type :fx/diagnose
                       :reason :host-cpu-throttle-detected
                       :cpu-ms (long c)
                       :wall-ms (long w)
                       :ratio ratio
                       :threshold thresh}]
                     [])})))))

(defn init-full-node-runtime-metrics
  "BIP-048 Wave 2.5 Patch 5 + §5.2 Slice A1-1 (Pure Sans-IO, Rule 4):
   Initializes the single-authority full-node root state map (metrics, status cache/rate-limiter,
   shutdown flag, scratch-buffer guard, off-heap attribution anchor, obs-router, defense-state,
   peer replication queue, passthrough registry, subnet policies, and persistence caches)."
  [{:keys [status-rate-limiter scratch-guard obs-router defense-state
           peer-replication-queue cold-blob-write-queue default-storage-metering payment-ledger]}]
  {:loop-lag-samples []
   :snapshot-encode-samples []
   :last-snapshot-encode-ms 0
   :snapshot-encode-cpu-ms 0
   :snapshot-encode-wall-ms 0
   :snapshot-encode-cpu-wall-ratio nil
   :cpu-throttle-suspected? false
   :last-snapshot-bytes 0
   :last-gc-pause-ms 0
   :http-5xx-count 0
   :heap-samples []
   :loop-sampler-started? false
   :os-telemetry nil
   :os-prev-cpu nil
   :os-threshold-state (init-os-threshold-state)
   :diagnostics {:event-loop-lag-high 0
                 :snapshot-encode-slow 0
                 :snapshot-shutdown-flush-skipped-fresh 0
                 :snapshot-orphan-tmp-cleaned 0
                 :agent-conn-idle-reaped 0
                 :ab-dedup-cache-hits 0
                 :ab-dedup-cache-misses 0
                 :host-cpu-throttle-detected 0
                 :peer-heartbeat-probe-backed-off 0
                 :peer-artifact-replicate-perm-rejected 0
                 :artifact-http-shed-peer-replication-paced 0
                 :cold-blob-write-queue-full 0}
   :ab-dedup-cache {:st-ab-bytes nil
                    :dc-total-ab-bytes nil
                    :measured-at-ms 0
                    :hits 0
                    :misses 0}
   :status-rate-limiter status-rate-limiter
   :status-snapshot-cache {:json nil :updated-at-ms 0}
   :poll-telemetry {:poll-count 0 :last-sample-ms 0 :last-heap-used 0}
   :validator-event-error-count 0
   :shutting-down? false
   :running-bundle-sha256 nil
   :scratch-guard scratch-guard
   :runtime-baseline-ab nil
   :post-gc-anchor {:last-post-gc-ab nil :last-post-gc-attr nil :last-gc-ms 0}
   :attr-gap-hysteresis-high? false
   :obs-router obs-router
   :defense-state defense-state
   :peer-replication-queue peer-replication-queue
   :peer-repl-drain-timer nil
   :peer-repl-drain-at-ms nil
   :peer-heartbeat-state {}
   :peer-repl-in-flight 0
   :peer-repl-last-admitted-ms 0
   :cold-blob-write-queue cold-blob-write-queue
   :active-subnet-policies {}
   :default-storage-metering default-storage-metering
   :payment-ledger payment-ledger
   :mesh-chunk-read-active 0
   :peer-mesh-chunk-handlers {}
   :passthrough-registry {:next-id 1
                          :active-pairs {}
                          :draining-order []
                          :active-timers 0}
   :last-saved-snapshots {}
   :validator-writer-atoms {}
   :anon-agent-id-seq 0})

(defn transition-full-node-runtime-metrics
  "BIP-048 Wave 2.5 Patch 5 (Pure Sans-IO, Rule 4):
   Pure state reducer for consolidated full-node runtime metrics & lifecycle flags."
  [state event]
  (let [st (or state (init-full-node-runtime-metrics {}))]
    (case (:type event)
      :poll-inc
      (update-in st [:poll-telemetry :poll-count] (fnil inc 0))

      :poll-sample
      (update st :poll-telemetry assoc
              :last-sample-ms (schema/long0 (:now-ms event))
              :last-heap-used (schema/long0 (:heap-used event)))

      :validator-event-error
      (update st :validator-event-error-count (fnil inc 0))

      :mark-shutting-down
      (assoc st :shutting-down? true)

      :cache-bundle-sha256
      (if (some? (:running-bundle-sha256 st))
        st
        (assoc st :running-bundle-sha256 (:sha256 event)))

      :cache-status-snapshot
      (assoc st :status-snapshot-cache
             {:json (:json event)
              :updated-at-ms (schema/long0 (:updated-at-ms event))})

      :set-attr-gap-hysteresis
      (assoc st :attr-gap-hysteresis-high? (boolean (:high? event)))

      :post-gc-anchor-reset
      (assoc st :post-gc-anchor
             {:last-post-gc-ab (schema/long0 (:ab event))
              :last-post-gc-attr (schema/long0 (:attr event))
              :last-gc-ms (schema/long0 (:now-ms event))})

      :post-gc-anchor-snap-down
      (let [cur (:post-gc-anchor st)
            cur-ab (:last-post-gc-ab cur)
            inc-ab (:ab event)]
        (if (and (number? inc-ab) (number? cur-ab) (< (long inc-ab) (long cur-ab)))
          (assoc st :post-gc-anchor
                 (assoc cur
                        :last-post-gc-ab (long inc-ab)
                        :last-post-gc-attr (schema/long0 (:attr event))))
          st))

      :sample-runtime-baseline-ab
      (let [cur (:runtime-baseline-ab st)
            now-ms (schema/long0 (:now-ms event))
            net-base (max 0 (- (schema/long0 (:current-ab event))
                               (schema/long0 (:app-buckets-bytes event))))
            measured (min 524288 net-base)]
        (cond
          (nil? cur)
          (assoc st :runtime-baseline-ab {:bytes measured :first-ms now-ms})

          (and (true? (:post-gc? event))
               (<= (- now-ms (schema/long0 (:first-ms cur))) 90000)
               (> measured (schema/long0 (:bytes cur))))
          (assoc-in st [:runtime-baseline-ab :bytes] measured)

          :else st))

      :ab-dedup-cache-hit
      (-> st
          (update-in [:ab-dedup-cache :hits] (fnil inc 0))
          (update :diagnostics update :ab-dedup-cache-hits (fnil inc 0)))

      :ab-dedup-cache-store
      (let [st-b (max 0 (schema/long0 (:st-ab-bytes event)))
            dc-b (max 0 (schema/long0 (:dc-total-ab-bytes event)))
            now-ms (schema/long0 (:now-ms event))]
        (-> st
            (update :ab-dedup-cache
                    (fn [c]
                      (-> (or c {:hits 0 :misses 0})
                          (assoc :st-ab-bytes st-b
                                 :dc-total-ab-bytes dc-b
                                 :measured-at-ms now-ms)
                          (update :misses (fnil inc 0)))))
            (update :diagnostics update :ab-dedup-cache-misses (fnil inc 0))))

      st)))

(defn sanitize-log-payload
  "Strips raw byte arrays (`bytes`, `Uint8Array`, Node `Buffer`) from logs and events,
   preserving `{:size_bytes ... :cid ... :media_type ...}` metadata (`BIP-018 Track 2`)."
  ([v] (sanitize-log-payload v nil))
  ([v {:keys [size-key cid-key media-type-key]
       :or {size-key :size_bytes cid-key :cid media-type-key :media_type}
       :as opts}]
   (let [raw-bytes? (fn [x] #?(:clj (bytes? x) :cljs (instance? js/Uint8Array x)))
         raw-len (fn [x] #?(:clj (alength ^bytes x) :cljs (.-length ^js x)))]
     (cond
       (raw-bytes? v)
       {size-key (raw-len v)}

       (map? v)
       (let [raw-bs (or (schema/safe-map-get v :blob/bytes)
                        (schema/safe-map-get v :bytes)
                        (schema/safe-map-get v "blob/bytes")
                        (schema/safe-map-get v "bytes"))]
         (if (and (some? raw-bs) (raw-bytes? raw-bs))
           (let [cid-val (or (schema/safe-map-get v :blob/cid) (schema/safe-map-get v :cid) (schema/safe-map-get v "cid"))
                 mt-val (or (schema/safe-map-get v :blob/media-type) (schema/safe-map-get v :media-type)
                            (schema/safe-map-get v :media_type) (schema/safe-map-get v "media_type"))]
             (cond-> {size-key (raw-len raw-bs)}
               cid-val (assoc cid-key cid-val)
               mt-val (assoc media-type-key mt-val)))
           (reduce-kv (fn [acc k val]
                        (if (contains? #{:bytes :blob/bytes "bytes" "blob/bytes"} k)
                          (if (raw-bytes? val)
                            (assoc acc size-key (raw-len val))
                            acc)
                          (assoc acc k (sanitize-log-payload val opts))))
                      {}
                      v)))

       (or (vector? v) (sequential? v))
       (mapv #(sanitize-log-payload % opts) v)

       :else v))))

(defn sample-runtime-baseline-ab
  "Pure BIP-028 Phase 4 runtime baseline ArrayBuffer tracker (`cap-bytes` = 393216 light / 524288 full).
   Returns `[next-state bytes]`."
  [cur current-ab app-buckets-bytes cap-bytes now-ms post-gc?]
  (let [net-base (max 0 (- (schema/long0 current-ab) (schema/long0 app-buckets-bytes)))
        measured (min (long cap-bytes) net-base)]
    (cond
      (nil? cur)
      [{:bytes measured :first-ms now-ms} measured]

      (and post-gc?
           (<= (- (long now-ms) (schema/long0 (:first-ms cur))) 90000)
           (> measured (schema/long0 (:bytes cur))))
      [(assoc cur :bytes measured) measured]

      :else
      [cur (schema/long0 (:bytes cur))])))

;; =============================================================================
;; State Root, Persistence Sanitizer, Telemetry, Memory Accounting, & Guards
;; (Consolidated from deleted `bitecho.state.root` in BIP-081 W2)
;; =============================================================================

(def default-max-waiters
  "Default global maximum concurrent HTTP long-poll waiters."
  512)

(def default-max-agent-conns
  "Default hard cap on active concurrent agent connections."
  256)

(def default-max-chunk-handlers
  "Default hard cap on in-flight mesh chunk handlers."
  256)

(def default-max-ingress-peers
  "Default hard cap on concurrent light-node ingress peer connections."
  128)

(def default-max-p2p-peers
  "Default hard cap on concurrent light-node / browser P2P peer connections."
  128)

(defn utf8-byte-length
  "Returns the exact UTF-8 encoded byte length of string `s` across JVM, Node, and Browser
   (never UTF-16 code-unit count, closing Axiom BIP-028 Phase 1 SMTP flag)."
  [s]
  (let [s-str (if (nil? s) "" (str s))]
    #?(:clj (alength (.getBytes s-str java.nio.charset.StandardCharsets/UTF_8))
       :cljs (if (exists? js/TextEncoder)
               (.-length (.encode (js/TextEncoder.) s-str))
               (.-byteLength (.from js/Buffer s-str "utf8"))))))

(defn defense-sources-registry-spec
  "BIP-030 §2.1.1 / BIP-028: Canonical 3-question bounded resource-registry spec for
   `:core/defense` `:sources` tracking table."
  ([]
   (defense-sources-registry-spec 4096))
  ([max-entries]
   {:registry/name :defense/sources
    :registry/bound {:max-entries (max 1 (long (or max-entries 4096)))}
    :registry/reaper :evict-one-source-anti-amnesia
    :registry/destroy! :clear-defense-sources}))

(defn init-light-runtime-telemetry
  "Shared default runtime telemetry map for JVM and Node.js light-node roots."
  [cache-index cache-budget-bytes events-log-max-bytes]
  {:state-save-ms [] :ctl-ms [] :event-loop-lag-ms [] :state-bytes 0
   :events-log-bytes 0 :events-log-max-bytes events-log-max-bytes
   :cache-budget-bytes cache-budget-bytes :cache-index cache-index
   :loop-sampler-started? false :warn-thresholds default-latency-thresholds
   :diagnostics {}})

(defn init-state-root
  "Creates the canonical flat (2-3 level deep) namespaced Unified State Root map
   separating `:core/*` (pure serializable state) from `:shell/*` (live handles,
   registries, telemetry, timers, persistence sanitizer)."
  ([]
   (init-state-root nil))
  ([opts]
   {:core/validator {}
    :core/subnet {}
    :core/relay {}
    :core/defense {}
    :shell/meta {:node-id (:node-id opts)
                 :runtime (or (:runtime opts) :full-node)}
    :shell/http {:conn nil
                 :waiters {}
                 :passthrough-pairs {}
                 :registries {}}
    :shell/mesh {:agent-conns {}
                 :peer-conns {}
                 :peer-ice-pwds {}
                 :chunk-handlers {}
                 :registries {}}
    :shell/persistence {:writers {}
                        :last-saved {}
                        :sanitizer nil}
    :shell/telemetry {:metrics {}
                      :os {}
                      :diagnostics {:telemetry-source-missing 0
                                    :missing-sources []}}
    :shell/timers {}
    :shell/registries {:defense/sources (defense-sources-registry-spec
                                          (or (:max-defense-sources opts) 4096))}}))

(defn valid-registry-spec?
  "Returns true iff `spec` answers all 3 mandatory resource-registry questions:
   `:registry/name`, `:registry/bound` (with positive `:max-entries` or `:max-bytes`),
   `:registry/reaper` (non-nil), and `:registry/destroy!` (non-nil)."
  [spec]
  (and (map? spec)
       (keyword? (:registry/name spec))
       (let [b (:registry/bound spec)]
         (and (map? b)
              (or (and (number? (:max-entries b)) (pos? (long (:max-entries b))))
                  (and (number? (:max-bytes b)) (pos? (long (:max-bytes b)))))))
       (some? (:registry/reaper spec))
       (some? (:registry/destroy! spec))))

(defn register-resource-registry
  "Purely registers a `:shell/*` resource registry in `(:shell/registries root)` after
   verifying the 3-question contract (`:registry/bound`, `:registry/reaper`, `:registry/destroy!`).
   Returns `[new-root effects]` with a counted `:diagnose` effect on contract violation."
  [root spec]
  (if (valid-registry-spec? spec)
    [(assoc-in root [:shell/registries (:registry/name spec)] spec) []]
    [root [{:fx/type :fx/diagnose
            :reason :invalid-registry-spec
            :registry-name (when (map? spec) (:registry/name spec))}]]))

(defn register-persistence-sanitizer
  "Registers a pure persistence sanitizer fn on `root` under `[:shell/persistence :sanitizer]`."
  [root sanitize-fn]
  (assoc-in root [:shell/persistence :sanitizer] sanitize-fn))

(def ^:const default-offheap-attribution-gap-pct-threshold
  "BIP-028 Phase 4: Maximum acceptable unattributed ArrayBuffer percentage (5.0%) before
   emitting Rule 5 `:offheap-attribution-gap-high` diagnostic."
  5.0)

(def ^:const default-offheap-attribution-gap-reset-pct
  "BIP-028 Phase 4 (Axiom L1): Hysteresis reset threshold (3.0%) for `:offheap-attribution-gap-high`."
  3.0)

(defn evaluate-attribution-gap-hysteresis
  "BIP-028 Phase 4 (Axiom L1): Pure hysteresis gate for `:offheap-attribution-gap-high`.
   Triggers when `unattr-pct > 5.0` and `prev-high?` is false; resets when `unattr-pct <= 3.0`."
  [prev-high? unattr-pct]
  (let [pct (double (or unattr-pct 0.0))
        was-high? (boolean prev-high?)]
    (cond
      (and (not was-high?) (> pct default-offheap-attribution-gap-pct-threshold))
      {:high? true :emit-diag? true}

      (and was-high? (<= pct default-offheap-attribution-gap-reset-pct))
      {:high? false :emit-diag? false}

      :else
      {:high? was-high? :emit-diag? false})))

(defn compute-v8-pending-gc-ab-bytes
  "BIP-028 Phase 4 (Axiom L4): Pure calculation of transient uncollected V8 ArrayBuffer bytes
   between periodic post-GC anchors (`last-post-gc-ab`, `last-post-gc-attr`).
   Returns `0` (fail-closed) when no post-GC anchor exists (e.g. `--expose-gc` unavailable).
   Never masks a real retained leak: any bytes surviving the next periodic GC raise
   `last-post-gc-ab`, resetting `v8-pending-gc-ab-bytes` to `0` so `unattributed` spikes."
  [current-ab current-attr {:keys [last-post-gc-ab last-post-gc-attr]}]
  (if (and (number? current-ab) (number? last-post-gc-ab))
    (let [ab-delta (- (long current-ab) (long last-post-gc-ab))
          attr-growth (max 0 (- (schema/long0 current-attr) (schema/long0 last-post-gc-attr)))]
      (max 0 (- ab-delta attr-growth)))
    0))

(defn init-scratch-buffer-guard
  "BIP-028 Phase 4 §2.1: Single-authority generation-tagged guard for reusable Fressian
   snapshot scratch buffers. Prevents overlapping async flushes from mutating an in-flight
   zero-copy `.subarray` view (zero torn writes)."
  []
  {:in-flight? false
   :generation 0
   :busy-fallbacks 0
   :stale-releases 0})

(defn transition-scratch-buffer-guard
  "BIP-028 Phase 4 §2.1: Pure reducer `(transition-scratch-buffer-guard state event) -> [new-state result effects]`.
   Supports `:acquire-scratch` and `:release-scratch` (`:generation`)."
  [state event]
  (let [st (or state (init-scratch-buffer-guard))]
    (case (:type event)
      :acquire-scratch
      (if (:in-flight? st)
        [(update st :busy-fallbacks (fnil inc 0))
         {:acquired? false :generation (:generation st)}
         [{:fx/type :fx/diagnose
           :reason :snapshot-scratch-busy-fallback
           :active-generation (:generation st)}]]
        (let [next-gen (inc (schema/long0 (:generation st)))]
          [(assoc st :in-flight? true :generation next-gen)
           {:acquired? true :generation next-gen}
           []]))

      :release-scratch
      (let [gen (:generation event)]
        (if (and (:in-flight? st) (= gen (:generation st)))
          [(assoc st :in-flight? false)
           {:released? true :generation gen}
           []]
          [(update st :stale-releases (fnil inc 0))
           {:released? false :generation (:generation st)}
           [{:fx/type :fx/diagnose
             :reason :stale-scratch-buffer-release
             :event-generation gen
             :current-generation (:generation st)}]]))

      [st {:ok? false} [{:fx/type :fx/diagnose
                         :reason :unknown-scratch-guard-event
                         :event-type (:type event)}]])))

(defn compute-memory-accounting
  "BIP-028 §3.3 & Phase 4 ('Every Memory Byte Accounted For'):
   Computes exact `:attributed-array-buffers-bytes`, `:unattributed-array-buffers-bytes`,
   `:unattributed-ab-pct`, `:unattributed-rss-bytes-heuristic`, and Rule 5 `:effects`
   (`:offheap-attribution-gap-high` when `unattributed-ab-pct > 5.0`).
   Returns `nil` (NEVER `0`) plus `:missing-sources` whenever a required source is absent."
  [memory attribution]
  (let [ab (:array-buffers-bytes memory)
        rss (:rss-bytes memory)
        heap-tot (:heap-total-bytes memory)
        ext (:external-bytes memory)
        nn (fn [k] (max 0 (schema/long0 (get attribution k))))
        hot (nn :hot-blob-cache-bytes)
        relay (nn :relay-queue-bytes)
        dc-q (nn :datachannel-queue-bytes)
        scratch (nn :snapshot-scratch-ab-bytes)
        st-ab (nn :state-machine-ab-bytes)
        dc-sess (nn :datachannel-session-ab-bytes)
        tls-ab (nn :tls-http-static-ab-bytes)
        raw-base (nn :node-runtime-baseline-ab-bytes)
        clamped-base (if (number? ab) (min raw-base (max 0 (long ab))) raw-base)
        pending-gc (nn :v8-pending-gc-ab-bytes)
        attributed (+ hot relay dc-q scratch st-ab dc-sess tls-ab clamped-base)
        missing (cond-> []
                  (not (number? ab)) (conj :memory/array-buffers-bytes)
                  (not (number? rss)) (conj :memory/rss-bytes)
                  (not (number? heap-tot)) (conj :memory/heap-total-bytes)
                  (not (number? ext)) (conj :memory/external-bytes))
        unattr-ab (when (number? ab)
                    (max 0 (- (long ab) attributed pending-gc)))
        unattr-pct (when (number? ab)
                     (if (pos? (long ab))
                       (let [raw-pct (* 10000.0 (/ (double unattr-ab) (double (long ab))))]
                         (/ #?(:clj (double (Math/round raw-pct))
                               :cljs (js/Math.round raw-pct))
                            100.0))
                       0.0))
        unattr-rss (when (and (number? rss) (number? heap-tot) (number? ext))
                     (- (long rss) (+ (long heap-tot) (long ext))))
        effects (if (and (number? unattr-pct)
                         (> (double unattr-pct) default-offheap-attribution-gap-pct-threshold))
                  [{:fx/type :fx/diagnose
                    :reason :offheap-attribution-gap-high
                    :unattributed-ab-pct unattr-pct
                    :unattributed-array-buffers-bytes unattr-ab
                    :array-buffers-bytes (long ab)
                    :threshold-pct default-offheap-attribution-gap-pct-threshold}]
                  [])]
    {:attributed-array-buffers-bytes attributed
     :unattributed-array-buffers-bytes unattr-ab
     :unattributed-ab-pct unattr-pct
     :v8-pending-gc-ab-bytes pending-gc
     :node-runtime-baseline-ab-bytes clamped-base
     :unattributed-rss-bytes-heuristic unattr-rss
     :missing-sources missing
     :effects effects}))

;; =============================================================================
;; BIP-033 PR 1: Orphan State-Tmp Classification & Events-Log Mirroring Filter
;; =============================================================================

(defn classify-orphan-state-tmps
  "Pure helper (BIP-033 Item 1). Given the base state filename (e.g. `\"state.fressian\"`) and
   a sequence of filenames in the state directory, returns the subset that are orphaned
   barrier/atomic-write temporary files (`<base>.barrier.<ts>.tmp`, `<base>.barrier.tmp`,
   `<base>.tmp-*`), never matching the live state file, `.good`, `.bak`, or lock files."
  [base-filename dir-entries]
  (let [base (str (or base-filename "state.fressian"))
        barrier-exact (str base ".barrier.tmp")
        barrier-prefix (str base ".barrier.")
        tmp-prefix (str base ".tmp-")]
    (vec (filter (fn [fname]
                   (and (string? fname)
                        (or (= fname barrier-exact)
                            (and (str/starts-with? fname barrier-prefix)
                                 (str/ends-with? fname ".tmp"))
                            (str/starts-with? fname tmp-prefix))))
                 (or dir-entries [])))))

(defn mirror-to-events-log?
  "Pure helper (BIP-033 Item 4). Returns true iff `payload` is an asynchronous daemon event
   (carrying an `\"event\"` or `:event` key) that should be appended to `events.jsonl`.
   Synchronous `ctl` request/response maps (e.g. `ctl inbox --peek`) return false so they
   are never mirrored into `events.jsonl`."
  [payload]
  (boolean (and (map? payload)
                (or (some? (get payload "event"))
                    (some? (get payload :event))))))

(defn build-v8-memory-attribution
  "Pure shared V8 memory & off-heap attribution builder for Node.js light & full nodes."
  [{:keys [mem-raw buckets gc-anchor gc-attr-mode heap-spaces]}]
  (let [app-sum (reduce + 0 (vals buckets))
        ab (when mem-raw (schema/long0 (:array-buffers-bytes mem-raw)))
        base-eff (let [b (schema/long0 (:node-runtime-baseline-ab-bytes buckets))]
                   (if mem-raw (min b (max 0 (- ab (- app-sum b)))) b))
        pending-gc (compute-v8-pending-gc-ab-bytes ab (+ (- app-sum (schema/long0 (:node-runtime-baseline-ab-bytes buckets))) base-eff) gc-anchor)
        acct (when mem-raw
               (compute-memory-accounting mem-raw (assoc buckets
                                                         :node-runtime-baseline-ab-bytes base-eff
                                                         :v8-pending-gc-ab-bytes pending-gc)))]
    {:mem-acct acct
     :memory (when mem-raw
               (cond-> {:rss_bytes (:rss-bytes mem-raw)
                        :heap_used_bytes (:heap-used-bytes mem-raw)
                        :heap_total_bytes (:heap-total-bytes mem-raw)
                        :external_bytes (:external-bytes mem-raw)
                        :array_buffers_bytes (:array-buffers-bytes mem-raw)}
                 (seq heap-spaces) (assoc :heap_spaces heap-spaces)))
     :off-heap-attribution
     (when acct
       (merge {:relay-queue-bytes 0 :datachannel-queue-bytes 0}
              buckets
              {:gc-attribution-mode gc-attr-mode
               :array-buffers-bytes (:array-buffers-bytes mem-raw)
               :external-bytes (:external-bytes mem-raw)}
              (select-keys acct [:node-runtime-baseline-ab-bytes :v8-pending-gc-ab-bytes
                                 :attributed-array-buffers-bytes :unattributed-array-buffers-bytes
                                 :unattributed-ab-pct :unattributed-rss-bytes-heuristic])))}))
