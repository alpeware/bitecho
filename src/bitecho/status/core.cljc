(ns bitecho.status.core
  "Single Canonical Sans-IO `ctl/status` & `/statusz` Renderer (BIP-022 Stage B, Row 4;
   Rules 2, 4, 5).
   Shared identically by Browser, Node.js Light, JVM Light, and Full Node shells.
   Uses `safe-map-get` throughout to prevent CLJS `sorted-map` `CompareError` on
   string-keyed maps (such as `:petnames`)."
  (:require [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.sync.core :as sync-core]
            [clojure.string :as str]))

(def status-schema-version
  "Canonical BIP-022 Stage B status wire schema version."
  "bitecho.status/v1")

(def ^:private default-unacked-age-threshold-ms 30000)
(def ^:private default-delivery-ring-max-entries 200)

(defn safe-map-get
  "CLJS-safe map lookup that never throws `CompareError` when probing a string-keyed
   `sorted-map` (e.g. `:petnames`) with a keyword key or vice versa."
  ([m k] (safe-map-get m k nil))
  ([m k not-found]
   (if (map? m)
     (try
       (get m k not-found)
       (catch #?(:clj Exception :cljs :default) _
         not-found))
     not-found)))

(defn- kw-or-str->name
  [v default-str]
  (cond
    (keyword? v) (name v)
    (symbol? v) (name v)
    (and (string? v) (not (str/blank? v))) v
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
  (when (and (string? pubkey) (map? (safe-map-get state :petnames)))
    (some (fn [[pname pk]]
            (when (= pk pubkey) (str pname)))
          (safe-map-get state :petnames))))

(defn- compute-unacked-aged-count
  [state now-ms]
  (let [now (long (or now-ms 0))
        thresh (long (or (safe-map-get state :unacked-age-threshold-ms) default-unacked-age-threshold-ms))
        sessions (safe-map-get state :sessions)]
    (if (and (pos? now) (map? sessions))
      (reduce (fn [acc [_ s]]
                (let [outbox (safe-map-get s :outbox)]
                  (if (map? outbox)
                    (+ acc
                       (count (filter (fn [[_ entry]]
                                        (let [ts (long (or (safe-map-get entry :sent-at-ms)
                                                           (safe-map-get entry :timestamp-ms)
                                                           0))]
                                          (and (pos? ts) (>= (- now ts) thresh))))
                                      outbox)))
                    acc)))
              0
              sessions)
      0)))

(defn- normalize-security-flags
  [state runtime-ctx]
  (let [provided (safe-map-get runtime-ctx :security-flags)
        ptr-ov (safe-map-get state :config-pointer-env2-override)
        explicit-keys (set (or (safe-map-get state :envelope-v2-explicit-cli-keys) #{}))
        cli-env2 (cond-> {}
                   (some? (safe-map-get state :envelope-v2-read?))
                   (assoc :envelope-v2-read? (boolean (safe-map-get state :envelope-v2-read?)))
                   (some? (safe-map-get state :envelope-v2-emit?))
                   (assoc :envelope-v2-emit? (boolean (safe-map-get state :envelope-v2-emit?)))
                   (some? (safe-map-get state :envelope-v2-pin-enforce?))
                   (assoc :envelope-v2-pin-enforce? (boolean (safe-map-get state :envelope-v2-pin-enforce?))))
        eff-env2 (flags/resolve-effective-envelope-v2-policy
                  cli-env2
                  (cond-> {:explicit-cli-keys explicit-keys}
                    (map? ptr-ov) (assoc :config-pointer-override ptr-ov)))
        eff-read? (if (some? (:envelope-v2-read? eff-env2))
                    (boolean (:envelope-v2-read? eff-env2))
                    true)
        eff-emit? (if (some? (:envelope-v2-emit? eff-env2))
                    (boolean (:envelope-v2-emit? eff-env2))
                    true)
        eff-pin-enf? (if (some? (:envelope-v2-pin-enforce? eff-env2))
                       (boolean (:envelope-v2-pin-enforce? eff-env2))
                       true)
        base-echo (if (map? provided)
                    (let [b (if (contains? provided :keystore-security-tier)
                              provided
                              (flags/build-security-flags-echo provided))]
                      (if (map? ptr-ov)
                        (assoc b
                               :envelope-v2-read? eff-read?
                               :envelope-v2-emit? eff-emit?
                               :envelope-v2-pin-enforce? eff-pin-enf?)
                        b))
                    (flags/build-security-flags-echo
                     {:subnet-id (or (safe-map-get state :subnet-id) "global")
                      :subnet-id-overridden? (boolean (safe-map-get state :subnet-id-overridden? false))
                      :trusted-dac-anchors (safe-map-get state :trusted-dac-anchors)
                      :trusted-dac-anchors-provenance (safe-map-get state :trusted-dac-anchors-provenance)
                      :trusted-deploy-authorities (safe-map-get state :trusted-deploy-authorities)
                      :pin-version (safe-map-get state :pin-version)
                      :auto-update-pointer (safe-map-get state :auto-update-pointer)
                      :keystore-security-tier (or (safe-map-get state :keystore-security-tier) :ephemeral-memory)
                      :principal-id (safe-map-get state :principal-id)
                      :sig-alg (safe-map-get state :sig-alg)
                      :require-pqc-identity? (boolean (safe-map-get state :require-pqc-identity? false))
                      :require-pqc? (boolean (safe-map-get state :require-pqc? false))
                      :require-pqc-validator-qc? (boolean (safe-map-get state :require-pqc-validator-qc? false))
                      :validator-pqc-qc-ready? (boolean (safe-map-get state :validator-pqc-qc-ready? false))
                      :envelope-v2-read? eff-read?
                      :envelope-v2-emit? eff-emit?
                      :envelope-v2-pin-enforce? eff-pin-enf?
                      :cell-shadow-mode (or (safe-map-get runtime-ctx :cell-shadow-mode)
                                            (safe-map-get state :cell-shadow-mode)
                                            (safe-map-get (safe-map-get state :config) :cell-shadow-mode)
                                            (safe-map-get (safe-map-get state :cell-shadow) :mode)
                                            :disabled)}))
        wire (flags/security-flags->wire base-echo)]
    (assoc wire
           "subnet_override" (boolean (get wire "subnet_id_overridden"))
           "keystore_tier" (get wire "keystore_security_tier"))))

(defn- normalize-lock-status
  [lock-state]
  (let [ls (when (map? lock-state) lock-state)
        role (kw-or-str->name (or (safe-map-get ls :role) (safe-map-get ls "role")) "unlocked")
        lock-id (or (safe-map-get ls :lock-id) (safe-map-get ls "lock_id"))
        holder-pid (or (safe-map-get ls :holder-pid) (safe-map-get ls "holder_pid"))
        gen (max 0 (long (or (safe-map-get ls :generation) (safe-map-get ls "generation") 0)))
        reclaimed? (boolean (or (safe-map-get ls :reclaimed-stale-lock?)
                                (safe-map-get ls "reclaimed_stale_lock")
                                false))]
    {"role" role
     "lock_id" lock-id
     "holder_pid" holder-pid
     "generation" gen
     "reclaimed_stale_lock" reclaimed?}))

(defn- normalize-sync-status
  [state sync-state]
  (let [ss (when (map? sync-state) sync-state)
        tracker (safe-map-get state :auto-sync-stall-tracker)
        st-diags (safe-map-get state :diagnostics)
        ss-diags (safe-map-get ss :diagnostics)
        enabled? (if (and ss (contains? ss :enabled?)) (boolean (safe-map-get ss :enabled?)) true)
        interval-ms (max sync-core/min-sync-interval-ms
                         (long (or (when ss (sync-core/effective-interval-ms ss))
                                   sync-core/default-sync-interval-ms)))
        in-flight? (boolean (safe-map-get ss :in-flight? false))
        sync-gen (max 0 (long (or (safe-map-get ss :generation) 0)))
        fin-ep (max 0 (long (or (safe-map-get ss :last-finalized-epoch)
                                (safe-map-get tracker :last-finalized-epoch)
                                (safe-map-get (safe-map-get state :account) :finalized-epoch)
                                (safe-map-get state :epoch)
                                0)))
        stalled? (if (and ss (contains? ss :stalled?))
                   (boolean (safe-map-get ss :stalled?))
                   (boolean (safe-map-get tracker :stalled? false)))
        stall-dur (max 0 (long (or (when (and ss (contains? ss :stall-duration-ms))
                                     (safe-map-get ss :stall-duration-ms))
                                   (safe-map-get tracker :stall-duration-ms)
                                   0)))
        stall-thresh (max 1 (long (or (safe-map-get ss :stall-threshold-ms)
                                      sync-core/default-stall-threshold-ms)))
        stalled-cnt (max 0 (long (max (long (or (safe-map-get ss-diags :auto-sync-stalled)
                                                (safe-map-get ss-diags :finalized-epoch-stalled)
                                                0))
                                      (long (or (safe-map-get st-diags :auto-sync-stalled)
                                                (safe-map-get st-diags :finalized-epoch-stalled)
                                                0)))))
        last-err (or (safe-map-get ss :last-error)
                     (safe-map-get state :auto-sync-last-error)
                     (safe-map-get st-diags :auto-sync-last-error))
        last-adv (or (safe-map-get ss :last-advanced-ms)
                     (safe-map-get tracker :last-advanced-ms))]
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
     "last_advanced_ms" last-adv}))

(defn- normalize-diagnostics
  [state runtime-ctx phase-str eff-gen last-err]
  (let [st-diags (or (safe-map-get state :diagnostics) {})
        conn (safe-map-get runtime-ctx :conn)
        conn-diags (or (safe-map-get conn :diagnostics)
                       (safe-map-get state :conn-diagnostics)
                       {})
        sync-diags (or (safe-map-get (safe-map-get runtime-ctx :sync-state) :diagnostics) {})
        lock-diags (or (safe-map-get (safe-map-get runtime-ctx :lock-state) :diagnostics) {})
        mesh-summary (safe-map-get runtime-ctx :mesh-summary)
        extra-merged (merge (map->snake-str-map st-diags)
                            (map->snake-str-map conn-diags)
                            (map->snake-str-map sync-diags)
                            (map->snake-str-map lock-diags))
        dropped (+ (long (or (safe-map-get mesh-summary :dropped)
                             (safe-map-get conn-diags :dropped)
                             0))
                   (long (or (safe-map-get st-diags :dropped) 0)))
        ignored-stale (+ (long (or (safe-map-get mesh-summary :ignored-stale)
                                   (safe-map-get conn-diags :ignored-stale)
                                   0))
                         (long (or (safe-map-get sync-diags :ignored-stale) 0))
                         (long (or (safe-map-get lock-diags :ignored-stale) 0))
                         (long (or (safe-map-get st-diags :ignored-stale) 0)))
        auto-sync-stalled (max (long (or (safe-map-get sync-diags :auto-sync-stalled) 0))
                               (long (or (safe-map-get st-diags :auto-sync-stalled) 0))
                               (long (or (safe-map-get st-diags :finalized-epoch-stalled) 0)))
        fin-ep-stalled (max (long (or (safe-map-get sync-diags :finalized-epoch-stalled) 0))
                            (long (or (safe-map-get st-diags :finalized-epoch-stalled) 0))
                            (long (or (safe-map-get conn-diags :finalized-epoch-stalled) 0))
                            auto-sync-stalled)
        auto-sync-failed (max (long (or (safe-map-get sync-diags :auto-sync-failed) 0))
                              (long (or (safe-map-get conn-diags :auto-sync-failed) 0))
                              (long (or (safe-map-get st-diags :auto-sync-failed) 0)))
        dup-rejected (max (long (or (safe-map-get lock-diags :duplicate-serve-instance-rejected) 0))
                          (long (or (safe-map-get st-diags :duplicate-serve-instance-rejected) 0)))
        stale-reclaimed (max (long (or (safe-map-get lock-diags :stale-serve-lock-reclaimed) 0))
                             (long (or (safe-map-get st-diags :stale-serve-lock-reclaimed) 0)))
        tab-handoff (max (long (or (safe-map-get lock-diags :browser-tab-leader-handoff) 0))
                         (long (or (safe-map-get st-diags :browser-tab-leader-handoff) 0)))]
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
                (or (pos? (long (or open-count 0)))
                    relay-fallback?
                    (= :open phase)
                    (= :connected phase)))))

(defn count-open-sessions
  "Pure helper (BIP-033 Item 8). Counts encrypted sessions whose `:state` is open/active/established."
  [sessions-map]
  (if (map? sessions-map)
    (count (filter (fn [[_ s]]
                     (let [st-val (safe-map-get s :state)
                           st-name (kw-or-str->name st-val "")]
                       (contains? #{"open" "established" "active"} st-name)))
                   sessions-map))
    0))

(defn record-auto-update-check
  "Pure helper (BIP-033 Item 5 / M2). Updates `:last-check-ms` monotonically and sets or clears
   `:last-error` on an auto-updater telemetry map after each poll tick or fetch attempt."
  [au-map now-ms error-str]
  (let [base (if (map? au-map) au-map {})
        prev-ms (long (or (safe-map-get base :last-check-ms) 0))
        cur-ms (if (number? now-ms) (long now-ms) prev-ms)
        err-val (when (and (some? error-str) (not (str/blank? (str error-str))))
                  (str error-str))]
    (assoc base
           :last-check-ms (max prev-ms cur-ms)
           :last-error err-val)))

(defn normalize-auto-update-wire
  "Pure helper (BIP-033 Item 5). Builds the explicit `auto_update` visibility block for `ctl status`."
  [st rctx]
  (let [au (or (safe-map-get rctx :auto-update)
               (safe-map-get st :auto-update)
               {})
        pointer (or (safe-map-get au :pointer)
                    (safe-map-get au "pointer")
                    (safe-map-get st :auto-update-pointer))
        enabled? (boolean (if (contains? au :enabled?)
                            (safe-map-get au :enabled?)
                            (if (contains? au "enabled")
                              (safe-map-get au "enabled")
                              (boolean (and (string? pointer) (not (str/blank? pointer)))))))
        auth-count (max 0 (long (or (safe-map-get au :trusted-authorities-count)
                                    (safe-map-get au "trusted_authorities_count")
                                    (count (or (safe-map-get au :trusted-authorities)
                                               (safe-map-get st :trusted-deploy-authorities)
                                               [])))))
        last-check (or (safe-map-get au :last-check-ms)
                       (safe-map-get au "last_check_ms"))
        last-err (or (safe-map-get au :last-error)
                     (safe-map-get au "last_error"))
        disabled-reason (when-not enabled?
                          (or (safe-map-get au :disabled-reason)
                              (safe-map-get au "disabled_reason")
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
                       v-phase (when (map? v) (safe-map-get v :phase))
                       open-flag (if (map? v) (safe-map-get v :open? ::missing) ::missing)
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
        raw-phase (safe-map-get c :phase)
        conn-open? (boolean (or (true? (safe-map-get c :ok?))
                                (= :open raw-phase)
                                (= :connected raw-phase)
                                (= "open" raw-phase)
                                (= "connected" raw-phase)))
        vid-raw (safe-map-get c :validator-id)
        tr-raw (safe-map-get c :transport)
        vid-str (or (kw-or-str->name vid-raw nil)
                    (kw-or-str->name tr-raw nil))
        relay-conn? (boolean (and conn-open?
                                  (or (= :http-relay vid-raw)
                                      (= :http-relay tr-raw)
                                      (= "http-relay" vid-str))))
        conn-peer (when conn-open?
                    (if (and (string? vid-str) (not (str/blank? vid-str)))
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
        diag (safe-map-get c :diagnostics)
        last-err (or (safe-map-get c :last-error)
                     (safe-map-get diag :last-error)
                     (safe-map-get diag :last_error))
        eff-phase (or raw-phase (if (seq open-peers) :open :down))]
    {:phase eff-phase
     :generation (max 0 (long (or (safe-map-get c :generation) 0)))
     :last-error last-err
     :dropped (max 0 (long (or (safe-map-get c :dropped) 0)))
     :ignored-stale (max 0 (long (or (safe-map-get c :ignored-stale) 0)))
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
        runtime-str (kw-or-str->name (safe-map-get rctx :runtime) "nodejs")
        now-ms (long (or (safe-map-get rctx :now-ms) (safe-map-get st :now-ms) 0))
        conn (safe-map-get rctx :conn)
        mesh-summary (or (safe-map-get rctx :mesh-summary)
                         (when (and conn (not= "browser" runtime-str))
                           (derive-node-mesh-summary {:conn conn
                                                      :p2p-peers (safe-map-get rctx :p2p-peers)
                                                      :ingress-peers (safe-map-get rctx :ingress-peers)})))
        lock-state (safe-map-get rctx :lock-state)
        sync-state (safe-map-get rctx :sync-state)
        lock-wire (normalize-lock-status lock-state)
        sync-wire (normalize-sync-status st sync-state)
        is-secondary? (= "secondary" (get lock-wire "role"))
        has-live-ctx? (boolean (or conn mesh-summary))
        mesh-open-peers (vec (or (safe-map-get mesh-summary :open-peers) []))
        p2p-rctx-peers (vec (keep (fn [p]
                                    (cond
                                      (string? p) p
                                      (map? p) (or (safe-map-get p :peer) (safe-map-get p "peer"))
                                      :else nil))
                                  (or (safe-map-get rctx :p2p-open-peers) [])))
        user-disconnected? (true? (or (safe-map-get rctx :user-disconnected?)
                                      (safe-map-get mesh-summary :user-disconnected?)))
        p2p-sess-peers (if user-disconnected?
                         []
                         (vec (keep (fn [[_ s]]
                                      (when (true? (safe-map-get (safe-map-get s :p2p) :connected?))
                                        (safe-map-get s :peer)))
                                    (or (safe-map-get st :sessions) {}))))
        open-peers (if user-disconnected?
                     []
                     (vec (distinct (concat mesh-open-peers p2p-rctx-peers p2p-sess-peers))))
        dialing-peers (if user-disconnected?
                        []
                        (vec (or (safe-map-get mesh-summary :dialing-peers) [])))
        closed-peers (vec (or (safe-map-get mesh-summary :closed-peers) []))
        open-count (if user-disconnected?
                     0
                     (if (or (some? mesh-summary) (seq open-peers))
                       (count open-peers)
                       (long (or (safe-map-get rctx :mesh-open-peers)
                                 (safe-map-get st :mesh-open-peers)
                                 0))))
        relay-fallback? (if user-disconnected?
                          false
                          (if (some? mesh-summary)
                            (boolean (safe-map-get mesh-summary :relay-fallback-active? false))
                            (boolean (or (safe-map-get rctx :relay-fallback-active?)
                                         (safe-map-get st :relay-fallback-active?)
                                         false))))
        sessions-map (or (safe-map-get st :sessions) {})
        session-open-count (if user-disconnected? 0 (count-open-sessions sessions-map))
        degraded? (and (not user-disconnected?)
                       (boolean (or (safe-map-get mesh-summary :degraded?)
                                    (= :degraded (safe-map-get conn :phase))
                                    false)))
        raw-phase-base (cond
                         user-disconnected? :closed
                         is-secondary? :standby
                         (some? (safe-map-get mesh-summary :phase)) (safe-map-get mesh-summary :phase)
                         (some? (safe-map-get conn :phase)) (safe-map-get conn :phase)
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
        eff-gen (max 0 (long (or (safe-map-get mesh-summary :generation)
                                 (safe-map-get conn :generation)
                                 (get lock-wire "generation")
                                 0)))
        diag-last-err (if has-live-ctx?
                        (or (safe-map-get mesh-summary :last-error)
                            (safe-map-get (safe-map-get conn :diagnostics) :last-error)
                            (safe-map-get (safe-map-get conn :diagnostics) :last_error)
                            (safe-map-get conn :last-error))
                        (safe-map-get st :connection-error))
        connected? (cond
                     user-disconnected? false
                     is-secondary? false
                     (contains? rctx :connected?) (boolean (safe-map-get rctx :connected?))
                     has-live-ctx? (boolean (or (pos? open-count)
                                                relay-fallback?
                                                (pos? session-open-count)
                                                (= :open raw-phase)
                                                (= :connected raw-phase)))
                     :else (boolean (safe-map-get st :connected? false)))
        conn-err (if has-live-ctx?
                   (if (and (not degraded?)
                            (or connected? (= :open raw-phase) (= :connected raw-phase)))
                     nil
                     (or (safe-map-get conn :error)
                         diag-last-err))
                   (safe-map-get st :connection-error))
        sync-stalled? (boolean (get sync-wire "stalled"))
        transport-healthy? (cond
                             is-secondary? false
                             (contains? rctx :transport-healthy?) (boolean (safe-map-get rctx :transport-healthy?))
                             has-live-ctx? (compute-transport-healthy?
                                            {:connected? connected?
                                             :degraded? degraded?
                                             :sync-stalled? sync-stalled?
                                             :open-count open-count
                                             :relay-fallback? relay-fallback?
                                             :phase raw-phase})
                             :else (if (contains? st :transport-healthy?)
                                     (boolean (safe-map-get st :transport-healthy?))
                                     (and connected? (nil? conn-err))))
        diagnostics (normalize-diagnostics st rctx phase-str eff-gen diag-last-err)
        inbox-items (or (safe-map-get st :inbox) [])
        sessions-summary (vec (for [[_ s] sessions-map
                                    :let [peer (safe-map-get s :peer)
                                          pname (pubkey->petname st peer)]]
                                (cond-> (select-keys s [:session-id :peer :role :state :tx-seq :epoch :acked-seq :rx-high-seq :replays-deduped :outbox-evicted])
                                  true (assoc :unacked-count (count (or (safe-map-get s :outbox) {})))
                                  pname (assoc :peer-petname pname :peer_petname pname))))
        sessions-detail (vec (for [[sid s] sessions-map
                                   :let [p2p (or (safe-map-get s :p2p) {})
                                         p2p-conn? (boolean (safe-map-get p2p :connected? false))
                                         transport (or (safe-map-get p2p :transport)
                                                       (safe-map-get p2p :remote-transport)
                                                       (safe-map-get (safe-map-get s :p2p-meta) :preferred-transport)
                                                       "mesh")]]
                               {"session_id" sid
                                "peer" (safe-map-get s :peer)
                                "subnet_id" (or (safe-map-get s :subnet-id) (safe-map-get st :subnet-id) "global")
                                "status" (safe-map-get s :state)
                                "p2p_connected" p2p-conn?
                                "p2p_transport" transport
                                "acked_seq" (long (or (safe-map-get s :acked-seq) 0))
                                "unacked_count" (count (or (safe-map-get s :outbox) {}))
                                "outbox_evicted" (long (or (safe-map-get s :outbox-evicted) 0))
                                "tx_tainted" (boolean (safe-map-get s :tx-tainted? false))
                                "rekey_required" (boolean (safe-map-get s :rekey-required? false))
                                "reoffer_recommended" (boolean (safe-map-get s :reoffer-recommended? false))}))
        petnames-raw (or (safe-map-get st :petnames) {})
        petnames-sorted (try
                          (into (sorted-map) (map (fn [[k v]] [(str k) v]) petnames-raw))
                          (catch #?(:clj Exception :cljs :default) _
                            (sorted-map)))
        dt (or (safe-map-get st :delivery-telemetry) {})
        unacked-aged (compute-unacked-aged-count st now-ms)
        delivery-telemetry-resp {"sent" (long (or (safe-map-get dt :sent) 0))
                                 "acked" (long (or (safe-map-get dt :acked) 0))
                                 "unacked_aged" unacked-aged
                                 "unacked_age_threshold_ms" (long (or (safe-map-get st :unacked-age-threshold-ms)
                                                                      default-unacked-age-threshold-ms))
                                 "evicted_by_reason" (map->snake-str-map (safe-map-get dt :evicted-by-reason))
                                 "received_but_not_emitted" (map->snake-str-map (safe-map-get dt :received-but-not-emitted))
                                 "fanout" (map->snake-str-map (safe-map-get dt :fanout))
                                 "ring_buffer_count" (count (or (safe-map-get dt :ring-buffer) []))
                                 "ring_buffer_max" default-delivery-ring-max-entries}
        acct (safe-map-get st :account)
        fin-ep (get sync-wire "finalized_epoch")
        epoch (max 0 (long (or (safe-map-get st :epoch) fin-ep 0)))
        balance (max 0 (long (or (safe-map-get acct :balance) (safe-map-get st :balance) 0)))
        spendable (max 0 (long (or (safe-map-get acct :spendable) balance 0)))
        wire-diag (or (safe-map-get st :wire-version-diagnostics) {})
        wire-proto (or (safe-map-get rctx :wire-protocol)
                       {"version" 2
                        "min_supported" 1
                        "max_supported" 2
                        "unsupported_dropped" (long (or (safe-map-get wire-diag :unsupported-dropped) 0))
                        "last_unsupported_version" (safe-map-get wire-diag :last-unsupported-version)
                        "wire_format" "fressian-v1"
                        "supported_formats" ["fressian-v1"]
                        "unsupported_format_dropped" (long (or (safe-map-get wire-diag :unsupported-format-dropped) 0))
                        "last_unsupported_format" (safe-map-get wire-diag :last-unsupported-format)})
        ver (str (or (safe-map-get rctx :version) config/version))
        defense-wire (normalize-defense-summary-wire
                      (or (safe-map-get rctx :defense)
                          (safe-map-get st :defense-summary)))
        os-wire (build-os-telemetry (or (safe-map-get rctx :os)
                                        (safe-map-get st :os)))
        wire-kem (when-let [rk (or (safe-map-get st :kem-keys)
                                   (safe-map-get st "kem_keys")
                                   (safe-map-get rctx :kem-keys)
                                   (safe-map-get rctx "kem_keys"))]
                   (sb/kem-keys->wire-map rk))
        raw-bin-sha (or (safe-map-get rctx :binary-sha256)
                        (safe-map-get rctx "binary_sha256")
                        (safe-map-get st :binary-sha256)
                        (safe-map-get st "binary_sha256"))
        norm-bin-sha (when (and (string? raw-bin-sha)
                                (re-matches #"(?i)[0-9a-f]{64}" (str/trim raw-bin-sha)))
                       (str/lower-case (str/trim raw-bin-sha)))
        raw-commit (or (safe-map-get rctx :build-commit)
                       (safe-map-get rctx "build_commit")
                       (safe-map-get st :build-commit)
                       (safe-map-get st "build_commit"))
        norm-commit (when (and (string? raw-commit) (not (str/blank? raw-commit)))
                      (str/trim raw-commit))]
    (cond-> (merge
             (cond-> {"ok" true
                      "schema_version" status-schema-version
                      "version" ver
                      "runtime" runtime-str
                      "pubkey" (safe-map-get st :pubkey)
                      "subnet_id" (str (or (safe-map-get st :subnet-id) "global"))
                      "subscribed_subnets" (vec (sort (map str (or (safe-map-get st :subscribed-subnets) #{}))))
                      "connected" connected?
                      "transport_healthy" transport-healthy?
                      "phase" phase-str
                      "generation" eff-gen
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
                      "unread_events" (count (or (safe-map-get st :event-queue) []))
                      "inbox_count" (count inbox-items)
                      "petnames" petnames-sorted
                      "wire_protocol" wire-proto
                      "storage" (build-storage-telemetry (or (safe-map-get rctx :storage) (safe-map-get st :storage)))
                      "latency" (build-latency-telemetry (or (safe-map-get rctx :latency) (safe-map-get st :latency)))}
               norm-bin-sha (assoc "binary_sha256" norm-bin-sha)
               norm-commit (assoc "build_commit" norm-commit))
             (when-let [raw-mem (or (safe-map-get rctx :memory) (safe-map-get st :memory))]
               {"memory" (if (map? raw-mem)
                           (let [nn-m (fn [& ks]
                                        (when-let [v (some #(let [x (safe-map-get raw-mem %)] (when (number? x) x)) ks)]
                                          (max 0 (long v))))
                                 hs (or (safe-map-get raw-mem :heap_spaces) (safe-map-get raw-mem "heap_spaces"))]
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
                             (or (safe-map-get rctx :off-heap-attribution)
                                 (safe-map-get st :off_heap_attribution)
                                 (safe-map-get st "off_heap_attribution")))]
               {"off_heap_attribution" oha}))
      (some? os-wire) (assoc "os" os-wire)
      (some? defense-wire) (assoc "defense" defense-wire))))

(defn normalize-defense-summary-wire
  "BIP-030 §2.4: Normalizes a `defense-status-summary` map into canonical snake_case
   wire format for light-node `ctl status` and full-node `/statusz`."
  [defense-summary]
  (when (map? defense-summary)
    {"enabled" (boolean (if (contains? defense-summary :enabled)
                          (safe-map-get defense-summary :enabled)
                          (safe-map-get defense-summary "enabled" true)))
     "policy_generation" (max 0 (long (or (safe-map-get defense-summary :policy-generation)
                                          (safe-map-get defense-summary :policy_generation)
                                          (safe-map-get defense-summary "policy_generation")
                                          0)))
     "tracked_sources" (max 0 (long (or (safe-map-get defense-summary :tracked-sources)
                                        (safe-map-get defense-summary :tracked_sources)
                                        (safe-map-get defense-summary "tracked_sources")
                                        0)))
     "max_tracked_sources" (max 1 (long (or (safe-map-get defense-summary :max-tracked-sources)
                                            (safe-map-get defense-summary :max_tracked_sources)
                                            (safe-map-get defense-summary "max_tracked_sources")
                                            4096)))
     "active_bans" (max 0 (long (or (safe-map-get defense-summary :active-bans)
                                    (safe-map-get defense-summary :active_bans)
                                    (safe-map-get defense-summary "active_bans")
                                    0)))
     "relay_legs_active" (max 0 (long (or (safe-map-get defense-summary :relay-legs-active)
                                          (safe-map-get defense-summary :relay_legs_active)
                                          (safe-map-get defense-summary "relay_legs_active")
                                          0)))
     "relay_legs_max" (max 1 (long (or (safe-map-get defense-summary :relay-legs-max)
                                       (safe-map-get defense-summary :relay_legs_max)
                                       (safe-map-get defense-summary "relay_legs_max")
                                       128)))
     "pressure_state" (kw-or-str->name (or (safe-map-get defense-summary :pressure-state)
                                           (safe-map-get defense-summary :pressure_state)
                                           (safe-map-get defense-summary "pressure_state"))
                                       "nominal")
     "counters" (map->snake-str-map (or (safe-map-get defense-summary :counters)
                                        (safe-map-get defense-summary "counters")
                                        {}))
     "phase2" (map->snake-str-map (or (safe-map-get defense-summary :phase2)
                                      (safe-map-get defense-summary "phase2")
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
         val-ms (max 0 (long (or sample-ms 0)))
         v (conj (vec (or ring [])) val-ms)
         trimmed (if (> (count v) cap)
                   (subvec v (- (count v) cap))
                   v)
         effs (if (and (number? warn-ms) (> val-ms (long warn-ms)) (some? diag-reason))
                [{:effect :diagnose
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
        by-tier (or (safe-map-get s :cache-entries-by-tier)
                    (safe-map-get s "cache_entries_by_tier")
                    {})]
    {"state_bytes" (max 0 (long (or (safe-map-get s :state-bytes) (safe-map-get s "state_bytes") 0)))
     "cache_bytes" (max 0 (long (or (safe-map-get s :cache-bytes) (safe-map-get s "cache_bytes") 0)))
     "cache_index_bytes" (max 0 (long (or (safe-map-get s :cache-index-bytes) (safe-map-get s "cache_index_bytes") 0)))
     "cache_entries" (max 0 (long (or (safe-map-get s :cache-entries) (safe-map-get s "cache_entries") 0)))
     "cache_entries_by_tier" {"pinned" (max 0 (long (or (safe-map-get by-tier :pinned) (safe-map-get by-tier "pinned") 0)))
                              "active_pointer" (max 0 (long (or (safe-map-get by-tier :active-pointer) (safe-map-get by-tier "active_pointer") 0)))
                              "historical_unreferenced" (max 0 (long (or (safe-map-get by-tier :historical-unreferenced) (safe-map-get by-tier "historical_unreferenced") 0)))}
     "cache_budget_bytes" (max 0 (long (or (safe-map-get s :cache-budget-bytes) (safe-map-get s "cache_budget_bytes") 0)))
     "events_log_bytes" (max 0 (long (or (safe-map-get s :events-log-bytes) (safe-map-get s "events_log_bytes") 0)))
     "events_log_max_bytes" (max 0 (long (or (safe-map-get s :events-log-max-bytes) (safe-map-get s "events_log_max_bytes") 0)))
     "host_free_disk_bytes" (let [hf (or (safe-map-get s :host-free-disk-bytes) (safe-map-get s "host_free_disk_bytes"))]
                              (when (number? hf) (max 0 (long hf))))}))

(defn build-latency-telemetry
  "BIP-025 §5.3: Normalizes latency ring buffers into canonical `last`/`p95`/`max` summaries."
  [latency-ctx]
  (let [l (or latency-ctx {})
        norm (fn [k-kw k-str]
               (let [v (or (safe-map-get l k-kw) (safe-map-get l k-str))]
                 (if (map? v)
                   {"last" (max 0 (long (or (safe-map-get v "last") (safe-map-get v :last) 0)))
                    "p95" (max 0 (long (or (safe-map-get v "p95") (safe-map-get v :p95) 0)))
                    "max" (max 0 (long (or (safe-map-get v "max") (safe-map-get v :max) 0)))}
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
                       "meshConnected" (pos? (long (or (get canon "mesh_open_peers") 0)))
                       "meshOpenPeers" (long (or (get canon "mesh_open_peers") 0))
                       "relayFallbackActive" (boolean (get canon "relay_fallback_active"))
                       "connectedNodes" (vec (or (get peers "open") []))
                       "closedNodes" (vec (or (get peers "closed") []))
                       "dialingNodes" (vec (or (get peers "dialing") []))
                       "degraded" (boolean (get peers "degraded"))
                       "deliveryTelemetry" {"sent" (long (or (get dt "sent") 0))
                                            "acked" (long (or (get dt "acked") 0))
                                            "unackedAged" (long (or (get dt "unacked_aged") 0))
                                            "evictedByReason" (or (get dt "evicted_by_reason") {})
                                            "receivedButNotEmitted" (or (get dt "received_but_not_emitted") {})
                                            "fanout" (or (get dt "fanout") {})
                                            "ringBufferCount" (long (or (get dt "ring_buffer_count") 0))}
                       "securityFlags" (get canon "security_flags")
                       "kemKeys" (get canon "kem_keys")
                       "instanceLock" (get canon "instance_lock")
                       "autoSync" (get canon "sync")}]
    (merge camel-aliases
           (or browser-extras {})
           canon)))

(defn- parse-long-safe
  [s]
  (when (and (string? s) (re-matches #"[0-9]+" (str/trim s)))
    #?(:clj (try (Long/parseLong (str/trim s)) (catch Exception _ nil))
       :cljs (let [n (js/parseInt (str/trim s) 10)]
               (when-not (js/isNaN n) (long n))))))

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
            nums (mapv #(or (parse-long-safe %) 0) parts)]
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
                               v (parse-long-safe (second parts))]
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
          {:soft (parse-long-safe soft-raw)
           :hard (parse-long-safe hard-raw)})))))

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
         fds (or (safe-map-get s :open_fds) (safe-map-get s "open_fds"))
         fd-limit (or (safe-map-get s :fd_limit_soft) (safe-map-get s "fd_limit_soft"))
         util (or (let [u (or (safe-map-get s :fd_utilization_pct) (safe-map-get s "fd_utilization_pct"))]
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
         cw (long (or (safe-map-get s :close_wait)
                      (safe-map-get (safe-map-get s :sockets) :close_wait)
                      0))
         steal (double (or (safe-map-get s :cpu_steal_pct)
                           (safe-map-get (safe-map-get s :cpu) :steal_pct)
                           0.0))
         fds (or (safe-map-get s :open_fds) (safe-map-get s "open_fds"))
         fd-limit (or (safe-map-get s :fd_limit_soft) (safe-map-get s "fd_limit_soft"))
         fd-util (or (let [u (or (safe-map-get s :fd_utilization_pct) (safe-map-get s "fd_utilization_pct"))]
                       (when (number? u) (max 0.0 (double u))))
                     (compute-fd-utilization-pct fds fd-limit))
         disk-free (or (safe-map-get s :disk_free_bytes)
                       (safe-map-get (safe-map-get s :disk) :free_bytes))
         swap-used (or (safe-map-get s :swap_used_bytes)
                       (safe-map-get (safe-map-get s :swap) :used_bytes))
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
                cw-fire? (conj {:effect :diagnose :reason :close_wait_high :value cw :threshold (:close-wait-high cfg)})
                fds-fire? (conj {:effect :diagnose :reason :open_fds_high :value (long fds) :threshold (:open-fds-high cfg)})
                fd-pressure-fire? (conj {:effect :diagnose
                                         :reason :fd-pressure-high
                                         :value (double fd-util)
                                         :open-fds (when (number? fds) (long fds))
                                         :fd-limit-soft (when (number? fd-limit) (long fd-limit))
                                         :threshold fd-pressure-thresh})
                disk-fire? (conj {:effect :diagnose :reason :disk_free_low :value (long disk-free) :threshold (:disk-free-low-bytes cfg)})
                steal-fire? (conj {:effect :diagnose :reason :cpu_steal_high :value steal :threshold (:cpu-steal-high-pct cfg)})
                swap-fire? (conj {:effect :diagnose :reason :swap_used_high :value (long swap-used) :threshold (:swap-used-high-bytes cfg)}))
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
    (let [socks (or (safe-map-get os-ctx :sockets) (safe-map-get os-ctx "sockets") {})
          cpu (or (safe-map-get os-ctx :cpu) (safe-map-get os-ctx "cpu") {})
          mem (or (safe-map-get os-ctx :memory) (safe-map-get os-ctx "memory") {})
          swp (or (safe-map-get os-ctx :swap) (safe-map-get os-ctx "swap") {})
          dsk (or (safe-map-get os-ctx :disk) (safe-map-get os-ctx "disk") {})
          fds (or (safe-map-get os-ctx :open_fds) (safe-map-get os-ctx "open_fds"))
          fd-limit (or (safe-map-get os-ctx :fd_limit_soft) (safe-map-get os-ctx "fd_limit_soft"))
          fd-util (or (let [u (or (safe-map-get os-ctx :fd_utilization_pct) (safe-map-get os-ctx "fd_utilization_pct"))]
                        (when (number? u) (max 0.0 (double u))))
                      (compute-fd-utilization-pct fds fd-limit))
          thresh (or (safe-map-get os-ctx :thresholds) (safe-map-get os-ctx "thresholds"))
          fd-pressure (cond
                        (some? (safe-map-get os-ctx :fd_pressure)) (boolean (safe-map-get os-ctx :fd_pressure))
                        (some? (safe-map-get os-ctx "fd_pressure")) (boolean (safe-map-get os-ctx "fd_pressure"))
                        (and (map? thresh) (some? (safe-map-get thresh :fd_pressure_high))) (boolean (safe-map-get thresh :fd_pressure_high))
                        (and (map? thresh) (some? (safe-map-get thresh "fd_pressure_high"))) (boolean (safe-map-get thresh "fd_pressure_high"))
                        (number? fd-util) (>= (double fd-util) (double (:fd-utilization-high-pct default-os-thresholds)))
                        :else nil)
          nn-long (fn [m k1 k2] (max 0 (long (or (safe-map-get m k1) (safe-map-get m k2) 0))))
          nn-dbl (fn [m k1 k2] (max 0.0 (double (or (safe-map-get m k1) (safe-map-get m k2) 0.0))))]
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
               "disk" {"free_bytes" (let [v (or (safe-map-get dsk :free_bytes) (safe-map-get dsk "free_bytes"))]
                                      (when (number? v) (max 0 (long v))))
                       "total_bytes" (let [v (or (safe-map-get dsk :total_bytes) (safe-map-get dsk "total_bytes"))]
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
                   (let [v (or (safe-map-get raw k1) (safe-map-get raw k2))]
                     (when (number? v) (max 0 (long v)))))
          dbl-opt (fn [k1 k2]
                    (let [v (or (safe-map-get raw k1) (safe-map-get raw k2))]
                      (when (number? v) (max 0.0 (double v)))))
          signed-opt (fn [k1 k2]
                       (let [v (or (safe-map-get raw k1) (safe-map-get raw k2))]
                         (when (number? v) (long v))))
          missing (or (safe-map-get raw :missing-sources) (safe-map-get raw "missing_sources"))
          gc-mode (or (safe-map-get raw :gc-attribution-mode) (safe-map-get raw "gc_attribution_mode"))]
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
    (let [raw-mode (or (safe-map-get m :mode) (safe-map-get m "mode"))
          mode-str (if (or (= raw-mode :enforce) (= raw-mode "enforce")) "enforce" "shadow")
          nn (fn [k1 k2]
               (let [v (or (safe-map-get m k1) (safe-map-get m k2))]
                 (max 0 (long (if (number? v) v 0)))))]
      {"mode" mode-str
       "enforce_enabled" (= mode-str "enforce")
       "total_requests" (nn :total_requests "total_requests")
       "would_charge_count" (nn :would_charge_count "would_charge_count")
       "charged_count" (nn :charged_count "charged_count")
       "rejected_unpaid_count" (nn :rejected_unpaid_count "rejected_unpaid_count")
       "dedupe_hits" (nn :dedupe_hits "dedupe_hits")
       "dedupe_entries" (nn :dedupe_entries "dedupe_entries")
       "voucher_auth_ok" (nn :voucher_auth_ok "voucher_auth_ok")
       "voucher_auth_failed" (nn :voucher_auth_failed "voucher_auth_failed")
       "total_would_charge_ech" (nn :total_would_charge_ech "total_would_charge_ech")
       "total_charged_ech" (nn :total_charged_ech "total_charged_ech")
       "total_ech_metered" (nn :total_ech_metered "total_ech_metered")})))

(defn merge-full-node-statusz-contract
  "Merges canonical Stage B observability keys (`schema_version`, `security_flags`,
   `instance_lock`, normalized `diagnostics`, BIP-027 `:os`, off-heap `memory` detail,
   and `off_heap_attribution`) into Full Node `/statusz` without breaking existing fleet
   monitoring fields (`node_id`, `role`, `leader`, `term`, `finalized_epoch`, `memory`, `passthrough`)."
  [base-statusz runtime-ctx]
  (let [base (or base-statusz {})
        rctx (or runtime-ctx {})
        kw-keys? (boolean (some keyword? (keys base)))
        sec-flags (or (safe-map-get base :security_flags)
                      (safe-map-get base "security_flags")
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
        lock-wire (normalize-lock-status (safe-map-get rctx :lock-state))
        existing-diag (or (safe-map-get base :diagnostics)
                          (safe-map-get base "diagnostics")
                          {})
        lock-diags (or (safe-map-get (safe-map-get rctx :lock-state) :diagnostics) {})
        os-thresh-counts (safe-map-get rctx :os-threshold-counts)
        merged-diag (cond-> (merge existing-diag
                                   (if kw-keys?
                                     {:duplicate_serve_instance_rejected (long (or (safe-map-get lock-diags :duplicate-serve-instance-rejected) 0))
                                      :stale_serve_lock_reclaimed (long (or (safe-map-get lock-diags :stale-serve-lock-reclaimed) 0))}
                                     {"duplicate_serve_instance_rejected" (long (or (safe-map-get lock-diags :duplicate-serve-instance-rejected) 0))
                                      "stale_serve_lock_reclaimed" (long (or (safe-map-get lock-diags :stale-serve-lock-reclaimed) 0))}))
                      (map? os-thresh-counts)
                      (merge (if kw-keys?
                               {:close_wait_high (long (or (safe-map-get os-thresh-counts :close_wait_high) 0))
                                :open_fds_high (long (or (safe-map-get os-thresh-counts :open_fds_high) 0))
                                :fd_pressure_high (long (or (safe-map-get os-thresh-counts :fd_pressure_high) 0))
                                :disk_free_low (long (or (safe-map-get os-thresh-counts :disk_free_low) 0))
                                :cpu_steal_high (long (or (safe-map-get os-thresh-counts :cpu_steal_high) 0))
                                :swap_used_high (long (or (safe-map-get os-thresh-counts :swap_used_high) 0))}
                               {"close_wait_high" (long (or (safe-map-get os-thresh-counts :close_wait_high) 0))
                                "open_fds_high" (long (or (safe-map-get os-thresh-counts :open_fds_high) 0))
                                "fd_pressure_high" (long (or (safe-map-get os-thresh-counts :fd_pressure_high) 0))
                                "disk_free_low" (long (or (safe-map-get os-thresh-counts :disk_free_low) 0))
                                "cpu_steal_high" (long (or (safe-map-get os-thresh-counts :cpu_steal_high) 0))
                                "swap_used_high" (long (or (safe-map-get os-thresh-counts :swap_used_high) 0))})))
        storage-wire (build-storage-telemetry (or (safe-map-get rctx :storage)
                                                  (safe-map-get base :storage)
                                                  (safe-map-get base "storage")))
        latency-wire (build-latency-telemetry (or (safe-map-get rctx :latency)
                                                  (safe-map-get base :latency)
                                                  (safe-map-get base "latency")))
        os-wire (build-os-telemetry (or (safe-map-get rctx :os)
                                        (safe-map-get base :os)
                                        (safe-map-get base "os")))
        off-heap-wire (normalize-off-heap-attribution-wire
                       (or (safe-map-get rctx :off-heap-attribution)
                           (safe-map-get base :off_heap_attribution)
                           (safe-map-get base "off_heap_attribution")))
        raw-mem (or (safe-map-get base :memory) (safe-map-get base "memory"))
        enriched-mem (when (map? raw-mem)
                       (let [ab (or (safe-map-get raw-mem :array_buffers_bytes)
                                    (safe-map-get raw-mem :array-buffers-bytes)
                                    (safe-map-get raw-mem "array_buffers_bytes"))
                             ext (or (safe-map-get raw-mem :external_bytes)
                                     (safe-map-get raw-mem :external-bytes)
                                     (safe-map-get raw-mem "external_bytes"))
                             max-old (or (safe-map-get raw-mem :max_old_space_mb)
                                         (safe-map-get raw-mem "max_old_space_mb")
                                         (safe-map-get rctx :max-old-space-mb))
                             heap-spaces (or (safe-map-get raw-mem :heap_spaces)
                                             (safe-map-get raw-mem "heap_spaces")
                                             (safe-map-get rctx :heap-spaces))
                             jvm-pools (or (safe-map-get raw-mem :jvm_buffer_pools)
                                           (safe-map-get raw-mem "jvm_buffer_pools")
                                           (safe-map-get rctx :jvm-buffer-pools))]
                         (if kw-keys?
                           (cond-> raw-mem
                             (number? ab) (assoc :array_buffers_bytes (max 0 (long ab)))
                             (number? ext) (assoc :external_bytes (max 0 (long ext)))
                             (number? max-old) (assoc :max_old_space_mb (max 0 (long max-old)))
                             (some? heap-spaces) (assoc :heap_spaces heap-spaces)
                             (some? jvm-pools) (assoc :jvm_buffer_pools jvm-pools))
                           (cond-> raw-mem
                             (number? ab) (assoc "array_buffers_bytes" (max 0 (long ab)))
                             (number? ext) (assoc "external_bytes" (max 0 (long ext)))
                             (number? max-old) (assoc "max_old_space_mb" (max 0 (long max-old)))
                             (some? heap-spaces) (assoc "heap_spaces" heap-spaces)
                             (some? jvm-pools) (assoc "jvm_buffer_pools" jvm-pools)))))
        defense-wire (normalize-defense-summary-wire
                      (or (safe-map-get rctx :defense)
                          (safe-map-get base :defense)
                          (safe-map-get base "defense")))
        metering-wire (normalize-storage-rpc-metering-wire
                       (or (safe-map-get rctx :storage-rpc-metering)
                           (safe-map-get base :storage_rpc_metering)
                           (safe-map-get base "storage_rpc_metering")))]
    (if kw-keys?
      (cond-> (assoc base
                     :schema_version status-schema-version
                     :security_flags sec-flags-norm
                     :instance_lock lock-wire
                     :diagnostics merged-diag
                     :storage storage-wire
                     :latency latency-wire)
        (some? enriched-mem) (assoc :memory enriched-mem)
        (some? os-wire) (assoc :os os-wire)
        (some? off-heap-wire) (assoc :off_heap_attribution off-heap-wire)
        (some? defense-wire) (assoc :defense defense-wire)
        (some? metering-wire) (assoc :storage_rpc_metering metering-wire))
      (cond-> (assoc base
                     "schema_version" status-schema-version
                     "security_flags" sec-flags-norm
                     "instance_lock" lock-wire
                     "diagnostics" merged-diag
                     "storage" storage-wire
                     "latency" latency-wire)
        (some? enriched-mem) (assoc "memory" enriched-mem)
        (some? os-wire) (assoc "os" os-wire)
        (some? off-heap-wire) (assoc "off_heap_attribution" off-heap-wire)
        (some? defense-wire) (assoc "defense" defense-wire)
        (some? metering-wire) (assoc "storage_rpc_metering" metering-wire)))))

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
         now (long (or now-ms 0))
         cache (:ab-dedup-cache state)
         st-b (:st-ab-bytes cache)
         dc-b (:dc-total-ab-bytes cache)
         measured-ms (long (or (:measured-at-ms cache) 0))]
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
                     [{:effect :diagnose
                       :type :diagnose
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
           peer-replication-queue cold-blob-write-queue default-storage-metering default-voucher-ledger]}]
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
   :default-voucher-ledger default-voucher-ledger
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
              :last-sample-ms (long (or (:now-ms event) 0))
              :last-heap-used (long (or (:heap-used event) 0)))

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
              :updated-at-ms (long (or (:updated-at-ms event) 0))})

      :set-attr-gap-hysteresis
      (assoc st :attr-gap-hysteresis-high? (boolean (:high? event)))

      :post-gc-anchor-reset
      (assoc st :post-gc-anchor
             {:last-post-gc-ab (long (or (:ab event) 0))
              :last-post-gc-attr (long (or (:attr event) 0))
              :last-gc-ms (long (or (:now-ms event) 0))})

      :post-gc-anchor-snap-down
      (let [cur (:post-gc-anchor st)
            cur-ab (:last-post-gc-ab cur)
            inc-ab (:ab event)]
        (if (and (number? inc-ab) (number? cur-ab) (< (long inc-ab) (long cur-ab)))
          (assoc st :post-gc-anchor
                 (assoc cur
                        :last-post-gc-ab (long inc-ab)
                        :last-post-gc-attr (long (or (:attr event) 0))))
          st))

      :sample-runtime-baseline-ab
      (let [cur (:runtime-baseline-ab st)
            now-ms (long (or (:now-ms event) 0))
            net-base (max 0 (- (long (or (:current-ab event) 0))
                               (long (or (:app-buckets-bytes event) 0))))
            measured (min 524288 net-base)]
        (cond
          (nil? cur)
          (assoc st :runtime-baseline-ab {:bytes measured :first-ms now-ms})

          (and (true? (:post-gc? event))
               (<= (- now-ms (long (or (:first-ms cur) 0))) 90000)
               (> measured (long (or (:bytes cur) 0))))
          (assoc-in st [:runtime-baseline-ab :bytes] measured)

          :else st))

      :ab-dedup-cache-hit
      (-> st
          (update-in [:ab-dedup-cache :hits] (fnil inc 0))
          (update :diagnostics update :ab-dedup-cache-hits (fnil inc 0)))

      :ab-dedup-cache-store
      (let [st-b (max 0 (long (or (:st-ab-bytes event) 0)))
            dc-b (max 0 (long (or (:dc-total-ab-bytes event) 0)))
            now-ms (long (or (:now-ms event) 0))]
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
       (let [raw-bs (or (safe-map-get v :blob/bytes)
                        (safe-map-get v :bytes)
                        (safe-map-get v "blob/bytes")
                        (safe-map-get v "bytes"))]
         (if (and (some? raw-bs) (raw-bytes? raw-bs))
           (let [cid-val (or (safe-map-get v :blob/cid) (safe-map-get v :cid) (safe-map-get v "cid"))
                 mt-val (or (safe-map-get v :blob/media-type) (safe-map-get v :media-type)
                            (safe-map-get v :media_type) (safe-map-get v "media_type"))]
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
  (let [net-base (max 0 (- (long (or current-ab 0)) (long (or app-buckets-bytes 0))))
        measured (min (long cap-bytes) net-base)]
    (cond
      (nil? cur)
      [{:bytes measured :first-ms now-ms} measured]

      (and post-gc?
           (<= (- (long now-ms) (long (or (:first-ms cur) 0))) 90000)
           (> measured (long (or (:bytes cur) 0))))
      [(assoc cur :bytes measured) measured]

      :else
      [cur (long (or (:bytes cur) 0))])))
