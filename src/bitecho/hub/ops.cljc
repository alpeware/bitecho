(ns bitecho.hub.ops
  "BIP-059-S6-5d: Pure Sans-IO Ops, Status, Wait, Protocols, Puzzle, Datalog,
   Telemetry, VCS & Peer-RPC Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Collapses all inline diagnostic map mutations into `common/bump-diag` (`DIAG_UPDATE_IN` ratchet).
   - Mounts into `bitecho.kernel` via `bitecho.fx/mount` (`step-ops-hub`, `mount-ops-hub`) with
     subtracted `diag-delta-effects` (`M1`) and shared `common/strip-secret-keys` (`Lumen 464 L1`)."
  (:require [bitecho.cap.datalog :as cap-dl]
            [bitecho.config :as config]
            [bitecho.core.executor :as executor]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.cli :as cli]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.schema :as schema]
            [bitecho.status.core :as status-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [datalog.query :as dq]))

;; =============================================================================
;; 1. Delivery Telemetry Constants, Status & Actionable Event Queue / Wait
;; =============================================================================

(def delivery-ring-max-entries
  "Pillar 1 bound: max entries in per-envelope sender lifecycle ring buffer (256)."
  256)

(def default-unacked-age-threshold-ms
  "Default age threshold (60s) for classifying unacked outbox entries as unacked_aged."
  60000)

(def initial-delivery-telemetry
  "Initial pure Sans-IO Pillar 1-3 delivery telemetry structure."
  {:ring-buffer []
   :sent 0
   :acked 0
   :evicted-by-reason {:retries-exhausted 0
                       :epoch-skew 0
                       :session-not-open 0
                       :mesh-disconnected 0
                       :capacity-overflow 0
                       :expired 0
                       :rollback-collision 0}
   :received-but-not-emitted {:cursor-skip 0
                              :subnet-mismatch 0
                              :session-mismatch 0
                              :event-type-mismatch 0
                              :min-seq-filter 0
                              :min-broadcast-seq-filter 0
                              :after-ts-filter 0
                              :duplicate-replay 0
                              :queue-overflow 0
                              :foreign-unicast 0
                              :watcher-closed 0
                              :admission-drop 0
                              :broadcast-malformed 0
                              :broadcast-sig-invalid 0
                              :dac-required-missing 0
                              :broadcast-dac-invalid 0}
   :fanout {:mesh-submitted 0
            :p2p-direct 0
            :peers-targeted 0
            :mesh-submit-failed 0}})

(def waitable-event-types
  "Unified set of incoming asynchronous event types eligible to wake `wait-event`."
  #{"message-received" "offer-received" "channel-opened" "session-established"
    "rendezvous-header-received" "rendezvous-reveal-received"
    "p2p-offer-received" "p2p-connected" "broadcast-received"})

(def actionable-event-types
  "Taxonomy of actionable events enqueued into :event-queue."
  #{"message-received"
    "offer-received"
    "channel-opened"
    "channel-closed"
    "rendezvous-session-established"
    "p2p-connected"
    "p2p-disconnected"
    "p2p-offer-received"
    "p2p-answer-received"
    "p2p-offer-answered-while-open"
    "diagnostic"
    "outbox-evicted"
    "storage-replicated"
    "artifact-replicated"
    "artifact-revoked"
    "governance-replicated"
    "broadcast-received"
    "broadcast-rejected"
    "subnet-id-reconciled"
    "session-replay-detected"
    "session-seq-mismatch"
    "transfer-received"
    "capability-published"})

(defn compute-unacked-aged-count
  "Pure helper (Pillar 2): counts unacked outbox entries across all sessions whose age
   `(now-ms - created-ms) >= threshold-ms` (default 60000 ms). Never uses `:epoch`."
  ([state now-ms]
   (compute-unacked-aged-count state now-ms (or (:unacked-age-threshold-ms state)
                                                default-unacked-age-threshold-ms)))
  ([state now-ms threshold-ms]
   (let [now (long (or now-ms 0))
         thresh (max 1 (long (or threshold-ms default-unacked-age-threshold-ms)))]
     (if-not (pos? now)
       0
       (reduce
        (fn [cnt [_ sess]]
          (let [outbox (or (:outbox sess) {})]
            (+ cnt
               (count (filter (fn [entry]
                                (let [created (long (or (:created-ms entry) (:sent-at-ms entry) 0))]
                                  (and (pos? created)
                                       (>= (- now created) thresh))))
                              (if (map? outbox) (vals outbox) outbox))))))
        0
        (:sessions state))))))

(defn classify-wait-filter-drop-reason
  "Pure helper (Catch 4 / Pillar 3): returns `nil` if `evt` satisfies `opts`, or the exact
   closed-enum suppression keyword explaining why it was not emitted."
  [evt opts]
  (if-not (map? evt)
    :admission-drop
    (let [ev-type (or (common/safe-map-get evt "event") (some-> (common/safe-map-get evt :event) name))
          enforce-type? (if (contains? opts :enforce-waitable-type?)
                          (boolean (:enforce-waitable-type? opts))
                          true)
          target-cursor (when-let [c (or (:cursor opts) (get opts "cursor"))]
                          (common/parse-long-safe c nil))
          ev-eid (common/parse-long-safe (or (common/safe-map-get evt "event_id")
                                             (common/safe-map-get evt :event-id)
                                             (common/safe-map-get evt "eid")
                                             (common/safe-map-get evt :eid))
                                         nil)
          target-sid (or (:session-id opts) (get opts "session_id") (get opts "session-id"))
          ev-sid (or (common/safe-map-get evt "session_id") (common/safe-map-get evt "session-id")
                     (common/safe-map-get evt :session-id) (common/safe-map-get evt :session_id))
          target-subnet (or (:subnet-id opts) (:subnet opts) (get opts "subnet_id") (get opts "subnet-id"))
          ev-subnet (or (common/safe-map-get evt "subnet_id") (common/safe-map-get evt "subnet-id")
                        (common/safe-map-get evt :subnet-id) (common/safe-map-get evt :subnet_id))
          net-uri (or (:network-uri opts) "devnet.bitecho.org")
          min-seq (when-let [ms (or (:min-seq opts) (get opts "min_seq") (get opts "min-seq"))]
                    (common/parse-long-safe ms nil))
          ev-seq (common/parse-long-safe (or (common/safe-map-get evt "seq") (common/safe-map-get evt :seq)) nil)
          min-bseq (when-let [mb (or (:min-broadcast-seq opts) (get opts "min_broadcast_seq") (get opts "min-broadcast-seq"))]
                     (common/parse-long-safe mb nil))
          ev-bseq (common/parse-long-safe (or (common/safe-map-get evt "broadcast_seq")
                                              (common/safe-map-get evt "broadcast-seq")
                                              (common/safe-map-get evt :broadcast-seq)
                                              (common/safe-map-get evt :broadcast_seq))
                                          nil)
          after-ts (when-let [at (or (:after-ts opts) (get opts "after_ts") (get opts "after-ts"))]
                     (common/parse-long-safe at nil))
          until-ev (let [ue (or (:until-event opts) (get opts "until_event") (get opts "until-event"))]
                     (when (and (string? ue) (not (str/blank? ue)))
                       (str/trim ue)))
          allowed-types (let [raw (or (:types opts) (get opts "types"))]
                          (cond
                            (set? raw) (when (seq raw) raw)
                            (sequential? raw) (let [s (into #{} (comp (map str) (map str/trim) (remove str/blank?)) raw)]
                                                (when (seq s) s))
                            (and (string? raw) (not (str/blank? raw)))
                            (let [s (into #{} (comp (map str/trim) (remove str/blank?)) (str/split raw #","))]
                              (when (seq s) s))
                            :else nil))
          ev-ts (common/parse-long-safe (or (common/safe-map-get evt "timestamp_ms")
                                            (common/safe-map-get evt :timestamp-ms)
                                            (common/safe-map-get evt :timestamp_ms))
                                        0)]
      (cond
        (and (some? allowed-types) (not (contains? allowed-types (str ev-type))))
        :event-type-mismatch

        (and (nil? allowed-types) enforce-type? (not (contains? waitable-event-types ev-type)))
        :event-type-mismatch

        (and (some? until-ev) (not= (str ev-type) until-ev))
        :event-type-mismatch

        (and (some? target-cursor) (or (nil? ev-eid) (<= (long ev-eid) (long target-cursor))))
        :cursor-skip

        (and (some? target-sid) (not= (str ev-sid) (str target-sid)))
        :session-mismatch

        (and (some? target-subnet)
             (not (and (some? ev-subnet)
                       (or (= (str ev-subnet) (str target-subnet))
                           (config/equivalent-subnet-id? (str ev-subnet) (str target-subnet) net-uri)))))
        :subnet-mismatch

        (and (some? min-seq)
             (let [eff-seq (if (and (nil? ev-seq) (nil? target-cursor) (true? (:allow-eid-fallback-for-min-seq? opts)))
                             ev-eid
                             ev-seq)]
               (or (nil? eff-seq) (< (long eff-seq) (long min-seq)))))
        :min-seq-filter

        (and (some? min-bseq)
             (or (nil? ev-bseq) (< (long ev-bseq) (long min-bseq))))
        :min-broadcast-seq-filter

        (and (some? after-ts) (<= (long (or ev-ts 0)) (long after-ts)))
        :after-ts-filter

        :else nil))))

(defn event-matches-wait-filter?
  "Unified pure predicate (Catch 4) checking whether an emitted JSON event map satisfies `opts`."
  [evt opts]
  (nil? (classify-wait-filter-drop-reason evt opts)))

(defn- kw-map->snake-str-map
  [m]
  (reduce-kv (fn [acc k v]
               (assoc acc (str/replace (name k) "-" "_") (long (or v 0))))
             {}
             (or m {})))

(defn exec-status
  "Pure status query returning canonical `bitecho.status/v1` fields via `bitecho.status.core/render-status`
   plus backwards-compatible light-node fields (balances, inbox counts, sessions, merged diagnostics,
   and BIP-020 Pillars 1-3 delivery telemetry)."
  ([state] (exec-status state nil nil))
  ([state now-ms] (exec-status state now-ms nil))
  ([state now-ms runtime-ctx]
   (let [inbox-items (or (:inbox state) [])
         inbox-direct (count (filter (fn [m] (= (or (:type m) (get m "type")) :direct)) inbox-items))
         inbox-broadcast-items (filter (fn [m] (or (= (or (:type m) (get m "type")) :broadcast)
                                                   (true? (:broadcast? m))))
                                       inbox-items)
         inbox-broadcast (count inbox-broadcast-items)
         inbox-by-subnet (reduce (fn [acc m]
                                   (if-let [sub (or (:subnet-id m) (:subnet m) (get m "subnet-id") (get m "subnet_id"))]
                                     (update acc (str sub) (fnil inc 0))
                                     acc))
                                 {}
                                 inbox-broadcast-items)
         merged-diags (merge (or (:diagnostics state) {})
                             (or (:conn-diagnostics state) {}))
         dt (merge initial-delivery-telemetry (or (:delivery-telemetry state) {}))
         ev-by-reason (merge (:evicted-by-reason initial-delivery-telemetry)
                             (or (:evicted-by-reason dt) {}))
         rx-not-emitted (merge (:received-but-not-emitted initial-delivery-telemetry)
                               (or (:received-but-not-emitted dt) {}))
         fanout (merge (:fanout initial-delivery-telemetry)
                       (or (:fanout dt) {}))
         ring-buf (vec (or (:ring-buffer dt) []))
         eff-now (long (or now-ms (:now-ms state) 0))
         unacked-aged (compute-unacked-aged-count state eff-now)
         delivery-telemetry-resp {"sent" (long (or (:sent dt) 0))
                                  "acked" (long (or (:acked dt) 0))
                                  "unacked_aged" unacked-aged
                                  "unacked_age_threshold_ms" (long (or (:unacked-age-threshold-ms state) default-unacked-age-threshold-ms))
                                  "evicted_by_reason" (kw-map->snake-str-map ev-by-reason)
                                  "received_but_not_emitted" (kw-map->snake-str-map rx-not-emitted)
                                  "fanout" (kw-map->snake-str-map fanout)
                                  "ring_buffer_count" (count ring-buf)
                                  "ring_buffer_max" delivery-ring-max-entries}
         wire-proto {"version" common/current-wire-version
                     "min_supported" common/min-supported-wire-version
                     "max_supported" common/max-supported-wire-version
                     "unsupported_dropped" (get-in state [:wire-version-diagnostics :unsupported-dropped] 0)
                     "last_unsupported_version" (get-in state [:wire-version-diagnostics :last-unsupported-version])
                     "wire_format" common/current-wire-format
                     "supported_formats" ["fressian-v1"]
                     "unsupported_format_dropped" (get-in state [:wire-version-diagnostics :unsupported-format-dropped] 0)
                     "last_unsupported_format" (get-in state [:wire-version-diagnostics :last-unsupported-format])}
         eff-rctx (merge {:runtime #?(:clj :jvm :cljs :nodejs)
                          :now-ms eff-now
                          :version config/version
                          :wire-protocol wire-proto}
                         (:runtime-ctx state)
                         runtime-ctx)
         canonical (status-core/render-status state eff-rctx)
         stalled? (boolean (get canonical "stalled"))
         stall-duration-ms (long (or (get canonical "stall_duration_ms") 0))
         combined-diags (merge merged-diags (get canonical "diagnostics"))
         resp (cond-> (merge canonical
                             {"delivery_telemetry" delivery-telemetry-resp
                              "diagnostics" combined-diags
                              "autonomous" (:autonomous? state)
                              "pending_offers_count" (count (:pending-offers state))
                              "pending_rendezvous_count" (count (:pending-rendezvous state {}))
                              "rendezvous_policy" (:rendezvous-policy state)
                              "inbox_direct_count" inbox-direct
                              "inbox_broadcast_count" inbox-broadcast
                              "inbox_by_subnet" inbox-by-subnet
                              "account" (:account state)
                              "dac" (common/dac-summary (:dac state))
                              "faucet_spend_dac_count" (count (:faucet-spend-dacs state {}))
                              "faucet_spend_dacs" (->> (vals (:faucet-spend-dacs state {}))
                                                       (sort-by #(str (:dac-id %)))
                                                       (mapv (fn [d]
                                                               (let [drawn (long (or (:drawn d) 0))
                                                                     rem-cap (hub-econ/faucet-spend-dac-remaining-cap d)]
                                                                 (cond-> {"dac_id" (:dac-id d)
                                                                          "drawn" drawn}
                                                                   (:vault-id d) (assoc "vault_id" (:vault-id d))
                                                                   (some? (:cap d)) (assoc "cap" (:cap d))
                                                                   (some? rem-cap) (assoc "remaining_cap" rem-cap)
                                                                   (:network-uri d) (assoc "network_uri" (:network-uri d))
                                                                   (:faucet-url d) (assoc "faucet_url" (:faucet-url d)))))))
                              "revoked_dacs_count" (count (:revoked-dacs state #{}))
                              "directory_cache_count" (count (:directory-cache state {}))
                              "escrows_count" (count (:escrows state {}))
                              "accounting" {"scope" "local-non-consensus"
                                            "note" "Locally computed devnet totals; never consensus finalized"
                                            "burned_ech" (get-in state [:local-accounting :burned-ech] 0)
                                            "vouchers_count" (count (:vouchers state []))}
                              "p2p_legs" (p2p-ring/project-p2p-legs state eff-rctx)
                              "subnet_keybox_status" (p2p-ring/project-subnet-keybox-status state eff-rctx)
                              "wire_protocol" wire-proto
                              "envelope_v2" (let [e2-st (:env2-state state)
                                                  pin-cnt (+ (count (or (:tier-a-pins e2-st) {}))
                                                             (count (or (:tier-b-pins e2-st) {})))
                                                  sh-stats (or (:shadow-pin-stats e2-st) {})
                                                  wrc (max (long (or (:would-reject-downgrade-count sh-stats) 0))
                                                           (long (or (get combined-diags :env2-would-reject-downgrade-count) 0)))
                                                  unp (max (long (or (:unpinned-v1-rx-count sh-stats) 0))
                                                           (long (or (get combined-diags :env2-unpinned-v1-rx-count) 0)))]
                                              {"env2_tx_count" (long (or (get combined-diags :env2-tx-count) 0))
                                               "env2_rx_count" (long (or (get combined-diags :env2-rx-count) 0))
                                               "env2_fallback_v1_count" (long (or (get combined-diags :env2-fallback-v1-count) 0))
                                               "env2_rejected_count" (long (or (get combined-diags :env2-rejected-count) 0))
                                               "env2_forbidden_wire_backref" (long (or (get combined-diags :env2-forbidden-wire-backref) 0))
                                               "env2_sign_failed" (long (or (get combined-diags :env2-sign-failed) 0))
                                               "wire_bounds_exceeded" (long (or (get combined-diags :wire-bounds-exceeded) 0))
                                               "env2_pin_persisted_count" pin-cnt
                                               "env2_would_reject_downgrade_count" wrc
                                               "env2_unpinned_v1_rx_count" unp
                                               "env2_mixed_subnet_v1_gossip_allowed_count" 0
                                               "last_downgrade_peer_hash" (:last-downgrade-peer-hash sh-stats)})})
                (contains? state :events-out) (assoc "events_out" (:events-out state))
                (:mdns-hostname state) (assoc "mdns_hostname" (:mdns-hostname state))
                (:lan-ip state) (assoc "lan_ip" (:lan-ip state))
                (seq (:default-p2p-candidates state)) (assoc "default_p2p_candidates" (:default-p2p-candidates state))
                (:runtime-root eff-rctx) (assoc "runtime_root" (:runtime-root eff-rctx)))]
     (merge resp
            {:state state
             :stalled? stalled?
             :stall-duration-ms stall-duration-ms
             :response resp
             :net-envelopes []
             :stdout-events []}))))

(defn- actionable-event? [ev]
  (when (map? ev)
    (let [ev-name (or (get ev "event") (:event ev))]
      (contains? actionable-event-types ev-name))))

(defn- unauthenticated-sig-invalid-event? [ev]
  (and (map? ev)
       (= "broadcast-rejected" (or (get ev "event") (:event ev)))
       (= "broadcast-sig-invalid" (or (get ev "reason") (:reason ev)))))

(defn- tag-and-enqueue-event
  ([state ev]
   (tag-and-enqueue-event state ev nil))
  ([state ev fallback-ts-ms]
   (if (actionable-event? ev)
     (let [cur-q (vec (or (:event-queue state) []))
           sig-flood-suppressed? (and (unauthenticated-sig-invalid-event? ev)
                                      (>= (count (filter unauthenticated-sig-invalid-event? cur-q)) 16))]
       (if sig-flood-suppressed?
         (common/bump-diag state :broadcast-sig-invalid-queue-throttled)
         (let [next-id (inc (long (or (:last-event-id state) 0)))
               existing-ts (when (map? ev)
                             (common/parse-long-safe (or (common/safe-map-get ev "timestamp_ms")
                                                         (common/safe-map-get ev :timestamp-ms)
                                                         (common/safe-map-get ev :timestamp_ms))
                                                     nil))
               ts-ms (or existing-ts
                         (when (some? fallback-ts-ms) (long fallback-ts-ms))
                         (long (or (:now-ms state) 0)))
               tagged (cond-> ev
                        (map? ev) (assoc "event_id" next-id
                                         :event-id next-id
                                         "timestamp_ms" ts-ms
                                         :timestamp-ms ts-ms))
               max-q (long (or (:max-event-queue-size state) 256))
               q (conj cur-q tagged)
               overflow? (> (count q) max-q)
               dropped (if overflow? (- (count q) max-q) 0)
               trimmed-q (if overflow? (subvec q dropped) q)
               hist0 (conj (vec (or (:event-history state) [])) tagged)
               trimmed-hist (if (> (count hist0) max-q)
                              (subvec hist0 (- (count hist0) max-q))
                              hist0)]
           (-> state
               (assoc :last-event-id next-id)
               (assoc :event-queue trimmed-q)
               (assoc :event-history trimmed-hist)
               (cond-> overflow?
                 (-> (common/bump-diag :event-queue-overflow dropped)
                     (common/bump-diag :dropped dropped)
                     (hub-msg/record-suppression :queue-overflow dropped)))))))
     state)))

(defn enqueue-actionable-events
  "Enqueues actionable events into state's persistent :event-queue tagged with monotonic event-id
   and `timestamp_ms` (preserving explicit event timestamps, or stamping `ts-ms` / `(:now-ms state)`)."
  ([state events]
   (enqueue-actionable-events state events nil))
  ([state events ts-ms]
   (reduce (fn [st ev] (tag-and-enqueue-event st ev ts-ms)) state events)))

(defn exec-wait
  "Pure reducer for 'wait' command (BIP-020 Catch 4).
   Separates global `event_id` cursor from per-stream `seq`/`broadcast_seq`, supports
   `subnet_id`, `session_id`, `min_seq`, `min_broadcast_seq`, `after_ts`, and non-destructive
   cursor-based reads so concurrent/reconnecting watchers never lose events."
  [state cmd-map]
  (let [peek? (or (true? (get cmd-map "peek"))
                  (true? (:peek cmd-map))
                  (= (get cmd-map "peek") "true"))
        block? (or (true? (get cmd-map "block"))
                   (true? (:block cmd-map))
                   (= (get cmd-map "block") "true"))
        non-destructive? (or (contains? cmd-map "cursor")
                             (contains? cmd-map :cursor)
                             (true? (get cmd-map "non_destructive"))
                             (true? (:non-destructive cmd-map)))
        req-cursor (when-let [c (or (get cmd-map "cursor") (:cursor cmd-map))]
                     (common/parse-long-safe c nil))
        min-seq (when-let [ms (or (get cmd-map "min_seq") (get cmd-map "min-seq") (:min-seq cmd-map))]
                  (common/parse-long-safe ms nil))
        min-bseq (when-let [mb (or (get cmd-map "min_broadcast_seq") (get cmd-map "min-broadcast-seq") (:min-broadcast-seq cmd-map))]
                   (common/parse-long-safe mb nil))
        sub-filter (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet cmd-map))
        sid-filter (or (get cmd-map "session_id") (get cmd-map "session-id") (:session-id cmd-map))
        after-ts (when-let [at (or (get cmd-map "after_ts") (get cmd-map "after-ts") (:after-ts cmd-map))]
                   (common/parse-long-safe at nil))
        until-ev (let [ue (or (get cmd-map "until_event") (get cmd-map "until-event") (:until-event cmd-map))]
                   (when (and (string? ue) (not (str/blank? ue)))
                     (str/trim ue)))
        net-uri (or (:network-uri state)
                    (config/resolve-network-uri (:bootstrap state))
                    "devnet.bitecho.org")
        filter-opts {:enforce-waitable-type? false
                     :cursor req-cursor
                     :session-id sid-filter
                     :subnet-id sub-filter
                     :network-uri net-uri
                     :min-seq min-seq
                     :min-broadcast-seq min-bseq
                     :after-ts after-ts
                     :until-event until-ev
                     :allow-eid-fallback-for-min-seq? (not non-destructive?)}
        has-filter? (or (some? req-cursor) (some? min-seq) (some? min-bseq)
                        (some? sub-filter) (some? sid-filter) (some? after-ts)
                        (some? until-ev))
        raw-q (if non-destructive?
                (let [hist (vec (or (:event-history state) []))]
                  (if (seq hist) hist (vec (or (:event-queue state) []))))
                (vec (or (:event-queue state) [])))
        [eligible-evs drop-reasons]
        (if has-filter?
          (reduce (fn [[matched drops] ev]
                    (if-let [reason (classify-wait-filter-drop-reason ev filter-opts)]
                      [matched (conj drops reason)]
                      [(conj matched ev) drops]))
                  [[] []]
                  raw-q)
          [raw-q []])
        st-counted (reduce (fn [s r] (hub-msg/record-suppression s r 1)) state drop-reasons)
        cursor (long (or (:event-ack-cursor st-counted) 0))]
    (if peek?
      (let [resp {"ok" true "events" eligible-evs "cursor" cursor "peek" true}]
        (merge resp {:state st-counted :response resp :net-envelopes [] :stdout-events []}))
      (if (seq eligible-evs)
        (let [norm-evs (mapv (fn [ev]
                               (let [eid (or (get ev "event_id") (:event-id ev) (get ev "eid") (:eid ev))]
                                 (cond-> ev
                                   eid (assoc "eid" eid :eid eid))))
                             eligible-evs)
              last-ev (last norm-evs)
              last-id (long (or (get last-ev "event_id") (:event-id last-ev) (get last-ev "eid") (:eid last-ev) (count norm-evs)))
              new-cursor (max cursor last-id)
              new-state (if non-destructive?
                          (assoc st-counted :event-ack-cursor new-cursor)
                          (let [matched-set (set eligible-evs)
                                remaining (filterv (fn [ev] (not (contains? matched-set ev)))
                                                   (vec (or (:event-queue st-counted) [])))]
                            (assoc st-counted :event-queue remaining :event-ack-cursor new-cursor)))
              resp {"ok" true "events" norm-evs "cursor" new-cursor}]
          (merge resp {:state new-state :response resp :net-envelopes [] :stdout-events []}))
        (let [resp (cond-> {"ok" true "events" [] "cursor" cursor}
                     block? (assoc "timeout" true)
                     (not block?) (assoc "park" true))]
          (merge resp {:state st-counted :response resp :net-envelopes [] :stdout-events []}))))))

;; =============================================================================
;; 2. Puzzle Hash & Isolated Fuel-Bounded Eval
;; =============================================================================

(defn exec-puzzle-hash
  "Computes canonical content CID and UTF-8 byte length for a puzzle source string."
  [state cmd-map]
  (let [src (or (get cmd-map "puzzle_source") (get cmd-map "puzzle-source")
                (:puzzle_source cmd-map) (:puzzle-source cmd-map))]
    (cond
      (or (nil? src) (and (string? src) (str/blank? src)))
      {:state state :response {"ok" false "error" "missing-puzzle-source"} :net-envelopes [] :stdout-events []}

      (not (puzzle/sci-loaded?))
      {:state state :response {"ok" false "error" "sci-runtime-not-loaded"} :net-envelopes [] :stdout-events []}

      :else
      (let [src-str (str src)
            cid (puzzle/puzzle-cid src-str)
            size-bytes (fressian/count-bytes (fressian/utf8->bytes src-str))]
        {:state state
         :response {"ok" true
                    "puzzle_hash" cid
                    "size_bytes" size-bytes}
         :net-envelopes []
         :stdout-events []}))))

(defn exec-puzzle-eval
  "Evaluates an SCI puzzle behind the `#9` isolated fuel-bounded executor boundary."
  [state cmd-map]
  (let [src (or (get cmd-map "puzzle_source") (get cmd-map "puzzle-source")
                (:puzzle_source cmd-map) (:puzzle-source cmd-map))]
    (cond
      (or (nil? src) (and (string? src) (str/blank? src)))
      {:state state :response {"ok" false "error" "missing-puzzle-source"} :net-envelopes [] :stdout-events []}

      (not (puzzle/sci-loaded?))
      {:state state :response {"ok" false "error" "sci-runtime-not-loaded"} :net-envelopes [] :stdout-events []}

      :else
      (let [raw-sol (or (get cmd-map "solution") (:solution cmd-map))
            solution (if (some? raw-sol) (common/parse-structured-arg raw-sol) {})
            amount (long (or (get cmd-map "amount") (:amount cmd-map) 1000))
            raw-payer (or (get cmd-map "payer") (:payer cmd-map))
            payer (if raw-payer
                    (or (:pubkey (common/resolve-counterparty state raw-payer)) raw-payer)
                    (or (:pubkey state) "0000000000000000000000000000000000000000000000000000000000000000"))
            raw-recv (or (get cmd-map "receiver") (get cmd-map "recipient")
                         (:receiver cmd-map) (:recipient cmd-map))
            receiver (if raw-recv
                       (or (:pubkey (common/resolve-counterparty state raw-recv)) raw-recv)
                       (or (:pubkey state) "1111111111111111111111111111111111111111111111111111111111111111"))
            raw-dh (or (get cmd-map "deliverable_hash") (get cmd-map "deliverable-hash")
                       (:deliverable_hash cmd-map) (:deliverable-hash cmd-map))
            src-cid (puzzle/puzzle-cid (str src))
            puzzle-hash (or (get cmd-map "puzzle_hash") (get cmd-map "puzzle-hash")
                            (:puzzle_hash cmd-map) (:puzzle-hash cmd-map)
                            src-cid)
            d-hash (or raw-dh puzzle-hash)
            to-epoch (long (or (get cmd-map "timeout_epoch") (get cmd-map "timeout-epoch")
                               (get cmd-map "expires_epoch") (get cmd-map "expires-epoch")
                               (:timeout_epoch cmd-map) (:timeout-epoch cmd-map)
                               100))
            epoch (long (or (get cmd-map "epoch") (:epoch cmd-map) (:epoch state) 1))
            intent-id (str (or (get cmd-map "intent_id") (get cmd-map "intent-id")
                               (get cmd-map "escrow_id") (get cmd-map "escrow-id")
                               (:intent_id cmd-map) (:intent-id cmd-map)
                               "eval-intent"))
            env-ctx {:amount amount
                     :receiver receiver
                     :payer payer
                     :deliverable-hash d-hash
                     :puzzle-hash puzzle-hash
                     :timeout-epoch to-epoch
                     :epoch epoch
                     :escrow-id intent-id}
            fuel-budget (long (or (common/parse-long-safe (or (get cmd-map "fuel_budget")
                                                              (get cmd-map "fuel-budget")
                                                              (get cmd-map "max_steps")
                                                              (get cmd-map "max-steps")
                                                              (:fuel_budget cmd-map)
                                                              (:fuel-budget cmd-map)
                                                              (:max_steps cmd-map)
                                                              (:max-steps cmd-map))
                                                          nil)
                                  executor/default-fuel-budget))
            req (executor/make-exec-request
                 {:behavior-cid puzzle-hash
                  :behavior-source (str src)
                  :state-ref {:epoch epoch :subnet-id (:subnet-id state)}
                  :message solution
                  :env env-ctx
                  :fuel-budget fuel-budget})
            outcome (executor/execute-sci-puzzle req)
            committed (executor/commit-executor-outcome state outcome)
            valid? (true? (:committed? committed))
            conds (get-in committed [:proposal :conditions])]
        {:state (:state committed)
         :response (cond-> {"ok" true
                            "valid" valid?
                            "puzzle_hash" puzzle-hash
                            "behavior_cid" (:behavior-cid outcome)
                            "fuel_budget" (:fuel-budget outcome)
                            "fuel_used" (:fuel-used outcome)
                            "conditions" (mapv (fn [c] (cond-> {"type" (name (:type c))}
                                                         (:receiver c) (assoc "receiver" (:receiver c))
                                                         (:amount c) (assoc "amount" (:amount c))
                                                         (:epoch c) (assoc "epoch" (:epoch c))))
                                               conds)
                            "error" (some-> (:error outcome) name)}
                     (:failure-type outcome) (assoc "failure_type" (name (:failure-type outcome))))
         :net-envelopes []
         :stdout-events []}))))

;; =============================================================================
;; 3. Statusz Planning, Effect Planner, State Schema & Protocols Introspection
;; =============================================================================

(defn prepare-statusz-query
  "Pure Sans-IO pre-flight normalizer for `ctl statusz` CLI queries."
  [state cmd-map opts]
  (let [raw-url (or (get cmd-map "relay_url")
                    (get cmd-map "relay-url")
                    (:relay-url cmd-map)
                    (:relay-url opts)
                    (get-in state [:bootstrap :relay-url])
                    (get-in state [:bootstrap :relay :url])
                    "https://ns1.bitecho.org")
        http-url (when (and (string? raw-url) (not (str/blank? raw-url)))
                   (str/trim raw-url))
        raw-peer (or (get cmd-map "peer")
                     (get cmd-map "node_id")
                     (:peer cmd-map)
                     (:node-id cmd-map)
                     (:node-id opts))
        node-id (when (and (some? raw-peer) (not (str/blank? (str raw-peer))))
                  (str/trim (str raw-peer)))
        relay-only? (boolean (or (get cmd-map "relay_only")
                                 (get cmd-map "relay-only")
                                 (:relay-only? cmd-map)
                                 (:relay-only? opts)))
        raw-tms (or (get cmd-map "timeout_ms")
                    (get cmd-map "timeout-ms")
                    (:timeout-ms cmd-map)
                    (:timeout-ms opts)
                    5000)
        timeout-ms (long (max 500 (if (number? raw-tms) raw-tms 5000)))]
    (cond-> {:http-url http-url
             :relay-only? relay-only?
             :timeout-ms timeout-ms
             :transport (:transport opts)}
      node-id (assoc :node-id node-id))))

(defn- infer-statusz-peer-id-from-url
  [url]
  (when (and (string? url) (not (str/blank? url)))
    (let [raw (str/lower-case (str/trim url))
          no-scheme (str/replace raw #"^https?://" "")
          host (first (str/split no-scheme #"[/:?#]"))
          label (first (str/split (or host "") #"\."))]
      (when (contains? #{"ns1" "ns2" "ns3" "node1" "node2" "node3"} label)
        label))))

(defn- normalize-bootstrap-node-maps
  [raw-nodes]
  (cond
    (map? raw-nodes)
    (vec (keep (fn [[k v]]
                 (when (map? v)
                   (let [nid (or (:node-id v) (if (keyword? k) (name k) (str k)))]
                     (assoc v :node-id (str/lower-case (str nid))))))
               raw-nodes))

    (sequential? raw-nodes)
    (vec (keep (fn [v]
                 (when (map? v)
                   (let [nid (:node-id v)]
                     (cond-> v
                       (some? nid) (assoc :node-id (str/lower-case (if (keyword? nid) (name nid) (str nid))))))))
               raw-nodes))

    :else []))

(defn resolve-statusz-target-node
  "Pure Sans-IO target node resolver for `ctl statusz` (`H1` + `M1`)."
  [state prep opts]
  (let [raw-nodes (or (get-in state [:bootstrap :nodes])
                      (get-in opts [:bootstrap :nodes]))
        nodes (normalize-bootstrap-node-maps raw-nodes)
        find-by-id (fn [id-str]
                     (when (and (string? id-str) (not (str/blank? id-str)))
                       (let [want (str/lower-case (str/trim id-str))]
                         (first (filter #(= want (:node-id %)) nodes)))))
        explicit-peer (:node-id prep)
        url-peer (infer-statusz-peer-id-from-url (:http-url prep))
        infra-ids #{"ns1" "ns2" "ns3"}
        infra-nodes (sort-by :node-id (filter #(contains? infra-ids (:node-id %)) nodes))]
    (cond
      (some? explicit-peer)
      (find-by-id explicit-peer)

      (some? url-peer)
      (find-by-id url-peer)

      (seq infra-nodes)
      (first infra-nodes)

      (seq nodes)
      (first (sort-by :node-id nodes))

      :else nil)))

(defn format-statusz-response
  "Pure Sans-IO canonical CLI response formatter for `ctl statusz` outcomes."
  [outcome]
  (let [ok? (true? (:ok? outcome))
        transport (when-let [t (:transport outcome)]
                    (if (keyword? t) (name t) (str t)))
        fallback? (boolean (:fallback? outcome))]
    (if ok?
      (cond-> {"ok" true
               "cmd" "statusz"
               "fallback" fallback?
               "statusz" (or (:statusz outcome) (:data outcome) {})}
        transport (assoc "transport" transport))
      (cond-> {"ok" false
               "cmd" "statusz"
               "fallback" fallback?
               "error" (let [e (:error outcome)]
                         (cond
                           (keyword? e) (name e)
                           (string? e) e
                           :else "statusz-query-failed"))}
        transport (assoc "transport" transport)))))

(defn plan-command-effects
  "Pure declarative shell-effect planner (`BIP-037` Wave 2 #1 & #2)."
  [state eff-verb _cmd-map res]
  (let [base-effs (vec (or (:effects res) []))
        has-eff? (fn [k] (boolean (some #(= k (:effect %)) base-effs)))
        envs (vec (or (:net-envelopes res) []))
        pub-art (when (and (contains? #{"anchor-subnet" "capability-publish"} eff-verb)
                           (true? (get-in res [:response "ok"])))
                  (hub-storage/extract-publishable-pointer-artifact (or (:state res) state) eff-verb res))]
    (cond-> base-effs
      (and (seq envs) (not (has-eff? :net/send-envelopes)))
      (conj {:effect :net/send-envelopes :envelopes envs})

      (and pub-art (not (has-eff? :http/replicate-pointer)))
      (conj {:effect :http/replicate-pointer
             :verb eff-verb
             :artifact pub-art}))))

(def current-state-schema-version
  "Current light-node persistence schema version (`BIP-037` Wave 4 §A3)."
  2)

(defn migrate-light-state-schema
  "Pure schema migration (`BIP-037` Wave 4 §A3)."
  [state]
  (let [v (long (or (:state-schema-version state) 1))]
    (cond-> (or state {})
      (< v 2) (assoc :state-schema-version current-state-schema-version)
      (nil? (:events-cursor state)) (assoc :events-cursor {:seq 0 :offset 0}))))

(defn record-events-cursor
  "Pure atomic state+events-cursor update (`BIP-037` Wave 4 §A3)."
  [state cursor-map]
  (-> (migrate-light-state-schema state)
      (assoc :events-cursor (merge {:seq 0 :offset 0} (or cursor-map {})))))

(defn exec-protocols
  "BIP-037 Wave 4 §B #5 & Wave 5 §C #6: Protocol introspection verb."
  [state effective-map]
  (let [sub-filter (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
        caps (if (and (:read-index state) (map? (:read-index state)))
               (read-index/query-capabilities (:read-index state) (cond-> {} sub-filter (assoc :subnet (str sub-filter))))
               [])
        b-cid (or (executor/normalize-cid64 (:behavior-cid state))
                  (executor/compute-behavior-cid {:runtime-role :light-node
                                                  :version config/version
                                                  :verbs cli/supported-cli-verbs}))]
    {:state state
     :response {"ok" true
                "schema_version" "bitecho.protocols/v1"
                "behavior_cid" b-cid
                "executor_contract" executor/executor-contract-version
                "verbs" cli/supported-cli-verbs
                "command_specs" (vec (sort (keys (cli/supported-command-specs))))
                "wire_versions" {"min" common/min-supported-wire-version
                                 "max" common/max-supported-wire-version
                                 "current" common/current-wire-version}
                "capabilities_count" (count caps)
                "capabilities" (vec caps)}
     :net-envelopes []
     :stdout-events []}))

;; =============================================================================
;; 4. Datalog Query, Mode-B Verification & Archival Telemetry Reconstruction
;; =============================================================================

(defn datalog-val->json
  "Pure converter transforming clj-datalog query results/basis into JSON-safe values
   across JVM and ClojureScript."
  [v]
  (cond
    (keyword? v) (if-let [ns-s (namespace v)]
                   (str ns-s "/" (name v))
                   (name v))
    (symbol? v) (str v)
    (map? v) (into {} (map (fn [[k val]]
                             [(if (keyword? k)
                                (if-let [ns-s (namespace k)]
                                  (str ns-s "/" (name k))
                                  (name k))
                                (str k))
                              (datalog-val->json val)])
                           v))
    (set? v) (mapv datalog-val->json v)
    (sequential? v) (mapv datalog-val->json v)
    :else v))

(defn apply-mode-b-query-result
  "Pure W2.3 Mode B client verifier & monotonic floor advancer (`BIP-050 §3.1.2`)."
  [state query mode-b-response verify-opts]
  (let [base-opts (cond-> {:mode-b-floors (:mode-b-floors state)
                           :seen-witness-buckets (:seen-witness-buckets state)
                           :local-clock-ms (or (:now-ms state) 0)}
                    (map? (:chain-state-qc state))
                    (assoc :chain-state-qc (:chain-state-qc state)))
        eff-opts (merge base-opts
                        (into {} (filter (comp some? val)) (or verify-opts {})))
        res (cap-dl/verify-mode-b-response query mode-b-response eff-opts)]
    (if (:ok? res)
      (let [next-st (-> state
                        (assoc :mode-b-floors (:mode-b-floors res))
                        (cond-> (:seen-witness-buckets res)
                          (assoc :seen-witness-buckets (:seen-witness-buckets res)))
                        (common/bump-diag :mode-b-queries-verified))
            rows (datalog-val->json (:tuples res))]
        {:ok? true
         :state next-st
         :response (cond-> {"ok" true
                            "mode" "mode-b"
                            "results" rows
                            "count" (count rows)
                            "mode_b_floors" (datalog-val->json (:mode-b-floors res))}
                     (:basis mode-b-response) (assoc "basis" (datalog-val->json (:basis mode-b-response))))
         :effects (or (:effects res) [])
         :net-envelopes []
         :stdout-events []})
      (let [err-k (or (:error res) :mode-b-proof-invalid)]
        {:ok? false
         :error err-k
         :state (common/bump-diag state err-k)
         :response {"ok" false
                    "mode" "mode-b"
                    "error" (name err-k)}
         :effects (or (:effects res) [])
         :net-envelopes []
         :stdout-events []}))))

(defn exec-datalog-query
  "BIP-039 Wave B (`query --datalog`) + BIP-050 Wave 2 (`W2.3`): Pure Sans-IO Datalog query execution."
  [state cmd-map]
  (let [raw-q (or (get cmd-map "datalog")
                  (get cmd-map "query")
                  (:datalog cmd-map)
                  (:query cmd-map))
        mode-b-resp (or (get cmd-map "mode_b_response")
                        (:mode-b-response cmd-map))]
    (if (map? mode-b-resp)
      (let [parsed-raw (if (string? raw-q)
                         (cap-dl/parse-datalog-rpc-query raw-q)
                         {:ok? true :q (or raw-q {})})]
        (if-not (:ok? parsed-raw)
          (let [err-k (:error parsed-raw)]
            {:state (common/bump-diag state err-k)
             :response {"ok" false
                        "error" (name err-k)}
             :effects [{:effect :diagnose
                        :type :diagnose
                        :reason err-k}]
             :net-envelopes []
             :stdout-events []})
          (let [v-opts (or (get cmd-map "mode_b_verify_opts")
                           (:mode-b-verify-opts cmd-map)
                           {})
                r (apply-mode-b-query-result state (:q parsed-raw) mode-b-resp v-opts)]
            (dissoc r :ok? :error))))

      (if (or (nil? raw-q) (and (string? raw-q) (str/blank? raw-q)))
        {:state (common/bump-diag state :missing-datalog-query)
         :response {"ok" false
                    "error" "missing-datalog-query"}
         :effects [{:effect :diagnose
                    :type :diagnose
                    :reason :missing-datalog-query}]
         :net-envelopes []
         :stdout-events []}
        (let [parsed (if (string? raw-q)
                       (try
                         {:ok? true :q (edn/read-string raw-q)}
                         (catch #?(:clj Exception :cljs :default) e
                           {:ok? false :detail #?(:clj (.getMessage e) :cljs (.-message e))}))
                       {:ok? true :q raw-q})]
          (if-not (:ok? parsed)
            {:state (common/bump-diag state :invalid-datalog-query)
             :response {"ok" false
                        "error" "invalid-datalog-query"
                        "detail" (or (:detail parsed) "edn-parse-failed")}
             :effects [{:effect :diagnose
                        :type :diagnose
                        :reason :invalid-datalog-query
                        :detail (or (:detail parsed) "edn-parse-failed")}]
             :net-envelopes []
             :stdout-events []}
            (let [ri (read-index/ensure-read-index state)
                  st-with-ri (assoc state :read-index ri)
                  qres (try
                         (dq/q (:db ri) (:q parsed) {:allow-partial? true
                                                     :allow-full-scan? true})
                         (catch #?(:clj Exception :cljs :default) e
                           {:ok? false
                            :error :datalog-query-failed
                            :detail #?(:clj (.getMessage e) :cljs (.-message e))}))]
              (if (:ok? qres)
                (let [rows (datalog-val->json (:results qres))]
                  {:state st-with-ri
                   :response {"ok" true
                              "results" rows
                              "count" (count rows)
                              "basis" (datalog-val->json (:basis qres))}
                   :net-envelopes []
                   :stdout-events []})
                (let [err-str (if (keyword? (:error qres))
                                (name (:error qres))
                                (str (or (:error qres) "datalog-query-failed")))]
                  {:state (common/bump-diag st-with-ri :datalog-query-failed)
                   :response (cond-> {"ok" false
                                      "error" err-str}
                               (:detail qres) (assoc "detail" (:detail qres))
                               (:basis qres) (assoc "basis" (datalog-val->json (:basis qres))))
                   :effects [{:effect :diagnose
                              :type :diagnose
                              :reason :datalog-query-failed
                              :error err-str}]
                   :net-envelopes []
                   :stdout-events []})))))))))

(defn hydrate-telemetry-into-read-index
  "Wave 11C (`BIP-050-DATALOG-TELEMETRY-HYDRATION`): Purely projects reconstructed archival
   telemetry snapshot maps into `(:read-index state)` using `tarchive/digest->telemetry-facts`
   and `read-index/hydrate-telemetry-digests`. Skips hydration on ephemeral nodes.
   Returns `{:state next-state :indexed-count n :skipped-count m}`."
  [state norm-sub snapshots]
  (if (or (true? (:ephemeral-node? state)) (empty? snapshots))
    {:state state :indexed-count 0 :skipped-count 0}
    (let [{:keys [bundles skipped]}
          (reduce (fn [acc s]
                    (let [raw-digest (if (map? (:digest s)) (:digest s) s)
                          res (tarchive/digest->telemetry-facts
                               raw-digest
                               {:snapshot-cid (:snapshot-cid s)
                                :subnet-id norm-sub
                                :epoch-finalized (or (:epoch-finalized s) (:finalized-epoch raw-digest))
                                :witness-epoch (or (:witness-epoch s) (:head-epoch raw-digest))})]
                      (if (:ok? res)
                        (update acc :bundles conj res)
                        (update acc :skipped inc))))
                  {:bundles [] :skipped 0}
                  snapshots)
          indexed-count (reduce + 0 (map #(count (:facts %)) bundles))
          st-skipped (if (pos? skipped)
                       (common/bump-diag state :telemetry-hydration-skipped skipped)
                       state)]
      (if (empty? bundles)
        {:state st-skipped :indexed-count 0 :skipped-count skipped}
        (let [ri0 (read-index/ensure-read-index st-skipped)
              ri1 (-> ri0
                      (read-index/hydrate-telemetry-digests bundles)
                      (read-index/with-source-refs st-skipped))]
          {:state (assoc st-skipped :read-index ri1)
           :indexed-count indexed-count
           :skipped-count skipped})))))

(defn exec-telemetry-reconstruct
  "BIP-050 Wave 2 (`W2.5`) + Wave 11C: Pure Sans-IO bounded archival telemetry reconstruction
   with non-ephemeral derived `clj-datalog` `:telemetry/*` hydration."
  [state cmd-map]
  (let [raw-sub (or (get cmd-map "subnet_id")
                    (get cmd-map "subnet")
                    (:subnet-id cmd-map)
                    (:subnet cmd-map)
                    (:subnet-id state)
                    "devnet.bitecho.org")
        norm-sub (sb/normalize-subnet-id raw-sub)
        raw-head (or (get cmd-map "head_cid") (:head-cid cmd-map))
        head-cid (when (string? raw-head) (str/lower-case (str/trim raw-head)))
        raw-rpk (or (get cmd-map "reader_pubkey") (:reader-pubkey cmd-map))
        norm-rpk (when (string? raw-rpk) (str/lower-case (str/trim raw-rpk)))
        reader (or (get cmd-map "reader")
                   (:reader cmd-map)
                   (get-in state [:kem-member-keys :reader])
                   (get state :kem-member-keys))
        ent (or (get cmd-map "reader_entitlement") (:reader-entitlement cmd-map))
        proof (or (get cmd-map "archival_proof") (:archival-proof cmd-map))
        ep-raw (or (get cmd-map "key_epoch")
                   (:key-epoch cmd-map)
                   (get-in proof [:epoch-keybox :key-epoch])
                   1)
        ep (if (integer? ep-raw) (long ep-raw) 1)
        max-raw (or (get cmd-map "max_snapshots") (:max-snapshots cmd-map) tarchive/max-range-snapshots)
        max-snaps (if (integer? max-raw) (long max-raw) tarchive/max-range-snapshots)
        skip-w? (true? (or (get cmd-map "skip_witness_verify") (:skip-witness-verify cmd-map)))
        ephemeral? (true? (:ephemeral-node? state))
        arch-kboxes (when-not ephemeral? (:archival-keyboxes state))
        sub-pol (or (get-in state [:subnet-policies norm-sub])
                    (get-in state [:subnet-policies raw-sub])
                    (:subnet-policy state))
        w-chain (or (:witness-chain state)
                    (get-in state [:witness-chains norm-sub]))
        qc (:chain-state-qc state)
        anchors (:trusted-root-anchors state)
        fail-res (fn [err-k detail]
                   {:state (common/bump-diag state err-k)
                    :response (cond-> {"ok" false
                                       "error" (name err-k)}
                                (some? detail) (assoc "detail" (if (keyword? detail) (name detail) (str detail))))
                    :effects [(cond-> {:effect :diagnose
                                       :type :diagnose
                                       :reason err-k}
                                (some? detail) (assoc :detail detail))]
                    :net-envelopes []
                    :stdout-events []})]
    (cond
      (nil? norm-sub)
      (fail-res :invalid-subnet-id nil)

      (or (<= max-snaps 0) (> max-snaps tarchive/max-range-snapshots))
      (fail-res :telemetry-range-cap-exceeded nil)

      (or (nil? head-cid) (str/blank? (str head-cid)))
      (fail-res :missing-head-cid :missing-head-cid)

      (not (schema/valid-cid64? head-cid))
      (fail-res :invalid-head-cid :invalid-head-cid)

      (and norm-rpk (map? ent) (not= norm-rpk (some-> (:reader-pubkey ent) str str/trim str/lower-case)))
      (fail-res :forbidden-archival-keybox :reader-pubkey-mismatch)

      :else
      (let [k-res (sb/resolve-decrypt-epoch-key
                   state norm-sub ep
                   {:allow-historical-epochs? true
                    :archival-keyboxes arch-kboxes
                    :subnet-policy sub-pol
                    :witness-chain w-chain
                    :chain-state-qc qc
                    :trusted-root-anchors anchors
                    :snapshot-cid head-cid
                    :reader-entitlement ent
                    :archival-proof proof
                    :ephemeral-node? ephemeral?
                    :max-entitlement-epoch-span sb/max-entitlement-epoch-span})]
        (if-not (:ok? k-res)
          (fail-res (or (:error k-res) :forbidden-archival-keybox) (:detail k-res))
          (let [store (or (:telemetry-snapshot-store state) {})
                rec (tarchive/reconstruct-range
                     head-cid store reader
                     (cond-> {:max-range-snapshots max-snaps
                              :skip-witness-verify? skip-w?}
                       (:cached-witness-batch proof) (assoc :cached-witness-batch (:cached-witness-batch proof))))]
            (if-not (:ok? rec)
              (fail-res (or (:error rec) :telemetry-chain-broken) (:detail rec))
              (let [hydrated (hydrate-telemetry-into-read-index state norm-sub (:snapshots rec))
                    snaps (mapv (fn [s]
                                  {"snapshot_cid" (:snapshot-cid s)
                                   "epoch_finalized" (:epoch-finalized s)
                                   "witness_epoch" (:witness-epoch s)
                                   "unsealed_bytes" (long (or (:unsealed-bytes s) 0))
                                   "digest" (datalog-val->json (:digest s))})
                                (:snapshots rec))]
                {:state (:state hydrated)
                 :response {"ok" true
                            "cmd" "telemetry-reconstruct"
                            "subnet_id" norm-sub
                            "head_cid" head-cid
                            "key_epoch" ep
                            "count" (count snaps)
                            "indexed_telemetry_count" (:indexed-count hydrated)
                            "total_unsealed_bytes" (long (or (:total-unsealed-bytes rec) 0))
                            "snapshots" snaps}
                 :net-envelopes []
                 :stdout-events []}))))))))

;; =============================================================================
;; 5. VCS Pure Sans-IO Reducer (Checkout / Export-Git / Fetch / Apply / Write)
;; =============================================================================

(defn vcs-blob-bytes
  "Purely extracts raw blob bytes for `cid` from hot `:artifact-blobs`, `:blobs`, or `:storage-blobs`."
  [state cid]
  (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))
        raw (when norm-cid
              (or (get-in state [:artifact-blobs norm-cid])
                  (get-in state [:blobs norm-cid])
                  (get-in state [:storage-blobs norm-cid])))]
    (cond
      (nil? raw) nil
      (map? raw) (or (:blob/bytes raw) (:bytes raw))
      :else raw)))

(defn vcs-cmd-tokens
  "Purely normalizes a `vcs` command map into the canonical token vector expected by
   `bitecho.vcs.checkout/parse-vcs-ctl-command`."
  [cmd-map]
  (or (when-let [t (or (get cmd-map "tokens") (:tokens cmd-map))]
        (when (sequential? t) (vec (map str t))))
      (let [sub (or (get cmd-map "subcommand") (:subcommand cmd-map))
            tcid (or (get cmd-map "tree_cid") (:tree-cid cmd-map))
            btcid (or (get cmd-map "base_tree_cid") (:base-tree-cid cmd-map))
            exp-cid (or (get cmd-map "expected_result_tree_cid") (:expected-result-tree-cid cmd-map))
            odir (or (get cmd-map "out_dir") (:out-dir cmd-map))
            idir (or (get cmd-map "in_dir") (:in-dir cmd-map))
            ofile (or (get cmd-map "out") (:out cmd-map))
            pstr (or (get cmd-map "patch") (:patch cmd-map))
            pfile (or (get cmd-map "patch_file") (:patch-file cmd-map))
            ptr-path (or (get cmd-map "path") (:path cmd-map))
            seq-v (or (get cmd-map "seq") (:seq cmd-map))
            burn-v (or (get cmd-map "burn") (:burn cmd-map))
            local-only? (boolean (or (true? (get cmd-map "local_only"))
                                     (true? (get cmd-map "local-only"))
                                     (true? (:local-only cmd-map))))
            sync? (boolean (or (true? (get cmd-map "sync"))
                               (true? (:sync cmd-map))
                               (true? (:sync? cmd-map))))
            mcap (or (get cmd-map "max_checkout_bytes") (:max-checkout-bytes cmd-map))
            sub-id (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))]
        (cond-> ["vcs"]
          sub (conj (str sub))
          tcid (into ["--tree-cid" (str tcid)])
          btcid (into ["--base-tree-cid" (str btcid)])
          exp-cid (into ["--expected-result-tree-cid" (str exp-cid)])
          odir (into ["--out-dir" (str odir)])
          idir (into ["--in-dir" (str idir)])
          ofile (into ["--out" (str ofile)])
          (some? pstr) (into ["--patch" (str pstr)])
          pfile (into ["--patch-file" (str pfile)])
          ptr-path (into ["--path" (str ptr-path)])
          (some? seq-v) (into ["--seq" (str seq-v)])
          (some? burn-v) (into ["--burn" (str burn-v)])
          local-only? (conj "--local-only")
          sync? (conj "--sync")
          mcap (into ["--max-checkout-bytes" (str mcap)])
          sub-id (into ["--subnet-id" (str sub-id)])))))

(defn vcs-fail-response
  "Pure Rule-5 failure helper incrementing `[:diagnostics err-k]` and emitting `:diagnose`."
  [state err-k & [detail op-name]]
  {:ok? false
   :state (common/bump-diag state err-k)
   :response (cond-> {"ok" false
                      "cmd" "vcs"
                      "error" (name err-k)}
               op-name (assoc "op" op-name)
               detail (assoc "detail" (datalog-val->json detail)))
   :effects [{:effect :diagnose
              :type :diagnose
              :reason err-k
              :detail detail}]
   :net-envelopes []
   :stdout-events []})

(defn prepare-vcs-write
  "BIP-052 Phase A (Pure Sans-IO): Phase 1 of fail-closed `vcs import` / `vcs apply`."
  [state {:keys [op parsed tree tree-cid tree-blob file-blobs base-tree-cid
                 files-count total-bytes min-remote-seq now-ms]}
   privkey-bytes default-sub]
  (let [op-name (case op :vcs/import "import" :vcs/apply "apply" (name op))
        burn-amt (long (max 0 (long (or (:burn parsed) 0))))
        burn-chk (common/check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      (vcs-fail-response state (or (:error burn-chk) :insufficient-spendable-balance)
                         {:burn burn-amt} op-name)
      (let [subnet (str (or (:subnet-id parsed) default-sub (:subnet-id state) config/default-network-uri))
            ptr-path (:path parsed)
            local-only? (boolean (:local-only? parsed))
            file-blob-vec (->> (sort-by key (or file-blobs {}))
                               (mapv (fn [[c b]]
                                       (if (map? b)
                                         b
                                         {:blob/cid c
                                          :blob/bytes b
                                          :blob/media-type "application/octet-stream"}))))
            ordered-blobs (cond-> file-blob-vec
                            (map? tree-blob) (conj tree-blob))]
        (if-not (and (string? ptr-path) (not (str/blank? ptr-path)))
          {:ok? true
           :state state
           :write-intent {:op op
                          :op-name op-name
                          :subnet subnet
                          :tree tree
                          :tree-cid tree-cid
                          :tree-blob tree-blob
                          :file-blobs file-blobs
                          :upload-blobs ordered-blobs
                          :base-tree-cid base-tree-cid
                          :files-count (long (or files-count (count (:entries tree))))
                          :total-bytes (long (or total-bytes 0))
                          :burn burn-amt
                          :local-only? local-only?
                          :net-envelopes []}}
          (let [local-prev-seq (long (or (get-in state [:artifact-min-seqs [subnet ptr-path]])
                                         (when-let [p (get-in state [:artifact-pointers [subnet ptr-path]])]
                                           (:pointer/seq p))
                                         (when-let [t (get-in state [:artifact-tombstones [subnet ptr-path]])]
                                           (:pointer/seq t))
                                         0))
                prev-seq (max local-prev-seq (long (or min-remote-seq 0)))
                seq-num (long (if (some? (:seq parsed)) (:seq parsed) (inc prev-seq)))]
            (cond
              (<= seq-num prev-seq)
              (vcs-fail-response state :stale-pointer-seq
                                 {:seq seq-num :current-seq prev-seq :path ptr-path} op-name)

              (and (not local-only?) (nil? privkey-bytes))
              (vcs-fail-response state :vcs-missing-signing-key
                                 {:op op-name :path ptr-path} op-name)

              :else
              (let [my-pub (common/normalize-pubkey-hex (:pubkey state))
                    ts (long (or (common/parse-long-safe now-ms nil)
                                 (common/parse-long-safe (:now-ms parsed) nil)
                                 (common/parse-long-safe (:now-ms state) nil)
                                 0))
                    replicas (when (sequential? (:artifact-replicas state))
                               (vec (map str (:artifact-replicas state))))
                    ptr-res (when (and (not local-only?) privkey-bytes)
                              (let [unsigned-ptr (cond-> {:pointer/subnet subnet
                                                          :pointer/path ptr-path
                                                          :pointer/authority my-pub
                                                          :pointer/seq seq-num
                                                          :pointer/leader-term 1
                                                          :pointer/target tree-cid
                                                          :pointer/proof (hub-storage/artifact-put-pointer-proof state ptr-path)
                                                          :pointer/timestamp ts}
                                                   (seq replicas) (assoc :pointer/replicas replicas))]
                                (rc/sign-record-pointer privkey-bytes unsigned-ptr)))]
                (if (and ptr-res (not (:ok? ptr-res)))
                  (vcs-fail-response state (:error ptr-res) {:op op-name :path ptr-path} op-name)
                  (let [ptr (when ptr-res
                              (cond-> (assoc (:pointer ptr-res) :pointer/timestamp ts)
                                (seq replicas) (assoc :pointer/replicas replicas)))
                        rep-payload (when ptr
                                      {:protocol-version common/current-wire-version
                                       :type :artifact-replicate
                                       :subnet-id subnet
                                       :blob tree-blob
                                       :pointer ptr})
                        gossip-env (when (and (not local-only?) rep-payload privkey-bytes)
                                     (common/build-gossip-envelope my-pub privkey-bytes (common/freeze-payload rep-payload) burn-amt subnet))
                        committed-burn (if gossip-env burn-amt 0)]
                    {:ok? true
                     :state state
                     :write-intent {:op op
                                    :op-name op-name
                                    :subnet subnet
                                    :path ptr-path
                                    :seq seq-num
                                    :pointer ptr
                                    :tree tree
                                    :tree-cid tree-cid
                                    :tree-blob tree-blob
                                    :file-blobs file-blobs
                                    :upload-blobs ordered-blobs
                                    :base-tree-cid base-tree-cid
                                    :files-count (long (or files-count (count (:entries tree))))
                                    :total-bytes (long (or total-bytes 0))
                                    :burn committed-burn
                                    :local-only? local-only?
                                    :net-envelopes (if gossip-env [gossip-env] [])}}))))))))))

(defn commit-vcs-write-outcome
  "BIP-052 Phase A (Pure Sans-IO): Phase 2 of fail-closed `vcs import` / `vcs apply`."
  [state write-intent outcome]
  (let [{:keys [op-name subnet path pointer tree-cid tree-blob file-blobs upload-blobs
                base-tree-cid files-count total-bytes burn local-only? net-envelopes]
         ptr-seq :seq} write-intent
        ok? (true? (:ok? outcome))]
    (if-not ok?
      (let [err-k (or (:error-kw outcome) :vcs-upload-failed)
            detail (cond-> {:tree-cid tree-cid}
                     (:stage outcome) (assoc :stage (:stage outcome))
                     (:status outcome) (assoc :status (:status outcome))
                     (:detail outcome) (assoc :detail (:detail outcome)))]
        (cond-> (vcs-fail-response state err-k detail op-name)
          (:error outcome) (assoc-in [:response "error"] (str (:error outcome)))
          (:status outcome) (assoc-in [:response "status"] (:status outcome))))
      (let [all-blobs (if (seq upload-blobs)
                        upload-blobs
                        (cond-> (vec (for [[c b] (sort-by key (or file-blobs {}))]
                                       (if (map? b) b {:blob/cid c :blob/bytes b :blob/media-type "application/octet-stream"})))
                          (map? tree-blob) (conj tree-blob)))
            next-state (reduce (fn [st b]
                                 (let [c (:blob/cid b)]
                                   (cond-> st
                                     (and c b)
                                     (-> (assoc-in [:artifact-blobs c] b)
                                         (assoc-in [:blobs c] b)))))
                               state
                               all-blobs)
            commit-ptr? (and (map? pointer) (string? path) (not (str/blank? path)) (not local-only?))
            next-state (cond-> next-state
                         commit-ptr?
                         (-> (assoc-in [:artifact-pointers [subnet path]] pointer)
                             (assoc-in [:artifact-min-seqs [subnet path]] ptr-seq))
                         (and commit-ptr? (pos? (long (or burn 0))))
                         (update-in [:local-accounting :burned-ech] (fnil + 0) (long burn))
                         (and commit-ptr? (pos? (long (or burn 0))) (some? (get-in next-state [:account :spendable])))
                         (update-in [:account :spendable] #(max 0 (- (long %) (long burn)))))
            cache-effs (mapv (fn [b]
                               {:effect :put-cache-blob
                                :cid (:blob/cid b)
                                :bytes (:blob/bytes b)})
                             all-blobs)
            uploaded-count (long (or (:uploaded-count outcome) (if local-only? 0 (count all-blobs))))
            resp (cond-> {"ok" true
                          "cmd" "vcs"
                          "op" op-name
                          "tree_cid" tree-cid
                          "subnet_id" subnet
                          "files_count" files-count
                          "total_bytes" total-bytes
                          "uploaded_blobs" uploaded-count
                          "local_only" (boolean local-only?)}
                   (= op-name "apply")
                   (assoc "base_tree_cid" base-tree-cid
                          "candidate_tree_cid" tree-cid
                          "new_blobs_count" (count (or file-blobs {})))
                   (and path (or commit-ptr? local-only?))
                   (assoc "path" path)
                   commit-ptr?
                   (assoc "seq" ptr-seq
                          "burn" (long (or burn 0))))]
        {:ok? true
         :state next-state
         :response resp
         :effects cache-effs
         :cache-effects cache-effs
         :net-envelopes (if commit-ptr? net-envelopes [])
         :stdout-events []}))))

(defn exec-vcs
  "BIP-052 Wave 2 + Phase A: Pure Sans-IO `vcs` handler."
  ([state cmd-map]
   (exec-vcs state cmd-map nil nil))
  ([state cmd-map privkey-bytes default-sub]
   (let [tokens (vcs-cmd-tokens cmd-map)
         fail! (fn [err-k detail]
                 (dissoc (vcs-fail-response state err-k detail) :ok?))
         parsed (vcs-checkout/parse-vcs-ctl-command tokens)
         now-ms (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil)]
     (if-not (:ok? parsed)
       (fail! (or (:error parsed) :vcs-invalid-ctl-command) (:detail parsed))
       (let [op (:op parsed)]
         (case op
           (:vcs/checkout :vcs/export-git :vcs/fetch)
           (let [{:keys [tree-cid out-dir out max-checkout-bytes]} parsed
                 tree-bytes (vcs-blob-bytes state tree-cid)]
             (if-not tree-bytes
               (fail! :vcs-missing-tree-blob {:tree-cid tree-cid})
               (let [tree-res (vcs-checkout/decode-and-validate-vcs-tree
                               tree-bytes {:max-checkout-bytes max-checkout-bytes})]
                 (if-not (:ok? tree-res)
                   (fail! (or (:error tree-res) :vcs-invalid-tree-blob)
                          (merge {:tree-cid tree-cid} (:detail tree-res)))
                   (let [tree (:tree tree-res)
                         blob-lookup (fn [cid] (vcs-blob-bytes state cid))]
                     (case op
                       :vcs/checkout
                       (let [plan (vcs-checkout/plan-checkout tree blob-lookup {:max-checkout-bytes max-checkout-bytes})]
                         (if-not (:ok? plan)
                           (fail! (or (:error plan) :vcs-checkout-failed) (:detail plan))
                           {:state state
                            :response {"ok" true
                                       "cmd" "vcs"
                                       "op" "checkout"
                                       "tree_cid" (:tree-cid plan)
                                       "out_dir" out-dir
                                       "files_count" (count (:files plan))
                                       "total_bytes" (:total-bytes plan)
                                       "_vcs_plan" plan}
                            :effects [{:effect :vcs-materialize-checkout
                                       :plan plan
                                       :dest-dir out-dir}]
                            :net-envelopes []
                            :stdout-events []}))

                       :vcs/export-git
                       (let [exp (vcs-checkout/plan-export-git tree blob-lookup {:max-checkout-bytes max-checkout-bytes})]
                         (if-not (:ok? exp)
                           (fail! (or (:error exp) :vcs-export-git-failed) (:detail exp))
                           {:state state
                            :response {"ok" true
                                       "cmd" "vcs"
                                       "op" "export-git"
                                       "tree_cid" (:tree-cid exp)
                                       "out" out
                                       "total_bytes" (:total-bytes exp)
                                       "stream" (:stream exp)}
                            :effects [{:effect :vcs-export-git
                                       :out out
                                       :stream (:stream exp)}]
                            :net-envelopes []
                            :stdout-events []}))

                       :vcs/fetch
                       (let [entries (:entries tree)
                             chk (loop [rem (sort-by key entries)
                                        seen #{}
                                        total 0]
                                   (if (empty? rem)
                                     {:ok? true :total-bytes total}
                                     (let [[path {:keys [cid]}] (first rem)]
                                       (if (contains? seen cid)
                                         (recur (rest rem) seen total)
                                         (let [bs (blob-lookup cid)]
                                           (cond
                                             (nil? bs)
                                             {:ok? false :error :vcs-missing-blob :detail {:path path :cid cid}}

                                             (not= cid (vcs-patch/blob-cid bs))
                                             {:ok? false :error :vcs-blob-hash-mismatch
                                              :detail {:path path :expected cid :actual (vcs-patch/blob-cid bs)}}

                                             :else
                                             (recur (rest rem)
                                                    (conj seen cid)
                                                    (+ total (fressian/count-bytes bs)))))))))]
                         (if-not (:ok? chk)
                           (fail! (:error chk) (:detail chk))
                           {:state state
                            :response {"ok" true
                                       "cmd" "vcs"
                                       "op" "fetch"
                                       "tree_cid" (:tree-cid tree-res)
                                       "requested_tree_cid" tree-cid
                                       "files_count" (count entries)
                                       "total_bytes" (:total-bytes chk)}
                            :effects []
                            :net-envelopes []
                            :stdout-events []}))))))))

           :vcs/apply
           (let [{:keys [base-tree-cid patch expected-result-tree-cid]} parsed
                 tree-bytes (vcs-blob-bytes state base-tree-cid)]
             (cond
               (nil? patch)
               (fail! :vcs-shell-io-required {:op "apply" :reason "patch-file-requires-shell"})

               (nil? tree-bytes)
               (fail! :vcs-missing-tree-blob {:tree-cid base-tree-cid})

               :else
               (let [tree-res (vcs-checkout/decode-and-validate-vcs-tree tree-bytes)]
                 (if-not (:ok? tree-res)
                   (fail! (or (:error tree-res) :vcs-invalid-tree-blob)
                          (merge {:tree-cid base-tree-cid} (:detail tree-res)))
                   (let [blob-lookup (fn [cid] (vcs-blob-bytes state cid))
                         applied (vcs-patch/apply-patch
                                  (:tree tree-res)
                                  blob-lookup
                                  {:format :unified-diff
                                   :diff patch
                                   :expected-result-tree-cid expected-result-tree-cid})]
                     (if-not (:ok? applied)
                       (fail! (or (:error applied) :vcs-patch-failed) (:detail applied))
                       (let [enc (vcs-patch/encode-tree-blob (:tree applied))]
                         (if-not (:ok? enc)
                           (fail! (or (:error enc) :vcs-invalid-tree-schema) (:detail enc))
                           (let [prep (prepare-vcs-write
                                       state
                                       {:op :vcs/apply
                                        :parsed (assoc parsed :local-only? true)
                                        :tree (:tree enc)
                                        :tree-cid (:tree-cid enc)
                                        :tree-blob (:blob enc)
                                        :file-blobs (:blobs applied)
                                        :base-tree-cid base-tree-cid
                                        :files-count (count (get-in enc [:tree :entries]))
                                        :total-bytes (reduce + 0 (map fressian/count-bytes (vals (:blobs applied))))
                                        :now-ms now-ms}
                                       privkey-bytes
                                       default-sub)]
                             (if-not (:ok? prep)
                               (dissoc prep :ok?)
                               (dissoc (commit-vcs-write-outcome
                                        state
                                        (:write-intent prep)
                                        {:ok? true :uploaded-count 0})
                                       :ok?)))))))))))

           :vcs/import
           (fail! :vcs-shell-io-required {:op "import"})

           (fail! :vcs-unknown-subcommand {:op op})))))))

;; =============================================================================
;; 6. Pure Sans-IO E2EE Session Peer-RPC & Policy Reducer
;;    (Injects `:correlate-ops` / `:send-fn` so `hub/ops` stays 0 `bitecho.rpc.*`)
;; =============================================================================

(defn- parse-peer-rpc-op-keyword
  [raw-op]
  (cond
    (keyword? raw-op) raw-op
    (and (string? raw-op) (not (str/blank? raw-op)))
    (let [s (str/trim raw-op)
          s (if (str/starts-with? s ":") (subs s 1) s)
          idx (str/index-of s "/")]
      (if idx
        (keyword (subs s 0 idx) (subs s (inc idx)))
        (keyword s)))
    :else nil))

(defn- parse-peer-rpc-allow-list
  [raw-allow]
  (cond
    (set? raw-allow) (set (keep parse-peer-rpc-op-keyword raw-allow))
    (sequential? raw-allow) (set (keep parse-peer-rpc-op-keyword raw-allow))
    (and (string? raw-allow) (not (str/blank? raw-allow)))
    (set (keep parse-peer-rpc-op-keyword (str/split raw-allow #",")))
    :else #{}))

(defn- resolve-peer-rpc-session-id
  [state cmd-map]
  (let [explicit (or (get cmd-map "session_id") (get cmd-map "session-id")
                     (:session-id cmd-map) (:session_id cmd-map))]
    (if (and (string? explicit) (not (str/blank? explicit)))
      (str/trim explicit)
      (let [raw-peer (or (get cmd-map "peer") (:peer cmd-map) (get cmd-map "to") (:to cmd-map))
            resolved-pk (when (and (string? raw-peer) (not (str/blank? raw-peer)))
                          (common/normalize-pubkey-hex
                           (or (get-in state [:petnames (str/lower-case (str/trim raw-peer))])
                               raw-peer)))]
        (when resolved-pk
          (some (fn [[sid sess]]
                  (when (and (= "open" (:state sess))
                             (= resolved-pk (common/normalize-pubkey-hex (:peer sess))))
                    sid))
                (:sessions state)))))))

(defn build-peer-rpc-snapshot
  "Builds an immutable secret-redacted state snapshot for `:status`/`:sci-eval` peer-RPC."
  [state]
  (peer-rpc/sanitize-repl-snapshot
   {:status {:pubkey (:pubkey state)
             :finalized-epoch (long (or (:finalized-epoch state) (:epoch state) 0))
             :epoch (long (or (:epoch state) 0))
             :sessions (count (:sessions state))
             :subnets (vec (sort (or (:subscribed-subnets state) (keys (:subnets state)) [])))}
    :peers (into {}
                 (map (fn [[sid s]]
                        [sid {:peer (:peer s)
                              :state (:state s)
                              :suite (:suite s)
                              :p2p-connected? (boolean (get-in s [:p2p :connected?]))}]))
                 (:sessions state))
    :diagnostics (or (:diagnostics state) {})
    :epoch (long (or (:finalized-epoch state) (:epoch state) 0))
    :subnets (vec (sort (or (:subscribed-subnets state) (keys (:subnets state)) [])))
    :version (str (or (:version state) "bitecho"))
    :webrtc-stats (or (:webrtc-stats state) {})
    :transport-state {:phase (:phase state)
                      :require-pqc? (boolean (:require-pqc? state))}
    :storage-meta {:blob-count (count (or (:blobs state) {}))}
    :keybox-meta {:subnets (vec (sort (keys (or (get-in state [:keybox-keyring :subnets]) {}))))}}))

(defn- append-bounded-rpc-map
  [m k v max-n]
  (let [m1 (assoc (or m {}) k v)]
    (if (<= (count m1) max-n)
      m1
      (dissoc m1 (first (keys m1))))))

(def default-peer-rpc-timeout-ms
  "BIP-059 S0: Default bounded client correlation timeout for `:peer-rpc-pending` entries (30s)."
  30000)

(defn sweep-expired-peer-rpc-pending
  "BIP-059 S0/S4a-2: Purely evicts timed-out client correlation entries (`now-ms >= deadline-ms`)
   using injected `correlate-ops` (`{:ensure-fn :sync-fn :transition-fn}`)."
  [state now-ms correlate-ops]
  (let [{:keys [ensure-fn sync-fn transition-fn]} correlate-ops]
    (if-not (and (fn? ensure-fn) (fn? sync-fn) (fn? transition-fn))
      {:state state :events [] :expired-ids []}
      (let [corr0 (ensure-fn state)
            now-l (long (or now-ms 0))]
        (if (empty? (:pending corr0))
          {:state state :events [] :expired-ids []}
          (let [[corr1 fx] (transition-fn corr0 {:type :call/tick :now-ms now-l})
                timeouts (filterv #(= :rpc-call-timeout (:code %)) fx)]
            (if (empty? timeouts)
              {:state state :events [] :expired-ids []}
              (let [st1 (-> (sync-fn state corr1)
                            (common/bump-diag :peer-rpc-timeout (count timeouts)))
                    evts (mapv (fn [d]
                                 {"event" "diagnostic"
                                  "reason" "peer-rpc-timeout"
                                  "req_id" (:req-id d)
                                  "session_id" (:peer-key d)
                                  "generation" (:generation corr1)})
                               timeouts)
                    eids (mapv :req-id timeouts)]
                {:state st1 :events evts :expired-ids eids}))))))))

(defn exec-peer-rpc-responses
  "Pure lookup of a sanitized peer-RPC response cached by `req_id`."
  [state effective-map]
  (let [req-id (or (get effective-map "req_id") (get effective-map "req-id") (:req-id effective-map))
        entry (when (and (string? req-id) (not (str/blank? req-id)))
                (get-in state [:peer-rpc-responses (str/trim req-id)]))]
    {:state state
     :response (if (some? entry)
                 {"ok" true "found" true "req_id" (str/trim req-id)
                  "response" (peer-rpc/sanitize-repl-snapshot entry)}
                 {"ok" true "found" false "req_id" req-id})
     :net-envelopes []
     :stdout-events []}))

(defn exec-peer-rpc-send
  "Pure Sans-IO E2EE peer-RPC request builder & correlation admission.
   Requires `:send-fn` and `:correlate-ops` in `opts` (injected by core/shell)."
  ([state cmd-map privkey-bytes]
   (exec-peer-rpc-send state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [send-fn (:send-fn opts)
         correlate-ops (:correlate-ops opts)
         {:keys [ensure-fn sync-fn transition-fn]} correlate-ops
         cmd-name (str/lower-case (str (or (get cmd-map "cmd") (:cmd cmd-map) "rpc")))
         is-repl? (= cmd-name "repl")
         session-id (resolve-peer-rpc-session-id state cmd-map)
         session (when session-id (get-in state [:sessions session-id]))
         op (if is-repl?
              :sci-eval
              (parse-peer-rpc-op-keyword (or (get cmd-map "op") (:op cmd-map))))
         expr (or (get cmd-map "expr") (:expr cmd-map))
         raw-payload (or (get cmd-map "payload") (:payload cmd-map))
         payload (cond
                   (map? raw-payload) raw-payload
                   (and (string? raw-payload) (not (str/blank? raw-payload)))
                   (try (edn/read-string {:readers {}} raw-payload)
                        (catch #?(:clj Exception :cljs :default) _ {:raw raw-payload}))
                   :else nil)
         now-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map) (:now-ms opts)) nil)
                          (common/parse-long-safe (:now-ms state) nil)
                          0))
         next-seq (inc (long (or (:peer-rpc-req-seq state) 0)))
         req-id (or (when-let [r (or (get cmd-map "req_id") (:req-id cmd-map))]
                      (when (and (string? r) (not (str/blank? r))) (str/trim r)))
                    (str "rpc-" next-seq "-" now-ms))]
     (cond
       (not (and session (= "open" (:state session))))
       {:state state
        :response {"ok" false "error" "session-not-open" "session_id" session-id}
        :net-envelopes []
        :stdout-events []}

       (nil? op)
       {:state state
        :response {"ok" false "error" "missing-rpc-op"}
        :net-envelopes []
        :stdout-events []}

       (and (= op :sci-eval) (or (not (string? expr)) (str/blank? expr)))
       {:state state
        :response {"ok" false "error" "missing-sci-expr"}
        :net-envelopes []
        :stdout-events []}

       (not (and (fn? send-fn) (fn? ensure-fn) (fn? sync-fn) (fn? transition-fn)))
       {:state (common/bump-diag state :peer-rpc-missing-runtime-hooks)
        :response {"ok" false "error" "peer-rpc-missing-runtime-hooks"}
        :effects [{:effect :diagnose :reason :peer-rpc-missing-runtime-hooks}]
        :net-envelopes []
        :stdout-events []}

       :else
       (let [frame (cond-> {:bitecho/type :peer-rpc-req
                            :req-id req-id
                            :op op
                            :ts-ms now-ms}
                     (some? expr) (assoc :expr expr)
                     (some? payload) (assoc :payload payload)
                     (map? (or (get cmd-map "payment") (:payment cmd-map)))
                     (assoc :payment (or (get cmd-map "payment") (:payment cmd-map)))
                     (map? (or (get cmd-map "dac") (:dac cmd-map)))
                     (assoc :dac (or (get cmd-map "dac") (:dac cmd-map)))
                     (get cmd-map "app_origin") (assoc :app-origin (get cmd-map "app_origin"))
                     (get cmd-map "app_cid") (assoc :app-cid (get cmd-map "app_cid"))
                     (get cmd-map "capability_scope") (assoc :capability-scope (get cmd-map "capability_scope")))
             wire-str (peer-rpc/encode-peer-rpc-frame frame)]
         (if-not wire-str
           {:state state
            :response {"ok" false "error" "peer-rpc-frame-too-large"}
            :net-envelopes []
            :stdout-events []}
           (let [timeout-ms (long (max 1000 (or (common/parse-long-safe (or (get cmd-map "timeout_ms") (:timeout-ms cmd-map)) nil)
                                                default-peer-rpc-timeout-ms)))
                 swept (sweep-expired-peer-rpc-pending state now-ms correlate-ops)
                 corr0 (ensure-fn (:state swept))
                 [corr1 corr-fx] (transition-fn
                                  corr0 {:type :call/send
                                         :peer-key session-id
                                         :req-id req-id
                                         :op op
                                         :payload payload
                                         :now-ms now-ms
                                         :timeout-ms timeout-ms
                                         :meta {:session-id session-id
                                                :peer (:peer session)
                                                :ts-ms now-ms
                                                :timeout-ms timeout-ms}})
                 admitted? (boolean (some #(= :fx/send (:fx/type %)) corr-fx))
                 corr-diag (first (filter #(= :fx/diagnose (:fx/type %)) corr-fx))
                 corr-diag-evts (mapv (fn [d]
                                        {"event" "diagnostic"
                                         "reason" (name (:code d))
                                         "session_id" session-id
                                         "req_id" req-id})
                                      (filter #(= :fx/diagnose (:fx/type %)) corr-fx))]
             (if-not admitted?
               {:state (sync-fn (:state swept) corr1)
                :response {"ok" false
                           "error" (if (:code corr-diag) (name (:code corr-diag)) "rpc-correlate-rejected")
                           "session_id" session-id
                           "req_id" req-id}
                :net-envelopes []
                :stdout-events (into (vec (:events swept)) corr-diag-evts)}
               (let [send-res (send-fn (:state swept)
                                       (assoc cmd-map
                                              "cmd" "send"
                                              "session_id" session-id
                                              "text" wire-str
                                              "now_ms" now-ms)
                                       privkey-bytes)]
                 (if-not (true? (get-in send-res [:response "ok"]))
                   (update send-res :stdout-events #(into (vec (:events swept)) %))
                   (let [cur-gen (:generation corr1)
                         st' (-> (sync-fn (:state send-res) corr1)
                                 (assoc :peer-rpc-req-seq next-seq))]
                     (assoc send-res
                            :state st'
                            :stdout-events (into (into (vec (:events swept)) (:stdout-events send-res)) corr-diag-evts)
                            :response (assoc (:response send-res)
                                             "req_id" req-id
                                             "timeout_ms" timeout-ms
                                             "generation" cur-gen
                                             "op" (if-let [ns-p (namespace op)]
                                                    (str ns-p "/" (name op))
                                                    (name op)))))))))))))))

(defn exec-peer-rpc-respond
  "Pure Sans-IO E2EE peer-RPC response encoder & devops idempotency recorder."
  ([state cmd-map privkey-bytes]
   (exec-peer-rpc-respond state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [send-fn (:send-fn opts)
         session-id (resolve-peer-rpc-session-id state cmd-map)
         req-id (or (get cmd-map "req_id") (:req-id cmd-map))
         op (parse-peer-rpc-op-keyword (or (get cmd-map "op") (:op cmd-map)))
         ok? (boolean (if (contains? cmd-map "ok") (get cmd-map "ok") (:ok? cmd-map)))
         raw-res (if (contains? cmd-map "result") (get cmd-map "result") (:result cmd-map))
         err-val (or (get cmd-map "error") (:error cmd-map))
         now-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map) (:now-ms opts)) nil)
                          (common/parse-long-safe (:now-ms state) nil)
                          0))]
     (cond
       (not (and session-id (string? req-id) (not (str/blank? req-id))))
       {:state state
        :response {"ok" false "error" "invalid-rpc-respond-args"}
        :net-envelopes []
        :stdout-events []}

       (not (fn? send-fn))
       {:state (common/bump-diag state :peer-rpc-missing-runtime-hooks)
        :response {"ok" false "error" "peer-rpc-missing-runtime-hooks"}
        :effects [{:effect :diagnose :reason :peer-rpc-missing-runtime-hooks}]
        :net-envelopes []
        :stdout-events []}

       :else
       (let [is-devops? (peer-rpc/devops-op? op)
             sanitized-res (when ok?
                             (if is-devops?
                               (peer-rpc/redact-devops-response raw-res)
                               (peer-rpc/sanitize-repl-snapshot raw-res)))
             frame (cond-> {:bitecho/type :peer-rpc-res
                            :req-id req-id
                            :ok? ok?
                            :ts-ms now-ms}
                     op (assoc :op op)
                     ok? (assoc :result sanitized-res)
                     (not ok?) (assoc :error (if (keyword? err-val) err-val (keyword (str (or err-val "rpc-error")))))
                     (some? (or (get cmd-map "truncated") (:truncated? cmd-map)))
                     (assoc :truncated? (boolean (or (get cmd-map "truncated") (:truncated? cmd-map))))
                     (integer? (or (get cmd-map "duration_ms") (:duration-ms cmd-map)))
                     (assoc :duration-ms (long (or (get cmd-map "duration_ms") (:duration-ms cmd-map))))
                     (map? (or (get cmd-map "settlement_receipt") (:settlement-receipt cmd-map)))
                     (assoc :settlement-receipt (or (get cmd-map "settlement_receipt") (:settlement-receipt cmd-map))))
             wire-str (peer-rpc/encode-peer-rpc-frame frame)
             peer-pk (peer-rpc/normalize-pubkey (get-in state [:sessions session-id :peer]))
             skip-record? (true? (:skip-devops-record? cmd-map))
             [state1 devops-diag-evts]
             (if (and is-devops? (not skip-record?) peer-pk)
               (let [inflight-k [peer-pk op req-id]
                     idem-key (or (get cmd-map "idempotency_key")
                                  (:idempotency-key cmd-map)
                                  (get-in state [:peer-rpc-devops-inflight inflight-k])
                                  req-id)
                     rpc-st (or (:peer-rpc-state state) (peer-rpc/init-peer-rpc-server-state))
                     cached-payload (cond-> {:ok? ok? :op op}
                                      ok? (assoc :result sanitized-res)
                                      (not ok?) (assoc :error (:error frame)))
                     [rpc-st' rec-fx] (peer-rpc/reduce-peer-rpc-server
                                       rpc-st
                                       {:type :record-devops-response
                                        :sender peer-pk
                                        :op op
                                        :req-id req-id
                                        :idempotency-key idem-key
                                        :response cached-payload
                                        :now-ms now-ms})
                     diag-evts (mapv (fn [d]
                                       {"event" "diagnostic"
                                        "reason" (if (keyword? (:reason d)) (name (:reason d)) (str (:reason d)))
                                        "session_id" session-id
                                        "req_id" req-id})
                                     (filter #(= :diagnose (:effect %)) rec-fx))]
                 [(-> state
                      (assoc :peer-rpc-state rpc-st')
                      (update :peer-rpc-devops-inflight dissoc inflight-k))
                  diag-evts])
               [state []])]
         (if-not wire-str
           {:state state1
            :response {"ok" false "error" "peer-rpc-response-too-large"}
            :net-envelopes []
            :stdout-events devops-diag-evts}
           (update (send-fn state1
                            (assoc cmd-map
                                   "cmd" "send"
                                   "session_id" session-id
                                   "text" wire-str
                                   "now_ms" now-ms)
                            privkey-bytes)
                   :stdout-events
                   #(into (vec devops-diag-evts) %))))))))

(defn exec-peer-rpc-policy
  "Pure Sans-IO peer-RPC allowlist grant/revoke/show command."
  ([state cmd-map]
   (exec-peer-rpc-policy state cmd-map nil))
  ([state cmd-map opts]
   (let [rpc-st (or (:peer-rpc-state state) (peer-rpc/init-peer-rpc-server-state))
         raw-peer (or (get cmd-map "peer") (:peer cmd-map))
         resolved-peer (when (and (string? raw-peer) (not (str/blank? raw-peer)))
                         (or (get-in state [:petnames (str/lower-case (str/trim raw-peer))])
                             (str/trim raw-peer)))
         revoke? (boolean (or (get cmd-map "revoke") (:revoke cmd-map)))
         raw-allow (or (get cmd-map "allow") (:allow cmd-map))
         raw-tier (or (get cmd-map "tier") (:tier cmd-map) (get cmd-map "sci_tier") (:sci-tier cmd-map))
         tier (when (and (some? raw-tier) (not (str/blank? (str raw-tier))))
                (keyword (str/lower-case (str/trim (str raw-tier)))))
         ttl-ms (common/parse-long-safe (or (get cmd-map "ttl_ms") (:ttl-ms cmd-map)) nil)
         now-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map) (:now-ms opts)) nil)
                          (common/parse-long-safe (:now-ms state) nil)
                          0))]
     (cond
       (and resolved-peer revoke?)
       (let [[new-rpc-st _fx] (peer-rpc/reduce-peer-rpc-server rpc-st {:type :revoke-peer :peer resolved-peer})]
         {:state (assoc state :peer-rpc-state new-rpc-st)
          :response {"ok" true
                     "cmd" "rpc-policy"
                     "action" "revoked"
                     "peer" (peer-rpc/normalize-pubkey resolved-peer)
                     "generation" (:generation new-rpc-st)}
          :net-envelopes []
          :stdout-events []})

       (and resolved-peer (some? raw-allow))
       (let [allow-set (parse-peer-rpc-allow-list raw-allow)
             ev (cond-> {:type :grant-peer
                         :peer resolved-peer
                         :allow allow-set
                         :now-ms now-ms}
                  tier (assoc :sci-tier tier)
                  ttl-ms (assoc :ttl-ms ttl-ms))
             [new-rpc-st _fx] (peer-rpc/reduce-peer-rpc-server rpc-st ev)]
         {:state (assoc state :peer-rpc-state new-rpc-st)
          :response {"ok" true
                     "cmd" "rpc-policy"
                     "action" "granted"
                     "peer" (peer-rpc/normalize-pubkey resolved-peer)
                     "allow" (mapv #(if-let [ns-p (namespace %)] (str ns-p "/" (name %)) (name %)) (sort allow-set))
                     "tier" (when tier (name tier))
                     "generation" (:generation new-rpc-st)}
          :net-envelopes []
          :stdout-events []})

       :else
       {:state state
        :response {"ok" true
                   "cmd" "rpc-policy"
                   "action" "show"
                   "generation" (:generation rpc-st)
                   "peers" (into {}
                                 (map (fn [[pk g]]
                                        [pk {"allow" (mapv #(if-let [ns-p (namespace %)] (str ns-p "/" (name %)) (name %))
                                                           (sort (or (:allow g) #{})))
                                             "sci_tier" (when (:sci-tier g) (name (:sci-tier g)))
                                             "expires_at_ms" (:expires-at-ms g)}]))
                                 (get-in rpc-st [:policy :peers]))
                   "diagnostics" (:diagnostics rpc-st)}
        :net-envelopes []
        :stdout-events []}))))

(defn- execute-builtin-peer-rpc
  [state frame auth-fx]
  (let [op (:op auth-fx)
        snap (build-peer-rpc-snapshot state)]
    (case op
      :ping {:ok? true :result {:pong true :epoch (:epoch snap) :pubkey (:pubkey state)}}
      :status {:ok? true :result (:status snap)}
      :peers {:ok? true :result (:peers snap)}
      :diagnostics {:ok? true :result (:diagnostics snap)}
      :subnets {:ok? true :result (:subnets snap)}
      :epoch {:ok? true :result (:epoch snap)}
      :sci-eval
      (let [tier (:sci-tier auth-fx)]
        (if (and (puzzle/repl-loaded?)
                 (contains? #{:readonly :browser-diag} tier))
          (puzzle/eval-repl {:expr (:expr frame)
                             :tier tier
                             :snapshot snap
                             :bounds (:bounds auth-fx)})
          {:async? true
           :tier tier
           :bounds (:bounds auth-fx)
           :snapshot snap}))
      {:async? true
       :tier (:sci-tier auth-fx)
       :bounds (:bounds auth-fx)})))

(defn- format-peer-rpc-op-str
  [op]
  (cond
    (keyword? op) (if-let [ns-p (namespace op)] (str ns-p "/" (name op)) (name op))
    (string? op) op
    (some? op) (str op)
    :else nil))

(defn verified-member-subnets-for-peer
  "Returns sorted vector of subnet IDs where `sender-pubkey` is a verified member
   in local `:subnet-policies`, `[:governance :subnet-policies]`, or `:verified-subnet-members`."
  [state sender-pubkey]
  (let [norm-sender (common/normalize-pubkey-hex sender-pubkey)]
    (if (str/blank? norm-sender)
      []
      (let [pol-map (merge (when (map? (get-in state [:governance :subnet-policies]))
                             (get-in state [:governance :subnet-policies]))
                           (when (map? (:subnet-policies state))
                             (:subnet-policies state)))
            from-pols (keep (fn [[sub-id pol]]
                              (when (map? pol)
                                (let [members (set (keep common/normalize-pubkey-hex
                                                         (concat (:members pol)
                                                                 (:stewards pol)
                                                                 (:authorized-members pol)
                                                                 (:allowlist pol))))]
                                  (when (contains? members norm-sender)
                                    (str sub-id)))))
                            pol-map)
            from-verified (keep (fn [[sub-id mset]]
                                  (when (and (coll? mset)
                                             (contains? (set (keep common/normalize-pubkey-hex mset)) norm-sender))
                                    (str sub-id)))
                                (or (:verified-subnet-members state) {}))]
        (vec (sort (distinct (concat from-pols from-verified))))))))

(defn seed-mealy-rpc-policy
  "Seeds `:peer-rpc-state` with the verified `bitecho.org/dev` subnet allowlist for `:mealy/*`."
  ([state]
   (seed-mealy-rpc-policy state nil))
  ([state dev-members]
   (let [rpc-st (or (:peer-rpc-state state) (peer-rpc/init-peer-rpc-server-state))
         mealy-ops #{:mealy/launch :mealy/chat :mealy/traces :mealy/stop :mealy/list}
         existing-allow (set (or (get-in rpc-st [:policy :subnets "bitecho.org/dev" :allow]) #{}))
         rpc-st' (assoc-in rpc-st [:policy :subnets "bitecho.org/dev"]
                           (merge (get-in rpc-st [:policy :subnets "bitecho.org/dev"] {})
                                  {:allow (into existing-allow mealy-ops)
                                   :require-verified-member? true}))
         norm-members (set (keep common/normalize-pubkey-hex (or dev-members [])))
         existing-members (set (keep common/normalize-pubkey-hex (get-in state [:verified-subnet-members "bitecho.org/dev"])))]
     (cond-> (assoc state :peer-rpc-state rpc-st')
       (seq norm-members)
       (assoc-in [:verified-subnet-members "bitecho.org/dev"] (into existing-members norm-members))))))

(defn enable-peer-devops-admin-policy
  "Explicitly enables `:enable-peer-devops-admin? true` on `:peer-rpc-state`
   when `--enable-peer-devops-admin` is passed on boot (default OFF, fail-closed)."
  [state]
  (let [rpc-st (or (:peer-rpc-state state) (peer-rpc/init-peer-rpc-server-state))]
    (assoc state :peer-rpc-state
           (-> rpc-st
               (assoc-in [:policy :enable-peer-devops-admin?] true)
               (assoc-in [:policy :enable-devops-admin?] true)))))

(defn enable-plugin-rpc-policy
  "Syncs `:enable-plugin-rpc?` on `:peer-rpc-state` from boot flag `--enable-plugin-rpc`
   (default OFF, fail-closed)."
  [state enabled?]
  (let [rpc-st (or (:peer-rpc-state state) (peer-rpc/init-peer-rpc-server-state))]
    (assoc state :peer-rpc-state
           (assoc-in rpc-st [:policy :enable-plugin-rpc?] (boolean enabled?)))))

(defn handle-peer-rpc-frame-in-session
  "Pure Sans-IO inbound E2EE peer-RPC request/response frame handler.
   Injects `:send-fn` and `:correlate-ops` via `opts`."
  [state session-id sender _msg-seq frame ack-env privkey-bytes transport-opts opts]
  (let [correlate-ops (:correlate-ops opts)
        {:keys [ensure-fn sync-fn transition-fn peer-gen-fn]} correlate-ops
        ftype (:bitecho/type frame)
        ;; H1: Receiver MUST use its own trusted clock (`transport-opts` -> `opts` -> `state`),
        ;; NEVER the untrusted peer-supplied `(:ts-ms frame)`.
        now-ms (long (or (common/parse-long-safe (:now-ms transport-opts) nil)
                         (common/parse-long-safe (:now-ms opts) nil)
                         (common/parse-long-safe (:now-ms state) nil)
                         0))
        req-ts-ms (when (integer? (:ts-ms frame)) (long (:ts-ms frame)))]
    (cond
      (= ftype :peer-rpc-req)
      (let [rpc-st (or (:peer-rpc-state state) (peer-rpc/init-peer-rpc-server-state))
            verified-subnets (verified-member-subnets-for-peer state sender)
            admit-ev {:type :admit-req
                      :req-id (:req-id frame)
                      :authenticated-sender sender
                      :inner-sender (:sender frame)
                      :op (:op frame)
                      :expr (:expr frame)
                      :payload (:payload frame)
                      :member-subnets verified-subnets
                      :current-epoch (long (or (:finalized-epoch state) (:epoch state) 0))
                      :now-ms now-ms
                      :req-ts-ms req-ts-ms
                      :app-origin (:app-origin frame)
                      :capability-scope (:capability-scope frame)}
            [rpc-st' fx] (peer-rpc/reduce-peer-rpc-server rpc-st admit-ev)
            state1 (assoc state :peer-rpc-state rpc-st')
            exec-fx (some #(when (= :execute-peer-rpc (:effect %)) %) fx)
            cached-fx (some #(when (= :return-cached-devops-response (:effect %)) %) fx)
            diag-fx (some #(when (= :diagnose (:effect %)) %) fx)]
        (cond
          cached-fx
          (let [cached (:cached-response cached-fx)
                ok? (if (map? cached) (boolean (:ok? cached)) false)
                resp (exec-peer-rpc-respond state1
                                            (cond-> {"session_id" session-id
                                                     "req_id" (:req-id frame)
                                                     "op" (:op cached-fx)
                                                     "ok" ok?
                                                     "now_ms" now-ms
                                                     :skip-devops-record? true}
                                              (and ok? (map? cached)) (assoc "result" (:result cached))
                                              (not ok?) (assoc "error" (or (when (map? cached) (:error cached))
                                                                           :devops-admin-idempotency-replay)))
                                            privkey-bytes
                                            opts)
                replay-evt {"event" "peer-rpc-devops-cached-replay"
                            "session_id" session-id
                            "from" sender
                            "req_id" (:req-id frame)
                            "op" (format-peer-rpc-op-str (:op cached-fx))
                            "idempotency_key" (:idempotency-key cached-fx)
                            "duplicate" true}]
            {:state (:state resp)
             :net-envelopes (into (if ack-env [ack-env] []) (:net-envelopes resp))
             :stdout-events [replay-evt]})

          (not exec-fx)
          (let [err-k (or (:reason diag-fx) :peer-rpc-denied)
                resp (exec-peer-rpc-respond state1
                                            {"session_id" session-id
                                             "req_id" (:req-id frame)
                                             "op" (when (or (keyword? (:op frame)) (string? (:op frame))) (:op frame))
                                             "ok" false
                                             "error" err-k
                                             "now_ms" now-ms
                                             :skip-devops-record? true}
                                            privkey-bytes
                                            opts)
                st-final (common/bump-diag (:state resp) :peer-rpc-denied)
                denied-evt {"event" "peer-rpc-denied"
                            "session_id" session-id
                            "from" sender
                            "req_id" (:req-id frame)
                            "op" (format-peer-rpc-op-str (:op frame))
                            "error" (name err-k)}]
            {:state st-final
             :net-envelopes (into (if ack-env [ack-env] []) (:net-envelopes resp))
             :stdout-events [denied-evt]})

          :else
          (let [exec-res (execute-builtin-peer-rpc state1 frame exec-fx)]
            (if (:async? exec-res)
              (let [op-str (format-peer-rpc-op-str (:op exec-fx))
                    state2 (if (and (:devops-plan exec-fx) (:idempotency-key exec-fx))
                             (update state1 :peer-rpc-devops-inflight
                                     append-bounded-rpc-map
                                     [(peer-rpc/normalize-pubkey sender) (:op exec-fx) (:req-id frame)]
                                     (:idempotency-key exec-fx)
                                     256)
                             state1)
                    req-evt (cond-> {"event" "peer-rpc-exec-request"
                                     "session_id" session-id
                                     "from" sender
                                     "req_id" (:req-id frame)
                                     "op" op-str
                                     "member_subnets" verified-subnets}
                              (:sci-tier exec-fx) (assoc "tier" (name (:sci-tier exec-fx)))
                              (:expr frame) (assoc "expr" (:expr frame))
                              (some? (:payload frame)) (assoc "payload" (:payload frame))
                              (map? (:payment frame)) (assoc "payment" (:payment frame))
                              (map? (:dac frame)) (assoc "dac" (:dac frame))
                              (:devops-plan exec-fx) (assoc "devops_plan" (:devops-plan exec-fx))
                              (:idempotency-key exec-fx) (assoc "idempotency_key" (:idempotency-key exec-fx))
                              (:app-origin frame) (assoc "app_origin" (:app-origin frame))
                              (:app-cid frame) (assoc "app_cid" (:app-cid frame))
                              (:capability-scope frame) (assoc "capability_scope" (:capability-scope frame))
                              (:bounds exec-fx) (assoc "bounds" (:bounds exec-fx)))]
                {:state state2
                 :net-envelopes (if ack-env [ack-env] [])
                 :stdout-events [req-evt]})
              (let [resp (exec-peer-rpc-respond state1
                                                {"session_id" session-id
                                                 "req_id" (:req-id frame)
                                                 "op" (:op exec-fx)
                                                 "ok" (boolean (:ok? exec-res))
                                                 "result" (:result exec-res)
                                                 "error" (:error exec-res)
                                                 "truncated" (:truncated? exec-res)
                                                 "duration_ms" (:duration-ms exec-res)
                                                 "now_ms" now-ms}
                                                privkey-bytes
                                                opts)
                    handled-evt {"event" "peer-rpc-handled"
                                 "session_id" session-id
                                 "from" sender
                                 "req_id" (:req-id frame)
                                 "ok" (boolean (:ok? exec-res))}]
                {:state (:state resp)
                 :net-envelopes (into (if ack-env [ack-env] []) (:net-envelopes resp))
                 :stdout-events [handled-evt]})))))

      (= ftype :peer-rpc-res)
      (if-not (and (fn? ensure-fn) (fn? sync-fn) (fn? transition-fn) (fn? peer-gen-fn))
        {:state (common/bump-diag state :peer-rpc-missing-runtime-hooks)
         :net-envelopes (if ack-env [ack-env] [])
         :stdout-events [{"event" "diagnostic"
                          "reason" "peer-rpc-missing-runtime-hooks"
                          "session_id" session-id}]}
        (let [req-id (:req-id frame)
              swept (sweep-expired-peer-rpc-pending state now-ms correlate-ops)
              st-swept (:state swept)
              swept-evts (:events swept)
              corr (ensure-fn st-swept)
              cur-gen (:generation corr)
              cur-sess-gen (second (peer-gen-fn corr session-id))
              corr-entry (get-in corr [:pending [session-id req-id]])
              [pend-gen pend-sess-gen] (or (:gen-tuple corr-entry) [cur-gen cur-sess-gen])
              pend-peer (get-in corr-entry [:meta :peer])]
          (cond
            (not (and corr-entry
                      (= (common/normalize-pubkey-hex sender) (common/normalize-pubkey-hex pend-peer))))
            {:state (common/bump-diag st-swept :peer-rpc-unsolicited-response)
             :net-envelopes (if ack-env [ack-env] [])
             :stdout-events (conj swept-evts
                                  {"event" "diagnostic"
                                   "reason" "peer-rpc-unsolicited-response"
                                   "session_id" session-id
                                   "req_id" req-id})}

            (or (< pend-gen cur-gen) (< pend-sess-gen cur-sess-gen))
            {:state (-> (sync-fn st-swept (update corr :pending dissoc [session-id req-id]))
                        (common/bump-diag :peer-rpc-stale-generation))
             :net-envelopes (if ack-env [ack-env] [])
             :stdout-events (conj swept-evts
                                  {"event" "diagnostic"
                                   "reason" "peer-rpc-stale-generation"
                                   "session_id" session-id
                                   "req_id" req-id
                                   "pending_generation" pend-gen
                                   "current_generation" cur-gen})}

            :else
            (let [[corr' _] (transition-fn
                             corr {:type :call/reply
                                   :peer-key session-id
                                   :req-id req-id
                                   :generation [cur-gen cur-sess-gen]
                                   :ok? (boolean (:ok? frame))
                                   :result (:result frame)
                                   :error (:error frame)
                                   :settlement-receipt (:settlement-receipt frame)})
                  st' (-> (sync-fn st-swept corr')
                          (update :peer-rpc-responses append-bounded-rpc-map req-id frame 256))
                  res-evt (cond-> {"event" "peer-rpc-response"
                                   "session_id" session-id
                                   "from" sender
                                   "req_id" req-id
                                   "ok" (boolean (:ok? frame))}
                            (:op frame) (assoc "op" (format-peer-rpc-op-str (:op frame)))
                            (:ok? frame) (assoc "result" (:result frame))
                            (not (:ok? frame)) (assoc "error" (when (:error frame)
                                                                (if (keyword? (:error frame))
                                                                  (name (:error frame))
                                                                  (str (:error frame)))))
                            (some? (:truncated? frame)) (assoc "truncated" (boolean (:truncated? frame)))
                            (integer? (:duration-ms frame)) (assoc "duration_ms" (:duration-ms frame))
                            (map? (:settlement-receipt frame)) (assoc "settlement_receipt" (:settlement-receipt frame)))]
              {:state st'
               :net-envelopes (if ack-env [ack-env] [])
               :stdout-events (conj swept-evts res-evt)}))))

      :else
      {:state state :net-envelopes (if ack-env [ack-env] []) :stdout-events []})))

;; =============================================================================
;; 7. BIP-059-S6-5d: Canonical Ops Hub Step Reducer & `fx/mount`
;; =============================================================================

(defn- diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for diagnostic counters incremented between
   `prev-state` and `next-state`, subtracting already-lifted `:fx/diagnose` frequencies
   (`S6-1 r2 M1`) so failure paths never double-count."
  [prev-state next-state lifted-fx op]
  (let [d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (integer? v1)
         (let [v0 (long (or (get d0 k) 0))
               delta (- (long v1) v0)
               extra (- delta (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose
                                      :code k
                                      :op op}))
             acc))
         acc))
     []
     d1)))

(defn step-ops-hub
  "Pure canonical hub step reducer `(step-ops-hub slice event) -> [slice' canonical-fx]`.
   Routes `:hub.ops/*` ops (or `:action` keywords via `:hub.ops/exec`) onto the extracted
   ops/status/wait/protocols/puzzle/datalog/telemetry/vcs/peer-rpc hub functions and lifts
   outcomes into the 10-family `:fx/*` algebra (`bitecho.fx/lift-result`), strictly scrubbing
   secret keys via single-source `common/strip-secret-keys`."
  [slice event]
  (let [st0 (if (map? slice) slice {})
        raw-op (or (:action event) (:op event))
        op (if (and (keyword? raw-op) (nil? (namespace raw-op)))
             (keyword "hub.ops" (name raw-op))
             raw-op)
        cmd (or (:cmd event) {})
        priv (:privkey-bytes event)
        opts (:opts event)
        sub-id (or (:subnet-id event) (:subnet-id st0))
        now-ms (:now-ms event)
        eff-opts (cond-> (or opts {})
                   (integer? now-ms) (assoc :now-ms (long now-ms)))
        raw-res
        (case op
          :hub.ops/exec-status
          (exec-status st0 now-ms (:runtime-ctx eff-opts))

          :hub.ops/exec-wait
          (exec-wait st0 cmd)

          :hub.ops/exec-protocols
          (exec-protocols st0 cmd)

          :hub.ops/exec-puzzle-hash
          (exec-puzzle-hash st0 cmd)

          :hub.ops/exec-puzzle-eval
          (exec-puzzle-eval st0 cmd)

          :hub.ops/exec-datalog-query
          (exec-datalog-query st0 cmd)

          :hub.ops/exec-telemetry-reconstruct
          (exec-telemetry-reconstruct st0 cmd)

          :hub.ops/exec-vcs
          (exec-vcs st0 cmd priv sub-id)

          :hub.ops/commit-vcs-write
          (commit-vcs-write-outcome st0 (:write-intent event) (:outcome event))

          :hub.ops/exec-peer-rpc-send
          (exec-peer-rpc-send st0 cmd priv eff-opts)

          :hub.ops/exec-peer-rpc-respond
          (exec-peer-rpc-respond st0 cmd priv eff-opts)

          :hub.ops/exec-peer-rpc-policy
          (exec-peer-rpc-policy st0 cmd eff-opts)

          :hub.ops/exec-peer-rpc-responses
          (exec-peer-rpc-responses st0 cmd)

          {:state st0
           :effects [{:fx/type :fx/diagnose
                      :code :unknown-ops-hub-op
                      :op op}]})
        safe-res (if (map? raw-res)
                   (-> raw-res
                       (dissoc :privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
                               :mldsa65-privkey-bytes :mldsa65_privkey_bytes
                               "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
                               :private-key :private_key "private-key" "private_key"
                               :privkey "privkey" :ephemeral-priv :ephemeral_priv
                               "ephemeral-priv" "ephemeral_priv")
                       (cond-> (contains? raw-res :response)
                         (update :response #(common/strip-secret-keys % priv)))
                       (cond-> (contains? raw-res :effects)
                         (update :effects #(common/strip-secret-keys % priv)))
                       (cond-> (contains? raw-res :net-envelopes)
                         (update :net-envelopes #(common/strip-secret-keys % priv)))
                       (cond-> (contains? raw-res :stdout-events)
                         (update :stdout-events #(common/strip-secret-keys % priv))))
                   raw-res)
        [st1 lifted-fx] (fx/lift-result st0 safe-res)
        diag-fx (diag-delta-effects st0 st1 lifted-fx op)]
    [st1 (mapv #(common/strip-secret-keys % priv) (into lifted-fx diag-fx))]))

(def mount-ops-hub
  "Mounted ops/status/wait/protocols/puzzle/datalog/telemetry/vcs/peer-rpc hub reducer
   at `[:durable :hub/ops]` via `bitecho.fx/mount`."
  (fx/mount [:durable :hub/ops]
            step-ops-hub
            {:init-fn (fn [] {})}))
