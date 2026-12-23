(ns bitecho.defense.core
  "Milestone D38 (`BIP-013` / `v0.23.16`) & **BIP-030 Phase 1** (`fd23a9b7...`):
   Pure Sans-IO Built-In Request & Zero-Burn Relay Defense Engine (`P-OBS-6`, `Rule 2`, `Rule 4`, `Rule 5`).
   - Bounded `:sources` table (`<= :max-tracked-sources`, BIP-028 parity) with anti-amnesia
     eviction (non-banned oldest-idle first; at 100% banned, soonest-expiring / lowest-strike first)
   - Per-class bucket isolation keyed strictly by `[traffic-class hmac-source-id]` (F3)
   - Narrowed `consensus-fail-open-classes` (`#{:validator-sync}` only); deny-by-default unclassified traffic (F5)
   - Dual-axis rate + byte token buckets & global relay leg/egress priority shedding
   - Strict 5-step pre-crypto `evaluate-zero-burn-relay-frame` (F1) + hard ceiling on `:max-relay-hops` (Axiom N2)
   - Single-authority generation-tagged `transition-defense-policy` (Rule 4) & unified `defense-status-summary`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.observability.core :as obs]
            [clojure.string :as str]))

(def ^:const HARD-MAX-RELAY-HOPS
  "Hard protocol ceiling on `:max-relay-hops` (Axiom N2) — pointer config cannot widen this ceiling."
  1)

(def consensus-fail-open-classes
  "Traffic classes that BFT consensus depends on — defense MUST always fail open for
   authenticated requests in these classes (`BIP-030` §2.1.2: strictly `:validator-sync` only)."
  #{:validator-sync})

(def recognized-traffic-classes
  "Closed set of recognized traffic classes. Any unknown/unclassified traffic defaults
   strictly to `:zero-burn-relay-unanchored` (BIP-030 F5 deny-by-default)."
  #{:validator-sync
    :zero-burn-relay-unanchored
    :zero-burn-relay-authenticated
    :dtls-udp-ingress
    :p2p-session
    :authenticated-peer
    :unauthenticated-ingress})

(def default-defense-policy
  "Default P-OBS-6 + BIP-030 defense policy (pointer-deliverable under `config/<network>/`)."
  {:enabled? true
   :max-tracked-sources 4096
   :window-ms 60000
   :token-bucket-capacity 60
   :refill-per-sec 10
   :dtls-connect-bucket-capacity 8
   :dtls-connect-refill-per-sec 0.25
   :dtls-auth-credit-cap-per-window 4
   :bytes-bucket-capacity 524288
   :bytes-refill-per-sec 131072
   :max-frame-bytes-unanchored 16384
   :max-frame-bytes-authenticated 65536
   :max-relay-hops 1
   :max-concurrent-relay-legs 128
   :unanchored-shed-utilization-pct 80
   :global-relay-bytes-per-sec 4194304
   :unanchored-allowed-targets nil
   :throttle-threshold 3
   :drop-threshold 6
   :ban-threshold 10
   :ban-duration-ms 300000
   :strike-weights {:malformed 2
                    :auth-failed 3
                    :invalid-sig 4
                    :rate-exceeded 1
                    :dtls-connect-rate-exceeded 2
                    :dtls-unauth-idle-reap 2
                    :oversize-frame 3
                    :relay-loop-or-ttl 4
                    :unpermitted-relay-target 3}
   :detail-sample-cap-per-window 16
   :allowlist-pubkeys #{}
   :allowlist-source-hashes #{}
   :pre-auth-cookie-enforce? false
   :hmac-salt "bitecho-defense-v1"})

(defn effective-max-relay-hops
  "Clamps configured `:max-relay-hops` to `[0, HARD-MAX-RELAY-HOPS]` (Axiom N2)."
  [policy]
  (let [raw (long (or (:max-relay-hops policy) HARD-MAX-RELAY-HOPS))]
    (min HARD-MAX-RELAY-HOPS (max 0 raw))))

(defn normalize-traffic-class
  "Normalizes `traffic-class`; any unknown/unclassified value defaults strictly to
   `:zero-burn-relay-unanchored` (BIP-030 F5 deny-by-default)."
  [traffic-class]
  (let [kw (when (some? traffic-class) (keyword traffic-class))]
    (if (contains? recognized-traffic-classes kw)
      kw
      :zero-burn-relay-unanchored)))

(defn init-defense-state
  "Initializes single-authority pure defense state (BIP-013 + BIP-030)."
  ([]
   (init-defense-state nil))
  ([policy-overrides]
   (let [policy (merge default-defense-policy (when (map? policy-overrides) policy-overrides))]
     {:policy policy
      :policy-generation 0
      :sources {}
      :global-relay-window-start-ms 0
      :global-relay-bytes-in-window 0
      :detail-window-start-ms 0
      :detail-emitted-in-window 0
      :next-obs-seq 1
      :pressure-state :nominal
      :pressure-updated-ms 0
      :pressure-backoff-ms 0
      :counters {:allowed 0
                 :throttled 0
                 :dropped 0
                 :banned 0
                 :exempt-allowed 0
                 :relay-pressure-shed 0
                 :source-table-evicted 0
                 :pre-auth-challenged 0
                 :pre-auth-verified 0
                 :pre-auth-rejected 0
                 :pressure-transitions 0
                 :dtls-auth-verified 0
                 :dtls-auth-credit-capped 0
                 :dtls-unauth-idle-reap-strikes 0
                 :strikes-by-class {}}
      :diagnostics {}})))

(defn apply-defense-policy-pointer
  "Updates defense policy from a pointer-delivered config map."
  [defense-state policy-map]
  (if-not (map? policy-map)
    defense-state
    (update defense-state :policy merge policy-map)))

(defn transition-defense-policy
  "Pure single-authority generation-tagged policy update reducer (Rules 2, 4, 5).
   Ignores stale generations (`gen < current`) with a counted `:stale-defense-policy-ignored`
   `:diagnose` effect."
  [defense-state {:keys [generation policy]}]
  (let [cur-gen (long (or (:policy-generation defense-state) 0))
        req-gen (long (or generation 0))]
    (if (< req-gen cur-gen)
      [(update-in defense-state [:diagnostics :stale-defense-policy-ignored] (fnil inc 0))
       [{:effect :diagnose
         :type :diagnose
         :reason :stale-defense-policy-ignored
         :generation req-gen
         :current-generation cur-gen}]]
      [(-> defense-state
           (assoc :policy-generation req-gen)
           (apply-defense-policy-pointer policy))
       []])))

(defn- normalize-pk
  [pk]
  (when (and (string? pk) (not (str/blank? pk)))
    (str/lower-case (str/trim pk))))

(defn- exempt-request?
  [policy {:keys [authenticated? source-pubkey]} effective-class source-hash]
  (let [pk (normalize-pk source-pubkey)
        allow-pks (set (keep normalize-pk (:allowlist-pubkeys policy)))
        allow-hashes (set (:allowlist-source-hashes policy))]
    (or (and (true? authenticated?)
             (contains? consensus-fail-open-classes effective-class))
        (and pk (contains? allow-pks pk))
        (contains? allow-hashes source-hash))))

(defn- refill-tokens
  [bucket now-ms capacity refill-per-sec bytes-cap bytes-refill]
  (let [last-ms (long (or (:last-refill-ms bucket) now-ms))
        elapsed-ms (max 0 (- now-ms last-ms))
        elapsed-sec (/ (double elapsed-ms) 1000.0)
        tokens (min (double capacity)
                    (+ (double (or (:tokens bucket) capacity))
                       (* elapsed-sec (double refill-per-sec))))
        b-tokens (min (double bytes-cap)
                      (+ (double (or (:byte-tokens bucket) bytes-cap))
                         (* elapsed-sec (double bytes-refill))))]
    {:tokens tokens
     :byte-tokens b-tokens
     :last-refill-ms now-ms}))

(defn- min-entry-by
  [key-fn coll]
  (first
   (reduce (fn [[best-entry best-k] entry]
             (let [k (key-fn entry)]
               (if (or (nil? best-entry) (neg? (compare k best-k)))
                 [entry k]
                 [best-entry best-k])))
           [nil nil]
           coll)))

(defn- evict-one-source
  "Deterministic bounded eviction for `:sources` (BIP-030 §2.1.1 + F2):
   1. Evicts non-banned oldest-idle entry first.
   2. If 100% of tracked entries are actively banned, evicts soonest-expiring ban first
      (tie-breaking by lowest `:strikes`, then key string) to prevent ban amnesia."
  [sources now-ms]
  (when (seq sources)
    (let [non-banned (filter (fn [[_ v]] (<= (long (or (:ban-until-ms v) 0)) now-ms)) sources)]
      (if (seq non-banned)
        (first (min-entry-by
                (fn [[k v]] [(long (or (:last-refill-ms v) 0)) (pr-str k)])
                non-banned))
        (first (min-entry-by
                (fn [[k v]] [(long (or (:ban-until-ms v) 0))
                             (long (or (:strikes v) 0))
                             (pr-str k)])
                sources))))))

(defn- bump-defense-diag
  [st diag-k]
  (update st :diagnostics (fn [m] (assoc (or m {}) diag-k (inc (long (get m diag-k 0)))))))

(defn- dtls-tracked-entry?
  "Returns true iff a `:sources` entry was created or updated by DTLS ingress."
  [v]
  (some? (:dtls-connect-tokens v)))

(defn- entry-fresh-or-banned?
  "Returns true iff `v` is actively banned (`ban-until-ms > now-ms`) OR fresh within `win-ms`."
  [v now-ms win-ms]
  (let [ban-u (long (or (:ban-until-ms v) 0))
        last-ts (max (long (or (:last-refill-ms v) 0))
                     (long (or (:dtls-connect-last-refill-ms v) 0)))]
    (or (> ban-u now-ms)
        (< (- now-ms last-ts) win-ms))))

(defn- normalize-source-lanes
  "Normalizes separated unauth-DTLS vs signed/frame-abuse strike/ban lanes with clean
   ban-expiry and window-expiry decay (Wave 14B: Lumen 519 L1 + Prism 183 L1).
   Legacy entries without explicit lane keys default conservatively to the signed/frame-abuse
   lane so shared-NAT auth credit never clears legacy abuse state."
  [src now-ms win-ms]
  (let [has-lanes? (or (contains? src :abuse-strikes)
                       (contains? src :dtls-unauth-strikes)
                       (contains? src :abuse-ban-until-ms)
                       (contains? src :dtls-unauth-ban-until-ms))
        raw-abuse-ban (long (if has-lanes? (or (:abuse-ban-until-ms src) 0) (or (:ban-until-ms src) 0)))
        raw-dtls-ban (long (if has-lanes? (or (:dtls-unauth-ban-until-ms src) 0) 0))
        raw-abuse-strikes (long (if has-lanes? (or (:abuse-strikes src) 0) (or (:strikes src) 0)))
        raw-dtls-strikes (long (if has-lanes? (or (:dtls-unauth-strikes src) 0) 0))
        abuse-win-start (long (or (:abuse-window-start-ms src) (:window-start-ms src) now-ms))
        dtls-win-start (long (or (:dtls-unauth-window-start-ms src) (:window-start-ms src) now-ms))
        abuse-ban-expired? (and (pos? raw-abuse-ban) (<= raw-abuse-ban now-ms))
        dtls-ban-expired? (and (pos? raw-dtls-ban) (<= raw-dtls-ban now-ms))
        abuse-ban (if abuse-ban-expired? 0 raw-abuse-ban)
        dtls-ban (if dtls-ban-expired? 0 raw-dtls-ban)
        abuse-win-expired? (or abuse-ban-expired?
                               (and (<= abuse-ban now-ms) (>= (- now-ms abuse-win-start) win-ms)))
        dtls-win-expired? (or dtls-ban-expired?
                              (and (<= dtls-ban now-ms) (>= (- now-ms dtls-win-start) win-ms)))
        abuse-strikes (if abuse-win-expired? 0 raw-abuse-strikes)
        dtls-strikes (if dtls-win-expired? 0 raw-dtls-strikes)
        eff-abuse-win (if abuse-win-expired? now-ms abuse-win-start)
        eff-dtls-win (if dtls-win-expired? now-ms dtls-win-start)]
    {:abuse-strikes abuse-strikes
     :abuse-ban-until-ms abuse-ban
     :abuse-window-start-ms eff-abuse-win
     :dtls-unauth-strikes dtls-strikes
     :dtls-unauth-ban-until-ms dtls-ban
     :dtls-unauth-window-start-ms eff-dtls-win
     :strikes (+ abuse-strikes dtls-strikes)
     :ban-until-ms (max abuse-ban dtls-ban)
     :any-ban-expired? (or abuse-ban-expired? dtls-ban-expired?)}))

(defn- put-source-fail-closed-fresh
  "Wave 13B (`Axiom 2961`) + Wave 14B (`Axiom 2963 L1/L2`): Bounded source insertion that NEVER
   evicts fresh active entries (within `:window-ms`) or actively banned entries.
   - If `bucket-key` is already tracked or `(< (count sources) max-src)`: inserts cleanly.
   - If at cap: evicts oldest STALE (`idle >= window-ms`) non-banned entry if one exists;
     otherwise fails closed (`admitted? false`) with counted `full-reason` diagnostic."
  ([defense-state bucket-key entry now-ms]
   (put-source-fail-closed-fresh defense-state bucket-key entry now-ms :dtls-source-table-full))
  ([defense-state bucket-key entry now-ms full-reason]
   (let [sources (or (:sources defense-state) {})
         policy (:policy defense-state default-defense-policy)
         max-src (max 1 (long (:max-tracked-sources policy 4096)))
         win-ms (max 1 (long (:window-ms policy 60000)))]
     (if (or (contains? sources bucket-key)
             (< (count sources) max-src))
       [(assoc-in defense-state [:sources bucket-key] entry) nil true]
       (let [stale-non-banned (filter (fn [[_ v]] (not (entry-fresh-or-banned? v now-ms win-ms)))
                                      sources)]
         (if (seq stale-non-banned)
           (let [evict-k (first (min-entry-by
                                 (fn [[k v]] [(max (long (or (:last-refill-ms v) 0))
                                                   (long (or (:dtls-connect-last-refill-ms v) 0)))
                                              (pr-str k)])
                                 stale-non-banned))
                 st' (-> defense-state
                         (update :sources dissoc evict-k)
                         (assoc-in [:sources bucket-key] entry)
                         (update-in [:counters :source-table-evicted] (fnil inc 0))
                         (bump-defense-diag :defense-source-table-evicted))
                 diag {:effect :diagnose
                       :type :diagnose
                       :reason :defense-source-table-evicted
                       :max-tracked-sources max-src}]
             [st' diag true])
           (let [st' (-> defense-state
                         (update-in [:counters :dropped] (fnil inc 0))
                         (bump-defense-diag full-reason))
                 diag {:effect :diagnose
                       :type :diagnose
                       :reason full-reason
                       :max-tracked-sources max-src}]
             [st' diag false])))))))

(defn- put-source-bounded
  "Inserts `bucket-key -> entry` into `:sources`, enforcing `<= :max-tracked-sources`,
   protecting fresh (`< window-ms`) and live-banned DTLS-tracked entries from cross-path
   eviction (Wave 14B `Axiom 2963 L1` + `d61` F2 addendum), and emitting a counted
   `:defense-source-table-evicted` or fail-closed `:defense-source-table-full` diagnostic."
  [defense-state bucket-key entry now-ms]
  (let [sources (or (:sources defense-state) {})
        policy (:policy defense-state default-defense-policy)
        max-src (max 1 (long (:max-tracked-sources policy 4096)))
        win-ms (max 1 (long (:window-ms policy 60000)))]
    (if (or (contains? sources bucket-key)
            (< (count sources) max-src))
      [(assoc-in defense-state [:sources bucket-key] entry) nil true]
      (let [evictable (into {}
                            (remove (fn [[_ v]]
                                      (and (dtls-tracked-entry? v)
                                           (entry-fresh-or-banned? v now-ms win-ms)))
                                    sources))]
        (if (seq evictable)
          (let [evict-k (evict-one-source evictable now-ms)
                st' (-> defense-state
                        (update :sources dissoc evict-k)
                        (assoc-in [:sources bucket-key] entry)
                        (update-in [:counters :source-table-evicted] (fnil inc 0))
                        (bump-defense-diag :defense-source-table-evicted))
                diag {:effect :diagnose
                      :type :diagnose
                      :reason :defense-source-table-evicted
                      :max-tracked-sources max-src}]
            [st' diag true])
          (let [st' (-> defense-state
                        (update-in [:counters :dropped] (fnil inc 0))
                        (bump-defense-diag :defense-source-table-full))
                diag {:effect :diagnose
                      :type :diagnose
                      :reason :defense-source-table-full
                      :max-tracked-sources max-src}]
            [st' diag false]))))))

(defn- maybe-emit-obs-effect
  [st now-ms policy source-hash action decision route]
  (let [win-ms (long (:window-ms policy 60000))
        win-start (long (:detail-window-start-ms st 0))
        reset-win? (or (zero? win-start) (>= (- now-ms win-start) win-ms))
        cur-start (if reset-win? now-ms win-start)
        cur-emitted (if reset-win? 0 (long (:detail-emitted-in-window st 0)))
        cap (long (:detail-sample-cap-per-window policy 16))]
    (if (< cur-emitted cap)
      (let [obs-seq (long (:next-obs-seq st 1))
            rec {:schema "bitecho-obs-record-v1"
                 :node-id "defense"
                 :seq obs-seq
                 :step :ingress-defense
                 :level (case action :ban :error :drop :warn :throttle :warn :info)
                 :duration-ms 0
                 :delta-summary {:action action}
                 :data {:source-hash source-hash
                        :route (str (or route "/"))
                        :action action
                        :strikes (:strikes decision 0)
                        :ban-until-ms (:ban-until-ms decision)}}]
        [(assoc st
                :detail-window-start-ms cur-start
                :detail-emitted-in-window (inc cur-emitted)
                :next-obs-seq (inc obs-seq))
         {:effect :obs-record :record rec}])
      [(assoc st
              :detail-window-start-ms cur-start
              :detail-emitted-in-window cur-emitted)
       nil])))

(defn evaluate-request
  "Pure P-OBS-6 + BIP-030 ingress request evaluation:
   `(evaluate-request defense-state req-event) -> [new-defense-state decision effects]`.
   - Authenticated `:validator-sync` traffic ALWAYS fails open (`:allow`, `:exempt? true`).
   - Unclassified traffic defaults strictly to `:zero-burn-relay-unanchored` (F5).
   - Per-source buckets are keyed strictly by `[traffic-class hmac-source-id]` (F3).
   - `:sources` is strictly bounded to `<= :max-tracked-sources` with anti-amnesia eviction (F2).
   - Emits rate-capped `P-OBS-1` telemetry records (hashed source IDs only) and counted `:diagnose`."
  [defense-state req-event]
  (let [policy (:policy defense-state default-defense-policy)
        now-ms (long (or (:now-ms req-event) 0))
        effective-class (normalize-traffic-class (:traffic-class req-event))
        source-hash (obs/hash-source-id (:source-id req-event) (:hmac-salt policy))
        bucket-key [effective-class source-hash]
        route (:route req-event)
        byte-len (max 0 (long (or (:byte-len req-event) 0)))]
    (cond
      (not (true? (:enabled? policy)))
      [defense-state {:action :allow :exempt? false :traffic-class effective-class :source-hash source-hash} []]

      (exempt-request? policy req-event effective-class source-hash)
      (let [st' (update-in defense-state [:counters :exempt-allowed] (fnil inc 0))]
        [st' {:action :allow :exempt? true :traffic-class effective-class :source-hash source-hash} []])

      :else
      (let [base-tok-cap (long (:token-bucket-capacity policy 60))
            base-tok-refill (long (:refill-per-sec policy 10))
            auth-relay? (and (true? (:authenticated? req-event))
                             (= :zero-burn-relay-authenticated effective-class))
            tok-cap (if (and auth-relay?
                             (or (contains? policy :authenticated-relay-token-bucket-capacity)
                                 (= base-tok-cap (:token-bucket-capacity default-defense-policy))))
                      (long (:authenticated-relay-token-bucket-capacity policy 120))
                      base-tok-cap)
            tok-refill (if (and auth-relay?
                                (or (contains? policy :authenticated-relay-refill-per-sec)
                                    (= base-tok-refill (:refill-per-sec default-defense-policy))))
                         (long (:authenticated-relay-refill-per-sec policy 20))
                         base-tok-refill)
            byte-cap (long (:bytes-bucket-capacity policy 524288))
            byte-refill (long (:bytes-refill-per-sec policy 131072))
            win-ms (max 1 (long (:window-ms policy 60000)))
            src0 (get-in defense-state [:sources bucket-key]
                         {:tokens (double tok-cap)
                          :byte-tokens (double byte-cap)
                          :last-refill-ms now-ms
                          :window-start-ms now-ms
                          :abuse-window-start-ms now-ms
                          :dtls-unauth-window-start-ms now-ms
                          :abuse-strikes 0
                          :dtls-unauth-strikes 0
                          :abuse-ban-until-ms 0
                          :dtls-unauth-ban-until-ms 0
                          :strikes 0
                          :ban-until-ms 0})
            lanes (normalize-source-lanes src0 now-ms win-ms)
            ban-until (:ban-until-ms lanes)
            ban-active? (> ban-until now-ms)
            src1 (if (:any-ban-expired? lanes)
                   (assoc src0
                          :ban-until-ms ban-until
                          :strikes (:strikes lanes)
                          :abuse-strikes (:abuse-strikes lanes)
                          :abuse-ban-until-ms (:abuse-ban-until-ms lanes)
                          :abuse-window-start-ms (:abuse-window-start-ms lanes)
                          :dtls-unauth-strikes (:dtls-unauth-strikes lanes)
                          :dtls-unauth-ban-until-ms (:dtls-unauth-ban-until-ms lanes)
                          :dtls-unauth-window-start-ms (:dtls-unauth-window-start-ms lanes)
                          :tokens (double tok-cap)
                          :byte-tokens (double byte-cap)
                          :last-refill-ms now-ms
                          :window-start-ms now-ms)
                   src0)]
        (if ban-active?
          (let [explicit-viol (:violation req-event)
                ban-thresh (long (:ban-threshold policy 10))
                ban-dur (long (:ban-duration-ms policy 300000))
                [st-acc eff-strikes eff-ban-until]
                (if explicit-viol
                  (let [w (long (get-in policy [:strike-weights explicit-viol] 1))
                        new-abuse (+ (:abuse-strikes lanes) w)
                        new-abuse-ban (if (>= new-abuse ban-thresh)
                                        (max (:abuse-ban-until-ms lanes) (+ now-ms ban-dur))
                                        (:abuse-ban-until-ms lanes))
                        new-total (+ new-abuse (:dtls-unauth-strikes lanes))
                        new-ban (max new-abuse-ban (:dtls-unauth-ban-until-ms lanes))
                        src-upd (assoc src1
                                       :abuse-strikes new-abuse
                                       :abuse-ban-until-ms new-abuse-ban
                                       :abuse-window-start-ms (:abuse-window-start-ms lanes)
                                       :dtls-unauth-strikes (:dtls-unauth-strikes lanes)
                                       :dtls-unauth-ban-until-ms (:dtls-unauth-ban-until-ms lanes)
                                       :dtls-unauth-window-start-ms (:dtls-unauth-window-start-ms lanes)
                                       :strikes new-total
                                       :ban-until-ms new-ban
                                       :last-refill-ms now-ms)]
                    [(-> defense-state
                         (assoc-in [:sources bucket-key] src-upd)
                         (update-in [:counters :strikes-by-class explicit-viol] (fnil inc 0)))
                     new-total
                     new-ban])
                  [defense-state (:strikes lanes) ban-until])
                decision {:action :ban
                          :exempt? false
                          :traffic-class effective-class
                          :source-hash source-hash
                          :strikes eff-strikes
                          :ban-until-ms eff-ban-until
                          :reason :active-ban}
                st1 (-> st-acc
                        (update-in [:counters :banned] (fnil inc 0))
                        (bump-defense-diag :defense-ban-enforced))
                [st2 obs-eff] (maybe-emit-obs-effect st1 now-ms policy source-hash :ban decision route)
                diag {:effect :diagnose
                      :type :diagnose
                      :reason :defense-ban-enforced
                      :traffic-class effective-class
                      :source-hash source-hash
                      :ban-until-ms eff-ban-until}
                effs (cond-> [diag] obs-eff (conj obs-eff))]
            [st2 decision effs])
          (let [refilled (refill-tokens src1 now-ms tok-cap tok-refill byte-cap byte-refill)
                has-token? (>= (:tokens refilled) 1.0)
                has-bytes? (or (zero? byte-len) (>= (:byte-tokens refilled) (double byte-len)))
                tokens-after (if has-token? (- (:tokens refilled) 1.0) 0.0)
                bytes-after (if has-bytes? (- (:byte-tokens refilled) (double byte-len)) 0.0)
                violation (or (:violation req-event)
                              (when (or (not has-token?) (not has-bytes?)) :rate-exceeded))
                weight (if violation
                         (long (get-in policy [:strike-weights violation] 1))
                         0)
                new-abuse-strikes (+ (:abuse-strikes lanes) weight)
                cur-dtls-strikes (:dtls-unauth-strikes lanes)
                new-strikes (+ new-abuse-strikes cur-dtls-strikes)
                drop-thresh (long (:drop-threshold policy 6))
                ban-thresh (long (:ban-threshold policy 10))
                auth-probe-admitted? (boolean
                                      (and (true? (:ignore-dtls-unauth-drop-on-clean-probe? req-event))
                                           (nil? violation)
                                           (< new-abuse-strikes drop-thresh)
                                           (< new-strikes ban-thresh)
                                           (>= new-strikes drop-thresh)))
                effective-strikes (if auth-probe-admitted? new-abuse-strikes new-strikes)
                action (cond
                         (>= effective-strikes ban-thresh) :ban
                         (>= effective-strikes drop-thresh) :drop
                         (>= effective-strikes (long (:throttle-threshold policy 3))) :throttle
                         :else :allow)
                ban-dur (long (:ban-duration-ms policy 300000))
                new-abuse-ban (if (and (= action :ban) (>= new-abuse-strikes ban-thresh))
                                (+ now-ms ban-dur)
                                (:abuse-ban-until-ms lanes))
                new-dtls-ban (if (and (= action :ban) (< new-abuse-strikes ban-thresh))
                               (max (:dtls-unauth-ban-until-ms lanes) (+ now-ms ban-dur))
                               (:dtls-unauth-ban-until-ms lanes))
                new-ban-until (max new-abuse-ban new-dtls-ban)
                src2 (assoc src1
                            :tokens tokens-after
                            :byte-tokens bytes-after
                            :last-refill-ms now-ms
                            :window-start-ms (:abuse-window-start-ms lanes)
                            :abuse-window-start-ms (:abuse-window-start-ms lanes)
                            :dtls-unauth-window-start-ms (:dtls-unauth-window-start-ms lanes)
                            :abuse-strikes new-abuse-strikes
                            :dtls-unauth-strikes cur-dtls-strikes
                            :abuse-ban-until-ms new-abuse-ban
                            :dtls-unauth-ban-until-ms new-dtls-ban
                            :strikes new-strikes
                            :ban-until-ms new-ban-until)
                [st-put evict-diag admitted?]
                (if (= effective-class :unauthenticated-ingress)
                  (put-source-fail-closed-fresh defense-state bucket-key src2 now-ms :defense-source-table-full)
                  (put-source-bounded defense-state bucket-key src2 now-ms))]
            (if-not admitted?
              [st-put
               {:action :drop
                :exempt? false
                :traffic-class effective-class
                :source-hash source-hash
                :reason :defense-source-table-full}
               (if evict-diag [evict-diag] [])]
              (let [counter-kw (case action
                                 :allow :allowed
                                 :throttle :throttled
                                 :drop :dropped
                                 :ban :banned)
                    decision (cond-> {:action action
                                      :exempt? false
                                      :traffic-class effective-class
                                      :source-hash source-hash
                                      :strikes new-strikes
                                      :violation violation
                                      :ban-until-ms (when (pos? new-ban-until) new-ban-until)}
                               auth-probe-admitted? (assoc :auth-probe-admitted? true))
                    st1 (-> st-put
                            (update-in [:counters counter-kw] (fnil inc 0))
                            (cond-> violation
                              (update-in [:counters :strikes-by-class violation] (fnil inc 0)))
                            (cond-> auth-probe-admitted?
                              (bump-defense-diag :dtls-auth-probe-admitted))
                            (cond-> (not= action :allow)
                              (bump-defense-diag (keyword (str "defense-" (name action))))))
                    [st2 obs-eff] (if (not= action :allow)
                                    (maybe-emit-obs-effect st1 now-ms policy source-hash action decision route)
                                    [st1 nil])
                    probe-diag (when auth-probe-admitted?
                                 {:effect :diagnose
                                  :type :diagnose
                                  :reason :dtls-auth-probe-admitted
                                  :traffic-class effective-class
                                  :source-hash source-hash
                                  :dtls-unauth-strikes cur-dtls-strikes
                                  :abuse-strikes new-abuse-strikes})
                    diag (when (not= action :allow)
                           {:effect :diagnose
                            :type :diagnose
                            :reason (keyword (str "defense-" (name action)))
                            :traffic-class effective-class
                            :source-hash source-hash
                            :strikes new-strikes
                            :violation violation})
                    effs (cond-> []
                           evict-diag (conj evict-diag)
                           probe-diag (conj probe-diag)
                           diag (conj diag)
                           obs-eff (conj obs-eff))]
                [st2 decision effs]))))))))

(defn- max-frame-bytes-for-class
  [policy effective-class]
  (if (contains? #{:zero-burn-relay-authenticated :p2p-session :authenticated-peer} effective-class)
    (long (:max-frame-bytes-authenticated policy 65536))
    (long (:max-frame-bytes-unanchored policy 16384))))

(defn- check-global-relay-pressure
  "Checks global concurrent relay leg count & aggregate bytes/sec.
   Sheds `:zero-burn-relay-unanchored` first when utilization >= `:unanchored-shed-utilization-pct`."
  [defense-state effective-class raw-bytes-len active-relay-legs now-ms]
  (let [policy (:policy defense-state default-defense-policy)
        max-legs (max 1 (long (:max-concurrent-relay-legs policy 128)))
        shed-pct (long (:unanchored-shed-utilization-pct policy 80))
        shed-legs (max 1 (long (Math/floor (/ (* (double max-legs) (double shed-pct)) 100.0))))
        max-bps (max 1 (long (:global-relay-bytes-per-sec policy 4194304)))
        win-start (long (or (:global-relay-window-start-ms defense-state) 0))
        reset-win? (or (zero? win-start) (>= (- now-ms win-start) 1000))
        bytes-so-far (if reset-win? 0 (long (or (:global-relay-bytes-in-window defense-state) 0)))
        next-bytes (+ bytes-so-far (max 0 (long raw-bytes-len)))
        unanchored? (= effective-class :zero-burn-relay-unanchored)
        legs (long (or active-relay-legs 0))
        shed? (or (and unanchored? (>= legs shed-legs))
                  (> legs max-legs)
                  (and unanchored? (> next-bytes (long (* 0.8 (double max-bps)))))
                  (> next-bytes max-bps))]
    (if shed?
      (let [st' (-> defense-state
                    (assoc :global-relay-window-start-ms (if reset-win? now-ms win-start)
                           :global-relay-bytes-in-window bytes-so-far)
                    (update-in [:counters :relay-pressure-shed] (fnil inc 0))
                    (update-in [:diagnostics :relay-pressure-shed] (fnil inc 0)))
            diag {:effect :diagnose
                  :type :diagnose
                  :reason :relay-pressure-shed
                  :traffic-class effective-class
                  :active-relay-legs legs
                  :max-concurrent-relay-legs max-legs}]
        [st' false diag])
      [(assoc defense-state
              :global-relay-window-start-ms (if reset-win? now-ms win-start)
              :global-relay-bytes-in-window next-bytes)
       true
       nil])))

(defn evaluate-zero-burn-relay-frame
  "Pure BIP-030 §2.2 zero-burn relay gate enforcing the strict 5-step pre-crypto order (F1):
   1. Raw frame-size cap (BEFORE decode & Ed25519 verify)
   2. Outer transport-source `[traffic-class hmac-transport-ip]` defense check (BEFORE decode & verify)
   3. Decode (`decode-fn`) & Ed25519 signature verification (`verify-sig-fn`)
   4. Pubkey-keyed `[traffic-class hmac-sender-pubkey]` defense + hop ceiling (`<= HARD-MAX-RELAY-HOPS`)
      + self-target loop reject + optional `:unanchored-allowed-targets` destination scoping
   5. Global leg/egress cap & priority shedding (`:unanchored` shed before `:authenticated`).
   Returns `[new-defense-state decision effects]` with `:msg` attached on `:allow`."
  [defense-state {:keys [raw-bytes-len transport-ip source-ip traffic-class authenticated?
                         active-relay-legs now-ms decode-fn verify-sig-fn self-pubkey route]}]
  (let [policy (:policy defense-state default-defense-policy)
        now (long (or now-ms 0))
        effective-class (normalize-traffic-class traffic-class)
        raw-len (max 0 (long (or raw-bytes-len 0)))
        max-frame (max-frame-bytes-for-class policy effective-class)
        src-ip (str (or transport-ip source-ip "unknown-transport"))
        eff-route (or route "/p2p-hub-relay")]
    ;; Step 1: Raw frame-size cap BEFORE decode & crypto
    (if (> raw-len max-frame)
      (let [[st1 dec1 effs1] (evaluate-request defense-state
                                               {:source-id src-ip
                                                :traffic-class effective-class
                                                :authenticated? authenticated?
                                                :violation :oversize-frame
                                                :byte-len raw-len
                                                :route eff-route
                                                :now-ms now})
            forced-act (if (= :allow (:action dec1)) :drop (:action dec1))
            diag {:effect :diagnose
                  :type :diagnose
                  :reason :oversize-frame
                  :traffic-class effective-class
                  :raw-bytes-len raw-len
                  :max-frame-bytes max-frame}]
        [st1 (assoc dec1 :action forced-act :violation :oversize-frame :reason :oversize-frame)
         (conj (vec effs1) diag)])
      ;; Step 2: Outer transport-source rate/ban check BEFORE decode & crypto
      (let [[st-ip dec-ip effs-ip] (evaluate-request defense-state
                                                     {:source-id src-ip
                                                      :traffic-class effective-class
                                                      :authenticated? authenticated?
                                                      :byte-len raw-len
                                                      :route eff-route
                                                      :now-ms now})]
        (if (not= :allow (:action dec-ip))
          [st-ip dec-ip effs-ip]
          ;; Step 3: Decode & Ed25519 signature verification
          (let [msg (when decode-fn
                      (try (decode-fn) (catch #?(:clj Exception :cljs :default) _ nil)))]
            (if-not (map? msg)
              (let [[st-m dec-m effs-m] (evaluate-request st-ip
                                                          {:source-id src-ip
                                                           :traffic-class effective-class
                                                           :authenticated? authenticated?
                                                           :violation :malformed
                                                           :route eff-route
                                                           :now-ms now})]
                [st-m (assoc dec-m :action (if (= :allow (:action dec-m)) :drop (:action dec-m)) :violation :malformed)
                 (into (vec effs-ip) effs-m)])
              (let [sig-ok? (boolean (and verify-sig-fn
                                          (try (verify-sig-fn msg)
                                               (catch #?(:clj Exception :cljs :default) _ false))))]
                (if-not sig-ok?
                  (let [[st-s dec-s effs-s] (evaluate-request st-ip
                                                              {:source-id src-ip
                                                               :traffic-class effective-class
                                                               :authenticated? authenticated?
                                                               :violation :invalid-sig
                                                               :route eff-route
                                                               :now-ms now})]
                    [st-s (assoc dec-s :action (if (= :allow (:action dec-s)) :drop (:action dec-s)) :violation :invalid-sig)
                     (into (vec effs-ip) effs-s)])
                  ;; Step 4: Pubkey-keyed defense + hop ceiling + self-loop + unanchored target scope
                  (let [sender-pk (normalize-pk (:sender msg))
                        target-pk (normalize-pk (:target-pubkey msg))
                        self-pk (normalize-pk self-pubkey)
                        hop-count (long (or (:hop-count msg) 0))
                        max-hops (effective-max-relay-hops policy)
                        loop-or-hop? (or (> hop-count max-hops)
                                         (neg? hop-count)
                                         (and sender-pk target-pk (= sender-pk target-pk))
                                         (and self-pk sender-pk (= self-pk sender-pk) (pos? hop-count)))
                        allowed-targets (when-let [at (:unanchored-allowed-targets policy)]
                                          (set (keep normalize-pk at)))
                        unpermitted-target? (and (= effective-class :zero-burn-relay-unanchored)
                                                 (some? allowed-targets)
                                                 (not (contains? allowed-targets target-pk)))
                        structural-violation (cond
                                               loop-or-hop? :relay-loop-or-ttl
                                               unpermitted-target? :unpermitted-relay-target
                                               :else nil)
                        pk-source (str "pk:" (or sender-pk "unknown"))
                        [st-pk dec-pk effs-pk] (evaluate-request st-ip
                                                                 {:source-id pk-source
                                                                  :source-pubkey sender-pk
                                                                  :traffic-class effective-class
                                                                  :authenticated? authenticated?
                                                                  :violation structural-violation
                                                                  :byte-len raw-len
                                                                  :route eff-route
                                                                  :now-ms now})
                        acc-effs (into (vec effs-ip) effs-pk)]
                    (cond
                      structural-violation
                      [st-pk (assoc dec-pk
                                    :action (if (= :allow (:action dec-pk)) :drop (:action dec-pk))
                                    :violation structural-violation
                                    :reason structural-violation)
                       (conj acc-effs {:effect :diagnose
                                       :type :diagnose
                                       :reason structural-violation
                                       :traffic-class effective-class})]

                      (not= :allow (:action dec-pk))
                      [st-pk dec-pk acc-effs]

                      :else
                      ;; Step 5: Global leg/egress cap & priority shedding
                      (let [[st-g ok-g? shed-diag] (check-global-relay-pressure
                                                    st-pk effective-class raw-len active-relay-legs now)]
                        (if-not ok-g?
                          [st-g {:action :drop
                                 :exempt? false
                                 :traffic-class effective-class
                                 :source-hash (:source-hash dec-pk)
                                 :reason :relay-pressure-shed}
                           (conj acc-effs shed-diag)]
                          [st-g (assoc dec-pk :action :allow :msg msg) acc-effs])))))))))))))

(defn defense-digest-counters
  "Returns exact P-OBS-6 defense counters suitable for inclusion in P-OBS-4 published digests."
  [defense-state]
  (let [c (:counters defense-state {})]
    {:allowed (long (:allowed c 0))
     :throttled (long (:throttled c 0))
     :dropped (long (:dropped c 0))
     :banned (long (:banned c 0))
     :exempt-allowed (long (:exempt-allowed c 0))
     :relay-pressure-shed (long (:relay-pressure-shed c 0))
     :source-table-evicted (long (:source-table-evicted c 0))
     :strikes-by-class (or (:strikes-by-class c) {})
     :active-sources (count (:sources defense-state {}))}))

(defn defense-status-summary
  "Returns unified BIP-030 §2.4 defense pressure telemetry for full-node `/statusz`
   and light-node `ctl status` (strictly HMAC-hashed source IDs only — never raw IPs)."
  ([defense-state]
   (defense-status-summary defense-state nil))
  ([defense-state {:keys [relay-legs-active now-ms]}]
   (let [policy (:policy defense-state default-defense-policy)
         sources (or (:sources defense-state) {})
         now (long (or now-ms 0))
         max-src (long (:max-tracked-sources policy 4096))
         max-legs (max 1 (long (:max-concurrent-relay-legs policy 128)))
         legs (long (or relay-legs-active 0))
         active-bans (count (filter (fn [[_ v]]
                                      (let [b (long (or (:ban-until-ms v) 0))]
                                        (and (pos? b) (or (zero? now) (> b now)))))
                                    sources))
         shed-pct (long (:unanchored-shed-utilization-pct policy 80))
         leg-pct (int (Math/floor (/ (* 100.0 (double legs)) (double max-legs))))
         src-pct (int (Math/floor (/ (* 100.0 (double (count sources))) (double (max 1 max-src)))))
         pressure (cond
                    (or (>= leg-pct shed-pct) (>= src-pct 95)) :shedding
                    (or (>= leg-pct 50) (>= src-pct 80) (pos? active-bans)) :elevated
                    :else :nominal)
         rank {:nominal 0 :elevated 1 :shedding 2}
         stored-pressure (or (:pressure-state defense-state) :nominal)
         eff-pressure (if (> (get rank stored-pressure 0) (get rank pressure 0))
                        stored-pressure
                        pressure)
         c (or (:counters defense-state) {})]
     {:enabled (boolean (:enabled? policy true))
      :policy-generation (long (or (:policy-generation defense-state) 0))
      :tracked-sources (count sources)
      :max-tracked-sources max-src
      :source-table-utilization-pct src-pct
      :active-bans active-bans
      :relay-legs-active legs
      :relay-legs-max max-legs
      :pressure-state eff-pressure
      :phase2 {:cookie_required (boolean (or (:pre-auth-cookie-force? policy)
                                             (not= :nominal eff-pressure)))
               :enforce (boolean (or (:pre-auth-cookie-enforce? policy)
                                     (:pre-auth-cookie-force? policy)))
               :backoff_ms (long (or (:pressure-backoff-ms defense-state) 0))
               :pre_auth_challenged (long (:pre-auth-challenged c 0))
               :pre_auth_verified (long (:pre-auth-verified c 0))
               :pre_auth_rejected (long (:pre-auth-rejected c 0))
               :pressure_transitions (long (:pressure-transitions c 0))}
      :dtls-connect-bucket-capacity (long (:dtls-connect-bucket-capacity policy 8))
      :dtls-connect-refill-per-sec (double (:dtls-connect-refill-per-sec policy 0.25))
      :dtls-auth-credit-cap-per-window (max 1 (long (:dtls-auth-credit-cap-per-window policy 4)))
      :dtls-auth-verified (long (:dtls-auth-verified c 0))
      :dtls-auth-credit-capped (long (:dtls-auth-credit-capped c 0))
      :dtls-unauth-idle-reap-strikes (long (:dtls-unauth-idle-reap-strikes c 0))
      :dtls-source-table-full (long (get-in defense-state [:diagnostics :dtls-source-table-full] 0))
      :defense-source-table-full (long (get-in defense-state [:diagnostics :defense-source-table-full] 0))
      :counters (defense-digest-counters defense-state)})))

;; =============================================================================
;; 3. BIP-030 Shell Wiring Pure Helpers (F1 Transport-IP & F3 DTLS/UDP Ingress)
;; =============================================================================

(defn extract-transport-ip
  "Normalizes a shell transport endpoint (`{:ip ...}`, `{:host ...}`, `\"ip:port\"`,
   `\"[ipv6]:port\"`, `\"::ffff:ipv4\"`, or plain IP string) into a canonical IP string.
   Returns `\"unknown-transport\"` when nil or blank."
  [addr]
  (let [raw (cond
              (nil? addr) nil
              (string? addr) addr
              (map? addr) (or (:ip addr) (:host addr) (:address addr) (:remote-address addr))
              :else (str addr))
        s (when (string? raw) (str/trim raw))]
    (if (str/blank? s)
      "unknown-transport"
      (let [s1 (cond
                 (and (str/starts-with? s "[") (str/includes? s "]"))
                 (subs s 1 (str/index-of s "]"))

                 ;; IPv4 host:port (single colon)
                 (and (str/includes? s ":")
                      (= (str/index-of s ":") (str/last-index-of s ":")))
                 (subs s 0 (str/index-of s ":"))

                 :else s)
            s2 (let [lc (str/lower-case s1)]
                 (if (str/starts-with? lc "::ffff:")
                   (subs lc 7)
                   lc))]
        (if (str/blank? s2) "unknown-transport" s2)))))

(defn- resolve-dtls-source-hash
  [policy {:keys [source-hash transport-ip]}]
  (if (and (string? source-hash) (not (str/blank? source-hash)))
    source-hash
    (obs/hash-source-id (extract-transport-ip transport-ip) (:hmac-salt policy))))

(defn- refill-dtls-connect-tokens
  [entry now-ms dtls-cap dtls-refill]
  (let [last-ms (long (or (:dtls-connect-last-refill-ms entry) (:last-refill-ms entry) now-ms))
        elapsed-ms (max 0 (- now-ms last-ms))
        elapsed-sec (/ (double elapsed-ms) 1000.0)
        cur-toks (double (if (some? (:dtls-connect-tokens entry))
                           (:dtls-connect-tokens entry)
                           dtls-cap))]
    (min (double dtls-cap) (+ cur-toks (* elapsed-sec (double dtls-refill))))))

(defn evaluate-dtls-ingress-connect
  "Pure BIP-030 F3 + Wave 13B (`ANON-DTLS-PROBE-INVESTIGATION-AND-DEFENSE`) DTLS/UDP/TCP
   agent connection admission gate (Rules 2, 4, 5).
   - Enforces a dedicated unanchored DTLS connect rate-limit bucket (`:dtls-connect-bucket-capacity`,
     default `8`, `:dtls-connect-refill-per-sec`, default `0.25/s` = `15/min`) decoupled from the
     `60/10s` HTTP/frame bucket while sharing unified per-source ban state.
   - Fails closed (`:dtls-source-table-full`) at `:max-tracked-sources` when all tracked entries
     are fresh within `:window-ms` (never evicts fresh active sources).
   - Stores and emits ONLY HMAC-hashed `:source-hash` (zero raw IPs).
   Returns `[new-defense-state decision effects]`."
  [defense-state {:keys [transport-ip source-hash route now-ms]}]
  (let [policy (:policy defense-state default-defense-policy)
        now (long (or now-ms 0))
        eff-route (or route "/dtls/agent-connect")
        sh (resolve-dtls-source-hash policy {:source-hash source-hash :transport-ip transport-ip})
        effective-class :zero-burn-relay-unanchored
        bucket-key [effective-class sh]
        allow-hashes (set (:allowlist-source-hashes policy))]
    (cond
      (not (true? (:enabled? policy)))
      [defense-state {:action :allow :exempt? false :traffic-class effective-class :source-hash sh} []]

      (contains? allow-hashes sh)
      [(update-in defense-state [:counters :exempt-allowed] (fnil inc 0))
       {:action :allow :exempt? true :traffic-class effective-class :source-hash sh}
       []]

      :else
      (let [tok-cap (long (:token-bucket-capacity policy 60))
            byte-cap (long (:bytes-bucket-capacity policy 524288))
            dtls-cap (max 1 (long (:dtls-connect-bucket-capacity policy 8)))
            dtls-refill (max 0.0 (double (:dtls-connect-refill-per-sec policy 0.25)))
            win-ms (max 1 (long (:window-ms policy 60000)))
            src0 (get-in defense-state [:sources bucket-key]
                         {:tokens (double tok-cap)
                          :byte-tokens (double byte-cap)
                          :dtls-connect-tokens (double dtls-cap)
                          :dtls-connect-last-refill-ms now
                          :last-refill-ms now
                          :window-start-ms now
                          :abuse-window-start-ms now
                          :dtls-unauth-window-start-ms now
                          :abuse-strikes 0
                          :dtls-unauth-strikes 0
                          :abuse-ban-until-ms 0
                          :dtls-unauth-ban-until-ms 0
                          :strikes 0
                          :ban-until-ms 0})
            lanes (normalize-source-lanes src0 now win-ms)
            ban-until (:ban-until-ms lanes)
            ban-active? (> ban-until now)
            src1 (if (:any-ban-expired? lanes)
                   (assoc src0
                          :ban-until-ms ban-until
                          :strikes (:strikes lanes)
                          :abuse-strikes (:abuse-strikes lanes)
                          :abuse-ban-until-ms (:abuse-ban-until-ms lanes)
                          :abuse-window-start-ms (:abuse-window-start-ms lanes)
                          :dtls-unauth-strikes (:dtls-unauth-strikes lanes)
                          :dtls-unauth-ban-until-ms (:dtls-unauth-ban-until-ms lanes)
                          :dtls-unauth-window-start-ms (:dtls-unauth-window-start-ms lanes)
                          :tokens (double tok-cap)
                          :byte-tokens (double byte-cap)
                          :dtls-connect-tokens (double dtls-cap)
                          :dtls-connect-last-refill-ms now
                          :last-refill-ms now
                          :window-start-ms now)
                   src0)]
        (if ban-active?
          (let [decision {:action :ban
                          :exempt? false
                          :traffic-class effective-class
                          :source-hash sh
                          :strikes (:strikes lanes)
                          :ban-until-ms ban-until
                          :reason :active-ban}
                st1 (-> defense-state
                        (update-in [:counters :banned] (fnil inc 0))
                        (bump-defense-diag :defense-ban-enforced))
                [st2 obs-eff] (maybe-emit-obs-effect st1 now policy sh :ban decision eff-route)
                diag {:effect :diagnose
                      :type :diagnose
                      :reason :dtls-ingress-connect-rejected
                      :action :ban
                      :route eff-route
                      :source-hash sh
                      :ban-until-ms ban-until}
                effs (cond-> [diag] obs-eff (conj obs-eff))]
            [st2 decision effs])
          (let [refilled-dtls (refill-dtls-connect-tokens src1 now dtls-cap dtls-refill)
                has-dtls-tok? (>= refilled-dtls 1.0)
                dtls-after (if has-dtls-tok? (- refilled-dtls 1.0) 0.0)
                violation (when-not has-dtls-tok? :dtls-connect-rate-exceeded)
                weight (if violation
                         (long (get-in policy [:strike-weights violation] 2))
                         0)
                new-dtls-strikes (+ (:dtls-unauth-strikes lanes) weight)
                cur-abuse-strikes (:abuse-strikes lanes)
                new-strikes (+ new-dtls-strikes cur-abuse-strikes)
                action (cond
                         (not violation) :allow
                         (>= new-strikes (long (:ban-threshold policy 10))) :ban
                         :else :drop)
                new-dtls-ban (if (= action :ban)
                               (+ now (long (:ban-duration-ms policy 300000)))
                               (:dtls-unauth-ban-until-ms lanes))
                cur-abuse-ban (:abuse-ban-until-ms lanes)
                new-ban-until (max new-dtls-ban cur-abuse-ban)
                src2 (assoc src1
                            :dtls-connect-tokens dtls-after
                            :dtls-connect-last-refill-ms now
                            :last-refill-ms now
                            :window-start-ms (:dtls-unauth-window-start-ms lanes)
                            :abuse-window-start-ms (:abuse-window-start-ms lanes)
                            :dtls-unauth-window-start-ms (:dtls-unauth-window-start-ms lanes)
                            :abuse-strikes cur-abuse-strikes
                            :dtls-unauth-strikes new-dtls-strikes
                            :abuse-ban-until-ms cur-abuse-ban
                            :dtls-unauth-ban-until-ms new-dtls-ban
                            :strikes new-strikes
                            :ban-until-ms new-ban-until)
                [st-put cap-diag admitted?] (put-source-fail-closed-fresh defense-state bucket-key src2 now)]
            (if-not admitted?
              [st-put
               {:action :drop
                :exempt? false
                :traffic-class effective-class
                :source-hash sh
                :reason :dtls-source-table-full}
               (if cap-diag [cap-diag] [])]
              (let [counter-kw (case action :allow :allowed :ban :banned :dropped)
                    decision {:action action
                              :exempt? false
                              :traffic-class effective-class
                              :source-hash sh
                              :strikes new-strikes
                              :violation violation
                              :ban-until-ms (when (pos? new-ban-until) new-ban-until)}
                    st1 (-> st-put
                            (update-in [:counters counter-kw] (fnil inc 0))
                            (cond-> violation
                              (update-in [:counters :strikes-by-class violation] (fnil inc 0)))
                            (cond-> (not= action :allow)
                              (bump-defense-diag :dtls-ingress-connect-rejected)))
                    [st2 obs-eff] (if (not= action :allow)
                                    (maybe-emit-obs-effect st1 now policy sh action decision eff-route)
                                    [st1 nil])
                    rej-diag (when (not= action :allow)
                               {:effect :diagnose
                                :type :diagnose
                                :reason :dtls-ingress-connect-rejected
                                :action action
                                :route eff-route
                                :source-hash sh
                                :strikes new-strikes
                                :violation violation})
                    effs (cond-> []
                           cap-diag (conj cap-diag)
                           rej-diag (conj rej-diag)
                           obs-eff (conj obs-eff))]
                [st2 decision effs]))))))))

(defn record-dtls-unauth-idle-reap
  "Pure Wave 13B (`ANON-DTLS-PROBE-INVESTIGATION-AND-DEFENSE`) strike recorder when an
   unauthenticated DTLS connection (`[:anon N]`) is reaped idle without completing auth.
   Accepts pre-hashed `:source-hash` (or `:transport-ip`, hashed immediately — zero raw IPs).
   Escalates under standard strike thresholds + window decay, fails closed at fresh source cap,
   and emits counted Rule 5 `:diagnose` effects (`:dtls-unauth-idle-reap-strike` / `:dtls-unauth-idle-reap-banned`).
   Returns `[new-defense-state decision effects]`."
  [defense-state {:keys [source-hash transport-ip now-ms route]}]
  (let [policy (:policy defense-state default-defense-policy)
        now (long (or now-ms 0))
        eff-route (or route "/dtls/agent-idle-reap")
        sh (resolve-dtls-source-hash policy {:source-hash source-hash :transport-ip transport-ip})
        effective-class :zero-burn-relay-unanchored
        bucket-key [effective-class sh]
        allow-hashes (set (:allowlist-source-hashes policy))]
    (cond
      (not (true? (:enabled? policy)))
      [defense-state {:action :allow :exempt? false :traffic-class effective-class :source-hash sh} []]

      (contains? allow-hashes sh)
      [defense-state {:action :allow :exempt? true :traffic-class effective-class :source-hash sh} []]

      :else
      (let [tok-cap (long (:token-bucket-capacity policy 60))
            byte-cap (long (:bytes-bucket-capacity policy 524288))
            dtls-cap (max 1 (long (:dtls-connect-bucket-capacity policy 8)))
            win-ms (max 1 (long (:window-ms policy 60000)))
            src0 (get-in defense-state [:sources bucket-key]
                         {:tokens (double tok-cap)
                          :byte-tokens (double byte-cap)
                          :dtls-connect-tokens (double dtls-cap)
                          :dtls-connect-last-refill-ms now
                          :last-refill-ms now
                          :window-start-ms now
                          :abuse-window-start-ms now
                          :dtls-unauth-window-start-ms now
                          :abuse-strikes 0
                          :dtls-unauth-strikes 0
                          :abuse-ban-until-ms 0
                          :dtls-unauth-ban-until-ms 0
                          :strikes 0
                          :ban-until-ms 0})
            lanes (normalize-source-lanes src0 now win-ms)
            weight (max 1 (long (get-in policy [:strike-weights :dtls-unauth-idle-reap] 2)))
            new-dtls-strikes (+ (:dtls-unauth-strikes lanes) weight)
            cur-abuse-strikes (:abuse-strikes lanes)
            new-strikes (+ new-dtls-strikes cur-abuse-strikes)
            action (cond
                     (>= new-strikes (long (:ban-threshold policy 10))) :ban
                     (>= new-strikes (long (:drop-threshold policy 6))) :drop
                     (>= new-strikes (long (:throttle-threshold policy 3))) :throttle
                     :else :allow)
            new-dtls-ban (if (= action :ban)
                           (max (:dtls-unauth-ban-until-ms lanes) (+ now (long (:ban-duration-ms policy 300000))))
                           (:dtls-unauth-ban-until-ms lanes))
            cur-abuse-ban (:abuse-ban-until-ms lanes)
            new-ban-until (max new-dtls-ban cur-abuse-ban)
            src2 (assoc src0
                        :last-refill-ms now
                        :window-start-ms (:dtls-unauth-window-start-ms lanes)
                        :abuse-window-start-ms (:abuse-window-start-ms lanes)
                        :dtls-unauth-window-start-ms (:dtls-unauth-window-start-ms lanes)
                        :abuse-strikes cur-abuse-strikes
                        :dtls-unauth-strikes new-dtls-strikes
                        :abuse-ban-until-ms cur-abuse-ban
                        :dtls-unauth-ban-until-ms new-dtls-ban
                        :strikes new-strikes
                        :ban-until-ms new-ban-until)
            [st-put cap-diag admitted?] (put-source-fail-closed-fresh defense-state bucket-key src2 now)]
        (if-not admitted?
          [st-put
           {:action :drop :exempt? false :traffic-class effective-class :source-hash sh :reason :dtls-source-table-full}
           (if cap-diag [cap-diag] [])]
          (let [decision {:action action
                          :exempt? false
                          :traffic-class effective-class
                          :source-hash sh
                          :strikes new-strikes
                          :violation :dtls-unauth-idle-reap
                          :ban-until-ms (when (pos? new-ban-until) new-ban-until)}
                st1 (-> st-put
                        (update-in [:counters :dtls-unauth-idle-reap-strikes] (fnil inc 0))
                        (update-in [:counters :strikes-by-class :dtls-unauth-idle-reap] (fnil inc 0))
                        (bump-defense-diag :dtls-unauth-idle-reap-strike)
                        (cond-> (= action :ban)
                          (-> (update-in [:counters :banned] (fnil inc 0))
                              (bump-defense-diag :dtls-unauth-idle-reap-banned))))
                [st2 obs-eff] (if (not= action :allow)
                                (maybe-emit-obs-effect st1 now policy sh action decision eff-route)
                                [st1 nil])
                strike-diag {:effect :diagnose
                             :type :diagnose
                             :reason (if (= action :ban) :dtls-unauth-idle-reap-banned :dtls-unauth-idle-reap-strike)
                             :action action
                             :route eff-route
                             :source-hash sh
                             :strikes new-strikes}
                effs (cond-> []
                       cap-diag (conj cap-diag)
                       true (conj strike-diag)
                       obs-eff (conj obs-eff))]
            [st2 decision effs]))))))

(defn record-dtls-auth-verified-with-effects
  "Pure Wave 14B scoped shared-NAT auth credit reducer (`Lumen 519 L1` + `Prism 183 L1`).
   When an established DTLS connection from `:source-hash` completes verified signed sender rebind:
   - Enforces `:dtls-auth-credit-cap-per-window` (default `4` per `:window-ms`), failing closed with
     counted Rule 5 `:dtls-auth-credit-capped` diagnostic when exceeded.
   - Clears ONLY `:dtls-unauth-strikes` / `:dtls-unauth-ban-until-ms` and credits connect tokens
     (when not actively abuse-banned), while STRICTLY preserving `:abuse-strikes` and `:abuse-ban-until-ms`
     so a co-tenant attacker behind a shared NAT can never wipe signed/frame-abuse strikes or bans.
   Returns `[new-defense-state decision effects]`."
  [defense-state {:keys [source-hash transport-ip now-ms]}]
  (let [policy (:policy defense-state default-defense-policy)
        now (long (or now-ms 0))
        win-ms (max 1 (long (:window-ms policy 60000)))
        sh (resolve-dtls-source-hash policy {:source-hash source-hash :transport-ip transport-ip})
        bucket-key [:zero-burn-relay-unanchored sh]
        dtls-cap (max 1 (long (:dtls-connect-bucket-capacity policy 8)))
        min-credit (min 2.0 (double dtls-cap))
        credit-cap (max 1 (long (:dtls-auth-credit-cap-per-window policy 4)))]
    (if-let [src (get-in defense-state [:sources bucket-key])]
      (let [c-win-start (long (or (:auth-credit-window-start-ms src) 0))
            c-win-expired? (or (zero? c-win-start) (>= (- now c-win-start) win-ms))
            credits-used (if c-win-expired? 0 (long (or (:auth-credits-in-window src) 0)))
            eff-c-win-start (if c-win-expired? now c-win-start)]
        (if (>= credits-used credit-cap)
          (let [st' (-> defense-state
                        (update-in [:counters :dtls-auth-credit-capped] (fnil inc 0))
                        (bump-defense-diag :dtls-auth-credit-capped))
                diag {:effect :diagnose
                      :type :diagnose
                      :reason :dtls-auth-credit-capped
                      :source-hash sh
                      :cap credit-cap
                      :window-ms win-ms}]
            [st' {:credited? false
                  :reason :dtls-auth-credit-capped
                  :source-hash sh}
             [diag]])
          (let [lanes (normalize-source-lanes src now win-ms)
                abuse-strikes (:abuse-strikes lanes)
                abuse-ban (:abuse-ban-until-ms lanes)
                abuse-banned? (> abuse-ban now)
                next-dtls-tokens (if abuse-banned?
                                   (double (or (:dtls-connect-tokens src) 0.0))
                                   (max min-credit (double (or (:dtls-connect-tokens src) min-credit))))
                src' (assoc src
                            :dtls-unauth-strikes 0
                            :dtls-unauth-ban-until-ms 0
                            :dtls-unauth-window-start-ms now
                            :abuse-strikes abuse-strikes
                            :abuse-ban-until-ms abuse-ban
                            :abuse-window-start-ms (:abuse-window-start-ms lanes)
                            :strikes abuse-strikes
                            :ban-until-ms abuse-ban
                            :dtls-connect-tokens next-dtls-tokens
                            :dtls-connect-last-refill-ms now
                            :last-refill-ms now
                            :window-start-ms (:abuse-window-start-ms lanes)
                            :auth-credit-window-start-ms eff-c-win-start
                            :auth-credits-in-window (inc credits-used))
                st' (-> defense-state
                        (update-in [:counters :dtls-auth-verified] (fnil inc 0))
                        (assoc-in [:sources bucket-key] src'))]
            [st' {:credited? true
                  :source-hash sh
                  :abuse-strikes-preserved abuse-strikes
                  :abuse-ban-active? abuse-banned?}
             []])))
      [(update-in defense-state [:counters :dtls-auth-verified] (fnil inc 0))
       {:credited? false :reason :source-not-tracked :source-hash sh}
       []])))

(defn record-dtls-auth-verified
  "Backwards-compatible state-only wrapper over `record-dtls-auth-verified-with-effects`."
  [defense-state opts]
  (first (record-dtls-auth-verified-with-effects defense-state opts)))

(defn evaluate-dtls-ingress-frame
  "Pure BIP-030 F3 pre-decode/pre-crypto DTLS/UDP/TCP agent frame admission gate (Rules 2, 4, 5).
   1. Enforces raw frame-size cap (`raw-bytes-len > max-frame-bytes`) BEFORE Fressian decode & Ed25519 verify.
   2. Enforces outer transport-IP rate/ban check (`:zero-burn-relay-authenticated` vs `:zero-burn-relay-unanchored`).
   3. Wave 18A (`BUG-DTLS-DROP-ZOMBIE-DEADLOCK-AND-BROWSER-RPC-STALL`): when `:first-frame-auth-probe?` is true
      on an unauthenticated connection, admits a clean, non-banned, within-cap, zero-abuse-drop first frame so
      legitimate peers behind shared NAT can verify their signature and recover instead of deadlocking in `[drop, ban)`.
   Returns `[new-defense-state decision effects]`."
  [defense-state {:keys [transport-ip raw-bytes-len authenticated? first-frame-auth-probe? route now-ms]}]
  (let [policy (:policy defense-state default-defense-policy)
        ip (extract-transport-ip transport-ip)
        now (long (or now-ms 0))
        auth? (boolean authenticated?)
        effective-class (if auth? :zero-burn-relay-authenticated :zero-burn-relay-unanchored)
        raw-len (max 0 (long (or raw-bytes-len 0)))
        max-frame (max-frame-bytes-for-class policy effective-class)
        eff-route (or route "/dtls/agent-frame")]
    (if (> raw-len max-frame)
      (let [[st1 dec1 effs1] (evaluate-request defense-state
                                               {:source-id ip
                                                :traffic-class effective-class
                                                :authenticated? auth?
                                                :violation :oversize-frame
                                                :byte-len raw-len
                                                :route eff-route
                                                :now-ms now})
            forced-act (if (= :ban (:action dec1)) :ban :drop)
            diag {:effect :diagnose
                  :type :diagnose
                  :reason :dtls-oversize-frame
                  :traffic-class effective-class
                  :raw-bytes-len raw-len
                  :max-frame-bytes max-frame
                  :route eff-route
                  :source-hash (:source-hash dec1)}]
        [st1 (assoc dec1 :action forced-act :violation :oversize-frame :reason :dtls-oversize-frame)
         (conj (vec effs1) diag)])
      (let [[st1 dec1 effs1] (evaluate-request defense-state
                                               {:source-id ip
                                                :traffic-class effective-class
                                                :authenticated? auth?
                                                :ignore-dtls-unauth-drop-on-clean-probe? (and (not auth?)
                                                                                              (true? first-frame-auth-probe?))
                                                :byte-len raw-len
                                                :route eff-route
                                                :now-ms now})
            effs' (if (and (not= :allow (:action dec1))
                           (not (some #(= :diagnose (:effect %)) effs1)))
                    (conj (vec effs1)
                          {:effect :diagnose
                           :type :diagnose
                           :reason :dtls-ingress-frame-rejected
                           :action (:action dec1)
                           :traffic-class effective-class
                           :route eff-route
                           :source-hash (:source-hash dec1)})
                    (vec effs1))]
        [st1 dec1 effs']))))

(defn dtls-frame-decision->shell-action
  "Pure Wave 18A (`BUG-DTLS-DROP-ZOMBIE-DEADLOCK-AND-BROWSER-RPC-STALL`, Rules 2 & 5)
   shell action resolver for DTLS frame defense decisions.
   - `:ban` always closes the agent connection (`:close? true`).
   - Unauthenticated `:drop` ALSO closes immediately (`:close? true`) with a counted Rule 5
     `:diagnose` effect (`:dtls-unauth-drop-closed` or `:dtls-unauth-invalid-drop-closed`)
     so dropped unauthenticated connections NEVER linger as silent zombies causing
     `wire-rpc-timeout` stalls and `reap-idle-anon-agent-conns!` strike spirals.
   - Authenticated transient `:drop` and `:allow`/`:throttle` keep the connection open."
  [decision {:keys [authenticated? invalid-frame?]}]
  (let [act (:action decision)
        auth? (boolean authenticated?)
        sh (:source-hash decision)]
    (cond
      (= act :ban)
      {:close? true :effects []}

      (and (= act :drop) (not auth?))
      {:close? true
       :effects [{:effect :diagnose
                  :type :diagnose
                  :reason (if invalid-frame?
                            :dtls-unauth-invalid-drop-closed
                            :dtls-unauth-drop-closed)
                  :action act
                  :source-hash sh}]}

      :else
      {:close? false :effects []})))

(defn record-dtls-invalid-frame
  "Pure BIP-030 F3 strike recorder for malformed/unauthenticated DTLS/UDP/TCP agent frames.
   Always returns a counted `:diagnose` effect (Rule 5: Zero Silent Failures)."
  [defense-state {:keys [transport-ip authenticated? route now-ms]}]
  (let [ip (extract-transport-ip transport-ip)
        now (long (or now-ms 0))
        auth? (boolean authenticated?)
        effective-class (if auth? :zero-burn-relay-authenticated :zero-burn-relay-unanchored)
        eff-route (or route "/dtls/agent-frame")
        [st1 dec1 effs1] (evaluate-request defense-state
                                           {:source-id ip
                                            :traffic-class effective-class
                                            :authenticated? auth?
                                            :violation :malformed
                                            :route eff-route
                                            :now-ms now})
        forced-act (if (= :ban (:action dec1)) :ban :drop)
        diag {:effect :diagnose
              :type :diagnose
              :reason :dtls-malformed-frame
              :action forced-act
              :traffic-class effective-class
              :route eff-route
              :source-hash (:source-hash dec1)}]
    [st1 (assoc dec1 :action forced-act :violation :malformed)
     (conj (vec effs1) diag)]))

;; =============================================================================
;; 4. BIP-030 Phase 2: Stateless Pre-Auth Cookie & Adaptive Backpressure
;; =============================================================================

(def default-pre-auth-cookie-window-ms
  "Default stateless pre-auth cookie rotation window (30s)."
  30000)

(def default-pressure-hold-ms
  "Default hysteresis hold duration before stepping down adaptive pressure (10s)."
  10000)

(def default-elevated-lag-threshold-ms
  "Default event-loop lag threshold (ms) for `:elevated` adaptive pressure."
  150.0)

(def default-shedding-lag-threshold-ms
  "Default event-loop lag threshold (ms) for `:shedding` adaptive pressure."
  500.0)

(defn effective-sustained-lag-ms
  "Pure Sans-IO 2-tick lag hysteresis filter (Wave 9B + Wave 15B):
   - Accepts `prev-state` as either a pressure tier keyword (`:nominal`, `:elevated`, `:shedding`)
     or legacy boolean `already-elevated?` (`true` -> `:elevated`, `false` -> `:nominal`).
   - Severe spikes (`>= shedding-threshold-ms`, default 500 ms):
     - If already `:shedding` OR the immediately preceding sample in `prev-samples` is also
       `>= shedding-threshold-ms` (2 consecutive ticks), passes `lag-ms` through unchanged so
       sustained lag enters/holds `:shedding` immediately with zero delay.
     - Otherwise (isolated single-tick `>= 500 ms` spike from `:nominal` or `:elevated`), caps
       to `elevated-threshold-ms` (150 ms) so isolated CPU/GC ticks never flap `:nominal <-> :shedding`.
   - Moderate spikes (`elevated <= lag-ms < shedding`):
     - When already `:elevated` or `:shedding`, passes `lag-ms` through unchanged to prevent
       premature cooldown.
     - When `:nominal`, requires `prev >= elevated-threshold-ms` before escalating, else `0.0`."
  ([prev-samples lag-ms]
   (effective-sustained-lag-ms prev-samples lag-ms :nominal))
  ([prev-samples lag-ms prev-state]
   (effective-sustained-lag-ms prev-samples lag-ms prev-state
                               default-elevated-lag-threshold-ms
                               default-shedding-lag-threshold-ms))
  ([prev-samples lag-ms prev-state elevated-threshold-ms shedding-threshold-ms]
   (let [cur (max 0.0 (double (or lag-ms 0.0)))
         elev (double (or elevated-threshold-ms default-elevated-lag-threshold-ms))
         shed (double (or shedding-threshold-ms default-shedding-lag-threshold-ms))
         tier (cond
                (keyword? prev-state) prev-state
                (true? prev-state) :elevated
                :else :nominal)
         prev (double (or (last prev-samples) 0.0))]
     (cond
       (>= cur shed)
       (if (or (= tier :shedding) (>= prev shed))
         cur
         elev)

       (not= tier :nominal)
       cur

       (< cur elev)
       cur

       :else
       (if (>= prev elev) cur 0.0)))))

(def default-banned-log-sample-window-ms
  "Default per-source-hash stderr log sampling window for repeat ban diagnostics (10s, Wave 15B)."
  10000)

(def default-banned-log-sampler-max-entries
  "Hard cap on tracked source-hash entries in the banned-source log sampler (Wave 15B)."
  1024)

(def ^:private sampled-banned-log-reasons
  #{:defense-ban-enforced :defense-ban})

(def ^:private sampled-shadow-log-reasons
  #{:dtls-pre-auth-cookie-shadow-challenged})

(defn sanitize-fd-utilization-pct
  "Pure fail-closed sanitizer for FD utilization percentage (Wave 16B, Axiom 2972 / Prism 194 L1).
   - `nil` (omitted optional metric) -> `0.0`.
   - Any non-numeric value, `NaN`, `+/-Infinity`, or negative number -> `100.0` (fail closed!).
   - Finite values in `[0.0, 100.0]` -> `(double v)`; finite values `> 100.0` -> `100.0`."
  [v]
  (cond
    (nil? v) 0.0
    (not (number? v)) 100.0
    :else
    (let [d (double v)
          finite? #?(:clj (Double/isFinite d)
                     :cljs (js/Number.isFinite d))]
      (cond
        (not finite?) 100.0
        (< d 0.0) 100.0
        (> d 100.0) 100.0
        :else d))))

(defn- banned-log-sample-key
  "Returns a bounded sample key `[reason source-hash]` iff `diag` is a repeat banned-source
   or high-frequency shadow pre-auth cookie diagnostic eligible for stderr log sampling,
   or `nil` for all other diagnostics."
  [diag]
  (when (map? diag)
    (let [reason (:reason diag)
          sh (:source-hash diag)
          has-sh? (and (string? sh) (not (str/blank? sh)))]
      (cond
        (and has-sh?
             (or (contains? sampled-banned-log-reasons reason)
                 (and (= :dtls-ingress-connect-rejected reason)
                      (= :ban (:action diag)))))
        [reason sh]

        (contains? sampled-shadow-log-reasons reason)
        [reason (if has-sh? sh (name (or (:pressure-state diag) :global)))]

        :else nil))))

(defn sample-banned-source-log
  "Pure Sans-IO stderr log sampler for repeat banned-source rejections (Wave 15B, Rules 2 & 5).
   - Never suppresses non-ban diagnostics (`:emit? true`).
   - Emits the 1st ban log per `[reason source-hash]` immediately, suppresses repeats within
     `:sample-window-ms` (default 10s), and attaches exact `:suppressed_logs` on the next emitted
     sample. Rule 5 defense counters remain 100% exact because sampling occurs strictly on stderr emit.
   - Bounded to `<= :max-entries` (default 1024) with oldest-emit eviction; stores ONLY hashed
     `:source-hash` (zero raw IPs).
   Returns `[new-sampler-state {:emit? bool :diag-out map :suppressed-count long}]`."
  ([sampler-state diag]
   (sample-banned-source-log sampler-state diag nil))
  ([sampler-state diag {:keys [sample-window-ms max-entries]}]
   (let [st (if (map? sampler-state) sampler-state {})
         skey (banned-log-sample-key diag)]
     (if-not skey
       [st {:emit? true :diag-out diag :suppressed-count 0}]
       (let [win-ms (max 1 (long (or sample-window-ms default-banned-log-sample-window-ms)))
             cap (max 1 (long (or max-entries default-banned-log-sampler-max-entries)))
             now (long (or (:now-ms diag) (:ts diag) 0))
             entries (or (:entries st) {})
             prev (get entries skey)
             last-emit (when prev (long (or (:last-emit-ms prev) 0)))
             prior-suppressed (if prev (long (or (:suppressed prev) 0)) 0)]
         (if (and prev (< (- now last-emit) win-ms))
           (let [st' (-> st
                         (assoc-in [:entries skey] {:last-emit-ms last-emit
                                                    :suppressed (inc prior-suppressed)})
                         (update :total-suppressed (fnil inc 0)))]
             [st' {:emit? false
                   :diag-out nil
                   :suppressed-count (inc prior-suppressed)}])
           (let [pruned-entries
                 (if (or (contains? entries skey) (< (count entries) cap))
                   entries
                   (let [oldest-k (first (min-entry-by
                                          (fn [[k v]] [(long (or (:last-emit-ms v) 0)) (pr-str k)])
                                          entries))]
                     (dissoc entries oldest-k)))
                 diag-out (cond-> (dissoc diag :now-ms)
                            (pos? prior-suppressed) (assoc :suppressed_logs prior-suppressed))
                 st' (assoc st :entries (assoc pruned-entries skey {:last-emit-ms now :suppressed 0}))]
             [st' {:emit? true
                   :diag-out diag-out
                   :suppressed-count prior-suppressed}])))))))

(def ^:private pressure-tier-rank
  {:nominal 0
   :elevated 1
   :shedding 2})

(def ^:private pressure-tier-backoff-ms
  {:nominal 0
   :elevated 250
   :shedding 1000})

(defn- constant-time-str=
  "Constant-time equality check over ASCII hex strings (JVM + CLJS safe)."
  [a b]
  (if (and (string? a) (string? b) (= (count a) (count b)))
    (zero? (reduce (fn [acc i]
                     (let [ca #?(:clj (int (.charAt ^String a i))
                                 :cljs (.charCodeAt a i))
                           cb #?(:clj (int (.charAt ^String b i))
                                 :cljs (.charCodeAt b i))]
                       (bit-or acc (bit-xor ca cb))))
                   0
                   (range (count a))))
    false))

(defn- compute-cookie-for-bucket
  [secret ip bucket]
  (let [hex (fressian/bytes->hex
             (crypto/sha256
              (fressian/encode-canonical
               ["bip030-pre-auth-cookie-v1" (str secret) (long bucket) (extract-transport-ip ip)])))]
    (subs hex 0 32)))

(defn compute-pre-auth-cookie
  "Computes a deterministic stateless 32-hex (128-bit) DTLS/UDP pre-auth cookie
   bound to `(secret, transport-ip, time-bucket)` with zero per-source state allocation."
  ([secret transport-ip now-ms]
   (compute-pre-auth-cookie secret transport-ip now-ms default-pre-auth-cookie-window-ms))
  ([secret transport-ip now-ms window-ms]
   (let [win (max 1000 (long (or window-ms default-pre-auth-cookie-window-ms)))
         bucket (quot (max 0 (long (or now-ms 0))) win)]
     (compute-cookie-for-bucket secret transport-ip bucket))))

(defn verify-pre-auth-cookie
  "Verifies a stateless 32-hex DTLS/UDP pre-auth cookie against the current time bucket
   and previous time bucket (graceful boundary rotation). Fails closed on nil/malformed/wrong-IP."
  ([secret transport-ip cookie now-ms]
   (verify-pre-auth-cookie secret transport-ip cookie now-ms default-pre-auth-cookie-window-ms))
  ([secret transport-ip cookie now-ms window-ms]
   (let [c (when (string? cookie) (str/lower-case (str/trim cookie)))]
     (if (and c (= 32 (count c)))
       (let [win (max 1000 (long (or window-ms default-pre-auth-cookie-window-ms)))
             bucket (quot (max 0 (long (or now-ms 0))) win)
             cur-c (compute-cookie-for-bucket secret transport-ip bucket)
             prev-c (when (pos? bucket)
                      (compute-cookie-for-bucket secret transport-ip (dec bucket)))]
         (boolean (or (constant-time-str= c cur-c)
                      (and prev-c (constant-time-str= c prev-c)))))
       false))))

(defn compute-adaptive-pressure
  "Pure adaptive backpressure tier evaluator from relay utilization, event-loop lag,
   FD utilization, and source-table saturation signals (Wave 14B `Prism 183 L2`)."
  [policy {:keys [relay-legs-active event-loop-lag-ms fd-utilization-pct source-table-utilization-pct]}]
  (let [max-legs (max 1 (long (:max-concurrent-relay-legs policy 128)))
        legs (max 0 (long (or relay-legs-active 0)))
        leg-pct (* 100.0 (/ (double legs) (double max-legs)))
        shed-pct (double (:unanchored-shed-utilization-pct policy 80))
        lag-ms (double (or event-loop-lag-ms 0.0))
        fd-pct (sanitize-fd-utilization-pct fd-utilization-pct)
        src-pct (double (or source-table-utilization-pct 0.0))
        tier (cond
               (or (>= leg-pct (max shed-pct 95.0))
                   (>= lag-ms 500.0)
                   (>= fd-pct 90.0)
                   (>= src-pct 95.0))
               :shedding

               (or (>= leg-pct (min shed-pct 75.0))
                   (>= lag-ms 150.0)
                   (>= fd-pct 75.0)
                   (>= src-pct 80.0))
               :elevated

               :else
               :nominal)]
    {:pressure-state tier
     :backoff-ms (get pressure-tier-backoff-ms tier 0)
     :cookie-required? (not= :nominal tier)
     :shed-unanchored? (= :shedding tier)
     :leg-utilization-pct leg-pct
     :source-table-utilization-pct src-pct}))

(defn update-adaptive-pressure
  "Single-authority adaptive backpressure reducer with hysteresis cooldown (Rules 2, 4, 5).
   Escalates immediately on load spikes; holds elevated/shedding tier for `:pressure-hold-ms`
   before stepping down. Emits a counted `:defense-pressure-transition` `:diagnose` on tier changes.
   Returns `[new-defense-state pressure-map effects]`."
  [defense-state {:keys [now-ms] :as signals}]
  (let [policy (:policy defense-state default-defense-policy)
        now (long (or now-ms 0))
        hold-ms (max 0 (long (:pressure-hold-ms policy default-pressure-hold-ms)))
        prev-tier (or (:pressure-state defense-state) :nominal)
        prev-ts (long (or (:pressure-updated-ms defense-state) 0))
        max-src (max 1 (long (:max-tracked-sources policy 4096)))
        auto-src-pct (* 100.0 (/ (double (count (or (:sources defense-state) {}))) (double max-src)))
        eff-signals (if (contains? signals :source-table-utilization-pct)
                      signals
                      (assoc (or signals {}) :source-table-utilization-pct auto-src-pct))
        raw (compute-adaptive-pressure policy eff-signals)
        raw-tier (:pressure-state raw)
        prev-rank (get pressure-tier-rank prev-tier 0)
        raw-rank (get pressure-tier-rank raw-tier 0)
        within-hold? (and (pos? prev-ts) (< (- now prev-ts) hold-ms))
        next-tier (cond
                    (> raw-rank prev-rank) raw-tier
                    (< raw-rank prev-rank) (if within-hold? prev-tier raw-tier)
                    :else prev-tier)
        changed? (not= next-tier prev-tier)
        next-ts (cond
                  changed? now
                  (> raw-rank 0) now
                  :else prev-ts)
        next-backoff (get pressure-tier-backoff-ms next-tier 0)
        pressure-out (assoc raw
                            :pressure-state next-tier
                            :backoff-ms next-backoff
                            :cookie-required? (or (boolean (:pre-auth-cookie-force? policy))
                                                  (not= :nominal next-tier))
                            :shed-unanchored? (= :shedding next-tier))
        st' (cond-> (assoc defense-state
                           :pressure-state next-tier
                           :pressure-updated-ms next-ts
                           :pressure-backoff-ms next-backoff)
              changed?
              (-> (update-in [:counters :pressure-transitions] (fnil inc 0))
                  (update-in [:diagnostics :defense-pressure-transition] (fnil inc 0))))
        effects (if changed?
                  [{:effect :diagnose
                    :type :diagnose
                    :reason :defense-pressure-transition
                    :from prev-tier
                    :to next-tier
                    :backoff-ms next-backoff
                    :now-ms now}]
                  [])]
    [st' pressure-out effects]))

(defn evaluate-dtls-pre-auth-cookie
  "Pure BIP-030 Phase 2 DTLS/UDP pre-auth cookie admission gate.
   - Under `:nominal` pressure (unless `:pre-auth-cookie-force? true`), admits immediately.
   - Under `:elevated` or `:shedding` pressure:
     - When `:pre-auth-cookie-enforce?` is false (default shadow/observe mode until wire cookie
       round-trip lands, H2), counts `:pre-auth-challenged` + emits `:dtls-pre-auth-cookie-shadow-challenged`
       and returns `:action :allow :shadow-challenge? true` so legitimate peers are never locked out.
     - When `:pre-auth-cookie-enforce?` (or `:pre-auth-cookie-force?`) is true, enforces a valid
       stateless cookie bound to `(secret, transport-ip, time-bucket)`, failing closed on missing secret
       (`:action :drop`) and returning `:action :challenge` with a fresh `:cookie` on missing/invalid cookie.
   Returns `[new-defense-state decision effects]`."
  [defense-state {:keys [transport-ip cookie now-ms]}]
  (let [policy (:policy defense-state default-defense-policy)
        tier (or (:pressure-state defense-state) :nominal)
        enforce? (boolean (or (:pre-auth-cookie-enforce? policy)
                              (:pre-auth-cookie-force? policy)))
        require-cookie? (or (boolean (:pre-auth-cookie-force? policy))
                            (not= :nominal tier))]
    (if-not require-cookie?
      [defense-state {:action :allow :cookie-required? false :enforced? enforce?} []]
      (let [ip (extract-transport-ip transport-ip)
            now (long (or now-ms 0))
            raw-secret (or (:cookie-secret policy) (:hmac-secret policy))
            secret (when (and (string? raw-secret) (not (str/blank? raw-secret))) raw-secret)
            win (long (:pre-auth-cookie-window-ms policy default-pre-auth-cookie-window-ms))]
        (if-not secret
          (if-not enforce?
            (let [st' (-> defense-state
                          (update-in [:diagnostics :missing-cookie-secret] (fnil inc 0)))]
              [st'
               {:action :allow
                :cookie-required? true
                :enforced? false
                :shadow-challenge? true
                :reason :missing-cookie-secret}
               [{:effect :diagnose
                 :type :diagnose
                 :reason :missing-cookie-secret
                 :pressure-state tier}]])
            (let [st' (-> defense-state
                          (update-in [:counters :pre-auth-rejected] (fnil inc 0))
                          (update-in [:diagnostics :missing-cookie-secret] (fnil inc 0)))]
              [st'
               {:action :drop
                :cookie-required? true
                :enforced? true
                :reason :missing-cookie-secret}
               [{:effect :diagnose
                 :type :diagnose
                 :reason :missing-cookie-secret
                 :pressure-state tier}]]))
          (if (verify-pre-auth-cookie secret ip cookie now win)
            [(update-in defense-state [:counters :pre-auth-verified] (fnil inc 0))
             {:action :allow :cookie-required? true :enforced? enforce? :cookie-verified? true}
             []]
            (let [fresh (compute-pre-auth-cookie secret ip now win)
                  supplied? (and (string? cookie) (not (str/blank? cookie)))
                  reason (cond
                           (not enforce?) :dtls-pre-auth-cookie-shadow-challenged
                           supplied? :dtls-pre-auth-cookie-rejected
                           :else :dtls-pre-auth-cookie-challenged)
                  counter-k (if (and enforce? supplied?) :pre-auth-rejected :pre-auth-challenged)
                  st' (-> defense-state
                          (update-in [:counters counter-k] (fnil inc 0))
                          (update-in [:diagnostics reason] (fnil inc 0)))]
              [st'
               (cond-> {:action (if enforce? :challenge :allow)
                        :cookie fresh
                        :cookie-required? true
                        :enforced? enforce?
                        :reason reason
                        :backoff-ms (long (or (:pressure-backoff-ms defense-state) 250))}
                 (not enforce?) (assoc :shadow-challenge? true))
               [{:effect :diagnose
                 :type :diagnose
                 :reason reason
                 :source-hash (resolve-dtls-source-hash policy {:transport-ip ip})
                 :pressure-state tier}]])))))))

;; =============================================================================
;; BIP-047 Phase 2B: Hybrid BFT QC Frame Budget Gate (Plumbs Defense & SCTP Caps)
;; =============================================================================

(defn check-hybrid-bft-frame-budget
  "Evaluates a hybrid Ed25519 + ML-DSA-65 BFT vote/QC frame budget against the active
   `defense/core.cljc` policy ceilings (`:max-frame-bytes-unanchored` / `:max-frame-bytes-authenticated`)
   and real `clj-datachannel` SCTP `max-message-size` (`pqc/default-sctp-max-message-size` 262,144 B).
   Fails closed with counted `:diagnose` (`:pqc-frame-exceeds-budget`)."
  [policy {:keys [quorum-sigs payload-bytes include-pubkeys? transport-class max-message-size]
           :or {quorum-sigs 1
                payload-bytes 0
                include-pubkeys? false
                transport-class :authenticated}}]
  (let [eff-policy (merge default-defense-policy policy)
        budget (pqc/phase2-mtu-budget {:quorum-sigs quorum-sigs
                                       :payload-bytes payload-bytes
                                       :include-pubkeys? include-pubkeys?})]
    (pqc/check-phase2-frame-budget
     budget
     {:max-frame-bytes-unanchored (:max-frame-bytes-unanchored eff-policy 16384)
      :max-frame-bytes-authenticated (:max-frame-bytes-authenticated eff-policy 65536)
      :max-message-size (or max-message-size pqc/default-sctp-max-message-size)
      :transport-class transport-class})))
