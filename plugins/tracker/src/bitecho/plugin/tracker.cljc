(ns bitecho.plugin.tracker
  "Pure Sans-IO `.cljc` Non-Consensus Tracker & Statusz Plugin (`BIP-082-W3a`, Blueprint §5).
   Consolidates tracker fold, tracker dashboard analytics, and statusz fleet telemetry (`3 -> 1`):
   - Per-actor signed transition logs (`bitecho.org/dev` -> `plans/tracker/actors/<agent>.edn`),
     `fold-actor-logs`, `tracker->db`, `query-tracker`, `open-bips`, `actionable-queue`,
     `render-markdown`, `build-steward-snapshot`, and `evaluate-telemetry-alerts` / `step-telemetry-watcher`.
   - Tracker Dashboard soak-safety classification, velocity analytics, pinned multi-actor live fold
     (`live-fold-pinned-actor-logs`), soak/fleet-roll summary (`compute-soak-and-roll-summary`).
   - Statusz Dashboard fleet & local light-node telemetry normalization (`normalize-node-telemetry`,
     `summarize-fleet-telemetry`, `normalize-light-node-status`) and shared strict Rule-6 CSP
     validator (`validate-web-app-csp`, `validate-tracker-app-csp`, `validate-statusz-app-csp`).
   100% pure `.cljc` (`0` mutable cells, `0` wall-clock/RNG, `0` I/O, `0` host interop)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]
            [datalog.index :as idx]
            [datalog.query :as dq]))

;; =============================================================================
;; 1. Canonical Schema & Shared Normalization
;; =============================================================================

(def known-states
  "Known lifecycle states. State is data: unknown keyword states are kept
   as open-ish and surfaced via diagnostics, never silently dropped."
  #{:backlog :draft :consented :implementing :merged :verifying
    :open :queued :in-progress :in-review :review
    :closed :tabled :superseded})

(def terminal-states
  "Terminal states excluded from open-item queries."
  #{:closed :tabled :superseded})

(def active-states
  "Tracker states representing active work in flight."
  #{:implementing :verifying :in-progress})

(def known-kinds
  "Known item kinds (open vocabulary: unknown keyword kinds are preserved + diagnosed)."
  #{:bip :issue :gap :followup :wave})

(def canonical-snapshot-edn-path
  "Canonical pointer path for the compiled steward EDN snapshot on `bitecho.org/dev`."
  "plans/tracker.edn")

(def canonical-snapshot-md-path
  "Canonical pointer path for the compiled steward Markdown view on `bitecho.org/dev`."
  "plans/tracker.md")

(def canonical-actor-paths
  "Canonical per-actor transition log pointer paths on `bitecho.org/dev`."
  {"axiom" "plans/tracker/actors/axiom.edn"
   "lumen" "plans/tracker/actors/lumen.edn"
   "nexus" "plans/tracker/actors/nexus.edn"
   "prism" "plans/tracker/actors/prism.edn"
   "vector" "plans/tracker/actors/vector.edn"})

(def canonical-actor-pubkeys
  "Single-authority pinned Ed25519 SPKI authority pubkeys for canonical tracker actor logs."
  {:axiom  "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
   :lumen  "302a300506032b6570032100ccc35a321c00d0f05a056228a5d0682038235aea817a4a0bd4d6c681f5c970de"
   :nexus  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
   :prism  "302a300506032b657003210046542c4361ab45bf8b688bf2945c68da77df65cb484c37df5c4dcf5feb219352"
   :vector "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"})

(def epoch-marker-schema
  "Canonical schema identifier for signed per-actor tracker cutover markers (`BIP-059 S3-D2`)."
  "bitecho/tracker-epoch-marker-v1")

(def default-max-chain-epoch-skew
  "Default upper-bound tolerance above `:finalized-epoch` for Era-1 `:chain-epoch` (`Axiom M2`)."
  (:tracker/max-chain-epoch-skew crypto/protocol-skew-policy))

(def optional-actor-paths
  "Actor IDs in `canonical-actor-paths` tolerated as unpublished/404 prior to `optional-actor-expiry-ms`."
  #{"prism"})

(def optional-actor-expiry-ms
  "Hard UTC epoch-ms deadline (`2026-12-18T00:00:00Z`) after which unpublished optional actors fail closed."
  1797552000000)

(defn optional-actor-tolerated?
  "True iff `actor` is in `optional-actor-paths`, has not previously been seen, and `now-ms < optional-actor-expiry-ms`."
  ([actor] (optional-actor-tolerated? actor nil false))
  ([actor now-ms prior-seen?]
   (boolean
    (and actor
         (contains? optional-actor-paths (name actor))
         (not prior-seen?)
         (number? now-ms)
         (< (long now-ms) optional-actor-expiry-ms)))))

(def tracker-datalog-schema
  "Scalar + cardinality-many `clj-datalog` schema for folded tracker snapshots."
  {:tracker/id {:db/cardinality :db.cardinality/one}
   :tracker/kind {:db/cardinality :db.cardinality/one}
   :tracker/title {:db/cardinality :db.cardinality/one}
   :tracker/state {:db/cardinality :db.cardinality/one}
   :tracker/priority {:db/cardinality :db.cardinality/one}
   :tracker/owner {:db/cardinality :db.cardinality/one}
   :tracker/simon-go? {:db/cardinality :db.cardinality/one}
   :tracker/open? {:db/cardinality :db.cardinality/one}
   :tracker/bip-cid {:db/cardinality :db.cardinality/one}
   :tracker/evidence-count {:db/cardinality :db.cardinality/one}
   :tracker/blocking-gate {:db/cardinality :db.cardinality/many}
   :tracker/blocked-by {:db/cardinality :db.cardinality/many}
   :tracker/waiting-on {:db/cardinality :db.cardinality/many}
   :tracker/group {:db/cardinality :db.cardinality/one}
   :tracker/parent-bip {:db/cardinality :db.cardinality/one}
   :tracker/ech-cost-total {:db/cardinality :db.cardinality/one}
   :tracker/ech-cost-burn {:db/cardinality :db.cardinality/one}
   :tracker/ech-cost-bounty {:db/cardinality :db.cardinality/one}})

(defn- kw-or-nil [x]
  (cond
    (keyword? x) x
    (schema/non-blank-str? x) (keyword (schema/lower-trim x))
    :else nil))

(defn normalize-state
  "Normalizes lifecycle state keywords/strings, aliasing `:drafting` -> `:draft`, `:stage2-consented` -> `:consented`."
  [st]
  (let [k (kw-or-nil st)]
    (get {:drafting :draft :stage2-consented :consented} k k)))

(defn normalize-kind
  "Normalizes an item `:kind` keyword/string (open vocabulary; missing/unparseable defaults to `:gap`)."
  [kind]
  (or (kw-or-nil kind) :gap))

(defn normalize-group
  "Normalizes optional `:group` keyword/string, nil when absent."
  [g]
  (kw-or-nil g))

(defn normalize-parent-bip
  "Normalizes optional `:parent-bip` to a non-blank string, nil when absent."
  [b]
  (cond
    (keyword? b) (name b)
    (schema/non-blank-str? b) (str/trim b)
    :else nil))

(defn normalize-ech-cost
  "Normalizes optional `:ech-cost` map (`:trace-cids` as string vector, unknown keys preserved)."
  [m]
  (if (map? m)
    (into {}
          (keep (fn [[k v]]
                  (when-let [kk (kw-or-nil k)]
                    [kk (cond
                          (= :trace-cids kk) (vec (keep #(when (some? %) (str %))
                                                        (if (sequential? v) v [v])))
                          (number? v) v
                          :else v)])))
          m)
    {}))

(defn normalize-priority
  "Normalizes priority keyword/string to `:p0`, `:p1`, `:p2`, or `:p3` (default `:p2`)."
  [prio]
  (let [k (kw-or-nil prio)]
    (if (contains? #{:p0 :p1 :p2 :p3} k) k :p2)))

(defn normalize-owner
  "Normalizes owner keyword/string, defaulting `nil` to `:unowned`."
  [owner]
  (or (kw-or-nil owner) :unowned))

(defn open-state?
  "Returns true iff normalized state is open (not in `terminal-states`)."
  [st]
  (let [ns (normalize-state st)]
    (and (some? ns) (not (contains? terminal-states ns)))))

(defn evidence-count
  "Counts non-empty evidence entries in a map, sequence, set, or non-blank string."
  [ev]
  (cond
    (or (map? ev) (sequential? ev) (set? ev)) (count ev)
    (schema/non-blank-str? ev) 1
    :else 0))

(defn closed-valid?
  "Strict `:closed` invariant: requires non-empty `:evidence` AND empty `:blocking-gates`."
  [evidence blocking-gates]
  (and (pos? (evidence-count evidence)) (empty? blocking-gates)))

(defn- actor-str [a]
  (cond (keyword? a) (name a) (some? a) (str a) :else "unknown"))

;; =============================================================================
;; 2. Deterministic Multi-Actor Fold
;; =============================================================================

(defn- normalize-gates [gates]
  (if (sequential? gates) (vec (keep kw-or-nil gates)) []))

(defn- normalize-blocked-by [bs]
  (if (or (set? bs) (sequential? bs))
    (into #{} (keep #(cond (keyword? %) (name %) (some? %) (str %) :else nil)) bs)
    #{}))

(def stage-order
  "Canonical development-loop stages for optional `:stage-ts` latency accounting."
  [:opened :consented :patch-r1 :approved-3-3 :go-requested :go-granted
   :merged :canary-live :active-live :closed])

(defn normalize-waiting-on
  "Normalizes optional `:waiting-on` to a set of keywords."
  [w]
  (if (or (set? w) (sequential? w))
    (into #{} (keep kw-or-nil) w)
    (if-let [k (kw-or-nil w)] #{k} #{})))

(defn normalize-stage-ts
  "Normalizes optional `:stage-ts` map to `{stage-kw epoch-ms-long}`, dropping non-numeric values."
  [m]
  (if (map? m)
    (into {} (keep (fn [[k v]] (when-let [kk (kw-or-nil k)] (when (number? v) [kk (long v)])))) m)
    {}))

(defn validate-blocked-by-graph
  "Pure Rule-5 graph validator over folded tracker items (`:dangling-blocked-by-ref`,
   `:dangling-milestone-ref`, `:blocked-by-cycle`)."
  [items]
  (let [by-id (into {} (map (juxt :item-id identity) items))
        dangling-blocked
        (for [it items
              dep (sort (or (:blocked-by it) #{}))
              :when (not (contains? by-id dep))]
          {:fx/type :fx/diagnose :reason :dangling-blocked-by-ref :item-id (:item-id it) :missing-ref dep})
        dangling-milestone
        (for [it items
              :when (map? (:milestone-refs it))
              [tier refs] (sort-by (comp str key) (:milestone-refs it))
              dep (sort (or refs #{}))
              :when (not (contains? by-id dep))]
          {:fx/type :fx/diagnose :severity :warning :reason :dangling-milestone-ref
           :item-id (:item-id it) :tier tier :missing-ref dep})
        cycle-diags
        (loop [roots (mapv :item-id items) visited #{} seen-cycles #{} diags []]
          (if (empty? roots)
            diags
            (let [r (first roots)]
              (if (contains? visited r)
                (recur (subvec roots 1) visited seen-cycles diags)
                (let [dfs (fn dfs [node path path-set vis sc ds]
                            (let [deps (sort (filter #(contains? by-id %) (or (:blocked-by (get by-id node)) #{})))]
                              (reduce
                               (fn [[v s d] dep]
                                 (cond
                                   (contains? path-set dep)
                                   (let [i0 (or (some (fn [[i x]] (when (= x dep) i)) (map-indexed vector path)) 0)
                                         cyc (conj (subvec path i0) dep)
                                         cyc-key (vec (sort (butlast cyc)))]
                                     (if (contains? s cyc-key)
                                       [v s d]
                                       [v (conj s cyc-key)
                                        (conj d {:fx/type :fx/diagnose :reason :blocked-by-cycle
                                                 :item-id (first cyc) :cycle cyc})]))
                                   (contains? v dep) [v s d]
                                   :else (dfs dep (conj path dep) (conj path-set dep) v s d)))
                               [(conj vis node) sc ds]
                               deps)))
                      [vis' sc' ds'] (dfs r [r] #{r} visited seen-cycles diags)]
                  (recur (subvec roots 1) vis' sc' ds'))))))]
    (vec (concat dangling-blocked dangling-milestone cycle-diags))))

(defn- strip-internal-event-keys [ev]
  (if (map? ev) (dissoc ev :tracker/actor :tracker/era :tracker/marker-epoch) ev))

(defn compute-grandfathered-digest
  "Computes permutation-invariant SHA-256 over `actor`'s Era-0 events sorted by `[(long :ts-ms) (str :event-id)]`."
  [actor pre-events]
  (let [norm-actor (name (normalize-owner actor))
        sorted-pre (->> (or pre-events [])
                        (map strip-internal-event-keys)
                        (sort-by (fn [ev] [(long (if (schema/safe-long-int? (:ts-ms ev)) (:ts-ms ev) 0))
                                           (str (:event-id ev))]))
                        vec)]
    (crypto/sha256-hex (fressian/encode-canonical ["bitecho-tracker-grandfathered-v1" norm-actor sorted-pre]))))

(defn canonical-epoch-marker-signing-payload
  "Returns domain-separated canonical Fressian signing tuple for `bitecho/tracker-epoch-marker-v1`."
  [marker]
  ["bitecho-tracker-epoch-marker-v1"
   (name (normalize-owner (:actor marker)))
   (str/lower-case (str/trim (str (:authority marker))))
   (long (:marker-epoch marker))
   (long (:cutover-ts-ms marker))
   (long (:cutover-chain-epoch marker))
   (long (:grandfathered-count marker))
   (str/lower-case (str/trim (str (:grandfathered-digest marker))))
   (long (:seq-start marker))])

(defn- coerce-key-bytes [k]
  (cond
    (fressian/bytes? k) k
    (schema/non-blank-str? k) (fressian/hex->bytes (schema/lower-trim k))
    :else nil))

(defn sign-epoch-marker
  "Pure helper (`BIP-059 S5b-3`) constructing and signing a `bitecho/tracker-epoch-marker-v1`."
  ([privkey opts pre-events] (sign-epoch-marker privkey opts pre-events {}))
  ([signer-or-privkey
    {:keys [actor authority marker-epoch cutover-ts-ms cutover-chain-epoch seq-start sig-alg]
     :or {marker-epoch 1 seq-start 1}}
    pre-events
    {:keys [dsa-provider]}]
   (let [norm-actor (normalize-owner actor)
         eff-alg (or sig-alg (when (map? signer-or-privkey) (:sig-alg signer-or-privkey)) :ed25519)
         pre-vec (vec (or pre-events []))
         digest (compute-grandfathered-digest norm-actor pre-vec)
         provider (or dsa-provider (pqc/default-mldsa65-provider))
         mk-base (fn [auth]
                   {:schema epoch-marker-schema :actor norm-actor :authority auth
                    :marker-epoch (long marker-epoch) :cutover-ts-ms (long cutover-ts-ms)
                    :cutover-chain-epoch (long cutover-chain-epoch) :grandfathered-count (count pre-vec)
                    :grandfathered-digest digest :seq-start (long seq-start) :sig-alg eff-alg})]
     (case eff-alg
       :ed25519
       (let [sk (if (map? signer-or-privkey)
                  (or (:ed25519-sk signer-or-privkey) (:signer-sk signer-or-privkey) (:private signer-or-privkey))
                  signer-or-privkey)
             base (mk-base (schema/lower-trim (str authority)))]
         (assoc base :sig (:sig (principal/prove sk (canonical-epoch-marker-signing-payload base)))))

       :mldsa65
       (let [dsa-pk (when (map? signer-or-privkey)
                      (coerce-key-bytes (schema/kget signer-or-privkey :mldsa65-pk :signer-pk :public-key :public)))
             dsa-sk (when (map? signer-or-privkey)
                      (coerce-key-bytes (schema/kget signer-or-privkey :mldsa65-sk :signer-sk :private-key :private)))
             _ (when-not (and dsa-pk dsa-sk)
                 (throw (ex-info "ML-DSA-65 epoch marker requires :signer-pk/:signer-sk bytes"
                                 {:reason :pqc-dsa-invalid-key :actor norm-actor})))
             pid-res (principal/derive-principal-id :mldsa65 dsa-pk)
             _ (when-not (:ok? pid-res)
                 (throw (ex-info "Failed to derive ML-DSA-65 principal-id for epoch marker" pid-res)))
             derived-auth (str/lower-case (:principal-id pid-res))
             norm-auth (if (schema/non-blank-str? authority) (schema/lower-trim authority) derived-auth)
             _ (when-not (= norm-auth derived-auth)
                 (throw (ex-info "ML-DSA-65 epoch marker :authority does not match signing key"
                                 {:reason :tracker-epoch-marker-authority-mismatch
                                  :expected derived-auth :actual norm-auth})))
             base (mk-base norm-auth)
             p-res (principal/prove {:signer-alg :mldsa65 :signer-pk dsa-pk :signer-sk dsa-sk}
                                    (canonical-epoch-marker-signing-payload base)
                                    {:context :pointer :dsa-provider provider})]
         (when-not (:ok? p-res)
           (throw (ex-info "ML-DSA-65 epoch marker signing failed" p-res)))
         (let [to-hex (fn [x]
                        (cond (fressian/bytes? x) (str/lower-case (fressian/bytes->hex x))
                              (string? x) (schema/lower-trim x)
                              :else x))]
           (assoc base :principal-proof (-> (:proof p-res) (update :signer-pk to-hex) (update :sig to-hex)))))

       :hybrid-ed25519-mldsa65
       (let [norm-auth (schema/lower-trim (str authority))
             norm-auth64 (kp/normalize-pubkey-hex norm-auth)
             ed-sk (when (map? signer-or-privkey) (schema/kget signer-or-privkey :ed25519-sk :private))
             dsa-pk (when (map? signer-or-privkey)
                      (coerce-key-bytes (schema/kget signer-or-privkey :mldsa65-pk :signer-pk :public-key)))
             dsa-sk (when (map? signer-or-privkey)
                      (coerce-key-bytes (schema/kget signer-or-privkey :mldsa65-sk :signer-sk :private-key)))
             _ (when-not (and norm-auth64 ed-sk dsa-pk dsa-sk)
                 (throw (ex-info "Hybrid epoch marker requires Ed25519 :authority, :ed25519-sk, :mldsa65-pk, and :mldsa65-sk"
                                 {:reason :pqc-dsa-invalid-key :actor norm-actor})))
             base (mk-base norm-auth)
             payload (canonical-epoch-marker-signing-payload base)
             payload-bytes (fressian/encode-canonical (fressian/strip-untrusted-crypto-tags payload))
             ed-sig-hex (:sig (principal/prove ed-sk payload))
             dsa-pk-hex (str/lower-case (fressian/bytes->hex dsa-pk))
             bind-sig-hex (:sig (principal/prove ed-sk (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex)))
             dsa-res (pqc/mldsa65-sign provider dsa-sk payload-bytes)]
         (when-not (:ok? dsa-res)
           (throw (ex-info "Hybrid ML-DSA-65 epoch marker signing failed" dsa-res)))
         (assoc base :sig ed-sig-hex :mldsa65-pk dsa-pk-hex
                :mldsa65-sig (str/lower-case (fressian/bytes->hex (:signature dsa-res)))
                :mldsa65-pk-sig bind-sig-hex))

       (throw (ex-info (str "Unsupported epoch marker :sig-alg: " eff-alg)
                       {:reason :unsupported-epoch-marker-sig-alg :sig-alg eff-alg}))))))

(defn- effective-max-chain-epoch [opts]
  (cond
    (schema/safe-long-int? (:max-chain-epoch opts)) (long (:max-chain-epoch opts))
    (schema/safe-long-int? (:finalized-epoch opts))
    (+ (long (:finalized-epoch opts))
       (long (if (schema/safe-long-int? (:max-chain-epoch-skew opts))
               (:max-chain-epoch-skew opts)
               default-max-chain-epoch-skew)))
    :else nil))

(defn mint-actor-epoch-marker
  "Pure cutover helper (`BIP-059 S5b-3`) attaching a signed `bitecho/tracker-epoch-marker-v1` to an Era-0 actor log."
  ([log signer-or-privkey opts] (mint-actor-epoch-marker log signer-or-privkey opts {}))
  ([log signer-or-privkey
    {:keys [actor authority marker-epoch cutover-ts-ms cutover-chain-epoch seq-start sig-alg
            allow-existing-post?]
     :or {marker-epoch 1 seq-start 1}
     :as opts}
    sign-opts]
   (let [norm-actor (normalize-owner (or actor (when (map? log) (:actor log))))
         fail (fn [reason extra]
                {:ok? false :error reason
                 :diagnose (merge {:fx/type :fx/diagnose :reason reason :actor norm-actor} extra)})]
     (if-not (map? log)
       (fail :tracker-epoch-marker-invalid {:detail :log-not-map})
       (let [raw-events (vec (or (:events log) []))
             pre-events (filterv #(not (contains? % :event-seq)) raw-events)
             post-events (filterv #(contains? % :event-seq) raw-events)
             max-ep (effective-max-chain-epoch opts)
             eff-cutover-ts (when (schema/safe-long-int? cutover-ts-ms) (long cutover-ts-ms))
             max-pre-ts (when (and (seq pre-events) (every? #(schema/safe-long-int? (:ts-ms %)) pre-events))
                          (apply max (map #(long (:ts-ms %)) pre-events)))]
         (cond
           (and (seq post-events) (not (true? allow-existing-post?)))
           (fail :tracker-existing-era1-events {:post-count (count post-events)})
           (not (schema/pos-int-val? marker-epoch))
           (fail :tracker-epoch-marker-invalid {:detail :invalid-marker-epoch})
           (not (schema/pos-int-val? seq-start))
           (fail :tracker-epoch-marker-invalid {:detail :invalid-seq-start})
           (not (schema/nat-int-val? cutover-chain-epoch))
           (fail :tracker-epoch-marker-invalid {:detail :invalid-cutover-chain-epoch})
           (nil? eff-cutover-ts)
           (fail :tracker-epoch-marker-invalid {:detail :invalid-cutover-ts-ms})
           (some #(not (schema/safe-long-int? (:ts-ms %))) pre-events)
           (fail :tracker-epoch-marker-invalid {:detail :non-integer-pre-ts-ms})
           (and (some? max-pre-ts) (< eff-cutover-ts (long max-pre-ts)))
           (fail :tracker-pre-marker-ts-exceeds-cutover {:cutover-ts-ms eff-cutover-ts :max-pre-ts-ms (long max-pre-ts)})
           (and (some? max-ep) (> (long cutover-chain-epoch) (long max-ep)))
           (fail :tracker-future-chain-epoch {:cutover-chain-epoch (long cutover-chain-epoch) :max-chain-epoch (long max-ep)})
           :else
           (try
             (let [marker (sign-epoch-marker
                           signer-or-privkey
                           (cond-> {:actor norm-actor :authority authority
                                    :marker-epoch (long marker-epoch) :cutover-ts-ms eff-cutover-ts
                                    :cutover-chain-epoch (long cutover-chain-epoch) :seq-start (long seq-start)}
                             (some? sig-alg) (assoc :sig-alg sig-alg))
                           pre-events
                           sign-opts)]
               {:ok? true :actor norm-actor :marker marker :log (assoc log :epoch-marker marker)})
             (catch #?(:clj Throwable :cljs :default) e
               (let [data (ex-data e)
                     reason (or (:reason data) :tracker-epoch-marker-sign-failed)]
                 (fail reason (merge {:message (schema/err-msg e)} (dissoc data :reason))))))))))))

(defn- normalize-authority-str [s]
  (when (schema/non-blank-str? s) (schema/lower-trim s)))

(defn- lookup-pinned-authority [pins actor]
  (when (map? pins)
    (let [a-kw (normalize-owner actor)]
      (normalize-authority-str (schema/kget pins a-kw (name a-kw))))))

(defn- verify-epoch-marker-signature [marker opts]
  (let [sig-alg (or (:sig-alg marker) :ed25519)
        auth (normalize-authority-str (:authority marker))
        payload (canonical-epoch-marker-signing-payload marker)
        pproof (:principal-proof marker)]
    (cond
      (or (= :mldsa65 sig-alg) (= :multisig-mldsa65 sig-alg))
      (boolean
       (and (map? pproof)
            (:ok? (principal/verify auth payload pproof
                                    {:context :pointer :allow-v0? false
                                     :dsa-provider (or (:dsa-provider opts) (pqc/default-mldsa65-provider))}))))

      (= :hybrid-ed25519-mldsa65 sig-alg)
      (let [sig (:sig marker)
            norm-auth64 (kp/normalize-pubkey-hex auth)
            dsa-pk-hex (normalize-authority-str (:mldsa65-pk marker))
            dsa-sig-hex (normalize-authority-str (:mldsa65-sig marker))
            pk-sig-hex (normalize-authority-str (:mldsa65-pk-sig marker))]
        (boolean
         (and (schema/non-blank-str? sig)
              (:ok? (principal/verify auth payload sig))
              (string? norm-auth64)
              (string? dsa-pk-hex) (string? dsa-sig-hex) (string? pk-sig-hex)
              (= 128 (count pk-sig-hex))
              (:ok? (principal/verify auth (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex) pk-sig-hex))
              (platform/safe-try #(:ok? (pqc/mldsa65-verify (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                                                            (fressian/hex->bytes dsa-pk-hex)
                                                            (fressian/encode-canonical (fressian/strip-untrusted-crypto-tags payload))
                                                            (fressian/hex->bytes dsa-sig-hex))) false))))

      (= :ed25519 sig-alg)
      (let [sig (:sig marker)]
        (boolean (and (schema/non-blank-str? sig) (:ok? (principal/verify auth payload sig)))))

      :else false)))

(defn- validate-and-partition-actor-log [log opts]
  (let [actor (normalize-owner (:actor log))
        raw-events (vec (or (:events log) []))
        pre-events (filterv #(not (contains? % :event-seq)) raw-events)
        post-events (filterv #(contains? % :event-seq) raw-events)
        marker (:epoch-marker log)
        fail-log (fn [reason extra]
                   {:ok? false :actor actor :has-marker? (some? marker) :has-era1? false :events []
                    :diagnostics [(merge {:fx/type :fx/diagnose :reason reason :actor actor} extra)]})]
    (if (nil? marker)
      (if (seq post-events)
        (fail-log :tracker-seq-without-epoch-marker {:post-count (count post-events)})
        {:ok? true :actor actor :has-marker? false :has-era1? false
         :events (mapv #(assoc % :tracker/actor actor :tracker/era 0) pre-events) :diagnostics []})
      (let [max-ep (effective-max-chain-epoch opts)
            require-pins? (not (true? (:allow-unpinned-test-markers? opts)))
            pins (or (:pinned-pubkeys opts) canonical-actor-pubkeys)
            expected-auth (when require-pins? (lookup-pinned-authority pins actor))
            marker-auth (when (map? marker) (normalize-authority-str (:authority marker)))
            prev-me (when (map? (:prev-marker-epochs opts))
                      (schema/kget (:prev-marker-epochs opts) actor (name actor)))]
        (cond
          (not (and (map? marker)
                    (= epoch-marker-schema (:schema marker))
                    (= actor (normalize-owner (:actor marker)))
                    (some? marker-auth)
                    (schema/pos-int-val? (:marker-epoch marker))
                    (schema/nat-int-val? (:cutover-ts-ms marker))
                    (schema/nat-int-val? (:cutover-chain-epoch marker))
                    (schema/nat-int-val? (:grandfathered-count marker))
                    (schema/valid-cid64? (:grandfathered-digest marker))
                    (schema/pos-int-val? (:seq-start marker))))
          (fail-log :tracker-epoch-marker-invalid {})

          (and require-pins? (or (nil? expected-auth) (not= expected-auth marker-auth)))
          (fail-log :tracker-epoch-marker-authority-mismatch
                    {:expected-authority expected-auth :actual-authority marker-auth})

          (and (schema/safe-long-int? prev-me) (< (long (:marker-epoch marker)) (long prev-me)))
          (fail-log :tracker-epoch-marker-rollback
                    {:prev-marker-epoch (long prev-me) :marker-epoch (long (:marker-epoch marker))})

          (not (verify-epoch-marker-signature marker opts))
          (fail-log :tracker-epoch-marker-sig-invalid {})

          (and (some? max-ep) (> (long (:cutover-chain-epoch marker)) (long max-ep)))
          (fail-log :tracker-future-chain-epoch
                    {:cutover-chain-epoch (long (:cutover-chain-epoch marker)) :max-chain-epoch (long max-ep)})

          (not= (count pre-events) (long (:grandfathered-count marker)))
          (fail-log :tracker-grandfathered-count-mismatch
                    {:expected (long (:grandfathered-count marker)) :actual (count pre-events)})

          (some #(not (schema/safe-long-int? (:ts-ms %))) pre-events)
          (fail-log :tracker-epoch-marker-invalid {:detail :non-integer-pre-ts-ms})

          (some #(> (long (:ts-ms %)) (long (:cutover-ts-ms marker))) pre-events)
          (fail-log :tracker-pre-marker-ts-exceeds-cutover {:cutover-ts-ms (long (:cutover-ts-ms marker))})

          (not= (schema/lower-trim (:grandfathered-digest marker)) (compute-grandfathered-digest actor pre-events))
          (fail-log :tracker-grandfathered-digest-mismatch {})

          (some #(or (not (schema/pos-int-val? (:event-seq %)))
                     (< (long (:event-seq %)) (long (:seq-start marker)))
                     (not (schema/nat-int-val? (:chain-epoch %))))
                post-events)
          (fail-log :tracker-epoch-marker-invalid {:detail :invalid-post-event-seq-or-epoch})

          (some #(< (long (:chain-epoch %)) (long (:cutover-chain-epoch marker))) post-events)
          (fail-log :tracker-post-marker-epoch-before-cutover {:cutover-chain-epoch (long (:cutover-chain-epoch marker))})

          (and (some? max-ep) (some #(> (long (:chain-epoch %)) (long max-ep)) post-events))
          (fail-log :tracker-future-chain-epoch {:max-chain-epoch (long max-ep)})

          (not= (count post-events) (count (distinct (map #(long (:event-seq %)) post-events))))
          (fail-log :tracker-duplicate-event-seq {})

          :else
          (let [sorted-post (vec (sort-by #(long (:event-seq %)) post-events))
                regressed? (some (fn [[a b]] (> (long (:chain-epoch a)) (long (:chain-epoch b))))
                                 (partition 2 1 sorted-post))]
            (if regressed?
              (fail-log :tracker-post-marker-epoch-regression {})
              {:ok? true :actor actor :has-marker? true :has-era1? (boolean (seq sorted-post))
               :events (into (mapv #(assoc % :tracker/actor actor :tracker/era 0) pre-events)
                             (mapv #(assoc % :tracker/actor actor :tracker/era 1) sorted-post))
               :diagnostics []})))))))

(defn- event-fold-sort-key [ev]
  (if (= 1 (:tracker/era ev))
    [1 (long (:chain-epoch ev)) (long (:event-seq ev)) (actor-str (:tracker/actor ev)) (str (:event-id ev))]
    [0 (long (if (schema/safe-long-int? (:ts-ms ev)) (:ts-ms ev) 0)) 0 (actor-str (:tracker/actor ev)) (str (:event-id ev))]))

(defn fold-actor-logs
  "Deterministically folds a collection of `bitecho/tracker-actor-log-v1` maps."
  ([actor-logs] (fold-actor-logs actor-logs {}))
  ([actor-logs opts]
   (let [validated (mapv #(validate-and-partition-actor-log % opts) (or actor-logs []))
         marker-diags (vec (mapcat :diagnostics validated))
         ok-logs (filterv :ok? validated)
         any-era1? (boolean (some :has-era1? ok-logs))
         unmigrated (vec (sort (keep #(when (not (:has-marker? %)) (:actor %)) ok-logs)))
         mixed-era-diags (if (and any-era1? (seq unmigrated))
                           [{:fx/type :fx/diagnose :severity :warning
                             :reason :tracker-mixed-era-fold :unmigrated-actors unmigrated}]
                           [])
         tagged-events (->> ok-logs (mapcat :events) (sort-by event-fold-sort-key))
         {:keys [items diagnostics]}
         (reduce
          (fn [{:keys [items] :as acc} ev]
            (let [item-id (some-> (:item-id ev) str str/trim)
                  op (or (kw-or-nil (:op ev)) :upsert)
                  actor (:tracker/actor ev)
                  fields (or (:fields ev) {})]
              (cond
                (or (nil? item-id) (str/blank? item-id))
                (update acc :diagnostics conj
                        {:fx/type :fx/diagnose :reason :invalid-tracker-item-id :event-id (:event-id ev) :actor actor})

                (not= :upsert op)
                (update acc :diagnostics conj
                        {:fx/type :fx/diagnose :reason :unsupported-tracker-op
                         :op op :item-id item-id :event-id (:event-id ev) :actor actor})

                :else
                (let [prev (get items item-id)
                      raw-st (if (contains? fields :state) (:state fields) (or (:state prev) :open))
                      norm-st (normalize-state raw-st)]
                  (if (nil? norm-st)
                    (update acc :diagnostics conj
                            {:fx/type :fx/diagnose :reason :invalid-tracker-state
                             :state raw-st :item-id item-id :event-id (:event-id ev) :actor actor})
                    (let [merged-gates (if (contains? fields :blocking-gates)
                                         (normalize-gates (:blocking-gates fields))
                                         (or (:blocking-gates prev) []))
                          merged-ev (if (contains? fields :evidence) (:evidence fields) (or (:evidence prev) {}))]
                      (if (and (= :closed norm-st) (not (closed-valid? merged-ev merged-gates)))
                        (update acc :diagnostics conj
                                {:fx/type :fx/diagnose :reason :invalid-closed-transition
                                 :item-id item-id :event-id (:event-id ev) :actor actor
                                 :evidence-count (evidence-count merged-ev) :blocking-gates merged-gates})
                        (let [merged-item
                              (merge (or prev {})
                                     fields
                                     {:item-id item-id
                                      :kind (if (contains? fields :kind) (normalize-kind (:kind fields)) (or (:kind prev) :gap))
                                      :title (str (if (contains? fields :title) (:title fields) (or (:title prev) item-id)))
                                      :state norm-st
                                      :priority (if (contains? fields :priority) (normalize-priority (:priority fields)) (or (:priority prev) :p2))
                                      :owner (if (contains? fields :owner) (normalize-owner (:owner fields)) (or (:owner prev) :unowned))
                                      :simon-go? (if (contains? fields :simon-go?) (boolean (:simon-go? fields)) (boolean (:simon-go? prev)))
                                      :bip-cid (if (contains? fields :bip-cid) (:bip-cid fields) (:bip-cid prev))
                                      :blocked-by (if (contains? fields :blocked-by) (normalize-blocked-by (:blocked-by fields)) (or (:blocked-by prev) #{}))
                                      :blocking-gates merged-gates
                                      :evidence merged-ev
                                      :next-action (if (contains? fields :next-action) (:next-action fields) (:next-action prev))
                                      :waiting-on (if (contains? fields :waiting-on) (normalize-waiting-on (:waiting-on fields)) (or (:waiting-on prev) #{}))
                                      :stage-ts (merge (or (:stage-ts prev) {}) (normalize-stage-ts (:stage-ts fields)))
                                      :group (if (contains? fields :group) (normalize-group (:group fields)) (:group prev))
                                      :parent-bip (if (contains? fields :parent-bip) (normalize-parent-bip (:parent-bip fields)) (:parent-bip prev))
                                      :ech-cost (merge (normalize-ech-cost (:ech-cost prev)) (normalize-ech-cost (:ech-cost fields)))
                                      :last-event-id (str (:event-id ev))
                                      :last-actor actor
                                      :last-ts-ms (schema/long0 (:ts-ms ev))})]
                          (cond-> (assoc-in acc [:items item-id] merged-item)
                            (not (contains? known-states norm-st))
                            (update :diagnostics conj
                                    {:fx/type :fx/diagnose :severity :warning :reason :unknown-tracker-state
                                     :state norm-st :item-id item-id :event-id (:event-id ev) :actor actor})
                            (and (contains? fields :kind)
                                 (some? (kw-or-nil (:kind fields)))
                                 (not (contains? known-kinds (kw-or-nil (:kind fields)))))
                            (update :diagnostics conj
                                    {:fx/type :fx/diagnose :severity :warning :reason :unknown-tracker-kind
                                     :kind (kw-or-nil (:kind fields)) :item-id item-id :event-id (:event-id ev) :actor actor}))))))))))
          {:items {} :diagnostics []}
          tagged-events)
         sorted-items (vec (sort-by :item-id (vals items)))
         graph-diags (validate-blocked-by-graph sorted-items)
         actors (vec (sort (into #{} (keep #(some-> (:actor %) normalize-owner)) (or actor-logs []))))]
     {:snapshot {:schema "bitecho/tracker-snapshot-v1"
                 :items sorted-items
                 :counts {:total (count sorted-items)
                          :by-state (frequencies (map :state sorted-items))
                          :by-kind (frequencies (map :kind sorted-items))}
                 :actors actors
                 :event-count (count tagged-events)}
      :diagnostics (-> marker-diags (into mixed-era-diags) (into diagnostics) (into graph-diags))})))

;; =============================================================================
;; 3. Ephemeral `clj-datalog` Derived Read Index & Queries
;; =============================================================================

(defn tracker->db
  "Projects a folded tracker snapshot into an ephemeral in-memory `clj-datalog` DB."
  [snapshot]
  (let [items (or (:items snapshot) [])]
    (reduce
     (fn [db [i item]]
       (let [eid (inc i)
             id (str (or (:item-id item) (:id item) ""))
             st (or (normalize-state (:state item)) :backlog)
             ech (normalize-ech-cost (:ech-cost item))
             grp (normalize-group (:group item))
             pbip (normalize-parent-bip (:parent-bip item))
             scalar-attrs (cond-> {:tracker/id id
                                   :tracker/kind (normalize-kind (:kind item))
                                   :tracker/title (str (or (:title item) id))
                                   :tracker/state st
                                   :tracker/priority (normalize-priority (:priority item))
                                   :tracker/owner (normalize-owner (:owner item))
                                   :tracker/simon-go? (boolean (:simon-go? item))
                                   :tracker/open? (open-state? st)
                                   :tracker/evidence-count (long (evidence-count (:evidence item)))}
                            (some? (:bip-cid item)) (assoc :tracker/bip-cid (str (:bip-cid item)))
                            (some? grp) (assoc :tracker/group grp)
                            (some? pbip) (assoc :tracker/parent-bip pbip)
                            (number? (:total-ech ech)) (assoc :tracker/ech-cost-total (:total-ech ech))
                            (number? (:burn-ech ech)) (assoc :tracker/ech-cost-burn (:burn-ech ech))
                            (number? (:bounty-ech ech)) (assoc :tracker/ech-cost-bounty (:bounty-ech ech)))
             db1 (:db (idx/transact-map db eid scalar-attrs 1))
             db2 (reduce #(:db (idx/assert-datom %1 eid :tracker/blocking-gate %2 1)) db1 (or (:blocking-gates item) []))
             db3 (reduce #(:db (idx/assert-datom %1 eid :tracker/blocked-by (str %2) 1)) db2 (sort (or (:blocked-by item) #{})))]
         (reduce #(:db (idx/assert-datom %1 eid :tracker/waiting-on %2 1)) db3 (sort (normalize-waiting-on (:waiting-on item))))))
     (idx/init-db {:schema tracker-datalog-schema})
     (map-indexed vector items))))

(defn query-tracker
  "Executes a `clj-datalog` query vector against the folded tracker snapshot."
  [snapshot query-vec]
  (if (and (vector? query-vec) (seq query-vec))
    (try
      (dq/q (tracker->db snapshot) query-vec {:allow-partial? true :allow-full-scan? true})
      (catch #?(:clj Exception :cljs :default) e
        {:ok? false :error :datalog-query-failed
         :diagnose {:fx/type :fx/diagnose :reason :invalid-tracker-query :detail (schema/err-msg e)}}))
    {:ok? false :error :invalid-tracker-query
     :diagnose {:fx/type :fx/diagnose :reason :invalid-tracker-query :detail "query must be a non-empty vector"}}))

(def open-bips-query
  "Canonical Datalog query returning all open BIPs (`[?id ?state ?owner ?title]`)."
  '[:find ?id ?state ?owner ?title
    :where
    [?e :tracker/kind :bip]
    [?e :tracker/open? true]
    [?e :tracker/id ?id]
    [?e :tracker/state ?state]
    [?e :tracker/owner ?owner]
    [?e :tracker/title ?title]])

(defn open-bips-result
  "Acceptance query with full diagnostic preservation (Rule 5)."
  ([snapshot] (open-bips-result snapshot {}))
  ([snapshot opts]
   (let [q (if (contains? opts :query-override) (:query-override opts) open-bips-query)
         res (query-tracker snapshot q)]
     (if (:ok? res)
       {:ok? true :results (vec (sort-by first (:results res))) :diagnostics []}
       {:ok? false :results [] :diagnostics (if-let [d (:diagnose res)] [d] [])}))))

(defn open-bips
  "Acceptance query: returns all open BIPs sorted by `:tracker/id` via real `clj-datalog`."
  [snapshot]
  (:results (open-bips-result snapshot)))

;; =============================================================================
;; 4. Deterministic Next-Work Queue & Markdown Renderer
;; =============================================================================

(def ^:private priority-rank {:p0 0 :p1 1 :p2 2 :p3 3})

(def ^:private state-urgency-rank
  {:verifying 0 :review 0 :in-review 0 :merged 1
   :implementing 2 :in-progress 2 :consented 3 :draft 4
   :backlog 5 :open 5 :queued 5})

(defn- queue-sort-key [item]
  [(get priority-rank (normalize-priority (:priority item)) 2)
   (get state-urgency-rank (normalize-state (:state item)) 5)
   (str (:item-id item))])

(defn actionable-queue
  "Derives the deterministic next-work queue (`:actionable`, `:blocked`, `:awaiting-simon-go`)."
  [snapshot]
  (let [items (or (:items snapshot) [])
        closed-ids (into #{}
                         (keep #(when (= :closed (normalize-state (:state %))) (schema/kget % :item-id :id)))
                         items)
        open-items (filter #(open-state? (:state %)) items)
        has-open-blocker? (fn [it] (boolean (some #(not (contains? closed-ids %)) (or (:blocked-by it) #{}))))]
    {:actionable (->> open-items (filter #(and (:simon-go? %) (not (has-open-blocker? %)))) (sort-by queue-sort-key) vec)
     :blocked (->> open-items (filter #(and (:simon-go? %) (has-open-blocker? %))) (sort-by queue-sort-key) vec)
     :awaiting-simon-go (->> open-items (filter #(not (:simon-go? %))) (sort-by queue-sort-key) vec)}))

(defn extract-sweep-counter
  "Extracts the canonical BIP-037 `:sweep-counter` summary map from `BIP-037-SWEEP-COUNTER` `:evidence`."
  [items]
  (when-let [sweep-item (some #(when (= "BIP-037-SWEEP-COUNTER" (or (:item-id %) (:id %))) %) items)]
    (let [ev (:evidence sweep-item)
          counts (when (map? ev) (:counts-since-wave6 ev))]
      (when (and (map? counts) (seq counts))
        (let [total (long (reduce (fn [acc [_ v]] (+ acc (schema/long0 (when (sequential? v) (first v))))) 0 counts))
              feat (long (reduce (fn [acc [_ v]] (+ acc (schema/long0 (when (sequential? v) (second v))))) 0 counts))
              baseline (:baseline-ledger-cid ev)]
          (cond-> {:counts-since-wave6 (into (sorted-map) counts)
                   :feature-commits feat
                   :threshold (schema/long0 (:threshold ev) 50)
                   :total-commits total}
            (schema/non-blank-str? baseline) (assoc :baseline-ledger-cid baseline)))))))

(defn waiting-on-simon
  "Open items whose `:waiting-on` includes `:simon` (falling back to `:simon-go? false` when un-backfilled)."
  [snapshot]
  (let [open-items (filter #(open-state? (:state %)) (or (:items snapshot) []))]
    (vec (sort-by queue-sort-key
                  (filter (fn [it]
                            (let [w (normalize-waiting-on (:waiting-on it))]
                              (if (seq w) (contains? w :simon) (not (:simon-go? it)))))
                          open-items)))))

(defn- median-long [xs]
  (let [v (vec (sort xs)) n (count v)]
    (when (pos? n) (nth v (quot n 2)))))

(defn loop-latency-summary
  "Per-transition latency summary from optional `:stage-ts`."
  [snapshot]
  (let [items (or (:items snapshot) [])]
    (vec (keep (fn [[a b]]
                 (let [ds (keep (fn [it]
                                  (let [st (normalize-stage-ts (:stage-ts it))
                                        x (get st a) y (get st b)]
                                    (when (and x y (>= y x)) (- y x))))
                                items)]
                   (when (seq ds)
                     {:from a :to b :count (count ds) :median-ms (median-long ds) :max-ms (apply max ds)})))
               (partition 2 1 stage-order)))))

(defn milestone-summaries
  "Computes transitive `:blocked-by` critical-path summaries for active milestone items."
  [snapshot]
  (let [items (or (:items snapshot) [])
        by-id (into {} (map (juxt :item-id identity) items))
        milestones (->> items
                        (filter (fn [it]
                                  (and (open-state? (:state it))
                                       (or (str/starts-with? (str (:item-id it)) "MILESTONE-")
                                           (and (map? (:milestone-refs it)) (seq (:milestone-refs it)))))))
                        (sort-by queue-sort-key))]
    (mapv
     (fn [ms]
       (let [transitive-ids
             (loop [queue (vec (sort (or (:blocked-by ms) #{}))) seen #{}]
               (if (empty? queue)
                 seen
                 (let [cur (first queue) rest-q (subvec queue 1)]
                   (if (or (contains? seen cur) (not (contains? by-id cur)))
                     (recur rest-q seen)
                     (recur (into rest-q (remove seen (sort (or (:blocked-by (get by-id cur)) #{}))))
                            (conj seen cur))))))
             dep-items (->> transitive-ids (keep by-id) (sort-by queue-sort-key) vec)
             closed-deps (filterv #(not (open-state? (:state %))) dep-items)
             open-deps (filterv #(open-state? (:state %)) dep-items)
             ready-deps (filterv (fn [it]
                                   (every? #(let [bi (get by-id %)] (or (nil? bi) (not (open-state? (:state bi)))))
                                           (or (:blocked-by it) #{})))
                                 open-deps)
             blocked-deps (filterv (fn [it]
                                     (some #(when-let [bi (get by-id %)] (open-state? (:state bi)))
                                           (or (:blocked-by it) #{})))
                                   open-deps)
             ref-counts (when (map? (:milestone-refs ms))
                          (into {}
                                (for [[tier ids] (:milestone-refs ms)
                                      :let [resolved (keep by-id (or ids #{}))
                                            open-c (count (filter #(open-state? (:state %)) resolved))]]
                                  [tier {:total (count resolved) :open open-c :closed (- (count resolved) open-c)}])))]
         {:item-id (:item-id ms) :title (:title ms) :owner (:owner ms) :state (:state ms)
          :total-deps (count dep-items) :closed-count (count closed-deps) :open-count (count open-deps)
          :ready-deps ready-deps :blocked-deps blocked-deps :ref-counts ref-counts}))
     milestones)))

(defn render-markdown
  "Renders a deterministic canonical human-readable `plans/tracker.md` view from a folded snapshot."
  ([snapshot] (render-markdown snapshot {}))
  ([snapshot opts]
   (let [items (or (:items snapshot) [])
         ob-res (or (:open-bips-result opts) (open-bips-result snapshot))
         ob (:results ob-res)
         sweep (or (:sweep-counter snapshot) (extract-sweep-counter items))
         sweep-section (when (map? sweep)
                         (let [feat (schema/long0 (:feature-commits sweep))
                               thresh (schema/long0 (:threshold sweep) 50)
                               total (schema/long0 (:total-commits sweep))
                               repos (count (:counts-since-wave6 sweep))
                               baseline (:baseline-ledger-cid sweep)]
                           [""
                            (str "## Sweep counter (BIP-037, threshold " thresh " feature commits): **"
                                 feat "/" thresh "** feature commits (" total " total) across " repos
                                 " repos since the Dec 4 baseline."
                                 (when (schema/non-blank-str? baseline)
                                   (str " Baseline ledger `" baseline "`.")))]))
         {:keys [actionable blocked awaiting-simon-go]} (actionable-queue snapshot)
         milestones (milestone-summaries snapshot)
         milestone-section
         (when (seq milestones)
           (vec
            (mapcat
             (fn [{:keys [item-id title total-deps closed-count open-count ready-deps blocked-deps ref-counts]}]
               (let [ready-lines (if (empty? ready-deps)
                                   ["- _None (all open P0s blocked or complete)._"]
                                   (mapv (fn [it]
                                           (str "- **" (:item-id it) "** [`" (name (:state it))
                                                "`, owner: `" (name (:owner it)) "`] — " (:title it)))
                                         ready-deps))
                     blocked-lines (when (seq blocked-deps)
                                     (into ["" "### Blocked P0 Dependencies" ""]
                                           (map (fn [it]
                                                  (str "- **" (:item-id it) "** (owner: `" (name (:owner it))
                                                       "`, blocked by: " (str/join ", " (sort (:blocked-by it)))
                                                       ") — " (:title it))))
                                           blocked-deps))
                     refs-line (when (seq ref-counts)
                                 (str "- **Non-blocking refs:** "
                                      (str/join " | "
                                                (for [[tier {:keys [total open closed]}] (sort-by (comp name key) ref-counts)]
                                                  (str "`" (str/upper-case (name tier)) "`: " closed "/" total " closed (" open " open)")))))]
                 (concat
                  ["" (str "## Milestone: " item-id) ""
                   (str "- **" title "** — **" closed-count "/" total-deps "** P0 dependencies closed (`" open-count "` remaining).")]
                  (when refs-line [refs-line])
                  ["" "### Ready-to-Work P0 Dependencies" ""]
                  ready-lines
                  blocked-lines)))
             milestones)))
         by-state (sort-by (comp name key) (get-in snapshot [:counts :by-state] {}))
         by-kind (sort-by (comp name key) (get-in snapshot [:counts :by-kind] {}))
         open-bip-lines (cond
                          (not (:ok? ob-res))
                          [(str "> [!WARNING] Datalog query failed: "
                                (or (some :detail (:diagnostics ob-res))
                                    (some (comp name :reason) (:diagnostics ob-res))
                                    "unknown-error"))]
                          (empty? ob) ["_None._"]
                          :else (mapv (fn [[id st owner title]]
                                        (str "- **" id "** (`" (name st) "`, owner: `" (name owner) "`) — " title))
                                      ob))
         fmt-q-line (fn [it]
                      (str "- **" (:item-id it) "** [" (name (:priority it)) ", `" (name (:state it))
                           "`, owner: `" (name (:owner it)) "`] — " (:title it)))
         actionable-lines (if (empty? actionable) ["_None._"] (mapv fmt-q-line actionable))
         blocked-section (when (seq blocked)
                           (into ["" "## Blocked (`:simon-go? true`, waiting on `:blocked-by`)" ""]
                                 (map (fn [it]
                                        (str "- **" (:item-id it) "** (blocked by: " (str/join ", " (sort (:blocked-by it))) ") — " (:title it))))
                                 blocked))
         awaiting-lines (if (empty? awaiting-simon-go) ["_None._"] (mapv fmt-q-line awaiting-simon-go))
         waiting-simon (waiting-on-simon snapshot)
         waiting-lines (if (empty? waiting-simon)
                         ["_None._"]
                         (mapv (fn [it]
                                 (str "- **" (:item-id it) "** [" (name (normalize-priority (:priority it)))
                                      ", `" (name (normalize-state (:state it))) "`, owner: `"
                                      (name (normalize-owner (:owner it))) "`] — " (:title it)))
                               waiting-simon))
         top-next (->> (concat actionable awaiting-simon-go) (sort-by queue-sort-key) (take 5) vec)
         top-lines (if (empty? top-next)
                     ["_None._"]
                     (mapv (fn [it]
                             (let [wo (normalize-waiting-on (:waiting-on it))]
                               (str "- **" (:item-id it) "** [" (name (normalize-priority (:priority it)))
                                    ", `" (name (normalize-state (:state it))) "`, owner: `"
                                    (name (normalize-owner (:owner it))) "`"
                                    (when (seq wo) (str ", waiting-on: " (str/join ", " (map name (sort wo)))))
                                    "] — " (:title it))))
                           top-next))
         latency (loop-latency-summary snapshot)
         latency-lines (if (empty? latency)
                         ["_No `:stage-ts` data yet._"]
                         (into ["| Transition | n | Median | Max |" "| --- | --- | --- | --- |"]
                               (map (fn [{:keys [from to count median-ms max-ms]}]
                                      (str "| " (name from) " → " (name to) " | " count
                                           " | " median-ms " ms | " max-ms " ms |")))
                               latency))
         all-items-rows (if (empty? items)
                          ["_None._"]
                          (into ["| ID | Kind | State | Prio | Owner | Gates | Evidence | Title |"
                                 "| --- | --- | --- | --- | --- | --- | --- | --- |"]
                                (map (fn [it]
                                       (let [gates-str (if (seq (:blocking-gates it))
                                                         (str/join ", " (map name (:blocking-gates it)))
                                                         "—")]
                                         (str "| `" (:item-id it) "` | `" (name (:kind it)) "` | `" (name (:state it))
                                              "` | `" (name (:priority it)) "` | `" (name (:owner it))
                                              "` | " gates-str " | " (evidence-count (:evidence it)) " | " (:title it) " |"))))
                                items))]
     (str/join "\n"
               (concat
                ["# Bitecho Network Tracker" ""
                 (str "- **Total items:** " (count items))
                 (str "- **By state:** " (str/join ", " (map (fn [[k v]] (str (name k) ": " v)) by-state)))
                 (str "- **By kind:** " (str/join ", " (map (fn [[k v]] (str (name k) ": " v)) by-kind)))]
                sweep-section
                milestone-section
                ["" "## Waiting on Simon" ""] waiting-lines
                ["" "## Top Priority Next" ""] top-lines
                ["" "## Loop latency (`:stage-ts`)" ""] latency-lines
                ["" "## Open BIPs" ""] open-bip-lines
                ["" "## Actionable Queue (`:simon-go? true`)" ""] actionable-lines
                blocked-section
                ["" "## Awaiting Simon GO" ""] awaiting-lines
                ["" "## All Items" ""] all-items-rows)))))

(defn build-steward-snapshot
  "Pure Sans-IO steward compiler folding per-actor logs into `bitecho/tracker-v1` + Markdown + open-BIPs proof."
  ([actor-logs actor-cids] (build-steward-snapshot actor-logs actor-cids {}))
  ([actor-logs actor-cids opts]
   (let [{:keys [snapshot diagnostics]} (fold-actor-logs
                                         actor-logs
                                         (select-keys opts [:pinned-pubkeys :finalized-epoch
                                                            :max-chain-epoch :max-chain-epoch-skew
                                                            :prev-marker-epochs :allow-unpinned-test-markers?]))
         q (actionable-queue snapshot)
         ob-res (open-bips-result snapshot)
         steward (normalize-owner (or (:steward opts) :axiom))
         raw-now-ms (:now-ms opts)
         now-ms (schema/long0 raw-now-ms)
         sweep (extract-sweep-counter (:items snapshot))
         canon-snap (cond-> (assoc snapshot
                                   :schema "bitecho/tracker-v1"
                                   :steward steward
                                   :updated-by steward
                                   :updated-at-ms now-ms
                                   :actor-log-cids (into (sorted-map) (or actor-cids {}))
                                   :next-queue {:actionable (mapv :item-id (:actionable q))
                                                :blocked (mapv :item-id (:blocked q))
                                                :awaiting-simon-go (mapv :item-id (:awaiting-simon-go q))})
                      sweep (assoc :sweep-counter sweep))
         absent-diags (mapv (fn [a]
                              (if (optional-actor-tolerated? a raw-now-ms false)
                                {:fx/type :fx/diagnose :severity :warning :reason :optional-actor-log-absent
                                 :actor (normalize-owner a) :expiry-ms optional-actor-expiry-ms}
                                {:fx/type :fx/diagnose :severity :error :reason :optional-actor-tolerance-expired
                                 :actor (normalize-owner a) :expiry-ms optional-actor-expiry-ms
                                 :now-ms (when (some? raw-now-ms) (long raw-now-ms))}))
                            (sort-by name (or (:optional-absent-actors opts) [])))]
     {:snapshot canon-snap
      :markdown (render-markdown canon-snap {:open-bips-result ob-res})
      :open-bips-result ob-res
      :diagnostics (-> (vec diagnostics) (into (:diagnostics ob-res)) (into absent-diags))})))

;; =============================================================================
;; 5. Pure Telemetry -> Auto-File Evaluator
;; =============================================================================

(def default-telemetry-thresholds
  "Default thresholds, sustained-poll counts, and deduplication rate-limit window for telemetry auto-filing."
  {:stall-duration-ms 180000
   :unattributed-ab-warn-pct 5.0
   :unattributed-ab-pct 25.0
   :ab-sustained-polls 3
   :fetch-bundle-blob-failed 3
   :rate-limit-ms 3600000})

(defn- sanitize-node-id [node-id]
  (-> (str (or node-id "unknown")) str/upper-case (str/replace #"[^A-Z0-9]+" "-") (str/replace #"^-+|-+$" "")))

(defn- diag-counter [diags & ks]
  (schema/long0 (some #(get diags %) ks)))

(defn- detect-node-alerts [snap thresholds prev-node-counters prev-node-streak]
  (let [node-id (str (or (:node-id snap) (:node_id snap) "unknown"))
        node-tag (sanitize-node-id node-id)
        sync-m (or (:sync snap) {})
        stall-ms (long (or (:stall_duration_ms sync-m) (:stall-duration-ms sync-m) 0))
        stalled? (or (true? (:stalled sync-m)) (>= stall-ms (:stall-duration-ms thresholds)))
        off-heap (or (:off_heap_attribution snap) (:off-heap-attribution snap) {})
        ab-pct (double (or (:unattributed_ab_pct off-heap) (:unattributed-ab-pct off-heap) 0.0))
        sustained-n (long (:ab-sustained-polls thresholds))
        next-crit-polls (if (>= ab-pct (double (:unattributed-ab-pct thresholds)))
                          (inc (schema/long0 (:crit-polls prev-node-streak))) 0)
        next-warn-polls (if (> ab-pct (double (:unattributed-ab-warn-pct thresholds)))
                          (inc (schema/long0 (:warn-polls prev-node-streak))) 0)
        diags (or (:diagnostics snap) {})
        cur-pub-rej (+ (diag-counter diags :telemetry-digest-publish-rejected :telemetry_digest_publish_rejected)
                       (diag-counter diags :sla-report-publish-rejected :sla_report_publish_rejected))
        cur-lag (diag-counter diags :event_loop_lag_high :event-loop-lag-high)
        cur-snap-slow (diag-counter diags :snapshot_encode_slow :snapshot-encode-slow)
        cur-fetch-fail (diag-counter diags :fetch-bundle-blob-failed :fetch_bundle_blob_failed)
        next-counters {:publish-rejected cur-pub-rej
                       :event-loop-lag-high cur-lag
                       :snapshot-encode-slow cur-snap-slow
                       :fetch-bundle-blob-failed cur-fetch-fail}
        has-prev? (map? prev-node-counters)
        delta (fn [cur k] (if has-prev? (max 0 (- cur (schema/long0 (get prev-node-counters k)))) cur))
        delta-pub-rej (delta cur-pub-rej :publish-rejected)
        delta-lag (delta cur-lag :event-loop-lag-high)
        delta-snap-slow (delta cur-snap-slow :snapshot-encode-slow)
        delta-fetch-fail (delta cur-fetch-fail :fetch-bundle-blob-failed)
        os-th (get-in snap [:os :thresholds] {})
        os-high? (boolean (some true? (vals os-th)))
        alerts
        (cond-> []
          stalled?
          (conj {:item-id (str "AUTO-STALLED-EPOCH-" node-tag) :kind :gap :priority :p0
                 :title (str "Auto-filed: stalled finalized epoch on " node-id)
                 :evidence {:node-id node-id :stall-duration-ms stall-ms}})
          (>= next-crit-polls sustained-n)
          (conj {:item-id (str "AUTO-AB-LEAK-" node-tag) :kind :gap :priority :p1
                 :title (str "Auto-filed: sustained unattributed ArrayBuffer % (" ab-pct "% for " next-crit-polls " polls) on " node-id)
                 :evidence {:node-id node-id :unattributed-ab-pct ab-pct :sustained-polls next-crit-polls}})
          (and (< next-crit-polls sustained-n) (>= next-warn-polls sustained-n))
          (conj {:item-id (str "AUTO-AB-WARN-" node-tag) :kind :gap :priority :p2
                 :title (str "Auto-filed: sustained elevated unattributed ArrayBuffer % (" ab-pct "% for " next-warn-polls " polls) on " node-id)
                 :evidence {:node-id node-id :unattributed-ab-pct ab-pct :sustained-polls next-warn-polls}})
          (pos? delta-pub-rej)
          (conj {:item-id (str "AUTO-RUNTIME-PUBLISH-REJECTED-" node-tag) :kind :issue :priority :p1
                 :title (str "Auto-filed: new internal telemetry/SLA publish rejections (+" delta-pub-rej ") on " node-id)
                 :evidence {:node-id node-id :publish-rejected-delta delta-pub-rej :publish-rejected-total cur-pub-rej}})
          (pos? delta-lag)
          (conj {:item-id (str "AUTO-EVENT-LOOP-LAG-" node-tag) :kind :issue :priority :p1
                 :title (str "Auto-filed: new event_loop_lag_high spikes (+" delta-lag ") on " node-id)
                 :evidence {:node-id node-id :event-loop-lag-high-delta delta-lag :event-loop-lag-high-total cur-lag}})
          (pos? delta-snap-slow)
          (conj {:item-id (str "AUTO-SNAPSHOT-ENCODE-SLOW-" node-tag) :kind :issue :priority :p1
                 :title (str "Auto-filed: new snapshot_encode_slow events (+" delta-snap-slow ") on " node-id)
                 :evidence {:node-id node-id :snapshot-encode-slow-delta delta-snap-slow :snapshot-encode-slow-total cur-snap-slow}})
          (>= delta-fetch-fail (long (:fetch-bundle-blob-failed thresholds)))
          (conj {:item-id (str "AUTO-FETCH-BUNDLE-FAILED-" node-tag) :kind :gap :priority :p1
                 :title (str "Auto-filed: repeated bundle fetch failures (+" delta-fetch-fail ") on " node-id)
                 :evidence {:node-id node-id :fetch-bundle-blob-failed-delta delta-fetch-fail :fetch-bundle-blob-failed-total cur-fetch-fail}})
          os-high?
          (conj {:item-id (str "AUTO-OS-PRESSURE-" node-tag) :kind :issue :priority :p1
                 :title (str "Auto-filed: OS threshold pressure on " node-id)
                 :evidence {:node-id node-id :os-thresholds os-th}}))]
    {:node-id node-id :alerts alerts :next-counters next-counters
     :next-streak {:warn-polls next-warn-polls :crit-polls next-crit-polls}}))

(defn evaluate-telemetry-alerts
  "Pure Sans-IO evaluator mapping `/statusz` or `ctl status` telemetry maps into deduplicated `:upsert` events."
  [status-snaps existing-snapshot opts]
  (let [thresholds (merge default-telemetry-thresholds (or (:thresholds opts) {}))
        now-ms (schema/long0 (:now-ms opts))
        actor (normalize-owner (or (:actor opts) :axiom))
        rate-limit-ms (long (or (:rate-limit-ms opts) (:rate-limit-ms thresholds)))
        prev-counters (or (:prev-counters opts) {})
        prev-ab-streak (or (:ab-streak opts) {})
        existing-by-id (into {} (map (fn [it] [(schema/kget it :item-id :id) it])) (or (:items existing-snapshot) []))
        per-node (mapv (fn [snap]
                         (let [nid (str (or (:node-id snap) (:node_id snap) "unknown"))]
                           (detect-node-alerts snap thresholds (get prev-counters nid) (get prev-ab-streak nid))))
                       (or status-snaps []))
        next-counters (into prev-counters (map (juxt :node-id :next-counters)) per-node)
        next-ab-streak (into prev-ab-streak (map (juxt :node-id :next-streak)) per-node)
        {:keys [events diagnostics]}
        (reduce
         (fn [acc [i cand]]
           (let [id (:item-id cand)
                 prev (get existing-by-id id)
                 within-window? (and prev (open-state? (:state prev))
                                     (< (- now-ms (schema/long0 (:last-ts-ms prev))) rate-limit-ms))]
             (if within-window?
               (update acc :diagnostics conj {:fx/type :fx/diagnose :reason :telemetry-alert-deduped :item-id id :actor actor})
               (update acc :events conj
                       {:event-id (str (name actor) "-auto-" now-ms "-" i)
                        :ts-ms (+ now-ms i)
                        :op :upsert
                        :item-id id
                        :fields {:kind (:kind cand) :title (:title cand) :state :backlog
                                 :priority (:priority cand) :owner :unowned :simon-go? false
                                 :blocked-by #{} :blocking-gates [:needs-triage]
                                 :evidence (:evidence cand) :next-action "Triage auto-filed telemetry alert"}}))))
         {:events [] :diagnostics []}
         (map-indexed vector (mapcat :alerts per-node)))]
    {:events events :diagnostics diagnostics :next-counters next-counters :next-ab-streak next-ab-streak}))

(defn step-telemetry-watcher
  "Stateful-boundary pure reducer honoring Poll-0 baseline-only seeding (`:telemetry-baseline-seeded`)."
  [watcher-state status-snaps existing-snapshot opts]
  (let [ws (or watcher-state {})
        actor (normalize-owner (or (:actor opts) :axiom))
        thresholds (merge default-telemetry-thresholds (or (:thresholds opts) {}))]
    (if-not (:seeded? ws)
      (let [per-node (mapv #(detect-node-alerts % thresholds nil nil) (or status-snaps []))
            seeded-counters (into {} (map (juxt :node-id :next-counters)) per-node)
            seeded-streak (into {} (map (juxt :node-id :next-streak)) per-node)]
        {:watcher-state {:seeded? true :prev-counters seeded-counters :ab-streak seeded-streak}
         :events []
         :diagnostics [{:fx/type :fx/diagnose :reason :telemetry-baseline-seeded
                        :actor actor :nodes (vec (sort (keys seeded-counters)))}]})
      (let [res (evaluate-telemetry-alerts status-snaps existing-snapshot
                                           (assoc opts :prev-counters (:prev-counters ws) :ab-streak (:ab-streak ws)))]
        {:watcher-state {:seeded? true :prev-counters (:next-counters res) :ab-streak (:next-ab-streak res)}
         :events (:events res)
         :diagnostics (:diagnostics res)}))))

;; =============================================================================
;; 6. Statusz Dashboard Telemetry Projection & Shared Web-App CSP Validator
;; =============================================================================

(def statusz-dashboard-schema
  "Canonical schema identifier for summarized Bitecho statusz telemetry."
  "bitecho/statusz-dashboard-v1")

(def default-alert-thresholds
  "Default operational warning thresholds mirrored across UI and pure Sans-IO evaluators."
  {:lag-p95-warn-ms 500
   :close-wait-warn 50
   :epoch-spread-warn 3
   :unattributed-ab-warn-pct 25.0})

(def min-statusz-timeout-ms "Lower bound (ms) for read-only `statusz` RPC timeouts." 500)
(def max-statusz-timeout-ms "Upper bound (ms) for read-only `statusz` RPC timeouts." 15000)
(def default-statusz-timeout-ms "Default (ms) for read-only `statusz` RPC timeouts." 4000)

(defn clamp-statusz-timeout-ms
  "Purely parses and clamps read-only `statusz` timeout_ms into `[500, 15000]` ms (default `4000`)."
  [raw]
  (let [parsed (cond
                 (number? raw) (when (platform/finite? raw) (long raw))
                 (string? raw) (let [s (str/trim raw)] (when (re-matches #"-?\d+" s) (platform/parse-long s 10)))
                 :else nil)]
    (if (some? parsed)
      (max min-statusz-timeout-ms (min max-statusz-timeout-ms parsed))
      default-statusz-timeout-ms)))

(defn- mget [m & ks]
  (when (map? m)
    (loop [rem ks]
      (when (seq rem)
        (let [k (first rem)]
          (cond
            (contains? m k) (get m k)
            (and (keyword? k) (contains? m (name k))) (get m (name k))
            (and (string? k) (contains? m (keyword k))) (get m (keyword k))
            :else (recur (rest rem))))))))

(defn- num-or-nil [v]
  (when (and (number? v) (not (platform/nan? v))) v))

(defn- nonneg-long [v]
  (if (number? v) (max 0 (long v)) 0))

(defn normalize-node-telemetry
  "Normalizes a raw `/statusz` or `ctl statusz` node response into a canonical pure telemetry record."
  [node-id raw-resp]
  (let [nid (str/trim (str (or node-id (mget raw-resp :node_id :node-id "node_id") "unknown")))]
    (if-not (map? raw-resp)
      {:ok? false :online? false :node-id nid :error :invalid-node-telemetry
       :diagnostics [{:fx/type :fx/diagnose :reason :invalid-node-telemetry :node-id nid}]}
      (let [wrapped (mget raw-resp :statusz "statusz")
            payload (if (map? wrapped) wrapped raw-resp)
            err (or (mget raw-resp :error "error") (mget payload :error "error"))
            online? (and (not (false? (mget raw-resp :ok "ok")))
                         (not (false? (mget payload :ok "ok")))
                         (nil? err)
                         (or (some? (mget payload :epoch "epoch"))
                             (some? (mget payload :finalized_epoch :finalized-epoch "finalized_epoch" "finalized-epoch"))
                             (some? (mget payload :role "role"))
                             (some? (mget payload :node_id :node-id "node_id"))))
            mem (or (mget payload :memory "memory") {})
            offheap (or (mget payload :off_heap_attribution :off-heap-attribution "off_heap_attribution" "off-heap-attribution") {})
            lat (or (mget payload :latency "latency") {})
            lag-obj (or (mget lat :event_loop_lag_ms :event-loop-lag-ms "event_loop_lag_ms" "event-loop-lag-ms") {})
            snap-obj (or (mget lat :snapshot_encode_ms :snapshot-encode-ms "snapshot_encode_ms" "snapshot-encode-ms") {})
            save-obj (or (mget lat :state_save_latency_ms :state-save-latency-ms "state_save_latency_ms" "state-save-latency-ms") {})
            ctl-obj (or (mget lat :ctl_latency_ms :ctl-latency-ms "ctl_latency_ms" "ctl-latency-ms") {})
            os-m (or (mget payload :os "os") {})
            sockets (or (mget os-m :sockets "sockets") {})
            cpu (or (mget os-m :cpu "cpu") {})
            os-thresh (or (mget os-m :thresholds "thresholds") {})
            disk (or (mget os-m :disk "disk") {})
            sec (or (mget payload :security_flags :security-flags "security_flags" "security-flags") {})
            def-m (or (mget payload :defense "defense") {})
            def-p2 (or (mget def-m :phase2 "phase2") {})
            pt (or (mget payload :passthrough "passthrough") {})
            st (or (mget payload :storage "storage") {})
            diags (or (mget payload :diagnostics "diagnostics") {})
            rt-diags (or (get-in diags [:runtime :diagnostics-counts])
                         (get-in diags ["runtime" "diagnostics-counts"]) {})
            epoch-raw (or (mget payload :finalized_epoch :finalized-epoch "finalized_epoch" "finalized-epoch")
                          (mget payload :epoch "epoch"))
            resolved-id (str/trim (str (or (mget payload :node_id :node-id "node_id") nid)))]
        {:ok? online?
         :online? online?
         :node-id resolved-id
         :role (some-> (mget payload :role "role") str)
         :leader (some-> (mget payload :leader "leader") str)
         :term (num-or-nil (mget payload :term "term"))
         :epoch (when (number? epoch-raw) (long epoch-raw))
         :healthy-peers (num-or-nil (mget payload :healthy "healthy"))
         :version (some-> (mget payload :version "version") str)
         :runtime (some-> (mget payload :runtime "runtime") str)
         :transport (str (or (mget raw-resp :transport "transport") (mget payload :transport "transport") "http"))
         :fallback? (boolean (or (mget raw-resp :fallback "fallback") (mget payload :fallback "fallback")))
         :fallback-cause (some-> (or (mget raw-resp :fallback_cause "fallback_cause")
                                     (mget payload :fallback_cause "fallback_cause")) str)
         :error (when-not online? (str (or err "offline-or-missing-telemetry")))
         :memory {:rss-bytes (nonneg-long (or (mget mem :rss-bytes :rss_bytes "rss-bytes" "rss_bytes") (mget mem :rss "rss")))
                  :heap-used-bytes (nonneg-long (mget mem :heap-used-bytes :heap_used_bytes "heap-used-bytes" "heap_used_bytes"))
                  :heap-total-bytes (nonneg-long (mget mem :heap-total-bytes :heap_total_bytes "heap-total-bytes" "heap_total_bytes"))
                  :array-buffers-bytes (nonneg-long (or (mget offheap :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes")
                                                        (mget mem :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes" "array-buffers-bytes")))
                  :unattributed-ab-pct (double (or (num-or-nil (mget offheap :unattributed_ab_pct :unattributed-ab-pct "unattributed_ab_pct")) 0.0))}
         :latency {:event-loop-lag-last-ms (nonneg-long (mget lag-obj :last "last"))
                   :event-loop-lag-p95-ms (nonneg-long (mget lag-obj :p95 "p95"))
                   :event-loop-lag-max-ms (nonneg-long (mget lag-obj :max "max"))
                   :snapshot-encode-p95-ms (nonneg-long (mget snap-obj :p95 "p95"))
                   :state-save-p95-ms (nonneg-long (mget save-obj :p95 "p95"))
                   :ctl-p95-ms (nonneg-long (mget ctl-obj :p95 "p95"))}
         :os {:cpu-usage-pct (double (or (num-or-nil (mget cpu :usage_pct :usage-pct "usage_pct")) 0.0))
              :cpu-steal-pct (double (or (num-or-nil (mget cpu :steal_pct :steal-pct "steal_pct")) 0.0))
              :close-wait (nonneg-long (mget sockets :close_wait :close-wait "close_wait" "close-wait"))
              :established (nonneg-long (mget sockets :established "established"))
              :time-wait (nonneg-long (mget sockets :time_wait :time-wait "time_wait" "time-wait"))
              :total-sockets (nonneg-long (mget sockets :total "total"))
              :open-fds (nonneg-long (mget os-m :open_fds :open-fds "open_fds"))
              :fd-limit-soft (nonneg-long (mget os-m :fd_limit_soft :fd-limit-soft "fd_limit_soft"))
              :fd-pressure? (true? (mget os-m :fd_pressure :fd-pressure "fd_pressure"))
              :disk-free-bytes (nonneg-long (mget disk :free_bytes :free-bytes "free_bytes"))
              :disk-total-bytes (nonneg-long (mget disk :total_bytes :total-bytes "total_bytes"))
              :threshold-flags (vec (keep (fn [[k v]] (when (true? v) (name k))) os-thresh))}
         :connections {:agent-conns-count (nonneg-long (mget offheap :agent_conns_count :agent-conns-count "agent_conns_count"))
                       :passthrough-active-pairs (nonneg-long (or (mget pt :active_pairs :active-pairs "active_pairs")
                                                                  (mget offheap :passthrough_active_pairs :passthrough-active-pairs "passthrough_active_pairs")))
                       :egress-bytes (nonneg-long (mget payload :egress_bytes :egress-bytes "egress_bytes"))
                       :pointer-count (nonneg-long (mget payload :pointer_count :pointer-count "pointer_count"))
                       :cache-entries (nonneg-long (mget st :cache_entries :cache-entries "cache_entries"))
                       :cache-bytes (nonneg-long (mget st :cache_bytes :cache-bytes "cache_bytes"))}
         :security {:sig-alg (some-> (mget sec :sig_alg :sig-alg "sig_alg") str)
                    :require-pqc? (true? (mget sec :require_pqc :require-pqc "require_pqc"))
                    :require-pqc-validator-qc? (true? (mget sec :require_pqc_validator_qc "require_pqc_validator_qc"))
                    :validator-pqc-qc-ready? (true? (mget sec :validator_pqc_qc_ready "validator_pqc_qc_ready"))}
         :defense {:pressure-state (some-> (mget def-m :pressure_state :pressure-state "pressure_state") str)
                   :active-bans (nonneg-long (mget def-m :active_bans :active-bans "active_bans"))
                   :relay-legs-active (nonneg-long (mget def-m :relay_legs_active :relay-legs-active "relay_legs_active"))
                   :pre-auth-challenged (nonneg-long (mget def-p2 :pre_auth_challenged "pre_auth_challenged"))}
         :runtime-diag-counts (into {} (keep (fn [[k v]] (when (number? v) [(if (keyword? k) (name k) (str k)) (long v)]))) rt-diags)
         :diagnostics (if online? [] [{:fx/type :fx/diagnose :reason :node-statusz-offline :node-id resolved-id}])}))))

(defn summarize-fleet-telemetry
  "Pure aggregator folding `[node-id raw-statusz]` pairs or normalized node maps into `{:ok? :schema :nodes :summary :alerts :diagnostics}`."
  ([node-entries] (summarize-fleet-telemetry node-entries {}))
  ([node-entries opts]
   (if-not (sequential? node-entries)
     {:ok? false :error :invalid-fleet-telemetry-input
      :diagnostics [{:fx/type :fx/diagnose :reason :invalid-fleet-telemetry-input}]}
     (let [thresh (merge default-alert-thresholds (or (:thresholds opts) {}))
           nodes (mapv (fn [entry]
                         (cond
                           (and (map? entry) (:schema entry)) entry
                           (and (vector? entry) (= 2 (count entry))) (normalize-node-telemetry (first entry) (second entry))
                           (map? entry) (normalize-node-telemetry (mget entry :node-id :node_id :id "node_id" "id") entry)
                           :else (normalize-node-telemetry "unknown" nil)))
                       node-entries)
           online-nodes (vec (filter :online? nodes))
           epochs (vec (keep :epoch online-nodes))
           max-epoch (when (seq epochs) (apply max epochs))
           min-epoch (when (seq epochs) (apply min epochs))
           spread (when (>= (count epochs) 2) (- max-epoch min-epoch))
           annotated-nodes (mapv (fn [n]
                                   (let [ep (:epoch n)]
                                     (assoc n :head-lag-epochs
                                            (when (and (:online? n) (some? max-epoch) (some? ep)) (- max-epoch ep)))))
                                 nodes)
           max-lag-p95 (reduce max 0 (map #(get-in % [:latency :event-loop-lag-p95-ms] 0) online-nodes))
           total-close-wait (reduce + 0 (map #(get-in % [:os :close-wait] 0) online-nodes))
           leader-node (or (some #(when (= "leader" (str/lower-case (str (:role %)))) %) online-nodes) (first online-nodes))
           leader-id (or (:node-id leader-node) (some-> (:leader leader-node) (str/replace #"^:" "")))
           alerts (cond-> []
                    (empty? online-nodes)
                    (conj {:severity :critical :code :fleet-unreachable :message "No fleet /statusz nodes reachable"})
                    (some (complement :online?) annotated-nodes)
                    (conj {:severity :warning :code :node-offline
                           :message (str "Offline nodes: " (str/join ", " (map :node-id (remove :online? annotated-nodes))))})
                    (and (some? spread) (> spread (long (:epoch-spread-warn thresh))))
                    (conj {:severity :warning :code :epoch-spread-high
                           :message (str "Epoch spread " spread " exceeds threshold " (:epoch-spread-warn thresh))})
                    (> max-lag-p95 (long (:lag-p95-warn-ms thresh)))
                    (conj {:severity :warning :code :event-loop-lag-high
                           :message (str "Peak event-loop p95 lag " max-lag-p95 " ms")})
                    (> total-close-wait (long (:close-wait-warn thresh)))
                    (conj {:severity :warning :code :close-wait-elevated
                           :message (str "Total CLOSE_WAIT sockets " total-close-wait)})
                    (some #(seq (get-in % [:os :threshold-flags])) online-nodes)
                    (conj {:severity :warning :code :os-threshold-triggered
                           :message "OS threshold alert triggered on one or more nodes"}))
           quorum-healthy? (and (>= (count online-nodes) 2) (some? spread)
                                (<= spread (long (:epoch-spread-warn thresh))))]
       {:ok? true
        :schema statusz-dashboard-schema
        :nodes annotated-nodes
        :summary {:total-nodes (count annotated-nodes)
                  :online-count (count online-nodes)
                  :offline-count (- (count annotated-nodes) (count online-nodes))
                  :quorum-healthy? quorum-healthy?
                  :leader-id leader-id
                  :max-epoch max-epoch
                  :min-epoch min-epoch
                  :epoch-spread spread
                  :max-lag-p95-ms max-lag-p95
                  :total-close-wait total-close-wait
                  :total-agent-conns (reduce + 0 (map #(get-in % [:connections :agent-conns-count] 0) online-nodes))
                  :total-passthrough-pairs (reduce + 0 (map #(get-in % [:connections :passthrough-active-pairs] 0) online-nodes))
                  :pqc-qc-ready-count (count (filter #(get-in % [:security :validator-pqc-qc-ready?]) online-nodes))}
        :alerts alerts
        :diagnostics (vec (mapcat :diagnostics annotated-nodes))}))))

(defn normalize-light-node-status
  "Pure normalizer projecting a read-only local browser light-node `status` MCP response for display."
  [raw-status]
  (if-not (map? raw-status)
    {:ok? false :connected? false :error :invalid-light-node-status
     :diagnostics [{:fx/type :fx/diagnose :reason :invalid-light-node-status}]}
    (let [acct (or (mget raw-status :account "account") {})
          peers (or (mget raw-status :peers "peers") {})
          sync-m (or (mget raw-status :sync "sync") {})
          sec (or (mget raw-status :security_flags :security-flags "security_flags" "security-flags") {})
          mem (or (mget raw-status :memory "memory") {})
          lat (or (mget raw-status :latency "latency") {})
          offheap (or (mget raw-status :off_heap_attribution :off-heap-attribution "off_heap_attribution") {})
          st (or (mget raw-status :storage "storage") {})
          diags (or (mget raw-status :diagnostics "diagnostics") {})
          top-diags (->> diags
                         (keep (fn [[k v]] (when (number? v) [(if (keyword? k) (name k) (str k)) (long v)])))
                         (filter (fn [[_ v]] (pos? v)))
                         (sort-by (fn [[k v]] [(- v) k]))
                         (take 12)
                         vec)]
      {:ok? (not (false? (mget raw-status :ok "ok")))
       :connected? (boolean (mget raw-status :connected "connected"))
       :transport-healthy? (boolean (mget raw-status :transport_healthy :transport-healthy "transport_healthy"))
       :phase (some-> (mget raw-status :phase "phase") str)
       :version (some-> (mget raw-status :version "version") str)
       :runtime (some-> (mget raw-status :runtime "runtime") str)
       :pubkey (some-> (mget raw-status :pubkey "pubkey") str)
       :principal-id (some-> (mget sec :principal_id :principal-id "principal_id") str)
       :sig-alg (some-> (mget sec :sig_alg :sig-alg "sig_alg") str)
       :require-pqc? (true? (mget sec :require_pqc :require-pqc "require_pqc"))
       :finalized-epoch (num-or-nil (or (mget raw-status :finalized_epoch :finalized-epoch "finalized_epoch")
                                        (mget sync-m :finalized_epoch "finalized_epoch")))
       :sync-stalled? (true? (or (mget sync-m :stalled "stalled") (mget raw-status :stalled "stalled")))
       :balance (nonneg-long (mget acct :balance "balance"))
       :spendable (nonneg-long (mget acct :spendable "spendable"))
       :seq (nonneg-long (mget acct :seq "seq"))
       :peers-open (nonneg-long (mget peers :open_count "open_count"))
       :p2p-open (nonneg-long (mget peers :p2p_open_count "p2p_open_count"))
       :session-open (nonneg-long (mget peers :session_open_count "session_open_count"))
       :subscribed-subnets (vec (map str (or (mget raw-status :subscribed_subnets :subscribed-subnets "subscribed_subnets") [])))
       :memory {:rss-bytes (nonneg-long (or (mget mem :rss_bytes "rss_bytes") (mget mem :rss-bytes "rss-bytes")))
                :heap-used-bytes (nonneg-long (mget mem :heap_used_bytes "heap_used_bytes"))
                :unattributed-ab-pct (double (or (num-or-nil (mget offheap :unattributed_ab_pct "unattributed_ab_pct")) 0.0))}
       :latency {:event-loop-lag-p95-ms (nonneg-long (get-in lat [:event_loop_lag_ms :p95] (get-in lat ["event_loop_lag_ms" "p95"] 0)))
                 :ctl-p95-ms (nonneg-long (get-in lat [:ctl_latency_ms :p95] (get-in lat ["ctl_latency_ms" "p95"] 0)))}
       :storage {:cache-entries (nonneg-long (mget st :cache_entries "cache_entries"))
                 :cache-bytes (nonneg-long (mget st :cache_bytes "cache_bytes"))}
       :top-diagnostics top-diags
       :diagnostics []})))

(def ^:private forbidden-cdn-patterns
  [#"(?i)cdn\.jsdelivr\.net" #"(?i)unpkg\.com" #"(?i)cdnjs\.cloudflare\.com"
   #"(?i)fonts\.googleapis\.com" #"(?i)fonts\.gstatic\.com"
   #"(?i)ajax\.googleapis\.com" #"(?i)esm\.sh"])

(def ^:private forbidden-js-sinks
  [#"\beval\s*\(" #"\bnew\s+Function\s*\(" #"\.innerHTML\b" #"\.outerHTML\b"
   #"\.insertAdjacentHTML\b" #"document\.write\s*\("
   #"\bkeystore\b" #"\bprivateKey\b" #"\bpassphrase\b"])

(defn validate-web-app-csp
  "Shared pure Rule 6 security validator for network-hosted `web/app/*` bundles."
  [html-str js-str css-str {:keys [app csp-tokens bridge-tokens auth-tokens auth-violation]}]
  (let [html (or html-str "")
        js (or js-str "")
        combined (str html "\n" js "\n" (or css-str ""))
        violations (cond-> []
                     (not (every? #(str/includes? html %) csp-tokens)) (conj :missing-strict-csp-meta)
                     (some #(re-find % combined) forbidden-cdn-patterns) (conj :external-cdn-url-detected)
                     (re-find #"(?i)<script[^>]*>[^<]+</script>" html) (conj :inline-script-detected)
                     (some #(re-find % js) forbidden-js-sinks) (conj :unsafe-js-sink-or-secret-ref)
                     (not (every? #(str/includes? js %) bridge-tokens)) (conj :missing-readonly-mcp-bridge)
                     (re-find #"postMessage\s*\([^)]*,\s*[\"']\*[\"']\s*\)" js) (conj :wildcard-postmessage-origin)
                     (not (every? #(str/includes? js %) auth-tokens)) (conj auth-violation))]
    {:ok? (empty? violations)
     :violations violations
     :diagnostics (mapv (fn [v] {:fx/type :fx/diagnose :reason v :app app}) violations)}))

(defn validate-statusz-app-csp
  "Pure Rule 6 security validator for `web/app/statusz/{index.html,statusz.js,statusz.css}`."
  [html-str js-str css-str]
  (validate-web-app-csp
   html-str js-str css-str
   {:app "web/app/statusz"
    :csp-tokens ["Content-Security-Policy" "default-src 'none'" "script-src 'self'" "style-src 'self'" "base-uri 'none'" "form-action 'none'"]
    :bridge-tokens ["bitecho-mcp-v1" "bitecho_ctl" "\"statusz\"" "\"status\""]
    :auth-tokens ["ev.source !== window.parent" "getRandomValues"]
    :auth-violation :missing-bridge-auth-checks}))

;; =============================================================================
;; 7. Tracker Dashboard Analytics, Live Pinned Fold, & Soak/Fleet-Roll Summary
;; =============================================================================

(def dashboard-stats-schema
  "Canonical schema identifier for computed tracker dashboard analytics."
  "bitecho/tracker-dashboard-stats-v1")

(def ^:private ms-per-day 86400000)

(defn- item-closed-ms [item]
  (when (= :closed (:state item))
    (or (get-in item [:stage-ts :closed]) (:last-ts-ms item))))

(defn- item-blocked? [item]
  (and (not (contains? terminal-states (:state item)))
       (boolean (or (seq (:blocked-by item)) (= :blocked (:state item))))))

(defn- item-waiting-on-simon? [item]
  (and (not (contains? terminal-states (:state item)))
       (contains? (set (:waiting-on item)) :simon)))

(defn- sort-items-priority [items]
  (->> items (sort-by (fn [item] [(get priority-rank (:priority item) 9) (str (:item-id item))])) vec))

(defn- freq-map [coll]
  (reduce (fn [acc k] (update acc (if (nil? k) :unassigned k) schema/inc0)) {} coll))

(defn- gate-name-str [g]
  (cond (keyword? g) (name g) (string? g) (str/trim g) (some? g) (str g) :else ""))

(def soak-blocking-gate-pattern
  "Matches blocking gates indicating a soak window or core/validator/relay/canary fleet roll."
  #"(?i)(?:soak|fleet[-_\s]?roll|canary|validator[-_\s]?roll|relay[-_\s]?roll|core[-_\s]?roll)")

(def valid-soak-filter-modes
  "Allowed soak-safety filter modes for `filter-items-by-soak-mode`."
  #{:all :soak-safe :soak-blocked})

(defn extract-soak-blocking-gates
  "Returns vector of normalized blocking-gate strings that mark an item soak- or fleet-roll-blocked."
  [item]
  (->> (or (:blocking-gates item) [])
       (map gate-name-str)
       (filter #(and (not (str/blank? %)) (re-find soak-blocking-gate-pattern %)))
       vec))

(defn classify-soak-safety-map
  "Purely classifies each tracker item by `:item-id` into `:terminal`, `:soak-safe`, or `:soak-blocked`."
  [items]
  (let [item-vec (vec (or items []))
        init-cls (reduce
                  (fn [acc item]
                    (let [id (:item-id item)
                          gates (extract-soak-blocking-gates item)]
                      (assoc acc id
                             (cond
                               (contains? terminal-states (:state item))
                               {:soak-status :terminal :reason :terminal :gates [] :blocked-by-soak []}
                               (true? (:soak-safe? item))
                               {:soak-status :soak-safe :reason :explicit-soak-safe :gates [] :blocked-by-soak []}
                               (false? (:soak-safe? item))
                               {:soak-status :soak-blocked :reason :explicit-soak-blocked :gates gates :blocked-by-soak []}
                               (seq gates)
                               {:soak-status :soak-blocked :reason :soak-gate :gates gates :blocked-by-soak []}
                               :else
                               {:soak-status :soak-safe :reason :unblocked-during-soak :gates [] :blocked-by-soak []}))))
                  {}
                  item-vec)
        open-items (vec (remove #(contains? terminal-states (:state %)) item-vec))
        max-iters (inc (count open-items))]
    (loop [cls init-cls iters 0]
      (if (>= iters max-iters)
        cls
        (let [blocked-ids (into #{} (keep (fn [[id info]] (when (= :soak-blocked (:soak-status info)) id))) cls)
              [next-cls changed?]
              (reduce
               (fn [[acc ch?] item]
                 (let [id (:item-id item)
                       cur (get acc id)]
                   (if (and (= :soak-safe (:soak-status cur)) (not (true? (:soak-safe? item))))
                     (let [hit-deps (->> (or (:blocked-by item) []) (map str) (filter blocked-ids) distinct sort vec)]
                       (if (seq hit-deps)
                         [(assoc acc id {:soak-status :soak-blocked :reason :transitive-soak-dep
                                         :gates [] :blocked-by-soak hit-deps})
                          true]
                         [acc ch?]))
                     [acc ch?])))
               [cls false]
               open-items)]
          (if changed? (recur next-cls (inc iters)) next-cls))))))

(defn filter-items-by-soak-mode
  "Purely filters tracker `items` by `mode` (`:all`, `:soak-safe`, `:soak-blocked`)."
  [items mode]
  (if-not (contains? valid-soak-filter-modes mode)
    {:ok? false :error :invalid-soak-filter-mode
     :diagnostics [{:fx/type :fx/diagnose :reason :invalid-soak-filter-mode :mode mode}]}
    (let [item-vec (vec (or items []))
          cls (classify-soak-safety-map item-vec)
          filtered (case mode
                     :all item-vec
                     :soak-safe (vec (filter #(= :soak-safe (get-in cls [(:item-id %) :soak-status])) item-vec))
                     :soak-blocked (vec (filter #(= :soak-blocked (get-in cls [(:item-id %) :soak-status])) item-vec)))]
      {:ok? true :mode mode :items filtered :classifications cls :diagnostics []})))

(defn compute-dashboard-stats
  "Purely computes open/terminal counts, breakdowns, queues, and N-day closed velocity from `bitecho/tracker-v1`."
  ([snapshot] (compute-dashboard-stats snapshot {}))
  ([snapshot {:keys [now-ms window-days] :or {window-days 7}}]
   (if (or (not (map? snapshot))
           (not= "bitecho/tracker-v1" (:schema snapshot))
           (not (sequential? (:items snapshot))))
     {:ok? false :error :invalid-tracker-snapshot
      :diagnostics [{:fx/type :fx/diagnose :reason :invalid-tracker-snapshot
                     :schema (when (map? snapshot) (:schema snapshot))}]}
     (let [items (vec (:items snapshot))
           eff-now (long (or now-ms (:updated-at-ms snapshot) 0))
           win-days (max 1 (long window-days))
           day-end (+ eff-now 1)
           win-start (- day-end (* win-days ms-per-day))
           day-24h-start (- day-end ms-per-day)
           open-items (vec (remove #(contains? terminal-states (:state %)) items))
           terminal-items (vec (filter #(contains? terminal-states (:state %)) items))
           closed-items (vec (filter #(= :closed (:state %)) items))
           active-items (vec (filter #(contains? active-states (:state %)) open-items))
           blocked-items (sort-items-priority (filter item-blocked? open-items))
           waiting-simon (sort-items-priority (filter item-waiting-on-simon? open-items))
           soak-cls (classify-soak-safety-map items)
           closed-24h (count (filter #(when-let [ts (item-closed-ms %)] (and (>= ts day-24h-start) (<= ts eff-now))) closed-items))
           daily-closed (vec
                         (for [d (range (dec win-days) -1 -1)]
                           (let [bucket-start (- day-end (* (inc d) ms-per-day))
                                 bucket-end (- day-end (* d ms-per-day))
                                 cnt (count (filter #(when-let [ts (item-closed-ms %)] (and (>= ts bucket-start) (< ts bucket-end)))
                                                    closed-items))]
                             {:days-ago d :bucket-start-ms bucket-start :bucket-end-ms bucket-end :count cnt})))
           closed-win (reduce + 0 (map :count daily-closed))
           recent-closed (->> closed-items (filter item-closed-ms) (sort-by item-closed-ms #(compare %2 %1)) (take 15) vec)
           waiting-freqs (reduce (fn [acc it] (reduce #(update %1 %2 schema/inc0) acc (set (:waiting-on it)))) {} open-items)]
       {:ok? true
        :schema dashboard-stats-schema
        :updated-at-ms (:updated-at-ms snapshot)
        :updated-by (:updated-by snapshot)
        :event-count (schema/long0 (:event-count snapshot))
        :actors (vec (or (:actors snapshot) []))
        :sweep-counter (:sweep-counter snapshot)
        :total-items (count items)
        :open-count (count open-items)
        :terminal-count (count terminal-items)
        :closed-count (count closed-items)
        :active-count (count active-items)
        :blocked-count (count blocked-items)
        :soak-safe-count (count (filter #(= :soak-safe (get-in soak-cls [(:item-id %) :soak-status])) open-items))
        :soak-blocked-count (count (filter #(= :soak-blocked (get-in soak-cls [(:item-id %) :soak-status])) open-items))
        :waiting-on-simon-count (count waiting-simon)
        :simon-go-count (count (filter :simon-go? open-items))
        :by-state (freq-map (map :state items))
        :open-by-priority (freq-map (map :priority open-items))
        :open-by-group (freq-map (map :group open-items))
        :open-by-owner (freq-map (map :owner open-items))
        :open-by-waiting-on waiting-freqs
        :waiting-on-simon waiting-simon
        :blocked-items blocked-items
        :velocity {:window-days win-days
                   :window-start-ms win-start
                   :closed-24h closed-24h
                   :closed-7d closed-win
                   :closed-per-day (/ (double closed-win) (double win-days))
                   :daily-closed daily-closed
                   :recent-closed recent-closed}
        :diagnostics []}))))

(def max-tracker-query-chars
  "Maximum character length for a serialized EDN Datalog query accepted over the bridge."
  4096)

(defn advance-actor-high-water-seqs
  "Pure monotonic high-water tracker updating `prev-seqs` (`{pinned-88hex-pubkey -> max-verified-seq}`)."
  [prev-seqs actor-freshness]
  (reduce-kv
   (fn [acc actor info]
     (let [s (:seq info)
           pk (schema/normalize-hex (or (:authority info) (get canonical-actor-pubkeys actor)))]
       (if (and (true? (:verified? info)) (number? s) pk)
         (let [cur (schema/kget acc pk actor)]
           (assoc acc pk (if (number? cur) (max (long cur) (long s)) (long s))))
         acc)))
   (or prev-seqs {})
   (or actor-freshness {})))

(defn live-fold-pinned-actor-logs
  "Pure Sans-IO multi-actor live fold & optional `clj-datalog` query (`ARTIFACT-DATALOG-QUERY`)."
  ([fetched-entries] (live-fold-pinned-actor-logs fetched-entries {}))
  ([fetched-entries {:keys [pinned-pubkeys prev-seqs query now-ms
                            finalized-epoch max-chain-epoch prev-marker-epochs]}]
   (let [pins (or pinned-pubkeys canonical-actor-pubkeys)
         prev-map (or prev-seqs {})
         {:keys [valid-logs freshness diags]}
         (reduce
          (fn [acc entry]
            (let [actor (kw-or-nil (:actor entry))
                  expected-pk (schema/normalize-hex (get pins actor))
                  actual-pk (schema/normalize-hex (:authority entry))
                  log (:log entry)
                  seq-num (when (number? (or (:seq entry) (:seq log)))
                            (long (or (:seq entry) (:seq log))))
                  prev-seq (let [raw-prev (schema/kget prev-map expected-pk actor)]
                             (when (number? raw-prev) (long raw-prev)))
                  base-fresh {:actor actor :seq seq-num :cid (:cid entry) :authority actual-pk
                              :event-count (if (and (map? log) (sequential? (:events log)))
                                             (count (:events log)) 0)}
                  prior-seen? (some? prev-seq)]
              (cond
                (and actor (contains? optional-actor-paths (name actor))
                     (true? (:optional? entry)) (true? (:missing? entry))
                     (nil? (:authority entry)) (nil? (:log entry)))
                (cond
                  prior-seen?
                  (-> acc
                      (update :diags conj {:fx/type :fx/diagnose :reason :tracker-actor-seq-rollback
                                           :actor actor :prev-seq prev-seq :actual-seq nil})
                      (assoc-in [:freshness actor]
                                (assoc base-fresh :optional? true :missing? true :verified? false :error :tracker-actor-seq-rollback)))
                  (not (optional-actor-tolerated? actor now-ms false))
                  (-> acc
                      (update :diags conj {:fx/type :fx/diagnose :reason :optional-actor-tolerance-expired
                                           :actor actor :expiry-ms optional-actor-expiry-ms
                                           :now-ms (when (some? now-ms) (long now-ms))})
                      (assoc-in [:freshness actor]
                                (assoc base-fresh :optional? true :missing? true :verified? false :error :optional-actor-tolerance-expired)))
                  :else
                  (-> acc
                      (update :diags conj {:fx/type :fx/diagnose :severity :warning :reason :optional-actor-log-absent
                                           :actor actor :expiry-ms optional-actor-expiry-ms})
                      (assoc-in [:freshness actor] (assoc base-fresh :optional? true :missing? true :verified? false))))

                (or (nil? actor) (nil? expected-pk))
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose :reason :tracker-actor-unpinned :actor actor})
                    (assoc-in [:freshness (or actor :unknown)] (assoc base-fresh :verified? false :error :tracker-actor-unpinned)))

                (not= actual-pk expected-pk)
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose :reason :tracker-actor-authority-mismatch
                                         :actor actor :expected-authority expected-pk :actual-authority actual-pk})
                    (assoc-in [:freshness actor] (assoc base-fresh :verified? false :error :tracker-actor-authority-mismatch)))

                (or (not (map? log)) (not (sequential? (:events log))))
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose :reason :tracker-actor-log-invalid :actor actor})
                    (assoc-in [:freshness actor] (assoc base-fresh :verified? false :error :tracker-actor-log-invalid)))

                (not= (kw-or-nil (:actor log)) actor)
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose :reason :tracker-actor-id-mismatch
                                         :actor actor :log-actor (:actor log)})
                    (assoc-in [:freshness actor] (assoc base-fresh :verified? false :error :tracker-actor-id-mismatch)))

                (and (some? prev-seq) (or (nil? seq-num) (< seq-num prev-seq)))
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose :reason :tracker-actor-seq-rollback
                                         :actor actor :prev-seq prev-seq :actual-seq seq-num})
                    (assoc-in [:freshness actor] (assoc base-fresh :verified? false :error :tracker-actor-seq-rollback)))

                :else
                (-> acc
                    (update :valid-logs conj log)
                    (assoc-in [:freshness actor] (assoc base-fresh :verified? true))))))
          {:valid-logs [] :freshness {} :diags []}
          (or fetched-entries []))]
     (if (empty? valid-logs)
       {:ok? false :error :no-verified-actor-logs :snapshot nil :actor-freshness freshness
        :diagnostics (conj diags {:fx/type :fx/diagnose :reason :no-verified-actor-logs})}
       (let [folded-res (fold-actor-logs
                         valid-logs
                         (cond-> {:pinned-pubkeys pins}
                           (some? finalized-epoch) (assoc :finalized-epoch finalized-epoch)
                           (some? max-chain-epoch) (assoc :max-chain-epoch max-chain-epoch)
                           (some? prev-marker-epochs) (assoc :prev-marker-epochs prev-marker-epochs)))
             folded (or (:snapshot folded-res) {})
             eff-now (long (or now-ms (:updated-at-ms folded) 0))
             snapshot (assoc folded
                             :schema "bitecho/tracker-v1"
                             :updated-at-ms eff-now
                             :updated-by :live-browser-fold
                             :actor-log-cids (into {} (keep (fn [[a f]] (when (and (:verified? f) (:cid f)) [a (:cid f)]))) freshness))
             stats (compute-dashboard-stats snapshot {:now-ms eff-now})
             q-res (when (some? query) (query-tracker snapshot query))
             q-err? (and (map? q-res) (false? (:ok? q-res)))
             q-rows (when (and (some? query) (not q-err?)) (vec (or (:results q-res) q-res)))
             all-diags (cond-> (into (vec diags) (or (:diagnostics folded-res) []))
                         (and q-err? (:diagnose q-res)) (conj (:diagnose q-res)))]
         (cond-> {:ok? (not q-err?) :snapshot snapshot :stats stats :actor-freshness freshness :diagnostics all-diags}
           (some? q-rows) (assoc :query-rows q-rows)
           q-err? (assoc :error (:error q-res))))))))

(defn validate-tracker-app-csp
  "Pure Rule 6 security gate for the network-hosted Tracker Dashboard bundle."
  [html-str js-str css-str]
  (validate-web-app-csp
   html-str js-str css-str
   {:app "web/app/tracker"
    :csp-tokens ["Content-Security-Policy" "default-src 'none'" "script-src 'self'" "style-src 'self'"]
    :bridge-tokens ["bitecho_storage" "artifact_get" "bitecho-mcp-v1"]
    :auth-tokens ["ev.source !== window.parent" "getRandomValues" "MAX_EDN_DEPTH" "SHA-256"]
    :auth-violation :missing-bridge-auth-or-edn-bounds}))

(def soak-and-roll-schema
  "Canonical schema identifier for computed Active Soaks & Fleet Roll summary."
  "bitecho/tracker-soak-roll-v1")

(defn parse-soak-duration-ms
  "Purely parses a soak duration hint (`72h`, `24h`, `3m`, `7d`) into milliseconds."
  [s]
  (when (string? s)
    (when-let [[_ num-str unit-str] (re-find #"(?i)(?:^|[^0-9a-z])(\d+)\s*(d|h|hr|hrs|hour|hours|m|min|mins|minute|minutes)(?:$|[^0-9a-z])" s)]
      (let [n (platform/parse-long num-str 10)
            u (str/lower-case unit-str)]
        (when (pos? n)
          (cond
            (= u "d") (* n 86400000)
            (str/starts-with? u "h") (* n 3600000)
            (str/starts-with? u "m") (* n 60000)
            :else nil))))))

(defn- leap-year? [y]
  (or (zero? (mod y 400)) (and (zero? (mod y 4)) (pos? (mod y 100)))))

(defn- days-in-month [y m]
  (case m (1 3 5 7 8 10 12) 31 (4 6 9 11) 30 2 (if (leap-year? y) 29 28) 0))

(defn parse-soak-deadline-ms
  "Purely parses an explicit UTC ISO-8601 deadline timestamp embedded in a soak gate/text into epoch ms."
  [s]
  (when (string? s)
    (when-let [[_ y-s mo-s d-s h-s mi-s sec-s ms-s]
               (re-find #"(?i)(\d{4})-(\d{2})-(\d{2})t(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?z" s)]
      (let [y (platform/parse-long y-s 10)
            mo (platform/parse-long mo-s 10)
            d (platform/parse-long d-s 10)
            h (platform/parse-long h-s 10)
            mi (platform/parse-long mi-s 10)
            sec (if sec-s (platform/parse-long sec-s 10) 0)
            ms (if ms-s (platform/parse-long (str ms-s (subs "000" (count ms-s))) 10) 0)]
        (when (and (<= 1970 y 9999) (<= 1 mo 12) (<= 1 d (days-in-month y mo))
                   (<= 0 h 23) (<= 0 mi 59) (<= 0 sec 59) (<= 0 ms 999))
          (platform/utc-millis y mo d h mi sec ms))))))

(defn extract-soak-gates
  "Returns vector of normalized soak-related blocking gate strings from tracker `item`."
  [item]
  (->> (or (:blocking-gates item) []) (map gate-name-str)
       (filter #(and (not (str/blank? %)) (re-find #"(?i)soak" %))) vec))

(defn extract-non-soak-gates
  "Returns vector of normalized non-soak blocking gate strings from tracker `item`."
  [item]
  (->> (or (:blocking-gates item) []) (map gate-name-str)
       (filter #(and (not (str/blank? %)) (not (re-find #"(?i)soak" %)))) vec))

(defn- normalize-roll-pointer [m]
  (when (map? m)
    (let [cid (or (:code-target-cid m) (get m "code-target-cid")
                  (:light-node-cid m) (get m "light-node-cid"))]
      {:target-version (schema/kget m :target-version "target-version")
       :seq (when-let [s (schema/kget m :seq "seq")] (long s))
       :activate-at-epoch (when-let [e (schema/kget m :activate-at-epoch "activate-at-epoch")] (long e))
       :code-target-cid (when (string? cid) (schema/lower-trim cid))
       :full-node-cid (when-let [f (schema/kget m :full-node-cid "full-node-cid")] (schema/lower-trim (str f)))
       :browser-cid (when-let [b (schema/kget m :browser-cid "browser-cid")] (schema/lower-trim (str b)))})))

(defn compute-soak-and-roll-summary
  "Pure Sans-IO summary of soak-gated tracker items and fleet/web-app release roll status."
  ([snapshot] (compute-soak-and-roll-summary snapshot {}))
  ([snapshot {:keys [now-ms active-roll canary-roll web-release]}]
   (if (or (not (map? snapshot))
           (not= "bitecho/tracker-v1" (:schema snapshot))
           (not (sequential? (:items snapshot))))
     {:ok? false :error :invalid-tracker-snapshot
      :diagnostics [{:fx/type :fx/diagnose :reason :invalid-tracker-snapshot
                     :schema (when (map? snapshot) (:schema snapshot))}]}
     (let [eff-now (long (or now-ms (:updated-at-ms snapshot) 0))
           open-items (remove #(contains? terminal-states (:state %)) (:items snapshot))
           raw-soaks (->> open-items
                          (keep (fn [item]
                                  (let [sg (extract-soak-gates item)]
                                    (when (seq sg)
                                      (let [non-sg (extract-non-soak-gates item)
                                            [explicit-deadline-ms explicit-deadline-source]
                                            (if (number? (:soak-end-ms item))
                                              [(long (:soak-end-ms item)) :soak-end-ms]
                                              (when-let [ts (some parse-soak-deadline-ms sg)]
                                                [ts :gate-iso-deadline]))
                                            raw-target-ms (or (when (number? (:soak-target-ms item)) (long (:soak-target-ms item)))
                                                              (some parse-soak-duration-ms sg)
                                                              (parse-soak-duration-ms (:next-action item))
                                                              (parse-soak-duration-ms (:title item)))
                                            [fallback-started-ms fallback-start-source]
                                            (cond
                                              (number? (:soak-start-ms item)) [(long (:soak-start-ms item)) :soak-start-ms]
                                              (number? (get-in item [:stage-ts :verifying])) [(long (get-in item [:stage-ts :verifying])) :verifying]
                                              (number? (get-in item [:stage-ts :implementing])) [(long (get-in item [:stage-ts :implementing])) :implementing]
                                              (number? (get-in item [:stage-ts :opened])) [(long (get-in item [:stage-ts :opened])) :opened]
                                              (number? (:last-ts-ms item)) [(long (:last-ts-ms item)) :last-ts-ms]
                                              :else [eff-now :fallback-now])
                                            [started-ms start-source]
                                            (if (and (some? explicit-deadline-ms) (not (number? (:soak-start-ms item)))
                                                     (some? raw-target-ms) (pos? raw-target-ms))
                                              [(max 0 (- explicit-deadline-ms raw-target-ms)) :derived-from-deadline]
                                              [fallback-started-ms fallback-start-source])
                                            target-ms (or (when (and (some? raw-target-ms) (pos? raw-target-ms)) raw-target-ms)
                                                          (when (and (some? explicit-deadline-ms) (> explicit-deadline-ms started-ms))
                                                            (- explicit-deadline-ms started-ms)))
                                            [deadline-ms deadline-source]
                                            (cond
                                              (some? explicit-deadline-ms) [explicit-deadline-ms explicit-deadline-source]
                                              (and (some? target-ms) (pos? target-ms)) [(+ started-ms target-ms) :derived-from-start-and-target]
                                              :else [nil :none])
                                            elapsed-ms (max 0 (- eff-now started-ms))
                                            soak-elapsed? (boolean (and (some? deadline-ms) (<= deadline-ms eff-now)))
                                            remaining-ms (when (some? deadline-ms) (max 0 (- deadline-ms eff-now)))
                                            overdue-ms (if soak-elapsed? (max 0 (- eff-now deadline-ms)) 0)
                                            progress-pct (cond
                                                           soak-elapsed? 100
                                                           (and (some? target-ms) (pos? target-ms))
                                                           (min 99 (max 0 (int (platform/floor (* 100.0 (/ (double elapsed-ms) (double target-ms)))))))
                                                           :else 0)]
                                        {:item-id (:item-id item) :title (:title item) :priority (:priority item)
                                         :owner (:owner item) :state (:state item) :soak-gates sg :non-soak-gates non-sg
                                         :started-at-ms started-ms :soak-start-source start-source
                                         :deadline-ms deadline-ms :deadline-source deadline-source
                                         :target-ms target-ms :elapsed-ms elapsed-ms :remaining-ms remaining-ms
                                         :overdue-ms overdue-ms :progress-pct progress-pct
                                         :soak-status (cond soak-elapsed? :awaiting-disposition
                                                            (and (some? remaining-ms) (pos? remaining-ms)) :soaking
                                                            :else :unbounded)
                                         :disposition-required? soak-elapsed?
                                         :next-action (:next-action item)})))))
                          vec)
           active-soaks (->> raw-soaks (remove :disposition-required?)
                             (sort-by (fn [s] [(get priority-rank (:priority s) 9)
                                               (or (:remaining-ms s) 9223372036854775807)
                                               (str (:item-id s))])) vec)
           elapsed-soaks (->> raw-soaks (filter :disposition-required?)
                              (sort-by (fn [s] [(get priority-rank (:priority s) 9)
                                                (- (long (:overdue-ms s)))
                                                (str (:item-id s))])) vec)
           norm-active (normalize-roll-pointer active-roll)
           norm-canary (normalize-roll-pointer canary-roll)
           roll-status (cond
                         (or (nil? norm-active) (nil? norm-canary)) :unavailable
                         (or (and (some? (:code-target-cid norm-active)) (some? (:code-target-cid norm-canary))
                                  (not= (:code-target-cid norm-active) (:code-target-cid norm-canary)))
                             (and (number? (:seq norm-active)) (number? (:seq norm-canary))
                                  (> (long (:seq norm-canary)) (long (:seq norm-active)))))
                         :canary-in-flight
                         :else :synced)
           elapsed-diags (mapv (fn [s]
                                 {:fx/type :fx/diagnose :reason :soak-elapsed-awaiting-disposition
                                  :item-id (:item-id s) :overdue-ms (:overdue-ms s)
                                  :soak-gates (:soak-gates s) :non-soak-gates (:non-soak-gates s)})
                               elapsed-soaks)
           diags (cond-> elapsed-diags
                   (= :unavailable roll-status)
                   (conj {:fx/type :fx/diagnose :reason :fleet-roll-pointers-unavailable
                          :has-active? (some? norm-active) :has-canary? (some? norm-canary)}))
           norm-web (when (map? web-release)
                      {:version (schema/kget web-release :version "version")
                       :seq (when-let [s (schema/kget web-release :seq "seq")] (long s))
                       :pointer-seq (when-let [ps (schema/kget web-release :pointer-seq "pointer-seq")] (long ps))
                       :published-at-ms (when-let [ts (schema/kget web-release :published-at-ms "published-at-ms")] (long ts))
                       :cid (schema/kget web-release :cid "cid")})]
       {:ok? true
        :schema soak-and-roll-schema
        :now-ms eff-now
        :active-soak-count (count active-soaks)
        :active-soaks active-soaks
        :elapsed-soak-count (count elapsed-soaks)
        :elapsed-soaks elapsed-soaks
        :all-soaks (into active-soaks elapsed-soaks)
        :fleet-roll {:active norm-active :canary norm-canary
                     :roll-status roll-status :canary-in-flight? (= :canary-in-flight roll-status)}
        :web-release norm-web
        :diagnostics diags}))))
