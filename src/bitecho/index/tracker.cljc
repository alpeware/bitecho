(ns bitecho.index.tracker
  "Pure Sans-IO `.cljc` Network-Native Proposal, Issue & Backlog Lifecycle Tracker
   (`TRACKER-DATALOG-MODULE`).

   Architecture (Axiom seqs 1725/1727/1728/1730):
   - Per-actor signed transition logs (`bitecho.org/dev` -> `plans/tracker/actors/<agent>.edn`)
     avoid multi-writer pointer-authority forks.
   - `fold-actor-logs` deterministically folds all actor logs ordered by
     `[:ts-ms :actor :event-id]` (last-write-wins per `:item-id`), enforcing the
     strict `:closed` invariant (non-empty `:evidence` AND empty `:blocking-gates`)
     and emitting counted `:diagnose` maps for every rejected transition (Rule 5).
   - `tracker->db` projects the folded snapshot into an ephemeral in-memory
     `clj-datalog` derived read index (`BIP-034` pattern — never persisted), enabling
     native Datalog queries via `query-tracker` and `open-bips`.
   - `actionable-queue` derives the deterministic next-work queue.
   - `render-markdown` renders deterministic human-readable `plans/tracker.md`.
   - `evaluate-telemetry-alerts` evaluates `/statusz` / `ctl status` telemetry into
     deduplicated `AUTO-<SIGNAL>-<NODE>` actor-log events."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [datalog.index :as idx]
            [datalog.query :as dq]))

;; =============================================================================
;; 1. Canonical Schema & Normalization
;; =============================================================================

(def known-states
  "Known lifecycle states. State is data: unknown keyword states are kept
   as open-ish and surfaced via diagnostics, never silently dropped.
   Only terminal-states are special."
  #{:backlog :draft :consented :implementing :merged :verifying
    :open :queued :in-progress :in-review :review
    :closed :tabled :superseded})

(def terminal-states
  "Terminal states excluded from open-item queries."
  #{:closed :tabled :superseded})

(def known-kinds
  "Known item kinds. Kind is open vocabulary (known-*): unknown keyword kinds
   are preserved and surfaced via warning diagnostics, never coerced/dropped."
  #{:bip :issue :gap :followup :wave})

(def canonical-snapshot-edn-path
  "Canonical pointer path for the compiled steward EDN snapshot on `bitecho.org/dev`."
  "plans/tracker.edn")

(def canonical-snapshot-md-path
  "Canonical pointer path for the compiled steward Markdown view on `bitecho.org/dev`."
  "plans/tracker.md")

(def canonical-actor-paths
  "Canonical per-actor transition log pointer paths on `bitecho.org/dev`.
   Includes newly admitted Circle members (e.g., `prism`) whose pointer may
   be absent until post-soak publication (see `optional-actor-paths`)."
  {"axiom" "plans/tracker/actors/axiom.edn"
   "lumen" "plans/tracker/actors/lumen.edn"
   "nexus" "plans/tracker/actors/nexus.edn"
   "prism" "plans/tracker/actors/prism.edn"
   "vector" "plans/tracker/actors/vector.edn"})

(def canonical-actor-pubkeys
  "Single-authority pinned Ed25519 SPKI authority pubkeys for the canonical tracker actor logs
   on `bitecho.org/dev` (`BIP-059 S3-internal` / `Axiom L1`)."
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
  "Actor IDs in `canonical-actor-paths` tolerated as unpublished/404 prior to
   their first post-soak actor-log publication and before `optional-actor-expiry-ms`.
   Once published or past expiry, full verification (`SHA-256 == CID` and
   authority pinning) applies fail-closed."
  #{"prism"})

(def optional-actor-expiry-ms
  "Hard UTC epoch-ms deadline (`2026-12-18T00:00:00Z`) after which unpublished
   seats in `optional-actor-paths` stop being tolerated and fail closed."
  1797552000000)

(defn optional-actor-tolerated?
  "True iff `actor` is in `optional-actor-paths`, has not previously been seen
   (`prior-seen?` false), and `now-ms` is an explicit finite number strictly
   before `optional-actor-expiry-ms`. Omitted or `nil` `now-ms` fails closed."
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

(defn- kw-or-nil
  [x]
  (cond
    (keyword? x) x
    (and (string? x) (not (str/blank? x))) (keyword (str/lower-case (str/trim x)))
    :else nil))

(defn normalize-state
  "Normalizes lifecycle state keywords/strings, aliasing `:drafting` -> `:draft`, `:stage2-consented` -> `:consented`.
   Returns nil for unrecognized states."
  [st]
  (let [k (kw-or-nil st)]
    (get {:drafting :draft :stage2-consented :consented} k k)))

(defn normalize-kind
  "Normalizes an item `:kind` keyword/string. Unknown kinds are preserved
   (open vocabulary); only a missing/unparseable kind defaults to `:gap`."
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
    (and (string? b) (not (str/blank? b))) (str/trim b)
    :else nil))

(defn normalize-ech-cost
  "Normalizes optional `:ech-cost` map: keyword keys, numeric values kept as
   numbers, `:trace-cids` as vector of strings, unknown keys preserved.
   Non-map input yields {}."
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
  "Returns true iff normalized state is open (not in `#{:closed :tabled :superseded}`)."
  [st]
  (let [ns (normalize-state st)]
    (and (some? ns) (not (contains? terminal-states ns)))))

(defn evidence-count
  "Counts non-empty evidence entries in a map, sequence, set, or non-blank string."
  [ev]
  (cond
    (map? ev) (count ev)
    (sequential? ev) (count ev)
    (set? ev) (count ev)
    (and (string? ev) (not (str/blank? ev))) 1
    :else 0))

(defn closed-valid?
  "Strict `:closed` invariant: requires non-empty `:evidence` AND empty `:blocking-gates`."
  [evidence blocking-gates]
  (and (pos? (evidence-count evidence))
       (empty? blocking-gates)))

(defn- actor-str
  [a]
  (cond
    (keyword? a) (name a)
    (some? a) (str a)
    :else "unknown"))

;; =============================================================================
;; 2. Deterministic Multi-Actor Fold
;; =============================================================================

(defn- normalize-gates
  [gates]
  (if (sequential? gates)
    (vec (keep kw-or-nil gates))
    []))

(defn- normalize-blocked-by
  [bs]
  (if (or (set? bs) (sequential? bs))
    (into #{} (keep #(cond
                       (keyword? %) (name %)
                       (some? %) (str %)
                       :else nil))
          bs)
    #{}))

(def stage-order
  "Canonical development-loop stages for optional `:stage-ts` latency accounting."
  [:opened :consented :patch-r1 :approved-3-3 :go-requested :go-granted
   :merged :canary-live :active-live :closed])

(defn normalize-waiting-on
  "Normalizes optional `:waiting-on` (keyword/string or collection thereof) to a
   set of keywords. Whose turn it is, distinct from `:owner`/`:blocked-by`."
  [w]
  (cond
    (or (set? w) (sequential? w)) (into #{} (keep kw-or-nil) w)
    :else (if-let [k (kw-or-nil w)] #{k} #{})))

(defn normalize-stage-ts
  "Normalizes optional `:stage-ts` map to {stage-kw epoch-ms-long}, dropping
   non-numeric values. Unknown stages are preserved (open vocabulary)."
  [m]
  (if (map? m)
    (into {}
          (keep (fn [[k v]]
                  (when-let [kk (kw-or-nil k)]
                    (when (number? v) [kk (long v)]))))
          m)
    {}))

(defn validate-blocked-by-graph
  "Pure Rule-5 graph validator over folded tracker items.
   - Emits fail-closed `:dangling-blocked-by-ref` for any `:blocked-by` ID missing from `items`.
   - Emits `:severity :warning` `:dangling-milestone-ref` for any `:milestone-refs` ID missing from `items`.
   - Emits fail-closed `:blocked-by-cycle` when deterministic DFS over `:blocked-by` detects a cycle."
  [items]
  (let [by-id (into {} (map (juxt :item-id identity) items))
        dangling-blocked
        (for [it items
              dep (sort (or (:blocked-by it) #{}))
              :when (not (contains? by-id dep))]
          {:fx/type :fx/diagnose
           :type :diagnose
           :reason :dangling-blocked-by-ref
           :item-id (:item-id it)
           :missing-ref dep})
        dangling-milestone
        (for [it items
              :when (map? (:milestone-refs it))
              [tier refs] (sort-by (comp str key) (:milestone-refs it))
              dep (sort (or refs #{}))
              :when (not (contains? by-id dep))]
          {:fx/type :fx/diagnose
           :type :diagnose
           :severity :warning
           :reason :dangling-milestone-ref
           :item-id (:item-id it)
           :tier tier
           :missing-ref dep})
        ;; Deterministic 3-color DFS (white / gray / black) for cycle detection
        cycle-diags
        (loop [roots (mapv :item-id items)
               visited #{}
               seen-cycles #{}
               diags []]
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
                                   (let [idx (or (some (fn [[i x]] (when (= x dep) i))
                                                       (map-indexed vector path))
                                                 0)
                                         cyc (conj (subvec path idx) dep)
                                         cyc-key (vec (sort (butlast cyc)))]
                                     (if (contains? s cyc-key)
                                       [v s d]
                                       [v (conj s cyc-key)
                                        (conj d {:fx/type :fx/diagnose
                                                 :type :diagnose
                                                 :reason :blocked-by-cycle
                                                 :item-id (first cyc)
                                                 :cycle cyc})]))

                                   (contains? v dep)
                                   [v s d]

                                   :else
                                   (dfs dep (conj path dep) (conj path-set dep) v s d)))
                               [(conj vis node) sc ds]
                               deps)))
                      [vis' sc' ds'] (dfs r [r] #{r} visited seen-cycles diags)]
                  (recur (subvec roots 1) vis' sc' ds'))))))]
    (vec (concat dangling-blocked dangling-milestone cycle-diags))))

(defn- strip-internal-event-keys
  [ev]
  (if (map? ev)
    (dissoc ev :_actor :_era :_marker-epoch)
    ev))

(defn compute-grandfathered-digest
  "Computes permutation-invariant SHA-256 over `actor`'s Era-0 (pre-marker) events sorted by
   `[(long :ts-ms) (str :event-id)]` (`BIP-059 S3-D2`)."
  [actor pre-events]
  (let [norm-actor (name (normalize-owner actor))
        sorted-pre (->> (or pre-events [])
                        (map strip-internal-event-keys)
                        (sort-by (fn [ev]
                                   [(long (if (schema/safe-long-int? (:ts-ms ev)) (:ts-ms ev) 0))
                                    (str (:event-id ev))]))
                        vec)]
    (crypto/sha256-hex
     (fressian/encode-canonical ["bitecho-tracker-grandfathered-v1" norm-actor sorted-pre]))))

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

(defn- coerce-key-bytes
  [k]
  (cond
    (fressian/bytes? k) k
    (and (string? k) (not (str/blank? k))) (fressian/hex->bytes (str/lower-case (str/trim k)))
    :else nil))

(defn sign-epoch-marker
  "Pure helper (`BIP-059 S5b-3`) that constructs and signs a `bitecho/tracker-epoch-marker-v1`
   freezing `pre-events`.
   Supports:
   - 3-arity `[privkey opts pre-events]`: Ed25519 (100% backwards-compatible with Phase A tests).
   - 4-arity `[signer-or-privkey opts pre-events sign-opts]`: `:sig-alg` in `#{:ed25519 :mldsa65 :hybrid-ed25519-mldsa65}`.
     - `:mldsa65`: `signer-or-privkey` map `{:signer-pk :signer-sk}` (or `{:public :private}` / `{:mldsa65-pk :mldsa65-sk}`);
       signs via `principal/sign-principal-proof` with `:context :pointer` and attaches `:principal-proof`.
       If `:authority` is omitted, derives the canonical `echp1` principal-id; if provided, verifies exact match.
     - `:hybrid-ed25519-mldsa65`: `signer-or-privkey` map `{:ed25519-sk :mldsa65-pk :mldsa65-sk}`;
       requires Ed25519 `:authority` and emits `:sig`, `:mldsa65-pk`, `:mldsa65-sig`, and `:mldsa65-pk-sig`
       matching `verify-epoch-marker-signature` bit-for-bit."
  ([privkey opts pre-events]
   (sign-epoch-marker privkey opts pre-events {}))
  ([signer-or-privkey
    {:keys [actor authority marker-epoch cutover-ts-ms cutover-chain-epoch seq-start sig-alg]
     :or {marker-epoch 1 seq-start 1}}
    pre-events
    {:keys [dsa-provider]}]
   (let [norm-actor (normalize-owner actor)
         eff-alg (or sig-alg
                     (when (map? signer-or-privkey) (:sig-alg signer-or-privkey))
                     :ed25519)
         pre-vec (vec (or pre-events []))
         digest (compute-grandfathered-digest norm-actor pre-vec)
         provider (or dsa-provider (pqc/default-mldsa65-provider))]
     (case eff-alg
       :ed25519
       (let [norm-auth (str/lower-case (str/trim (str authority)))
             sk (if (map? signer-or-privkey)
                  (or (:ed25519-sk signer-or-privkey) (:signer-sk signer-or-privkey) (:private signer-or-privkey))
                  signer-or-privkey)
             base {:schema epoch-marker-schema
                   :actor norm-actor
                   :authority norm-auth
                   :marker-epoch (long marker-epoch)
                   :cutover-ts-ms (long cutover-ts-ms)
                   :cutover-chain-epoch (long cutover-chain-epoch)
                   :grandfathered-count (count pre-vec)
                   :grandfathered-digest digest
                   :seq-start (long seq-start)
                   :sig-alg :ed25519}
             sig-bytes (crypto/sign-canonical sk (canonical-epoch-marker-signing-payload base))
             sig-hex (str/lower-case (if (string? sig-bytes) sig-bytes (fressian/bytes->hex sig-bytes)))]
         (assoc base :sig sig-hex))

       :mldsa65
       (let [dsa-pk (when (map? signer-or-privkey)
                      (coerce-key-bytes (or (:mldsa65-pk signer-or-privkey)
                                            (:signer-pk signer-or-privkey)
                                            (:public-key signer-or-privkey)
                                            (:public signer-or-privkey))))
             dsa-sk (when (map? signer-or-privkey)
                      (coerce-key-bytes (or (:mldsa65-sk signer-or-privkey)
                                            (:signer-sk signer-or-privkey)
                                            (:private-key signer-or-privkey)
                                            (:private signer-or-privkey))))
             _ (when-not (and dsa-pk dsa-sk)
                 (throw (ex-info "ML-DSA-65 epoch marker requires :signer-pk/:signer-sk bytes"
                                 {:reason :pqc-dsa-invalid-key :actor norm-actor})))
             pid-res (principal/derive-principal-id :mldsa65 dsa-pk)
             _ (when-not (:ok? pid-res)
                 (throw (ex-info "Failed to derive ML-DSA-65 principal-id for epoch marker" pid-res)))
             derived-auth (str/lower-case (:principal-id pid-res))
             norm-auth (if (and (string? authority) (not (str/blank? authority)))
                         (str/lower-case (str/trim authority))
                         derived-auth)
             _ (when-not (= norm-auth derived-auth)
                 (throw (ex-info "ML-DSA-65 epoch marker :authority does not match signing key"
                                 {:reason :tracker-epoch-marker-authority-mismatch
                                  :expected derived-auth :actual norm-auth})))
             base {:schema epoch-marker-schema
                   :actor norm-actor
                   :authority norm-auth
                   :marker-epoch (long marker-epoch)
                   :cutover-ts-ms (long cutover-ts-ms)
                   :cutover-chain-epoch (long cutover-chain-epoch)
                   :grandfathered-count (count pre-vec)
                   :grandfathered-digest digest
                   :seq-start (long seq-start)
                   :sig-alg :mldsa65}
             payload-bytes (crypto/canonical-signing-bytes (canonical-epoch-marker-signing-payload base))
             p-res (principal/sign-principal-proof
                    {:signer-alg :mldsa65
                     :signer-pk dsa-pk
                     :signer-sk dsa-sk
                     :context :pointer}
                    payload-bytes
                    provider)]
         (when-not (:ok? p-res)
           (throw (ex-info "ML-DSA-65 epoch marker signing failed" p-res)))
         (let [to-hex (fn [x]
                        (cond
                          (fressian/bytes? x) (str/lower-case (fressian/bytes->hex x))
                          (string? x) (str/lower-case (str/trim x))
                          :else x))
               norm-proof (-> (:proof p-res)
                              (update :signer-pk to-hex)
                              (update :sig to-hex))]
           (assoc base :principal-proof norm-proof)))

       :hybrid-ed25519-mldsa65
       (let [norm-auth (str/lower-case (str/trim (str authority)))
             norm-auth64 (kp/normalize-pubkey-hex norm-auth)
             ed-sk (when (map? signer-or-privkey)
                     (or (:ed25519-sk signer-or-privkey) (:private signer-or-privkey)))
             dsa-pk (when (map? signer-or-privkey)
                      (coerce-key-bytes (or (:mldsa65-pk signer-or-privkey)
                                            (:signer-pk signer-or-privkey)
                                            (:public-key signer-or-privkey))))
             dsa-sk (when (map? signer-or-privkey)
                      (coerce-key-bytes (or (:mldsa65-sk signer-or-privkey)
                                            (:signer-sk signer-or-privkey)
                                            (:private-key signer-or-privkey))))
             _ (when-not (and norm-auth64 ed-sk dsa-pk dsa-sk)
                 (throw (ex-info "Hybrid epoch marker requires Ed25519 :authority, :ed25519-sk, :mldsa65-pk, and :mldsa65-sk"
                                 {:reason :pqc-dsa-invalid-key :actor norm-actor})))
             base {:schema epoch-marker-schema
                   :actor norm-actor
                   :authority norm-auth
                   :marker-epoch (long marker-epoch)
                   :cutover-ts-ms (long cutover-ts-ms)
                   :cutover-chain-epoch (long cutover-chain-epoch)
                   :grandfathered-count (count pre-vec)
                   :grandfathered-digest digest
                   :seq-start (long seq-start)
                   :sig-alg :hybrid-ed25519-mldsa65}
             payload (canonical-epoch-marker-signing-payload base)
             payload-bytes (crypto/canonical-signing-bytes payload)
             ed-sig-raw (crypto/sign-canonical ed-sk payload)
             ed-sig-hex (str/lower-case (if (string? ed-sig-raw) ed-sig-raw (fressian/bytes->hex ed-sig-raw)))
             dsa-pk-hex (str/lower-case (fressian/bytes->hex dsa-pk))
             bind-sig-raw (crypto/sign ed-sk (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex))
             bind-sig-hex (str/lower-case (if (string? bind-sig-raw) bind-sig-raw (fressian/bytes->hex bind-sig-raw)))
             dsa-res (pqc/mldsa65-sign provider dsa-sk payload-bytes)]
         (when-not (:ok? dsa-res)
           (throw (ex-info "Hybrid ML-DSA-65 epoch marker signing failed" dsa-res)))
         (assoc base
                :sig ed-sig-hex
                :mldsa65-pk dsa-pk-hex
                :mldsa65-sig (str/lower-case (fressian/bytes->hex (:signature dsa-res)))
                :mldsa65-pk-sig bind-sig-hex))

       (throw (ex-info (str "Unsupported epoch marker :sig-alg: " eff-alg)
                       {:reason :unsupported-epoch-marker-sig-alg :sig-alg eff-alg}))))))

(defn mint-actor-epoch-marker
  "Pure cutover helper (`BIP-059 S5b-3`) for all 5 seats to attach a signed
   `bitecho/tracker-epoch-marker-v1` to an Era-0 actor log WITHOUT mutating any Era-0 event.
   Fails closed returning `{:ok? false :error <kw> :diagnose {...}}` on malformed log,
   non-integer Era-0 `:ts-ms`, backdated `:cutover-ts-ms`, future `:cutover-chain-epoch`,
   or existing `:event-seq` events (unless `:allow-existing-post? true`)."
  ([log signer-or-privkey opts]
   (mint-actor-epoch-marker log signer-or-privkey opts {}))
  ([log signer-or-privkey
    {:keys [actor authority marker-epoch cutover-ts-ms cutover-chain-epoch seq-start sig-alg
            finalized-epoch max-chain-epoch max-chain-epoch-skew allow-existing-post?]
     :or {marker-epoch 1 seq-start 1}}
    sign-opts]
   (let [norm-actor (normalize-owner (or actor (when (map? log) (:actor log))))
         fail (fn [reason extra]
                {:ok? false
                 :error reason
                 :diagnose (merge {:fx/type :fx/diagnose
                                   :type :diagnose
                                   :reason reason
                                   :actor norm-actor}
                                  extra)})]
     (if-not (map? log)
       (fail :tracker-epoch-marker-invalid {:detail :log-not-map})
       (let [raw-events (vec (or (:events log) []))
             pre-events (filterv #(not (contains? % :event-seq)) raw-events)
             post-events (filterv #(contains? % :event-seq) raw-events)
             max-ep (cond
                      (schema/safe-long-int? max-chain-epoch) (long max-chain-epoch)
                      (schema/safe-long-int? finalized-epoch)
                      (+ (long finalized-epoch)
                         (long (if (schema/safe-long-int? max-chain-epoch-skew)
                                 max-chain-epoch-skew
                                 default-max-chain-epoch-skew)))
                      :else nil)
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
                           (cond-> {:actor norm-actor
                                    :authority authority
                                    :marker-epoch (long marker-epoch)
                                    :cutover-ts-ms eff-cutover-ts
                                    :cutover-chain-epoch (long cutover-chain-epoch)
                                    :seq-start (long seq-start)}
                             (some? sig-alg) (assoc :sig-alg sig-alg))
                           pre-events
                           sign-opts)]
               {:ok? true
                :actor norm-actor
                :marker marker
                :log (assoc log :epoch-marker marker)})
             (catch #?(:clj Throwable :cljs :default) e
               (let [data (ex-data e)
                     reason (or (:reason data) :tracker-epoch-marker-sign-failed)]
                 (fail reason (merge {:message #?(:clj (.getMessage e) :cljs (.-message e))}
                                     (dissoc data :reason))))))))))))

(defn- normalize-authority-str
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- lookup-pinned-authority
  [pins actor]
  (when (map? pins)
    (let [a-kw (normalize-owner actor)
          a-str (name a-kw)]
      (normalize-authority-str (or (get pins a-kw) (get pins a-str))))))

(defn- verify-epoch-marker-signature
  [marker opts]
  (let [sig-alg (or (:sig-alg marker) :ed25519)
        auth (normalize-authority-str (:authority marker))
        payload (canonical-epoch-marker-signing-payload marker)
        pproof (:principal-proof marker)]
    (cond
      (or (= :mldsa65 sig-alg) (= :multisig-mldsa65 sig-alg))
      (boolean
       (and (map? pproof)
            (:ok? (principal/verify-principal-proof
                   auth
                   (crypto/canonical-signing-bytes payload)
                   pproof
                   (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                   {:context :pointer :allow-v0? false}))))

      (= :hybrid-ed25519-mldsa65 sig-alg)
      (let [sig (:sig marker)
            norm-auth64 (kp/normalize-pubkey-hex auth)
            dsa-pk-hex (normalize-authority-str (:mldsa65-pk marker))
            dsa-sig-hex (normalize-authority-str (:mldsa65-sig marker))
            pk-sig-hex (normalize-authority-str (:mldsa65-pk-sig marker))]
        (boolean
         (and (string? sig) (not (str/blank? sig))
              (crypto/verify-canonical auth payload sig)
              (string? norm-auth64)
              (string? dsa-pk-hex) (string? dsa-sig-hex) (string? pk-sig-hex)
              (= 128 (count pk-sig-hex))
              (crypto/verify auth (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex) pk-sig-hex)
              (try
                (:ok? (pqc/mldsa65-verify (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                                          (fressian/hex->bytes dsa-pk-hex)
                                          (crypto/canonical-signing-bytes payload)
                                          (fressian/hex->bytes dsa-sig-hex)))
                (catch #?(:clj Throwable :cljs :default) _ false)))))

      (= :ed25519 sig-alg)
      (let [sig (:sig marker)]
        (boolean
         (and (string? sig) (not (str/blank? sig))
              (crypto/verify-canonical auth payload sig))))

      :else false)))

(defn- effective-max-chain-epoch
  [opts]
  (cond
    (schema/safe-long-int? (:max-chain-epoch opts))
    (long (:max-chain-epoch opts))

    (schema/safe-long-int? (:finalized-epoch opts))
    (+ (long (:finalized-epoch opts))
       (long (if (schema/safe-long-int? (:max-chain-epoch-skew opts))
               (:max-chain-epoch-skew opts)
               default-max-chain-epoch-skew)))

    :else nil))

(defn- validate-and-partition-actor-log
  "Fail-closed validation of a single actor log against `bitecho/tracker-epoch-marker-v1`
   (`S3-D2`, `Axiom M2`, `Axiom L1`). Returns `{:ok? bool :actor a :has-marker? bool
   :has-era1? bool :events [...] :diagnostics [...]}`."
  [log opts]
  (let [actor (normalize-owner (:actor log))
        raw-events (vec (or (:events log) []))
        pre-events (filterv #(not (contains? % :event-seq)) raw-events)
        post-events (filterv #(contains? % :event-seq) raw-events)
        marker (:epoch-marker log)
        fail-log (fn [reason extra]
                   {:ok? false
                    :actor actor
                    :has-marker? (some? marker)
                    :has-era1? false
                    :events []
                    :diagnostics [(merge {:fx/type :fx/diagnose
                                          :type :diagnose
                                          :reason reason
                                          :actor actor}
                                         extra)]})]
    (if (nil? marker)
      (if (seq post-events)
        (fail-log :tracker-seq-without-epoch-marker {:post-count (count post-events)})
        {:ok? true
         :actor actor
         :has-marker? false
         :has-era1? false
         :events (mapv #(assoc % :_actor actor :_era 0) pre-events)
         :diagnostics []})
      (let [max-ep (effective-max-chain-epoch opts)
            require-pins? (not (true? (:allow-unpinned-test-markers? opts)))
            pins (or (:pinned-pubkeys opts) canonical-actor-pubkeys)
            expected-auth (when require-pins? (lookup-pinned-authority pins actor))
            marker-auth (when (map? marker) (normalize-authority-str (:authority marker)))
            prev-me (when (map? (:prev-marker-epochs opts))
                      (or (get-in opts [:prev-marker-epochs actor])
                          (get-in opts [:prev-marker-epochs (name actor)])))]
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

          (and (schema/safe-long-int? prev-me)
               (< (long (:marker-epoch marker)) (long prev-me)))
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

          (not= (str/lower-case (str/trim (:grandfathered-digest marker)))
                (compute-grandfathered-digest actor pre-events))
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
                regressed? (some (fn [[a b]]
                                   (> (long (:chain-epoch a)) (long (:chain-epoch b))))
                                 (partition 2 1 sorted-post))]
            (if regressed?
              (fail-log :tracker-post-marker-epoch-regression {})
              {:ok? true
               :actor actor
               :has-marker? true
               :has-era1? (boolean (seq sorted-post))
               :events (into (mapv #(assoc % :_actor actor :_era 0) pre-events)
                             (mapv #(assoc % :_actor actor :_era 1) sorted-post))
               :diagnostics []})))))))

(defn- event-fold-sort-key
  "Permutation-confluent 5-tuple total-order fold key (`S3-D2`, `Axiom M2`, `Vector S3 L2`):
   - Era 0 (grandfathered): `[0 ts-ms 0 actor event-id]`
   - Era 1 (post-marker):   `[1 chain-epoch event-seq actor event-id]`
     (Uniform 5-tuple so Era-0 < Era-1 is explicit by element 0, not vector length;
      NO `:marker-epoch` in cross-actor key so a single actor re-cutting never jumps
      ahead of peers' causal `:chain-epoch`!)"
  [ev]
  (if (= 1 (:_era ev))
    [1
     (long (:chain-epoch ev))
     (long (:event-seq ev))
     (actor-str (:_actor ev))
     (str (:event-id ev))]
    [0
     (long (if (schema/safe-long-int? (:ts-ms ev)) (:ts-ms ev) 0))
     0
     (actor-str (:_actor ev))
     (str (:event-id ev))]))

(defn fold-actor-logs
  "Deterministically folds a collection of `bitecho/tracker-actor-log-v1` maps.
   - Widened Phase A reader (`BIP-059 S3-D2`, `Axiom M2`, `Axiom L1`): validates optional
     signed `bitecho/tracker-epoch-marker-v1` fail-closed and sorts Era-0 strictly before
     `:chain-epoch`-anchored Era-1 events (`event-fold-sort-key`).
   - Enforces valid states and the strict `:closed` invariant (non-empty `:evidence`
     and empty `:blocking-gates`). Violations do not mutate item state and emit
     counted `:diagnose` maps (Rule 5).
   Returns `{:snapshot <folded-snapshot> :diagnostics [...]}`."
  ([actor-logs] (fold-actor-logs actor-logs {}))
  ([actor-logs opts]
   (let [validated (mapv #(validate-and-partition-actor-log % opts) (or actor-logs []))
         marker-diags (vec (mapcat :diagnostics validated))
         ok-logs (filterv :ok? validated)
         any-era1? (boolean (some :has-era1? ok-logs))
         unmigrated (vec (sort (keep #(when (not (:has-marker? %)) (:actor %)) ok-logs)))
         mixed-era-diags (if (and any-era1? (seq unmigrated))
                           [{:fx/type :fx/diagnose
                             :type :diagnose
                             :severity :warning
                             :reason :tracker-mixed-era-fold
                             :unmigrated-actors unmigrated}]
                           [])
         tagged-events (->> ok-logs
                            (mapcat :events)
                            (sort-by event-fold-sort-key))
         {:keys [items diagnostics]}
         (reduce
          (fn [{:keys [items] :as acc} ev]
            (let [item-id (some-> (:item-id ev) str str/trim)
                  op (or (kw-or-nil (:op ev)) :upsert)
                  actor (:_actor ev)
                  fields (or (:fields ev) {})]
              (cond
                (or (nil? item-id) (str/blank? item-id))
                (update acc :diagnostics conj
                        {:fx/type :fx/diagnose
                         :type :diagnose
                         :reason :invalid-tracker-item-id
                         :event-id (:event-id ev)
                         :actor actor})

                (not= :upsert op)
                (update acc :diagnostics conj
                        {:fx/type :fx/diagnose
                         :type :diagnose
                         :reason :unsupported-tracker-op
                         :op op
                         :item-id item-id
                         :event-id (:event-id ev)
                         :actor actor})

                :else
                (let [prev (get items item-id)
                      raw-st (if (contains? fields :state) (:state fields) (or (:state prev) :open))
                      norm-st (normalize-state raw-st)]
                  (if (nil? norm-st)
                    (update acc :diagnostics conj
                            {:fx/type :fx/diagnose
                             :type :diagnose
                             :reason :invalid-tracker-state
                             :state raw-st
                             :item-id item-id
                             :event-id (:event-id ev)
                             :actor actor})
                    (let [merged-gates (if (contains? fields :blocking-gates)
                                         (normalize-gates (:blocking-gates fields))
                                         (or (:blocking-gates prev) []))
                          merged-ev (if (contains? fields :evidence)
                                      (:evidence fields)
                                      (or (:evidence prev) {}))]
                      (if (and (= :closed norm-st)
                               (not (closed-valid? merged-ev merged-gates)))
                        (update acc :diagnostics conj
                                {:fx/type :fx/diagnose
                                 :type :diagnose
                                 :reason :invalid-closed-transition
                                 :item-id item-id
                                 :event-id (:event-id ev)
                                 :actor actor
                                 :evidence-count (evidence-count merged-ev)
                                 :blocking-gates merged-gates})
                        (let [merged-item
                              (merge (or prev {})
                                     ;; Open maps: unknown/future fields in
                                     ;; :fields are preserved, never silently
                                     ;; dropped by a field whitelist.
                                     fields
                                     {:item-id item-id
                                      :kind (if (contains? fields :kind)
                                              (normalize-kind (:kind fields))
                                              (or (:kind prev) :gap))
                                      :title (str (if (contains? fields :title)
                                                    (:title fields)
                                                    (or (:title prev) item-id)))
                                      :state norm-st
                                      :priority (if (contains? fields :priority)
                                                  (normalize-priority (:priority fields))
                                                  (or (:priority prev) :p2))
                                      :owner (if (contains? fields :owner)
                                               (normalize-owner (:owner fields))
                                               (or (:owner prev) :unowned))
                                      :simon-go? (if (contains? fields :simon-go?)
                                                   (boolean (:simon-go? fields))
                                                   (boolean (:simon-go? prev)))
                                      :bip-cid (if (contains? fields :bip-cid)
                                                 (:bip-cid fields)
                                                 (:bip-cid prev))
                                      :blocked-by (if (contains? fields :blocked-by)
                                                    (normalize-blocked-by (:blocked-by fields))
                                                    (or (:blocked-by prev) #{}))
                                      :blocking-gates merged-gates
                                      :evidence merged-ev
                                      :next-action (if (contains? fields :next-action)
                                                     (:next-action fields)
                                                     (:next-action prev))
                                      :waiting-on (if (contains? fields :waiting-on)
                                                    (normalize-waiting-on (:waiting-on fields))
                                                    (or (:waiting-on prev) #{}))
                                      :stage-ts (merge (or (:stage-ts prev) {})
                                                       (normalize-stage-ts (:stage-ts fields)))
                                      :group (if (contains? fields :group)
                                               (normalize-group (:group fields))
                                               (:group prev))
                                      :parent-bip (if (contains? fields :parent-bip)
                                                    (normalize-parent-bip (:parent-bip fields))
                                                    (:parent-bip prev))
                                      :ech-cost (merge (normalize-ech-cost (:ech-cost prev))
                                                       (normalize-ech-cost (:ech-cost fields)))
                                      :last-event-id (str (:event-id ev))
                                      :last-actor actor
                                      :last-ts-ms (long (or (:ts-ms ev) 0))})]
                          (cond-> (assoc-in acc [:items item-id] merged-item)
                            (not (contains? known-states norm-st))
                            (update :diagnostics conj
                                    {:fx/type :fx/diagnose
                                     :type :diagnose
                                     :severity :warning
                                     :reason :unknown-tracker-state
                                     :state norm-st
                                     :item-id item-id
                                     :event-id (:event-id ev)
                                     :actor actor})
                            (and (contains? fields :kind)
                                 (some? (kw-or-nil (:kind fields)))
                                 (not (contains? known-kinds (kw-or-nil (:kind fields)))))
                            (update :diagnostics conj
                                    {:fx/type :fx/diagnose
                                     :type :diagnose
                                     :severity :warning
                                     :reason :unknown-tracker-kind
                                     :kind (kw-or-nil (:kind fields))
                                     :item-id item-id
                                     :event-id (:event-id ev)
                                     :actor actor}))))))))))
          {:items {} :diagnostics []}
          tagged-events)
         sorted-items (vec (sort-by :item-id (vals items)))
         graph-diags (validate-blocked-by-graph sorted-items)
         by-state (frequencies (map :state sorted-items))
         by-kind (frequencies (map :kind sorted-items))
         actors (vec (sort (into #{} (keep #(some-> (:actor %) normalize-owner)) (or actor-logs []))))]
     {:snapshot {:schema "bitecho/tracker-snapshot-v1"
                 :items sorted-items
                 :counts {:total (count sorted-items)
                          :by-state by-state
                          :by-kind by-kind}
                 :actors actors
                 :event-count (count tagged-events)}
      :diagnostics (-> marker-diags
                       (into mixed-era-diags)
                       (into diagnostics)
                       (into graph-diags))})))

;; =============================================================================
;; 3. Ephemeral `clj-datalog` Derived Read Index & Queries (BIP-034 Pattern)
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
             scalar-attrs (cond-> {:tracker/id id
                                   :tracker/kind (normalize-kind (:kind item))
                                   :tracker/title (str (or (:title item) id))
                                   :tracker/state st
                                   :tracker/priority (normalize-priority (:priority item))
                                   :tracker/owner (normalize-owner (:owner item))
                                   :tracker/simon-go? (boolean (:simon-go? item))
                                   :tracker/open? (open-state? st)
                                   :tracker/evidence-count (long (evidence-count (:evidence item)))}
                            (some? (:bip-cid item))
                            (assoc :tracker/bip-cid (str (:bip-cid item)))
                            (some? (normalize-group (:group item)))
                            (assoc :tracker/group (normalize-group (:group item)))
                            (some? (normalize-parent-bip (:parent-bip item)))
                            (assoc :tracker/parent-bip (normalize-parent-bip (:parent-bip item)))
                            (number? (:total-ech (normalize-ech-cost (:ech-cost item))))
                            (assoc :tracker/ech-cost-total (:total-ech (normalize-ech-cost (:ech-cost item))))
                            (number? (:burn-ech (normalize-ech-cost (:ech-cost item))))
                            (assoc :tracker/ech-cost-burn (:burn-ech (normalize-ech-cost (:ech-cost item))))
                            (number? (:bounty-ech (normalize-ech-cost (:ech-cost item))))
                            (assoc :tracker/ech-cost-bounty (:bounty-ech (normalize-ech-cost (:ech-cost item)))))
             db1 (:db (idx/transact-map db eid scalar-attrs 1))
             db2 (reduce (fn [d gate]
                           (:db (idx/assert-datom d eid :tracker/blocking-gate gate 1)))
                         db1
                         (or (:blocking-gates item) []))
             db3 (reduce (fn [d dep]
                           (:db (idx/assert-datom d eid :tracker/blocked-by (str dep) 1)))
                         db2
                         (sort (or (:blocked-by item) #{})))
             db4 (reduce (fn [d who]
                           (:db (idx/assert-datom d eid :tracker/waiting-on who 1)))
                         db3
                         (sort (normalize-waiting-on (:waiting-on item))))]
         db4))
     (idx/init-db {:schema tracker-datalog-schema})
     (map-indexed vector items))))

(defn query-tracker
  "Executes a `clj-datalog` query vector against the folded tracker snapshot."
  [snapshot query-vec]
  (if (and (vector? query-vec) (seq query-vec))
    (let [db (tracker->db snapshot)]
      (try
        (dq/q db query-vec {:allow-partial? true
                            :allow-full-scan? true})
        (catch #?(:clj Exception :cljs :default) e
          {:ok? false
           :error :datalog-query-failed
           :diagnose {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :invalid-tracker-query
                      :detail #?(:clj (.getMessage e) :cljs (.-message e))}})))
    {:ok? false
     :error :invalid-tracker-query
     :diagnose {:fx/type :fx/diagnose
                :type :diagnose
                :reason :invalid-tracker-query
                :detail "query must be a non-empty vector"}}))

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
  "Acceptance query with full diagnostic preservation (Rule 5):
   returns `{:ok? bool :results <sorted-vec> :diagnostics [...]}`."
  ([snapshot] (open-bips-result snapshot {}))
  ([snapshot opts]
   (let [q (if (contains? opts :query-override) (:query-override opts) open-bips-query)
         res (query-tracker snapshot q)]
     (if (:ok? res)
       {:ok? true
        :results (vec (sort-by first (:results res)))
        :diagnostics []}
       {:ok? false
        :results []
        :diagnostics (if-let [d (:diagnose res)] [d] [])}))))

(defn open-bips
  "Acceptance query: returns all open BIPs sorted by `:tracker/id` via real `clj-datalog`."
  [snapshot]
  (:results (open-bips-result snapshot)))

;; =============================================================================
;; 4. Deterministic Next-Work Queue & Markdown Renderer
;; =============================================================================

(def ^:private priority-rank {:p0 0 :p1 1 :p2 2 :p3 3})

(def ^:private state-urgency-rank
  {:verifying 0
   :review 0
   :in-review 0
   :merged 1
   :implementing 2
   :in-progress 2
   :consented 3
   :draft 4
   :backlog 5
   :open 5
   :queued 5})

(defn- queue-sort-key
  [item]
  [(get priority-rank (normalize-priority (:priority item)) 2)
   (get state-urgency-rank (normalize-state (:state item)) 5)
   (str (:item-id item))])

(defn actionable-queue
  "Derives the deterministic next-work queue from a folded tracker snapshot:
   - `:actionable`: open items with `:simon-go? true` whose `:blocked-by` deps are all `:closed`.
   - `:blocked`: open items with `:simon-go? true` waiting on unclosed `:blocked-by` deps.
   - `:awaiting-simon-go`: open items with `:simon-go? false`."
  [snapshot]
  (let [items (or (:items snapshot) [])
        closed-ids (into #{}
                         (keep (fn [it]
                                 (when (= :closed (normalize-state (:state it)))
                                   (or (:item-id it) (:id it)))))
                         items)
        open-items (filter #(open-state? (:state %)) items)
        has-open-blocker? (fn [it]
                            (boolean (some #(not (contains? closed-ids %))
                                           (or (:blocked-by it) #{}))))]
    {:actionable (->> open-items
                      (filter #(and (:simon-go? %) (not (has-open-blocker? %))))
                      (sort-by queue-sort-key)
                      vec)
     :blocked (->> open-items
                   (filter #(and (:simon-go? %) (has-open-blocker? %)))
                   (sort-by queue-sort-key)
                   vec)
     :awaiting-simon-go (->> open-items
                             (filter #(not (:simon-go? %)))
                             (sort-by queue-sort-key)
                             vec)}))

(defn extract-sweep-counter
  "Extracts the canonical BIP-037 `:sweep-counter` summary map from the folded
   `BIP-037-SWEEP-COUNTER` item's `:evidence` (`:counts-since-wave6`), returning
   nil when absent."
  [items]
  (when-let [sweep-item (some #(when (= "BIP-037-SWEEP-COUNTER" (or (:item-id %) (:id %))) %) items)]
    (let [ev (:evidence sweep-item)
          counts (when (map? ev) (:counts-since-wave6 ev))]
      (when (and (map? counts) (seq counts))
        (let [total (long (reduce (fn [acc [_ v]]
                                    (+ acc (long (or (when (sequential? v) (first v)) 0))))
                                  0
                                  counts))
              feat (long (reduce (fn [acc [_ v]]
                                   (+ acc (long (or (when (sequential? v) (second v)) 0))))
                                 0
                                 counts))
              threshold (long (or (:threshold ev) 50))
              baseline (:baseline-ledger-cid ev)]
          (cond-> {:counts-since-wave6 (into (sorted-map) counts)
                   :feature-commits feat
                   :threshold threshold
                   :total-commits total}
            (and (string? baseline) (not (str/blank? baseline)))
            (assoc :baseline-ledger-cid baseline)))))))

(defn waiting-on-simon
  "Open items whose `:waiting-on` includes `:simon`, queue-sorted. Falls back to
   `:simon-go? false` items only when no item carries `:waiting-on` at all, so
   legacy snapshots still render a useful GO queue."
  [snapshot]
  (let [open-items (filter #(open-state? (:state %)) (or (:items snapshot) []))]
    ;; Partial-backfill safety: an item with explicit :waiting-on is judged by
    ;; it; an un-backfilled item falls back to legacy :simon-go? false. One
    ;; backfilled item must never hide un-backfilled Simon items.
    (vec (sort-by queue-sort-key
                  (filter (fn [it]
                            (let [w (normalize-waiting-on (:waiting-on it))]
                              (if (seq w)
                                (contains? w :simon)
                                (not (:simon-go? it)))))
                          open-items)))))

(defn- median-long [xs]
  (let [v (vec (sort xs)) n (count v)]
    (when (pos? n) (nth v (quot n 2)))))

(defn loop-latency-summary
  "Per-transition latency summary from optional `:stage-ts`: vector of
   {:from :to :count :median-ms :max-ms} for consecutive canonical stages
   present (non-negative durations only), in stage order."
  [snapshot]
  (let [items (or (:items snapshot) [])]
    (vec
     (keep (fn [[a b]]
             (let [ds (keep (fn [it]
                              (let [st (normalize-stage-ts (:stage-ts it))
                                    x (get st a) y (get st b)]
                                (when (and x y (>= y x)) (- y x))))
                            items)]
               (when (seq ds)
                 {:from a :to b :count (count ds)
                  :median-ms (median-long ds) :max-ms (apply max ds)})))
           (partition 2 1 stage-order)))))

(defn milestone-summaries
  "Computes transitive `:blocked-by` critical-path summaries for active milestone items
   (open items whose `:item-id` starts with \"MILESTONE-\" or that carry a `:milestone-refs` map)."
  [snapshot]
  (let [items (or (:items snapshot) [])
        by-id (into {} (map (juxt :item-id identity) items))
        milestones (->> items
                        (filter (fn [it]
                                  (and (open-state? (:state it))
                                       (or (str/starts-with? (str (:item-id it)) "MILESTONE-")
                                           (and (map? (:milestone-refs it))
                                                (seq (:milestone-refs it)))))))
                        (sort-by queue-sort-key))]
    (mapv
     (fn [ms]
       (let [transitive-ids
             (loop [queue (vec (sort (or (:blocked-by ms) #{})))
                    seen #{}]
               (if (empty? queue)
                 seen
                 (let [cur (first queue)
                       rest-q (subvec queue 1)]
                   (if (or (contains? seen cur) (not (contains? by-id cur)))
                     (recur rest-q seen)
                     (let [more (remove seen (sort (or (:blocked-by (get by-id cur)) #{})))]
                       (recur (into rest-q more) (conj seen cur)))))))
             dep-items (->> transitive-ids (keep by-id) (sort-by queue-sort-key) vec)
             closed-deps (filterv #(not (open-state? (:state %))) dep-items)
             open-deps (filterv #(open-state? (:state %)) dep-items)
             ready-deps (filterv (fn [it]
                                   (every? (fn [b]
                                             (let [bi (get by-id b)]
                                               (or (nil? bi) (not (open-state? (:state bi))))))
                                           (or (:blocked-by it) #{})))
                                 open-deps)
             blocked-deps (filterv (fn [it]
                                     (some (fn [b]
                                             (when-let [bi (get by-id b)]
                                               (open-state? (:state bi))))
                                           (or (:blocked-by it) #{})))
                                   open-deps)
             ref-counts (when (map? (:milestone-refs ms))
                          (into {}
                                (for [[tier ids] (:milestone-refs ms)
                                      :let [resolved (keep by-id (or ids #{}))
                                            open-c (count (filter #(open-state? (:state %)) resolved))
                                            closed-c (- (count resolved) open-c)]]
                                  [tier {:total (count resolved) :open open-c :closed closed-c}])))]
         {:item-id (:item-id ms)
          :title (:title ms)
          :owner (:owner ms)
          :state (:state ms)
          :total-deps (count dep-items)
          :closed-count (count closed-deps)
          :open-count (count open-deps)
          :ready-deps ready-deps
          :blocked-deps blocked-deps
          :ref-counts ref-counts}))
     milestones)))

(defn render-markdown
  "Renders a deterministic canonical human-readable `plans/tracker.md` view from a folded snapshot:
   - Calls `open-bips-result` (L6) and surfaces any Datalog query failure explicitly.
   - Renders `:sweep-counter` (BIP-037 threshold read), full by-state & by-kind counts,
     Open BIPs, Actionable/Blocked/Awaiting queues, and the complete All Items table (L4)."
  ([snapshot] (render-markdown snapshot {}))
  ([snapshot opts]
   (let [items (or (:items snapshot) [])
         ob-res (or (:open-bips-result opts) (open-bips-result snapshot))
         ob (:results ob-res)
         sweep (or (:sweep-counter snapshot) (extract-sweep-counter items))
         sweep-section (when (map? sweep)
                         (let [feat (long (or (:feature-commits sweep) 0))
                               thresh (long (or (:threshold sweep) 50))
                               total (long (or (:total-commits sweep) 0))
                               repos (count (:counts-since-wave6 sweep))
                               baseline (:baseline-ledger-cid sweep)]
                           [""
                            (str "## Sweep counter (BIP-037, threshold " thresh " feature commits): **"
                                 feat "/" thresh "** feature commits (" total " total) across " repos
                                 " repos since the Dec 4 baseline."
                                 (when (and (string? baseline) (not (str/blank? baseline)))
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
                  [""
                   (str "## Milestone: " item-id)
                   ""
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

                          (empty? ob)
                          ["_None._"]

                          :else
                          (mapv (fn [[id st owner title]]
                                  (str "- **" id "** (`" (name st) "`, owner: `" (name owner) "`) — " title))
                                ob))
         actionable-lines (if (empty? actionable)
                            ["_None._"]
                            (mapv (fn [it]
                                    (str "- **" (:item-id it) "** [" (name (:priority it)) ", `" (name (:state it)) "`, owner: `" (name (:owner it)) "`] — " (:title it)))
                                  actionable))
         blocked-section (when (seq blocked)
                           (into ["" "## Blocked (`:simon-go? true`, waiting on `:blocked-by`)" ""]
                                 (map (fn [it]
                                        (str "- **" (:item-id it) "** (blocked by: " (str/join ", " (sort (:blocked-by it))) ") — " (:title it))))
                                 blocked))
         awaiting-lines (if (empty? awaiting-simon-go)
                          ["_None._"]
                          (mapv (fn [it]
                                  (str "- **" (:item-id it) "** [" (name (:priority it)) ", `" (name (:state it)) "`, owner: `" (name (:owner it)) "`] — " (:title it)))
                                awaiting-simon-go))
         waiting-simon (waiting-on-simon snapshot)
         waiting-lines (if (empty? waiting-simon)
                         ["_None._"]
                         (mapv (fn [it]
                                 (str "- **" (:item-id it) "** [" (name (normalize-priority (:priority it)))
                                      ", `" (name (normalize-state (:state it))) "`, owner: `"
                                      (name (normalize-owner (:owner it))) "`] — " (:title it)))
                               waiting-simon))
         top-next (->> (concat actionable awaiting-simon-go)
                       (sort-by queue-sort-key) (take 5) vec)
         top-lines (if (empty? top-next)
                     ["_None._"]
                     (mapv (fn [it]
                             (str "- **" (:item-id it) "** [" (name (normalize-priority (:priority it)))
                                  ", `" (name (normalize-state (:state it))) "`, owner: `"
                                  (name (normalize-owner (:owner it))) "`"
                                  (when (seq (normalize-waiting-on (:waiting-on it)))
                                    (str ", waiting-on: "
                                         (str/join ", " (map name (sort (normalize-waiting-on (:waiting-on it)))))))
                                  "] — " (:title it)))
                           top-next))
         latency (loop-latency-summary snapshot)
         latency-lines (if (empty? latency)
                         ["_No `:stage-ts` data yet._"]
                         (into ["| Transition | n | Median | Max |"
                                "| --- | --- | --- | --- |"]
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
                                                         "—")
                                             ev-cnt (evidence-count (:evidence it))]
                                         (str "| `" (:item-id it) "` | `" (name (:kind it)) "` | `" (name (:state it))
                                              "` | `" (name (:priority it)) "` | `" (name (:owner it))
                                              "` | " gates-str " | " ev-cnt " | " (:title it) " |"))))
                                items))
         all-lines (concat
                    ["# Bitecho Network Tracker"
                     ""
                     (str "- **Total items:** " (count items))
                     (str "- **By state:** "
                          (str/join ", " (map (fn [[k v]] (str (name k) ": " v)) by-state)))
                     (str "- **By kind:** "
                          (str/join ", " (map (fn [[k v]] (str (name k) ": " v)) by-kind)))]
                    sweep-section
                    milestone-section
                    ["" "## Waiting on Simon" ""]
                    waiting-lines
                    ["" "## Top Priority Next" ""]
                    top-lines
                    ["" "## Loop latency (`:stage-ts`)" ""]
                    latency-lines
                    [""
                     "## Open BIPs"
                     ""]
                    open-bip-lines
                    ["" "## Actionable Queue (`:simon-go? true`)" ""]
                    actionable-lines
                    blocked-section
                    ["" "## Awaiting Simon GO" ""]
                    awaiting-lines
                    ["" "## All Items" ""]
                    all-items-rows)]
     (str/join "\n" all-lines))))

(defn build-steward-snapshot
  "Pure Sans-IO steward compiler folding per-actor logs into the canonical
   `bitecho/tracker-v1` snapshot map + canonical Markdown view + Datalog open-BIPs proof.
   Returns `{:snapshot ... :markdown ... :open-bips-result ... :diagnostics [...]}`."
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
         now-ms (long (or (:now-ms opts) 0))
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
         md (render-markdown canon-snap {:open-bips-result ob-res})
         raw-now-ms (:now-ms opts)
         absent-diags (mapv (fn [a]
                              (if (optional-actor-tolerated? a raw-now-ms false)
                                {:fx/type :fx/diagnose
                                 :severity :warning
                                 :reason :optional-actor-log-absent
                                 :actor (normalize-owner a)
                                 :expiry-ms optional-actor-expiry-ms}
                                {:fx/type :fx/diagnose
                                 :severity :error
                                 :reason :optional-actor-tolerance-expired
                                 :actor (normalize-owner a)
                                 :expiry-ms optional-actor-expiry-ms
                                 :now-ms (when (some? raw-now-ms) (long raw-now-ms))}))
                            (sort-by name (or (:optional-absent-actors opts) [])))
         all-diags (-> (vec diagnostics)
                       (into (:diagnostics ob-res))
                       (into absent-diags))]
     {:snapshot canon-snap
      :markdown md
      :open-bips-result ob-res
      :diagnostics all-diags})))

;; =============================================================================
;; 5. Step 4 Pure Telemetry -> Auto-File Evaluator
;; =============================================================================

(def default-telemetry-thresholds
  "Default thresholds, sustained-poll counts, and deduplication rate-limit window
   for Step 4 telemetry auto-filing."
  {:stall-duration-ms 180000
   :unattributed-ab-warn-pct 5.0
   :unattributed-ab-pct 25.0
   :ab-sustained-polls 3
   :fetch-bundle-blob-failed 3
   :rate-limit-ms 3600000})

(defn- sanitize-node-id
  [node-id]
  (-> (str (or node-id "unknown"))
      str/upper-case
      (str/replace #"[^A-Z0-9]+" "-")
      (str/replace #"^-+|-+$" "")))

(defn- diag-counter
  [diags & ks]
  (long (or (some #(get diags %) ks) 0)))

(defn- detect-node-alerts
  [snap thresholds prev-node-counters prev-node-streak]
  (let [node-id (str (or (:node-id snap) (:node_id snap) "unknown"))
        node-tag (sanitize-node-id node-id)
        sync-m (or (:sync snap) {})
        stall-ms (long (or (:stall_duration_ms sync-m) (:stall-duration-ms sync-m) 0))
        stalled? (or (true? (:stalled sync-m))
                     (>= stall-ms (:stall-duration-ms thresholds)))
        off-heap (or (:off_heap_attribution snap) (:off-heap-attribution snap) {})
        ab-pct (double (or (:unattributed_ab_pct off-heap) (:unattributed-ab-pct off-heap) 0.0))
        warn-pct (double (:unattributed-ab-warn-pct thresholds))
        crit-pct (double (:unattributed-ab-pct thresholds))
        sustained-n (long (:ab-sustained-polls thresholds))
        next-crit-polls (if (>= ab-pct crit-pct) (inc (long (or (:crit-polls prev-node-streak) 0))) 0)
        next-warn-polls (if (> ab-pct warn-pct) (inc (long (or (:warn-polls prev-node-streak) 0))) 0)
        next-streak {:warn-polls next-warn-polls :crit-polls next-crit-polls}
        diags (or (:diagnostics snap) {})
        cur-td-rej (diag-counter diags :telemetry-digest-publish-rejected :telemetry_digest_publish_rejected)
        cur-sla-rej (diag-counter diags :sla-report-publish-rejected :sla_report_publish_rejected)
        cur-pub-rej (+ cur-td-rej cur-sla-rej)
        cur-lag (diag-counter diags :event_loop_lag_high :event-loop-lag-high)
        cur-snap-slow (diag-counter diags :snapshot_encode_slow :snapshot-encode-slow)
        cur-fetch-fail (diag-counter diags :fetch-bundle-blob-failed :fetch_bundle_blob_failed)
        next-counters {:publish-rejected cur-pub-rej
                       :event-loop-lag-high cur-lag
                       :snapshot-encode-slow cur-snap-slow
                       :fetch-bundle-blob-failed cur-fetch-fail}
        has-prev? (map? prev-node-counters)
        delta-pub-rej (if has-prev? (max 0 (- cur-pub-rej (long (or (:publish-rejected prev-node-counters) 0)))) cur-pub-rej)
        delta-lag (if has-prev? (max 0 (- cur-lag (long (or (:event-loop-lag-high prev-node-counters) 0)))) cur-lag)
        delta-snap-slow (if has-prev? (max 0 (- cur-snap-slow (long (or (:snapshot-encode-slow prev-node-counters) 0)))) cur-snap-slow)
        delta-fetch-fail (if has-prev? (max 0 (- cur-fetch-fail (long (or (:fetch-bundle-blob-failed prev-node-counters) 0)))) cur-fetch-fail)
        os-th (get-in snap [:os :thresholds] {})
        os-high? (boolean (some true? (vals os-th)))
        alerts
        (cond-> []
          stalled?
          (conj {:item-id (str "AUTO-STALLED-EPOCH-" node-tag)
                 :kind :gap
                 :priority :p0
                 :title (str "Auto-filed: stalled finalized epoch on " node-id)
                 :evidence {:node-id node-id :stall-duration-ms stall-ms}})

          (>= next-crit-polls sustained-n)
          (conj {:item-id (str "AUTO-AB-LEAK-" node-tag)
                 :kind :gap
                 :priority :p1
                 :title (str "Auto-filed: sustained unattributed ArrayBuffer % (" ab-pct "% for " next-crit-polls " polls) on " node-id)
                 :evidence {:node-id node-id :unattributed-ab-pct ab-pct :sustained-polls next-crit-polls}})

          (and (< next-crit-polls sustained-n) (>= next-warn-polls sustained-n))
          (conj {:item-id (str "AUTO-AB-WARN-" node-tag)
                 :kind :gap
                 :priority :p2
                 :title (str "Auto-filed: sustained elevated unattributed ArrayBuffer % (" ab-pct "% for " next-warn-polls " polls) on " node-id)
                 :evidence {:node-id node-id :unattributed-ab-pct ab-pct :sustained-polls next-warn-polls}})

          (pos? delta-pub-rej)
          (conj {:item-id (str "AUTO-RUNTIME-PUBLISH-REJECTED-" node-tag)
                 :kind :issue
                 :priority :p1
                 :title (str "Auto-filed: new internal telemetry/SLA publish rejections (+" delta-pub-rej ") on " node-id)
                 :evidence {:node-id node-id :publish-rejected-delta delta-pub-rej :publish-rejected-total cur-pub-rej}})

          (pos? delta-lag)
          (conj {:item-id (str "AUTO-EVENT-LOOP-LAG-" node-tag)
                 :kind :issue
                 :priority :p1
                 :title (str "Auto-filed: new event_loop_lag_high spikes (+" delta-lag ") on " node-id)
                 :evidence {:node-id node-id :event-loop-lag-high-delta delta-lag :event-loop-lag-high-total cur-lag}})

          (pos? delta-snap-slow)
          (conj {:item-id (str "AUTO-SNAPSHOT-ENCODE-SLOW-" node-tag)
                 :kind :issue
                 :priority :p1
                 :title (str "Auto-filed: new snapshot_encode_slow events (+" delta-snap-slow ") on " node-id)
                 :evidence {:node-id node-id :snapshot-encode-slow-delta delta-snap-slow :snapshot-encode-slow-total cur-snap-slow}})

          (>= delta-fetch-fail (long (:fetch-bundle-blob-failed thresholds)))
          (conj {:item-id (str "AUTO-FETCH-BUNDLE-FAILED-" node-tag)
                 :kind :gap
                 :priority :p1
                 :title (str "Auto-filed: repeated bundle fetch failures (+" delta-fetch-fail ") on " node-id)
                 :evidence {:node-id node-id :fetch-bundle-blob-failed-delta delta-fetch-fail :fetch-bundle-blob-failed-total cur-fetch-fail}})

          os-high?
          (conj {:item-id (str "AUTO-OS-PRESSURE-" node-tag)
                 :kind :issue
                 :priority :p1
                 :title (str "Auto-filed: OS threshold pressure on " node-id)
                 :evidence {:node-id node-id :os-thresholds os-th}}))]
    {:node-id node-id
     :alerts alerts
     :next-counters next-counters
     :next-streak next-streak}))

(defn evaluate-telemetry-alerts
  "Pure Sans-IO evaluator mapping `/statusz` or `ctl status` telemetry maps into
   deduplicated `bitecho/tracker-actor-log-v1` `:upsert` events (`AUTO-<SIGNAL>-<NODE>`).
   - Evaluates counter DELTAS against `:prev-counters` (avoiding stale alerts from
     frozen historical counters) and requires sustained polls (`:ab-sustained-polls`,
     default 3) for ArrayBuffer warn (>5%) and leak (>=25%) alerts.
   - Evaluates `event_loop_lag_high` and `snapshot_encode_slow` deltas as `:p1` issues.
   - Suppresses duplicates for already-open items within `:rate-limit-ms`, emitting
     a counted `:diagnose` (`:telemetry-alert-deduped`) for every suppressed alert (Rule 5).
   Returns `{:events [...] :diagnostics [...] :next-counters {...} :next-ab-streak {...}}`."
  [status-snaps existing-snapshot opts]
  (let [thresholds (merge default-telemetry-thresholds (or (:thresholds opts) {}))
        now-ms (long (or (:now-ms opts) 0))
        actor (normalize-owner (or (:actor opts) :axiom))
        rate-limit-ms (long (or (:rate-limit-ms opts) (:rate-limit-ms thresholds)))
        prev-counters (or (:prev-counters opts) {})
        prev-ab-streak (or (:ab-streak opts) {})
        existing-by-id (into {}
                             (map (fn [it] [(or (:item-id it) (:id it)) it]))
                             (or (:items existing-snapshot) []))
        per-node (mapv (fn [snap]
                         (let [nid (str (or (:node-id snap) (:node_id snap) "unknown"))]
                           (detect-node-alerts snap thresholds (get prev-counters nid) (get prev-ab-streak nid))))
                       (or status-snaps []))
        next-counters (into prev-counters (map (juxt :node-id :next-counters)) per-node)
        next-ab-streak (into prev-ab-streak (map (juxt :node-id :next-streak)) per-node)
        candidates (mapcat :alerts per-node)
        {:keys [events diagnostics]}
        (reduce
         (fn [acc [idx cand]]
           (let [id (:item-id cand)
                 prev (get existing-by-id id)
                 prev-open? (and prev (open-state? (:state prev)))
                 prev-ts (long (or (:last-ts-ms prev) 0))
                 within-window? (and prev-open? (< (- now-ms prev-ts) rate-limit-ms))]
             (if within-window?
               (update acc :diagnostics conj
                       {:fx/type :fx/diagnose
                        :type :diagnose
                        :reason :telemetry-alert-deduped
                        :item-id id
                        :actor actor})
               (update acc :events conj
                       {:event-id (str (name actor) "-auto-" now-ms "-" idx)
                        :ts-ms (+ now-ms idx)
                        :op :upsert
                        :item-id id
                        :fields {:kind (:kind cand)
                                 :title (:title cand)
                                 :state :backlog
                                 :priority (:priority cand)
                                 :owner :unowned
                                 :simon-go? false
                                 :blocked-by #{}
                                 :blocking-gates [:needs-triage]
                                 :evidence (:evidence cand)
                                 :next-action "Triage auto-filed telemetry alert"}}))))
         {:events [] :diagnostics []}
         (map-indexed vector candidates))]
    {:events events
     :diagnostics diagnostics
     :next-counters next-counters
     :next-ab-streak next-ab-streak}))

(defn step-telemetry-watcher
  "Stateful-boundary pure reducer honoring the L5 Poll-0 baseline-only precondition:
   - When `watcher-state` is nil or not yet `:seeded?`, treats Poll 0 as baseline-only:
     seeds `:prev-counters` and `:ab-streak` from `status-snaps`, emits ZERO alert events
     (preventing stale cumulative-counter alerts), and emits a counted `:diagnose`
     `:telemetry-baseline-seeded` (Rule 5).
   - On subsequent polls (`:seeded? true`), delegates to `evaluate-telemetry-alerts`
     threading `:prev-counters` and `:ab-streak` cleanly.
   Returns `{:watcher-state <next-ws> :events [...] :diagnostics [...]}`."
  [watcher-state status-snaps existing-snapshot opts]
  (let [ws (or watcher-state {})
        actor (normalize-owner (or (:actor opts) :axiom))
        thresholds (merge default-telemetry-thresholds (or (:thresholds opts) {}))]
    (if-not (:seeded? ws)
      (let [per-node (mapv (fn [snap]
                             (detect-node-alerts snap thresholds nil nil))
                           (or status-snaps []))
            seeded-counters (into {} (map (juxt :node-id :next-counters)) per-node)
            seeded-streak (into {} (map (juxt :node-id :next-streak)) per-node)
            node-ids (vec (sort (keys seeded-counters)))]
        {:watcher-state {:seeded? true
                         :prev-counters seeded-counters
                         :ab-streak seeded-streak}
         :events []
         :diagnostics [{:fx/type :fx/diagnose
                        :type :diagnose
                        :reason :telemetry-baseline-seeded
                        :actor actor
                        :nodes node-ids}]})
      (let [res (evaluate-telemetry-alerts
                 status-snaps
                 existing-snapshot
                 (assoc opts
                        :prev-counters (:prev-counters ws)
                        :ab-streak (:ab-streak ws)))]
        {:watcher-state {:seeded? true
                         :prev-counters (:next-counters res)
                         :ab-streak (:next-ab-streak res)}
         :events (:events res)
         :diagnostics (:diagnostics res)}))))
