(ns bitecho.index.entity-envelope
  "Pure Sans-IO `.cljc` Prototype for `BIP-UNIFIED-ENTITY-ENVELOPE` (`bitecho/entity-envelope-v1`).

   Unifies typed on-network records (`:artifact`, `:capability`, `:bounty`, `:tracker-item`,
   `:release`, `:eval-report`) under a single content-addressed, monotonic-sequence outer
   envelope with:
   - Deterministic, permutation-invariant folding per `[subnet type id]` (`fold-envelopes`),
   - Optional authority pinning (`:pinned-authorities`) and monotonic rollback guards (`:prev-seqs`),
   - Ephemeral derived `clj-datalog` read indexing (`envelopes->db`, `query-entities`) enabling
     cross-entity and cross-subnet Datalog joins over `:entity/tags` and `:entity/refs`,
   - Pure read-side adapters (`tracker-item->envelope`, `bounty->envelope`, `capability->envelope`)
     requiring zero wire-protocol or consensus changes."
  (:require [bitecho.bech32m :as bech32m]
            [clojure.string :as str]
            [datalog.index :as idx]
            [datalog.query :as dq]))

(def envelope-schema
  "Canonical schema identifier for unified entity envelopes."
  "bitecho/entity-envelope-v1")

(def known-entity-types
  "Open vocabulary of canonical entity types (unknown keyword types are preserved with warning)."
  #{:artifact :capability :bounty :tracker-item :release :eval-report})

(def max-query-chars
  "Maximum character budget for bounded Datalog queries over the entity index."
  4096)

(def max-query-clauses
  "Maximum number of `:where` clauses permitted in a single entity Datalog query."
  24)

(def default-max-query-rows
  "Default maximum rows returned by `query-entities` before counted truncation."
  500)

(def max-entity-tags
  "Maximum number of tags permitted per entity envelope."
  64)

(def max-entity-refs
  "Maximum number of cross-entity refs permitted per entity envelope."
  128)

(def max-payload-depth
  "Maximum nesting depth permitted for `:entity/payload` (hardening untrusted ingestion)."
  8)

(def max-payload-nodes
  "Maximum total recursive nodes/elements permitted in `:entity/payload` before serialization (M2)."
  1024)

(def max-payload-chars
  "Maximum cumulative scalar character budget permitted for `:entity/payload` (M2 pre-serialization)."
  65536)

(defn- scalar-char-cost
  [x]
  (cond
    (nil? x) 4
    (boolean? x) 5
    (string? x) (+ 2 (count x))
    (keyword? x) (+ 1 (count (or (namespace x) "")) (if (namespace x) 1 0) (count (name x)))
    (symbol? x) (+ (count (or (namespace x) "")) (if (namespace x) 1 0) (count (name x)))
    (number? x) (count (str x))
    :else (count (str x))))

(defn- payload-budget-walk
  "Pre-serialization bounded recursive walker (M2). Tracks remaining `[nodes chars]` with early
   termination (`nil` on overflow) so wide flat or deeply nested payloads never allocate huge strings."
  [x depth nodes-left chars-left]
  (let [n1 (dec (long nodes-left))]
    (cond
      (or (neg? depth) (neg? n1) (neg? (long chars-left)))
      nil

      (map? x)
      (reduce-kv
       (fn [[n c] k v]
         (if-let [[n' c'] (payload-budget-walk k (dec depth) n (- c 2))]
           (if-let [[n'' c''] (payload-budget-walk v (dec depth) n' (- c' 2))]
             [n'' c'']
             (reduced nil))
           (reduced nil)))
       [n1 (- (long chars-left) 2)]
       x)

      (coll? x)
      (reduce
       (fn [[n c] elem]
         (if-let [[n' c'] (payload-budget-walk elem (dec depth) n (- c 1))]
           [n' c']
           (reduced nil)))
       [n1 (- (long chars-left) 2)]
       x)

      :else
      (let [c1 (- (long chars-left) (scalar-char-cost x))]
        (when-not (neg? c1)
          [n1 c1])))))

(defn- valid-payload?
  [payload]
  (or (nil? payload)
      (and (map? payload)
           (some? (payload-budget-walk payload max-payload-depth max-payload-nodes max-payload-chars)))))

(defn- normalize-hex-lc
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- hex-str?
  [s]
  (boolean (re-matches #"^[0-9a-f]+$" s)))

(defn- valid-authority?
  [s]
  (boolean
   (when (and (string? s) (not (str/blank? s)))
     (let [trimmed (str/trim s)
           lc (str/lower-case trimmed)]
       (cond
         (str/starts-with? lc "echp1")
         ;; L2: pass raw trimmed string to bech32m->principal so mixed-case BIP-350 strings fail closed.
         (and (or (= trimmed lc) (= trimmed (str/upper-case trimmed)))
              (:ok? (bech32m/bech32m->principal trimmed)))

         (hex-str? lc)
         (contains? #{88 3904 3948} (count lc))

         :else false)))))

(defn- valid-cid64?
  [s]
  (when-let [h (normalize-hex-lc s)]
    (boolean (re-matches #"^[0-9a-f]{64}$" h))))

(defn- valid-tag?
  [t]
  (or (keyword? t)
      (and (string? t) (not (str/blank? t)))))

(defn- valid-ref?
  [r]
  (and (map? r)
       (string? (:target-id r))
       (not (str/blank? (:target-id r)))
       (or (nil? (:rel r)) (keyword? (:rel r)))
       (or (nil? (:target-subnet r))
           (and (string? (:target-subnet r))
                (not (str/blank? (:target-subnet r)))))))

(defn valid-envelope?
  "Strict fail-closed validator for `bitecho/entity-envelope-v1` maps.
   Signature-Boundary Invariant: validates structural schema, PQC/Bech32m authority format,
   64-hex CID format, collection bounds, and `:entity/payload` depth/size caps. Callers/shells
   MUST cryptographically verify pointer/blob signatures (`verify-pointer` / `verify-directory-pointer`
   and `SHA-256 == cid`) before ingesting untrusted network bytes into `fold-envelopes`."
  [env]
  (and (map? env)
       (= envelope-schema (:schema env))
       (string? (:entity/id env))
       (not (str/blank? (:entity/id env)))
       (keyword? (:entity/type env))
       (string? (:entity/subnet env))
       (not (str/blank? (:entity/subnet env)))
       (valid-authority? (:entity/authority env))
       (integer? (:entity/seq env))
       (not (neg? (:entity/seq env)))
       (valid-cid64? (:entity/cid env))
       (keyword? (:entity/status env))
       (integer? (:entity/updated-at-ms env))
       (not (neg? (:entity/updated-at-ms env)))
       (valid-payload? (:entity/payload env))
       (let [tags (:entity/tags env)]
         (or (nil? tags)
             (and (set? tags)
                  (<= (count tags) max-entity-tags)
                  (every? valid-tag? tags))))
       (let [refs (:entity/refs env)]
         (or (nil? refs)
             (and (vector? refs)
                  (<= (count refs) max-entity-refs)
                  (every? valid-ref? refs))))))

(defn entity-key
  "Canonical composite key `[subnet type id]` for an entity envelope."
  [env]
  [(:entity/subnet env) (:entity/type env) (:entity/id env)])

(defn- envelope-order-key
  "Total deterministic ordering key for conflict resolution on identical `[subnet type id]`."
  [env]
  [(long (:entity/seq env))
   (long (:entity/updated-at-ms env))
   (or (normalize-hex-lc (:entity/cid env)) "")
   (or (normalize-hex-lc (:entity/authority env)) "")])

(defn- normalize-pin-set
  "Normalizes a `:pinned-authorities` entry (single authority string or collection/set of
   allowed authorities) into a lowercase authority set (M1 multi-seat support)."
  [expected]
  (cond
    (nil? expected) nil
    (string? expected) (when-let [h (normalize-hex-lc expected)] #{h})
    (coll? expected) (let [s (into #{} (keep normalize-hex-lc) expected)]
                       (when (seq s) s))
    :else nil))

(defn fold-envelopes
  "Deterministically folds a collection of `bitecho/entity-envelope-v1` maps into their latest
   state per `[subnet type id]` (permutation-invariant).
   Options:
   - `:pinned-authorities` map of `{[subnet type id] auth-or-set}` (or `{subnet auth-or-set}`)
     where each value is either a single authority string or a set/collection of allowed authorities.
   - `:require-pinned-authority?` (default `false`): when `true` (M1 fail-closed mode for live
     shell/MCP ingestion), any envelope lacking a matching pin in `:pinned-authorities` is rejected
     with `:entity-authority-pin-required`.
   - `:prev-seqs` map of `{[subnet type id] min-accepted-seq}` enforcing monotonic rollback protection.
   Every rejected or malformed envelope emits a counted `:diagnose` entry (Rule 5)."
  ([envelopes]
   (fold-envelopes envelopes {}))
  ([envelopes {:keys [pinned-authorities require-pinned-authority? prev-seqs]}]
   (let [pins (or pinned-authorities {})
         req-pin? (boolean require-pinned-authority?)
         mins (or prev-seqs {})
         {:keys [by-key diags]}
         (reduce
          (fn [{:keys [by-key] :as acc} raw-env]
            (if-not (valid-envelope? raw-env)
              (update acc :diags conj {:effect :diagnose
                                       :reason :malformed-entity-envelope
                                       :entity-id (when (map? raw-env) (:entity/id raw-env))})
              (let [env (assoc raw-env
                               :entity/authority (normalize-hex-lc (:entity/authority raw-env))
                               :entity/cid (normalize-hex-lc (:entity/cid raw-env)))
                    k (entity-key env)
                    raw-pin (or (get pins k) (get pins (:entity/subnet env)))
                    expected-set (normalize-pin-set raw-pin)
                    min-seq (get mins k)]
                (cond
                  (and req-pin? (nil? expected-set))
                  (update acc :diags conj {:effect :diagnose
                                           :reason :entity-authority-pin-required
                                           :entity-key k
                                           :actual (:entity/authority env)})

                  (and expected-set (not (contains? expected-set (:entity/authority env))))
                  (update acc :diags conj {:effect :diagnose
                                           :reason :entity-authority-mismatch
                                           :entity-key k
                                           :expected expected-set
                                           :actual (:entity/authority env)})

                  (and (integer? min-seq) (< (long (:entity/seq env)) (long min-seq)))
                  (update acc :diags conj {:effect :diagnose
                                           :reason :entity-seq-rollback
                                           :entity-key k
                                           :seq (:entity/seq env)
                                           :min-seq min-seq})

                  :else
                  (let [cur (get by-key k)
                        keep-new? (or (nil? cur)
                                      (pos? (compare (envelope-order-key env)
                                                     (envelope-order-key cur))))]
                    (if keep-new?
                      (assoc-in acc [:by-key k] env)
                      acc))))))
          {:by-key {} :diags []}
          (or envelopes []))
         sorted-keys (sort-by (fn [[sub et id]] [(str sub) (name et) (str id)]) (keys by-key))
         entities (mapv #(get by-key %) sorted-keys)
         revoked-cnt (count (filter #(= :revoked (:entity/status %)) entities))]
     {:ok? true
      :schema envelope-schema
      :by-key by-key
      :entities entities
      :entity-count (count entities)
      :revoked-count revoked-cnt
      :diagnostics diags})))

(def entity-datalog-schema
  "Derived in-memory `clj-datalog` schema for `bitecho/entity-envelope-v1`.
   Uses per-ref sub-entities (`:entity/ref` -> `{:ref/parent :ref/rel :ref/target :ref/subnet}`)
   so multi-ref entities never cross-product rels and targets in Datalog joins, while also
   indexing flat `:entity/ref-target` for simple 1-hop target lookups."
  {:entity/tag {:db/cardinality :db.cardinality/many}
   :entity/ref {:db/cardinality :db.cardinality/many}
   :entity/ref-target {:db/cardinality :db.cardinality/many}})

(defn envelopes->db
  "Projects folded entity envelopes into an ephemeral in-memory `clj-datalog` index.
   Never persisted to disk. Indexes core envelope attributes, `:entity/tag` (multi-valued),
   `:entity/ref-target` (simple 1-hop target lookup), and per-ref sub-entities (`:entity/ref`
   with `:ref/parent`, `:ref/rel`, `:ref/target`, `:ref/subnet`) preserving exact correspondence
   for entities with multiple refs."
  [folded-or-envelopes]
  (let [entities (if (and (map? folded-or-envelopes) (contains? folded-or-envelopes :entities))
                   (:entities folded-or-envelopes)
                   (:entities (fold-envelopes folded-or-envelopes)))
        n-entities (count entities)]
    (:db
     (reduce
      (fn [{:keys [db next-ref-eid]} [eid env]]
        (let [scalars {:entity/id (:entity/id env)
                       :entity/type (:entity/type env)
                       :entity/subnet (:entity/subnet env)
                       :entity/authority (:entity/authority env)
                       :entity/seq (:entity/seq env)
                       :entity/cid (:entity/cid env)
                       :entity/status (:entity/status env)
                       :entity/updated-at-ms (:entity/updated-at-ms env)}
              db1 (:db (idx/transact-map db eid scalars 1))
              db2 (reduce (fn [d t]
                            (:db (idx/assert-datom d eid :entity/tag t 1)))
                          db1
                          (:entity/tags env))]
          (reduce
           (fn [{:keys [db next-ref-eid]} r]
             (if (and (map? r) (string? (:target-id r)))
               (let [ref-eid next-ref-eid
                     ref-map (cond-> {:ref/parent eid
                                      :ref/target (:target-id r)}
                               (:rel r) (assoc :ref/rel (:rel r))
                               (:target-subnet r) (assoc :ref/subnet (:target-subnet r)))
                     d1 (:db (idx/assert-datom db eid :entity/ref-target (:target-id r) 1))
                     d2 (:db (idx/assert-datom d1 eid :entity/ref ref-eid 1))
                     d3 (:db (idx/transact-map d2 ref-eid ref-map 1))]
                 {:db d3 :next-ref-eid (inc ref-eid)})
               {:db db :next-ref-eid next-ref-eid}))
           {:db db2 :next-ref-eid next-ref-eid}
           (:entity/refs env))))
      {:db (idx/init-db {:schema entity-datalog-schema})
       :next-ref-eid (inc n-entities)}
      (map-indexed (fn [i env] [(inc i) env]) entities)))))

(defn- count-clause-tree
  "Recursively counts Datalog `:where` clauses, including nested `(or ...)`, `(not ...)`,
   `(and ...)`, `(or-join ...)`, and `(not-join ...)` trees, stopping early once `limit` is exceeded."
  [form limit]
  (cond
    (<= limit 0) 1
    (vector? form) 1
    (seq? form)
    (let [head (first form)]
      (if (contains? '#{or not and or-join not-join} head)
        (let [children (if (contains? '#{or-join not-join} head)
                         (drop 2 form)
                         (rest form))]
          (reduce (fn [acc child]
                    (let [next-acc (+ acc (count-clause-tree child (- limit acc)))]
                      (if (> next-acc limit) (reduced next-acc) next-acc)))
                  1
                  children))
        1))
    :else 1))

(defn- count-where-clauses
  [query]
  (let [where-tail (rest (drop-while #(not= :where %) query))
        top-clauses (take-while #(not (keyword? %)) where-tail)]
    (reduce (fn [acc c]
              (let [next-acc (+ acc (count-clause-tree c (- (inc max-query-clauses) acc)))]
                (if (> next-acc max-query-clauses) (reduced next-acc) next-acc)))
            0
            top-clauses)))

(defn- valid-in-clause?
  "Strict validator for optional `:in` clause in untrusted/MCP Datalog queries.
   When `:in` is present, permits only `$` (single DB source) — rejecting arbitrary
   external bindings/functions until explicitly parameterized."
  [query]
  (if-not (some #(= :in %) query)
    true
    (let [in-tail (rest (drop-while #(not= :in %) query))
          in-forms (vec (take-while #(not (keyword? %)) in-tail))]
      (= ['$] in-forms))))

(defn query-entities
  "Executes a bounded read-only `clj-datalog` query against an ephemeral entity `db`.
   Fails closed with counted `:diagnose` on malformed, oversized, excessive-clause (including
   nested logical trees), or unsupported `:in` queries, and emits a counted
   `:datalog-query-rows-truncated` `:diagnose` if results exceed `:max-rows`."
  ([db query]
   (query-entities db query {}))
  ([db query {:keys [max-rows] :or {max-rows default-max-query-rows}}]
   (let [cap (max 1 (min default-max-query-rows (long (or max-rows default-max-query-rows))))]
     (cond
       (or (not (vector? query))
           (> (count (pr-str query)) max-query-chars)
           (not (some #(= :find %) query))
           (not (some #(= :where %) query))
           (not (valid-in-clause? query))
           (> (count-where-clauses query) max-query-clauses))
       {:ok? false
        :error :invalid-datalog-query
        :diagnostics [{:effect :diagnose
                       :reason :invalid-datalog-query}]}

       :else
       (try
         (let [res (dq/q db query {:allow-partial? true})]
           (if (:ok? res)
             (let [all-rows (vec (sort-by pr-str (set (:results res))))
                   total (count all-rows)
                   truncated? (> total cap)
                   rows (set (if truncated? (subvec all-rows 0 cap) all-rows))
                   diags (if truncated?
                           [{:effect :diagnose
                             :reason :datalog-query-rows-truncated
                             :returned cap
                             :total total}]
                           [])]
               {:ok? true
                :rows rows
                :total-rows total
                :truncated? truncated?
                :basis (:basis res)
                :diagnostics diags})
             {:ok? false
              :error (or (:error res) :datalog-query-failed)
              :diagnostics [{:effect :diagnose
                             :reason (or (:error res) :datalog-query-failed)}]}))
         (catch #?(:clj Throwable :cljs :default) e
           {:ok? false
            :error :datalog-query-failed
            :message #?(:clj (.getMessage e) :cljs (.-message e))
            :diagnostics [{:effect :diagnose
                           :reason :datalog-query-failed}]}))))))

;; ---------------------------------------------------------------------------
;; Pure Read-Side Adapters (Zero Wire-Protocol Changes)
;; ---------------------------------------------------------------------------

(defn tracker-item->envelope
  "Lifts a folded `bitecho/tracker-v1` item into a `bitecho/entity-envelope-v1` map."
  [item {:keys [subnet authority seq cid]}]
  (let [st (:state item)
        env-status (if (contains? #{:closed :tabled :superseded} st) :closed :active)]
    {:schema envelope-schema
     :entity/id (str (:item-id item))
     :entity/type :tracker-item
     :entity/subnet (or subnet "bitecho.org/dev")
     :entity/authority authority
     :entity/seq (long (or seq 0))
     :entity/cid cid
     :entity/status env-status
     :entity/tags (set (remove nil? [(:priority item) (:group item) (:owner item)]))
     :entity/refs (mapv (fn [dep] {:rel :blocked-by :target-id (str dep) :target-subnet (or subnet "bitecho.org/dev")})
                        (:blocked-by item))
     :entity/updated-at-ms (long (or (:last-ts-ms item) 0))
     :entity/payload (select-keys item [:title :state :priority :group :owner :next-action :simon-go?])}))

(defn bounty->envelope
  "Lifts a bounty record into a `bitecho/entity-envelope-v1` map with a `:references-bip` edge."
  [bounty {:keys [subnet authority seq cid]}]
  {:schema envelope-schema
   :entity/id (str (:bounty-id bounty))
   :entity/type :bounty
   :entity/subnet (or subnet "bitecho.org/dev")
   :entity/authority authority
   :entity/seq (long (or seq 0))
   :entity/cid cid
   :entity/status (or (:status bounty) :active)
   :entity/tags #{:bounty}
   :entity/refs (cond-> []
                  (string? (:bip-id bounty))
                  (conj {:rel :references-bip :target-id (:bip-id bounty) :target-subnet (or subnet "bitecho.org/dev")}))
   :entity/updated-at-ms (long (or (:updated-at-ms bounty) 0))
   :entity/payload (select-keys bounty [:amount :bip-id :bip-cid :escrow-id])})

(defn capability->envelope
  "Lifts a capability descriptor into a `bitecho/entity-envelope-v1` map."
  [cap {:keys [subnet authority seq cid]}]
  {:schema envelope-schema
   :entity/id (str (:capability-id cap))
   :entity/type :capability
   :entity/subnet (or subnet "bitecho.org/infra")
   :entity/authority authority
   :entity/seq (long (or seq 0))
   :entity/cid cid
   :entity/status (or (:status cap) :active)
   :entity/tags (set (remove nil? [:capability (when-let [t (:capability-type cap)]
                                                 (if (keyword? t) t (keyword (str t))))]))
   :entity/refs []
   :entity/updated-at-ms (long (or (:updated-at-ms cap) 0))
   :entity/payload (select-keys cap [:capability-type :price-echo :burn-floor])})

(defn record->entity-envelope
  "BIP-059 §2 P5 / S3-internal: Pure read-only projection of a unified `bitecho.core.record`
   (or `:pointer/*` map) into a `bitecho/entity-envelope-v1` view. Never stored on wire or disk."
  ([rec] (record->entity-envelope rec {}))
  ([rec {:keys [entity-type tags refs updated-at-ms payload]}]
   (let [sub (or (:subnet rec) (:pointer/subnet rec) "bitecho.org/dev")
         path (or (:path rec) (:pointer/path rec) "")
         target (if (contains? rec :target) (:target rec) (:pointer/target rec))
         auth (or (:authority rec) (:pointer/authority rec))
         seq-n (long (or (:seq rec) (:pointer/seq rec) 0))
         term (long (or (:leader-term rec) (:pointer/leader-term rec) 0))
         mode (or (:mode rec) (:pointer/mode rec) :full)]
     {:schema envelope-schema
      :entity/id (str path)
      :entity/type (or entity-type :artifact)
      :entity/subnet (str sub)
      :entity/authority auth
      :entity/seq seq-n
      :entity/cid target
      :entity/status (if (some? target) :active :tombstoned)
      :entity/tags (into #{} (remove nil?) (or tags [mode]))
      :entity/refs (vec (or refs []))
      :entity/updated-at-ms (long (or updated-at-ms 0))
      :entity/payload (merge {:leader-term term :mode mode}
                             (when (map? payload) payload))})))
