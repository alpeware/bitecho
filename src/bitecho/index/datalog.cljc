(ns bitecho.index.datalog
  "BIP-034 PR 1: Pure Sans-IO `.cljc` Derived `clj-datalog` Read Index for Unified Pointers,
   Verified-Once Capabilities, and Subscribed Subnets.

   Hard architectural boundaries (BIP-034 §2):
   - Derived read index ONLY — never authoritative BFT consensus state.
   - Never persisted to `state.fressian` (stripped in both `state/root` and
     `light_node/core/dedup-light-state-for-persistence`).
   - Hard secrets boundary: never transacts private keys, session crypto secrets,
     group keys, or decrypted plaintext.
   - Monotonic invalidation parity: every overwrite, tombstone, revocation, or subnet
     update retracts prior entity datoms before asserting the new state."
  (:require [bitecho.core.storage :as storage]
            [clojure.set :as set]
            [clojure.string :as str]
            [datalog.btree :as btree]
            [datalog.compare :as cmp]
            [datalog.index :as idx]))

(def read-index-schema
  "Normalized scalar schema for BIP-034 PR 1 derived read indexes.
   Nested `:capability/metadata` is intentionally excluded from AVET."
  {:pointer/key {:db/cardinality :db.cardinality/one}
   :pointer/subnet {:db/cardinality :db.cardinality/one}
   :pointer/path {:db/cardinality :db.cardinality/one}
   :pointer/kind {:db/cardinality :db.cardinality/one}
   :pointer/authority {:db/cardinality :db.cardinality/one}
   :pointer/target-cid {:db/cardinality :db.cardinality/one}
   :pointer/seq {:db/cardinality :db.cardinality/one}
   :pointer/tombstoned? {:db/cardinality :db.cardinality/one}
   :pointer/mode {:db/cardinality :db.cardinality/one}
   :pointer/anchor-cid {:db/cardinality :db.cardinality/one}
   :pointer/chain-depth {:db/cardinality :db.cardinality/one}
   :capability/key {:db/cardinality :db.cardinality/one}
   :capability/id {:db/cardinality :db.cardinality/one}
   :capability/type {:db/cardinality :db.cardinality/one}
   :capability/provider {:db/cardinality :db.cardinality/one}
   :capability/subnet {:db/cardinality :db.cardinality/one}
   :capability/path {:db/cardinality :db.cardinality/one}
   :capability/price-echo {:db/cardinality :db.cardinality/one}
   :capability/burn-floor {:db/cardinality :db.cardinality/one}
   :capability/seq {:db/cardinality :db.cardinality/one}
   :capability/target-cid {:db/cardinality :db.cardinality/one}
   :capability/blob-cid {:db/cardinality :db.cardinality/one}
   :capability/verified? {:db/cardinality :db.cardinality/one}
   :subnet/id {:db/cardinality :db.cardinality/one}
   ;; BIP-034 PR 2: Petnames & Rolodex Bidirectional AVET Read Index
   :contact/petname {:db/cardinality :db.cardinality/one}
   :contact/pubkey {:db/cardinality :db.cardinality/one}
   :contact/advisory-twin? {:db/cardinality :db.cardinality/one}
   :contact/allowed-action {:db/cardinality :db.cardinality/many}
   :contact/tombstoned? {:db/cardinality :db.cardinality/one}
   :contact/notes {:db/cardinality :db.cardinality/one}
   :rolodex-subnet/id {:db/cardinality :db.cardinality/one}
   :rolodex-session/id {:db/cardinality :db.cardinality/one}})

(defn- norm-str
  [x]
  (when (some? x)
    (cond
      (string? x) x
      (keyword? x) (if-let [ns-s (namespace x)]
                     (str ns-s "/" (name x))
                     (name x))
      :else (str x))))

(defn- norm-lower
  [x]
  (when-let [s (norm-str x)]
    (str/lower-case (str/trim s))))

(defn- norm-cap-type
  [raw-type]
  (when (some? raw-type)
    (if (keyword? raw-type)
      (subs (str raw-type) 1)
      (str/replace (str raw-type) #"^:+" ""))))

(defn- norm-kind
  [kind]
  (if (keyword? kind) kind :generic))

(defn- pointer-eid
  [subnet path]
  [:pointer/key [(or (norm-str subnet) "") (or (norm-str path) "")]])

(defn- capability-eid
  [subnet path]
  [:capability/key [(or (norm-str subnet) "") (or (norm-str path) "")]])

(defn- subnet-eid
  [subnet]
  [:subnet/id (or (norm-str subnet) "")])

(defn- contact-eid
  [petname]
  [:contact/petname (or (norm-lower petname) "")])

(defn- next-tx
  [ri]
  (let [n (inc (long (or (:tx-counter ri) 0)))]
    [(assoc ri :tx-counter n) [:read-index n]]))

(defn- retract-entity
  "Purely removes all datoms for entity `e` from EAVT, AEVT, and AVET via
   `datalog.index/retract-entity`, decrementing `:value-bytes-est` symmetrically."
  [db e]
  (idx/retract-entity db e))

(defn- entity->map
  "Materializes all live attributes of entity `e` from EAVT in O(log N + attrs)."
  [db e]
  (let [datoms (btree/range-slice (:eavt db)
                                  [e nil nil nil]
                                  [e cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                  idx/compare-eavt)]
    (when (seq datoms)
      (reduce (fn [m [_ a v _]] (assoc m a v)) {} datoms))))

(defn- state-source-refs
  "Captures persistent map identities of canonical state collections for O(1) freshness checks."
  [state]
  {:pointers (:pointers state)
   :artifact-pointers (:artifact-pointers state)
   :artifact-tombstones (:artifact-tombstones state)
   :storage-pointers (:storage-pointers state)
   :capabilities (:capabilities state)
   :capability-blobs (:capability-blobs state)
   :blobs (:blobs state)
   :subscribed-subnets (:subscribed-subnets state)
   :petnames (:petnames state)
   :petname-meta (:petname-meta state)})

(defn source-refs-fresh?
  "Returns true iff `ri`'s recorded `:source-refs` match all canonical persistent map
   identities on `state`."
  [ri state]
  (boolean
   (when-let [refs (when (map? ri) (:source-refs ri))]
     (and (identical? (:pointers refs) (:pointers state))
          (identical? (:artifact-pointers refs) (:artifact-pointers state))
          (identical? (:artifact-tombstones refs) (:artifact-tombstones state))
          (identical? (:storage-pointers refs) (:storage-pointers state))
          (identical? (:capabilities refs) (:capabilities state))
          (identical? (:capability-blobs refs) (:capability-blobs state))
          (identical? (:blobs refs) (:blobs state))
          (identical? (:subscribed-subnets refs) (:subscribed-subnets state))
          (identical? (:petnames refs) (:petnames state))
          (identical? (:petname-meta refs) (:petname-meta state))))))

(defn- pointer-tombstone?
  "Canonical Bitecho tombstone predicate: matches explicit `:pointer/tombstone? true`
   OR canonical Bitecho nil-target tombstones (`:pointer/target nil` and `:pointer/target-cid nil`)."
  [ptr]
  (boolean (and (map? ptr)
                (or (:pointer/tombstone? ptr)
                    (and (nil? (:pointer/target ptr))
                         (nil? (:pointer/target-cid ptr)))))))

(defn init-read-index
  "Creates an empty derived BIP-034 read index."
  []
  {:db (idx/init-db {:schema read-index-schema})
   :tx-counter 0
   :capability-meta {}
   :source-refs nil})

(defn with-source-refs
  "Associates canonical persistent map references from `state` onto `read-index`
   so subsequent `ensure-read-index` calls run in O(1)."
  [ri state]
  (assoc ri :source-refs (state-source-refs state)))

(defn- pointer-attrs
  [subnet path kind ptr tombstoned?]
  (let [sub-s (or (norm-str subnet) "")
        path-s (or (norm-str path) "")
        auth-s (norm-lower (:pointer/authority ptr))
        cid-s (when-not tombstoned?
                (norm-str (or (:pointer/target ptr) (:pointer/target-cid ptr))))
        seq-n (long (or (:pointer/seq ptr) 0))
        mode (:pointer/mode ptr)
        anchor-cid (norm-str (:pointer/anchor-cid ptr))
        chain-depth (:pointer/chain-depth ptr)]
    (cond-> {:pointer/key [sub-s path-s]
             :pointer/subnet sub-s
             :pointer/path path-s
             :pointer/kind (norm-kind kind)
             :pointer/seq seq-n
             :pointer/tombstoned? (boolean tombstoned?)}
      (some? auth-s) (assoc :pointer/authority auth-s)
      (some? cid-s) (assoc :pointer/target-cid cid-s)
      (and (not tombstoned?) (or (keyword? mode) (string? mode)))
      (assoc :pointer/mode mode)
      (and (not tombstoned?) (some? anchor-cid))
      (assoc :pointer/anchor-cid anchor-cid)
      (and (not tombstoned?) (number? chain-depth))
      (assoc :pointer/chain-depth (long chain-depth)))))

(defn upsert-pointer
  "Atomically retracts any prior datoms for `[subnet path]` and asserts normalized pointer
   datoms (including optional BIP-035 delta scalars when present).
   Delegates to `tombstone-pointer` when `ptr` is a canonical tombstone."
  [ri subnet path kind ptr]
  (if (pointer-tombstone? ptr)
    (let [ri0 (or ri (init-read-index))
          sub-s (or (norm-str subnet) "")
          path-s (or (norm-str path) "")
          p-eid (pointer-eid sub-s path-s)
          c-eid (capability-eid sub-s path-s)
          [ri1 tx] (next-tx ri0)
          db1 (-> (:db ri1)
                  (retract-entity p-eid)
                  (retract-entity c-eid))
          attrs (pointer-attrs sub-s path-s kind ptr true)
          db2 (:db (idx/transact-map db1 p-eid attrs tx))]
      (-> ri1
          (assoc :db db2)
          (update :capability-meta dissoc [sub-s path-s])))
    (let [ri0 (or ri (init-read-index))
          eid (pointer-eid subnet path)
          [ri1 tx] (next-tx ri0)
          db1 (retract-entity (:db ri1) eid)
          attrs (pointer-attrs subnet path kind ptr false)
          db2 (:db (idx/transact-map db1 eid attrs tx))]
      (assoc ri1 :db db2))))

(defn tombstone-pointer
  "Atomically retracts any prior live datoms (including `:pointer/target-cid` and optional
   delta scalars) for `[subnet path]` and asserts a tombstoned pointer record.
   Also revokes any capability record at `[subnet path]`."
  [ri subnet path kind ptr]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (norm-str subnet) "")
        path-s (or (norm-str path) "")
        p-eid (pointer-eid sub-s path-s)
        c-eid (capability-eid sub-s path-s)
        [ri1 tx] (next-tx ri0)
        db1 (-> (:db ri1)
                (retract-entity p-eid)
                (retract-entity c-eid))
        attrs (pointer-attrs sub-s path-s kind ptr true)
        db2 (:db (idx/transact-map db1 p-eid attrs tx))]
    (-> ri1
        (assoc :db db2)
        (update :capability-meta dissoc [sub-s path-s]))))

(defn revoke-capability
  "Atomically retracts all capability and pointer datoms for `[subnet path]` and clears
   cached capability metadata."
  [ri subnet path]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (norm-str subnet) "")
        path-s (or (norm-str path) "")
        p-eid (pointer-eid sub-s path-s)
        c-eid (capability-eid sub-s path-s)
        db1 (-> (:db ri0)
                (retract-entity c-eid)
                (retract-entity p-eid))]
    (-> ri0
        (assoc :db db1)
        (update :capability-meta dissoc [sub-s path-s]))))

(defn upsert-capability
  "Verifies a capability descriptor ONCE on ingest via `storage/unpack-capability-descriptor`,
   atomically retracts prior datoms for `[subnet path]`, and asserts normalized scalar
   capability + pointer datoms. Fails closed (retracts BOTH capability AND pointer datoms
   for `[subnet path]`, closing Axiom M1) if verification fails."
  [ri subnet path ptr blob]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (norm-str subnet) "")
        path-s (or (norm-str path) "")
        p-eid (pointer-eid sub-s path-s)
        c-eid (capability-eid sub-s path-s)
        blob-cid (norm-str (or (:pointer/target ptr) (:pointer/target-cid ptr)))
        verified (if (and (map? ptr) (map? blob))
                   (storage/unpack-capability-descriptor {:blob blob :pointer ptr :min-expected-seq 0})
                   {:ok? false :error :missing-capability-blob})]
    (if-not (:ok? verified)
      (let [db1 (-> (:db ri0)
                    (retract-entity c-eid)
                    (retract-entity p-eid))]
        (-> ri0
            (assoc :db db1)
            (update :capability-meta dissoc [sub-s path-s])))
      (let [desc (:capability verified)
            cap-sub (or (norm-str (:capability/subnet desc)) sub-s)
            cap-id (or (norm-str (:capability/id desc)) "")
            cap-type (or (norm-cap-type (:capability/type desc)) "")
            provider (or (norm-lower (:capability/provider desc))
                         (norm-lower (:pointer/authority ptr))
                         "")
            price (long (or (:capability/price-echo desc) 0))
            burn (long (or (:capability/burn-floor desc) 0))
            seq-n (long (or (:pointer/seq ptr) (:seq verified) 0))
            target-cid (norm-str (:capability/target-cid desc))
            [ri1 tx] (next-tx ri0)
            db1 (-> (:db ri1)
                    (retract-entity c-eid)
                    (retract-entity p-eid))
            cap-attrs (cond-> {:capability/key [sub-s path-s]
                               :capability/id cap-id
                               :capability/type cap-type
                               :capability/provider provider
                               :capability/subnet cap-sub
                               :capability/path path-s
                               :capability/price-echo price
                               :capability/burn-floor burn
                               :capability/seq seq-n
                               :capability/verified? true}
                        (some? blob-cid) (assoc :capability/blob-cid blob-cid)
                        (some? target-cid) (assoc :capability/target-cid target-cid))
            ptr-attrs (pointer-attrs sub-s path-s :capability ptr false)
            db2 (:db (idx/transact-map db1 c-eid cap-attrs tx))
            db3 (:db (idx/transact-map db2 p-eid ptr-attrs tx))]
        (-> ri1
            (assoc :db db3)
            (assoc-in [:capability-meta [sub-s path-s]]
                      {:metadata (:capability/metadata desc)
                       :capability desc
                       :cid (or (:cid verified) blob-cid)
                       :seq seq-n}))))))

(defn query-subscribed-subnets
  "Returns sorted vector of subscribed subnet IDs from the derived read index."
  [ri]
  (let [db (:db (or ri (init-read-index)))
        rows (btree/range-slice (:aevt db)
                                [:subnet/id nil nil nil]
                                [:subnet/id cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                idx/compare-aevt)]
    (->> rows
         (map #(nth % 2))
         (sort cmp/compare-values)
         vec)))

(defn sync-subscribed-subnets
  "Monotonically synchronizes `:subnet/id` entities to match `subnets`."
  [ri subnets]
  (let [ri0 (or ri (init-read-index))
        desired (into #{} (keep norm-str) (or subnets #{}))
        current (set (query-subscribed-subnets ri0))
        to-remove (set/difference current desired)
        to-add (set/difference desired current)]
    (if (and (empty? to-remove) (empty? to-add))
      ri0
      (let [[ri1 tx] (next-tx ri0)
            db1 (reduce (fn [d sub] (retract-entity d (subnet-eid sub)))
                        (:db ri1)
                        to-remove)
            db2 (reduce (fn [d sub]
                          (:db (idx/transact-map d (subnet-eid sub) {:subnet/id sub} tx)))
                        db1
                        to-add)]
        (assoc ri1 :db db2)))))

(defn- infer-pointer-kind
  [path]
  (let [p (or (norm-str path) "")]
    (cond
      (str/starts-with? p "storage/") :storage
      (or (str/starts-with? p "capability/")
          (str/includes? p "/capability/")) :capability
      (str/starts-with? p "dns/") :dns
      (str/starts-with? p "dir/") :dir
      :else :generic)))

(declare upsert-contact)

(defn hydrate-read-index
  "Hydrates a fresh derived `clj-datalog` read index from canonical light-node `state`.
   Handles both current and pre-BIP-034 legacy 4-map states deterministically without
   ever transacting secrets or forbidden persistence keys."
  [state]
  (if-not (map? state)
    (init-read-index)
    (let [ri0 (init-read-index)
          cap-blobs (merge (or (:blobs state) {})
                           (or (:capability-blobs state) {}))
          ;; 1. Generic/unified pointers (lower precedence; domain maps overwrite with exact :kind)
          ri1 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr)
                          (if (pointer-tombstone? ptr)
                            (tombstone-pointer ri sub path (infer-pointer-kind path) ptr)
                            (upsert-pointer ri sub path (infer-pointer-kind path) ptr))
                          ri))
                      ri0
                      (or (:pointers state) {}))
          ;; 2. Artifact pointers (exclude tombstones, storage, and capability keys that may share
          ;;    the unified `:pointers` map after `hydrate-light-state-after-decode`)
          art-tombs (or (:artifact-tombstones state) {})
          stor-ptrs (or (:storage-pointers state) {})
          cap-ptrs (or (:capabilities state) {})
          ri2 (reduce (fn [ri [[sub path] ptr]]
                        (if (and (map? ptr)
                                 (not (pointer-tombstone? ptr))
                                 (not (contains? art-tombs [sub path]))
                                 (not (contains? stor-ptrs [sub path]))
                                 (not (contains? cap-ptrs [sub path]))
                                 (not (#{:storage :capability} (infer-pointer-kind path))))
                          (upsert-pointer ri sub path :artifact ptr)
                          ri))
                      ri1
                      (or (:artifact-pointers state) {}))
          ;; 3. Artifact tombstones (override any stale live entry)
          ri3 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr)
                          (tombstone-pointer ri sub path :artifact ptr)
                          ri))
                      ri2
                      art-tombs)
          ;; 4. Storage pointers
          ri4 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr)
                          (upsert-pointer ri sub path :storage ptr)
                          ri))
                      ri3
                      stor-ptrs)
          ;; 5. Capabilities (verified-once on hydrate; always index pointer kind as :capability)
          ri5 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr)
                          (let [cid (or (:pointer/target ptr) (:pointer/target-cid ptr))
                                blob (when cid (get cap-blobs cid))
                                ri' (upsert-pointer ri sub path :capability ptr)]
                            (if blob
                              (upsert-capability ri' sub path ptr blob)
                              ri'))
                          ri))
                      ri4
                      cap-ptrs)
          ;; 6. Subscribed subnets
          ri6 (sync-subscribed-subnets ri5 (:subscribed-subnets state))
          ;; 7. Petnames & Rolodex contacts (BIP-034 PR 2)
          pmeta (or (:petname-meta state) {})
          ri7 (reduce (fn [ri [pname pk]]
                        (if (and (some? pname) (some? pk))
                          (let [meta-entry (get pmeta pname)
                                entry (if (map? meta-entry)
                                        (assoc meta-entry :pubkey pk)
                                        {:pubkey pk})]
                            (upsert-contact ri pname entry))
                          ri))
                      ri6
                      (or (:petnames state) {}))]
      (with-source-refs ri7 state))))

(defn ensure-read-index
  "Returns a guaranteed-fresh derived `:read-index` for `state`.
   Hits O(1) fast path when `:read-index` `:source-refs` match canonical map identities;
   transparently hydrates on cold or externally-mutated states."
  [state]
  (let [ri (:read-index state)]
    (if (and (map? ri) (source-refs-fresh? ri state))
      ri
      (hydrate-read-index state))))

;; ---------------------------------------------------------------------------
;; Indexed Read Queries
;; ---------------------------------------------------------------------------

(defn query-pointers
  "Queries derived pointer records via AVET/AEVT indexes.
   Options:
   - `:kind` (`:artifact` | `:storage` | `:capability` | `:dir` | `:dns` | `:generic`)
   - `:subnet` (string)
   - `:prefix` (string path prefix)
   - `:authority` (hex string, case-insensitive)
   - `:include-tombstoned?` (boolean, default false)
   - `:tombstoned-only?` (boolean, default false)"
  [ri {:keys [kind subnet prefix authority include-tombstoned? tombstoned-only?]}]
  (let [db (:db (or ri (init-read-index)))
        sub-filter (when (some? subnet) (norm-str subnet))
        auth-filter (when (some? authority) (norm-lower authority))
        clean-prefix (when (and (some? prefix) (not (str/blank? (str prefix))))
                       (str/replace (str/trim (str prefix)) #"^/+" ""))
        eids (cond
               (some? kind)
               (map #(nth % 2) (idx/avet-lookup db :pointer/kind (norm-kind kind)))

               (some? sub-filter)
               (map #(nth % 2) (idx/avet-lookup db :pointer/subnet sub-filter))

               (some? auth-filter)
               (map #(nth % 2) (idx/avet-lookup db :pointer/authority auth-filter))

               :else
               (map #(nth % 1)
                    (btree/range-slice (:aevt db)
                                       [:pointer/key nil nil nil]
                                       [:pointer/key cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                       idx/compare-aevt)))]
    (->> eids
         (keep #(entity->map db %))
         (filter (fn [row]
                   (let [tomb? (boolean (:pointer/tombstoned? row))]
                     (and (or (nil? kind) (= (:pointer/kind row) (norm-kind kind)))
                          (or (nil? sub-filter) (= (:pointer/subnet row) sub-filter))
                          (or (nil? auth-filter) (= (:pointer/authority row) auth-filter))
                          (or (nil? clean-prefix) (str/starts-with? (or (:pointer/path row) "") clean-prefix))
                          (cond
                            tombstoned-only? tomb?
                            include-tombstoned? true
                            :else (not tomb?))))))
         (sort-by (fn [row] [(:pointer/path row) (:pointer/subnet row)]) cmp/compare-values)
         vec)))

(defn query-capabilities
  "Queries verified-once capability records via AVET/AEVT indexes.
   Options:
   - `:subnet` (string)
   - `:capability-type` (string or keyword)
   - `:provider` (hex string, case-insensitive)
   - `:max-price-echo` (long)
   - `:max-burn-floor` (long)"
  [ri {:keys [subnet capability-type provider max-price-echo max-burn-floor]}]
  (let [db (:db (or ri (init-read-index)))
        meta-map (or (:capability-meta ri) {})
        sub-filter (when (some? subnet) (norm-str subnet))
        type-filter (when (some? capability-type) (norm-cap-type capability-type))
        prov-filter (when (some? provider) (norm-lower provider))
        eids (cond
               (some? type-filter)
               (map #(nth % 2) (idx/avet-lookup db :capability/type type-filter))

               (some? prov-filter)
               (map #(nth % 2) (idx/avet-lookup db :capability/provider prov-filter))

               (some? sub-filter)
               (map #(nth % 2) (idx/avet-lookup db :capability/subnet sub-filter))

               :else
               (map #(nth % 1)
                    (btree/range-slice (:aevt db)
                                       [:capability/key nil nil nil]
                                       [:capability/key cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                       idx/compare-aevt)))]
    (->> eids
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (true? (:capability/verified? row))
                              (or (nil? sub-filter) (= (:capability/subnet row) sub-filter))
                              (or (nil? type-filter) (= (:capability/type row) type-filter))
                              (or (nil? prov-filter) (= (:capability/provider row) prov-filter))
                              (or (nil? max-price-echo) (<= (long (:capability/price-echo row)) (long max-price-echo)))
                              (or (nil? max-burn-floor) (<= (long (:capability/burn-floor row)) (long max-burn-floor))))
                     (let [m (get meta-map (:capability/key row))]
                       (assoc row
                              :capability/metadata (:metadata m)
                              :capability/raw (:capability m)))))))
         (sort-by (fn [row] [(:capability/path row) (:capability/subnet row)]) cmp/compare-values)
         vec)))

(defn resolve-capability
  "Resolves a single verified-once capability by exact `[subnet path]` (O(log N) EAVT)
   or fallback `(subnet, capability-id)` (O(log N) AVET)."
  [ri {:keys [subnet path capability-id provider]}]
  (let [db (:db (or ri (init-read-index)))
        meta-map (or (:capability-meta ri) {})
        sub-s (or (norm-str subnet) "global")
        prov-s (when (some? provider) (norm-lower provider))
        direct (when (and (some? path) (not (str/blank? (str path))))
                 (let [eid (capability-eid sub-s path)]
                   (when-let [row (entity->map db eid)]
                     (when (true? (:capability/verified? row))
                       row))))
        matched (or direct
                    (when (some? capability-id)
                      (let [cap-id-s (norm-str capability-id)]
                        (some (fn [[_ _ eid _]]
                                (when-let [row (entity->map db eid)]
                                  (when (and (true? (:capability/verified? row))
                                             (= (:capability/subnet row) sub-s)
                                             (or (nil? prov-s) (= (:capability/provider row) prov-s)))
                                    row)))
                              (idx/avet-lookup db :capability/id cap-id-s)))))]
    (when matched
      (let [m (get meta-map (:capability/key matched))]
        (assoc matched
               :capability/metadata (:metadata m)
               :capability/raw (:capability m)
               :cid (or (:cid m) (:capability/blob-cid matched)))))))

;; =============================================================================
;; BIP-034 PR 2: Petnames & Rolodex Bidirectional AVET Read Index
;; =============================================================================

(defn- contact-entity->map
  "Materializes a contact entity from EAVT, collecting multi-valued
   `:contact/allowed-action` datoms into `:contact/allowed-actions` set."
  [db eid]
  (let [datoms (btree/range-slice (:eavt db)
                                  [eid nil nil nil]
                                  [eid cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                  idx/compare-eavt)]
    (when (seq datoms)
      (reduce (fn [m [_ a v _]]
                (if (= a :contact/allowed-action)
                  (update m :contact/allowed-actions (fnil conj #{}) v)
                  (assoc m a v)))
              {:contact/allowed-actions #{}}
              datoms))))

(defn retract-contact
  "Monotonically retracts all datoms (including `:contact/allowed-action`) for `petname`."
  [ri petname]
  (let [ri0 (or ri (init-read-index))
        pname (norm-lower petname)]
    (if (or (nil? pname) (str/blank? pname))
      ri0
      (update ri0 :db retract-entity (contact-eid pname)))))

(defn upsert-contact
  "BIP-034 PR 2: Monotonically upserts a contact/petname into the derived AVET index.
   Hard secrets boundary: transacts ONLY allowlisted non-secret scalar fields and
   recomputed `(set/difference allowed-actions revoked-actions)` datoms after retracting
   any prior entity datoms (M2 Revocation Retraction Rule)."
  [ri petname contact-or-pubkey]
  (let [ri0 (or ri (init-read-index))
        pname (norm-lower petname)]
    (if (or (nil? pname) (str/blank? pname))
      ri0
      (let [entry (if (map? contact-or-pubkey)
                    contact-or-pubkey
                    {:pubkey contact-or-pubkey})
            pub (norm-lower (or (:pubkey entry) (:contact/pubkey entry)))
            twin? (boolean (or (:advisory-twin? entry) (:contact/advisory-twin? entry)))
            tomb? (boolean (or (:tombstoned? entry) (:contact/tombstoned? entry)))
            notes (norm-str (or (:notes entry) (:contact/notes entry)))
            allowed (into #{} (keep #(when (some? %) (keyword %)))
                          (or (:allowed-actions entry) (:contact/allowed-actions entry) #{}))
            revoked (into #{} (keep #(when (some? %) (keyword %)))
                          (or (:revoked-actions entry) (:contact/revoked-actions entry) #{}))
            eff-allowed (if tomb? #{} (set/difference allowed revoked))
            eid (contact-eid pname)
            [ri1 tx] (next-tx ri0)
            db1 (retract-entity (:db ri1) eid)
            scalar-attrs (cond-> {:contact/petname pname
                                  :contact/advisory-twin? twin?
                                  :contact/tombstoned? tomb?}
                           (and (some? pub) (not (str/blank? pub)))
                           (assoc :contact/pubkey pub)
                           (and (some? notes) (not (str/blank? notes)))
                           (assoc :contact/notes notes))
            db2 (:db (idx/transact-map db1 eid scalar-attrs tx))
            db3 (reduce (fn [d act]
                          (:db (idx/assert-datom d eid :contact/allowed-action act tx)))
                        db2
                        (sort cmp/compare-values eff-allowed))]
        (assoc ri1 :db db3)))))

(defn query-contact-by-petname
  "O(log N) EAVT lookup returning the normalized contact map for `petname`, or nil."
  [ri petname]
  (let [pname (norm-lower petname)]
    (when (and (some? pname) (not (str/blank? pname)))
      (contact-entity->map (:db (or ri (init-read-index))) (contact-eid pname)))))

(defn revoke-contact-actions
  "BIP-034 PR 2 M2: Explicitly retracts `newly-revoked-actions` from `petname` so zero
   stale revoked actions remain in EAVT/AVET."
  [ri petname newly-revoked-actions]
  (let [ri0 (or ri (init-read-index))]
    (if-let [existing (query-contact-by-petname ri0 petname)]
      (upsert-contact ri0 petname
                      {:pubkey (:contact/pubkey existing)
                       :advisory-twin? (:contact/advisory-twin? existing)
                       :tombstoned? (:contact/tombstoned? existing)
                       :notes (:contact/notes existing)
                       :allowed-actions (:contact/allowed-actions existing)
                       :revoked-actions (set newly-revoked-actions)})
      ri0)))

(defn query-petname-by-pubkey
  "O(log N) AVET reverse lookup returning the canonical petname bound to `pubkey`
   for a non-tombstoned contact, or nil."
  [ri pubkey]
  (let [norm-pk (norm-lower pubkey)]
    (when (and (some? norm-pk) (not (str/blank? norm-pk)))
      (let [db (:db (or ri (init-read-index)))]
        (some (fn [[_ _ eid _]]
                (when-let [row (contact-entity->map db eid)]
                  (when (false? (:contact/tombstoned? row))
                    (:contact/petname row))))
              (idx/avet-lookup db :contact/pubkey norm-pk))))))

(defn query-contacts
  "Indexed contact query supporting optional `:pubkey`, `:advisory-twin?`,
   `:allowed-action`, and `:include-tombstoned?` filters."
  [ri {:keys [pubkey advisory-twin? allowed-action include-tombstoned?]}]
  (let [db (:db (or ri (init-read-index)))
        pub-f (when (some? pubkey) (norm-lower pubkey))
        act-f (when (some? allowed-action) (keyword allowed-action))
        eids (cond
               (some? pub-f)
               (map #(nth % 2) (idx/avet-lookup db :contact/pubkey pub-f))

               (some? act-f)
               (map #(nth % 2) (idx/avet-lookup db :contact/allowed-action act-f))

               :else
               (map #(nth % 1)
                    (btree/range-slice (:aevt db)
                                       [:contact/petname nil nil nil]
                                       [:contact/petname cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                       idx/compare-aevt)))]
    (->> eids
         distinct
         (keep (fn [eid]
                 (when-let [row (contact-entity->map db eid)]
                   (when (and (or include-tombstoned? (false? (:contact/tombstoned? row)))
                              (or (nil? pub-f) (= (:contact/pubkey row) pub-f))
                              (or (nil? advisory-twin?) (= (:contact/advisory-twin? row) (boolean advisory-twin?)))
                              (or (nil? act-f) (contains? (:contact/allowed-actions row) act-f)))
                     row))))
         (sort-by :contact/petname cmp/compare-values)
         vec)))
