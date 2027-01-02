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
            [bitecho.primitive.pointer :as core-record]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]
            [datalog.btree :as btree]
            [datalog.compare :as cmp]
            [datalog.index :as idx]
            [datalog.query :as dq]))

(def read-index-schema
  "Normalized scalar schema for BIP-034 PR 1 derived read indexes.
   Nested `:capability/metadata` is intentionally excluded from AVET."
  (assoc (into {} (map (fn [k] [k {:db/cardinality :db.cardinality/one}]))
               [:pointer/key :pointer/subnet :pointer/path :pointer/kind :pointer/authority
                :pointer/target-cid :pointer/seq :pointer/tombstoned? :pointer/mode
                :pointer/anchor-cid :pointer/chain-depth
                :capability/key :capability/id :capability/type :capability/provider
                :capability/subnet :capability/path :capability/price-echo :capability/burn-floor
                :capability/seq :capability/target-cid :capability/blob-cid :capability/verified?
                :subnet/id
                :contact/petname :contact/pubkey :contact/advisory-twin? :contact/tombstoned?
                :contact/notes :rolodex-subnet/id :rolodex-session/id
                :bounty/key :bounty/id :bounty/subnet :bounty/status :bounty/amount
                :bounty/creator :bounty/escrowed?
                :bip/key :bip/id :bip/subnet :bip/status :bip/author :bip/title
                :dir/uri :dir/domain :dir/nickname :dir/pubkey :dir/issued-epoch :dir/expires-epoch
                :session/id :session/peer :session/state :session/subnet
                :cap/key :cap/subnet-id :cap/kind :cap/scope :cap/price-ech :cap/revoked?
                :cap/expires-epoch :cap/expires-at-ms :agent/pubkey :agent/id
                :telemetry/key :telemetry/node-id :telemetry/subnet :telemetry/kind
                :telemetry/snapshot-cid :telemetry/epoch :telemetry/finalized-epoch
                :telemetry/head-epoch :telemetry/day-utc :telemetry/window :telemetry/cause
                :telemetry/started-ms :telemetry/ended-ms :telemetry/duration-ms
                :telemetry/first-sample-ms :telemetry/last-sample-ms :telemetry/observed-ms
                :telemetry/stall-ms :telemetry/deploy-ms :telemetry/crash-ms
                :telemetry/stall-count :telemetry/max-stall-ms :telemetry/uptime-ms
                :telemetry/lag-p99-ms :telemetry/rss-bytes :telemetry/version
                :telemetry/bundle-sha256])
         :contact/allowed-action {:db/cardinality :db.cardinality/many}))

(defn- norm-lower
  [x]
  (when-let [s (schema/norm-str x)]
    (schema/lower-trim s)))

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
  [:pointer/key [(or (schema/norm-str subnet) "") (or (schema/norm-str path) "")]])

(defn- capability-eid
  [subnet path]
  [:capability/key [(or (schema/norm-str subnet) "") (or (schema/norm-str path) "")]])

(defn- subnet-eid
  [subnet]
  [:subnet/id (or (schema/norm-str subnet) "")])

(defn- contact-eid
  [petname]
  [:contact/petname (or (norm-lower petname) "")])

(defn- bounty-eid
  [subnet bounty-id]
  [:bounty/key [(or (schema/norm-str subnet) "") (or (schema/norm-str bounty-id) "")]])

(defn- bip-eid
  [subnet bip-id]
  [:bip/key [(or (schema/norm-str subnet) "") (or (schema/norm-str bip-id) "")]])

(defn- dir-eid
  [uri]
  [:dir/uri (or (norm-lower uri) "")])

(defn- session-eid
  [session-id]
  [:session/id (or (schema/norm-str session-id) "")])

(defn- next-tx
  [ri]
  (let [n (inc (schema/long0 (:tx-counter ri)))]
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

(def ^:private source-ref-keys
  [:record-table :pointers :artifact-pointers :artifact-tombstones :storage-pointers
   :capabilities :capability-blobs :blobs :subscribed-subnets
   :petnames :petname-meta :directory-cache :governance :bounty-escrows :cells :sessions])

(defn- state-source-refs
  "Captures persistent map identities of canonical state collections for O(1) freshness checks."
  [state]
  (into {} (map (fn [k] [k (get state k)])) source-ref-keys))

(defn source-refs-fresh?
  "Returns true iff `ri`'s recorded `:source-refs` match all canonical persistent map
   identities on `state`."
  [ri state]
  (boolean
   (when-let [refs (when (map? ri) (:source-refs ri))]
     (every? #(identical? (get refs %) (get state %)) source-ref-keys))))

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
  (let [sub-s (or (schema/norm-str subnet) "")
        path-s (or (schema/norm-str path) "")
        auth-s (norm-lower (:pointer/authority ptr))
        cid-s (when-not tombstoned?
                (schema/norm-str (schema/kget ptr :pointer/target :pointer/target-cid)))
        seq-n (schema/long0 (:pointer/seq ptr))
        mode (:pointer/mode ptr)
        anchor-cid (schema/norm-str (:pointer/anchor-cid ptr))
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
          sub-s (or (schema/norm-str subnet) "")
          path-s (or (schema/norm-str path) "")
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

(defn- retract-cross-subnet-cap-for-path
  [db ri sub-s path-s]
  (if-let [xeid (get-in ri [:capability-meta [sub-s path-s] :cross-eid])]
    (retract-entity db xeid)
    db))

(defn tombstone-pointer
  "Atomically retracts any prior live datoms (including `:pointer/target-cid` and optional
   delta scalars) for `[subnet path]` and asserts a tombstoned pointer record.
   Also revokes any capability record (legacy and cross-subnet) at `[subnet path]`."
  [ri subnet path kind ptr]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (schema/norm-str subnet) "")
        path-s (or (schema/norm-str path) "")
        p-eid (pointer-eid sub-s path-s)
        c-eid (capability-eid sub-s path-s)
        [ri1 tx] (next-tx ri0)
        db1 (-> (:db ri1)
                (retract-entity p-eid)
                (retract-entity c-eid)
                (retract-cross-subnet-cap-for-path ri0 sub-s path-s))
        attrs (pointer-attrs sub-s path-s kind ptr true)
        db2 (:db (idx/transact-map db1 p-eid attrs tx))]
    (-> ri1
        (assoc :db db2)
        (update :capability-meta dissoc [sub-s path-s]))))

(defn revoke-capability
  "Atomically retracts all capability (legacy and cross-subnet) and pointer datoms for
   `[subnet path]` and clears cached capability metadata."
  [ri subnet path]
  (let [ri0 (or ri (init-read-index))
        sub-s (or (schema/norm-str subnet) "")
        path-s (or (schema/norm-str path) "")
        p-eid (pointer-eid sub-s path-s)
        c-eid (capability-eid sub-s path-s)
        db1 (-> (:db ri0)
                (retract-entity c-eid)
                (retract-entity p-eid)
                (retract-cross-subnet-cap-for-path ri0 sub-s path-s))]
    (-> ri0
        (assoc :db db1)
        (update :capability-meta dissoc [sub-s path-s]))))

(declare project-cross-subnet-capability
         normalize-bounty-scope
         normalize-bounty-cap-type
         upsert-bounty-from-capability)

(defn upsert-capability
  "Verifies a capability descriptor ONCE on ingest via `storage/unpack-capability-descriptor`,
   atomically retracts prior datoms for `[subnet path]`, and asserts normalized scalar
   capability + pointer datoms. Fails closed (retracts legacy capability, cross-subnet
   capability, AND pointer datoms for `[subnet path]`, closing Axiom M1) if verification fails."
  ([ri subnet path ptr blob]
   (upsert-capability ri subnet path ptr blob nil))
  ([ri subnet path ptr blob now-ms]
   (let [ri0 (or ri (init-read-index))
         sub-s (or (schema/norm-str subnet) "")
         path-s (or (schema/norm-str path) "")
         p-eid (pointer-eid sub-s path-s)
         c-eid (capability-eid sub-s path-s)
         blob-cid (schema/norm-str (schema/kget ptr :pointer/target :pointer/target-cid))
         verified (if (and (map? ptr) (map? blob))
                    (storage/unpack-capability-descriptor (cond-> {:blob blob
                                                                   :pointer ptr
                                                                   :min-expected-seq 0
                                                                   :expected-path path-s}
                                                            (integer? now-ms) (assoc :now-ms now-ms)))
                    {:ok? false :error :missing-capability-blob})]
     (if-not (:ok? verified)
       (let [db1 (-> (:db ri0)
                     (retract-entity c-eid)
                     (retract-entity p-eid)
                     (retract-cross-subnet-cap-for-path ri0 sub-s path-s))]
         (-> ri0
             (assoc :db db1)
             (update :capability-meta dissoc [sub-s path-s])))
       (let [desc (:capability verified)
             cap-sub (or (schema/norm-str (:capability/subnet desc)) sub-s)
             cap-id (or (schema/norm-str (:capability/id desc)) "")
             cap-type (or (norm-cap-type (:capability/type desc)) "")
             provider (or (norm-lower (:capability/provider desc))
                          (norm-lower (:pointer/authority ptr))
                          "")
             price (schema/long0 (:capability/price-echo desc))
             burn (schema/long0 (:capability/burn-floor desc))
             seq-n (long (or (:pointer/seq ptr) (:seq verified) 0))
             target-cid (schema/norm-str (:capability/target-cid desc))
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
             db3 (:db (idx/transact-map db2 p-eid ptr-attrs tx))
             ri2 (-> ri1
                     (assoc :db db3)
                     (assoc-in [:capability-meta [sub-s path-s]]
                               {:metadata (:capability/metadata desc)
                                :capability desc
                                :cid (or (:cid verified) blob-cid)
                                :seq seq-n}))
             meta-map (when (map? (:capability/metadata desc)) (:capability/metadata desc))
             raw-scope (let [s (cond
                                 (and meta-map (contains? meta-map :cap/scope)) (:cap/scope meta-map)
                                 (and meta-map (contains? meta-map "cap/scope")) (get meta-map "cap/scope")
                                 (and meta-map (contains? meta-map :scope)) (:scope meta-map)
                                 (and meta-map (contains? meta-map "scope")) (get meta-map "scope")
                                 :else :subnet-only)]
                         (if (or (= s :global) (= s "global")) :public s))
             raw-exp-ep (when meta-map
                          (or (:cap/expires-epoch meta-map)
                              (get meta-map "cap/expires-epoch")
                              (:expires-epoch meta-map)
                              (get meta-map "expires-epoch")))
             raw-exp (when meta-map
                       (or (:cap/expires-at-ms meta-map)
                           (get meta-map "cap/expires-at-ms")
                           (:expires-at-ms meta-map)
                           (get meta-map "expires-at-ms")))
             raw-rev (boolean (when meta-map
                                (or (:cap/revoked? meta-map)
                                    (get meta-map "cap/revoked?")
                                    (:revoked? meta-map)
                                    (get meta-map "revoked"))))
             raw-agent-id (or (when meta-map
                                (or (:agent/id meta-map)
                                    (get meta-map "agent/id")
                                    (:agent-id meta-map)
                                    (get meta-map "agent-id")))
                              (when-not (str/blank? cap-id) cap-id)
                              provider)
             proj-res (project-cross-subnet-capability
                       ri2
                       (cond-> {:cap/subnet-id cap-sub
                                :agent/pubkey provider
                                :agent/id raw-agent-id
                                :cap/kind (:capability/type desc)
                                :cap/scope raw-scope
                                :cap/price-ech price
                                :cap/seq seq-n
                                :cap/revoked? raw-rev}
                         (some? blob-cid) (assoc :cap/blob-cid blob-cid)
                         (some? raw-exp-ep) (assoc :cap/expires-epoch raw-exp-ep)
                         (some? raw-exp) (assoc :cap/expires-at-ms raw-exp)))
             ri3 (if (:ok? proj-res)
                   (assoc-in (:ri proj-res) [:capability-meta [sub-s path-s] :cross-eid] (:eid proj-res))
                   (update ri2 :projection-diagnostics (fnil into []) (:diagnostics proj-res)))]
         (if (and (= :governance/bounty (:capability/type desc))
                  (not raw-rev)
                  (map? meta-map))
           (upsert-bounty-from-capability ri3 cap-sub desc meta-map provider price seq-n)
           ri3))))))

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
        desired (into #{} (keep schema/norm-str) (or subnets #{}))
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
  (let [p (or (schema/norm-str path) "")]
    (cond
      (str/starts-with? p "storage/") :storage
      (or (str/starts-with? p "capability/")
          (str/includes? p "/capability/")) :capability
      (str/starts-with? p "dns/") :dns
      (str/starts-with? p "dir/") :dir
      :else :generic)))

(declare upsert-contact
         upsert-bounty
         upsert-bip
         upsert-directory-entry
         upsert-session-meta)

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
                      (merge (or (get-in state [:data :pointers]) {}) (or (:pointers state) {})))
          ;; 2. Artifact pointers (exclude tombstones, storage, and capability keys that may share
          ;;    the unified `:pointers` map after `hydrate-light-state-after-decode`)
          art-tombs (core-record/state-all-tombstones state)
          stor-ptrs (or (:storage-pointers state) {})
          cap-ptrs (core-record/state-all-capabilities state)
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
          ;; 4b. Canonical `:record-table` & subnet `[:data :record-table]`
          ;;     (BIP-064 Wave 1–2 — authoritative over legacy pointer maps)
          ri4b (reduce (fn [ri [[sub path] rec]]
                         (if (map? rec)
                           (let [ptr (core-record/record->pointer rec)
                                 ik (infer-pointer-kind path)
                                 k (if (= :generic ik) :artifact ik)]
                             (if (nil? (:target rec))
                               (tombstone-pointer ri sub path k ptr)
                               (upsert-pointer ri sub path k ptr)))
                           ri))
                       ri4
                       (merge (or (get-in state [:data :record-table :records]) {})
                              (or (:records (core-record/unified-record-table state)) {})))
          ;; 5. Capabilities (verified-once on hydrate; always index pointer kind as :capability)
          ri5 (reduce (fn [ri [[sub path] ptr]]
                        (if (map? ptr)
                          (let [cid (schema/kget ptr :pointer/target :pointer/target-cid)
                                blob (when cid (get cap-blobs cid))
                                ri' (upsert-pointer ri sub path :capability ptr)]
                            (if blob
                              (upsert-capability ri' sub path ptr blob)
                              ri'))
                          ri))
                      ri4b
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
                      (or (:petnames state) {}))
          ;; 8. Directory Cache (BIP-034 PR 3)
          reduce-m (fn [ri m f] (reduce (fn [r [k e]] (if (and (some? k) (map? e)) (f r k e) r)) ri (or m {})))
          split-k (fn [k e fk] (if (and (vector? k) (= 2 (count k))) k [(or (:subnet e) (:subnet-id e) (get e fk) "global") k]))
          ri8 (reduce-m ri7 (:directory-cache state) upsert-directory-entry)
          ;; 9. Governance Bounties (BIP-034 PR 3, supports both [subnet id] and bare id keys)
          ri9 (reduce-m ri8 (get-in state [:governance :bounties])
                        (fn [ri k entry]
                          (let [[sub bid] (split-k k entry :bounty/subnet)
                                esc? (if (contains? entry :escrowed?)
                                       (boolean (:escrowed? entry))
                                       (boolean
                                        (or (get (:bounty-escrows state) [sub bid])
                                            (get (:bounty-escrows state) bid)
                                            (some #(and (= :bounty-escrow (:origin-kind %)) (= :live (:status %))
                                                        (#{(str [sub bid]) (str bid)} (:origin-id %)))
                                                  (vals (or (:cells state) (get-in state [:cell-shadow :cells])))))))]
                            (upsert-bounty ri sub bid (assoc entry :escrowed? esc?)))))
          ;; 10. Governance BIPs (BIP-034 PR 3, supports both [subnet id] and bare id keys)
          ri10 (reduce-m ri9 (get-in state [:governance :bips])
                         (fn [ri k entry]
                           (let [[sub bid] (split-k k entry :bip/subnet)]
                             (upsert-bip ri sub bid entry))))
          ;; 11. Metadata-Only Sessions (BIP-034 PR 3, hard secrets boundary)
          ri11 (reduce-m ri10 (:sessions state) upsert-session-meta)]
      (with-source-refs ri11 state))))

(declare hydrate-telemetry-digests)

(defn ensure-read-index
  "Returns a guaranteed-fresh derived `:read-index` for `state`.
   Hits O(1) fast path when `:read-index` `:source-refs` match canonical map identities;
   transparently hydrates on cold or externally-mutated states while preserving any
   previously hydrated bounded `:telemetry-facts`."
  [state]
  (let [ri (:read-index state)]
    (if (and (map? ri) (source-refs-fresh? ri state))
      ri
      (let [rebuilt (hydrate-read-index state)
            prev-facts (when (map? ri) (vals (:telemetry-facts ri)))]
        (if (seq prev-facts)
          (-> rebuilt
              (hydrate-telemetry-digests prev-facts)
              (with-source-refs state))
          rebuilt)))))

(defn db->mode-b-datoms
  "Materializes live EAVT datoms from `db` into Mode B scan records `{:source-cid ... a v}`."
  ([db] (db->mode-b-datoms db nil))
  ([db max-datoms]
   (if-not (and (map? db) (some? (:eavt db)))
     []
     (let [entries (btree/range-slice (:eavt db)
                                      [nil nil nil nil]
                                      [cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                      idx/compare-eavt)
           bounded (if (and (integer? max-datoms) (pos? (long max-datoms)))
                     (take (long max-datoms) entries)
                     entries)]
       (mapv (fn [[e a v _]] {:source-cid (str e) a v}) bounded)))))

;; ---------------------------------------------------------------------------
;; Indexed Read Queries
;; ---------------------------------------------------------------------------

(defn- upsert-entity
  [ri eid attrs]
  (let [[ri1 tx] (next-tx (or ri (init-read-index)))]
    (assoc ri1 :db (:db (idx/transact-map (retract-entity (:db ri1) eid) eid attrs tx)))))

(defn- query-eids
  [db avet-pairs fallback-attr]
  (if-let [[attr v] (some (fn [[a v]] (when (some? v) [a v])) avet-pairs)]
    (map #(nth % 2) (idx/avet-lookup db attr v))
    (map #(nth % 1)
         (btree/range-slice (:aevt db)
                            [fallback-attr nil nil nil]
                            [fallback-attr cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                            idx/compare-aevt))))

(defn- assoc-non-blank
  [m k v]
  (if (and (some? v) (not (str/blank? v))) (assoc m k v) m))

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
        sub-filter (when (some? subnet) (schema/norm-str subnet))
        auth-filter (when (some? authority) (norm-lower authority))
        clean-prefix (when (and (some? prefix) (not (str/blank? (str prefix))))
                       (str/replace (str/trim (str prefix)) #"^/+" ""))
        eids (query-eids db [[:pointer/kind (when (some? kind) (norm-kind kind))]
                             [:pointer/subnet sub-filter]
                             [:pointer/authority auth-filter]] :pointer/key)]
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
        sub-filter (when (some? subnet) (schema/norm-str subnet))
        type-filter (when (some? capability-type) (norm-cap-type capability-type))
        prov-filter (when (some? provider) (norm-lower provider))
        eids (query-eids db [[:capability/type type-filter]
                             [:capability/provider prov-filter]
                             [:capability/subnet sub-filter]] :capability/key)]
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
        sub-s (or (schema/norm-str subnet) "global")
        prov-s (when (some? provider) (norm-lower provider))
        direct (when (and (some? path) (not (str/blank? (str path))))
                 (let [eid (capability-eid sub-s path)]
                   (when-let [row (entity->map db eid)]
                     (when (true? (:capability/verified? row))
                       row))))
        matched (or direct
                    (when (some? capability-id)
                      (let [cap-id-s (schema/norm-str capability-id)]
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
            pub (norm-lower (schema/kget entry :pubkey :contact/pubkey))
            twin? (boolean (schema/kget entry :advisory-twin? :contact/advisory-twin?))
            tomb? (boolean (schema/kget entry :tombstoned? :contact/tombstoned?))
            notes (schema/norm-str (schema/kget entry :notes :contact/notes))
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

;; =============================================================================
;; BIP-034 PR 3: Bounties, Governance (BIPs), Directory Cache, Metadata Sessions
;; =============================================================================

(defn retract-bounty
  "Monotonically retracts all datoms for bounty `[subnet bounty-id]`."
  [ri subnet bounty-id]
  (let [ri0 (or ri (init-read-index))]
    (update ri0 :db retract-entity (bounty-eid subnet bounty-id))))

(defn normalize-bounty-scope
  "Normalizes a bounty discovery scope onto `{:subnet-only :global}`.
   Normalizes `:subnet` -> `:subnet-only`. Returns nil (fail-closed) on unknown non-nil scope."
  [scope]
  (let [kw (cond
             (keyword? scope) scope
             (schema/non-blank-str? scope)
             (keyword (str/lower-case (str/replace (str/trim scope) #"^:+" "")))
             :else nil)]
    (case kw
      (:subnet-only :subnet) :subnet-only
      :global :global
      nil)))

(defn normalize-bounty-cap-type
  "Normalizes an optional `:bounty/capability-type` tag to a keyword (supporting namespaced strings)."
  [raw]
  (cond
    (keyword? raw) raw
    (schema/non-blank-str? raw)
    (let [clean (str/replace (str/trim raw) #"^:+" "")
          idx-slash (str/index-of clean "/")]
      (if (and idx-slash (pos? idx-slash) (< (inc idx-slash) (count clean)))
        (keyword (subs clean 0 idx-slash) (subs clean (inc idx-slash)))
        (keyword clean)))
    :else nil))

(defn- bounty-status-rank
  [st]
  (case st
    :settled 3
    :released 3
    :locked 2
    :open 1
    0))

(defn- bounty-scope-allows?
  [b-scope b-subnet caller-sub subscribed-set]
  (let [eff-scope (or (normalize-bounty-scope b-scope) :subnet-only)]
    (case eff-scope
      :global true
      :subnet-only (or (and (some? caller-sub) (= caller-sub b-subnet))
                       (and (set? subscribed-set) (contains? subscribed-set b-subnet)))
      false)))

(defn upsert-bounty
  "BIP-034 PR 3 + BOUNTY-CROSS-SUBNET-PARITY: Atomically retracts prior datoms for `[subnet bounty-id]`
   and asserts normalized scalar bounty projection attributes including `:bounty/scope` (`:subnet-only`
   default vs `:global`), optional `:bounty/capability-type`, and optional `:bounty/capability-seq`."
  [ri subnet bounty-id entry]
  (let [sub-s (or (schema/norm-str subnet) "global")
        bid-s (or (schema/norm-str bounty-id) "")
        e (or entry {})
        s (or (:status e) (:bounty/status e) :open)
        status (if (keyword? s) s (keyword (str s)))
        cap-type (normalize-bounty-cap-type (schema/kget e :capability-type :bounty/capability-type))
        cap-seq (or (:capability-seq e) (:bounty/capability-seq e) (get-in e [:capability-pointer :pointer/seq]))
        attrs (cond-> (-> {:bounty/key [sub-s bid-s] :bounty/id bid-s :bounty/subnet sub-s
                           :bounty/status status :bounty/amount (long (or (:amount e) (:gross-amount e) (:bounty/amount e) 0))
                           :bounty/escrowed? (boolean (schema/kget e :escrowed? :bounty/escrowed?))
                           :bounty/scope (or (normalize-bounty-scope (schema/kget e :scope :bounty/scope)) :subnet-only)}
                          (assoc-non-blank :bounty/creator (norm-lower (or (:creator e) (:requester e) (:bounty/creator e)))))
                (some? cap-type) (assoc :bounty/capability-type cap-type)
                (integer? cap-seq) (assoc :bounty/capability-seq (long cap-seq)))]
    (upsert-entity ri (bounty-eid sub-s bid-s) attrs)))

(defn- upsert-bounty-from-capability
  "Projects a verified `:governance/bounty` capability descriptor into `:bounty/*` datoms
   monotonically: ignores lagging `:pointer/seq` and NEVER downgrades a locally settled/locked
   bounty status (Nexus seq 2172 / Lumen seq 397 / Prism seq 129 guardrail)."
  [ri subnet desc meta-map provider price seq-n]
  (let [bid (or (schema/norm-str (:bounty-id meta-map))
                (schema/norm-str (get meta-map "bounty-id"))
                (schema/norm-str (:capability/id desc)))]
    (if (or (nil? bid) (str/blank? bid))
      ri
      (let [sub-s (or (schema/norm-str subnet) "global")
            existing (entity->map (:db ri) (bounty-eid sub-s bid))
            existing-seq (schema/long0 (:bounty/capability-seq existing))
            new-status (let [s (or (:status meta-map) (get meta-map "status") :locked)]
                         (if (keyword? s) s (keyword (str s))))
            existing-status (:bounty/status existing)
            lagging-seq? (and (some? existing) (< (long seq-n) existing-seq))
            downgrades-status? (and (some? existing-status)
                                    (< (bounty-status-rank new-status)
                                       (bounty-status-rank existing-status)))]
        (if (or lagging-seq? downgrades-status?)
          ri
          (let [raw-scope (or (:scope meta-map) (get meta-map "scope")
                              (:bounty/scope meta-map) (get meta-map "bounty/scope"))
                eff-scope (or (normalize-bounty-scope raw-scope) :subnet-only)
                cap-type (normalize-bounty-cap-type
                          (or (:bounty-capability-type meta-map)
                              (get meta-map "bounty-capability-type")
                              (:capability-type meta-map)
                              (get meta-map "capability-type")))
                esc? (if (contains? meta-map :escrowed?)
                       (boolean (:escrowed? meta-map))
                       (boolean (or (:escrow-id meta-map) (:generalized? meta-map) true)))]
            (upsert-bounty ri sub-s bid
                           (cond-> {:bounty-id bid
                                    :subnet-id sub-s
                                    :status new-status
                                    :amount (schema/long0 price)
                                    :creator provider
                                    :escrowed? esc?
                                    :scope eff-scope
                                    :capability-seq (long seq-n)}
                             (some? cap-type) (assoc :capability-type cap-type)))))))))

(defn query-bounties
  "Indexed bounty query supporting optional `:subnet`, `:status`, `:creator`, `:escrowed?`,
   `:scope`, `:capability-type`, `:caller-subnet`, `:subscribed-subnets`, and `:cross-subnet?`.
   When `:cross-subnet?` or `:caller-subnet` is provided, enforces the fail-closed privacy lattice:
   `:subnet-only` bounties NEVER leak to callers outside their home or subscribed subnets."
  [ri {:keys [subnet status creator escrowed? scope capability-type caller-subnet subscribed-subnets cross-subnet?]}]
  (let [db (:db (or ri (init-read-index)))
        sub-f (when (some? subnet) (schema/norm-str subnet))
        st-f (when (some? status) (if (keyword? status) status (keyword (str status))))
        cr-f (when (some? creator) (norm-lower creator))
        scope-f (when (some? scope) (normalize-bounty-scope scope))
        invalid-scope? (and (some? scope) (nil? scope-f))
        ctype-f (when (some? capability-type) (normalize-bounty-cap-type capability-type))
        caller-sub (some-> caller-subnet schema/norm-str str/trim not-empty)
        sub-set (when (coll? subscribed-subnets)
                  (into #{} (keep #(some-> % schema/norm-str str/trim not-empty)) subscribed-subnets))
        enforce-privacy? (or (true? cross-subnet?) (some? caller-sub) (some? sub-set))]
    (if invalid-scope?
      []
      (let [eids (query-eids db [[:bounty/status st-f] [:bounty/subnet sub-f] [:bounty/creator cr-f]] :bounty/key)]
        (->> eids
             distinct
             (keep (fn [eid]
                     (when-let [row (entity->map db eid)]
                       (let [row-scope (or (:bounty/scope row) :subnet-only)]
                         (when (and (or (nil? sub-f) (= (:bounty/subnet row) sub-f))
                                    (or (nil? st-f) (= (:bounty/status row) st-f))
                                    (or (nil? cr-f) (= (:bounty/creator row) cr-f))
                                    (or (nil? escrowed?) (= (:bounty/escrowed? row) (boolean escrowed?)))
                                    (or (nil? scope-f) (= row-scope scope-f))
                                    (or (nil? ctype-f) (= (:bounty/capability-type row) ctype-f))
                                    (or (not enforce-privacy?)
                                        (bounty-scope-allows? row-scope (:bounty/subnet row) caller-sub sub-set)))
                           row)))))
             (sort-by :bounty/key cmp/compare-values)
             vec)))))

(defn upsert-bip
  "BIP-034 PR 3: Atomically retracts prior datoms for `[subnet bip-id]` and asserts
   normalized scalar governance BIP attributes."
  [ri subnet bip-id entry]
  (let [sub-s (or (schema/norm-str subnet) "global")
        bid-s (or (schema/norm-str bip-id) "")
        e (or entry {})
        s (or (:status e) (:bip/status e) :draft)
        status (if (keyword? s) s (keyword (str s)))
        attrs (-> {:bip/key [sub-s bid-s] :bip/id bid-s :bip/subnet sub-s :bip/status status}
                  (assoc-non-blank :bip/author (norm-lower (schema/kget e :author :bip/author)))
                  (assoc-non-blank :bip/title (schema/norm-str (schema/kget e :title :bip/title))))]
    (upsert-entity ri (bip-eid sub-s bid-s) attrs)))

(defn query-bips
  "Indexed governance BIP query supporting optional `:subnet`, `:status`, `:author`."
  [ri {:keys [subnet status author]}]
  (let [db (:db (or ri (init-read-index)))
        sub-f (when (some? subnet) (schema/norm-str subnet))
        st-f (when (some? status) (if (keyword? status) status (keyword (str status))))
        au-f (when (some? author) (norm-lower author))
        eids (query-eids db [[:bip/status st-f] [:bip/author au-f] [:bip/subnet sub-f]] :bip/key)]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (or (nil? sub-f) (= (:bip/subnet row) sub-f))
                              (or (nil? st-f) (= (:bip/status row) st-f))
                              (or (nil? au-f) (= (:bip/author row) au-f)))
                     row))))
         (sort-by :bip/key cmp/compare-values)
         vec)))

(defn upsert-directory-entry
  "BIP-034 PR 3: Atomically retracts prior datoms for `uri` and asserts normalized
   directory cache scalar attributes."
  [ri uri entry]
  (let [ri0 (or ri (init-read-index))
        u (norm-lower uri)]
    (if (or (nil? u) (str/blank? u))
      ri0
      (let [e (or entry {})
            issued (schema/kget e :issued-epoch :dir/issued-epoch)
            expires (schema/kget e :expires-epoch :dir/expires-epoch)
            attrs (cond-> (-> {:dir/uri u}
                              (assoc-non-blank :dir/domain (norm-lower (schema/kget e :domain :dir/domain)))
                              (assoc-non-blank :dir/nickname (norm-lower (schema/kget e :nickname :dir/nickname)))
                              (assoc-non-blank :dir/pubkey (norm-lower (schema/kget e :pubkey :dir/pubkey))))
                    (number? issued) (assoc :dir/issued-epoch (long issued))
                    (number? expires) (assoc :dir/expires-epoch (long expires)))]
        (upsert-entity ri0 (dir-eid u) attrs)))))

(defn query-directory
  "Indexed directory cache query supporting `:domain`, `:prefix`, `:pubkey` (O(log N) AVET),
   and `:nickname` filters."
  [ri {:keys [domain prefix pubkey nickname]}]
  (let [db (:db (or ri (init-read-index)))
        dom-f (when (some? domain) (norm-lower domain))
        pub-f (when (some? pubkey) (norm-lower pubkey))
        nick-f (when (some? nickname) (norm-lower nickname))
        pref-f (when (and (some? prefix) (not (str/blank? (str prefix)))) (norm-lower prefix))
        eids (query-eids db [[:dir/pubkey pub-f] [:dir/nickname nick-f] [:dir/domain dom-f]] :dir/uri)]
    (->> eids distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (or (nil? dom-f) (= (:dir/domain row) dom-f))
                              (or (nil? pub-f) (= (:dir/pubkey row) pub-f))
                              (or (nil? nick-f) (= (:dir/nickname row) nick-f))
                              (or (nil? pref-f)
                                  (str/starts-with? (or (:dir/nickname row) (:dir/uri row) "") pref-f)))
                     row))))
         (sort-by :dir/uri cmp/compare-values)
         vec)))

(defn upsert-session-meta
  "BIP-034 PR 3: Metadata-only session projection with a hard secrets boundary.
   Transacts ONLY allowlisted non-secret fields (`:session/id`, `:session/peer`,
   `:session/state`, `:session/subnet`); never indexes ephemeral keys, ratchets,
   PQ keys, tx/rx keys, nonces, or handshake secrets."
  [ri session-id entry]
  (let [ri0 (or ri (init-read-index))
        sid (schema/norm-str session-id)]
    (if (or (nil? sid) (str/blank? sid))
      ri0
      (let [e (or entry {})
            st (when-let [raw-s (schema/kget e :state :session/state)]
                 (if (keyword? raw-s) raw-s (keyword (str raw-s))))
            attrs (cond-> (-> {:session/id sid}
                              (assoc-non-blank :session/peer (norm-lower (schema/kget e :peer :session/peer)))
                              (assoc-non-blank :session/subnet (schema/norm-str (or (:subnet-id e) (:subnet e) (:session/subnet e)))))
                    (some? st) (assoc :session/state st))]
        (upsert-entity ri0 (session-eid sid) attrs)))))

(defn query-sessions-meta
  "Indexed metadata-only session query supporting optional `:peer`, `:state`, `:subnet`."
  [ri {:keys [peer state subnet]}]
  (let [db (:db (or ri (init-read-index)))
        peer-f (when (some? peer) (norm-lower peer))
        st-f (when (some? state) (if (keyword? state) state (keyword (str state))))
        sub-f (when (some? subnet) (schema/norm-str subnet))
        eids (query-eids db [[:session/peer peer-f] [:session/state st-f] [:session/subnet sub-f]] :session/id)]
    (->> eids
         distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (or (nil? peer-f) (= (:session/peer row) peer-f))
                              (or (nil? st-f) (= (:session/state row) st-f))
                              (or (nil? sub-f) (= (:session/subnet row) sub-f)))
                     row))))
         (sort-by :session/id cmp/compare-values)
         vec)))

;; =============================================================================
;; HIVE-BIP-004: Cross-Subnet Capability Projection & Datalog Demand Query
;; =============================================================================

(def capability-scope-lattice
  "Ordered privacy scope lattice for cross-subnet capabilities (`:public` > `:subnet-only` > `:scenario-only`)."
  {:scenario-only 1
   :subnet-only 2
   :public 3})

(defn normalize-capability-scope
  "Normalizes a capability privacy scope onto `{:public :subnet-only :scenario-only}`.
   Normalizes `:subnet` -> `:subnet-only`. Returns nil (fail-closed) on missing or invalid scope."
  [scope]
  (let [kw (cond
             (keyword? scope) scope
             (schema/non-blank-str? scope)
             (keyword (str/lower-case (str/replace (str/trim scope) #"^:+" "")))
             :else nil)]
    (case kw
      :public :public
      (:subnet-only :subnet) :subnet-only
      :scenario-only :scenario-only
      nil)))

(defn- normalize-cross-subnet-cap-kind
  [kind]
  (cond
    (keyword? kind) kind
    (schema/non-blank-str? kind)
    (let [clean (str/replace (str/trim kind) #"^:+" "")
          idx-slash (str/index-of clean "/")]
      (if (and idx-slash (pos? idx-slash) (< (inc idx-slash) (count clean)))
        (keyword (subs clean 0 idx-slash) (subs clean (inc idx-slash)))
        (keyword clean)))
    :else nil))

(defn- cross-subnet-cap-eid
  [subnet-id agent-pubkey cap-kind]
  [:cap/key [subnet-id agent-pubkey cap-kind]])

(defn- extract-ri-and-db
  [ri-or-db]
  (cond
    (nil? ri-or-db)
    (let [ri (init-read-index)]
      [ri (:db ri)])

    (and (map? ri-or-db) (map? (:db ri-or-db)) (contains? (:db ri-or-db) :eavt))
    [ri-or-db (:db ri-or-db)]

    (and (map? ri-or-db) (contains? ri-or-db :eavt))
    [{:db ri-or-db :tx-counter 0 :capability-meta {} :source-refs nil} ri-or-db]

    :else nil))

(defn- tally-diagnostics
  [diags]
  (reduce (fn [acc d]
            (update acc (:code d) (fnil + 0) (schema/long0 (:count d) 1)))
          {}
          diags))

(defn project-cross-subnet-capability
  "Purely projects a single HIVE-BIP-004 capability record from any subnet into a `datalog.index` DB
   (or `read-index`). Normalizes `:subnet` -> `:subnet-only` and fails closed with a counted
   `:diagnose` entry on missing/invalid scope or malformed fields."
  [ri-or-db cap]
  (let [pair (extract-ri-and-db ri-or-db)]
    (if-not pair
      {:ok? false
       :error :invalid-db
       :db nil
       :ri nil
       :diagnostics [{:fx/type :fx/diagnose :code :invalid-db :count 1}]}
      (let [[ri0 db0] pair]
        (if-not (map? cap)
          {:ok? false
           :error :invalid-capability-record
           :db db0
           :ri ri0
           :diagnostics [{:fx/type :fx/diagnose :code :invalid-capability-record :count 1}]}
          (let [raw-scope (if (contains? cap :cap/scope) (:cap/scope cap) (:scope cap))
                scope (normalize-capability-scope raw-scope)
                sub-s (some-> (or (:cap/subnet-id cap) (:subnet-id cap) (:subnet cap)) schema/norm-str str/trim)
                kind (normalize-cross-subnet-cap-kind (or (:cap/kind cap) (:kind cap) (:capability/type cap)))
                pub-s (norm-lower (or (:agent/pubkey cap) (:pubkey cap) (:provider cap)))
                agent-id (or (some-> (schema/kget cap :agent/id :id) schema/norm-str str/trim not-empty)
                             pub-s)
                raw-price (if (contains? cap :cap/price-ech)
                            (:cap/price-ech cap)
                            (or (:price-ech cap) (:capability/price-echo cap) 0))
                revoked? (boolean (schema/kget cap :cap/revoked? :revoked?))
                raw-seq (if (contains? cap :cap/seq) (:cap/seq cap) (:seq cap))
                raw-exp-ep (if (contains? cap :cap/expires-epoch)
                             (:cap/expires-epoch cap)
                             (:expires-epoch cap))
                raw-exp (if (contains? cap :cap/expires-at-ms)
                          (:cap/expires-at-ms cap)
                          (:expires-at-ms cap))]
            (cond
              (nil? scope)
              {:ok? false
               :error :invalid-capability-scope
               :db db0
               :ri ri0
               :diagnostics [{:fx/type :fx/diagnose
                              :code :invalid-capability-scope
                              :count 1
                              :detail {:raw-scope raw-scope
                                       :cap/subnet-id sub-s
                                       :agent/pubkey pub-s}}]}

              (or (nil? sub-s) (str/blank? sub-s)
                  (nil? kind)
                  (nil? pub-s) (str/blank? pub-s)
                  (not (integer? raw-price)) (neg? raw-price)
                  (and (some? raw-seq) (or (not (integer? raw-seq)) (neg? raw-seq)))
                  (and (some? raw-exp-ep) (not (integer? raw-exp-ep)))
                  (and (some? raw-exp) (not (integer? raw-exp))))
              {:ok? false
               :error :invalid-capability-record
               :db db0
               :ri ri0
               :diagnostics [{:fx/type :fx/diagnose
                              :code :invalid-capability-record
                              :count 1
                              :detail {:cap/subnet-id sub-s
                                       :cap/kind kind
                                       :agent/pubkey pub-s}}]}

              :else
              (let [eid (cross-subnet-cap-eid sub-s pub-s kind)
                    existing (entity->map db0 eid)
                    old-seq (schema/long0 (:cap/seq existing))
                    new-seq (schema/long0 raw-seq)
                    stale-revocation-overwrite?
                    (and existing
                         (true? (:cap/revoked? existing))
                         (not revoked?)
                         (<= new-seq old-seq))
                    stale-seq?
                    (and existing
                         (some? (:cap/seq existing))
                         (some? raw-seq)
                         (< new-seq old-seq))]
                (if (or stale-revocation-overwrite? stale-seq?)
                  {:ok? false
                   :error :stale-capability-projection
                   :db db0
                   :ri ri0
                   :diagnostics [{:fx/type :fx/diagnose
                                  :code :stale-capability-projection
                                  :count 1
                                  :detail {:cap/subnet-id sub-s
                                           :cap/kind kind
                                           :agent/pubkey pub-s
                                           :existing-seq old-seq
                                           :incoming-seq new-seq
                                           :existing-revoked? (boolean (:cap/revoked? existing))}}]}
                  (let [[ri1 tx] (next-tx ri0)
                        db1 (retract-entity db0 eid)
                        blob-cid (some-> (schema/kget cap :cap/blob-cid :blob-cid) schema/norm-str str/trim not-empty)
                        attrs (cond-> {:cap/key [sub-s pub-s kind]
                                       :cap/subnet-id sub-s
                                       :cap/kind kind
                                       :cap/scope scope
                                       :cap/price-ech (long raw-price)
                                       :cap/revoked? revoked?
                                       :agent/pubkey pub-s
                                       :agent/id agent-id}
                                (integer? raw-seq)
                                (assoc :cap/seq (long raw-seq))
                                (integer? raw-exp-ep)
                                (assoc :cap/expires-epoch (long raw-exp-ep))
                                (integer? raw-exp)
                                (assoc :cap/expires-at-ms (long raw-exp))
                                (some? blob-cid)
                                (assoc :cap/blob-cid blob-cid))
                        db2 (:db (idx/transact-map db1 eid attrs tx))
                        ri2 (assoc ri1 :db db2)]
                    {:ok? true
                     :eid eid
                     :db db2
                     :ri ri2
                     :entity attrs
                     :diagnostics []}))))))))))

(defn project-cross-subnet-capabilities
  "Purely projects a sequence of capabilities from arbitrary subnets into one `datalog.index` DB
   without requiring a single active subnet filter. Invalid/missing-scope entries fail closed
   with counted `:diagnose` entries without polluting the DB."
  [ri-or-db caps]
  (let [pair (extract-ri-and-db ri-or-db)]
    (if-not pair
      {:ok? false
       :error :invalid-db
       :db nil
       :ri nil
       :projected-count 0
       :rejected-count 0
       :diagnostics [{:fx/type :fx/diagnose :code :invalid-db :count 1}]}
      (let [[ri0 db0] pair]
        (reduce (fn [acc cap]
                  (let [res (project-cross-subnet-capability (:ri acc) cap)]
                    (if (:ok? res)
                      (-> acc
                          (assoc :db (:db res) :ri (:ri res))
                          (update :projected-count inc))
                      (-> acc
                          (update :rejected-count inc)
                          (update :diagnostics into (:diagnostics res))))))
                {:ok? true
                 :db db0
                 :ri ri0
                 :projected-count 0
                 :rejected-count 0
                 :diagnostics []}
                (or caps []))))))

(defn- trace-consent-covers?
  [agent-traces cand-subnet req-trace-scope]
  (let [req-rank (get capability-scope-lattice req-trace-scope)]
    (boolean
     (some (fn [t]
             (let [grant-scope (:cap/scope t)
                   grant-rank (get capability-scope-lattice grant-scope 0)]
               (or (= grant-scope :public)
                   (and (= (:cap/subnet-id t) cand-subnet)
                        (>= grant-rank req-rank)))))
           agent-traces))))

(defn- capability-scope-allows?
  [cap-scope cap-subnet caller-subnet]
  (case cap-scope
    :public true
    :subnet-only (or (nil? caller-subnet) (= caller-subnet cap-subnet))
    :scenario-only (and (some? caller-subnet) (= caller-subnet cap-subnet))
    false))

(defn- capability-expiry-status
  "Pure Wave 10C capability expiry evaluation:
   - `:cap/expires-epoch` is strictly primary (ZERO wall-clock check when present).
   - `:cap/expires-at-ms` is retained for N-1 legacy capabilities lacking `:cap/expires-epoch`."
  [row current-epoch now-ms]
  (let [exp-ep (:cap/expires-epoch row)
        exp-ms (:cap/expires-at-ms row)]
    (cond
      (integer? exp-ep)
      (cond
        (nil? current-epoch) :missing-current-epoch
        (<= (long exp-ep) (long current-epoch)) :expired
        :else :ok)

      (integer? exp-ms)
      (cond
        (nil? now-ms) :missing-now-ms
        (<= (long exp-ms) (long now-ms)) :expired
        :else :ok)

      :else :ok)))

(defn query-cross-subnet-capabilities
  "HIVE-BIP-004 cross-subnet Datalog capability demand query.
   Accepts either a `read-index` map or raw `datalog.index` DB.
   Options:
   - `:subnets` (optional coll of subnet IDs; nil/empty queries all projected subnets)
   - `:caller-subnet` (optional caller subnet ID for `:subnet-only` / `:scenario-only` cap scope enforcement)
   - `:cap-kind` (optional keyword/string capability kind)
   - `:require-trace-consent?` (boolean, default true)
   - `:trace-scope` (`:public` | `:subnet-only` | `:subnet` | `:scenario-only`, default `:subnet-only`)
   - `:max-price-ech` (optional non-negative integer)
   - `:current-epoch` (optional integer consensus epoch; primary for any capability with `:cap/expires-epoch`)
   - `:now-ms` (optional integer epoch-ms; N-1 fallback for legacy capabilities with `:cap/expires-at-ms`)
   Returns `{:ok? true :matches [...] :denied-diagnostics [...] :denied-counts {...}}`
   or fail-closed `{:ok? false :error ... :matches [] :denied-diagnostics [...]}`."
  [db {:keys [subnets caller-subnet cap-kind require-trace-consent? trace-scope max-price-ech current-epoch now-ms] :as query}]
  (let [pair (extract-ri-and-db db)
        q (or query {})
        caller-sub (some-> caller-subnet schema/norm-str str/trim not-empty)
        require-consent? (if (contains? q :require-trace-consent?)
                           (boolean require-trace-consent?)
                           true)
        req-trace-scope (when require-consent?
                          (if (contains? q :trace-scope)
                            (normalize-capability-scope trace-scope)
                            :subnet-only))
        kind-filter (when (some? cap-kind)
                      (normalize-cross-subnet-cap-kind cap-kind))
        sub-set (when (seq subnets)
                  (into #{} (keep #(some-> % schema/norm-str str/trim not-empty)) subnets))]
    (cond
      (nil? pair)
      (let [diags [{:fx/type :fx/diagnose :code :invalid-db :count 1}]]
        {:ok? false :error :invalid-db :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})

      (and require-consent? (nil? req-trace-scope))
      (let [diags [{:fx/type :fx/diagnose
                    :code :invalid-trace-scope
                    :count 1
                    :detail {:trace-scope trace-scope}}]]
        {:ok? false :error :invalid-trace-scope :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})

      (and (some? cap-kind) (nil? kind-filter))
      (let [diags [{:fx/type :fx/diagnose
                    :code :invalid-cap-kind
                    :count 1
                    :detail {:cap-kind cap-kind}}]]
        {:ok? false :error :invalid-cap-kind :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})

      (and (some? max-price-ech) (or (not (integer? max-price-ech)) (neg? max-price-ech)))
      (let [diags [{:fx/type :fx/diagnose
                    :code :invalid-max-price
                    :count 1
                    :detail {:max-price-ech max-price-ech}}]]
        {:ok? false :error :invalid-max-price :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})

      (and (some? current-epoch) (not (integer? current-epoch)))
      (let [diags [{:fx/type :fx/diagnose
                    :code :invalid-current-epoch
                    :count 1
                    :detail {:current-epoch current-epoch}}]]
        {:ok? false :error :invalid-current-epoch :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})

      (and (some? now-ms) (not (integer? now-ms)))
      (let [diags [{:fx/type :fx/diagnose
                    :code :invalid-now-ms
                    :count 1
                    :detail {:now-ms now-ms}}]]
        {:ok? false :error :invalid-now-ms :matches [] :denied-diagnostics diags :denied-counts (tally-diagnostics diags)})

      :else
      (let [[_ index-db] pair
            cand-eids (if (some? kind-filter)
                        (map #(nth % 2) (idx/avet-lookup index-db :cap/kind kind-filter))
                        (map #(nth % 1)
                             (btree/range-slice (:aevt index-db)
                                                [:cap/key nil nil nil]
                                                [:cap/key cmp/MAX-SENTINEL cmp/MAX-SENTINEL cmp/MAX-SENTINEL]
                                                idx/compare-aevt)))
            active-traces-by-agent
            (when require-consent?
              (->> (idx/avet-lookup index-db :cap/kind :capability/traces)
                   (map #(nth % 2))
                   distinct
                   (keep #(entity->map index-db %))
                   (filter (fn [t]
                             (and (false? (:cap/revoked? t))
                                  (some? (normalize-capability-scope (:cap/scope t)))
                                  (= :ok (capability-expiry-status t current-epoch now-ms)))))
                   (group-by :agent/pubkey)))
            {:keys [matches denied]}
            (reduce
             (fn [acc eid]
               (if-let [row (entity->map index-db eid)]
                 (let [in-scope-query?
                       (and (or (nil? sub-set) (contains? sub-set (:cap/subnet-id row)))
                            (or (nil? kind-filter) (= (:cap/kind row) kind-filter))
                            (or (nil? max-price-ech)
                                (<= (long (:cap/price-ech row)) (long max-price-ech))))]
                   (if-not in-scope-query?
                     acc
                     (cond
                       (true? (:cap/revoked? row))
                       (update acc :denied conj
                               {:fx/type :fx/diagnose
                                :code :capability-revoked
                                :count 1
                                :agent/pubkey (:agent/pubkey row)
                                :agent/id (:agent/id row)
                                :cap/subnet-id (:cap/subnet-id row)
                                :cap/kind (:cap/kind row)})

                       (not (capability-scope-allows? (:cap/scope row) (:cap/subnet-id row) caller-sub))
                       (update acc :denied conj
                               {:fx/type :fx/diagnose
                                :code :capability-scope-denied
                                :count 1
                                :agent/pubkey (:agent/pubkey row)
                                :agent/id (:agent/id row)
                                :cap/subnet-id (:cap/subnet-id row)
                                :cap/kind (:cap/kind row)
                                :cap/scope (:cap/scope row)})

                       (= :missing-current-epoch (capability-expiry-status row current-epoch now-ms))
                       (update acc :denied conj
                               {:fx/type :fx/diagnose
                                :code :missing-current-epoch-for-expiring-capability
                                :count 1
                                :agent/pubkey (:agent/pubkey row)
                                :agent/id (:agent/id row)
                                :cap/subnet-id (:cap/subnet-id row)
                                :cap/kind (:cap/kind row)})

                       (= :missing-now-ms (capability-expiry-status row current-epoch now-ms))
                       (update acc :denied conj
                               {:fx/type :fx/diagnose
                                :code :missing-now-ms-for-expiring-capability
                                :count 1
                                :agent/pubkey (:agent/pubkey row)
                                :agent/id (:agent/id row)
                                :cap/subnet-id (:cap/subnet-id row)
                                :cap/kind (:cap/kind row)})

                       (= :expired (capability-expiry-status row current-epoch now-ms))
                       (update acc :denied conj
                               {:fx/type :fx/diagnose
                                :code :capability-expired
                                :count 1
                                :agent/pubkey (:agent/pubkey row)
                                :agent/id (:agent/id row)
                                :cap/subnet-id (:cap/subnet-id row)
                                :cap/kind (:cap/kind row)})

                       (and require-consent?
                            (not (trace-consent-covers?
                                  (get active-traces-by-agent (:agent/pubkey row))
                                  (:cap/subnet-id row)
                                  req-trace-scope)))
                       (update acc :denied conj
                               {:fx/type :fx/diagnose
                                :code :trace-consent-denied
                                :count 1
                                :agent/pubkey (:agent/pubkey row)
                                :agent/id (:agent/id row)
                                :cap/subnet-id (:cap/subnet-id row)
                                :cap/kind (:cap/kind row)
                                :required-trace-scope req-trace-scope})

                       :else
                       (update acc :matches conj row))))
                 acc))
             {:matches [] :denied []}
             (distinct cand-eids))
            sorted-matches (->> matches
                                (sort-by (fn [row]
                                           [(long (:cap/price-ech row))
                                            (:cap/subnet-id row)
                                            (:agent/pubkey row)
                                            (str (:cap/kind row))])
                                         cmp/compare-values)
                                vec)]
        {:ok? true
         :matches sorted-matches
         :denied-diagnostics denied
         :denied-counts (tally-diagnostics denied)}))))

;; =============================================================================
;; Wave 11C (`BIP-050-DATALOG-TELEMETRY-HYDRATION`): Derived Telemetry & SLA Index
;; =============================================================================

(def ^:const max-telemetry-digests-per-node
  "Maximum retained `:digest` summary entities per node in the derived read index."
  16)

(def ^:const max-telemetry-stalls-per-node
  "Maximum retained `:stall` entities per node in the derived read index."
  64)

(def ^:const max-telemetry-rollups-per-node
  "Maximum retained `:daily-rollup` entities per node in the derived read index (>= 35d SLA)."
  40)

(def ^:private telemetry-allowed-attrs
  #{:telemetry/key :telemetry/node-id :telemetry/subnet :telemetry/kind
    :telemetry/snapshot-cid :telemetry/epoch :telemetry/finalized-epoch
    :telemetry/head-epoch :telemetry/day-utc :telemetry/window :telemetry/cause
    :telemetry/started-ms :telemetry/ended-ms :telemetry/duration-ms
    :telemetry/first-sample-ms :telemetry/last-sample-ms :telemetry/observed-ms
    :telemetry/stall-ms :telemetry/deploy-ms :telemetry/crash-ms
    :telemetry/stall-count :telemetry/max-stall-ms :telemetry/uptime-ms
    :telemetry/lag-p99-ms :telemetry/rss-bytes :telemetry/version
    :telemetry/bundle-sha256})

(def ^:private telemetry-ipv4-re
  #"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])")

(def ^:private telemetry-ipv6-re
  #"(?i)(?<![0-9a-f:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))(?![0-9a-f:])")

(defn- telemetry-eid
  [tkey]
  [:telemetry/key tkey])

(defn- redact-telemetry-str
  [s]
  (let [s0 (str s)
        s1 (str/replace s0 telemetry-ipv4-re "[redacted-ip]")]
    (str/replace s1 telemetry-ipv6-re "[redacted-ip]")))

(defn- sanitize-telemetry-scalar
  [v]
  (cond
    (string? v) (redact-telemetry-str v)
    (vector? v) (mapv sanitize-telemetry-scalar v)
    (keyword? v) v
    (boolean? v) v
    (integer? v) (long v)
    (number? v) (let [d (double v)]
                  (when (platform/finite? d)
                    d))
    :else nil))

(defn- allowlisted-telemetry-attrs
  [fact]
  (when (map? fact)
    (reduce-kv
     (fn [acc k v]
       (if (and (contains? telemetry-allowed-attrs k) (some? v))
         (let [clean (sanitize-telemetry-scalar v)]
           (if (some? clean)
             (assoc acc k clean)
             acc))
         acc))
     {}
     fact)))

(defn retract-telemetry-entity
  "Monotonically retracts all datoms for telemetry entity `tkey`."
  [ri tkey]
  (let [ri0 (or ri (init-read-index))]
    (if (nil? tkey)
      ri0
      (-> ri0
          (update :db retract-entity (telemetry-eid tkey))
          (update :telemetry-facts (fn [m] (if (map? m) (dissoc m tkey) {})))))))

(defn- enforce-telemetry-node-cap
  [ri node-id kind cap sort-fn]
  (let [tmap (or (:telemetry-facts ri) {})
        matching (->> (vals tmap)
                      (filter (fn [f]
                                (and (= (:telemetry/node-id f) node-id)
                                     (= (:telemetry/kind f) kind))))
                      (sort-by sort-fn cmp/compare-values)
                      vec)
        overflow (- (count matching) (long cap))]
    (if (pos? overflow)
      (reduce (fn [acc old-f]
                (retract-telemetry-entity acc (:telemetry/key old-f)))
              ri
              (take overflow matching))
      ri)))

(defn- upsert-telemetry-fact*
  [ri expected-kind fact cap sort-fn]
  (let [ri0 (or ri (init-read-index))
        attrs (allowlisted-telemetry-attrs fact)
        tkey (:telemetry/key attrs)
        node-id (:telemetry/node-id attrs)
        kind (or (:telemetry/kind attrs) expected-kind)]
    (if (or (nil? tkey)
            (nil? node-id)
            (str/blank? (str node-id))
            (not= kind expected-kind))
      ri0
      (let [norm-attrs (assoc attrs :telemetry/kind expected-kind)
            eid (telemetry-eid tkey)
            [ri1 tx] (next-tx ri0)
            db1 (retract-entity (:db ri1) eid)
            db2 (:db (idx/transact-map db1 eid norm-attrs tx))
            ri2 (-> ri1
                    (assoc :db db2)
                    (update :telemetry-facts (fn [m] (assoc (or m {}) tkey norm-attrs))))]
        (enforce-telemetry-node-cap ri2 node-id expected-kind cap sort-fn)))))

(defn upsert-telemetry-digest
  "Monotonically retracts and asserts an allowlisted, IP-redacted `:digest` telemetry fact."
  [ri fact]
  (upsert-telemetry-fact* ri :digest fact max-telemetry-digests-per-node
                          (fn [f] [(schema/long0 (:telemetry/finalized-epoch f))
                                   (schema/long0 (:telemetry/epoch f))
                                   (str (:telemetry/key f))])))

(defn upsert-telemetry-stall-event
  "Monotonically retracts and asserts an allowlisted, IP-redacted `:stall` telemetry fact.
   Evicts oldest stall events beyond `max-telemetry-stalls-per-node` (64) per node."
  [ri fact]
  (upsert-telemetry-fact* ri :stall fact max-telemetry-stalls-per-node
                          (fn [f] [(schema/long0 (:telemetry/started-ms f))
                                   (schema/long0 (:telemetry/ended-ms f))
                                   (str (:telemetry/key f))])))

(defn upsert-telemetry-daily-rollup
  "Monotonically retracts and asserts an allowlisted, IP-redacted `:daily-rollup` telemetry fact.
   Evicts oldest UTC days beyond `max-telemetry-rollups-per-node` (40) per node."
  [ri fact]
  (upsert-telemetry-fact* ri :daily-rollup fact max-telemetry-rollups-per-node
                          (fn [f] [(or (:telemetry/day-utc f) "")
                                   (schema/long0 (:telemetry/last-sample-ms f))
                                   (str (:telemetry/key f))])))

(defn hydrate-telemetry-digests
  "Purely hydrates a collection of normalized `:telemetry/*` fact maps (or bundles returned by
   `bitecho.observability.telemetry-archive/digest->telemetry-facts`) into `ri`."
  [ri items]
  (let [ri0 (or ri (init-read-index))
        flat-facts (mapcat (fn [item]
                             (cond
                               (and (map? item) (sequential? (:facts item))) (:facts item)
                               (map? item) [item]
                               :else []))
                           (or items []))]
    (reduce (fn [acc fact]
              (case (:telemetry/kind fact)
                :digest (upsert-telemetry-digest acc fact)
                :stall (upsert-telemetry-stall-event acc fact)
                :daily-rollup (upsert-telemetry-daily-rollup acc fact)
                acc))
            ri0
            flat-facts)))

(defn- query-telemetry-rows
  [db kind node-filter]
  (let [eids (if (some? node-filter)
               (map #(nth % 2) (idx/avet-lookup db :telemetry/node-id node-filter))
               (map #(nth % 2) (idx/avet-lookup db :telemetry/kind kind)))]
    (->> eids
         distinct
         (keep (fn [eid]
                 (when-let [row (entity->map db eid)]
                   (when (and (= kind (:telemetry/kind row))
                              (or (nil? node-filter) (= node-filter (:telemetry/node-id row))))
                     row))))
         vec)))

(defn- slice-interval-overlap
  "Returns `[overlap-ms full-span-ms]` of `[a-start a-end]` against `[win-start win-end]`."
  [a-start a-end win-start win-end]
  (let [lo (max (long a-start) (long win-start))
        hi (min (long a-end) (long win-end))
        span (max 0 (- (long a-end) (long a-start)))
        ov (max 0 (- hi lo))]
    [ov span]))

(defn query-telemetry-sla
  "Computes an honest, bounded SLA report from `:telemetry/*` entities in `ri`.
   Supports `:node-id`, `:window-ms`, `:since-ms`, and `:until-ms` time-travel slicing.
   - Never invents unobserved history (`:coverage-ratio` strictly in `[0.0, 1.0]`).
   - Returns `:availability nil` when `:observed-ms == 0` (no fake 100% SLA!)."
  [ri {:keys [node-id window-ms since-ms until-ms]}]
  (let [db (:db (or ri (init-read-index)))
        node-f (when (and (some? node-id) (not (str/blank? (str node-id))))
                 (redact-telemetry-str (str/trim (str node-id))))
        all-rollups (query-telemetry-rows db :daily-rollup node-f)
        all-stalls (query-telemetry-rows db :stall node-f)
        req-win (when (and (number? window-ms) (pos? (double window-ms))) (long window-ms))
        req-since (when (number? since-ms) (long since-ms))
        req-until (when (number? until-ms) (long until-ms))
        inferred-max (reduce (fn [m r]
                               (max m (long (or (:telemetry/last-sample-ms r)
                                                (:telemetry/ended-ms r)
                                                0))))
                             0
                             (concat all-rollups all-stalls))
        inferred-min (let [mins (keep (fn [r]
                                        (let [v (schema/kget r :telemetry/first-sample-ms :telemetry/started-ms)]
                                          (when (and (number? v) (pos? (long v))) (long v))))
                                      (concat all-rollups all-stalls))]
                       (when (seq mins) (apply min mins)))
        [win-start win-end] (cond
                              (and (some? req-since) (some? req-until))
                              [req-since (max req-since req-until)]

                              (and (some? req-until) (some? req-win))
                              [(max 0 (- req-until req-win)) req-until]

                              (and (some? req-since) (some? req-win))
                              [req-since (+ req-since req-win)]

                              (and (some? req-win) (pos? inferred-max))
                              [(max 0 (- inferred-max req-win)) inferred-max]

                              (some? req-win)
                              [0 req-win]

                              (and (some? inferred-min) (pos? inferred-max))
                              [inferred-min inferred-max]

                              :else [0 0])
        eff-window-ms (max 0 (- (long win-end) (long win-start)))
        rollup-slices (keep (fn [r]
                              (let [r-start (long (or (:telemetry/first-sample-ms r) (:telemetry/started-ms r) 0))
                                    r-end (long (or (:telemetry/last-sample-ms r) (:telemetry/ended-ms r) r-start))
                                    r-obs (schema/long0 (:telemetry/observed-ms r))
                                    r-stall (schema/long0 (:telemetry/stall-ms r))
                                    r-deploy (schema/long0 (:telemetry/deploy-ms r))
                                    r-crash (schema/long0 (:telemetry/crash-ms r))
                                    r-cnt (schema/long0 (:telemetry/stall-count r))
                                    r-max (schema/long0 (:telemetry/max-stall-ms r))]
                                (if (zero? eff-window-ms)
                                  {:node-id (:telemetry/node-id r)
                                   :observed-ms r-obs
                                   :stall-ms r-stall
                                   :deploy-ms r-deploy
                                   :crash-ms r-crash
                                   :stall-count r-cnt
                                   :max-stall-ms r-max}
                                  (let [[ov span] (slice-interval-overlap r-start r-end win-start win-end)]
                                    (cond
                                      (and (zero? span) (<= win-start r-start win-end))
                                      {:node-id (:telemetry/node-id r)
                                       :observed-ms (min r-obs eff-window-ms)
                                       :stall-ms r-stall
                                       :deploy-ms r-deploy
                                       :crash-ms r-crash
                                       :stall-count r-cnt
                                       :max-stall-ms r-max}

                                      (and (pos? span) (= ov span))
                                      {:node-id (:telemetry/node-id r)
                                       :observed-ms r-obs
                                       :stall-ms r-stall
                                       :deploy-ms r-deploy
                                       :crash-ms r-crash
                                       :stall-count r-cnt
                                       :max-stall-ms r-max}

                                      (pos? ov)
                                      (let [frac (if (pos? span) (min 1.0 (/ (double ov) (double span))) 1.0)
                                            scaled-obs (long (Math/round (* (double r-obs) frac)))
                                            scaled-stall (long (Math/round (* (double r-stall) frac)))
                                            scaled-deploy (long (Math/round (* (double r-deploy) frac)))
                                            scaled-crash (long (Math/round (* (double r-crash) frac)))]
                                        {:node-id (:telemetry/node-id r)
                                         :observed-ms scaled-obs
                                         :stall-ms scaled-stall
                                         :deploy-ms scaled-deploy
                                         :crash-ms scaled-crash
                                         :stall-count r-cnt
                                         :max-stall-ms r-max})

                                      :else nil)))))
                            all-rollups)
        stall-slices (keep (fn [s]
                             (let [s-start (schema/long0 (:telemetry/started-ms s))
                                   s-end (schema/long0 (:telemetry/ended-ms s) s-start)
                                   s-dur (long (or (:telemetry/duration-ms s) (max 0 (- s-end s-start))))]
                               (if (zero? eff-window-ms)
                                 {:node-id (:telemetry/node-id s) :duration-ms s-dur :cause (:telemetry/cause s)}
                                 (let [[ov span] (slice-interval-overlap s-start s-end win-start win-end)]
                                   (when (or (pos? ov) (and (zero? span) (<= win-start s-start win-end)))
                                     {:node-id (:telemetry/node-id s)
                                      :duration-ms (if (pos? span) (min ov s-dur) s-dur)
                                      :cause (:telemetry/cause s)})))))
                           all-stalls)
        rollup-obs (reduce + 0 (map :observed-ms rollup-slices))
        rollup-stall (reduce + 0 (map :stall-ms rollup-slices))
        rollup-deploy (reduce + 0 (map :deploy-ms rollup-slices))
        rollup-crash (reduce + 0 (map :crash-ms rollup-slices))
        rollup-cnt (reduce + 0 (map :stall-count rollup-slices))
        rollup-max (reduce max 0 (map :max-stall-ms rollup-slices))
        event-stall (reduce + 0 (map :duration-ms stall-slices))
        event-max (reduce max 0 (map :duration-ms stall-slices))
        has-rollups? (boolean (seq rollup-slices))
        tot-stall (if has-rollups? rollup-stall event-stall)
        tot-cnt (if has-rollups? rollup-cnt (count stall-slices))
        tot-max (if has-rollups? (max rollup-max event-max) event-max)
        unplanned (+ tot-stall rollup-crash)
        distinct-nodes (into #{} (concat (map :node-id rollup-slices)
                                         (map :node-id stall-slices)))
        node-cnt (if node-f (if (seq distinct-nodes) 1 0) (count distinct-nodes))
        expected-ms (* (long eff-window-ms) (long (max 1 node-cnt)))
        coverage (if (and (pos? expected-ms) (pos? rollup-obs))
                   (max 0.0 (min 1.0 (/ (double rollup-obs) (double expected-ms))))
                   0.0)
        availability (when (pos? rollup-obs)
                       (max 0.0 (min 1.0 (/ (double (max 0 (- rollup-obs unplanned)))
                                            (double rollup-obs)))))]
    {:ok? true
     :node-id node-f
     :since-ms win-start
     :until-ms win-end
     :window-ms eff-window-ms
     :observed-ms rollup-obs
     :coverage-ratio coverage
     :availability availability
     :window-complete? (>= coverage 0.999)
     :unplanned-downtime-ms unplanned
     :stall-ms tot-stall
     :deploy-ms rollup-deploy
     :crash-ms rollup-crash
     :stall-count tot-cnt
     :max-stall-ms tot-max
     :node-count node-cnt
     :rollup-count (count rollup-slices)
     :stall-event-count (count stall-slices)}))

(def read-index-ops
  "Pure Sans-IO read-index adapter map for `bitecho.hub.common/*read-index-ops*` / `:read-index-ops`."
  {:source-refs-fresh? source-refs-fresh?
   :with-source-refs with-source-refs
   :hydrate-read-index hydrate-read-index
   :ensure-read-index ensure-read-index
   :upsert-pointer upsert-pointer
   :tombstone-pointer tombstone-pointer
   :upsert-capability upsert-capability
   :upsert-bounty upsert-bounty
   :sync-subscribed-subnets sync-subscribed-subnets
   :query-petname-by-pubkey query-petname-by-pubkey
   :query-pointers query-pointers
   :resolve-capability resolve-capability
   :query-capabilities query-capabilities
   :query-cross-subnet-capabilities query-cross-subnet-capabilities
   :query-bounties query-bounties
   :hydrate-telemetry-digests hydrate-telemetry-digests
   :exec-datalog-query (fn [ri q]
                         (dq/q (:db ri) q {:allow-partial? true
                                           :allow-full-scan? true}))})
