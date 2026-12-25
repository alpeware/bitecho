(ns bitecho.hub.persistence
  "BIP-059-S6-7b (Wave 8B): Pure Sans-IO Persistence Codec, Migration, Wire Compatibility
   & Light-Node State Bootstrap Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - 0 circular requires (never requires `bitecho.light-node.core` or `bitecho.kernel`).
   - 0 inline diagnostic map mutations."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.executor :as executor]
            [bitecho.core.record :as record]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.cli :as cli]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)

(defn- math-abs [n]
  (if (neg? n) (- n) n))

(defn freeze-payload
  "Encodes a wire payload using Fressian wire codec (encode-wire)."
  [payload]
  (fressian/encode-wire payload))

(defn thaw-payload
  "Decodes a wire payload using Fressian wire codec (decode-wire),
   supporting Fressian and legacy Nippy payloads.
   Always strips untrusted shell-boundary crypto tags from the result."
  [payload-bytes]
  (fressian/decode-wire payload-bytes))

(def invalidate-stale-p2p-sessions "Delegated to `bitecho.hub.messaging/invalidate-stale-p2p-sessions`." hub-msg/invalidate-stale-p2p-sessions)
(def inline-blob-state-keys
  "BIP-025 §2.2 (Axiom A2): Keys that MUST NEVER be persisted inside Core State (`state.fressian`).
   Raw blob bytes live in `<state-dir>/cache/blobs/<2>/<cid>` and cache metadata in `<state-dir>/cache/index.fressian`."
  [:blobs :artifact-blobs :storage-blobs :capability-blobs :blob-index])

(def ^:private default-max-persisted-env2-pins 1024)
(def ^:private default-env2-pin-ttl-epochs 10080)

(defn- sanitize-pin-entry
  [v]
  (when (and (map? v) (= :v2 (:version v)))
    (let [pe (long (or (:pinned-epoch v) (:last-v2-epoch v) 0))
          le (long (or (:last-v2-epoch v) pe))
          fe (long (or (:first-v2-epoch v) le))
          vc (long (or (:v2-count v) 1))]
      (when (and (>= pe 0) (>= le 0) (>= fe 0) (pos? vc))
        {:version :v2
         :first-v2-epoch fe
         :last-v2-epoch le
         :pinned-epoch pe
         :v2-count vc}))))

(defn- sanitize-pin-map
  [m max-entries current-epoch ttl-epochs unpin-epoch]
  (if-not (map? m)
    {}
    (let [cur (when (and (integer? current-epoch) (pos? (long current-epoch))) (long current-epoch))
          ttl (long (or ttl-epochs default-env2-pin-ttl-epochs))
          unp (when (and (integer? unpin-epoch) (>= (long unpin-epoch) 0)) (long unpin-epoch))
          lim (long (or max-entries default-max-persisted-env2-pins))
          valid-entries (keep (fn [[k v]]
                                (when (and (string? k) (not (str/blank? k)))
                                  (when-let [clean-v (sanitize-pin-entry v)]
                                    (let [ep (:last-v2-epoch clean-v)
                                          stale? (or (and (some? unp) (<= ep unp))
                                                     (and (some? cur) (pos? ttl) (pos? ep) (> (- cur ep) ttl)))]
                                      (when-not stale?
                                        [(str/lower-case (str/trim k)) clean-v])))))
                              m)
          ;; Wave 36 L2: deterministic LRU retention sorted by :last-v2-epoch desc, key asc
          ordered (sort-by (fn [[k v]] [(- (long (:last-v2-epoch v))) k]) valid-entries)]
      (into {} (take lim ordered)))))

(defn- effective-pin-persist?
  [state opts]
  (if (contains? opts :pin-persist?)
    (boolean (:pin-persist? opts))
    (let [explicit (set (or (:envelope-v2-explicit-cli-keys state) #{}))
          ptr-ov (:config-pointer-env2-override state)]
      (if (and (map? ptr-ov)
               (contains? ptr-ov :envelope-v2-pin-persist?)
               (not (contains? explicit :envelope-v2-pin-persist?)))
        (boolean (:envelope-v2-pin-persist? ptr-ov))
        (boolean (:envelope-v2-pin-persist? state))))))

(defn export-persisted-env2-pins
  "Pure Wave 36/39 exporter producing bounded `:env2-peer-pins/v1` payload when effective `pin-persist?` is true, else `nil`."
  ([state] (export-persisted-env2-pins state nil))
  ([state opts]
   (when (effective-pin-persist? state opts)
     (let [e2 (or (:env2-state state) {})
           ta (sanitize-pin-map (:tier-a-pins e2) default-max-persisted-env2-pins nil nil nil)
           tb (sanitize-pin-map (:tier-b-pins e2) default-max-persisted-env2-pins nil nil nil)
           ord (into [] (filter #(contains? tb %)) (or (:tier-b-order e2) (keys tb)))
           stats (or (:shadow-pin-stats e2) {})
           wrc (max 0 (long (or (:would-reject-downgrade-count stats) 0)))
           uv1 (max 0 (long (or (:unpinned-v1-rx-count stats) 0)))
           lh (when (and (string? (:last-downgrade-peer-hash stats))
                         (<= (count (:last-downgrade-peer-hash stats)) 16))
                (:last-downgrade-peer-hash stats))]
       {:schema :env2-peer-pins/v1
        :tier-a-pins ta
        :tier-b-pins tb
        :tier-b-order ord
        :would-reject-downgrade-count wrc
        :unpinned-v1-rx-count uv1
        :last-downgrade-peer-hash lh}))))

(defn hydrate-persisted-env2-pins
  "Wave 36 pure hydrator: validates additive optional `:env2-persisted-pins` from `state.fressian`,
   enforces bounded `max-entries` (default 1024), applies `unpin-epoch` and `ttl-epochs` pruning,
   and merges into `[:env2-state]` ONLY when effective `pin-persist?` is true (M1 rollback hygiene:
   when default-OFF or rolled back to `false`, returns empty pin maps). Fails closed on corrupt schema."
  ([state] (hydrate-persisted-env2-pins state {}))
  ([state {:keys [current-epoch ttl-epochs unpin-epoch max-entries] :as opts}]
   (if-not (map? state)
     state
     (let [raw (:env2-persisted-pins state)
           pin-per? (effective-pin-persist? state opts)
           eff-ep (or current-epoch (:epoch state) (:finalized-epoch state))
           eff-unp (or unpin-epoch
                       (:envelope-v2-unpin-epoch state)
                       (get-in state [:config-pointer-env2-override :envelope-v2-unpin-epoch]))]
       (if (and pin-per? (map? raw) (= :env2-peer-pins/v1 (:schema raw)))
         (let [ta (sanitize-pin-map (:tier-a-pins raw) max-entries eff-ep ttl-epochs eff-unp)
               tb (sanitize-pin-map (:tier-b-pins raw) max-entries eff-ep ttl-epochs eff-unp)
               ord (into [] (filter #(contains? tb %)) (or (:tier-b-order raw) (keys tb)))
               wrc (max 0 (long (or (:would-reject-downgrade-count raw) 0)))
               uv1 (max 0 (long (or (:unpinned-v1-rx-count raw) 0)))
               lh (when (and (string? (:last-downgrade-peer-hash raw))
                             (<= (count (:last-downgrade-peer-hash raw)) 16))
                    (:last-downgrade-peer-hash raw))]
           (update state :env2-state
                   (fn [e2]
                     (-> (if (map? e2) e2 {})
                         (assoc :tier-a-pins ta
                                :tier-b-pins tb
                                :tier-b-order ord
                                :shadow-pin-stats {:would-reject-downgrade-count wrc
                                                   :unpinned-v1-rx-count uv1
                                                   :last-downgrade-peer-hash lh})))))
         (update state :env2-state
                 (fn [e2]
                   (-> (if (map? e2) e2 {})
                       (assoc :tier-a-pins {}
                              :tier-b-pins {}
                              :tier-b-order []
                              :shadow-pin-stats {:would-reject-downgrade-count 0
                                                 :unpinned-v1-rx-count 0
                                                 :last-downgrade-peer-hash nil})))))))))

(defn sanitize-core-state-for-persistence
  "BIP-025 §2.2: Strips sensitive/transient runtime keys AND enforces the hard Core State invariant
   removing any residual inline blob maps (`:blobs`, `:artifact-blobs`, `:storage-blobs`,
   `:capability-blobs`, `[:governance :blobs]`) and `:blob-index` before `state.fressian` encoding.
   Returns `[clean-state diagnostics]` emitting `:core-state-inline-blob-stripped` if any were present."
  [state]
  (let [invalidated (invalidate-stale-p2p-sessions state)
        clean-sessions (into {} (for [[sid s] (:sessions invalidated)]
                                  (let [cleaned (cond-> (dissoc s :ephemeral-priv :ephemeral-kem-dk :ratchet :pq-secret-key :handshake-state)
                                                  (not= "offered" (:state s)) (dissoc :offer-nonce))]
                                    [sid cleaned])))
        had-inline? (boolean (or (some #(seq (get invalidated %)) inline-blob-state-keys)
                                 (some #(contains? invalidated %) inline-blob-state-keys)
                                 (contains? (:governance invalidated) :blobs)))
        stripped (-> (apply dissoc invalidated :connected? :connection-error :conn-diagnostics :runtime-ctx :storage-read-cache
                            :p2p-legs :p2p-ring-state
                            :kem-member-keys :x25519-priv :mlkem768-dk :x25519-seed-hex :mlkem768-seed-hex
                            :keybox-keyring :epoch-master-key
                            inline-blob-state-keys)
                     (assoc :sessions clean-sessions)
                     (cond-> (map? (:directory-cache invalidated))
                       (update :directory-cache
                               (fn [dc]
                                 (into {}
                                       (for [[k v] dc]
                                         [k (if (map? v)
                                              (dissoc v :kem-member-keys :x25519-priv :mlkem768-dk
                                                      :x25519-seed-hex :mlkem768-seed-hex
                                                      :keybox-keyring :epoch-master-key)
                                              v)]))))
                       (map? (:governance invalidated))
                       (update :governance dissoc :blobs)
                       (map? (:keybox-known-epochs invalidated))
                       (update :keybox-known-epochs
                               (fn [kbe]
                                 (into {}
                                       (keep (fn [[k v]]
                                               (when (and (string? k) (map? v))
                                                 (let [ep (:key-epoch v)
                                                       mep (:min-key-epoch v)]
                                                   (when (and (integer? ep) (pos? (long ep)))
                                                     [(str/lower-case (str/trim k))
                                                      {:key-epoch (long ep)
                                                       :min-key-epoch (max 1 (long (if (integer? mep) mep 1)))}])))))
                                       kbe)))))
        persisted-pins (export-persisted-env2-pins invalidated)
        stripped (if (some? persisted-pins)
                   (assoc stripped :env2-persisted-pins persisted-pins)
                   (dissoc stripped :env2-persisted-pins))
        diags (if had-inline?
                [{:effect :diagnose
                  :reason :core-state-inline-blob-stripped}]
                [])]
    [stripped diags]))

(defn strip-sensitive-keys
  "Pure helper to remove single-use ECDH `:ephemeral-priv` keys from session state prior to persistence,
   dissoc transient runtime connection liveness keys (`:connected?`, `:connection-error`, `:conn-diagnostics`, `:p2p`),
   and enforce the BIP-025 §2.2 Core State invariant (zero inline blob maps and zero `:blob-index`).
   NOTE (`M2a-1` Trust Boundary): Active session symmetric `:tx-key` and `:rx-key` are intentionally retained
   inside `state.fressian` (enforced `0600` POSIX permissions alongside `<state-dir>/identity/node-identity.edn`)
   so stateless one-shot CLI invocations (`send`, `inbox`, `close`) can encrypt and decrypt ongoing session
   messages across process invocations without re-running the X25519 handshake."
  [state]
  (first (sanitize-core-state-for-persistence state)))

(defn extract-legacy-inline-blobs
  "BIP-025 §2.4: Purely scans legacy inline blob maps (`:blobs`, `:artifact-blobs`, `:storage-blobs`,
   `:capability-blobs`, `[:governance :blobs]`), deduplicates by lowercase 64-hex CID, verifies
   `sha256(:blob/bytes) == cid`, and returns a compacted Core State with zero inline blobs and zero `:blob-index`.
   Idempotent: running on an already-migrated state is a zero-cost no-op (`:had-inline-blobs? false`)."
  [state]
  (if-not (map? state)
    {:compacted-state state
     :unique-blobs {}
     :migrated-count 0
     :deduplicated-count 0
     :corrupt-skipped-count 0
     :reclaimed-bytes 0
     :had-inline-blobs? false}
    (let [sources [(:blobs state)
                   (:artifact-blobs state)
                   (:storage-blobs state)
                   (:capability-blobs state)
                   (get-in state [:governance :blobs])]
          has-any-key? (boolean (or (some #(contains? state %) inline-blob-state-keys)
                                    (contains? (:governance state) :blobs)))
          {:keys [unique dup-count corrupt-count total-raw-bytes]}
          (reduce (fn [acc src]
                    (if (map? src)
                      (reduce-kv
                       (fn [a k v]
                         (let [raw-cid (or (when (map? v) (:blob/cid v)) (when (string? k) k))
                               norm-cid (when (string? raw-cid) (str/lower-case (str/trim raw-cid)))
                               bs (cond
                                    (and (map? v) (bytes? (:blob/bytes v))) (:blob/bytes v)
                                    (bytes? v) v
                                    :else nil)
                               sz (if bs (fressian/count-bytes bs) 0)
                               mt (if (and (map? v) (string? (:blob/media-type v)))
                                    (:blob/media-type v)
                                    "application/octet-stream")]
                           (if (and norm-cid bs (data/verify-blob {:blob/cid norm-cid :blob/bytes bs :blob/media-type mt}))
                             (if (contains? (:unique a) norm-cid)
                               (-> a
                                   (update :dup-count inc)
                                   (update :total-raw-bytes + sz))
                               (-> a
                                   (assoc-in [:unique norm-cid] {:cid norm-cid
                                                                 :bytes bs
                                                                 :size-bytes sz
                                                                 :media-type mt})
                                   (update :total-raw-bytes + sz)))
                             (update a :corrupt-count inc))))
                       acc
                       src)
                      acc))
                  {:unique {} :dup-count 0 :corrupt-count 0 :total-raw-bytes 0}
                  sources)
          compacted (-> (apply dissoc state inline-blob-state-keys)
                        (cond-> (map? (:governance state))
                          (update :governance dissoc :blobs)))]
      {:compacted-state compacted
       :unique-blobs unique
       :migrated-count (count unique)
       :deduplicated-count dup-count
       :corrupt-skipped-count corrupt-count
       :reclaimed-bytes total-raw-bytes
       :had-inline-blobs? (or has-any-key? (pos? (count unique)) (pos? corrupt-count))})))

(defn- broadcast-inbox-entry?
  "Returns true if an `:inbox` entry is a legacy duplicated broadcast entry (`:type` = `\"broadcast\"` or `:broadcast`)."
  [entry]
  (and (map? entry)
       (let [t (or (:type entry) (get entry "type"))]
         (or (= t "broadcast") (= t :broadcast)))))

(defn dedup-light-state-for-persistence
  "Pure helper (BIP-033 Item 2). Removes redundant duplicated collections before persisting
   `state.fressian` so only one canonical copy is stored on disk:
   - Strips broadcast duplicates from `:inbox` (broadcasts live canonically in `:broadcast-inbox`).
   - Merges `:artifact-pointers` into `:pointers` and drops `:artifact-pointers`.
   - Drops `:event-history` (duplicate of `:event-queue`; `exec-wait` falls back to `:event-queue`).
   - Drops `:broadcast-seen` set (reconstructed from `:broadcast-seen-order` on decode)."
  [state]
  (if-not (map? state)
    state
    (let [merged-ptrs (merge (or (:artifact-pointers state) {})
                             (or (:pointers state) {}))
          direct-inbox (if (sequential? (:inbox state))
                         (vec (remove broadcast-inbox-entry? (:inbox state)))
                         (:inbox state))
          seen-order (cond
                       (sequential? (:broadcast-seen-order state)) (vec (:broadcast-seen-order state))
                       (set? (:broadcast-seen state)) (vec (:broadcast-seen state))
                       :else nil)]
      (-> state
          (cond-> (sequential? (:inbox state)) (assoc :inbox direct-inbox)
                  (seq merged-ptrs) (assoc :pointers merged-ptrs)
                  (some? seen-order) (assoc :broadcast-seen-order seen-order))
          (dissoc :event-history :artifact-pointers :broadcast-seen :read-index :storage-read-cache)))))

(defn hydrate-light-state-after-decode
  "Pure helper (BIP-033 Item 2 + BIP-034 PR 1). Hydrates canonical persisted state after decode
   and migrates legacy `v0.23.24` files on first load:
   - Strips legacy broadcast duplicates from `:inbox` (keeping 1:1 DMs only).
   - Merges legacy `:artifact-pointers` into `:pointers` and restores `:artifact-pointers` as a
     shared persistent map reference so all runtime readers work immediately after restart.
   - Reconstructs `:broadcast-seen` set from `:broadcast-seen-order`.
   - Deterministically hydrates the derived in-memory `clj-datalog` `:read-index`."
  [state]
  (if-not (map? state)
    state
    (let [merged-ptrs (merge (or (:artifact-pointers state) {})
                             (or (:pointers state) {}))
          direct-inbox (if (sequential? (:inbox state))
                         (vec (remove broadcast-inbox-entry? (:inbox state)))
                         (:inbox state))
          seen-set (cond
                     (set? (:broadcast-seen state)) (:broadcast-seen state)
                     (sequential? (:broadcast-seen-order state)) (set (:broadcast-seen-order state))
                     :else nil)
          sub-set (when (contains? state :subscribed-subnets)
                    (into #{} (remove str/blank? (map str (or (:subscribed-subnets state) #{})))))
          hydrated (cond-> state
                     (sequential? (:inbox state)) (assoc :inbox direct-inbox)
                     (seq merged-ptrs) (assoc :pointers merged-ptrs
                                              :artifact-pointers merged-ptrs)
                     (some? seen-set) (assoc :broadcast-seen seen-set)
                     (some? sub-set) (assoc :subscribed-subnets sub-set))]
      (assoc hydrated :read-index (read-index/hydrate-read-index hydrated)))))

(defn should-attempt-inband-chain-state-fallback?
  "Pure helper (BIP-033 Item 10). Returns false when operating in `--relay-only`, `http-relay`,
   or `--transport connect` proxy-only mode (e.g. sandboxed egress without direct UDP/TCP),
   preventing guaranteed-to-fail 3s in-band DataChannel fallback attempts and double-counted
   sync failure diagnostics."
  [opts]
  (let [relay-only? (boolean (or (:relay-only? opts) (:relay-only opts)))
        transport (or (:transport opts) (get opts "transport"))]
    (not (or relay-only?
             (= transport "http-relay")
             (= transport :http-relay)
             (= transport "connect")
             (= transport :connect)))))

(defn bootstrap-relay-urls
  "Pure helper (BIP-033 Item 10). Returns an ordered, deduplicated vector of HTTPS relay base URLs
   for `/relay/v1/chain-state` quorum queries with automatic backup-relay failover (`ns1 -> ns2 -> ns3`)."
  [bootstrap opts]
  (if (or (some? (:inband-snapshot-fetcher opts))
          (some? (:accountz-fetcher opts))
          (false? (:use-relay-fast-path? opts)))
    []
    (let [devnet-infra? (some #(contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} (:ip %))
                              (vals (:nodes bootstrap)))
          raw-urls (concat (when-let [u (:relay-url bootstrap)] [u])
                           (when-let [u (get-in bootstrap [:relay :url])] [u])
                           (seq (:https-relay-urls bootstrap))
                           (when devnet-infra?
                             ["https://ns1.bitecho.org"
                              "https://ns2.bitecho.org"
                              "https://ns3.bitecho.org"]))]
      (->> raw-urls
           (filter #(and (string? %) (not (str/blank? %))))
           distinct
           vec))))

(defn encode-light-state
  "Serializes sanitized, deduplicated light-node Core State into BTEC+LZ4 compressed cross-platform
   Fressian bytes (`state.fressian`, BIP-033 Items 2–3).
   Accepts optional `opts` map with `:reusable-writer` (`fressian/make-reusable-writer`) to reuse
   a bounded Fressian scratch buffer across saves (BIP-033 M1).
   Enforces BIP-025 §2.2 hard invariant: zero inline blob bytes and zero `:blob-index`."
  ([state]
   (encode-light-state state nil))
  ([state opts]
   (let [cleaned (dedup-light-state-for-persistence (strip-sensitive-keys state))]
     (if-let [rw (:reusable-writer opts)]
       (fressian/encode-wire cleaned :reusable-writer rw)
       (fressian/encode-wire cleaned)))))

(defn legacy-v0238-state?
  "Returns true if `state` is a decoded v0.23.8 state map containing legacy split pointer/blob
   stores without unified `:pointers` / `:blobs` projection (`BIP-005` / `F-U5`)."
  [state]
  (and (map? state)
       (nil? (:pointers state))
       (boolean (or (seq (:artifact-pointers state))
                    (seq (:storage-pointers state))
                    (seq (:capabilities state))
                    (seq (get-in state [:governance :pointers]))))))

(defn- merge-monotonic-pointer-maps
  "Merges pointer maps strictly by monotonic `(leader-term, seq)` order so stale legacy
   entries can never resurrect a higher-seq tombstone during `migrate-light-state`."
  [maps]
  (reduce
   (fn [acc m]
     (reduce-kv
      (fn [a k ptr]
        (if-not (map? ptr)
          a
          (let [existing (get a k)]
            (if (or (nil? existing)
                    (= :advance (record/compare-record-order existing ptr {})))
              (assoc a k ptr)
              a))))
      acc
      (or m {})))
   {}
   maps))

(defn migrate-light-state
  "Idempotently migrates a light-node state map so that all legacy domain pointer/blob maps
   (`:artifact-pointers`, `:storage-pointers`, `:capabilities`, `[:governance :pointers]`,
    `:artifact-blobs`, `:storage-blobs`, `:capability-blobs`, `[:governance :blobs]`)
   are projected monotonically into the unified `:pointers` and `:blobs` maps (`BIP-005` / `S3-internal`)."
  [state]
  (if-not (map? state)
    state
    (let [cap-ptrs (into {}
                         (keep (fn [[k v]]
                                 (let [ptr (if (and (map? v) (:pointer v)) (:pointer v) v)]
                                   (when (and (map? ptr) (:pointer/path ptr))
                                     [k ptr]))))
                         (:capabilities state))
          merged-ptrs (merge-monotonic-pointer-maps
                       [(get-in state [:governance :pointers])
                        cap-ptrs
                        (:storage-pointers state)
                        (:artifact-tombstones state)
                        (:artifact-pointers state)
                        (:pointers state)])
          merged-blobs (merge (or (get-in state [:governance :blobs]) {})
                              (or (:capability-blobs state) {})
                              (or (:storage-blobs state) {})
                              (or (:artifact-blobs state) {})
                              (or (:blobs state) {}))]
      (cond-> state
        (or (seq merged-ptrs) (contains? state :pointers))
        (assoc :pointers merged-ptrs)
        (or (seq merged-blobs) (contains? state :blobs))
        (assoc :blobs merged-blobs)))))

(defn decode-light-state
  "Deserializes light-node state from Fressian bytes (`state.fressian`) across JVM and Node.js,
   accepting both uncompressed legacy files and BTEC+LZ4 compressed frames up to 32 MiB via
   `fressian/decode-local-persistence-wire` (BIP-033 Items 2–3)."
  [state-bytes]
  (when (and state-bytes (pos? (fressian/count-bytes state-bytes)))
    (when-let [decoded (fressian/decode-local-persistence-wire state-bytes)]
      (hydrate-light-state-after-decode decoded))))

;; -----------------------------------------------------------------------------
;; Wire Protocol Versioning & Rolling Upgrade Compatibility (FLAG B & Step 9B)
;; -----------------------------------------------------------------------------

(def current-wire-version
  "Current Bitecho wire protocol envelope version."
  1)

(def min-supported-wire-version
  "Minimum supported wire protocol version for rolling-upgrade compatibility (N-1/N)."
  1)

(def max-supported-wire-version
  "Maximum supported wire protocol version for forward rolling-upgrade compatibility (N+1)."
  2)

(def current-wire-format
  "Current default wire encoding format."
  "fressian-v1")

(def supported-wire-formats
  "Set of supported wire encoding formats (strings and keywords)."
  #{"fressian-v1" :fressian-v1})

(def reserved-wire-formats
  "Set of reserved wire encoding formats for future milestones (fail-closed if encountered)."
  #{"transit-json" "transit-msgpack" :transit-json :transit-msgpack})

(defn rolling-upgrade-compatible?
  "Pure predicate checking whether two wire protocol versions are within the rolling-upgrade compatibility window (<= 1 step difference) and supported."
  [local-version remote-version]
  (and (integer? local-version)
       (integer? remote-version)
       (<= min-supported-wire-version (long local-version) max-supported-wire-version)
       (<= min-supported-wire-version (long remote-version) max-supported-wire-version)
       (<= (math-abs (- (long local-version) (long remote-version))) 1)))

(defn check-wire-format-compatibility
  "Pure function inspecting a wire payload or message map for wire format compatibility.
   Supports :wire-format, \"wire_format\", and \"wire-format\" keys.
   Returns {:ok? true :wire-format \"fressian-v1\" :legacy-unversioned? true} when wire-format is absent.
   Returns {:ok? true :wire-format fmt-str :legacy-unversioned? false} when format is supported.
   Returns {:ok? false :error \"unsupported-wire-format\" :wire-format fmt :supported-formats [\"fressian-v1\" \"legacy-nippy\"]}
   for reserved or unknown wire formats."
  [msg]
  (if-not (map? msg)
    {:ok? false :error "unsupported-wire-format" :wire-format nil :supported-formats ["fressian-v1"]}
    (let [has-fmt? (or (contains? msg :wire-format)
                       (contains? msg "wire_format")
                       (contains? msg "wire-format"))
          raw-fmt (cond
                    (contains? msg :wire-format) (:wire-format msg)
                    (contains? msg "wire_format") (get msg "wire_format")
                    (contains? msg "wire-format") (get msg "wire-format")
                    :else nil)]
      (cond
        (or (not has-fmt?) (nil? raw-fmt))
        {:ok? true :wire-format current-wire-format :legacy-unversioned? true}

        (contains? supported-wire-formats raw-fmt)
        (let [norm-str (if (keyword? raw-fmt) (name raw-fmt) (str raw-fmt))]
          {:ok? true :wire-format norm-str :legacy-unversioned? false})

        :else
        {:ok? false
         :error "unsupported-wire-format"
         :wire-format raw-fmt
         :supported-formats ["fressian-v1"]}))))

(defn check-wire-version-compatibility
  "Pure function inspecting a wire payload or message map for protocol version compatibility.
   Supports :protocol-version, \"protocol_version\", and :wire-version keys.
   Returns {:ok? true :version 1 :legacy-unversioned? true} for unversioned (N-1) messages.
   Returns {:ok? true :version v :legacy-unversioned? false} for supported version integers in [1, 2].
   Returns {:ok? false :error \"unsupported-wire-version\" :version v :min-supported 1 :max-supported 2} otherwise."
  [msg]
  (if-not (map? msg)
    {:ok? false :error "unsupported-wire-version" :version nil :min-supported min-supported-wire-version :max-supported max-supported-wire-version}
    (let [has-v? (or (contains? msg :protocol-version)
                     (contains? msg "protocol_version")
                     (contains? msg :wire-version))
          raw-v (if (contains? msg :protocol-version)
                  (:protocol-version msg)
                  (if (contains? msg "protocol_version")
                    (get msg "protocol_version")
                    (:wire-version msg)))]
      (cond
        (or (not has-v?) (nil? raw-v))
        {:ok? true :version current-wire-version :legacy-unversioned? true}

        (and (integer? raw-v)
             (<= min-supported-wire-version (long raw-v) max-supported-wire-version)
             (rolling-upgrade-compatible? current-wire-version (long raw-v)))
        {:ok? true :version (long raw-v) :legacy-unversioned? false}

        :else
        {:ok? false
         :error "unsupported-wire-version"
         :version raw-v
         :min-supported min-supported-wire-version
         :max-supported max-supported-wire-version}))))

;; -----------------------------------------------------------------------------
;; State Initialization
;; -----------------------------------------------------------------------------

(def safe-map-get
  "Delegates to `bitecho.hub.common/safe-map-get`."
  hub-common/safe-map-get)

(def delivery-ring-max-entries
  "Pillar 1 bound: max entries in per-envelope sender lifecycle ring buffer (256)."
  256)

(def delivery-ring-max-entry-bytes
  "Pillar 1 bound: max UTF-8 serialized byte size per ring buffer entry (1 KiB)."
  1024)

(def broadcast-seen-max-entries
  "e2-micro bound: max entries retained in :broadcast-seen FIFO/LRU set (1024)."
  1024)

(def inbox-max-entries
  "e2-micro bound: max entries retained in :inbox and :broadcast-inbox."
  512)

(def default-unacked-age-threshold-ms
  "Default age threshold (60s) for classifying unacked outbox entries as unacked_aged."
  60000)

(def eviction-reasons
  "Closed enum of Pillar 2 outbox eviction reasons."
  #{:retries-exhausted :epoch-skew :session-not-open
    :mesh-disconnected :capacity-overflow :expired :rollback-collision})

(def suppression-reasons
  "Closed enum of Pillar 3 receiver/watcher received_but_not_emitted suppression reasons."
  #{:cursor-skip :subnet-mismatch :session-mismatch :event-type-mismatch
    :min-seq-filter :min-broadcast-seq-filter :after-ts-filter
    :duplicate-replay :queue-overflow :foreign-unicast :watcher-closed :admission-drop
    :broadcast-malformed :broadcast-sig-invalid :dac-required-missing :broadcast-dac-invalid})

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

(def default-subscribed-subnets
  "Default set of subscribed subnets for light node instances (F-D25-8, F-D29-21)."
  #{})

(def default-max-offer-epoch-skew
  "Default epoch-skew tolerance for inbound DM offers and early session messages
   (BUG-DM-EPOCH-SKEW). Wide enough (~2-4 min) to absorb browser tab sleep,
   YubiKey unlock, and 15s auto-sync lag while still rejecting stale replays.
   Validator quorum sync retains tight `:max-epoch-skew` (default 15)."
  120)

(defn effective-wire-epoch-skew-limit
  "Pure epoch-skew window selector for `handle-wire-payload`.
   - Closed sessions retain tight `:max-epoch-skew` (default 15).
   - Inbound DM offers (`:channel-offer`, `:rendezvous-offer-header`, `:p2p-offer`)
     and early non-closed `:sealed-message` use `:max-offer-epoch-skew` (default 120).
   - All other non-exempt wire types use `:max-epoch-skew` (default 15)."
  [state msg-type target-sid]
  (let [base-skew (max 1 (long (or (:max-epoch-skew state) 15)))
        closed-sess? (and (some? target-sid)
                          (= "closed" (get-in state [:sessions target-sid :state])))]
    (if (and (not closed-sess?)
             (contains? #{:channel-offer :rendezvous-offer-header :p2p-offer :sealed-message} msg-type))
      (max 1 (long (or (:max-offer-epoch-skew state)
                       (max default-max-offer-epoch-skew base-skew))))
      base-skew)))

(defn init-light-state
  "Initializes a pure light node state map from an identity public map and options.
   Private keys are never stored in the returned state map."
  [identity-pub-map opts]
  (let [st {:pubkey (or (:pubkey-hex identity-pub-map) (:pubkey identity-pub-map))
            :keystore-security-tier (or (:keystore-security-tier identity-pub-map)
                                        (:keystore-security-tier opts)
                                        :legacy-file-0600)
            :fingerprint (:fingerprint identity-pub-map)
            :ice-creds (:ice-creds identity-pub-map)
            :autonomous? (boolean (:autonomous? opts false))
            :auto-relay-fallback? (boolean (get opts :auto-relay-fallback? true))
            :epoch (long (:epoch opts 0))
            :epoch-initialized? (contains? opts :epoch)
            :bootstrap (:bootstrap opts)
            :trusted-directory-pubkey (or (:directory-pubkey opts)
                                          (get-in opts [:bootstrap :directory-pubkey])
                                          (:trusted-directory-pubkey opts))
            :trusted-directory-pubkeys (cond
                                         (contains? opts :trusted-directory-pubkeys)
                                         (set (keep hub-common/normalize-pubkey-hex (:trusted-directory-pubkeys opts)))

                                         (or (:directory-pubkey opts) (:trusted-directory-pubkey opts))
                                         (let [p (hub-common/normalize-pubkey-hex (or (:directory-pubkey opts) (:trusted-directory-pubkey opts)))]
                                           (if p #{p} #{}))

                                         :else
                                         (let [bp (hub-common/normalize-pubkey-hex (get-in opts [:bootstrap :directory-pubkey]))]
                                           (cond-> config/default-trusted-directory-pubkeys
                                             bp (conj bp))))
            :trusted-dac-anchors (set (keep hub-common/normalize-pubkey-hex (:trusted-dac-anchors opts)))
            :behavior-cid (or (executor/normalize-cid64 (:behavior-cid opts))
                              (executor/compute-behavior-cid {:runtime-role :light-node
                                                              :version config/version
                                                              :verbs cli/supported-cli-verbs}))
            :home-set []
            :petnames {}
            :dac nil
            :dac-spend nil
            :revoked-dacs #{}
            :directory-cache {}
            :sessions {}
            :pending-offers {}
            :inbox []
            :broadcast-seq 0
            :broadcast-seen #{}
            :broadcast-seen-order []
            :broadcast-inbox []
            :relay-since-seq 0
            :relay-since-broadcast-seq 0
            :relay-cursors {}
            :event-history []
            :delivery-telemetry initial-delivery-telemetry
            :local-accounting {:burned-ech 0}
            :vouchers []
            :account nil
            :intent-seq 0
            :transfer-seq 0
            :last-transfer-hash nil
            :escrows {}
            :rendezvous-policy (merge {:auto-accept? false
                                       :min-burn 0
                                       :price 10
                                       :allowlist #{}
                                       :home-node "default-home"}
                                      (:rendezvous-policy opts))
            :outbound-rendezvous {}
            :pending-rendezvous {}
            :pending-rendezvous-accepts {}
            :voucher-seqs {}
            :wire-version-diagnostics {:unsupported-dropped 0
                                       :last-unsupported-version nil
                                       :unsupported-format-dropped 0
                                       :last-unsupported-format nil
                                       :subnet-mismatch-dropped 0
                                       :last-error nil}
            :subnet-id (let [active-net (or (config/resolve-network-uri (:network-uri opts))
                                            (config/resolve-network-uri (:network opts))
                                            (config/resolve-network-uri (:bootstrap opts))
                                            config/default-network-uri)
                             norm (config/normalize-subnet-id (or (:subnet-id opts) (:subnet-id identity-pub-map))
                                                              active-net)]
                         (if (= norm "global") active-net norm))
            :subscribed-subnets (let [raw (or (:subscribed-subnets opts) (:subscribed_subnets opts)
                                              (:subscribe-subnets opts) (:subscribe_subnets opts)
                                              default-subscribed-subnets)
                                      items (cond
                                              (coll? raw) raw
                                              (string? raw) (str/split raw #",")
                                              :else [])]
                                  (into default-subscribed-subnets (remove str/blank? (map (comp str/trim str) items))))
            :network-uri (or (config/resolve-network-uri (:network-uri opts))
                             (config/resolve-network-uri (:network opts))
                             (config/resolve-network-uri (:bootstrap opts))
                             (when (contains? (set (vals config/network-uris)) (str (:subnet-id opts)))
                               (str (:subnet-id opts)))
                             config/default-network-uri)
            :economy-enabled? (boolean (get opts :economy-enabled? (get-in opts [:bootstrap :economy-enabled?] true)))
            :burn-floor (long (or (:burn-floor opts) (get-in opts [:bootstrap :burn-floor]) 0))
            :max-epoch-skew (max 1 (long (or (:max-epoch-skew opts) 15)))
            :diagnostics (let [legacy-global? (= "global" (when (string? (or (:subnet-id opts) (:subnet-id identity-pub-map)))
                                                            (str/trim (or (:subnet-id opts) (:subnet-id identity-pub-map)))))
                               explicit-sub-raw (or (:subscribed-subnets opts) (:subscribed_subnets opts)
                                                    (:subscribe-subnets opts) (:subscribe_subnets opts))
                               explicit-sub-items (when (some? explicit-sub-raw)
                                                    (cond
                                                      (coll? explicit-sub-raw) explicit-sub-raw
                                                      (string? explicit-sub-raw) (str/split explicit-sub-raw #",")
                                                      :else []))
                               invalid-sub? (and (some? explicit-sub-raw)
                                                 (empty? (remove str/blank? (map (comp str/trim str) explicit-sub-items))))]
                           (cond-> (merge {:subnet-mismatch-dropped 0
                                           :network-replay-rejected 0
                                           :p2p-relayed 0
                                           :broadcast-duplicates-dropped 0
                                           :broadcast-rejected 0
                                           :p2p-signaling-rejected 0
                                           :p2p-dial-failed 0
                                           :p2p-answer-empty-candidates 0
                                           :governance-replication-rejected 0
                                           :pqc-suite-required-rejected 0}
                                          (:diagnostics opts))
                             legacy-global? (update :legacy-global-subnet-rejected (fnil inc 0))
                             invalid-sub? (update :subscribe-subnets-invalid (fnil inc 0))))
            :governance (or (:governance opts) (gov/init-governance-state))
            :crypto-suites (or (:crypto-suites opts) sealed/default-crypto-suites)
            :principal-id (or (:principal-id opts) (:principal-id identity-pub-map))
            :sig-alg (or (:sig-alg opts) (:sig-alg identity-pub-map))
            :require-pqc-identity? (boolean (:require-pqc-identity? opts))
            :require-pqc? (boolean (:require-pqc? opts))
            :kem-keys (or (:kem-keys opts) (:kem-keys identity-pub-map))}
        st' (if (nil? (:kem-keys st)) (dissoc st :kem-keys) st)]
    (assoc st' :read-index (read-index/hydrate-read-index st'))))
