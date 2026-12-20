(ns bitecho.light-node.core
  "Pure Sans-IO protocol state reducer for the Bitecho light node.
   Handles command processing, sealed channel establishment, anti-replay,
   epoch skew tolerance, and Wire/JSONL conversions without side effects.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.delta :as delta]
            [bitecho.core.executor :as executor]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as core-subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.economy.account :as account]
            [bitecho.economy.bundle :as bundle]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.errors.core :as errors]
            [bitecho.fido :as fido]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.cli :as cli]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.schema :as schema]
            [bitecho.status.core :as status-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.vcs.checkout :as vcs-checkout]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [datachannel.mdns :as mdns]
            [datalog.query :as dq]
            #?(:cljs [bitecho.sieve.core :as sieve])
            #?(:clj [bitecho.shell.agent-sim :as agent-sim])
            #?(:clj [bitecho.shell.mesh :as mesh])
            #?(:clj [clojure.data.json :as json])))

(def ^:private bytes? fressian/bytes?)

(def ^:private empty-bytes
  #?(:clj (byte-array 0)
     :cljs (js/Uint8Array. 0)))

(defn- math-abs [n]
  #?(:clj (Math/abs (long n))
     :cljs (js/Math.abs n)))

(defn- math-ceil [n]
  #?(:clj (long (Math/ceil (double n)))
     :cljs (long (js/Math.ceil (double n)))))

(defn- now-utc-ms []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn- parse-json-str
  ([s] (parse-json-str s false))
  ([s keywordize?]
   (try
     #?(:clj (json/read-str s :key-fn (if keywordize? keyword identity))
        :cljs (let [obj (js/JSON.parse s)]
                (js->clj obj :keywordize-keys keywordize?)))
     (catch #?(:clj Exception :cljs :default) _ nil))))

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

(defn invalidate-stale-p2p-sessions
  "Pure helper (`F-BCAST-1` / `BIP-013`): clears transient runtime P2P liveness flags
   (`:connected?`, `:channel-open?`, `:direct-route?`) from all sessions' `:p2p` and `:p2p-meta`
   maps on daemon restart so stale pre-restart P2P metadata can never divert routing."
  [state]
  (if-not (map? state)
    state
    (let [clean-sessions
          (into {}
                (for [[sid s] (:sessions state)]
                  (let [p2p-seqs (select-keys (:p2p s) [:local-signal-seq :remote-offer-seq :remote-answer-seq])
                        p2p-meta (when (map? (:p2p-meta s))
                                   (dissoc (:p2p-meta s) :connected? :channel-open? :direct-route?))
                        s1 (cond-> (dissoc s :p2p)
                             (seq p2p-seqs) (assoc :p2p p2p-seqs)
                             (some? p2p-meta) (assoc :p2p-meta p2p-meta))]
                    [sid s1])))]
      (assoc state :sessions clean-sessions))))

(def inline-blob-state-keys
  "BIP-025 §2.2 (Axiom A2): Keys that MUST NEVER be persisted inside Core State (`state.fressian`).
   Raw blob bytes live in `<state-dir>/cache/blobs/<2>/<cid>` and cache metadata in `<state-dir>/cache/index.fressian`."
  [:blobs :artifact-blobs :storage-blobs :capability-blobs :blob-index])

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

(defn- sync-read-index-pointer
  [state prev-state subnet path kind ptr]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/upsert-pointer prev-ri subnet path kind ptr)
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(defn- sync-read-index-tombstone
  [state prev-state subnet path kind ptr]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/tombstone-pointer prev-ri subnet path kind ptr)
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(defn- sync-read-index-capability
  [state prev-state subnet path ptr blob]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/upsert-capability prev-ri subnet path ptr blob)
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

(defn- sync-read-index-subnets
  [state prev-state]
  (let [prev-ri (:read-index prev-state)]
    (if (read-index/source-refs-fresh? prev-ri prev-state)
      (assoc state :read-index (read-index/with-source-refs
                                 (read-index/sync-subscribed-subnets prev-ri (:subscribed-subnets state))
                                 state))
      (assoc state :read-index (read-index/hydrate-read-index state)))))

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

(defn migrate-light-state
  "Idempotently migrates a light-node state map so that all legacy domain pointer/blob maps
   (`:artifact-pointers`, `:storage-pointers`, `:capabilities`, `[:governance :pointers]`,
    `:artifact-blobs`, `:storage-blobs`, `:capability-blobs`, `[:governance :blobs]`)
   are projected into the unified `:pointers` and `:blobs` maps (`BIP-005` / `F-U4`, `F-U5`)."
  [state]
  (if-not (map? state)
    state
    (let [cap-ptrs (into {}
                         (keep (fn [[k v]]
                                 (let [ptr (if (and (map? v) (:pointer v)) (:pointer v) v)]
                                   (when (and (map? ptr) (:pointer/path ptr))
                                     [k ptr]))))
                         (:capabilities state))
          merged-ptrs (merge (or (get-in state [:governance :pointers]) {})
                             cap-ptrs
                             (or (:storage-pointers state) {})
                             (or (:artifact-tombstones state) {})
                             (or (:artifact-pointers state) {})
                             (or (:pointers state) {}))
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

(declare handle-wire-payload enqueue-actionable-events build-session-ack-envelope)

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

(defn- wrap-agent-event
  ([event pubkey privkey]
   (wrap-agent-event event pubkey privkey nil))
  ([event pubkey privkey dac]
   (let [sub-id (str (or (:subnet-id event) "global"))]
     (if (or (nil? privkey) (= :defer-crypto privkey))
       (let [clean (dissoc event :sender :sender-pubkey-bytes :rng)
             effective-dac (or dac (:dac event))
             base (cond-> {:protocol-version current-wire-version
                           :wire-format current-wire-format
                           :subnet-id sub-id
                           :agent-pubkey pubkey
                           :event clean}
                    effective-dac (assoc :dac effective-dac))]
         (assoc base :crypto-effect {:effect :sign-and-emit
                                     :sender pubkey
                                     :signing-payload [(or pubkey "") (crypto/canonicalize-agent-event clean)]
                                     :signature-field :signature
                                     :envelope base}))
       #?(:clj (mesh/wrap-agent-event event pubkey privkey dac)
          :cljs (let [clean (dissoc event :sender :sender-pubkey-bytes :rng)
                      sb (crypto/canonical-signing-bytes [(or pubkey "") (crypto/canonicalize-agent-event clean)])
                      sig (crypto/sign privkey sb)
                      sig-hex (if (string? sig) sig (basalt/bytes->hex sig))
                      effective-dac (or dac (:dac event))]
                  (cond-> {:protocol-version current-wire-version
                           :wire-format current-wire-format
                           :subnet-id sub-id
                           :agent-pubkey pubkey
                           :event clean
                           :signature sig-hex}
                    effective-dac (assoc :dac effective-dac))))))))

(defn build-gossip-envelope
  "Builds and signs a `:receive-gossip` agent envelope across JVM and ClojureScript."
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount]
   (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount "global"))
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id]
   #?(:clj (agent-sim/build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id)
      :cljs (let [pub-bytes (if (fressian/bytes? sender-pub-hex) sender-pub-hex (basalt/hex->bytes sender-pub-hex))
                  pub-hex (if (string? sender-pub-hex) sender-pub-hex (basalt/bytes->hex sender-pub-hex))
                  sieve-msg (sieve/wrap-message payload-bytes sender-priv-bytes pub-bytes burn-amount)
                  message-id (basalt/bytes->hex (crypto/sha256 payload-bytes))
                  agent-event {:type :receive-gossip
                               :subnet-id (str (or subnet-id "global"))
                               :message (assoc sieve-msg :message-id message-id)}]
              (wrap-agent-event agent-event pub-hex sender-priv-bytes)))))

(defn build-principal-rotate-envelope
  "Builds and signs a `:principal-rotate` agent envelope carrying a §2.4 dual-PoP rotation record."
  [sender-pub-hex sender-priv-bytes subnet-id record]
  (wrap-agent-event {:type :principal-rotate
                     :subnet-id (str (or subnet-id "devnet.bitecho.org"))
                     :record record}
                    sender-pub-hex
                    sender-priv-bytes))

(defn build-home-set-envelope
  "Builds a signed `:register-home-set` agent envelope across JVM and ClojureScript."
  ([agent-pub-hex agent-priv-bytes candidates price epoch]
   (build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch nil nil))
  ([agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd]
   #?(:clj (agent-sim/build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd)
      :cljs (let [candidate-maps (mapv (fn [c] (if (map? c) (assoc c :price (or (:price c) price)) {:node-id c :price price})) candidates)
                  event (cond-> {:type :register-home-set
                                 :callee agent-pub-hex
                                 :candidates candidate-maps
                                 :price price
                                 :price-max price
                                 :epoch epoch}
                          (and ice-ufrag ice-pwd) (assoc :ice-ufrag ice-ufrag :ice-pwd ice-pwd))]
              (wrap-agent-event event agent-pub-hex agent-priv-bytes)))))

(defn- build-transfer-gossip-envelope
  ([sender-pub-hex sender-priv-bytes transfer-opts burn-amount]
   (build-transfer-gossip-envelope sender-pub-hex sender-priv-bytes transfer-opts burn-amount nil))
  ([sender-pub-hex sender-priv-bytes transfer-opts burn-amount pqc-opts]
   (if (and (map? pqc-opts) (:principal-id pqc-opts))
     (let [signed-transfer (if-let [dsa (:dsa-provider pqc-opts)]
                             (account/create-pqc-transfer
                              (:principal-id pqc-opts)
                              (:mldsa65-pk-hex pqc-opts)
                              (:mldsa65-privkey-bytes pqc-opts)
                              transfer-opts
                              dsa)
                             (account/create-pqc-transfer
                              (:principal-id pqc-opts)
                              (:mldsa65-pk-hex pqc-opts)
                              (:mldsa65-privkey-bytes pqc-opts)
                              transfer-opts))
           transfer-map (reduce-kv assoc {} signed-transfer)
           payload-bytes (fressian/encode-canonical {:transfer transfer-map})
           envelope (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount)
           thash (account/transfer-hash signed-transfer)]
       {:envelope envelope
        :transfer signed-transfer
        :transfer-hash thash})
     #?(:clj (agent-sim/build-transfer-gossip-envelope sender-pub-hex sender-priv-bytes transfer-opts burn-amount)
        :cljs (let [unsigned (assoc transfer-opts :sender sender-pub-hex)
                    signed-transfer (account/create-transfer sender-priv-bytes unsigned)
                    transfer-map (reduce-kv assoc {} signed-transfer)
                    payload-bytes (fressian/encode-canonical {:transfer transfer-map})
                    envelope (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount)
                    thash (account/transfer-hash signed-transfer)]
                {:envelope envelope
                 :transfer signed-transfer
                 :transfer-hash thash})))))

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

(declare normalize-pubkey-hex valid-pubkey-hex?)

(defn safe-map-get
  "Safe lookup that never throws CLJS CompareError when probing keyword keys
   on a string-keyed sorted-map (e.g. :petnames)."
  ([m k] (safe-map-get m k nil))
  ([m k not-found]
   (if (map? m)
     (try
       (get m k not-found)
       (catch #?(:clj Exception :cljs :default) _
         not-found))
     not-found)))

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
                                         (set (keep normalize-pubkey-hex (:trusted-directory-pubkeys opts)))

                                         (or (:directory-pubkey opts) (:trusted-directory-pubkey opts))
                                         (let [p (normalize-pubkey-hex (or (:directory-pubkey opts) (:trusted-directory-pubkey opts)))]
                                           (if p #{p} #{}))

                                         :else
                                         (let [bp (normalize-pubkey-hex (get-in opts [:bootstrap :directory-pubkey]))]
                                           (cond-> config/default-trusted-directory-pubkeys
                                             bp (conj bp))))
            :trusted-dac-anchors (set (keep normalize-pubkey-hex (:trusted-dac-anchors opts)))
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
            :subnet-id (:subnet-id (config/resolve-legacy-global-subnet
                                    (or (:subnet-id opts) (:subnet-id identity-pub-map))
                                    (or (config/resolve-network-uri (:network-uri opts))
                                        (config/resolve-network-uri (:network opts))
                                        (config/resolve-network-uri (:bootstrap opts))
                                        config/default-network-uri)))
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
                             legacy-global? (update :legacy-global-subnet-compat (fnil inc 0))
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

(defn effective-subscribed-subnets
  "Returns the set of subnets a light node accepts broadcasts for."
  [state]
  (let [expected-subnet (str (or (:subnet-id state) "global"))
        active-net-uri (or (:network-uri state)
                           (config/resolve-network-uri (:bootstrap state))
                           "devnet.bitecho.org")
        explicit (into #{} (map str (or (:subscribed-subnets state) #{})))]
    (cond-> explicit
      expected-subnet (conj expected-subnet)
      (config/equivalent-subnet-id? "global" expected-subnet active-net-uri) (conj "global"))))

(def ^:private canonical-network-uri-set
  (set (vals config/network-uris)))

(defn- canonical-network-uri-for-subnet
  "Resolves canonical network URI strictly against `(vals config/network-uris)` (BIP-021 §2.1).
   Returns nil if `subnet-id` does not explicitly name a canonical network URI."
  [subnet-id]
  (when (and (string? subnet-id) (not (str/blank? subnet-id)))
    (let [s (str/trim subnet-id)]
      (cond
        (contains? canonical-network-uri-set s) s
        :else (some (fn [net-uri]
                      (when (str/starts-with? s (str net-uri "/"))
                        net-uri))
                    canonical-network-uri-set)))))

(declare enqueue-actionable-events)

(defn reconcile-startup-subnet-id
  "Pure Sans-IO startup `subnet_id` reconciler (BIP-021 §2.1).
   - Preserves persisted `:subnet-id` with 0 spurious diagnostics when `explicit-subnet-id` is nil/blank or equal.
   - Refuses silent cross-network-URI switches (`devnet` <-> `testnet` <-> `mainnet`) with counted
     `[:diagnostics :cross-network-subnet-switch-blocked]` unless `:reset-network-state?` is true.
   - Within the same canonical network (or with `:reset-network-state? true`), updates `:subnet-id`,
     merges `explicit-subscribe-subnets` and the new `:subnet-id` into `:subscribed-subnets`,
     increments `[:diagnostics :subnet-id-reconciled]`, and emits a `subnet-id-reconciled` event."
  ([state explicit-subnet-id]
   (reconcile-startup-subnet-id state explicit-subnet-id nil nil))
  ([state explicit-subnet-id explicit-subscribe-subnets]
   (reconcile-startup-subnet-id state explicit-subnet-id explicit-subscribe-subnets nil))
  ([state explicit-subnet-id explicit-subscribe-subnets opts]
   (let [active-net (or (config/resolve-network-uri (:network-uri state))
                        (config/resolve-network-uri (:bootstrap state))
                        config/default-network-uri)
         compat-res (config/resolve-legacy-global-subnet (:subnet-id state) active-net)
         compat-applied? (boolean (:compat-applied? compat-res))
         compat-diag (:diagnose compat-res)
         persisted-sub (:subnet-id compat-res)
         raw-explicit (when (and (some? explicit-subnet-id)
                                 (not (str/blank? (str explicit-subnet-id))))
                        (str/trim (str explicit-subnet-id)))
         explicit-compat (when raw-explicit
                           (config/resolve-legacy-global-subnet raw-explicit active-net))
         explicit-compat-applied? (boolean (:compat-applied? explicit-compat))
         explicit-compat-diag (:diagnose explicit-compat)
         trimmed-explicit (when raw-explicit (:subnet-id explicit-compat))
         any-compat? (or compat-applied? explicit-compat-applied?)
         base-state (cond-> (assoc state :subnet-id persisted-sub)
                      any-compat? (update-in [:diagnostics :legacy-global-subnet-compat] (fnil inc 0)))
         extra-subs (->> (cond
                           (coll? explicit-subscribe-subnets) explicit-subscribe-subnets
                           (string? explicit-subscribe-subnets) (str/split explicit-subscribe-subnets #",")
                           :else [])
                         (map (comp str/trim str))
                         (remove str/blank?)
                         set)
         invalid-sub-flag? (and (some? explicit-subscribe-subnets) (empty? extra-subs))
         sub-diag (when invalid-sub-flag?
                    {:effect :diagnose
                     :type :diagnose
                     :reason :subscribe-subnets-invalid
                     :raw (str explicit-subscribe-subnets)})
         sub-ev (when invalid-sub-flag?
                  {"event" "subscribe-subnets-invalid"
                   "raw" (str explicit-subscribe-subnets)})
         merged-subs (into (into #{} (map str (or (:subscribed-subnets base-state) #{}))) extra-subs)]
     (if (or (nil? trimmed-explicit) (= trimmed-explicit persisted-sub))
       {:ok? true
        :reconciled? any-compat?
        :blocked? false
        :state (cond-> (assoc base-state
                              :subscribed-subnets (cond-> merged-subs
                                                    any-compat? (conj persisted-sub))
                              :subnet-id-overridden? (boolean (:subnet-id-overridden? base-state false)))
                 invalid-sub-flag? (update-in [:diagnostics :subscribe-subnets-invalid] (fnil inc 0)))
        :effects (vec (remove nil? [compat-diag explicit-compat-diag sub-diag]))
        :stdout-events (if sub-ev [sub-ev] [])}
       (let [old-net (or (canonical-network-uri-for-subnet (:network-uri state))
                         (canonical-network-uri-for-subnet persisted-sub)
                         "devnet.bitecho.org")
             new-net (or (canonical-network-uri-for-subnet trimmed-explicit)
                         old-net)
             cross-net? (not= old-net new-net)
             reset? (boolean (:reset-network-state? opts))]
         (if (and cross-net? (not reset?))
           (let [diag {:effect :diagnose
                       :type :diagnose
                       :reason :cross-network-subnet-switch-blocked
                       :from old-net
                       :to new-net
                       :from-subnet persisted-sub
                       :to-subnet trimmed-explicit}
                 st' (update-in state [:diagnostics :cross-network-subnet-switch-blocked] (fnil inc 0))]
             {:ok? false
              :reconciled? false
              :blocked? true
              :error :cross-network-subnet-switch-blocked
              :state st'
              :effects [diag]
              :stdout-events []})
           (let [evt (cond-> {"event" "subnet-id-reconciled"
                              "from" persisted-sub
                              "to" trimmed-explicit}
                       reset? (assoc "reset_network_state" true))
                 diag {:effect :diagnose
                       :type :diagnose
                       :reason :subnet-id-reconciled
                       :from persisted-sub
                       :to trimmed-explicit}
                 st0 (-> base-state
                         (assoc :subnet-id trimmed-explicit
                                :subnet-id-overridden? true
                                :subscribed-subnets (conj merged-subs trimmed-explicit))
                         (cond-> cross-net?
                           (assoc :network-uri new-net))
                         (cond-> (and cross-net? reset?)
                           (assoc :account nil
                                  :chain-state-snapshots {}
                                  :sessions {}
                                  :pending-offers {}
                                  :relay-since-broadcast-seq 0
                                  :relay-cursors {}))
                         (update-in [:diagnostics :subnet-id-reconciled] (fnil inc 0)))
                 st1 (enqueue-actionable-events st0 [evt])]
             {:ok? true
              :reconciled? true
              :blocked? false
              :state st1
              :effects (vec (remove nil? [compat-diag explicit-compat-diag sub-diag diag]))
              :stdout-events (vec (remove nil? [sub-ev evt]))})))))))

(defn effective-signaling-burn-floor
  "Computes the effective signaling burn floor for P2P signaling envelopes.
   Delegates directly to `burn/effective-signaling-burn-floor`."
  [state]
  (burn/effective-signaling-burn-floor state))

(defn effective-broadcast-burn-floor
  "Returns the effective minimum burn floor (in ECH) for broadcasting to `subnet-id`.
   Returns 0 when economy is disabled, `has-valid-dac?` is true, or `subnet-id` is a
   designated zero-burn subnet; otherwise returns `(effective-signaling-burn-floor state)`."
  [state subnet-id has-valid-dac?]
  (let [base-floor (long (or (effective-signaling-burn-floor state) 0))]
    (if (or (<= base-floor 0)
            has-valid-dac?
            (config/zero-burn-subnet? subnet-id (:zero-burn-subnets state)))
      0
      base-floor)))

;; -----------------------------------------------------------------------------
;; Petnames Address Book & Counterparty Resolution (Pure Helpers)
;; -----------------------------------------------------------------------------

(def ^:private pubkey-88-pattern #"(?i)^302a300506032b6570032100[0-9a-f]{64}$")
(def ^:private pubkey-64-pattern #"(?i)^[0-9a-f]{64}$")
(def ^:private petname-pattern #"^[a-zA-Z0-9._-]{1,64}$")

(defn valid-pubkey-hex?
  "Returns true iff s is a string whose trimmed form is a checksum-verified v1 `echp1...` Principal ID,
   an 88-char DER SPKI hex string, or a 64-char raw Ed25519 hex string."
  [s]
  (boolean
   (when (and (string? s) (not (str/blank? s)))
     (let [t (str/trim s)
           tl (str/lower-case t)]
       (cond
         (str/starts-with? tl "echp1")
         (true? (:ok? (bech32m/bech32m->principal tl)))

         (re-matches pubkey-88-pattern t)
         (try
           (let [b (basalt/hex->bytes t)]
             (and (some? b) (= 44 (fressian/count-bytes b))))
           (catch #?(:clj Exception :cljs :default) _ false))

         (re-matches pubkey-64-pattern t)
         (try
           (let [b (basalt/hex->bytes t)]
             (and (some? b) (= 32 (fressian/count-bytes b))))
           (catch #?(:clj Exception :cljs :default) _ false))

         :else false)))))

(defn normalize-pubkey-hex
  "Returns canonical lowercase v1 `echp1...` Principal ID or lower-case 88-char DER SPKI pubkey hex string
   when valid-pubkey-hex?, normalizing 64-char raw hex keys by prepending \"302a300506032b6570032100\", else nil."
  [s]
  (when (valid-pubkey-hex? s)
    (let [t (str/lower-case (str/trim s))]
      (cond
        (str/starts-with? t "echp1") t
        (= (count t) 64) (str "302a300506032b6570032100" t)
        :else t))))

(defn valid-petname?
  "Returns true iff s is a string whose trimmed form (allowing an optional leading @)
   is non-blank, is NOT a valid-pubkey-hex?, is NOT a Bech32m ech1... address,
   and matches ^[a-zA-Z0-9._-]{1,64}$."
  [s]
  (boolean
   (when (and (string? s) (not (str/blank? s)))
     (let [t (str/trim s)
           stripped (if (str/starts-with? t "@") (subs t 1) t)]
       (and (not (str/blank? stripped))
            (not (valid-pubkey-hex? t))
            (not (valid-pubkey-hex? stripped))
            (not (and (str/starts-with? (str/lower-case t) "ech1")
                      (some? (bech32m/bech32m->pubkey t))))
            (boolean (re-matches petname-pattern stripped)))))))

(defn normalize-petname
  "Trims s, strips a single leading @ if present, and returns lower-case string
   when valid-petname?, else nil."
  [s]
  (when (valid-petname? s)
    (let [t (str/trim s)
          stripped (if (str/starts-with? t "@") (subs t 1) t)]
      (str/lower-case stripped))))

(defn pubkey->petname
  "Reverse lookup returning the canonical petname bound to `(normalize-pubkey-hex pubkey)`,
   or nil. Uses O(log N) BIP-034 AVET `:read-index` when fresh, falling back cleanly to
   native `(:petnames state)` scan when unhydrated."
  [state pubkey]
  (when-let [norm-pub (normalize-pubkey-hex pubkey)]
    (let [ri (:read-index state)]
      (if (and (map? ri) (read-index/source-refs-fresh? ri state))
        (read-index/query-petname-by-pubkey ri norm-pub)
        (some (fn [[p k]] (when (= (normalize-pubkey-hex k) norm-pub) p)) (:petnames state))))))

(defn petname->pubkey
  "Forward lookup in (:petnames state) returning the pubkey
   bound to (normalize-petname petname), or nil."
  [state petname]
  (when-let [norm-pname (normalize-petname petname)]
    (get-in state [:petnames norm-pname])))

(defn resolve-counterparty
  "Resolves a counterparty identifier (petname, Bech32m address, or 64/88-hex pubkey).
   Returns:
     {:ok? false :error \"missing-counterparty\"} when target is blank/nil
     {:ok? true :pubkey bound-pubkey :petname canonical-petname} when target matches a petname
     {:ok? true :pubkey spki-hex :petname (pubkey->petname state spki-hex)} when target is Bech32m ech1...
     {:ok? true :pubkey (normalize-pubkey-hex target) :petname (pubkey->petname state target)} when valid pubkey hex
     {:ok? false :error \"unknown-petname\"} otherwise."
  [state target]
  (if (or (nil? target) (and (string? target) (str/blank? target)))
    {:ok? false :error "missing-counterparty"}
    (let [norm-pname (normalize-petname target)]
      (cond
        (and norm-pname (contains? (:petnames state) norm-pname))
        (let [pk (get-in state [:petnames norm-pname])]
          {:ok? true :pubkey (normalize-pubkey-hex pk) :petname norm-pname})

        (and (string? target)
             (str/starts-with? (str/lower-case (str/trim target)) "ech1")
             (bech32m/bech32m->pubkey (str/trim target)))
        (let [pk (bech32m/bech32m->pubkey (str/trim target))
              norm-pub (normalize-pubkey-hex (or (:spki-hex pk) (:hex pk)))]
          {:ok? true :pubkey norm-pub :petname (pubkey->petname state norm-pub)})

        (valid-pubkey-hex? target)
        (let [norm-pub (normalize-pubkey-hex target)]
          {:ok? true :pubkey norm-pub :petname (pubkey->petname state norm-pub)})

        :else
        {:ok? false :error "unknown-petname"}))))

;; -----------------------------------------------------------------------------
;; Directory Attestation & Proof-of-Possession (PoP) (Axiom Amendment 2)
;; -----------------------------------------------------------------------------

(defn valid-directory-path?
  "Validates either a flat nickname (e.g. `alice`) or a BIP-024 hierarchical directory path
   (e.g. `root/protocol/dev/nexus`) where every slash-separated segment satisfies `valid-petname?`,
   rejecting leading/trailing slashes, empty segments, and `.` / `..` traversal segments."
  [s]
  (boolean
   (and (string? s)
        (not (str/blank? s))
        (let [t (str/trim s)]
          (and (not (str/starts-with? t "/"))
               (not (str/ends-with? t "/"))
               (not (str/includes? t "//"))
               (let [segs (str/split t #"/" -1)]
                 (and (seq segs)
                      (every? (fn [seg]
                                (and (not (str/blank? seg))
                                     (not (contains? #{"." ".."} seg))
                                     (valid-petname? seg)))
                              segs))))))))

(defn normalize-directory-path
  "Normalizes a flat nickname or BIP-024 hierarchical directory path segment-by-segment."
  [s]
  (when (string? s)
    (let [trimmed (str/replace (str/trim s) #"^/+|/+$" "")]
      (str/join "/" (map normalize-petname (str/split trimmed #"/"))))))

(defn create-directory-pop
  "Creates an agent Proof-of-Possession (PoP) map signed by agent-privkey-bytes.
   Optionally signs with prev-privkey-bytes to prove key rotation continuity.
   Optionally binds advertised :crypto-suites and BIP B §3 static hybrid :kem-keys."
  [agent-privkey-bytes {:keys [domain nickname pubkey home-set epoch prev-pubkey prev-privkey-bytes crypto-suites kem-keys]}]
  (let [kem-res (when (some? kem-keys) (sb/normalize-kem-keys-input kem-keys))]
    (when (and (valid-directory-path? nickname)
               (valid-pubkey-hex? pubkey)
               (or (nil? epoch) (integer? epoch))
               (or (nil? kem-keys) (:ok? kem-res))
               (or (nil? prev-pubkey)
                   (and (valid-pubkey-hex? prev-pubkey)
                        (not= (normalize-pubkey-hex prev-pubkey) (normalize-pubkey-hex pubkey))
                        (some? prev-privkey-bytes))))
      (let [norm-nick (normalize-directory-path nickname)
            norm-pub (normalize-pubkey-hex pubkey)
            norm-domain (if (or (nil? domain) (str/blank? domain)) "bitecho.org" (str/lower-case (str/trim domain)))
            sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                   (let [n (rendezvous/normalize-home-node hn)]
                                                     (when (and (string? n) (not (str/blank? n))) n)))
                                                 home-set))))
            ep (long (or epoch 0))
            norm-prev (when prev-pubkey (normalize-pubkey-hex prev-pubkey))
            suites-str (when (seq crypto-suites)
                         (str/join "," (map #(if (keyword? %) (name %) (str %)) crypto-suites)))
            norm-kem (:kem-keys kem-res)
            kem-str (when norm-kem (sb/canonical-kem-keys-str norm-kem))
            base-canonical (str "bitecho-directory-pop-v1|" norm-domain "|" norm-nick "|" norm-pub "|"
                                (str/join "," sorted-hs) "|" ep "|" (or norm-prev ""))
            with-suites (if (seq suites-str)
                          (str base-canonical "|" suites-str)
                          base-canonical)
            canonical-str (if kem-str
                            (str with-suites "|kem=" kem-str)
                            with-suites)
            sig-bytes (crypto/sign agent-privkey-bytes (fressian/utf8->bytes canonical-str))
            sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
            rot-sig-bytes (when norm-prev
                            (crypto/sign prev-privkey-bytes (fressian/utf8->bytes canonical-str)))
            rot-sig-hex (when rot-sig-bytes
                          (if (string? rot-sig-bytes) rot-sig-bytes (basalt/bytes->hex rot-sig-bytes)))]
        (cond-> {:domain norm-domain
                 :nickname norm-nick
                 :pubkey norm-pub
                 :home-set sorted-hs
                 :epoch ep
                 :pop-signature sig-hex}
          (seq crypto-suites) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) crypto-suites)))
          norm-kem (assoc :kem-keys norm-kem)
          norm-prev (assoc :prev-pubkey norm-prev
                           :rotation-signature rot-sig-hex))))))

(defn- normalize-wire-map
  "Normalizes map keys to hyphenated keywords. Handles string or keyword keys.
   Returns nil if m is not a map."
  [m]
  (when (map? m)
    (into {}
          (for [[k v] m]
            (let [k-norm (cond
                           (keyword? k)
                           (if-let [ns (namespace k)]
                             (keyword ns (str/replace (name k) #"_" "-"))
                             (keyword (str/replace (name k) #"_" "-")))
                           (string? k)
                           (let [cleaned (str/replace (str/replace k #"^:+" "") #"_" "-")]
                             (if (str/includes? cleaned "/")
                               (let [[ns n] (str/split cleaned #"/" 2)]
                                 (keyword ns n))
                               (keyword cleaned)))
                           :else (keyword (str/replace (str k) #"_" "-")))]
              [k-norm v])))))

(defn verify-directory-pop
  "Verifies an agent Proof-of-Possession (PoP) map.
   Returns true iff the agent signature verifies under pubkey and (if key rotation)
   the rotation signature verifies under prev-pubkey.
   Strictly fails closed returning false on any malformed, mistyped, or invalid input."
  [pop-map]
  (try
    (let [pop-m (normalize-wire-map pop-map)]
      (boolean
       (when (and (map? pop-m)
                  (string? (:nickname pop-m))
                  (valid-directory-path? (:nickname pop-m))
                  (string? (:pubkey pop-m))
                  (valid-pubkey-hex? (:pubkey pop-m))
                  (string? (:domain pop-m))
                  (not (str/blank? (:domain pop-m)))
                  (string? (:pop-signature pop-m))
                  (not (str/blank? (:pop-signature pop-m)))
                  (or (nil? (:epoch pop-m)) (integer? (:epoch pop-m)))
                  (or (nil? (:home-set pop-m))
                      (and (coll? (:home-set pop-m))
                           (every? (fn [x] (or (string? x) (keyword? x) (symbol? x))) (:home-set pop-m)))))
         (let [norm-domain (str/lower-case (str/trim (:domain pop-m)))
               norm-nick (normalize-directory-path (:nickname pop-m))
               norm-pub (normalize-pubkey-hex (:pubkey pop-m))
               hs (or (:home-set pop-m) [])
               sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                      (let [n (rendezvous/normalize-home-node hn)]
                                                        (when (and (string? n) (not (str/blank? n))) n)))
                                                    hs))))
               ep (long (or (:epoch pop-m) 0))
               prev-pk (:prev-pubkey pop-m)
               rot-sig (:rotation-signature pop-m)
               has-rot? (or (some? prev-pk) (some? rot-sig))
               norm-prev (when (and (string? prev-pk) (valid-pubkey-hex? prev-pk))
                           (normalize-pubkey-hex prev-pk))
               suites (or (:crypto-suites pop-m) (get pop-m "crypto_suites") (get pop-m "crypto-suites"))
               suites-str (when (seq suites)
                            (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
               raw-kem (:kem-keys pop-m)
               kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))
               kem-ok? (or (nil? raw-kem) (:ok? kem-res))
               kem-str (when (and kem-ok? (some? raw-kem))
                         (sb/canonical-kem-keys-str (:kem-keys kem-res)))
               base-canonical (str "bitecho-directory-pop-v1|" norm-domain "|" norm-nick "|" norm-pub "|"
                                   (str/join "," sorted-hs) "|" ep "|" (or norm-prev ""))
               with-suites (if (seq suites-str)
                             (str base-canonical "|" suites-str)
                             base-canonical)
               canonical-str (if kem-str
                               (str with-suites "|kem=" kem-str)
                               with-suites)
               pub-bytes (try (basalt/hex->bytes norm-pub) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-bytes (try (basalt/hex->bytes (:pop-signature pop-m)) (catch #?(:clj Exception :cljs :default) _ nil))
               pop-valid? (boolean (and kem-ok?
                                        pub-bytes sig-bytes
                                        (crypto/verify pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes)))]
           (if-not pop-valid?
             false
             (if has-rot?
               (let [rot-keys-valid? (and (string? prev-pk)
                                          (valid-pubkey-hex? prev-pk)
                                          (string? rot-sig)
                                          (not (str/blank? rot-sig))
                                          norm-prev
                                          (not= norm-prev norm-pub))
                     prev-pub-bytes (when rot-keys-valid? (try (basalt/hex->bytes norm-prev) (catch #?(:clj Exception :cljs :default) _ nil)))
                     rot-sig-bytes (when rot-keys-valid? (try (basalt/hex->bytes rot-sig) (catch #?(:clj Exception :cljs :default) _ nil)))]
                 (boolean (and prev-pub-bytes rot-sig-bytes
                               (crypto/verify prev-pub-bytes (fressian/utf8->bytes canonical-str) rot-sig-bytes))))
               true))))))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn- principal-matches-pubkey?
  "Returns true if `principal-id` (v0 hex or v1 `echp1...`) matches Ed25519 `pubkey-hex`."
  [principal-id pubkey-hex]
  (let [norm-pk (normalize-pubkey-hex pubkey-hex)
        pid-str (when (string? principal-id) (str/lower-case (str/trim principal-id)))]
    (boolean
     (and norm-pk pid-str
          (or (= pid-str norm-pk)
              (let [ed-pid (principal/derive-principal-id :ed25519 norm-pk)]
                (and (:ok? ed-pid)
                     (= pid-str (str/lower-case (:principal-id ed-pid))))))))))

(defn validate-directory-register-request
  "Pure Sans-IO BIP A Wave 1a (U1) validator for directory registration/renewal requests.
   Enforces fail-closed:
   1. Optional `:kem-keys` validation (`:invalid-kem-keys` -> 400, monotonic `:kem/seq` -> 400).
   2. Valid cryptographic PoP (`verify-directory-pop`) -> 400 `:invalid-directory-pop`.
   3. Strict PoP <-> URL domain and nickname/path binding (case-normalized) -> 400 `:directory-pop-path-mismatch`.
   4. Reserved Circle/system directory names require allowlisted pubkey -> 403 `:directory-name-reserved`.
   5. Sticky owner lock (persists past descriptor expiry): existing name owned by another pubkey
      is rejected with 403 `:directory-owner-mismatch` unless authorized by either:
      - a valid §2.4 `rotation-record` (`principal/verify-rotation-record`) binding `existing -> pop-pub`, or
      - a PoP-embedded `prev-pubkey` + `rotation-signature` matching `existing-pubkey`.
   Every rejection includes a counted `:diagnose` map (Rule 5)."
  [{:keys [net-uri dir-path pop existing-descriptor rotation-record allowlist reserved-names current-epoch]}]
  (let [pop-m (normalize-wire-map pop)
        raw-kem (when (map? pop-m) (:kem-keys pop-m))
        kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))]
    (cond
      (and (some? raw-kem) (not (:ok? kem-res)))
      {:ok? false
       :status 400
       :error :invalid-kem-keys
       :diagnose {:effect :diagnose
                  :reason :invalid-kem-keys
                  :path dir-path}}

      (not (and (map? pop) (verify-directory-pop pop)))
      {:ok? false
       :status 400
       :error :invalid-directory-pop
       :diagnose {:effect :diagnose
                  :reason :invalid-directory-pop
                  :path dir-path}}

      :else
      (let [pop-domain (str/lower-case (str/trim (str (:domain pop-m))))
            pop-nick (normalize-directory-path (:nickname pop-m))
            pop-pub (normalize-pubkey-hex (:pubkey pop-m))
            req-domain (when (and (string? net-uri) (not (str/blank? net-uri)))
                         (str/lower-case (str/trim net-uri)))
            req-nick (when (and (string? dir-path) (valid-directory-path? dir-path))
                       (normalize-directory-path dir-path))
            eff-reserved (if (some? reserved-names)
                           (into #{} (keep (fn [s]
                                             (when (and (string? s) (not (str/blank? s)))
                                               (str/lower-case (str/trim s)))))
                                 reserved-names)
                           config/default-reserved-directory-names)
            eff-allowlist (into #{} (keep normalize-pubkey-hex)
                                (if (some? allowlist)
                                  allowlist
                                  (vals config/default-circle-member-pubkeys)))
            first-seg (when req-nick (first (str/split req-nick #"/")))
            existing-m (when (map? existing-descriptor) (normalize-wire-map existing-descriptor))
            existing-pub (when existing-m
                           (normalize-pubkey-hex (or (:pubkey existing-m) (:agent-pubkey existing-m))))
            prev-kem-res (when (some? (:kem-keys existing-m))
                           (sb/normalize-kem-keys-input (:kem-keys existing-m)))
            prev-kem (when (:ok? prev-kem-res) (:kem-keys prev-kem-res))
            next-kem (when (:ok? kem-res) (:kem-keys kem-res))
            kem-downgrade? (and prev-kem next-kem
                                (not= prev-kem next-kem)
                                (not (:ok? (sb/validate-kem-keys-transition (:kem/seq prev-kem) next-kem))))
            pop-prev-pub (when-let [p (:prev-pubkey pop-m)] (normalize-pubkey-hex p))
            pop-rot-authorized? (and existing-pub
                                     (= pop-prev-pub existing-pub)
                                     (string? (:rotation-signature pop-m))
                                     (not (str/blank? (:rotation-signature pop-m))))
            rot-rec-authorized? (when (and existing-pub (map? rotation-record))
                                  (let [vr (principal/verify-rotation-record rotation-record)]
                                    (and (:ok? vr)
                                         (principal-matches-pubkey? (:prev-principal-id vr) existing-pub)
                                         (principal-matches-pubkey? (:new-principal-id vr) pop-pub))))]
        (cond
          (or (nil? req-nick)
              (not= pop-nick req-nick)
              (and req-domain (not= pop-domain req-domain)))
          {:ok? false
           :status 400
           :error :directory-pop-path-mismatch
           :diagnose {:effect :diagnose
                      :reason :directory-pop-path-mismatch
                      :expected-path req-nick
                      :pop-path pop-nick
                      :expected-domain req-domain
                      :pop-domain pop-domain}}

          (and (or (contains? eff-reserved req-nick)
                   (contains? eff-reserved first-seg))
               (not (contains? eff-allowlist pop-pub)))
          {:ok? false
           :status 403
           :error :directory-name-reserved
           :diagnose {:effect :diagnose
                      :reason :directory-name-reserved
                      :path req-nick
                      :pubkey pop-pub}}

          (and existing-pub
               (not= existing-pub pop-pub)
               (not pop-rot-authorized?)
               (not rot-rec-authorized?))
          {:ok? false
           :status 403
           :error :directory-owner-mismatch
           :diagnose {:effect :diagnose
                      :reason :directory-owner-mismatch
                      :path req-nick
                      :existing-pubkey existing-pub
                      :requester-pubkey pop-pub}}

          kem-downgrade?
          {:ok? false
           :status 400
           :error :stale-kem-seq
           :diagnose {:effect :diagnose
                      :reason :stale-kem-seq
                      :path req-nick
                      :prev-seq (:kem/seq prev-kem)
                      :new-seq (:kem/seq next-kem)}}

          :else
          (cond-> {:ok? true
                   :status 200
                   :domain pop-domain
                   :nickname pop-nick
                   :pubkey pop-pub
                   :current-epoch current-epoch}
            next-kem (assoc :kem-keys next-kem)))))))

(defn sign-directory-descriptor
  "Signs a directory attestation descriptor under a directory authority key after verifying PoP.
   Agent self-signature proves continuity only; directory signature attests the entry."
  [directory-privkey-bytes directory-pubkey-hex pop-map {:keys [mailbox issued-epoch expires-epoch]}]
  (when (and (string? directory-pubkey-hex)
             (valid-pubkey-hex? directory-pubkey-hex)
             (verify-directory-pop pop-map)
             (integer? issued-epoch)
             (integer? expires-epoch)
             (>= (long expires-epoch) (long issued-epoch)))
    (let [pop-m (normalize-wire-map pop-map)
          raw-kem (:kem-keys pop-m)
          kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))]
      (when (or (nil? raw-kem) (:ok? kem-res))
        (let [domain (str/lower-case (str/trim (or (:domain pop-m) "bitecho.org")))
              norm-nick (normalize-directory-path (:nickname pop-m))
              norm-pub (normalize-pubkey-hex (:pubkey pop-m))
              sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                     (let [n (rendezvous/normalize-home-node hn)]
                                                       (when (and (string? n) (not (str/blank? n))) n)))
                                                   (:home-set pop-m)))))
              norm-prev (when-let [p (:prev-pubkey pop-m)] (normalize-pubkey-hex p))
              pop-sig (:pop-signature pop-m)
              rot-sig (or (:rotation-signature pop-m) "")
              mbox (or mailbox "")
              iss-ep (long issued-epoch)
              exp-ep (long expires-epoch)
              suites (or (:crypto-suites pop-m) (get pop-m "crypto_suites") (get pop-m "crypto-suites"))
              suites-str (when (seq suites)
                           (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
              norm-kem (:kem-keys kem-res)
              kem-str (when norm-kem (sb/canonical-kem-keys-str norm-kem))
              base-canonical (str "bitecho-directory-attestation-v1|" domain "|" norm-nick "|" norm-pub "|"
                                  (str/join "," sorted-hs) "|" mbox "|" iss-ep "|" exp-ep "|"
                                  (or norm-prev "") "|" pop-sig "|" rot-sig)
              with-suites (if (seq suites-str)
                            (str base-canonical "|" suites-str)
                            base-canonical)
              canonical-str (if kem-str
                              (str with-suites "|kem=" kem-str)
                              with-suites)
              dir-sig-bytes (crypto/sign directory-privkey-bytes (fressian/utf8->bytes canonical-str))
              dir-sig-hex (if (string? dir-sig-bytes) dir-sig-bytes (basalt/bytes->hex dir-sig-bytes))]
          (cond-> {:bitecho/type :directory-descriptor
                   :domain domain
                   :nickname norm-nick
                   :uri (str domain "/" norm-nick)
                   :pubkey norm-pub
                   :home-set sorted-hs
                   :epoch (long (or (:epoch pop-m) iss-ep))
                   :issued-epoch iss-ep
                   :expires-epoch exp-ep
                   :pop-signature pop-sig
                   :directory-pubkey (normalize-pubkey-hex directory-pubkey-hex)
                   :directory-signature dir-sig-hex}
            (seq suites) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) suites)))
            norm-kem (assoc :kem-keys norm-kem)
            (seq mbox) (assoc :mailbox mbox)
            norm-prev (assoc :prev-pubkey norm-prev)
            (:rotation-signature pop-m) (assoc :rotation-signature (:rotation-signature pop-m))))))))

(def default-directory-descriptor-ttl-epochs
  "Default validity window (in consensus epochs) for server-countersigned directory descriptors (~24h at 10s/epoch)."
  8640)

(defn directory-descriptor->wire-map
  "Converts a canonical keywordized directory descriptor map into a canonical
   snake_case string-keyed wire map suitable for JSON/Fressian HTTP responses."
  [desc]
  (when (map? desc)
    (let [wire-kem (when-let [k (:kem-keys desc)] (sb/kem-keys->wire-map k))]
      (cond-> {"domain" (:domain desc)
               "nickname" (:nickname desc)
               "uri" (:uri desc)
               "pubkey" (:pubkey desc)
               "home_set" (vec (or (:home-set desc) []))
               "epoch" (long (or (:epoch desc) (:issued-epoch desc) 0))
               "issued_epoch" (long (:issued-epoch desc))
               "expires_epoch" (long (:expires-epoch desc))
               "pop_signature" (:pop-signature desc)
               "directory_pubkey" (:directory-pubkey desc)
               "directory_signature" (:directory-signature desc)}
        (seq (:crypto-suites desc)) (assoc "crypto_suites" (vec (:crypto-suites desc)))
        wire-kem (assoc "kem_keys" wire-kem)
        (seq (:mailbox desc)) (assoc "mailbox" (:mailbox desc))
        (:prev-pubkey desc) (assoc "prev_pubkey" (:prev-pubkey desc))
        (:rotation-signature desc) (assoc "rotation_signature" (:rotation-signature desc))))))

(defn countersign-directory-pop
  "Countersigns a verified agent PoP map into a canonical directory descriptor
   (plus snake_case wire map) using the server's directory authority keypair.
   Returns `{:ok? true :descriptor <kw-map> :wire-map <snake-str-map>}` or
   `{:ok? false :error <reason>}`."
  ([auth-priv auth-pub pop-map current-epoch]
   (countersign-directory-pop auth-priv auth-pub pop-map current-epoch default-directory-descriptor-ttl-epochs))
  ([auth-priv auth-pub pop-map current-epoch ttl-epochs]
   (let [pop-ep (long (or (get pop-map "epoch") (:epoch pop-map) 0))
         cur-ep (long (or current-epoch 0))
         issued-ep (cond
                     (> cur-ep 1) cur-ep
                     (pos? pop-ep) pop-ep
                     :else (max 1 cur-ep))
         ttl (max 1 (long (or ttl-epochs default-directory-descriptor-ttl-epochs)))
         expires-ep (+ issued-ep ttl)
         mailbox (or (get pop-map "mailbox") (:mailbox pop-map))
         desc (sign-directory-descriptor auth-priv auth-pub pop-map
                                         {:mailbox mailbox
                                          :issued-epoch issued-ep
                                          :expires-epoch expires-ep})]
     (if desc
       {:ok? true
        :descriptor desc
        :wire-map (directory-descriptor->wire-map desc)}
       {:ok? false
        :error :invalid-directory-pop}))))

(defn verify-directory-descriptor
  "Verifies a directory descriptor against a trusted directory authority public key
   (single HEX string) or a non-empty collection/set of trusted directory authority
   public keys (per-node `:trusted-directory-pubkeys` config) and current epoch.
   Strictly fails closed returning {:ok? false :valid? false :error <reason>} on any validation failure."
  [descriptor trusted-directory-pubkey current-epoch]
  (try
    (let [desc (normalize-wire-map descriptor)
          raw-kem (when (map? desc) (:kem-keys desc))
          kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))
          trusted-set (cond
                        (string? trusted-directory-pubkey)
                        (when (valid-pubkey-hex? trusted-directory-pubkey)
                          #{(normalize-pubkey-hex trusted-directory-pubkey)})

                        (coll? trusted-directory-pubkey)
                        (let [ks (set (keep #(when (and (string? %) (valid-pubkey-hex? %))
                                               (normalize-pubkey-hex %))
                                            trusted-directory-pubkey))]
                          (when (seq ks) ks))

                        :else nil)
          desc-dir-pub (when (and (map? desc) (string? (:directory-pubkey desc))
                                  (valid-pubkey-hex? (:directory-pubkey desc)))
                         (normalize-pubkey-hex (:directory-pubkey desc)))]
      (cond
        (or (not (map? desc))
            (not (string? (:domain desc))) (str/blank? (:domain desc))
            (not (string? (:nickname desc))) (str/blank? (:nickname desc))
            (not (string? (:pubkey desc))) (str/blank? (:pubkey desc))
            (not (string? (:directory-pubkey desc))) (str/blank? (:directory-pubkey desc))
            (not (string? (:directory-signature desc))) (str/blank? (:directory-signature desc))
            (not (string? (:pop-signature desc))) (str/blank? (:pop-signature desc))
            (not (integer? (:issued-epoch desc)))
            (not (integer? (:expires-epoch desc)))
            (and (some? (:epoch desc)) (not (integer? (:epoch desc))))
            (and (some? current-epoch) (not (integer? current-epoch)))
            (and (some? (:home-set desc))
                 (not (and (coll? (:home-set desc))
                           (every? (fn [x] (or (string? x) (keyword? x) (symbol? x))) (:home-set desc)))))
            (and (some? (:prev-pubkey desc)) (not (string? (:prev-pubkey desc))))
            (and (some? (:rotation-signature desc)) (not (string? (:rotation-signature desc))))
            (and (some? (:mailbox desc)) (not (string? (:mailbox desc)))))
        {:ok? false :valid? false :error "malformed-descriptor"}

        (and (some? raw-kem) (not (:ok? kem-res)))
        {:ok? false :valid? false :error "invalid-kem-keys"}

        (or (nil? trusted-set)
            (nil? desc-dir-pub)
            (not (contains? trusted-set desc-dir-pub)))
        {:ok? false :valid? false :error "untrusted-directory-authority"}

        (or (< (long (:expires-epoch desc)) (long (:issued-epoch desc)))
            (and (integer? current-epoch) (< (long (:expires-epoch desc)) (long current-epoch))))
        {:ok? false :valid? false :error "descriptor-expired"}

        (and (integer? current-epoch) (> (long (:issued-epoch desc)) (+ (long current-epoch) 2)))
        {:ok? false :valid? false :error "descriptor-future-epoch"}

        (not (verify-directory-pop desc))
        {:ok? false :valid? false :error "invalid-pop-signature"}

        :else
        (let [domain (str/lower-case (str/trim (:domain desc)))
              norm-nick (normalize-directory-path (:nickname desc))
              norm-pub (normalize-pubkey-hex (:pubkey desc))
              hs (or (:home-set desc) [])
              sorted-hs (vec (sort (distinct (keep (fn [hn]
                                                     (let [n (rendezvous/normalize-home-node hn)]
                                                       (when (and (string? n) (not (str/blank? n))) n)))
                                                   hs))))
              mbox (or (:mailbox desc) "")
              iss-ep (long (:issued-epoch desc))
              exp-ep (long (:expires-epoch desc))
              norm-prev (when-let [p (:prev-pubkey desc)] (normalize-pubkey-hex p))
              pop-sig (:pop-signature desc)
              rot-sig (or (:rotation-signature desc) "")
              suites (or (:crypto-suites desc) (get desc "crypto_suites") (get desc "crypto-suites"))
              suites-str (when (seq suites)
                           (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
              norm-kem (:kem-keys kem-res)
              kem-str (when norm-kem (sb/canonical-kem-keys-str norm-kem))
              base-canonical (str "bitecho-directory-attestation-v1|" domain "|" norm-nick "|" norm-pub "|"
                                  (str/join "," sorted-hs) "|" mbox "|" iss-ep "|" exp-ep "|"
                                  (or norm-prev "") "|" pop-sig "|" rot-sig)
              with-suites (if (seq suites-str)
                            (str base-canonical "|" suites-str)
                            base-canonical)
              canonical-str (if kem-str
                              (str with-suites "|kem=" kem-str)
                              with-suites)
              dir-pub-bytes (try (basalt/hex->bytes desc-dir-pub) (catch #?(:clj Exception :cljs :default) _ nil))
              dir-sig-bytes (try (basalt/hex->bytes (:directory-signature desc)) (catch #?(:clj Exception :cljs :default) _ nil))]
          (if-not (and dir-pub-bytes dir-sig-bytes
                       (crypto/verify dir-pub-bytes (fressian/utf8->bytes canonical-str) dir-sig-bytes))
            {:ok? false :valid? false :error "invalid-directory-signature"}
            (let [canonical-desc (cond-> {:bitecho/type :directory-descriptor
                                          :domain domain
                                          :nickname norm-nick
                                          :uri (str domain "/" norm-nick)
                                          :pubkey norm-pub
                                          :home-set sorted-hs
                                          :epoch (long (or (:epoch desc) iss-ep))
                                          :issued-epoch iss-ep
                                          :expires-epoch exp-ep
                                          :pop-signature pop-sig
                                          :directory-pubkey desc-dir-pub
                                          :directory-signature (:directory-signature desc)}
                                   (seq suites) (assoc :crypto-suites (vec (map #(if (keyword? %) (name %) (str %)) suites)))
                                   norm-kem (assoc :kem-keys norm-kem)
                                   (seq mbox) (assoc :mailbox mbox)
                                   norm-prev (assoc :prev-pubkey norm-prev)
                                   (seq rot-sig) (assoc :rotation-signature rot-sig))]
              {:ok? true :valid? true :descriptor canonical-desc})))))
    (catch #?(:clj Exception :cljs :default) _ {:ok? false :valid? false :error "malformed-descriptor"})))

(defn check-directory-suite-compatibility
  "Inspects a directory descriptor and validates compatibility with local crypto-suites.
   When `{:require-pqc? true}` is supplied, classical-only or legacy descriptors fail closed
   with `:error \"pqc-suite-required\"`.
   Returns {:ok? true :compatible? true :selected-suite suite ...} on match,
   or {:ok? false :compatible? false :error reason} on incompatibility."
  ([descriptor]
   (check-directory-suite-compatibility descriptor sealed/default-crypto-suites nil))
  ([descriptor local-suites]
   (check-directory-suite-compatibility descriptor local-suites nil))
  ([descriptor local-suites opts]
   (let [desc (normalize-wire-map descriptor)
         desc-suites (:crypto-suites desc)
         require-pqc? (boolean (:require-pqc? opts))]
     (if (seq desc-suites)
       (let [neg (sealed/negotiate-crypto-suite desc-suites local-suites {:require-pqc? require-pqc?})]
         (if (:ok? neg)
           {:ok? true :compatible? true :selected-suite (:selected-suite neg) :descriptor-suites desc-suites}
           {:ok? false
            :compatible? false
            :error (if (= "pqc-suite-required" (:error neg))
                     "pqc-suite-required"
                     "incompatible-directory-crypto-suites")
            :descriptor-suites desc-suites
            :local-suites (vec local-suites)}))
       (if require-pqc?
         {:ok? false :compatible? false :error "pqc-suite-required"}
         ;; Legacy descriptor without suite advertisement defaults to chacha20-poly1305
         (let [legacy-supported? (contains? (set (map #(if (keyword? %) (name %) (str %)) local-suites))
                                            sealed/suite-v1-chacha20poly1305)]
           (if legacy-supported?
             {:ok? true :compatible? true :selected-suite sealed/suite-v1-chacha20poly1305 :legacy? true}
             {:ok? false :compatible? false :error "legacy-descriptor-incompatible"})))))))

(defn parse-directory-descriptor-text
  "Extracts and parses a directory descriptor map from raw JSON, raw EDN,
   or a Markdown document containing a fenced ```json ... ``` block.
   Returns nil on malformed input."
  [text]
  (when (and (string? text) (not (str/blank? text)))
    (let [fenced-match (re-find #"(?s)```(?:json)?\s*([\s\S]*?)\s*```" text)
          candidate (if fenced-match (str/trim (second fenced-match)) (str/trim text))]
      (or (try
            (let [parsed (parse-json-str candidate true)]
              (when (and (map? parsed)
                         (or (:nickname parsed) (:pubkey parsed) (= (:bitecho/type parsed) "directory-descriptor")))
                parsed))
            (catch #?(:clj Exception :cljs :default) _ nil))
          (try
            (let [parsed (edn/read-string candidate)]
              (when (and (map? parsed)
                         (or (:nickname parsed) (:pubkey parsed) (= (:bitecho/type parsed) :directory-descriptor)))
                parsed))
            (catch #?(:clj Exception :cljs :default) _ nil))))))

;; -----------------------------------------------------------------------------
;; Delegated Agent Certificates (DACs: Anchor Key -> Hot Agent Key)
;; -----------------------------------------------------------------------------

(defn create-dac
  "Creates a Delegated Agent Certificate (DAC) signed by an anchor cold key."
  [anchor-privkey-bytes {:keys [anchor-pubkey agent-pubkey issued-epoch expires-epoch max-spend-per-epoch scopes]}]
  (when (and (string? anchor-pubkey)
             (valid-pubkey-hex? anchor-pubkey)
             (string? agent-pubkey)
             (valid-pubkey-hex? agent-pubkey)
             (not= (normalize-pubkey-hex anchor-pubkey) (normalize-pubkey-hex agent-pubkey))
             (or (nil? issued-epoch) (integer? issued-epoch))
             (or (nil? expires-epoch) (integer? expires-epoch))
             (or (nil? max-spend-per-epoch) (integer? max-spend-per-epoch))
             (>= (long (or issued-epoch 0)) 0)
             (or (zero? (long (or expires-epoch 0)))
                 (>= (long (or expires-epoch 0)) (long (or issued-epoch 0))))
             (>= (long (or max-spend-per-epoch 0)) 0)
             (or (nil? scopes)
                 (and (coll? scopes)
                      (every? (fn [x] (and (or (string? x) (keyword? x) (symbol? x))
                                           (not (str/blank? (name x)))))
                              scopes))))
    (let [norm-anchor (normalize-pubkey-hex anchor-pubkey)
          norm-agent (normalize-pubkey-hex agent-pubkey)
          iss-ep (long (or issued-epoch 0))
          exp-ep (long (or expires-epoch 0))
          max-spend (long (or max-spend-per-epoch 0))
          sorted-scopes (vec (sort (distinct (map (fn [s] (str/lower-case (name s)))
                                                  (or scopes ["broadcast" "gossip" "offer" "settle-intent" "transfer"])))))
          canonical-str (str "bitecho-dac-v1|" norm-anchor "|" norm-agent "|" iss-ep "|" exp-ep "|" max-spend "|" (str/join "," sorted-scopes))
          dac-id (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str)))
          sig-bytes (crypto/sign anchor-privkey-bytes (fressian/utf8->bytes canonical-str))
          sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
      {:bitecho/type :dac
       :dac-id dac-id
       :anchor-pubkey norm-anchor
       :agent-pubkey norm-agent
       :issued-epoch iss-ep
       :expires-epoch exp-ep
       :max-spend-per-epoch max-spend
       :scopes sorted-scopes
       :signature sig-hex})))

(defn create-dac-revocation
  "Creates a DAC revocation map signed by an anchor cold key."
  [anchor-privkey-bytes {:keys [anchor-pubkey agent-pubkey dac-id revoked-epoch]}]
  (when (and (string? anchor-pubkey)
             (valid-pubkey-hex? anchor-pubkey)
             (string? agent-pubkey)
             (valid-pubkey-hex? agent-pubkey)
             (string? dac-id)
             (not (str/blank? dac-id))
             (or (nil? revoked-epoch) (integer? revoked-epoch)))
    (let [norm-anchor (normalize-pubkey-hex anchor-pubkey)
          norm-agent (normalize-pubkey-hex agent-pubkey)
          rev-ep (long (or revoked-epoch 0))
          canonical-str (str "bitecho-dac-revoke-v1|" norm-anchor "|" norm-agent "|" dac-id "|" rev-ep)
          sig-bytes (crypto/sign anchor-privkey-bytes (fressian/utf8->bytes canonical-str))
          sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
      {:bitecho/type :dac-revocation
       :dac-id dac-id
       :anchor-pubkey norm-anchor
       :agent-pubkey norm-agent
       :revoked-epoch rev-ep
       :signature sig-hex})))

(defn verify-dac-revocation
  "Verifies a DAC revocation map under its anchor public key.
   Strictly fails closed returning false on any malformed or mistyped input."
  [revocation]
  (try
    (let [rev (normalize-wire-map revocation)]
      (boolean
       (when (and (map? rev)
                  (string? (:anchor-pubkey rev))
                  (valid-pubkey-hex? (:anchor-pubkey rev))
                  (string? (:agent-pubkey rev))
                  (valid-pubkey-hex? (:agent-pubkey rev))
                  (string? (:dac-id rev))
                  (not (str/blank? (:dac-id rev)))
                  (string? (:signature rev))
                  (not (str/blank? (:signature rev)))
                  (or (nil? (:revoked-epoch rev)) (integer? (:revoked-epoch rev))))
         (let [norm-anchor (normalize-pubkey-hex (:anchor-pubkey rev))
               norm-agent (normalize-pubkey-hex (:agent-pubkey rev))
               dac-id (:dac-id rev)
               rev-ep (long (or (:revoked-epoch rev) 0))
               canonical-str (str "bitecho-dac-revoke-v1|" norm-anchor "|" norm-agent "|" dac-id "|" rev-ep)
               pub-bytes (try (basalt/hex->bytes norm-anchor) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-bytes (try (basalt/hex->bytes (:signature rev)) (catch #?(:clj Exception :cljs :default) _ nil))]
           (and pub-bytes sig-bytes
                (crypto/verify pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes))))))
    (catch #?(:clj Exception :cljs :default) _ false)))

(defn verify-dac
  "Verifies a Delegated Agent Certificate (DAC) against expected agent key, epoch, revocations, and scope.
   Delegates directly to the single canonical `bitecho.core.data/verify-dac` (BIP-040 Wave A1),
   preserving the `{:ok? <bool> :valid? <bool> :error <str-or-nil> ...}` return map for all callers."
  [dac opts]
  (data/verify-dac (if (map? dac) (normalize-wire-map dac) dac) opts))

;; -----------------------------------------------------------------------------
;; Milestone 5 (Pillar B): In-Band Authenticated Chain State Snapshot Protocol
;; -----------------------------------------------------------------------------

(defn- parse-long-safe
  "Parses a number or string into a long safely. Returns default-val (default nil) on failure or nil."
  ([v] (parse-long-safe v nil))
  ([v default-val]
   (cond
     (integer? v) (long v)
     (number? v) #?(:clj (if (Double/isFinite (double v)) (long v) default-val)
                    :cljs (if (js/Number.isFinite v) (js/Math.trunc v) default-val))
     (string? v) (try
                   #?(:clj (Long/parseLong (str/trim v))
                      :cljs (let [s (str/trim v)]
                              (if (re-matches #"^[+-]?\d+$" s)
                                (let [n (js/parseInt s 10)]
                                  (if (js/Number.isSafeInteger n) n default-val))
                                default-val)))
                   (catch #?(:clj Exception :cljs :default) _ default-val))
     :else default-val)))

(defn- canonical-escrow-entry-str
  "Formats a single escrow map into canonical colon-separated representation:
   <escrow-id>:<payer>:<receiver>:<amount>:<deliverable-hash>:<created-epoch>:<expires-epoch>:<status-name>:<settled-epoch-or-empty>:<net-amount-or-empty>:<refund-reason-or-empty>"
  [esc]
  (let [eid (or (:escrow-id esc) (get esc "escrow-id") (:escrow_id esc) (get esc "escrow_id") "")
        payer (or (:payer esc) (get esc "payer") "")
        receiver (or (:receiver esc) (get esc "receiver") (:recipient esc) (get esc "recipient") "")
        amt (long (or (:amount esc) (get esc "amount") 0))
        dh (or (:deliverable-hash esc) (get esc "deliverable-hash") (:deliverable_hash esc) (get esc "deliverable_hash") "")
        cr-ep (long (or (:created-epoch esc) (get esc "created-epoch") (:created_epoch esc) (get esc "created_epoch") 0))
        exp-ep (long (or (:expires-epoch esc) (get esc "expires-epoch") (:expires_epoch esc) (get esc "expires_epoch") 0))
        st-name (name (or (:status esc) (get esc "status") :locked))
        settled-ep (if (some? (or (:settled-epoch esc) (get esc "settled-epoch") (:settled_epoch esc) (get esc "settled_epoch")))
                     (str (or (:settled-epoch esc) (get esc "settled-epoch") (:settled_epoch esc) (get esc "settled_epoch")))
                     "")
        net-amt (if (some? (or (:net-amount esc) (get esc "net-amount") (:net_amount esc) (get esc "net_amount")))
                  (str (or (:net-amount esc) (get esc "net-amount") (:net_amount esc) (get esc "net_amount")))
                  "")
        raw-ref (or (:refund-reason esc) (get esc "refund-reason") (:refund_reason esc) (get esc "refund_reason"))
        refund-re (cond
                    (nil? raw-ref) ""
                    (keyword? raw-ref) (name raw-ref)
                    :else (str raw-ref))]
    (str eid ":" payer ":" receiver ":" amt ":" dh ":" cr-ep ":" exp-ep ":" st-name ":" settled-ep ":" net-amt ":" refund-re)))

(defn canonical-vault-spend-dac-entry-str
  "Canonical deterministic string representation of a single `:vault-spend-dac` entry for snapshot signing."
  [d]
  (let [dac-id (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))
        vault-id (str (or (:vault-id d) (get d "vault-id") (:vault_id d) (get d "vault_id") ""))
        holder (str (or (:holder-pubkey d) (get d "holder-pubkey") (:holder_pubkey d) (get d "holder_pubkey")
                        (:holder d) (get d "holder") ""))
        bps (long (or (:max-per-epoch-bps d) (get d "max-per-epoch-bps") (:max_per_epoch_bps d) (get d "max_per_epoch_bps") 0))
        issued-ep (long (or (:issued-epoch d) (get d "issued-epoch") (:issued_epoch d) (get d "issued_epoch") 0))
        exp-ep (long (or (:expires-epoch d) (get d "expires-epoch") (:expires_epoch d) (get d "expires_epoch") 0))
        revoked? (boolean (or (:revoked? d) (get d "revoked?") (:revoked d) (get d "revoked")
                              (= :revoked (:status d)) (= "revoked" (get d "status"))))]
    (str dac-id "," vault-id "," holder "," bps "," issued-ep "," exp-ep "," (if revoked? "revoked" "active"))))

(defn canonical-chain-state-snapshot-str
  "Computes deterministic canonical representation of a chain state snapshot:
   bitecho-chain-state-snapshot-v1|<validator-pubkey>|<pubkey>|<finalized-epoch>|<balance>|<spendable>|<seq>|<comma-joined-deps>|<canonical-escrows-str>|<nonce>[|vdacs:<canonical-vdacs-str>]"
  [snapshot]
  (let [val-pub (or (:validator-pubkey snapshot) (get snapshot "validator-pubkey") (get snapshot "validator_pubkey") "")
        pk (or (:pubkey snapshot) (get snapshot "pubkey") "")
        fin-ep (long (or (:finalized-epoch snapshot) (get snapshot "finalized-epoch") (get snapshot "finalized_epoch") 0))
        bal (long (or (:balance snapshot) (get snapshot "balance") 0))
        spd (long (or (:spendable snapshot) (get snapshot "spendable") 0))
        seq-num (long (or (:seq snapshot) (get snapshot "seq") 0))
        deps (vec (or (:deps snapshot) (get snapshot "deps") []))
        deps-str (str/join "," deps)
        raw-escrows (or (:escrows snapshot) (get snapshot "escrows") [])
        escrows-vec (if (map? raw-escrows) (vals raw-escrows) (vec raw-escrows))
        sorted-escrows (sort-by (fn [e] (str (or (:escrow-id e) (get e "escrow-id") (:escrow_id e) (get e "escrow_id") ""))) escrows-vec)
        escrows-str (str/join ";" (map canonical-escrow-entry-str sorted-escrows))
        raw-vdacs (or (:vault-spend-dacs snapshot) (get snapshot "vault-spend-dacs") (get snapshot "vault_spend_dacs") [])
        vdacs-vec (if (map? raw-vdacs) (vals raw-vdacs) (vec raw-vdacs))
        sorted-vdacs (sort-by (fn [d] (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))) vdacs-vec)
        vdacs-str (when (seq sorted-vdacs)
                    (str/join ";" (map canonical-vault-spend-dac-entry-str sorted-vdacs)))
        nonce (or (:nonce snapshot) (get snapshot "nonce") "")]
    (str "bitecho-chain-state-snapshot-v1|"
         val-pub "|"
         pk "|"
         fin-ep "|"
         bal "|"
         spd "|"
         seq-num "|"
         deps-str "|"
         escrows-str "|"
         nonce
         (when (seq vdacs-str)
           (str "|vdacs:" vdacs-str)))))

(defn sign-chain-state-snapshot
  "Signs a chain state snapshot map using validator private key bytes.
   Returns snapshot with :bitecho/type :chain-state-snapshot, :type :chain-state-snapshot, and :signature hex."
  [snapshot ^bytes validator-privkey-bytes]
  (let [canonical-str (canonical-chain-state-snapshot-str snapshot)
        sig-bytes (crypto/sign validator-privkey-bytes (fressian/utf8->bytes canonical-str))]
    (assoc snapshot
           :protocol-version current-wire-version
           :bitecho/type :chain-state-snapshot
           :type :chain-state-snapshot
           :signature (basalt/bytes->hex sig-bytes))))

(defn trusted-validators-for-epoch
  "Pure BIP-026 §1.2 P2.3 (B4) helper: resolves the set of trusted validator public keys
   (canonically normalized via `normalize-pubkey-hex`) for `epoch` from verified
   `:validator-set-history` or `:validator-set-mirror`, falling back to
   `(vals (get-in state [:bootstrap :nodes]))` strictly when no verified rotation history
   exists for `epoch`."
  ([state]
   (trusted-validators-for-epoch state (or (get-in state [:account :finalized-epoch])
                                           (:epoch state)
                                           0)))
  ([state epoch]
   (let [ep (long (or epoch 0))
         hist (:validator-set-history state)
         hist-entry (when (and (map? hist) (seq hist))
                      (let [eligible (filter #(<= (long %) ep) (keys hist))]
                        (when (seq eligible)
                          (get hist (apply max eligible)))))
         mirror (:validator-set-mirror state)
         mirror-comm (when (and (map? mirror)
                                (seq (:committee mirror))
                                (<= (long (or (:epoch-effective mirror) 0)) ep))
                       (:committee mirror))
         raw-vals (cond
                    (seq (:committee hist-entry)) (:committee hist-entry)
                    (seq mirror-comm) mirror-comm
                    :else (keep :pubkey (vals (get-in state [:bootstrap :nodes]))))]
     (set (keep normalize-pubkey-hex raw-vals)))))

(defn verify-chain-state-snapshot
  "Verifies structure, validator signature, nonce, and epoch freshness of a chain state snapshot.
   Returns {:ok? true :snapshot normalized} or {:ok? false :error <reason>}."
  [snapshot opts]
  (cond
    (not (map? snapshot))
    {:ok? false :error "malformed-snapshot"}

    (let [exp-pk (:expected-pubkey opts)
          snap-pk (or (:pubkey snapshot) (get snapshot "pubkey"))]
      (and exp-pk (not= exp-pk snap-pk)))
    {:ok? false :error "pubkey-mismatch"}

    (let [trusted (:trusted-validators opts)
          val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey"))]
      (or (empty? trusted)
          (not (contains? (set (map normalize-pubkey-hex trusted)) (normalize-pubkey-hex val-pub)))))
    {:ok? false :error "untrusted-validator"}

    (let [exp-nonce (:expected-nonce opts)
          snap-nonce (or (:nonce snapshot) (get snapshot "nonce"))]
      (and exp-nonce (not= (str exp-nonce) (str snap-nonce))))
    {:ok? false :error "nonce-mismatch"}

    (< (long (or (:finalized-epoch snapshot)
                 (get snapshot "finalized-epoch")
                 (get snapshot "finalized_epoch")
                 0))
       (let [snap-gen (parse-long-safe (or (:network-generation snapshot)
                                           (get snapshot "network-generation")
                                           (get snapshot "network_generation"))
                                       nil)
             min-gen (long (or (:min-network-generation opts) 1))]
         (if (and snap-gen (> snap-gen min-gen))
           0
           (long (or (:min-finalized-epoch opts) 0)))))
    {:ok? false :error "stale-finalized-epoch"}

    (let [sig (or (:signature snapshot) (get snapshot "signature"))]
      (or (nil? sig) (str/blank? (str sig))))
    {:ok? false :error "missing-snapshot-signature"}

    (let [val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey"))]
      (or (nil? val-pub) (str/blank? (str val-pub))))
    {:ok? false :error "missing-validator-pubkey"}

    :else
    (let [val-pub (or (:validator-pubkey snapshot)
                      (get snapshot "validator-pubkey")
                      (get snapshot "validator_pubkey"))
          sig (or (:signature snapshot) (get snapshot "signature"))
          canonical-str (canonical-chain-state-snapshot-str snapshot)
          val-pub-bytes (try (basalt/hex->bytes val-pub) (catch #?(:clj Exception :cljs :default) _ nil))
          sig-bytes (try (basalt/hex->bytes sig) (catch #?(:clj Exception :cljs :default) _ nil))
          valid? (and val-pub-bytes sig-bytes
                      (try (crypto/verify val-pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes)
                           (catch #?(:clj Exception :cljs :default) _ false)))]
      (if valid?
        (let [raw-escrows (or (:escrows snapshot) (get snapshot "escrows") [])
              escrows-vec (if (map? raw-escrows) (vals raw-escrows) (vec raw-escrows))
              normalized-escrows (mapv (fn [esc]
                                         (let [eid (or (:escrow-id esc) (get esc "escrow-id") (:escrow_id esc) (get esc "escrow_id"))
                                               payer (or (:payer esc) (get esc "payer") "")
                                               receiver (or (:receiver esc) (get esc "receiver") (:recipient esc) (get esc "recipient") "")
                                               amt (long (or (:amount esc) (get esc "amount") 0))
                                               dh (or (:deliverable-hash esc) (get esc "deliverable-hash") (:deliverable_hash esc) (get esc "deliverable_hash") "")
                                               cr-ep (long (or (:created-epoch esc) (get esc "created-epoch") (:created_epoch esc) (get esc "created_epoch") 0))
                                               exp-ep (long (or (:expires-epoch esc) (get esc "expires-epoch") (:expires_epoch esc) (get esc "expires_epoch") 0))
                                               st-val (let [s (or (:status esc) (get esc "status") :locked)]
                                                        (if (keyword? s) s (keyword s)))
                                               set-ep (when-let [se (or (:settled-epoch esc) (get esc "settled-epoch") (:settled_epoch esc) (get esc "settled_epoch"))] (long se))
                                               net-a (when-let [na (or (:net-amount esc) (get esc "net-amount") (:net_amount esc) (get esc "net_amount"))] (long na))
                                               ref-r (or (:refund-reason esc) (get esc "refund-reason") (:refund_reason esc) (get esc "refund_reason"))
                                               p-hash (or (:puzzle-hash esc) (get esc "puzzle-hash") (:puzzle_hash esc) (get esc "puzzle_hash"))
                                               p-src (or (:puzzle-source esc) (get esc "puzzle-source") (:puzzle_source esc) (get esc "puzzle_source"))]
                                           (cond-> {:escrow-id eid
                                                    :payer payer
                                                    :receiver receiver
                                                    :amount amt
                                                    :deliverable-hash dh
                                                    :created-epoch cr-ep
                                                    :expires-epoch exp-ep
                                                    :status st-val}
                                             set-ep (assoc :settled-epoch set-ep)
                                             net-a (assoc :net-amount net-a)
                                             ref-r (assoc :refund-reason ref-r)
                                             p-hash (assoc :puzzle-hash p-hash)
                                             p-src (assoc :puzzle-source p-src))))
                                       escrows-vec)
              raw-vdacs (or (:vault-spend-dacs snapshot) (get snapshot "vault-spend-dacs") (get snapshot "vault_spend_dacs") [])
              vdacs-vec (if (map? raw-vdacs) (vals raw-vdacs) (vec raw-vdacs))
              normalized-vdacs (mapv (fn [d]
                                       (let [revoked? (boolean (or (:revoked? d) (get d "revoked?") (:revoked d) (get d "revoked")
                                                                   (= :revoked (:status d)) (= "revoked" (get d "status"))))]
                                         {:dac-id (str (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id") ""))
                                          :vault-id (str (or (:vault-id d) (get d "vault-id") (:vault_id d) (get d "vault_id") ""))
                                          :holder-pubkey (str (or (:holder-pubkey d) (get d "holder-pubkey") (:holder_pubkey d) (get d "holder_pubkey")
                                                                  (:holder d) (get d "holder") ""))
                                          :max-per-epoch-bps (long (or (:max-per-epoch-bps d) (get d "max-per-epoch-bps") (:max_per_epoch_bps d) (get d "max_per_epoch_bps") 0))
                                          :issued-epoch (long (or (:issued-epoch d) (get d "issued-epoch") (:issued_epoch d) (get d "issued_epoch") 0))
                                          :expires-epoch (long (or (:expires-epoch d) (get d "expires-epoch") (:expires_epoch d) (get d "expires_epoch") 0))
                                          :revoked? revoked?}))
                                     vdacs-vec)]
          {:ok? true
           :snapshot (cond-> {:bitecho/type :chain-state-snapshot
                              :type :chain-state-snapshot
                              :validator-pubkey val-pub
                              :pubkey (or (:pubkey snapshot) (get snapshot "pubkey"))
                              :finalized-epoch (long (or (:finalized-epoch snapshot)
                                                         (get snapshot "finalized-epoch")
                                                         (get snapshot "finalized_epoch")
                                                         0))
                              :balance (long (or (:balance snapshot) (get snapshot "balance") 0))
                              :spendable (long (or (:spendable snapshot) (get snapshot "spendable") 0))
                              :seq (long (or (:seq snapshot) (get snapshot "seq") 0))
                              :deps (vec (or (:deps snapshot) (get snapshot "deps") []))
                              :escrows normalized-escrows
                              :nonce (or (:nonce snapshot) (get snapshot "nonce") "")
                              :signature sig}
                       (seq normalized-vdacs)
                       (assoc :vault-spend-dacs normalized-vdacs)
                       (some? (or (:network-generation snapshot)
                                  (get snapshot "network-generation")
                                  (get snapshot "network_generation")))
                       (assoc :network-generation
                              (parse-long-safe (or (:network-generation snapshot)
                                                   (get snapshot "network-generation")
                                                   (get snapshot "network_generation"))
                                               1))
                       (seq (or (:validator-set-history snapshot)
                                (get snapshot "validator-set-history")
                                (get snapshot "validator_set_history")))
                       (assoc :validator-set-history
                              (or (:validator-set-history snapshot)
                                  (get snapshot "validator-set-history")
                                  (get snapshot "validator_set_history")))
                       (map? (or (:validator-set-mirror snapshot)
                                 (get snapshot "validator-set-mirror")
                                 (get snapshot "validator_set_mirror")))
                       (assoc :validator-set-mirror
                              (or (:validator-set-mirror snapshot)
                                  (get snapshot "validator-set-mirror")
                                  (get snapshot "validator_set_mirror"))))})
        {:ok? false :error "invalid-snapshot-signature"}))))

(defn verify-chain-state-quorum
  "Verifies quorum agreement across validator chain state snapshots.
   Requires:
   - All snapshots pass verify-chain-state-snapshot (fails closed on any invalid snapshot)
   - Unique validators count >= quorum-size (default: 2f+1 where n = (count trusted-validators) or (count snapshots))
   - Max finalized-epoch skew <= max-epoch-skew (default 15)
   - Strict agreement on [:balance :spendable :seq :deps :canonical-escrows] across agreeing quorum
   Returns {:ok? true :snapshot best-agreed :quorum-count n :validators [...]} or {:ok? false :error <reason>}."
  [snapshots opts]
  (let [raw-snaps (cond
                    (nil? snapshots) []
                    (map? snapshots) [snapshots]
                    (sequential? snapshots) (vec snapshots)
                    :else [])
        ;; Deduplicate snapshots by validator-pubkey
        unique-snaps (vals (into {}
                                 (keep (fn [s]
                                         (when (map? s)
                                           [(or (:validator-pubkey s) (get s "validator-pubkey") (get s "validator_pubkey")) s]))
                                       raw-snaps)))
        trusted (when (seq (:trusted-validators opts)) (set (:trusted-validators opts)))
        total-n (if (seq trusted) (count trusted) (count unique-snaps))
        quorum-size (long (or (:quorum-size opts)
                              (if (pos? total-n)
                                (math-ceil (/ (* 2.0 total-n) 3.0))
                                1)))]
    (if (empty? unique-snaps)
      {:ok? false :error "empty-snapshots"}
      (let [verifications (mapv #(verify-chain-state-snapshot % opts) unique-snaps)
            first-err (first (remove :ok? verifications))]
        (if first-err
          {:ok? false :error (:error first-err)}
          (let [valid-snaps (mapv :snapshot verifications)
                n-valid (count valid-snaps)]
            (if (< n-valid quorum-size)
              {:ok? false :error "insufficient-snapshots-returned" :reason "insufficient-validator-quorum"}
              (let [fin-epochs (mapv :finalized-epoch valid-snaps)
                    min-fin (apply min fin-epochs)
                    max-fin (apply max fin-epochs)
                    max-skew (max 1 (long (or (:max-epoch-skew opts) 15)))]
                (if (> (- max-fin min-fin) max-skew)
                  {:ok? false :error "validator-epoch-skew-exceeded"}
                  (let [state-sig (fn [s]
                                    [(:balance s)
                                     (:seq s)
                                     (:deps s)
                                     (str/join ";" (map canonical-escrow-entry-str (sort-by :escrow-id (:escrows s))))
                                     (str/join ";" (map canonical-vault-spend-dac-entry-str (sort-by :dac-id (:vault-spend-dacs s))))])
                        by-state (group-by state-sig valid-snaps)
                        [_ agreeing-snaps] (apply max-key (fn [[_ snaps]] (count snaps)) by-state)]
                    (if (>= (count agreeing-snaps) quorum-size)
                      (let [best-snap (apply max-key :finalized-epoch agreeing-snaps)
                            min-spendable (apply min (map #(or (:spendable %) (:balance %)) agreeing-snaps))
                            capped-spendable (min (long min-spendable) (long (or (:balance best-snap) 0)))
                            final-snap (assoc best-snap :spendable capped-spendable)]
                        {:ok? true
                         :snapshot final-snap
                         :quorum-count (count agreeing-snaps)
                         :validators (vec (sort (map :validator-pubkey agreeing-snaps)))})
                      (let [by-epoch (group-by :finalized-epoch valid-snaps)
                            same-epoch-disagreement? (some (fn [[_ snaps]]
                                                             (> (count (distinct (map state-sig snaps))) 1))
                                                           by-epoch)]
                        (if same-epoch-disagreement?
                          {:ok? false :error "validator-state-disagreement"}
                          {:ok? false :error "insufficient-snapshots-returned" :reason "insufficient-validator-quorum"})))))))))))))

(def default-finalized-epoch-stall-threshold-ms
  "Default wall-clock threshold (ms) before a frozen `finalized-epoch` during light-node
   `auto-sync` is classified as `:finalized-epoch-stalled` (BIP-019 S3: 180s)."
  180000)

(defn evaluate-auto-sync-stall
  "Pure BIP-019 S3 light-node `auto-sync` stall detector (Rules 2 & 5).
   Tracks wall-clock advancement of `finalized-epoch` in `(:auto-sync-stall-tracker state)`.
   If `finalized-epoch` remains frozen for `>= stall-threshold-ms`, returns:
     `{:ok? false :synced? false :stalled? true :stall-duration-ms ms :finalized-epoch fin :state st' :diagnose diag}`
   with a counted Rule 5 `:diagnose {:reason :finalized-epoch-stalled ...}` effect and
   increments `[:diagnostics :finalized-epoch-stalled]`.
   Once `finalized-epoch` advances again, clears `:stalled?` and returns `:ok? true :synced? true`."
  ([state finalized-epoch now-ms]
   (evaluate-auto-sync-stall state finalized-epoch now-ms nil))
  ([state finalized-epoch now-ms opts]
   (let [fin (long (or finalized-epoch 0))
         now (max 0 (long (or now-ms 0)))
         threshold-ms (max 1 (long (or (:stall-threshold-ms opts) default-finalized-epoch-stall-threshold-ms)))
         head-ep (when (some? (:head-epoch opts)) (long (:head-epoch opts)))
         tracker (or (:auto-sync-stall-tracker state) {})
         prev-fin (:last-finalized-epoch tracker)
         prev-adv-ms (:last-advanced-ms tracker)
         advanced? (or (nil? prev-fin)
                       (zero? (long prev-fin))
                       (> fin (long prev-fin)))]
     (if advanced?
       (let [next-tracker {:last-finalized-epoch fin
                           :last-advanced-ms now
                           :stalled? false
                           :stall-started-ms nil
                           :stall-duration-ms 0}
             st' (cond-> (assoc state :auto-sync-stall-tracker next-tracker)
                   (= "finalized-epoch-stalled" (:auto-sync-last-error state))
                   (assoc :auto-sync-last-error nil))]
         {:ok? true
          :synced? true
          :stalled? false
          :stall-duration-ms 0
          :finalized-epoch fin
          :state st'
          :diagnose nil})
       (let [anchor-ms (long (or prev-adv-ms now))
             frozen-ms (max 0 (- now anchor-ms))]
         (if (and (pos? fin) (>= frozen-ms threshold-ms))
           (let [stall-start (long (or (:stall-started-ms tracker) anchor-ms))
                 diag {:effect :diagnose
                       :type :diagnose
                       :reason :finalized-epoch-stalled
                       :finalized-epoch fin
                       :observed-lag (when head-ep (max 0 (- head-ep fin)))
                       :stall-duration-ms frozen-ms
                       :threshold-ms threshold-ms}
                 next-tracker {:last-finalized-epoch (long prev-fin)
                               :last-advanced-ms anchor-ms
                               :stalled? true
                               :stall-started-ms stall-start
                               :stall-duration-ms frozen-ms}
                 st' (-> state
                         (assoc :auto-sync-stall-tracker next-tracker
                                :auto-sync-last-error "finalized-epoch-stalled")
                         (update-in [:diagnostics :finalized-epoch-stalled] (fnil inc 0)))]
             {:ok? false
              :synced? false
              :stalled? true
              :stall-duration-ms frozen-ms
              :finalized-epoch fin
              :state st'
              :diagnose diag})
           (let [next-tracker {:last-finalized-epoch (long prev-fin)
                               :last-advanced-ms anchor-ms
                               :stalled? false
                               :stall-started-ms nil
                               :stall-duration-ms frozen-ms}
                 st' (assoc state :auto-sync-stall-tracker next-tracker)]
             {:ok? true
              :synced? true
              :stalled? false
              :stall-duration-ms frozen-ms
              :finalized-epoch fin
              :state st'
              :diagnose nil})))))))

(defn apply-verified-chain-state-snapshot
  "Applies a verified chain state snapshot to local light-node state.
   Guards against stale finalized epochs (monotonicity), unless `:network-generation`
   has incremented (`P-DEPLOY-9` balance-preserving genesis reset), in which case
   local `:epoch`, `:transfer-seq`, and `:account` are re-baselined to the new generation
   while preserving identity, petnames, and open E2EE sessions.
   Prunes expired unconfirmed non-terminal escrows absent from snapshot, and clears stale
   status-dependent escrow fields on merge."
  [state snapshot]
  (let [curr-gen (long (or (:network-generation state) 1))
        snap-gen (parse-long-safe (or (:network-generation snapshot)
                                      (get snapshot "network-generation")
                                      (get snapshot "network_generation"))
                                  curr-gen)
        gen-incremented? (> snap-gen curr-gen)
        curr-fin-ep (long (or (get-in state [:account :finalized-epoch]) 0))
        fin-epoch (parse-long-safe (or (:finalized-epoch snapshot)
                                       (get snapshot "finalized-epoch")
                                       (get snapshot "finalized_epoch"))
                                   0)]
    (if (and (not gen-incremented?) (< fin-epoch curr-fin-ep))
      state
      (let [snap-seq (long (or (:seq snapshot) (get snapshot "seq") 0))
            local-pending-seq (if gen-incremented?
                                0
                                (long (or (:pending-transfer-seq state) 0)))
            pending-ep (long (or (:pending-transfer-epoch state) 0))
            pending-ttl-epochs 5
            pending-expired? (and (not gen-incremented?)
                                  (pos? local-pending-seq)
                                  (< snap-seq local-pending-seq)
                                  (pos? pending-ep)
                                  (> (- fin-epoch pending-ep) pending-ttl-epochs))
            pending-still-in-flight? (and (not gen-incremented?)
                                          (not pending-expired?)
                                          (pos? local-pending-seq)
                                          (< snap-seq local-pending-seq))
            effective-seq (if pending-still-in-flight?
                            local-pending-seq
                            snap-seq)
            new-account {:balance (long (or (:balance snapshot) (get snapshot "balance") 0))
                         :spendable (long (or (:spendable snapshot) (get snapshot "spendable") 0))
                         :seq effective-seq
                         :deps (vec (or (:deps snapshot) (get snapshot "deps") []))
                         :finalized-epoch fin-epoch}
            has-escrows? (or (contains? snapshot :escrows) (contains? snapshot "escrows"))
            incoming-escrows (or (:escrows snapshot) (get snapshot "escrows") [])
            incoming-ids (set (map #(or (:escrow-id %) (get % "escrow-id") (get % "escrow_id")) incoming-escrows))
            existing-escrows (or (:escrows state) {})
            non-terminal-statuses #{:locked :release-submitted :refund-submitted
                                    "locked" "release-submitted" "refund-submitted"}
            base-escrows (if has-escrows?
                           (into {} (remove (fn [[eid existing]]
                                              (and (not (contains? incoming-ids eid))
                                                   (contains? non-terminal-statuses (:status existing))
                                                   (< (long (or (:created-epoch existing) (get existing "created-epoch") (:created_epoch existing) (get existing "created_epoch") 0))
                                                      (- fin-epoch 5))))
                                            existing-escrows))
                           existing-escrows)
            merged-escrows (reduce (fn [acc esc]
                                     (let [eid (or (:escrow-id esc) (get esc "escrow-id") (get esc "escrow_id"))
                                           existing (dissoc (get acc eid {})
                                                            :settled-epoch :net-amount :take-burned :refund-reason
                                                            "settled-epoch" "net-amount" "take-burned" "refund-reason"
                                                            "settled_epoch" "net_amount" "take_burned" "refund_reason")]
                                       (assoc acc eid (merge existing esc))))
                                   base-escrows
                                   incoming-escrows)
            snap-vsh (or (:validator-set-history snapshot)
                         (get snapshot "validator-set-history")
                         (get snapshot "validator_set_history"))
            snap-vsm (or (:validator-set-mirror snapshot)
                         (get snapshot "validator-set-mirror")
                         (get snapshot "validator_set_mirror"))]
        (cond-> (-> state
                    (assoc :account new-account
                           :network-generation snap-gen
                           :transfer-seq effective-seq
                           :last-transfer-hash (if pending-still-in-flight?
                                                 (or (:last-transfer-hash state) (last (:deps new-account)))
                                                 (last (:deps new-account)))
                           :epoch (if (or gen-incremented?
                                          (> (long (or (:epoch state) 0)) (+ fin-epoch 1000)))
                                    fin-epoch
                                    (max (long (or (:epoch state) 0)) fin-epoch))
                           :epoch-initialized? true
                           :escrows merged-escrows)
                    (cond-> (not pending-still-in-flight?)
                      (dissoc :pending-transfer-seq :pending-transfer-epoch))
                    (cond-> pending-expired?
                      (update-in [:diagnostics :pending-transfer-seq-expired] (fnil inc 0)))
                    (update :credited-tx-ids (fn [c] (into (or c #{}) (map str (:deps new-account))))))
          (and (map? snap-vsh) (seq snap-vsh))
          (update :validator-set-history (fnil merge {}) snap-vsh)
          (map? snap-vsm)
          (assoc :validator-set-mirror snap-vsm)
          (or (contains? snapshot :vault-spend-dacs)
              (contains? snapshot "vault-spend-dacs")
              (contains? snapshot "vault_spend_dacs"))
          (assoc-in [:vault-state :vault-spend-dacs]
                    (let [raw-vd (or (:vault-spend-dacs snapshot)
                                     (get snapshot "vault-spend-dacs")
                                     (get snapshot "vault_spend_dacs")
                                     [])
                          vd-vec (if (map? raw-vd) (vals raw-vd) (vec raw-vd))]
                      (into {} (keep (fn [d]
                                       (let [did (or (:dac-id d) (get d "dac-id") (:dac_id d) (get d "dac_id"))]
                                         (when (and (string? did) (not (str/blank? did)))
                                           [did d])))
                                     vd-vec)))))))))

(defn build-chain-state-query-envelope
  "Builds and wraps an authenticated :query-chain-state agent envelope.
   opts can be a map (e.g. {:nonce ... :epoch ... :target-pubkey ...}) or a string nonce."
  [pubkey-hex ^bytes privkey-bytes opts]
  (let [opts-map (if (map? opts) opts {:nonce (str opts)})
        epoch-val (long (or (:epoch opts-map) 0))
        target-pk (or (:target-pubkey opts-map) pubkey-hex)
        default-nonce (str "qcs-" epoch-val "-" (subs (str target-pk) 0 (min 16 (count (str target-pk)))))
        payload {:type :query-chain-state
                 :pubkey target-pk
                 :epoch epoch-val
                 :nonce (or (:nonce opts-map) default-nonce)}]
    (wrap-agent-event payload pubkey-hex privkey-bytes)))

(defn resolve-session-id
  "Resolves a session id from cmd-map or counterparty identifier (petname/pubkey).
   Supports :open (prefers open sessions, picking most recently active if multiple)
   or :active (prefers non-closed sessions, failing closed if ambiguous).
   Supports unique session prefix matching (>= 6 hex chars), failing closed with
   {:ok? false :error \"ambiguous-session-prefix\" :matches matches} if ambiguous."
  [state cmd-map preference]
  (let [raw-sid (or (get cmd-map "session_id") (get cmd-map "session-id") (get cmd-map "session")
                    (:session_id cmd-map) (:session-id cmd-map) (:session cmd-map))
        exact-match (when (and raw-sid (contains? (:sessions state) raw-sid)) raw-sid)]
    (if exact-match
      exact-match
      (let [norm-raw (when (and (string? raw-sid) (not (str/blank? raw-sid)))
                       (str/lower-case (str/trim raw-sid)))
            prefix-matches (when (and norm-raw
                                      (>= (count norm-raw) 6)
                                      (re-matches #"^[0-9a-fA-F]+$" norm-raw))
                             (filterv (fn [k] (str/starts-with? (str/lower-case (str k)) norm-raw))
                                      (keys (:sessions state))))]
        (cond
          (= 1 (count prefix-matches))
          (first prefix-matches)

          (> (count prefix-matches) 1)
          {:ok? false :error "ambiguous-session-prefix" :matches (vec (sort prefix-matches))}

          :else
          (let [target (or raw-sid
                           (get cmd-map "to") (:to cmd-map)
                           (get cmd-map "peer") (:peer cmd-map)
                           (get cmd-map "callee") (:callee cmd-map))]
            (cond
              (and target (contains? (:sessions state) target))
              target

              :else
              (let [norm-t (when (and (string? target) (not (str/blank? target)))
                             (str/lower-case (str/trim target)))
                    t-matches (when (and norm-t
                                         (not= norm-t norm-raw)
                                         (>= (count norm-t) 6)
                                         (re-matches #"^[0-9a-fA-F]+$" norm-t))
                                (filterv (fn [k] (str/starts-with? (str/lower-case (str k)) norm-t))
                                         (keys (:sessions state))))]
                (cond
                  (= 1 (count t-matches))
                  (first t-matches)

                  (> (count t-matches) 1)
                  {:ok? false :error "ambiguous-session-prefix" :matches (vec (sort t-matches))}

                  :else
                  (let [resolved (when target (resolve-counterparty state target))]
                    (when (:ok? resolved)
                      (let [matching (filterv (fn [[_ s]]
                                                (= (normalize-pubkey-hex (:peer s))
                                                   (normalize-pubkey-hex (:pubkey resolved))))
                                              (:sessions state))
                            preferred-pred (case preference
                                             :open (fn [[_ s]] (= "open" (:state s)))
                                             :active (fn [[_ s]] (not= "closed" (:state s)))
                                             (constantly true))
                            preferred-matching (filterv preferred-pred matching)]
                        (cond
                          (= 1 (count preferred-matching))
                          (first (first preferred-matching))

                          (> (count preferred-matching) 1)
                          (if (= preference :open)
                            ;; Pick most active open session by (tx-seq + rx-high-seq), then epoch, then lexicographical session-id
                            (first (last (sort-by (fn [[sid s]]
                                                    [(+ (long (or (:tx-seq s) (:outbound-seq s) 0))
                                                        (long (or (:rx-high-seq s) (:inbound-seq s) (:rx-seq s) 0)))
                                                     (long (or (:last-active-epoch s) (:epoch s) (:created-epoch s) 0))
                                                     (long (or (:created-epoch s) (:epoch s) 0))
                                                     (str sid)])
                                                  preferred-matching)))
                            nil)

                          (= 1 (count matching))
                          (first (first matching))

                          (and (> (count matching) 1) (= preference :open))
                          (first (last (sort-by (fn [[sid s]]
                                                  [(+ (long (or (:tx-seq s) (:outbound-seq s) 0))
                                                      (long (or (:rx-high-seq s) (:inbound-seq s) (:rx-seq s) 0)))
                                                   (long (or (:last-active-epoch s) (:epoch s) (:created-epoch s) 0))
                                                   (long (or (:created-epoch s) (:epoch s) 0))
                                                   (str sid)])
                                                matching)))

                          :else
                          nil)))))))))))))

(defn- resolve-accept-session-id
  "Resolves an accept session id from cmd-map or caller identifier in pending-offers."
  [state cmd-map]
  (let [raw-sid (or (get cmd-map "session_id") (get cmd-map "session-id")
                    (:session_id cmd-map) (:session-id cmd-map))]
    (if (and raw-sid (or (contains? (:pending-offers state) raw-sid)
                         (contains? (:sessions state) raw-sid)))
      raw-sid
      (let [target (or raw-sid (get cmd-map "caller") (get cmd-map "peer")
                       (:caller cmd-map) (:peer cmd-map))
            resolved (when target (resolve-counterparty state target))]
        (if (and resolved (:ok? resolved))
          (let [matching (->> (:pending-offers state)
                              (filter (fn [[_ offer]] (= (:caller offer) (:pubkey resolved))))
                              (sort-by (fn [[sid offer]] [(long (or (:epoch offer) 0)) (str sid)])))]
            (if (seq matching)
              (first (last matching))
              raw-sid))
          raw-sid)))))

;; -----------------------------------------------------------------------------
;; Command Handlers (Pure Helpers)
;; -----------------------------------------------------------------------------

(defn- dac-summary [dac]
  (when (map? dac)
    (let [d (into {} (for [[k v] dac]
                       [(if (keyword? k) k (keyword (str/replace (name k) #"_" "-"))) v]))]
      {"dac_id" (:dac-id d)
       "anchor_pubkey" (:anchor-pubkey d)
       "expires_epoch" (:expires-epoch d)})))

(defn- exec-identity [state]
  {:state state
   :response (cond-> {"ok" true
                      "pubkey" (:pubkey state)
                      "fingerprint" (:fingerprint state)
                      "ice_ufrag" (get-in state [:ice-creds :ufrag])
                      "ice_pwd" (get-in state [:ice-creds :pwd])}
               (:dac state) (assoc "dac" (dac-summary (:dac state))))
   :net-envelopes []
   :stdout-events []})

(defn- exec-discover [state]
  (let [bs (:bootstrap state)
        nodes (for [[k v] (or (:nodes bs) {})]
                (cond-> {"node_id" (name k)
                         "ip" (:ip v)
                         "port" (:port v)
                         "agent_port" (:agent-port v)
                         "fingerprint" (:fingerprint v)}
                  (:agent-tcp-port v) (assoc "agent_tcp_port" (:agent-tcp-port v))
                  (:pubkey v) (assoc "pubkey" (:pubkey v))
                  (:ingress-host v) (assoc "ingress_host" (:ingress-host v))
                  (:ingress-port v) (assoc "ingress_port" (:ingress-port v))))]
    {:state state
     :response {"ok" true
                "network" (name (or (:network bs) :devnet))
                "treasury_pubkey" (:treasury-pubkey bs)
                "custody_pubkey" (:custody-pubkey bs)
                "validators" (vec nodes)}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-register-home-set [state cmd-map privkey-bytes]
  (let [p-b (long (or (get cmd-map "price") 0))
        p-b-max (long (or (get cmd-map "price_max") p-b 0))
        explicit-nodes (seq (remove str/blank? (map str (get cmd-map "home_nodes"))))]
    (if explicit-nodes
      (let [known-nodes (set (keys (get-in state [:bootstrap :nodes])))
            requested-nodes (mapv keyword explicit-nodes)]
        (if (or (empty? known-nodes) (not-every? known-nodes requested-nodes))
          {:state state
           :response {"ok" false "error" "unknown-home-node"}
           :net-envelopes []
           :stdout-events []}
          (let [candidate-maps (mapv (fn [cid] {:node-id cid :responsive? true :latency-ms 10 :price p-b}) requested-nodes)
                hs (rendezvous/register-home-set candidate-maps p-b p-b-max)
                my-pub (:pubkey state)
                curr-epoch (:epoch state)
                ice-ufrag (get-in state [:ice-creds :ufrag])
                ice-pwd (get-in state [:ice-creds :pwd])
                env-curr (build-home-set-envelope my-pub privkey-bytes requested-nodes p-b curr-epoch ice-ufrag ice-pwd)
                env-nil (build-home-set-envelope my-pub privkey-bytes requested-nodes p-b nil ice-ufrag ice-pwd)]
            {:state (assoc state :home-set (:home-nodes hs))
             :response {"ok" true
                        "status" (name (:status hs :ok))
                        "price" (:price hs p-b)
                        "home_nodes" (vec (for [n (:home-nodes hs)] (name (or (:node-id n) n))))}
             :net-envelopes [env-curr env-nil]
             :stdout-events []})))
      (let [candidates (vec (keys (get-in state [:bootstrap :nodes])))
            candidate-maps (mapv (fn [cid] {:node-id cid :responsive? true :latency-ms 10 :price p-b}) candidates)
            hs (rendezvous/register-home-set candidate-maps p-b p-b-max)
            my-pub (:pubkey state)
            curr-epoch (:epoch state)
            ice-ufrag (get-in state [:ice-creds :ufrag])
            ice-pwd (get-in state [:ice-creds :pwd])
            env-curr (build-home-set-envelope my-pub privkey-bytes candidates p-b curr-epoch ice-ufrag ice-pwd)
            env-nil (build-home-set-envelope my-pub privkey-bytes candidates p-b nil ice-ufrag ice-pwd)]
        {:state (assoc state :home-set (:home-nodes hs))
         :response {"ok" true
                    "status" (name (:status hs :ok))
                    "price" (:price hs p-b)
                    "home_nodes" (vec (for [n (:home-nodes hs)] (name (or (:node-id n) n))))}
         :net-envelopes [env-curr env-nil]
         :stdout-events []}))))

(defn compute-session-id
  "Computes deterministic session-id from caller, callee, and caller-ephemeral-pub."
  [caller callee caller-ephemeral-pub]
  (let [sid-input (str caller "-" callee "-" caller-ephemeral-pub)]
    (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes sid-input)))))

(defn resolve-offer-network-uri
  "Pure BIP-040 Wave B2 (`F-D26-2`) helper ensuring newly constructed offers NEVER omit `:network-uri`."
  [state]
  (or (config/resolve-network-uri (:network-uri state))
      (config/resolve-network-uri (:bootstrap state))
      (config/resolve-network-uri (:subnet-id state))
      config/default-network-uri))

(defn compute-offer-hash
  "Computes deterministic offer-hash binding session-id, caller, callee, ephemeral key, epoch, price, home-node,
   optional :crypto-suites, and optional DAC.
   Recreates the exact base format with optional |<suites-csv> and optional |<dac-id> appended."
  [offer-map]
  (let [caller (str (or (:caller offer-map) (get offer-map "caller") ""))
        callee (str (or (:callee offer-map) (get offer-map "callee") ""))
        eph-pub (str (or (:caller-ephemeral-pub offer-map) (get offer-map "caller_ephemeral_pub") (get offer-map "caller-ephemeral-pub")
                         (:caller-x25519 offer-map) (get offer-map "caller_x25519") (get offer-map "caller-x25519") ""))
        sid (str (or (:session-id offer-map) (get offer-map "session_id") (get offer-map "session-id")
                     (when (and (seq caller) (seq callee) (seq eph-pub))
                       (compute-session-id caller callee eph-pub))
                     ""))
        epoch (parse-long-safe (or (:epoch offer-map) (get offer-map "epoch")) 0)
        price-or-burn (parse-long-safe (or (:price offer-map) (get offer-map "price")
                                           (:burn offer-map) (get offer-map "burn")) 0)
        home-node (or (:home-node offer-map) (get offer-map "home_node") (get offer-map "home-node") "")
        hn-str (cond
                 (string? home-node) home-node
                 (or (keyword? home-node) (symbol? home-node)) (name home-node)
                 :else (str (or home-node "")))
        suites (or (:crypto-suites offer-map) (get offer-map "crypto_suites") (get offer-map "crypto-suites"))
        suites-str (when (seq suites)
                     (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
        dac (or (:dac offer-map) (get offer-map "dac"))
        dac-id (or (:dac-id offer-map) (get offer-map "dac_id") (get offer-map "dac-id")
                   (when dac (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id") (:dac_id dac))))
        subnet (or (:subnet-id offer-map) (get offer-map "subnet_id") (get offer-map "subnet-id"))
        subnet-str (when (and (string? subnet) (not (str/blank? subnet)) (not= subnet "global"))
                     subnet)
        net-uri (or (:network-uri offer-map) (get offer-map "network_uri") (get offer-map "network-uri"))
        net-str (when (and (string? net-uri) (not (str/blank? net-uri)))
                  (str/trim net-uri))
        base-input (str sid "-" caller "-" callee "-" eph-pub "-" epoch "-" price-or-burn "-" hn-str)
        with-suites (if (seq suites-str)
                      (str base-input "|" suites-str)
                      base-input)
        with-dac (if (and (string? dac-id) (not (str/blank? dac-id)))
                   (str with-suites "|" dac-id)
                   with-suites)
        with-subnet (if subnet-str
                      (str with-dac "|" subnet-str)
                      with-dac)
        hash-input (if net-str
                     (str with-subnet "|net:" net-str)
                     with-subnet)]
    (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes hash-input)))))

(defn matching-offer-hash?
  "Pure predicate checking whether an offer hash matches across equivalent candidate subnet IDs
   and rolling upgrade tolerance between network-bound and legacy unbound hashes."
  [offer-map state expected-offer-hash]
  (let [candidate-subnets (distinct (remove nil? [(:subnet-id offer-map)
                                                  (:subnet-id state)
                                                  (when (config/equivalent-subnet-id? (or (:subnet-id state) "global") (or (:subnet-id offer-map) "global")) "global")
                                                  (when (config/equivalent-subnet-id? (or (:subnet-id state) "global") "devnet.bitecho.org") "devnet.bitecho.org")
                                                  "global"]))
        candidate-offers (concat [offer-map]
                                 (when (or (:network-uri offer-map) (get offer-map "network_uri") (get offer-map "network-uri"))
                                   [(dissoc offer-map :network-uri "network-uri" "network_uri")])
                                 (when (and (not (:network-uri offer-map)) (not (get offer-map "network_uri")) (not (get offer-map "network-uri"))
                                            (:network-uri state))
                                   [(assoc offer-map :network-uri (:network-uri state))]))]
    (boolean
     (some (fn [sub-id]
             (some (fn [cand-offer]
                     (let [cand-with-sub (assoc cand-offer :subnet-id sub-id)]
                       (or (= (compute-offer-hash cand-with-sub) expected-offer-hash)
                           (= (sealed/offer-hash cand-with-sub) expected-offer-hash))))
                   candidate-offers))
           candidate-subnets))))

(defn canonical-rendezvous-header-str
  "Computes canonical string for Phase 1 :rendezvous-offer-header caller signature,
   optionally binding :crypto-suites."
  ([caller callee offer-hash epoch burn topic home-node dac-id]
   (canonical-rendezvous-header-str caller callee offer-hash epoch burn topic home-node dac-id nil))
  ([caller callee offer-hash epoch burn topic home-node dac-id suites]
   (let [base (str "bitecho-rendezvous-header-v1|"
                   caller "|" callee "|" offer-hash "|"
                   (long epoch) "|" (long burn) "|"
                   (or topic "") "|" (or home-node "") "|" (or dac-id ""))
         suites-str (when (seq suites)
                      (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))]
     (if (seq suites-str)
       (str base "|" suites-str)
       base))))

(defn canonical-rendezvous-ack-str
  "Computes canonical string for Phase 1b :rendezvous-ack-voucher callee signature,
   optionally binding :selected-suite."
  ([caller callee offer-hash callee-x25519 epoch ack-sig]
   (canonical-rendezvous-ack-str caller callee offer-hash callee-x25519 epoch ack-sig nil))
  ([caller callee offer-hash callee-x25519 epoch ack-sig selected-suite]
   (let [base (str "bitecho-rendezvous-ack-v1|"
                   caller "|" callee "|" offer-hash "|"
                   callee-x25519 "|" (long epoch) "|" ack-sig)]
     (if (and (string? selected-suite) (not (str/blank? selected-suite)))
       (str base "|" selected-suite)
       base))))

(defn canonical-rendezvous-reveal-str
  "Computes canonical string for Phase 2 :rendezvous-reveal caller signature."
  [session-id caller callee offer-hash caller-x25519 epoch]
  (str "bitecho-rendezvous-reveal-v1|"
       session-id "|" caller "|" callee "|" offer-hash "|"
       caller-x25519 "|" (long epoch)))

(defn- exec-rendezvous-policy
  "Configures pure rendezvous policy for Callee introducer introduction."
  [state cmd-map]
  (let [curr-pol (or (:rendezvous-policy state)
                     {:auto-accept? false :min-burn 0 :price 10 :allowlist #{} :home-node "default-home"})
        raw-min-burn (or (get cmd-map "min_burn") (get cmd-map "min-burn")
                         (:min_burn cmd-map) (:min-burn cmd-map))
        raw-price (or (get cmd-map "price") (:price cmd-map))
        min-burn-val (when (some? raw-min-burn) (parse-long-safe raw-min-burn :invalid))
        price-val (when (some? raw-price) (parse-long-safe raw-price :invalid))]
    (if (or (and (some? raw-min-burn) (or (= min-burn-val :invalid) (< min-burn-val 0)))
            (and (some? raw-price) (or (= price-val :invalid) (< price-val 0))))
      {:state state
       :response {"ok" false "error" "invalid-policy-numeric"}
       :net-envelopes []
       :stdout-events []}
      (let [allowlist-raw (or (get cmd-map "allowlist") (:allowlist cmd-map))
            allowlist-resolved (when (some? allowlist-raw)
                                 (let [items (cond (sequential? allowlist-raw) allowlist-raw
                                                   (set? allowlist-raw) (vec allowlist-raw)
                                                   (string? allowlist-raw) (str/split allowlist-raw #",")
                                                   :else [])]
                                   (into #{}
                                         (keep (fn [item]
                                                 (let [s (str/trim (str item))]
                                                   (when (seq s)
                                                     (let [res (resolve-counterparty state s)]
                                                       (if (:ok? res)
                                                         (:pubkey res)
                                                         (normalize-pubkey-hex s))))))
                                               items))))
            home-node-val (let [hn (or (get cmd-map "home_node") (get cmd-map "home-node")
                                       (:home_node cmd-map) (:home-node cmd-map))]
                            (when (some? hn)
                              (if (keyword? hn) (name hn) (str hn))))
            auto-accept-val (let [aa (or (get cmd-map "auto_accept") (get cmd-map "auto-accept")
                                         (get cmd-map "auto_accept?") (get cmd-map "auto-accept?")
                                         (:auto_accept cmd-map) (:auto-accept cmd-map)
                                         (:auto_accept? cmd-map) (:auto-accept? cmd-map))]
                              (when (some? aa) (boolean aa)))
            updated-pol (cond-> curr-pol
                          (some? min-burn-val) (assoc :min-burn min-burn-val)
                          (some? price-val) (assoc :price price-val)
                          (some? allowlist-resolved) (assoc :allowlist allowlist-resolved)
                          (some? home-node-val) (assoc :home-node home-node-val)
                          (some? auto-accept-val) (assoc :auto-accept? auto-accept-val))
            new-state (assoc state :rendezvous-policy updated-pol)]
        {:state new-state
         :response {"ok" true
                    "rendezvous_policy" {"min_burn" (:min-burn updated-pol)
                                         "price" (:price updated-pol)
                                         "allowlist" (vec (sort (:allowlist updated-pol #{})))
                                         "home_node" (:home-node updated-pol)
                                         "auto_accept" (:auto-accept? updated-pol)}}
         :net-envelopes []
         :stdout-events []}))))

(defn- rendezvous-classical-suites
  "Filters advertised crypto suites to classical v1 suites for the 2-phase rendezvous
   handshake (which currently performs X25519 without ML-KEM-768), preventing suite-v2
   mislabeling / silent PQC downgrade."
  [suites]
  (let [cs (filterv (complement sealed/hybrid-suite?) (or suites sealed/default-crypto-suites))]
    (if (seq cs)
      cs
      [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305])))

(defn- exec-rendezvous-offer
  "Phase 1 introduction: Caller initiates two-phase rendezvous offer header,
   withholding ephemeral X25519 key until callee DeliveryAck voucher is returned."
  [state cmd-map privkey-bytes]
  (let [callee-target (or (get cmd-map "callee") (get cmd-map "to")
                          (:callee cmd-map) (:to cmd-map))
        resolved (resolve-counterparty state callee-target)]
    (if-not (:ok? resolved)
      {:state state
       :response {"ok" false "error" (:error resolved)}
       :net-envelopes []
       :stdout-events []}
      (let [econ? (get state :economy-enabled? true)
            floor (effective-signaling-burn-floor state)
            default-burn (if econ? (max floor 500) 0)
            raw-burn (or (get cmd-map "burn") (:burn cmd-map))
            parsed-burn (if (some? raw-burn) (parse-long-safe raw-burn :invalid) default-burn)]
        (cond
          (or (= parsed-burn :invalid) (neg? parsed-burn))
          {:state state
           :response {"ok" false "error" "invalid-burn"}
           :net-envelopes []
           :stdout-events []}

          (and (pos? floor) (< parsed-burn floor))
          {:state state
           :response {"ok" false "error" "burn-below-floor"}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [callee (:pubkey resolved)
                pname (:petname resolved)
                burn-amt parsed-burn
                topic (str (or (get cmd-map "topic") (:topic cmd-map) ""))
                default-home (or (first (keys (get-in state [:bootstrap :nodes]))) :node1)
                home-node (name (or (get cmd-map "home_node") (get cmd-map "home-node")
                                    (:home_node cmd-map) (:home-node cmd-map)
                                    default-home))
                text (or (get cmd-map "text") (:text cmd-map))
                caller (:pubkey state)
                kp-eph (sealed/generate-x25519-keypair)
                caller-x25519-pub (basalt/bytes->hex (:public kp-eph))
                session-id (compute-session-id caller callee caller-x25519-pub)
                epoch (:epoch state)
                active-dac (when-let [d (:dac state)]
                             (when (and (:ok? (verify-dac d {:expected-agent-pubkey caller
                                                             :current-epoch epoch
                                                             :revoked-dac-ids (:revoked-dacs state)}))
                                        (let [sc (set (map name (:scopes d)))]
                                          (or (contains? sc "offer") (contains? sc "rendezvous"))))
                               d))
                dac-id (when active-dac (or (:dac-id active-dac) (get active-dac "dac_id")))
                suites (rendezvous-classical-suites (:crypto-suites state))
                sub-id (str (or (:subnet-id state) config/default-network-uri))
                net-uri (resolve-offer-network-uri state)
                offer-hash (compute-offer-hash (cond-> {:session-id session-id
                                                        :caller caller
                                                        :callee callee
                                                        :caller-ephemeral-pub caller-x25519-pub
                                                        :epoch epoch
                                                        :price burn-amt
                                                        :burn burn-amt
                                                        :home-node home-node
                                                        :crypto-suites suites
                                                        :dac active-dac
                                                        :subnet-id sub-id}
                                                 net-uri (assoc :network-uri net-uri)))
                header-str (canonical-rendezvous-header-str caller callee offer-hash epoch burn-amt topic home-node dac-id suites)
                sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes header-str)))
                wire-payload (cond-> {:protocol-version current-wire-version
                                      :wire-format current-wire-format
                                      :subnet-id sub-id
                                      :bitecho/type :rendezvous-offer-header
                                      :type :rendezvous-offer-header
                                      :caller caller
                                      :callee callee
                                      :offer-hash offer-hash
                                      :epoch epoch
                                      :burn burn-amt
                                      :topic topic
                                      :home-node home-node
                                      :crypto-suites suites
                                      :signature sig-hex}
                               net-uri (assoc :network-uri net-uri)
                               active-dac (assoc :dac active-dac))
                gossip-env (assoc (build-gossip-envelope caller privkey-bytes (freeze-payload wire-payload) burn-amt)
                                  :subnet-id sub-id)
                outbound-entry {:offer-hash offer-hash
                                :session-id session-id
                                :caller caller
                                :callee callee
                                :caller-x25519-priv (:private kp-eph)
                                :caller-x25519-pub caller-x25519-pub
                                :crypto-suites suites
                                :initial-text text
                                :epoch epoch
                                :burn burn-amt
                                :topic topic
                                :home-node home-node
                                :dac active-dac}
                new-state (-> state
                              (assoc-in [:outbound-rendezvous offer-hash] outbound-entry)
                              (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt))]
            {:state new-state
             :response (cond-> {"ok" true
                                "offer_hash" offer-hash
                                "session_id" session-id
                                "caller" caller
                                "callee" callee
                                "burn" burn-amt}
                         pname (assoc "callee_petname" pname "peer_petname" pname))
             :net-envelopes [gossip-env]
             :stdout-events []}))))))

(defn- callee-issue-rendezvous-ack
  "Pure helper for Callee accepting an offer header, signing a DeliveryAck voucher,
   generating ephemeral X25519 key, and creating the :rendezvous-ack-voucher wire envelope."
  [state pending-header privkey-bytes]
  (let [caller (:caller pending-header)
        callee (:callee pending-header)
        offer-hash (:offer-hash pending-header)
        epoch (max (long (or (:epoch state) 0)) (long (or (:epoch pending-header) 0)))
        sub-id (str (or (:subnet-id pending-header) (:subnet-id state) "global"))
        home-node (rendezvous/normalize-home-node
                   (or (:home-node pending-header)
                       (get-in state [:rendezvous-policy :home-node])
                       "default-home"))
        p-b (long (or (get-in state [:rendezvous-policy :price]) 10))
        seq-key [home-node epoch]
        curr-seq (long (get-in state [:voucher-seqs seq-key] 0))
        next-seq (inc curr-seq)
        cumulative-debit (* next-seq p-b)
        signed-ack (rendezvous/create-delivery-ack privkey-bytes callee home-node epoch offer-hash next-seq cumulative-debit)
        kp-callee (sealed/generate-x25519-keypair)
        callee-x25519-pub (basalt/bytes->hex (:public kp-callee))
        has-caller-suites? (boolean (seq (:crypto-suites pending-header)))
        selected-suite (if has-caller-suites?
                         (or (when-not (sealed/hybrid-suite? (:selected-suite pending-header))
                               (:selected-suite pending-header))
                             (:selected-suite (sealed/negotiate-crypto-suite
                                               (:crypto-suites pending-header)
                                               (rendezvous-classical-suites (:crypto-suites state))))
                             sealed/suite-v1-aes256gcm)
                         sealed/suite-v1-chacha20poly1305)
        ack-str (canonical-rendezvous-ack-str caller callee offer-hash callee-x25519-pub epoch (:signature signed-ack)
                                              (when has-caller-suites? selected-suite))
        sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes ack-str)))
        ack-payload (cond-> {:protocol-version current-wire-version
                             :wire-format current-wire-format
                             :subnet-id sub-id
                             :bitecho/type :rendezvous-ack-voucher
                             :type :rendezvous-ack-voucher
                             :caller caller
                             :callee callee
                             :offer-hash offer-hash
                             :callee-x25519 callee-x25519-pub
                             :epoch epoch
                             :delivery-ack (reduce-kv assoc {} signed-ack)
                             :signature sig-hex}
                      has-caller-suites? (assoc :selected-suite selected-suite))
        gossip-env (build-gossip-envelope callee privkey-bytes (freeze-payload ack-payload) 500 sub-id)
        accept-entry {:callee-x25519-priv (:private kp-callee)
                      :callee-x25519-pub callee-x25519-pub
                      :caller caller
                      :callee callee
                      :epoch epoch
                      :selected-suite selected-suite
                      :delivery-ack (reduce-kv assoc {} signed-ack)
                      :header pending-header}
        new-state (-> state
                      (update :pending-rendezvous dissoc offer-hash)
                      (assoc-in [:pending-rendezvous-accepts offer-hash] accept-entry)
                      (assoc-in [:voucher-seqs seq-key] next-seq))]
    {:state new-state
     :signed-ack signed-ack
     :callee-x25519 callee-x25519-pub
     :next-seq next-seq
     :cumulative-debit cumulative-debit
     :net-envelopes [gossip-env]}))

(defn- exec-rendezvous-accept
  "Explicit Callee accept command for a pending rendezvous offer header."
  [state cmd-map privkey-bytes]
  (let [oh (or (get cmd-map "offer_hash") (get cmd-map "offer-hash")
               (:offer_hash cmd-map) (:offer-hash cmd-map))
        from-target (or (get cmd-map "from") (get cmd-map "caller")
                        (:from cmd-map) (:caller cmd-map))
        pending-header (cond
                         (and oh (contains? (:pending-rendezvous state) oh))
                         (get-in state [:pending-rendezvous oh])

                         from-target
                         (let [res (resolve-counterparty state from-target)]
                           (when (:ok? res)
                             (some (fn [[_ h]] (when (= (normalize-pubkey-hex (:caller h))
                                                        (normalize-pubkey-hex (:pubkey res)))
                                                 h))
                                   (:pending-rendezvous state))))
                         :else nil)]
    (if-not pending-header
      {:state state
       :response {"ok" false "error" "rendezvous-offer-not-found"}
       :net-envelopes []
       :stdout-events []}
      (let [ack-res (callee-issue-rendezvous-ack state pending-header privkey-bytes)
            caller (:caller pending-header)
            caller-pname (pubkey->petname state caller)]
        {:state (:state ack-res)
         :response (cond-> {"ok" true
                            "offer_hash" (:offer-hash pending-header)
                            "caller" caller
                            "callee" (:callee pending-header)
                            "seq" (:next-seq ack-res)
                            "cumulative_debit" (:cumulative-debit ack-res)}
                     caller-pname (assoc "caller_petname" caller-pname "peer_petname" caller-pname))
         :net-envelopes (:net-envelopes ack-res)
         :stdout-events []}))))

(defn- exec-offer [state cmd-map privkey-bytes]
  (let [resolved-sid (resolve-session-id state cmd-map :active)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:state state
       :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [callee-target (or (when (and (string? resolved-sid) (get-in state [:sessions resolved-sid]))
                                (:peer (get-in state [:sessions resolved-sid])))
                              (get cmd-map "callee") (get cmd-map "peer") (get cmd-map "to")
                              (:callee cmd-map) (:peer cmd-map) (:to cmd-map))
            resolved (resolve-counterparty state callee-target)]
        (if-not (:ok? resolved)
          {:state state
           :response {"ok" false "error" (:error resolved)}
           :net-envelopes []
           :stdout-events []}
          (let [raw-price (or (get cmd-map "price") (:price cmd-map))
                raw-burn (or (get cmd-map "burn") (:burn cmd-map))
                burn-floor (effective-signaling-burn-floor state)
                parsed-price (if (some? raw-price) (parse-long-safe raw-price :invalid) 0)
                parsed-burn (if (some? raw-burn) (parse-long-safe raw-burn :invalid) (max 500 burn-floor))]
            (cond
              (or (= parsed-price :invalid) (< parsed-price 0)
                  (= parsed-burn :invalid) (< parsed-burn 0))
              {:state state
               :response {"ok" false "error" "invalid-numeric-parameter"}
               :net-envelopes []
               :stdout-events []}

              (and (pos? burn-floor) (< (long parsed-burn) burn-floor))
              {:state state
               :response {"ok" false "error" "burn-below-floor" "required_floor" burn-floor}
               :net-envelopes []
               :stdout-events []}

              :else
              (let [callee (:pubkey resolved)
                    pname (:petname resolved)
                    price parsed-price
                    default-home (or (first (keys (get-in state [:bootstrap :nodes]))) :node1)
                    home-node (name (or (get cmd-map "home_node") (:home_node cmd-map) default-home))
                    burn-amt parsed-burn
                    caller (:pubkey state)
                    offer-nonce (basalt/bytes->hex (crypto/random-bytes 32))
                    kp-eph (if privkey-bytes
                             (sealed/derive-offer-x25519-keypair privkey-bytes offer-nonce caller callee)
                             (sealed/generate-x25519-keypair))
                    eph-pub-hex (basalt/bytes->hex (:public kp-eph))
                    session-id (compute-session-id caller callee eph-pub-hex)
                    epoch (:epoch state)
                    active-dac (when-let [d (:dac state)]
                                 (when (:ok? (verify-dac d {:expected-agent-pubkey (:pubkey state)
                                                            :current-epoch epoch
                                                            :revoked-dac-ids (:revoked-dacs state)
                                                            :required-scope "offer"}))
                                   d))
                    raw-suites (or (seq (:crypto-suites state)) sealed/default-crypto-suites)
                    suites (if (true? (:require-pqc? state))
                             (let [hyb (filterv sealed/hybrid-suite? raw-suites)]
                               (if (seq hyb)
                                 hyb
                                 (filterv sealed/hybrid-suite? sealed/default-crypto-suites)))
                             (vec raw-suites))
                    hybrid-offered? (boolean (some sealed/hybrid-suite? suites))
                    kem-kp (when hybrid-offered?
                             (if (and offer-nonce privkey-bytes)
                               (sealed/derive-offer-mlkem768-keypair privkey-bytes offer-nonce caller callee)
                               (pqc/mlkem768-keygen (pqc/default-mlkem768-provider))))
                    sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id state) config/default-network-uri))
                    net-uri (resolve-offer-network-uri state)
                    offer-hash (compute-offer-hash (cond-> {:session-id session-id
                                                            :caller caller
                                                            :callee callee
                                                            :caller-ephemeral-pub eph-pub-hex
                                                            :epoch epoch
                                                            :price price
                                                            :home-node home-node
                                                            :crypto-suites suites
                                                            :dac active-dac
                                                            :subnet-id sub-id}
                                                     net-uri (assoc :network-uri net-uri)))
                    sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes offer-hash)))
                    caller-mlkem-ek (when (and hybrid-offered? (:ok? kem-kp))
                                      (basalt/bytes->hex (:public-key kem-kp)))
                    caller-mlkem-sig (when caller-mlkem-ek
                                       (basalt/bytes->hex (crypto/sign privkey-bytes
                                                                       (fressian/utf8->bytes (str offer-hash "|" caller-mlkem-ek)))))]
                (if (and hybrid-offered? (not (:ok? kem-kp)))
                  {:state (update-in state [:diagnostics :pqc-offer-kem-invalid] (fnil inc 0))
                   :response {"ok" false "error" "pqc-kem-keygen-failed"}
                   :net-envelopes []
                   :stdout-events []}
                  (let [offer-payload (cond-> {:protocol-version current-wire-version
                                               :wire-format current-wire-format
                                               :subnet-id sub-id
                                               :bitecho/type :channel-offer
                                               :session-id session-id
                                               :caller caller
                                               :callee callee
                                               :caller-ephemeral-pub eph-pub-hex
                                               :epoch epoch
                                               :price price
                                               :home-node home-node
                                               :crypto-suites suites
                                               :offer-hash offer-hash
                                               :burn burn-amt
                                               :signature sig-hex}
                                        net-uri (assoc :network-uri net-uri)
                                        active-dac (assoc :dac active-dac)
                                        caller-mlkem-ek (assoc :caller-mlkem-ek caller-mlkem-ek
                                                               :caller-mlkem-sig caller-mlkem-sig))
                        outer-sub (if (pos? (long burn-amt)) "*" sub-id)
                        gossip-env (build-gossip-envelope caller privkey-bytes (freeze-payload offer-payload) burn-amt outer-sub)
                        header-event {:type :receive-offer-header
                                      :subnet-id sub-id
                                      :caller caller
                                      :callee callee
                                      :home-node home-node
                                      :epoch epoch
                                      :price price
                                      :offer-hash offer-hash
                                      :session-id session-id}
                        header-env (wrap-agent-event header-event caller privkey-bytes)
                        session-entry (cond-> {:session-id session-id
                                               :subnet-id sub-id
                                               :peer callee
                                               :role :initiator
                                               :state "offered"
                                               :tx-seq 0
                                               :epoch epoch
                                               :crypto-suites suites
                                               :ephemeral-pub (:public kp-eph)
                                               :ephemeral-priv (:private kp-eph)
                                               :offer-nonce offer-nonce
                                               :price price
                                               :home-node home-node
                                               :offer-hash offer-hash}
                                        (and hybrid-offered? (:ok? kem-kp))
                                        (assoc :ephemeral-kem-dk (:private-key kem-kp)))
                        new-state (cond-> (-> state
                                              (assoc-in [:sessions session-id] session-entry)
                                              (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt))
                                    (and (pos? burn-amt) (some? (get-in state [:account :spendable])))
                                    (update-in [:account :spendable] - burn-amt))]
                    {:state new-state
                     :response (cond-> {"ok" true
                                        "session_id" session-id
                                        "state" "offered"
                                        "callee" callee
                                        "price" price
                                        "burn" burn-amt}
                                 pname (assoc "callee_petname" pname "peer_petname" pname))
                     :net-envelopes [header-env gossip-env]
                     :stdout-events []}))))))))))

(defn- exec-accept [state cmd-map privkey-bytes]
  (let [session-id (resolve-accept-session-id state cmd-map)]
    (cond
      (contains? (:sessions state) session-id)
      {:state (update state :pending-offers dissoc session-id)
       :response {"ok" false "error" "session-already-exists"}
       :net-envelopes []
       :stdout-events []}

      (not (get-in state [:pending-offers session-id]))
      {:state state :response {"ok" false "error" "offer-not-found"} :net-envelopes [] :stdout-events []}

      :else
      (let [offer (get-in state [:pending-offers session-id])
            caller (:caller offer)
            caller-pname (pubkey->petname state caller)
            require-pqc? (boolean (:require-pqc? state))
            has-caller-suites? (boolean (seq (:crypto-suites offer)))
            selected-suite (if has-caller-suites?
                             (or (when (and (:selected-suite offer)
                                            (or (not require-pqc?)
                                                (sealed/hybrid-suite? (:selected-suite offer))))
                                   (:selected-suite offer))
                                 (:selected-suite (sealed/negotiate-crypto-suite
                                                   (:crypto-suites offer)
                                                   (or (:crypto-suites state) sealed/default-crypto-suites)
                                                   {:require-pqc? require-pqc?}))
                                 (when-not require-pqc? sealed/suite-v1-aes256gcm))
                             (when-not require-pqc? sealed/suite-v1-chacha20poly1305))
            hybrid-selected? (and (some? selected-suite) (sealed/hybrid-suite? selected-suite))]
        (if (and require-pqc? (not hybrid-selected?))
          {:ok? false
           :state (update-in state [:diagnostics :pqc-suite-required-rejected] (fnil inc 0))
           :response {"ok" false "error" "pqc-suite-required" "session_id" session-id}
           :effects [{:type :diagnose :effect :diagnose :reason :pqc-suite-required :session-id session-id}]
           :net-envelopes []
           :stdout-events []}
          (let [kp-resp (sealed/generate-x25519-keypair)
                caller-eph (basalt/hex->bytes (:caller-ephemeral-pub offer))
                kem-enc (when hybrid-selected?
                          (let [ek-hex (:caller-mlkem-ek offer)
                                ek-bytes (when (and (string? ek-hex) (= (* 2 pqc/mlkem768-ek-bytes) (count ek-hex)))
                                           (try (basalt/hex->bytes ek-hex) (catch #?(:clj Exception :cljs :default) _ nil)))]
                            (if ek-bytes
                              (pqc/mlkem768-encapsulate (pqc/default-mlkem768-provider) ek-bytes)
                              {:ok? false :error :pqc-kem-invalid-key})))
                keys-res (if hybrid-selected?
                           (if (:ok? kem-enc)
                             (sealed/derive-hybrid-session-keys (:private kp-resp) caller-eph (:shared-secret kem-enc) session-id :responder)
                             {:ok? false :error (:error kem-enc)})
                           (let [shared-sec (sealed/x25519-shared-secret (:private kp-resp) caller-eph)]
                             (assoc (sealed/derive-channel-keys shared-sec session-id :responder) :ok? true)))]
            (if-not (:ok? keys-res)
              {:state (update-in state [:diagnostics :pqc-accept-kem-failed] (fnil inc 0))
               :response {"ok" false "error" "pqc-accept-kem-failed"}
               :net-envelopes []
               :stdout-events []}
              (let [keys keys-res
                    callee-mlkem-ct (when hybrid-selected?
                                      (basalt/bytes->hex (:ciphertext kem-enc)))
                    eph-pub-hex (basalt/bytes->hex (:public kp-resp))
                    epoch (long (or (:epoch offer) (:epoch state) 0))
                    burn-val (or (:burn offer) 500)
                    ack-res (rendezvous/process-offer-header
                             {:caller caller
                              :callee (:pubkey state)
                              :callee-privkey privkey-bytes
                              :offer {:epoch (:epoch offer)
                                      :home-node (:home-node offer)
                                      :offer-hash (:offer-hash offer)
                                      :price (:price offer)}
                              :home-node (:home-node offer)
                              :epoch (:epoch offer)
                              :offer-hash (:offer-hash offer)
                              :price (:price offer)
                              :burn burn-val
                              :seq 1
                              :min-burn (effective-signaling-burn-floor state)})
                    delivery-ack (reduce-kv assoc {} (:delivery-ack ack-res))
                    sig-input (cond
                                (and has-caller-suites? callee-mlkem-ct)
                                (str session-id "-" eph-pub-hex "|" selected-suite "|" callee-mlkem-ct)

                                has-caller-suites?
                                (str session-id "-" eph-pub-hex "|" selected-suite)

                                :else
                                (str session-id "-" eph-pub-hex))
                    sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes sig-input)))
                    sub-id (str (or (:subnet-id offer) (:subnet-id state) "global"))
                    burn-amt (if (get state :economy-enabled? true) 500 0)
                    accept-payload (cond-> {:protocol-version current-wire-version
                                            :wire-format current-wire-format
                                            :subnet-id sub-id
                                            :bitecho/type :channel-accept
                                            :session-id session-id
                                            :caller caller
                                            :callee (:pubkey state)
                                            :callee-ephemeral-pub eph-pub-hex
                                            :epoch epoch
                                            :delivery-ack delivery-ack
                                            :signature sig-hex}
                                     has-caller-suites? (assoc :selected-suite selected-suite)
                                     callee-mlkem-ct (assoc :callee-mlkem-ct callee-mlkem-ct))
                    outer-sub (if (and (pos? (long burn-amt)) (config/root-subnet-id? sub-id)) "*" sub-id)
                    gossip-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload accept-payload) burn-amt outer-sub)
                    session-entry {:session-id session-id
                                   :subnet-id sub-id
                                   :peer caller
                                   :role :responder
                                   :state "open"
                                   :tx-seq 0
                                   :acked-seq 0
                                   :rx-high-seq 0
                                   :contiguous-rx-seq 0
                                   :replays-deduped 0
                                   :outbox-evicted 0
                                   :outbox {}
                                   :outbox-order []
                                   :epoch epoch
                                   :suite selected-suite
                                   :tx-key (:tx-key keys)
                                   :rx-key (:rx-key keys)
                                   :replay-window (sealed/init-replay-window)}
                    new-state (-> state
                                  (update :pending-offers dissoc session-id)
                                  (assoc-in [:sessions session-id] session-entry))
                    event (cond-> {"event" "channel-opened" "session_id" session-id "peer" caller}
                            caller-pname (assoc "peer_petname" caller-pname))]
                {:state new-state
                 :response (cond-> {"ok" true "session_id" session-id "state" "open" "peer" caller
                                    "selected_suite" selected-suite}
                             caller-pname (assoc "peer_petname" caller-pname))
                 :net-envelopes [gossip-env]
                 :stdout-events [event]}))))))))

(defn parse-p2p-candidate
  "Parses a candidate URI string or SDP candidate line into
   {:scheme :host :port :transport ?(:proxy-connect? true)},
   resolving .local mDNS hostnames against mdns-state."
  ([cand-str]
   (parse-p2p-candidate cand-str nil))
  ([cand-str mdns-state]
   (when (and (string? cand-str) (not (str/blank? cand-str)))
     (let [s (str/trim cand-str)]
       (cond
         (or (str/starts-with? s "https://") (str/starts-with? s "http://"))
         (let [https? (str/starts-with? s "https://")
               prefix (if https? "https://" "http://")
               rest-str (subs s (count prefix))
               slash-idx (str/index-of rest-str "/")
               host-port (if slash-idx (subs rest-str 0 slash-idx) rest-str)
               [raw-host port-str] (if-let [col-idx (str/index-of host-port ":")]
                                     [(subs host-port 0 col-idx) (subs host-port (inc col-idx))]
                                     [host-port nil])
               port (if port-str
                      (try (#?(:clj Integer/parseInt :cljs js/parseInt) port-str)
                           (catch #?(:clj Exception :cljs :default) _ (if https? 443 80)))
                      (if https? 443 80))]
           {:scheme (if https? "https" "http")
            :host raw-host
            :port port
            :transport (if https? "https" "http")
            :zero-burn? true
            :url s})

         :else
         (let [sdp-cand? (or (str/starts-with? s "candidate:") (str/starts-with? s "a=candidate:"))
               [scheme host port proxy-connect?]
               (if sdp-cand?
                 (let [tokens (vec (str/split s #"\s+"))
                       cand-idx (if (str/starts-with? (first tokens) "a=") 0 0)
                       tr-token (get tokens (+ cand-idx 2))
                       host-token (get tokens (+ cand-idx 4))
                       port-token (get tokens (+ cand-idx 5))
                       p (try (when port-token (#?(:clj Integer/parseInt :cljs js/parseInt) port-token)) (catch #?(:clj Exception :cljs :default) _ nil))
                       tr (when tr-token (str/lower-case tr-token))]
                   [tr host-token p false])
                 (let [[scheme-part rest-part] (if-let [idx (str/index-of s "://")]
                                                 [(subs s 0 idx) (subs s (+ idx 3))]
                                                 [nil s])
                       sch (when scheme-part (str/lower-case scheme-part))
                       [raw-host raw-port] (if-let [last-colon (str/last-index-of rest-part ":")]
                                             [(subs rest-part 0 last-colon) (subs rest-part (inc last-colon))]
                                             [rest-part nil])
                       p (try (when raw-port (#?(:clj Integer/parseInt :cljs js/parseInt) (str/trim raw-port)))
                              (catch #?(:clj Exception :cljs :default) _ nil))
                       h (when raw-host (str/trim raw-host))]
                   [sch h p (= sch "connect")]))
               tab (cond
                     (nil? mdns-state) nil
                     #?@(:clj [(instance? clojure.lang.IDeref mdns-state) @mdns-state]
                         :cljs [(satisfies? IDeref mdns-state) @mdns-state])
                     (map? mdns-state) mdns-state
                     :else nil)
               resolved-host (if (and host (mdns/mdns-hostname? host))
                               (or (when tab
                                     (let [cand-map {:ip host :port (or port 0)}
                                           res (mdns/resolve-candidate-address cand-map tab)]
                                       (when (and res (not= (:ip res) host))
                                         (:ip res))))
                                   (when tab (mdns/lookup-cached-ip tab host))
                                   host)
                               host)]
           (when (and (seq resolved-host) port (pos? port))
             (cond-> {:scheme (or scheme "udp")
                      :host resolved-host
                      :port port
                      :transport (case scheme
                                   ("tcp" "connect") :tcp
                                   :udp)}
               proxy-connect? (assoc :proxy-connect? true)))))))))

(defn- effective-session-wire-epoch
  [state session]
  (let [st-ep (long (or (:epoch state) 0))
        sess-ep (long (or (:epoch session) 0))]
    (if (pos? st-ep) st-ep sess-ep)))

(defn canonical-p2p-signal-str
  "Constructs canonical signing payload string for P2P offer or answer signaling envelopes."
  ([kind session-id sender recipient transport candidates ice-ufrag ice-pwd fingerprint epoch]
   (canonical-p2p-signal-str kind session-id sender recipient transport candidates ice-ufrag ice-pwd fingerprint epoch 1))
  ([kind session-id sender recipient transport candidates ice-ufrag ice-pwd fingerprint epoch signal-seq]
   (str "bitecho-p2p-" (name kind) "-v1|"
        session-id "|"
        (normalize-pubkey-hex sender) "|"
        (normalize-pubkey-hex recipient) "|"
        (or transport "udp") "|"
        (str/join "," (sort (map str (or candidates [])))) "|"
        (or ice-ufrag "") "|"
        (or ice-pwd "") "|"
        (or fingerprint "") "|"
        (long (or epoch 0)) "|"
        (long (or signal-seq 1)))))

(defn compute-broadcast-msg-id
  "Computes a deterministic SHA-256 hex message ID for a 3-way P2P broadcast."
  [subnet-id sender-pubkey sender-seq text]
  (basalt/bytes->hex
   (crypto/sha256
    (fressian/utf8->bytes
     (str "bitecho-broadcast-id-v1|"
          (or subnet-id "global") "|"
          (normalize-pubkey-hex sender-pubkey) "|"
          (long sender-seq) "|"
          text)))))

(defn canonical-broadcast-str
  "Canonical signing string format for broadcast messages."
  [subnet-id sender-pubkey sender-seq msg-id text epoch dac-id]
  (str "bitecho-broadcast-v1|"
       (or subnet-id "global") "|"
       (normalize-pubkey-hex sender-pubkey) "|"
       (long sender-seq) "|"
       msg-id "|"
       text "|"
       (long (or epoch 0)) "|"
       (or dac-id "")))

(defn build-p2p-hub-relay-envelope
  "Builds a zero-burn signed `:p2p-hub-relay` envelope allowing a P2P hub (such as Nexus)
   to forward an opaque end-to-end sealed session envelope (`:sealed-envelope`) to `:target-pubkey`
   at 0 ECH burn without possessing or decrypting the session keys."
  [sender-pubkey sender-privkey {:keys [target-pubkey session-id sealed-envelope subnet-id]}]
  (let [norm-sender (normalize-pubkey-hex sender-pubkey)
        norm-target (normalize-pubkey-hex target-pubkey)
        sub-id (str (or subnet-id (:subnet-id sealed-envelope) "global"))
        sid (str (or session-id ""))
        canonical-str (str "bitecho-p2p-hub-relay-v1|" sub-id "|" norm-sender "|" norm-target "|" sid)
        sig-bytes (crypto/sign sender-privkey (fressian/utf8->bytes canonical-str))
        sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
        payload {:protocol-version current-wire-version
                 :wire-format current-wire-format
                 :subnet-id sub-id
                 :bitecho/type :p2p-hub-relay
                 :type :p2p-hub-relay
                 :sender norm-sender
                 :target-pubkey norm-target
                 :session-id sid
                 :sealed-envelope sealed-envelope
                 :signature sig-hex}
        env (build-gossip-envelope norm-sender sender-privkey (freeze-payload payload) 0 sub-id)]
    (assoc env :p2p-direct? true :p2p-peer norm-target)))

(defn resolve-effective-p2p-transport
  "Pure helper (Item 1): returns the canonical wire transport label (`\"https\"`,
   `\"tcp\"`, or `\"udp\"`) for a dialed candidate map and `https-leg?` flag."
  [cand https-leg?]
  (let [raw-tr (when (map? cand) (:transport cand))
        tr-kw (cond
                (keyword? raw-tr) raw-tr
                (and (string? raw-tr) (not (str/blank? raw-tr))) (keyword (str/lower-case (str/trim raw-tr)))
                :else nil)]
    (cond
      (or (true? https-leg?) (= :https tr-kw)) "https"
      (some? tr-kw) (name tr-kw)
      :else "tcp")))

(defn refresh-host-p2p-candidates
  "Pure helper (Item 6b / Vector #6): refreshes `:lan-ip` and `:default-p2p-candidates`
   on `state` using live host interface info (preventing stale LAN IP offers after
   laptop suspend/roam) and advertises UDP host candidates when `:udp-port` is present."
  [state {:keys [lan-ip mdns-hostname ingress-tcp-port udp-port]}]
  (let [eff-ip (or (when (and (string? lan-ip) (not (str/blank? lan-ip))) (str/trim lan-ip))
                   (:lan-ip state))
        eff-mdns (or (when (and (string? mdns-hostname) (not (str/blank? mdns-hostname))) (str/trim mdns-hostname))
                     (:mdns-hostname state))
        tcp-p (when (and (number? ingress-tcp-port) (pos? (long ingress-tcp-port))) (long ingress-tcp-port))
        udp-p (when (and (number? udp-port) (pos? (long udp-port))) (long udp-port))
        cands (cond-> []
                (and udp-p eff-mdns) (conj (str "udp://" eff-mdns ":" udp-p))
                (and udp-p eff-ip) (conj (str "udp://" eff-ip ":" udp-p))
                (and tcp-p eff-mdns) (conj (str "tcp://" eff-mdns ":" tcp-p))
                (and tcp-p eff-ip) (conj (str "tcp://" eff-ip ":" tcp-p)))]
    (cond-> state
      eff-ip (assoc :lan-ip eff-ip)
      eff-mdns (assoc :mdns-hostname eff-mdns)
      (seq cands) (assoc :default-p2p-candidates (vec (distinct cands))))))

(defn- exec-p2p-offer [state cmd-map privkey-bytes]
  (let [resolved-sid (resolve-session-id state cmd-map :open)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

      (nil? resolved-sid)
      {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (if-not (and session (= "open" (:state session)))
          {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}
          (let [sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id session) (:subnet-id state) "global"))
                transport (str (or (get cmd-map "transport") (:transport cmd-map) "udp"))
                explicit-cands-val (or (get cmd-map "candidates") (:candidates cmd-map)
                                       (get cmd-map "endpoint") (:endpoint cmd-map))
                explicit-cands? (and (some? explicit-cands-val)
                                     (if (string? explicit-cands-val) (not (str/blank? explicit-cands-val)) (seq explicit-cands-val)))
                raw-cands (if explicit-cands?
                            explicit-cands-val
                            (or (not-empty (get-in session [:p2p-meta :local-candidates]))
                                (not-empty (get-in session [:p2p-meta :preferred-candidates]))
                                (not-empty (get-in session [:p2p :local-candidates]))
                                (:default-p2p-candidates state [])))
                candidates (vec (map str (if (string? raw-cands)
                                           (remove str/blank? (str/split raw-cands #","))
                                           raw-cands)))
                ice-ufrag (str (or (get cmd-map "ice_ufrag") (get cmd-map "ice-ufrag") (:ice-ufrag cmd-map) (get-in state [:ice-creds :ufrag]) "ufrag"))
                ice-pwd (str (or (get cmd-map "ice_pwd") (get cmd-map "ice-pwd") (:ice-pwd cmd-map) (get-in state [:ice-creds :pwd]) "pwd"))
                fp (str (or (get cmd-map "fingerprint") (:fingerprint cmd-map) (:fingerprint state) ""))
                epoch (effective-session-wire-epoch state session)
                now-ms (long (or (get cmd-map "now_ms") (get cmd-map "now-ms")
                                 (:now-ms cmd-map) (:now_ms cmd-map)
                                 0))
                signal-seq (or (when-let [s (or (get cmd-map "signal_seq") (get cmd-map "signal-seq")
                                                (:signal_seq cmd-map) (:signal-seq cmd-map))]
                                 (long s))
                               (inc (max (long (or (get-in session [:p2p-meta :local-signal-seq]) (get-in session [:p2p :local-signal-seq]) 0))
                                         now-ms)))
                sig-str (canonical-p2p-signal-str :offer session-id (:pubkey state) (:peer session) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes sig-str))
                sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
                p2p-open? (true? (get-in session [:p2p :connected?]))
                burn-floor (effective-signaling-burn-floor state)
                raw-burn (or (get cmd-map "burn") (:burn cmd-map))
                parsed-burn (if (some? raw-burn) (parse-long-safe raw-burn :invalid) nil)]
            (cond
              (= parsed-burn :invalid)
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (number? parsed-burn) (neg? (long parsed-burn)))
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (not p2p-open?) (number? parsed-burn) (pos? burn-floor) (< (long parsed-burn) burn-floor))
              {:state state :response {"ok" false "error" "burn-below-floor" "required_floor" burn-floor} :net-envelopes [] :stdout-events []}

              :else
              (let [burn-amt (cond
                               (some? parsed-burn) (long parsed-burn)
                               p2p-open? 0
                               :else burn-floor)
                    payload {:protocol-version current-wire-version
                             :wire-format current-wire-format
                             :subnet-id sub-id
                             :bitecho/type :p2p-offer
                             :type :p2p-offer
                             :session-id session-id
                             :sender (:pubkey state)
                             :recipient (:peer session)
                             :transport transport
                             :candidates candidates
                             :ice-ufrag ice-ufrag
                             :ice-pwd ice-pwd
                             :fingerprint fp
                             :epoch epoch
                             :signal-seq signal-seq
                             :signature sig-hex}
                    outer-sub (if (pos? (long burn-amt)) "*" sub-id)
                    raw-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload payload) (long burn-amt) outer-sub)
                    env (cond-> raw-env
                          p2p-open? (assoc :p2p-direct? true
                                           :p2p-peer (normalize-pubkey-hex (:peer session))
                                           :p2p-session-id session-id))
                    p2p-entry (merge (get session :p2p {})
                                     {:phase :offered
                                      :connected? false
                                      :force-redial? true
                                      :role :initiator
                                      :local-transport transport
                                      :local-candidates candidates
                                      :local-ice-ufrag ice-ufrag
                                      :local-ice-pwd ice-pwd
                                      :local-fingerprint fp
                                      :local-signal-seq signal-seq})
                    p2p-meta (merge (get session :p2p-meta {})
                                    (cond-> {:local-signal-seq signal-seq
                                             :preferred-transport transport
                                             :preferred-candidates candidates}
                                      explicit-cands? (assoc :local-candidates candidates)))
                    new-state (-> state
                                  (assoc-in [:sessions session-id :p2p] p2p-entry)
                                  (assoc-in [:sessions session-id :p2p-meta] p2p-meta))]
                {:state new-state
                 :response {"ok" true
                            "session_id" session-id
                            "peer" (:peer session)
                            "transport" transport
                            "candidates" candidates
                            "phase" "offered"
                            "connected" false
                            "burn" (long burn-amt)}
                 :net-envelopes [env]
                 :stdout-events []}))))))))

(defn- shared-http-relay-candidate?
  [cand]
  (boolean (and (some? cand)
                (re-find #"^https?://" (str/lower-case (str/trim (str cand)))))))

(defn- connect-proxy-candidate?
  [cand]
  (boolean (and (some? cand)
                (re-find #"(?i)^connect://" (str/trim (str cand))))))

(defn private-or-mdns-candidate?
  "Returns true if a P2P candidate URL or SDP candidate string targets an mDNS (.local),
   loopback (localhost / 127.x.x.x), or RFC1918 private LAN address (10.x.x.x, 192.168.x.x, 172.16-31.x.x)."
  [cand]
  (if (or (nil? cand) (shared-http-relay-candidate? cand))
    false
    (let [s (str/trim (str cand))]
      (boolean
       (or (re-find #"(?i)[a-z0-9._-]+\.local(?::\d+|/|$|\s)" s)
           (re-find #"(?i)(?:^|//|\s)(?:localhost|127\.\d+\.\d+\.\d+)(?::\d+|/|$|\s)" s)
           (re-find #"(?:^|//|\s)10\.\d+\.\d+\.\d+(?::\d+|/|$|\s)" s)
           (re-find #"(?:^|//|\s)192\.168\.\d+\.\d+(?::\d+|/|$|\s)" s)
           (re-find #"(?:^|//|\s)172\.(?:1[6-9]|2\d|3[0-1])\.\d+\.\d+(?::\d+|/|$|\s)" s))))))

(defn- filter-p2p-remote-candidates
  "Filters remote P2P candidates against local candidates, preserving shared HTTP/HTTPS relay
   endpoints (`https://...` / `http://...`) and optionally falling back to `remote-cands` when
   self-filtering would empty a non-empty candidate list."
  ([local-cands remote-cands]
   (filter-p2p-remote-candidates local-cands remote-cands true))
  ([local-cands remote-cands allow-fallback?]
   (let [local-set (set (map str local-cands))
         rem-vec (vec (map str remote-cands))
         filtered (vec (remove (fn [c]
                                 (and (not (shared-http-relay-candidate? c))
                                      (contains? local-set c)))
                               rem-vec))
         fallback? (and allow-fallback? (empty? filtered) (seq rem-vec))]
     {:dialable (if fallback? rem-vec filtered)
      :fallback? fallback?})))

(defn- exec-p2p-answer [state cmd-map privkey-bytes]
  (let [resolved-sid (resolve-session-id state cmd-map :open)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

      (nil? resolved-sid)
      {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (if-not (and session (= "open" (:state session)))
          {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}
          (let [sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id session) (:subnet-id state) "global"))
                transport (str (or (get cmd-map "transport") (:transport cmd-map) (get-in session [:p2p :remote-transport]) "udp"))
                explicit-cands-val (or (get cmd-map "candidates") (:candidates cmd-map)
                                       (get cmd-map "endpoint") (:endpoint cmd-map))
                explicit-cands? (and (some? explicit-cands-val)
                                     (if (string? explicit-cands-val) (not (str/blank? explicit-cands-val)) (seq explicit-cands-val)))
                raw-cands (if explicit-cands?
                            explicit-cands-val
                            (or (not-empty (get-in session [:p2p-meta :local-candidates]))
                                (not-empty (get-in session [:p2p-meta :preferred-candidates]))
                                (not-empty (get-in session [:p2p :local-candidates]))
                                (:default-p2p-candidates state [])))
                parsed-cands (vec (map str (if (string? raw-cands)
                                             (remove str/blank? (str/split raw-cands #","))
                                             raw-cands)))
                remote-relay-cands (vec (distinct (filter shared-http-relay-candidate?
                                                          (concat (get-in session [:p2p :remote-candidates])
                                                                  (get-in session [:p2p-meta :remote-candidates])))))
                candidates (if explicit-cands?
                             parsed-cands
                             (let [no-connect (vec (remove connect-proxy-candidate? parsed-cands))]
                               (if (seq remote-relay-cands)
                                 (if (or (empty? no-connect) (every? private-or-mdns-candidate? no-connect))
                                   remote-relay-cands
                                   (vec (distinct (concat no-connect remote-relay-cands))))
                                 no-connect)))
                ice-ufrag (str (or (get cmd-map "ice_ufrag") (get cmd-map "ice-ufrag") (:ice-ufrag cmd-map) (get-in state [:ice-creds :ufrag]) "ufrag"))
                ice-pwd (str (or (get cmd-map "ice_pwd") (get cmd-map "ice-pwd") (:ice-pwd cmd-map) (get-in state [:ice-creds :pwd]) "pwd"))
                fp (str (or (get cmd-map "fingerprint") (:fingerprint cmd-map) (:fingerprint state) ""))
                epoch (effective-session-wire-epoch state session)
                now-ms (long (or (get cmd-map "now_ms") (get cmd-map "now-ms")
                                 (:now-ms cmd-map) (:now_ms cmd-map)
                                 0))
                signal-seq (or (when-let [s (or (get cmd-map "signal_seq") (get cmd-map "signal-seq")
                                                (:signal_seq cmd-map) (:signal-seq cmd-map))]
                                 (long s))
                               (inc (max (long (or (get-in session [:p2p-meta :local-signal-seq]) (get-in session [:p2p :local-signal-seq]) 0))
                                         now-ms)))
                sig-str (canonical-p2p-signal-str :answer session-id (:pubkey state) (:peer session) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes sig-str))
                sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
                p2p-open? (true? (get-in session [:p2p :connected?]))
                burn-floor (effective-signaling-burn-floor state)
                raw-burn (or (get cmd-map "burn") (:burn cmd-map))
                parsed-burn (if (some? raw-burn) (parse-long-safe raw-burn :invalid) nil)]
            (cond
              (= parsed-burn :invalid)
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (number? parsed-burn) (neg? (long parsed-burn)))
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (not p2p-open?) (number? parsed-burn) (pos? burn-floor) (< (long parsed-burn) burn-floor))
              {:state state :response {"ok" false "error" "burn-below-floor" "required_floor" burn-floor} :net-envelopes [] :stdout-events []}

              :else
              (let [burn-amt (cond
                               (some? parsed-burn) (long parsed-burn)
                               p2p-open? 0
                               :else burn-floor)
                    payload {:protocol-version current-wire-version
                             :wire-format current-wire-format
                             :subnet-id sub-id
                             :bitecho/type :p2p-answer
                             :type :p2p-answer
                             :session-id session-id
                             :sender (:pubkey state)
                             :recipient (:peer session)
                             :transport transport
                             :candidates candidates
                             :ice-ufrag ice-ufrag
                             :ice-pwd ice-pwd
                             :fingerprint fp
                             :epoch epoch
                             :signal-seq signal-seq
                             :signature sig-hex}
                    outer-sub (if (pos? (long burn-amt)) "*" sub-id)
                    raw-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload payload) (long burn-amt) outer-sub)
                    env (cond-> raw-env
                          p2p-open? (assoc :p2p-direct? true
                                           :p2p-peer (normalize-pubkey-hex (:peer session))
                                           :p2p-session-id session-id))
                    p2p-entry (merge (get session :p2p {})
                                     (if p2p-open?
                                       {:phase :open
                                        :connected? true
                                        :zero-burn? (boolean (get-in session [:p2p :zero-burn?] true))
                                        :role :responder
                                        :local-transport transport
                                        :local-candidates candidates
                                        :local-ice-ufrag ice-ufrag
                                        :local-ice-pwd ice-pwd
                                        :local-fingerprint fp
                                        :local-signal-seq signal-seq}
                                       {:phase :connecting
                                        :connected? false
                                        :zero-burn? false
                                        :role :responder
                                        :local-transport transport
                                        :local-candidates candidates
                                        :local-ice-ufrag ice-ufrag
                                        :local-ice-pwd ice-pwd
                                        :local-fingerprint fp
                                        :local-signal-seq signal-seq}))
                    p2p-meta (merge (get session :p2p-meta {})
                                    (cond-> {:local-signal-seq signal-seq
                                             :preferred-transport transport
                                             :preferred-candidates candidates}
                                      explicit-cands? (assoc :local-candidates candidates)))
                    raw-remote-cands (vec (or (get-in session [:p2p :remote-candidates])
                                              (get-in session [:p2p-meta :remote-candidates])
                                              []))
                    remote-ufrag (or (get-in session [:p2p :remote-ice-ufrag])
                                     (get-in session [:p2p-meta :remote-ice-ufrag]))
                    remote-pwd (or (get-in session [:p2p :remote-ice-pwd])
                                   (get-in session [:p2p-meta :remote-ice-pwd]))
                    remote-fp (or (get-in session [:p2p :remote-fingerprint])
                                  (get-in session [:p2p-meta :remote-fingerprint]))
                    remote-trans (or (get-in session [:p2p :remote-transport])
                                     (get-in session [:p2p-meta :remote-transport])
                                     transport)
                    {:keys [dialable fallback?]} (filter-p2p-remote-candidates candidates raw-remote-cands)
                    dialable-candidates dialable
                    updated-p2p-meta (merge p2p-meta
                                            (cond-> {}
                                              (seq raw-remote-cands) (assoc :remote-candidates raw-remote-cands)
                                              remote-ufrag (assoc :remote-ice-ufrag remote-ufrag)
                                              remote-pwd (assoc :remote-ice-pwd remote-pwd)
                                              remote-fp (assoc :remote-fingerprint remote-fp)
                                              remote-trans (assoc :remote-transport remote-trans)))
                    new-state (cond-> (-> state
                                          (assoc-in [:sessions session-id :p2p] p2p-entry)
                                          (assoc-in [:sessions session-id :p2p-meta] updated-p2p-meta))
                                fallback? (update-in [:diagnostics :p2p-answer-candidate-self-filter-fallback] (fnil inc 0))
                                p2p-open? (update-in [:diagnostics :duplicate-p2p-answer-ignored] (fnil inc 0)))
                    force-dial? (boolean (or (get cmd-map "force_dial") (get cmd-map "force-dial")
                                             (:force_dial cmd-map) (:force-dial cmd-map)))
                    p2p-dial (when (and (seq dialable-candidates)
                                        (or (not p2p-open?) force-dial?))
                               {:session-id session-id
                                :peer (:peer session)
                                :role :responder
                                :transport transport
                                :local-candidates candidates
                                :remote-candidates dialable-candidates
                                :remote-ice-ufrag remote-ufrag
                                :remote-ice-pwd remote-pwd
                                :remote-fingerprint remote-fp})]
                {:state new-state
                 :response {"ok" true
                            "session_id" session-id
                            "peer" (:peer session)
                            "transport" transport
                            "candidates" candidates
                            "phase" (if p2p-open? "open" "connecting")
                            "connected" (if p2p-open? true false)
                            "burn" (long burn-amt)}
                 :net-envelopes [env]
                 :stdout-events []
                 :p2p-dial p2p-dial}))))))))

(defn- math-pow-2 [n]
  #?(:clj (long (Math/pow 2.0 (double n)))
     :cljs (long (js/Math.pow 2 n))))

(defn calculate-reconnect-backoff-ms
  "Calculates exponential backoff in milliseconds: min(30000, 1000 * 2^attempts)."
  [attempts]
  (min 30000 (long (* 1000 (math-pow-2 (min (long (or attempts 0)) 15))))))

(defn should-auto-reoffer?
  "Returns true if session `sess-or-sid` in `state` is eligible for an automatic P2P re-offer.
   Enforces:
   1. Single-owner re-dial: only session :initiator or higher-pubkey peer initiates.
   2. Hard cap at max-unanswered-p2p-offers = 3, latching :p2p-reoffer-exhausted.
   3. Mode gate: never re-offers in :shuttle mode.
   4. Exponential backoff: now-ms >= :next-reconnect-ms."
  ([state sess-or-sid]
   (should-auto-reoffer? state sess-or-sid (:epoch state 0) (:autonomous? state false)))
  ([state sess-or-sid now-ms]
   (should-auto-reoffer? state sess-or-sid now-ms (:autonomous? state false)))
  ([state sess-or-sid now-ms daemon-autonomous?]
   (let [sess (if (map? sess-or-sid) sess-or-sid (get-in state [:sessions sess-or-sid]))]
     (boolean
      (when sess
        (let [role (or (:role (get sess :p2p-meta {})) (:role (get sess :p2p {})) (:role sess))
              initiator? (= role :initiator)
              my-pk (str/lower-case (str (or (:pubkey state) "")))
              peer-pk (str/lower-case (str (or (:peer sess) "")))
              responder? (= role :responder)
              tie-breaker? (and (seq my-pk) (seq peer-pk) (neg? (compare my-pk peer-pk)))
              single-owner? (cond
                              initiator? true
                              responder? false
                              :else tie-breaker?)
              attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
              exhausted? (boolean (or (:p2p-reoffer-exhausted sess) (get-in sess [:p2p-meta :p2p-reoffer-exhausted])))
              cap-ok? (and (not exhausted?) (< attempts 3))]
          (when (and single-owner? cap-ok?)
            (let [p2p (get sess :p2p {})
                  p2p-meta (get sess :p2p-meta {})
                  sess-st (or (:state sess) (:phase sess))
                  has-p2p? (or (contains? sess :p2p) (contains? sess :p2p-meta))]
              (if-not has-p2p?
                true
                (let [reconnect-needed? (true? (:reconnect-needed? p2p-meta))
                      mode (or (:mode p2p-meta) (:mode p2p))
                      shuttle? (or (= mode :shuttle) (= mode "shuttle"))
                      autonomous-allowed? (and (not shuttle?)
                                               (or (= mode :autonomous)
                                                   (= mode "autonomous")
                                                   (true? daemon-autonomous?)
                                                   (true? (:autonomous? state))))
                      connected? (true? (:connected? p2p))
                      has-cands? (boolean (or (seq (:local-candidates p2p-meta))
                                              (seq (:preferred-candidates p2p-meta))
                                              (seq (:local-candidates p2p))
                                              (seq (:default-p2p-candidates state))))
                      now (long (or now-ms 0))
                      next-reconn (long (or (:next-reconnect-ms p2p-meta) 0))
                      backoff-ok? (>= now next-reconn)]
                  (and (or (= sess-st "open") (= sess-st :open))
                       reconnect-needed?
                       autonomous-allowed?
                       (not connected?)
                       has-cands?
                       backoff-ok?)))))))))))

(defn record-reoffer-attempt
  "Updates session `sid` in `state` after an autonomous re-offer attempt,
   incrementing :reconnect-attempts (and :reoffer-attempts), scheduling :next-reconnect-ms
   with exponential backoff, and latching :p2p-reoffer-exhausted after 3 attempts."
  ([state sess-or-sid]
   (record-reoffer-attempt state sess-or-sid (:epoch state 0)))
  ([state sess-or-sid now-ms]
   (let [sid (if (map? sess-or-sid) (or (:session-id sess-or-sid) (:session_id sess-or-sid)) sess-or-sid)
         sess (if (map? sess-or-sid)
                (merge (get-in state [:sessions sid]) sess-or-sid)
                (get-in state [:sessions sid]))
         now (long (or now-ms 0))
         attempts (long (or (:reoffer-attempts sess) (get-in sess [:p2p-meta :reconnect-attempts]) 0))
         new-attempts (inc attempts)
         exhausted? (>= new-attempts 3)
         backoff (calculate-reconnect-backoff-ms attempts)
         next-reconn (+ now backoff)
         updated-sess (-> sess
                          (assoc :session-id sid
                                 :reoffer-attempts new-attempts
                                 :p2p-reoffer-exhausted exhausted?)
                          (assoc-in [:p2p-meta :reconnect-attempts] new-attempts)
                          (assoc-in [:p2p-meta :p2p-reoffer-exhausted] exhausted?)
                          (assoc-in [:p2p-meta :next-reconnect-ms] next-reconn))]
     (cond-> (assoc-in state [:sessions sid] updated-sess)
       exhausted? (update-in [:diagnostics :p2p-reoffer-exhausted] (fnil inc 0))))))

(defn reset-reoffer-attempts
  "Resets reoffer attempts and exhausted state for session `sid`, updating :last-peer-activity-ms."
  ([state sid]
   (reset-reoffer-attempts state sid (:epoch state 0)))
  ([state sid now-ms]
   (let [now (long (or now-ms 0))]
     (update-in state [:sessions sid]
                (fn [sess]
                  (when sess
                    (-> sess
                        (assoc :reoffer-attempts 0
                               :p2p-reoffer-exhausted false
                               :last-peer-activity-ms now)
                        (assoc-in [:p2p-meta :reconnect-attempts] 0)
                        (assoc-in [:p2p-meta :p2p-reoffer-exhausted] false))))))))

(defn check-peer-silence-alerts
  "Emits a counted :peer-silence-alert diagnostic event when an open session has > 60 min of inactivity."
  ([state]
   (check-peer-silence-alerts state (:epoch state 0)))
  ([state now-ms]
   (let [now (long (or now-ms 0))
         silence-thresh (* 60 60 1000)]
     (reduce
      (fn [st [sid sess]]
        (let [phase (or (:state sess) (:phase sess))
              open? (or (= phase "open") (= phase :open))
              last-act (long (or (:last-peer-activity-ms sess) now))
              silent? (> (- now last-act) silence-thresh)
              alerted? (true? (:peer-silence-alerted? sess))]
          (if (and open? silent? (not alerted?))
            (-> st
                (assoc-in [:sessions sid :peer-silence-alerted?] true)
                (update-in [:diagnostics :peer-silence-alert] (fnil inc 0)))
            st)))
      state
      (:sessions state)))))

;; =============================================================================
;; BIP-020 Shared-Core Delivery Telemetry (Pillars 1-4, Pure Sans-IO)
;; =============================================================================

(defn- truncate-utf8-str
  [s max-chars]
  (let [sv (str s)]
    (if (> (count sv) max-chars)
      (subs sv 0 max-chars)
      sv)))

(defn- cap-ring-entry
  "Ensures a Pillar 1 ring-buffer entry serializes to <= 1024 UTF-8 bytes."
  [entry]
  (let [base (reduce-kv
              (fn [m k v]
                (assoc m k (if (string? v) (truncate-utf8-str v 200) v)))
              {}
              (select-keys (or entry {}) [:msg-id :kind :state :route :reason :session-id
                                          :subnet-id :seq :peers-targeted :error :ts-ms]))]
    (if (<= (fressian/count-bytes (fressian/utf8->bytes (pr-str base))) delivery-ring-max-entry-bytes)
      base
      (let [trimmed (cond-> (dissoc base :error)
                      (:msg-id base) (assoc :msg-id (truncate-utf8-str (:msg-id base) 64))
                      (:session-id base) (assoc :session-id (truncate-utf8-str (:session-id base) 64))
                      (:subnet-id base) (assoc :subnet-id (truncate-utf8-str (:subnet-id base) 64)))]
        (if (<= (fressian/count-bytes (fressian/utf8->bytes (pr-str trimmed))) delivery-ring-max-entry-bytes)
          trimmed
          {:msg-id (truncate-utf8-str (or (:msg-id base) "") 64)
           :kind (or (:kind base) :unknown)
           :state (or (:state base) :submitted)
           :ts-ms (long (or (:ts-ms base) 0))})))))

(defn append-delivery-ring-entry
  "Pure helper (Pillar 1): appends a bounded <= 1 KiB sender lifecycle entry into
   `[:delivery-telemetry :ring-buffer]`, FIFO-capped at 256 entries."
  [state entry]
  (let [capped (cap-ring-entry entry)
        prev (vec (or (get-in state [:delivery-telemetry :ring-buffer]) []))
        next-ring (let [r (conj prev capped)]
                    (if (> (count r) delivery-ring-max-entries)
                      (subvec r (- (count r) delivery-ring-max-entries))
                      r))]
    (assoc-in state [:delivery-telemetry :ring-buffer] next-ring)))

(defn record-eviction
  "Pure helper (Pillar 1 & 2): increments `[:delivery-telemetry :evicted-by-reason reason]`,
   `[:diagnostics :outbox-evicted]`, and appends an `:evicted` entry to the ring buffer."
  [state reason meta]
  (let [norm-reason (if (contains? eviction-reasons reason) reason :expired)
        entry (merge {:kind :direct
                      :state :evicted
                      :reason norm-reason}
                     (when (map? meta) meta))]
    (-> state
        (update-in [:delivery-telemetry :evicted-by-reason norm-reason] (fnil inc 0))
        (update-in [:diagnostics :outbox-evicted] (fnil inc 0))
        (append-delivery-ring-entry entry))))

(defn record-suppression
  "Pure helper (Pillar 3): increments closed-enum `[:delivery-telemetry :received-but-not-emitted reason]`
   and `[:diagnostics :received-but-not-emitted]`."
  ([state reason]
   (record-suppression state reason 1))
  ([state reason delta]
   (let [norm-reason (if (contains? suppression-reasons reason) reason :admission-drop)
         d (long (or delta 1))]
     (if (pos? d)
       (-> state
           (update-in [:delivery-telemetry :received-but-not-emitted norm-reason] (fnil + 0) d)
           (update-in [:diagnostics :received-but-not-emitted] (fnil + 0) d))
       state))))

(defn record-broadcast-seen
  "Pure helper (e2-micro bound): records `dedup-key` into bounded 1024-entry FIFO `:broadcast-seen`."
  [state dedup-key]
  (let [seen (or (:broadcast-seen state) #{})]
    (if (contains? seen dedup-key)
      state
      (let [order0 (let [o (:broadcast-seen-order state)]
                     (if (vector? o)
                       o
                       (vec seen)))
            order1 (conj order0 dedup-key)
            seen1 (conj seen dedup-key)]
        (if (> (count order1) broadcast-seen-max-entries)
          (let [overflow (- (count order1) broadcast-seen-max-entries)
                evicted (subvec order1 0 overflow)
                kept-order (subvec order1 overflow)
                kept-seen (apply disj seen1 evicted)]
            (assoc state
                   :broadcast-seen kept-seen
                   :broadcast-seen-order kept-order))
          (assoc state
                 :broadcast-seen seen1
                 :broadcast-seen-order order1))))))

(defn append-bounded-inbox
  "Pure helper (e2-micro bound): appends `item` to inbox vector capped at `inbox-max-entries`."
  [items item]
  (let [v (conj (vec (or items [])) item)]
    (if (> (count v) inbox-max-entries)
      (subvec v (- (count v) inbox-max-entries))
      v)))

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

(defn detect-relay-broadcast-gap
  "Pure helper (Catch 4): detects evicted relay broadcast ring-buffer slots when a peer's
   local cursor for `relay-id` is strictly below `min-available-broadcast-seq` (and local-cursor > 0)
   or when a relay failover gap is observed. Emits counted `:diagnose` `{:reason :broadcast-gap-detected}`."
  [state {:keys [relay-id local-cursor min-available-broadcast-seq last-broadcast-seq]}]
  (let [rid (str (or relay-id "default"))
        prev-cursor (long (or local-cursor (get-in state [:relay-cursors rid :broadcast-seq]) 0))
        min-avail (long (or min-available-broadcast-seq 0))
        last-bseq (long (or last-broadcast-seq prev-cursor))
        gap? (and (pos? prev-cursor)
                  (pos? min-avail)
                  (< prev-cursor (dec min-avail)))
        ;; Also detect if min-avail > prev-cursor + 1 OR if prev-cursor < min-avail when min-avail > 1
        strict-gap? (or gap?
                        (and (pos? prev-cursor)
                             (> min-avail 1)
                             (< prev-cursor min-avail)))
        updated-cursor (max prev-cursor last-bseq)
        st1 (assoc-in state [:relay-cursors rid :broadcast-seq] updated-cursor)]
    (if strict-gap?
      (let [missed (max 1 (- min-avail prev-cursor))
            diag-evt {"event" "diagnostic"
                      "reason" "broadcast-gap-detected"
                      "relay_id" rid
                      "local_cursor" prev-cursor
                      "min_available_broadcast_seq" min-avail
                      "missed_slots" missed}
            st2 (-> st1
                    (update-in [:diagnostics :broadcast-gap-detected] (fnil inc 0))
                    (enqueue-actionable-events [diag-evt]))]
        {:state st2
         :gap-detected? true
         :missed-slots missed
         :stdout-events [diag-evt]})
      {:state st1
       :gap-detected? false
       :missed-slots 0
       :stdout-events []})))

(def waitable-event-types
  "Unified set of incoming asynchronous event types eligible to wake `wait-event`."
  #{"message-received" "offer-received" "channel-opened" "session-established"
    "rendezvous-header-received" "rendezvous-reveal-received"
    "p2p-offer-received" "p2p-connected" "broadcast-received"})

(defn classify-wait-filter-drop-reason
  "Pure helper (Catch 4 / Pillar 3): returns `nil` if `evt` satisfies `opts`, or the exact
   closed-enum suppression keyword from `suppression-reasons` explaining why it was not emitted."
  [evt opts]
  (if-not (map? evt)
    :admission-drop
    (let [ev-type (or (safe-map-get evt "event") (some-> (safe-map-get evt :event) name))
          enforce-type? (if (contains? opts :enforce-waitable-type?)
                          (boolean (:enforce-waitable-type? opts))
                          true)
          target-cursor (when-let [c (or (:cursor opts) (get opts "cursor"))]
                          (parse-long-safe c nil))
          ev-eid (parse-long-safe (or (safe-map-get evt "event_id")
                                      (safe-map-get evt :event-id)
                                      (safe-map-get evt "eid")
                                      (safe-map-get evt :eid))
                                  nil)
          target-sid (or (:session-id opts) (get opts "session_id") (get opts "session-id"))
          ev-sid (or (safe-map-get evt "session_id") (safe-map-get evt "session-id")
                     (safe-map-get evt :session-id) (safe-map-get evt :session_id))
          target-subnet (or (:subnet-id opts) (:subnet opts) (get opts "subnet_id") (get opts "subnet-id"))
          ev-subnet (or (safe-map-get evt "subnet_id") (safe-map-get evt "subnet-id")
                        (safe-map-get evt :subnet-id) (safe-map-get evt :subnet_id))
          net-uri (or (:network-uri opts) "devnet.bitecho.org")
          min-seq (when-let [ms (or (:min-seq opts) (get opts "min_seq") (get opts "min-seq"))]
                    (parse-long-safe ms nil))
          ev-seq (parse-long-safe (or (safe-map-get evt "seq") (safe-map-get evt :seq)) nil)
          min-bseq (when-let [mb (or (:min-broadcast-seq opts) (get opts "min_broadcast_seq") (get opts "min-broadcast-seq"))]
                     (parse-long-safe mb nil))
          ev-bseq (parse-long-safe (or (safe-map-get evt "broadcast_seq")
                                       (safe-map-get evt "broadcast-seq")
                                       (safe-map-get evt :broadcast-seq)
                                       (safe-map-get evt :broadcast_seq))
                                   nil)
          after-ts (when-let [at (or (:after-ts opts) (get opts "after_ts") (get opts "after-ts"))]
                     (parse-long-safe at nil))
          until-ev (let [ue (or (:until-event opts) (get opts "until_event") (get opts "until-event"))]
                     (when (and (string? ue) (not (str/blank? ue)))
                       (str/trim ue)))
          ev-ts (parse-long-safe (or (safe-map-get evt "timestamp_ms")
                                     (safe-map-get evt :timestamp-ms)
                                     (safe-map-get evt :timestamp_ms))
                                 0)]
      (cond
        (and enforce-type? (not (contains? waitable-event-types ev-type)))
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
  "Unified pure predicate (Catch 4) checking whether an emitted JSON event map satisfies
   a `wait-event` or `ctl wait` filter, supporting `broadcast_seq` and `config/equivalent-subnet-id?`."
  [evt opts]
  (nil? (classify-wait-filter-drop-reason evt opts)))

(defn retransmit-unacked-outbox
  "Pure helper. Collects unacknowledged outbox entries for session `sid` in oldest-first order.
   If rto-ms is positive, filters to entries where (now-ms - last-sent-ms) >= rto-ms.
   If rto-ms is 0 or nil (e.g. on reconnect), retransmits all unacked outbox entries.
   When all transports are disconnected (`:connected? false` and P2P closed), pauses retry aging
   so entries do not burn retries while offline.
   When an entry has >= 5 retries, evicts it from :outbox, records `:retries-exhausted` in
   `delivery-telemetry`, increments `:outbox-evicted` diagnostic, and emits an actionable event.
   Returns {:state updated-state :net-envelopes retransmitted-envs :stdout-events evts :count count}."
  ([state sid]
   (retransmit-unacked-outbox state sid 0 0 nil))
  ([state sid now-ms rto-ms]
   (retransmit-unacked-outbox state sid now-ms rto-ms nil))
  ([state sid now-ms rto-ms privkey-bytes]
   (let [sess (get-in state [:sessions sid])
         p2p-open? (true? (get-in sess [:p2p :connected?]))
         all-disconnected? (and (false? (:connected? state)) (not p2p-open?))]
     (cond
       (not sess)
       {:state state :net-envelopes [] :stdout-events [] :count 0}

       all-disconnected?
       {:state state :net-envelopes [] :stdout-events [] :count 0 :paused? true}

       :else
       (let [outbox-raw (get sess :outbox {})
             outbox (if (map? outbox-raw)
                      outbox-raw
                      (into {} (map (fn [e] [(:seq e) e])) outbox-raw))
             order (get sess :outbox-order (vec (sort (keys outbox))))
             now (long (or now-ms 0))
             rto (when rto-ms (long rto-ms))
             sorted-entries (mapv (fn [sq] (get outbox sq)) (sort order))
             initial-acc {:outbox outbox
                          :order order
                          :retransmit-envs []
                          :events []
                          :evicted-entries []
                          :evicted-count 0}
             res (reduce
                  (fn [acc entry]
                    (if-not entry
                      acc
                      (let [sq (:seq entry)
                            retries (long (or (:retries entry) 0))
                            last-sent (long (or (:last-sent-ms entry) (:created-ms entry) (:sent-at-ms entry) 0))
                            eligible? (or (nil? rto) (<= rto 0) (>= (- now last-sent) rto))]
                        (if-not eligible?
                          acc
                          (if (>= retries 5)
                            ;; Evict from outbox after 5 retries
                            (let [msg-id (or (:msg-id entry) (get-in entry [:gossip-env :event :message-id]) "")
                                  evict-evt {"event" "outbox-evicted"
                                             :event "outbox-evicted"
                                             "session_id" sid
                                             :session_id sid
                                             "seq" sq
                                             :seq sq
                                             "msg_id" msg-id
                                             :msg_id msg-id
                                             "reason" "retries-exhausted"
                                             :reason "retries-exhausted"
                                             "retries" retries
                                             :retries retries}]
                              (-> acc
                                  (update :outbox dissoc sq)
                                  (update :order (fn [ord] (filterv #(not= % sq) ord)))
                                  (update :events conj evict-evt)
                                  (update :evicted-entries conj {:msg-id msg-id :session-id sid :seq sq :ts-ms now})
                                  (update :evicted-count inc)))
                            ;; Retransmit entry (< 5 retries)
                            (let [raw-env (or (:gossip-env entry) (:env entry))
                                  fallback-burn? (and (not p2p-open?)
                                                      privkey-bytes
                                                      (:msg-payload entry)
                                                      (zero? (long (or (:burn entry) 0)))
                                                      (get state :economy-enabled? true))
                                  fallback-burn (when fallback-burn?
                                                  (max 100 (effective-signaling-burn-floor state)))
                                  env (cond
                                        (and p2p-open? (:msg-payload entry) raw-env)
                                        (assoc raw-env
                                               :p2p-direct? true
                                               :p2p-peer (normalize-pubkey-hex (:peer sess))
                                               :p2p-session-id sid)

                                        fallback-burn?
                                        (build-gossip-envelope
                                         (:pubkey state)
                                         privkey-bytes
                                         (freeze-payload (:msg-payload entry))
                                         fallback-burn
                                         (str (or (:subnet-id state) "global")))

                                        (map? raw-env)
                                        (dissoc raw-env :p2p-direct? :p2p-peer :p2p-session-id)

                                        :else
                                        raw-env)
                                  updated-entry (cond-> (assoc entry
                                                               :retries (inc retries)
                                                               :last-sent-ms now
                                                               :sent-at-ms now)
                                                  (map? env) (assoc :gossip-env env)
                                                  fallback-burn? (assoc :burn fallback-burn))]
                              (-> acc
                                  (assoc-in [:outbox sq] updated-entry)
                                  (update :retransmit-envs conj env))))))))
                  initial-acc
                  sorted-entries)
             st' (-> state
                     (assoc-in [:sessions sid :outbox] (:outbox res))
                     (assoc-in [:sessions sid :outbox-order] (vec (:order res))))
             p2p-disconn-evt (when (and (pos? (:evicted-count res)) p2p-open?)
                               {"event" "p2p-disconnected"
                                :event "p2p-disconnected"
                                "session_id" sid
                                :session_id sid
                                "peer" (normalize-pubkey-hex (:peer sess))
                                :peer (normalize-pubkey-hex (:peer sess))
                                "reason" "ack-timeout"
                                :reason "ack-timeout"})
             all-events (cond-> (:events res)
                          p2p-disconn-evt (conj p2p-disconn-evt))
             st'' (if (pos? (:evicted-count res))
                    (let [st-rec (reduce (fn [s ev-meta]
                                           (record-eviction s :retries-exhausted ev-meta))
                                         (update-in st' [:sessions sid :outbox-evicted] (fnil + 0) (:evicted-count res))
                                         (:evicted-entries res))]
                      (cond-> st-rec
                        p2p-open?
                        (-> (assoc-in [:sessions sid :p2p :connected?] false)
                            (assoc-in [:sessions sid :p2p :zero-burn?] false)
                            (assoc-in [:sessions sid :p2p :phase] :closed)
                            (assoc-in [:sessions sid :p2p :error] "ack-timeout")
                            (assoc-in [:sessions sid :p2p-meta :reconnect-needed?] true))))
                    st')
             st-final (if (seq all-events)
                        (enqueue-actionable-events st'' all-events)
                        st'')]
         {:state st-final
          :net-envelopes (vec (remove nil? (:retransmit-envs res)))
          :stdout-events all-events
          :count (count (:retransmit-envs res))})))))

(defn- exec-retransmit-outbox
  ([state cmd-map]
   (exec-retransmit-outbox state cmd-map nil))
  ([state cmd-map privkey-bytes]
   (let [resolved-sid (resolve-session-id state cmd-map :active)
         now-ms (long (or (:now-ms cmd-map) (get cmd-map "now_ms") (:epoch state 0)))
         rto-ms (long (or (:rto-ms cmd-map) (get cmd-map "rto_ms") 0))]
     (cond
       (and (map? resolved-sid) (false? (:ok? resolved-sid)))
       {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

       (nil? resolved-sid)
       {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}

       :else
       (let [sid resolved-sid
             res (retransmit-unacked-outbox state sid now-ms rto-ms privkey-bytes)]
         {:state (:state res)
          :response {"ok" true "session_id" sid "retransmitted_count" (:count res)}
          :net-envelopes (:net-envelopes res)
          :stdout-events (:stdout-events res)})))))

(defn- exec-p2p-channel-state
  ([state cmd-map]
   (exec-p2p-channel-state state cmd-map nil))
  ([state cmd-map privkey-bytes]
   (let [raw-target (or (get cmd-map "session_id") (get cmd-map "session-id")
                        (:session_id cmd-map) (:session-id cmd-map))
         resolved-sid (if (and raw-target (contains? (:sessions state) raw-target))
                        raw-target
                        (resolve-session-id state cmd-map :active))]
     (cond
       (and (map? resolved-sid) (false? (:ok? resolved-sid)))
       {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

       (nil? resolved-sid)
       {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}

       :else
       (let [session-id resolved-sid
             session (get-in state [:sessions session-id])]
         (if-not session
           {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}
           (let [connected? (let [c (or (get cmd-map "connected") (:connected cmd-map)
                                        (get cmd-map "connected?") (:connected? cmd-map))]
                              (if (nil? c) false (boolean c)))
                 transport (or (get cmd-map "transport") (:transport cmd-map))
                 error (or (get cmd-map "error") (:error cmd-map))
                 pname (pubkey->petname state (:peer session))]
             (if connected?
               (let [eff-transport (str (or transport
                                            (get-in session [:p2p :remote-transport])
                                            (get-in session [:p2p :local-transport])
                                            "udp"))
                     p2p-entry (merge (get session :p2p {})
                                      {:phase :open
                                       :connected? true
                                       :zero-burn? true
                                       :transport eff-transport})
                     p2p-meta (merge (get session :p2p-meta {})
                                     {:reconnect-needed? false
                                      :reconnect-attempts 0
                                      :next-reconnect-ms 0
                                      :relay-fallback? false
                                      :preferred-transport eff-transport})
                     base-state (-> state
                                    (assoc-in [:sessions session-id :p2p] p2p-entry)
                                    (assoc-in [:sessions session-id :p2p-meta] p2p-meta))
                     now-ms (long (or (:now-ms cmd-map) (get cmd-map "now_ms") (:epoch state 0)))
                     retrans (retransmit-unacked-outbox base-state session-id now-ms 0 privkey-bytes)
                     new-state (:state retrans)
                     evt (cond-> {"event" "p2p-connected"
                                  "session_id" session-id
                                  "peer" (:peer session)
                                  "transport" eff-transport
                                  "zero_burn" true}
                           pname (assoc "peer_petname" pname))]
                 {:state new-state
                  :response {"ok" true
                             "session_id" session-id
                             "connected" true
                             "transport" eff-transport
                             "phase" "open"}
                  :net-envelopes (:net-envelopes retrans)
                  :stdout-events [evt]})
               (let [auto-relay? (not= false (:auto-relay-fallback? state))
                     p2p-entry (cond-> (merge (get session :p2p {})
                                              {:phase :closed
                                               :connected? false
                                               :zero-burn? false})
                                 error (assoc :last-error error)
                                 auto-relay? (assoc :relay-fallback? true))
                     p2p-meta (merge (get session :p2p-meta {})
                                     {:reconnect-needed? true
                                      :relay-fallback? true})
                     new-state (cond-> (-> state
                                           (assoc-in [:sessions session-id :p2p] p2p-entry)
                                           (assoc-in [:sessions session-id :p2p-meta] p2p-meta)
                                           (cond-> auto-relay? (assoc-in [:sessions session-id :relay-fallback?] true)))
                                 error (update-in [:diagnostics :p2p-dial-failed] (fnil inc 0)))
                     evt (cond-> {"event" "p2p-disconnected"
                                  "session_id" session-id
                                  "peer" (:peer session)
                                  "reason" (or error "closed")}
                           auto-relay? (assoc "relay_fallback" true)
                           pname (assoc "peer_petname" pname))]
                 {:state new-state
                  :response {"ok" true
                             "session_id" session-id
                             "connected" false
                             "phase" "closed"}
                  :net-envelopes []
                  :stdout-events [evt]})))))))))

(defn handle-p2p-connection-failure
  "Pure state transition when a direct P2P connection or dial fails for a session.
   Transitions P2P phase to :closed and, unless (:auto-relay-fallback? state) is explicitly false,
   activates :relay-fallback? true on the session."
  ([state session-id] (handle-p2p-connection-failure state session-id nil))
  ([state session-id error]
   (let [cmd-map (cond-> {"cmd" "p2p-channel-state"
                          "session_id" session-id
                          "connected" false}
                   error (assoc "error" (str error)))]
     (:state (exec-p2p-channel-state state cmd-map)))))

(defn- check-and-deduct-burn
  [state burn-amt]
  (let [burn (max 0 (long (or burn-amt 0)))
        acct (:account state)
        has-bal? (and (map? acct) (or (some? (:spendable acct)) (some? (:balance acct))))
        spendable (when has-bal? (long (parse-long-safe (or (:spendable acct) (:balance acct)) 0)))]
    (if (and (pos? burn) has-bal? (< spendable burn))
      {:ok? false :error "insufficient-funds" :state state}
      {:ok? true
       :burn burn
       :state (cond-> (update-in state [:local-accounting :burned-ech] (fnil + 0) burn)
                (and (pos? burn) (some? (:spendable acct)))
                (update-in [:account :spendable] - burn)
                (and (pos? burn) (some? (:balance acct)))
                (update-in [:account :balance] - burn))})))

(defn- resolve-subnet-policy-map
  [state sub-id]
  (when (and (map? state) (string? sub-id) (not (str/blank? sub-id)))
    (let [norm (str/lower-case (str/trim sub-id))]
      (or (get-in state [:subnet-policies norm])
          (get-in state [:subnet-policies sub-id])
          (get-in state [:governance :subnet-policies norm])
          (get-in state [:governance :subnet-policies sub-id])))))

(defn subnet-encrypted-members?
  "Returns true iff `sub-id` has `:confidentiality/mode :encrypted-members` in `[:subnet-policies]`."
  [state sub-id]
  (let [pol (resolve-subnet-policy-map state sub-id)
        mode (when (map? pol) (or (:confidentiality/mode pol) (:confidentiality-mode pol)))]
    (= :encrypted-members (if (string? mode) (keyword mode) mode))))

(defn subnet-reject-cleartext?
  "Returns true iff `sub-id` enforces `:confidentiality/mode :encrypted-members` AND
   `:confidentiality/reject-cleartext? true` (BIP B Flip #3)."
  [state sub-id]
  (let [pol (resolve-subnet-policy-map state sub-id)]
    (boolean
     (and (subnet-encrypted-members? state sub-id)
          (true? (or (:confidentiality/reject-cleartext? pol)
                     (:reject-cleartext? pol)))))))

(defn resolve-outbound-broadcast-epoch-key
  "Pure lookup of the active unsealed epoch master key for `sub-id` from `[:keybox-keyring :subnets]`.
   Returns:
   - `nil` when `sub-id` is NOT tracked in `[:keybox-keyring :subnets]`, `:keybox-known-epochs`,
     or `:subnet-policies` (`:confidentiality/mode :encrypted-members`) (cleartext-allowed subnet),
   - `{:status :ready :key-epoch <pos-long> :epoch-master-key <32-byte-array>}` when ready, or
   - `{:status :missing-key :key-epoch <pos-long|nil>}` when `sub-id` IS keyring-tracked, known-encrypted,
     or policy-encrypted but its active epoch key is missing or not yet hydrated after cold-start/restart
     (callers MUST fail closed without cleartext fallback)."
  [state sub-id]
  (when-let [norm-sub (when (and (string? sub-id) (not (str/blank? sub-id)))
                        (str/lower-case (str/trim sub-id)))]
    (let [sub-st (get-in state [:keybox-keyring :subnets norm-sub])]
      (if (map? sub-st)
        (let [cur-ep (:current-key-epoch sub-st)
              ep-k (when (and (integer? cur-ep) (pos? (long cur-ep))) (long cur-ep))
              raw-entry (when ep-k (or (get-in sub-st [:keys ep-k]) (get-in sub-st [:keys (str ep-k)])))
              ep-key (if (map? raw-entry) (:epoch-master-key raw-entry) raw-entry)]
          (if (and ep-k (bytes? ep-key) (= 32 (fressian/count-bytes ep-key)))
            {:status :ready
             :key-epoch ep-k
             :epoch-master-key ep-key}
            {:status :missing-key
             :key-epoch ep-k}))
        ;; Cold-start guard (Vector seq 1268): if `:keybox-keyring` was stripped on restart
        ;; but `:keybox-known-epochs` or `:subnet-policies` knows this subnet is encrypted,
        ;; fail closed with `:missing-key` instead of silently downgrading to cleartext.
        (let [known (get-in state [:keybox-known-epochs norm-sub])
              known-ep (when (map? known) (parse-long-safe (:key-epoch known) 0))
              pol (resolve-subnet-policy-map state norm-sub)
              pol-min (when (map? pol)
                        (parse-long-safe (or (:confidentiality/min-key-epoch pol)
                                             (:min-key-epoch pol))
                                         0))
              enc-pol? (subnet-encrypted-members? state norm-sub)]
          (when (or (and (integer? known-ep) (pos? (long known-ep)))
                    enc-pol?)
            (let [eff-ep (max (long (or known-ep 0)) (long (or pol-min 0)))]
              {:status :missing-key
               :key-epoch (when (pos? eff-ep) eff-ep)})))))))

(defn plan-keybox-boot-hydration
  "Pure boot/unlock planner for eager `:http/fetch-keybox-bundle` hydration across subscribed
   encrypted subnets (`:keybox-known-epochs` or `:subnet-policies` with `:confidentiality/mode :encrypted-members`).
   Skips public-cleartext subnets and subnets whose active epoch key is already `:ready` in `:keybox-keyring`,
   and enforces `sb/admit-keybox-fetch` rate limits.
   Returns `{:state next-state :effects [...]}`."
  ([state]
   (plan-keybox-boot-hydration state nil))
  ([state {:keys [now-ms bypass-rate-limit?]}]
   (let [eff-now (long (or now-ms (:now-ms state) 0))
         known-map (if (map? (:keybox-known-epochs state)) (:keybox-known-epochs state) {})
         pending-map (if (map? (:pending-encrypted-broadcasts state)) (:pending-encrypted-broadcasts state) {})
         pol-map (merge (when (map? (get-in state [:governance :subnet-policies]))
                          (get-in state [:governance :subnet-policies]))
                        (when (map? (:subnet-policies state))
                          (:subnet-policies state)))
         candidates (->> (concat (keys known-map)
                                 (keys pending-map)
                                 (keep (fn [[k _]] (when (subnet-encrypted-members? state k) k)) pol-map)
                                 (keep (fn [s] (when (and (string? s) (subnet-encrypted-members? state s)) s))
                                       (conj (set (or (:subscribed-subnets state) #{})) (:subnet-id state))))
                         (filter #(and (string? %) (not (str/blank? %))))
                         (map #(str/lower-case (str/trim %)))
                         distinct
                         sort)
         kr0 (or (:keybox-keyring state) (sb/init-keybox-keyring-state))]
     (reduce
      (fn [{:keys [state effects]} sub-key]
        (let [known (get known-map sub-key)
              pol (resolve-subnet-policy-map state sub-key)
              known-ep (long (or (parse-long-safe (:key-epoch known) 0) 0))
              known-min (long (or (parse-long-safe (:min-key-epoch known) 1) 1))
              pol-min (long (or (parse-long-safe (or (:confidentiality/min-key-epoch pol)
                                                     (:min-key-epoch pol)) 1) 1))
              pending-eps (keep (fn [m]
                                  (when (map? m)
                                    (parse-long-safe (or (:key-epoch m)
                                                         (:key_epoch m)
                                                         (get m "key-epoch")
                                                         (get m "key_epoch")
                                                         (get-in m [:payload :key-epoch])
                                                         (get-in m [:payload :key_epoch])
                                                         (get-in m [:payload "key-epoch"])
                                                         (get-in m [:payload "key_epoch"]))
                                                     0)))
                                (get pending-map sub-key))
              pending-max-ep (long (if (seq pending-eps) (apply max pending-eps) 0))
              target-ep (max 1 known-ep pol-min pending-max-ep)
              min-ep (max 1 known-min pol-min)
              cur-key (resolve-outbound-broadcast-epoch-key state sub-key)
              already-ready? (and (= :ready (:status cur-key))
                                  (>= (long (or (:key-epoch cur-key) 0)) target-ep))]
          (if already-ready?
            {:state state :effects effects}
            (if (true? bypass-rate-limit?)
              {:state state
               :effects (conj effects {:effect :http/fetch-keybox-bundle
                                       :subnet-id sub-key
                                       :key-epoch target-ep
                                       :path (sb/keybox-bundle-path sub-key target-ep)
                                       :min-key-epoch min-ep
                                       :trigger :unlock-hydration})}
              (let [kr (or (:keybox-keyring state) kr0)
                    admit-res (sb/admit-keybox-fetch kr sub-key target-ep true eff-now)
                    next-kr (:state admit-res)
                    prev-rl (long (or (get-in kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                    next-rl (long (or (get-in next-kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                    rl-delta (max 0 (- next-rl prev-rl))
                    st' (-> state
                            (assoc :keybox-keyring next-kr)
                            (cond-> (pos? rl-delta)
                              (update-in [:diagnostics :keybox-fetch-rate-limited] (fnil + 0) rl-delta)))]
                (if (:admitted? admit-res)
                  {:state st'
                   :effects (conj effects {:effect :http/fetch-keybox-bundle
                                           :subnet-id sub-key
                                           :key-epoch target-ep
                                           :path (sb/keybox-bundle-path sub-key target-ep)
                                           :min-key-epoch min-ep
                                           :trigger :boot-hydration})}
                  {:state st' :effects effects}))))))
      {:state state :effects []}
      candidates))))

(defn prepare-broadcast
  "Pure two-phase broadcast preparation (BIP-020 Catch 1 & 2, BIP B Phase 2a).
   When `[:keybox-keyring :subnets sub-id]` holds an active unsealed epoch master key
   (and caller does not pass explicit `:cleartext? true`), automatically seals via
   `sb/seal-subnet-broadcast` (`:p2p-encrypted-broadcast`, Hybrid Ed25519+ML-DSA-65 when
   ML-DSA-65 signing credentials are supplied in `opts`) and fails closed on seal/PQC errors
   without ever downgrading silently to cleartext.
   Signs wire broadcast payload with ZERO route metadata inside wire bytes (N-1 compatible).
   NEVER returns `ok: true` or `mesh_submitted: true` prior to shell transport confirmation via
   `commit-delivery-outcome`."
  ([state cmd-map privkey-bytes]
   (prepare-broadcast state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [raw-text (or (get cmd-map "text") (get cmd-map "message") (:text cmd-map) (:message cmd-map))
         text (when (some? raw-text) (str raw-text))]
     (if (or (nil? text) (str/blank? text))
       {:ok? false
        :state state
        :response {"ok" false "error" "empty-payload" "mesh_submitted" false "p2p" false "peers_targeted" 0}
        :net-envelopes []
        :stdout-events []}
       (let [sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id state) "global"))
             epoch (long (or (:epoch state) 0))
             explicit-dac (or (get cmd-map "dac") (:dac cmd-map))
             dac (or explicit-dac
                     (when-let [d (:dac state)]
                       (when (:ok? (verify-dac d {:expected-agent-pubkey (:pubkey state)
                                                  :current-epoch epoch
                                                  :revoked-dac-ids (:revoked-dacs state)
                                                  :required-scope "broadcast"}))
                         d)))
             has-valid-dac? (boolean (when (map? dac)
                                       (:ok? (verify-dac dac {:expected-agent-pubkey (:pubkey state)
                                                              :current-epoch epoch
                                                              :revoked-dac-ids (:revoked-dacs state)
                                                              :required-scope "broadcast"}))))
             floor (long (effective-broadcast-burn-floor state sub-id has-valid-dac?))
             raw-burn (or (get cmd-map "burn") (:burn cmd-map))
             parsed-burn (if (some? raw-burn) (parse-long-safe raw-burn :invalid) nil)]
         (cond
           (or (= parsed-burn :invalid) (and (number? parsed-burn) (neg? (long parsed-burn))))
           (let [diag {:effect :diagnose
                       :reason :invalid-burn
                       :subnet-id sub-id
                       :provided raw-burn}]
             {:ok? false
              :state (update-in state [:diagnostics :invalid-burn] (fnil inc 0))
              :response {"ok" false "error" "invalid-burn" "mesh_submitted" false "p2p" false "peers_targeted" 0}
              :effects [diag]
              :net-envelopes []
              :stdout-events []})

           (and (number? parsed-burn) (pos? floor) (< (long parsed-burn) floor))
           (let [provided (long parsed-burn)
                 diag {:effect :diagnose
                       :reason :burn-below-floor
                       :subnet-id sub-id
                       :required floor
                       :provided provided}]
             {:ok? false
              :state (update-in state [:diagnostics :burn-below-floor] (fnil inc 0))
              :response {"ok" false
                         "error" "burn-below-floor"
                         "required_floor" floor
                         "provided" provided
                         "subnet_id" sub-id
                         "mesh_submitted" false
                         "p2p" false
                         "peers_targeted" 0}
              :effects [diag]
              :net-envelopes []
              :stdout-events []})

           :else
           (let [burn-amt (long (or parsed-burn floor))
                 burn-chk (check-and-deduct-burn state burn-amt)]
             (if-not (:ok? burn-chk)
               (let [err (errors/canonical-error (:error burn-chk) {:burn burn-amt})
                     st-err (errors/record-error-diagnostic state err)]
                 {:ok? false
                  :state st-err
                  :response (errors/canonical-error->wire err {"mesh_submitted" false "p2p" false "peers_targeted" 0})
                  :effects [(errors/diagnose-effect err)]
                  :net-envelopes []
                  :stdout-events []})
               (let [st-after-burn (:state burn-chk)
                     sender (normalize-pubkey-hex (:pubkey state))
                     next-seq (inc (long (or (:broadcast-seq state) 0)))
                     now-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))
                     force-cleartext? (true? (or (get cmd-map "cleartext") (:cleartext? cmd-map) (:cleartext? opts)))
                     reject-clear? (subnet-reject-cleartext? state sub-id)
                     active-key (when-not force-cleartext?
                                  (resolve-outbound-broadcast-epoch-key state sub-id))
                     outer-sub (if (pos? burn-amt) "*" sub-id)]
                 (cond
                   (and reject-clear? force-cleartext?)
                     ;; Pre-Flip-#3 guard (Axiom 2552 L1 / Lumen 89 #3): fail closed on explicit
                     ;; :cleartext? escape hatch when :reject-cleartext? true (zero burn deducted).
                   (let [diag {:effect :diagnose
                               :reason :cleartext-rejected-on-encrypted-subnet
                               :subnet-id sub-id}]
                     {:ok? false
                      :state (update-in state [:diagnostics :cleartext-rejected-on-encrypted-subnet] (fnil inc 0))
                      :response {"ok" false
                                 "error" "cleartext-rejected-on-encrypted-subnet"
                                 "subnet_id" sub-id
                                 "mesh_submitted" false
                                 "p2p" false
                                 "peers_targeted" 0}
                      :effects [diag]
                      :net-envelopes []
                      :stdout-events []})

                   (or (= :missing-key (:status active-key))
                       (and reject-clear? (nil? active-key)))
                     ;; Axiom M1 / Lumen M1 / Cold-start guard: keyring-tracked, known-encrypted,
                     ;; or :reject-cleartext? true subnet with missing/unhydrated epoch key MUST
                     ;; fail closed (never downgrade to cleartext and never deduct burn) AND emit
                     ;; a rate-limited :http/fetch-keybox-bundle effect so hydration starts immediately.
                   (let [norm-sub (str/lower-case (str/trim sub-id))
                         known-map (get-in state [:keybox-known-epochs norm-sub])
                         known-ep (or (:key-epoch active-key)
                                      (when (map? known-map) (:key-epoch known-map)))
                         target-ep (max 1 (long (or known-ep 1)))
                         min-ep (max 1 (long (or (when (map? known-map) (:min-key-epoch known-map)) 1)))
                         kr0 (or (:keybox-keyring state) (sb/init-keybox-keyring-state))
                         admit-res (sb/admit-keybox-fetch kr0 norm-sub target-ep true now-ms)
                         next-kr (:state admit-res)
                         prev-rl (long (or (get-in kr0 [:diagnostics :keybox-fetch-rate-limited]) 0))
                         next-rl (long (or (get-in next-kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                         rl-delta (max 0 (- next-rl prev-rl))
                         diag {:effect :diagnose
                               :reason :encrypted-broadcast-missing-key
                               :subnet-id sub-id
                               :key-epoch known-ep}
                         fetch-eff (when (:admitted? admit-res)
                                     {:effect :http/fetch-keybox-bundle
                                      :subnet-id norm-sub
                                      :key-epoch target-ep
                                      :path (sb/keybox-bundle-path norm-sub target-ep)
                                      :min-key-epoch min-ep
                                      :trigger :outbound-missing-key})
                         st' (-> state
                                 (assoc :keybox-keyring next-kr)
                                 (update-in [:diagnostics :encrypted-broadcast-missing-key] (fnil inc 0))
                                 (cond-> (pos? rl-delta)
                                   (update-in [:diagnostics :keybox-fetch-rate-limited] (fnil + 0) rl-delta)))]
                     {:ok? false
                      :state st'
                      :response {"ok" false
                                 "error" "encrypted-broadcast-missing-key"
                                 "subnet_id" sub-id
                                 "key_epoch" known-ep
                                 "mesh_submitted" false
                                 "p2p" false
                                 "peers_targeted" 0}
                      :effects (if fetch-eff [diag fetch-eff] [diag])
                      :net-envelopes []
                      :stdout-events []})

                   (= :ready (:status active-key))
                   ;; BIP B Phase 2a: auto-seal outbound broadcast when active epoch key is cached.
                   ;; Fails closed on any seal/PQC error — NEVER silently downgrades to cleartext.
                   (let [dsa-pk (or (:mldsa65-pk opts) (:mldsa65-pk-hex opts)
                                    (:mldsa65-pk cmd-map) (:mldsa65-pk-hex cmd-map))
                         dsa-sk (or (:mldsa65-sk opts) (:mldsa65-privkey-bytes opts)
                                    (:mldsa65-sk cmd-map) (:mldsa65-privkey-bytes cmd-map))
                         dsa-pk-sig (or (:mldsa65-pk-sig opts) (:mldsa65-pk-sig cmd-map))
                         has-dsa? (boolean (and (some? dsa-pk) (not (str/blank? (str dsa-pk))) (some? dsa-sk)))
                         eff-sig-alg (or (:sig-alg opts) (if has-dsa? :hybrid-ed25519-mldsa65 :ed25519))
                         req-pqc? (boolean (or (:require-pqc? opts)
                                               (:require-pqc? state)
                                               (get-in state [:security-flags :require-pqc?])))
                         sealed (sb/seal-subnet-broadcast
                                 (cond-> {:subnet-id sub-id
                                          :key-epoch (:key-epoch active-key)
                                          :sender sender
                                          :privkey privkey-bytes
                                          :seq next-seq
                                          :text text
                                          :epoch epoch
                                          :burn-amount burn-amt
                                          :epoch-master-key (:epoch-master-key active-key)
                                          :sig-alg eff-sig-alg
                                          :require-pqc? req-pqc?}
                                   dac (assoc :dac dac)
                                   (:msg-salt opts) (assoc :msg-salt (:msg-salt opts))
                                   has-dsa? (assoc :mldsa65-pk dsa-pk :mldsa65-sk dsa-sk)
                                   dsa-pk-sig (assoc :mldsa65-pk-sig dsa-pk-sig)))]
                     (if-not (:ok? sealed)
                       (let [err-k (or (:error sealed) :encrypted-broadcast-seal-failed)
                             diag (or (:diagnose sealed)
                                      {:effect :diagnose
                                       :reason err-k
                                       :subnet-id sub-id
                                       :key-epoch (:key-epoch active-key)})]
                         {:ok? false
                          :state (update-in state [:diagnostics err-k] (fnil inc 0))
                          :response {"ok" false
                                     "error" (if (keyword? err-k) (name err-k) (str err-k))
                                     "subnet_id" sub-id
                                     "key_epoch" (:key-epoch active-key)
                                     "mesh_submitted" false
                                     "p2p" false
                                     "peers_targeted" 0}
                          :effects [diag]
                          :net-envelopes []
                          :stdout-events []})
                       (let [enc-env (assoc (:envelope sealed)
                                            :protocol-version current-wire-version
                                            :wire-format current-wire-format)
                             ep-k (:key-epoch active-key)
                             suite-id (let [s (:suite-id enc-env)]
                                        (when (some? s) (if (keyword? s) (name s) (str s))))
                             msg-id (or (:msg-id sealed) (:msg-id enc-env) (compute-broadcast-msg-id sub-id sender next-seq text))
                             raw-env (build-gossip-envelope sender privkey-bytes (freeze-payload enc-env) burn-amt outer-sub)
                             env (assoc (dissoc raw-env :p2p-direct? :p2p-peer :p2p-session-id)
                                        :p2p-broadcast? true
                                        :mesh-broadcast? true)
                             dedup-key [sender next-seq msg-id]
                             enc-dedup-res (sb/dedup-encrypted-broadcast (:encrypted-broadcast-dedup st-after-burn) enc-env)
                             b-entry (cond-> {:type :broadcast
                                              :from sender
                                              :seq next-seq
                                              :msg-id msg-id
                                              :msg_id msg-id
                                              "msg_id" msg-id
                                              :text text
                                              :subnet-id sub-id
                                              :subnet_id sub-id
                                              "subnet_id" sub-id
                                              :epoch epoch
                                              :broadcast? true
                                              :encrypted true
                                              :key-epoch ep-k
                                              :self true
                                              "self" true}
                                       suite-id (assoc :suite-id suite-id))
                             intent (cond-> {:kind :broadcast
                                             :msg-id msg-id
                                             :subnet-id sub-id
                                             :seq next-seq
                                             :burn burn-amt
                                             :zero-burn? (zero? burn-amt)
                                             :encrypted? true
                                             :key-epoch ep-k
                                             :ts-ms now-ms}
                                      suite-id (assoc :suite-id suite-id))
                             new-state (-> st-after-burn
                                           (assoc :broadcast-seq next-seq)
                                           (assoc :encrypted-broadcast-dedup (:state enc-dedup-res))
                                           (record-broadcast-seen dedup-key)
                                           (update :broadcast-inbox append-bounded-inbox b-entry)
                                           (append-delivery-ring-entry {:msg-id msg-id
                                                                        :kind :broadcast
                                                                        :state :submitted
                                                                        :subnet-id sub-id
                                                                        :seq next-seq
                                                                        :ts-ms now-ms}))]
                         {:ok? true
                          :state new-state
                          :fanout-intent intent
                          :response (cond-> {"ok" false
                                             "pending" true
                                             "status" "prepared"
                                             "subnet_id" sub-id
                                             "seq" next-seq
                                             "msg_id" msg-id
                                             "burn" burn-amt
                                             "zero_burn" (zero? burn-amt)
                                             "encrypted" true
                                             "key_epoch" ep-k
                                             "p2p" false
                                             "p2p_direct" false
                                             "mesh_submitted" false
                                             "peers_targeted" 0
                                             "fanout" {"route" "pending"
                                                       "mesh_submitted" false
                                                       "p2p_direct" false
                                                       "peers_targeted" 0}}
                                      suite-id (assoc "suite_id" suite-id))
                          :net-envelopes [env]
                          :stdout-events []})))

                   :else
                   ;; Cleartext path when no active epoch keybox is cached (or explicit :cleartext? true)
                   (let [msg-id (compute-broadcast-msg-id sub-id sender next-seq text)
                         dac-id (when (map? dac) (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id")))
                         sig-str (canonical-broadcast-str sub-id sender next-seq msg-id text epoch dac-id)
                         sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes sig-str))
                         sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
                         ;; N-1 wire invariant: ZERO route metadata inside signed wire payload
                         payload (cond-> {:protocol-version current-wire-version
                                          :wire-format current-wire-format
                                          :subnet-id sub-id
                                          :bitecho/type :p2p-broadcast
                                          :type :p2p-broadcast
                                          :sender sender
                                          :seq next-seq
                                          :msg-id msg-id
                                          :text text
                                          :epoch epoch
                                          :signature sig-hex}
                                   dac (assoc :dac dac))
                         raw-env (build-gossip-envelope sender privkey-bytes (freeze-payload payload) burn-amt outer-sub)
                         ;; F-BCAST-1 (BIP-013): Broadcast NEVER sets :p2p-direct? true so stale P2P session metadata
                         ;; cannot divert mesh broadcast or cause relay mirroring to skip it.
                         env (assoc (dissoc raw-env :p2p-direct? :p2p-peer :p2p-session-id)
                                    :p2p-broadcast? true
                                    :mesh-broadcast? true)
                         dedup-key [sender next-seq msg-id]
                         b-entry {:type :broadcast
                                  :from sender
                                  :seq next-seq
                                  :msg-id msg-id
                                  :msg_id msg-id
                                  "msg_id" msg-id
                                  :text text
                                  :subnet-id sub-id
                                  :subnet_id sub-id
                                  "subnet_id" sub-id
                                  :epoch epoch
                                  :broadcast? true
                                  :self true
                                  "self" true}
                         intent {:kind :broadcast
                                 :msg-id msg-id
                                 :subnet-id sub-id
                                 :seq next-seq
                                 :burn burn-amt
                                 :zero-burn? (zero? burn-amt)
                                 :ts-ms now-ms}
                         new-state (-> st-after-burn
                                       (assoc :broadcast-seq next-seq)
                                       (record-broadcast-seen dedup-key)
                                       (update :broadcast-inbox append-bounded-inbox b-entry)
                                       (append-delivery-ring-entry {:msg-id msg-id
                                                                    :kind :broadcast
                                                                    :state :submitted
                                                                    :subnet-id sub-id
                                                                    :seq next-seq
                                                                    :ts-ms now-ms}))]
                     {:ok? true
                      :state new-state
                      :fanout-intent intent
                      :response {"ok" false
                                 "pending" true
                                 "status" "prepared"
                                 "subnet_id" sub-id
                                 "seq" next-seq
                                 "msg_id" msg-id
                                 "burn" burn-amt
                                 "zero_burn" (zero? burn-amt)
                                 "p2p" false
                                 "p2p_direct" false
                                 "mesh_submitted" false
                                 "peers_targeted" 0
                                 "fanout" {"route" "pending"
                                           "mesh_submitted" false
                                           "p2p_direct" false
                                           "peers_targeted" 0}}
                      :net-envelopes [env]
                      :stdout-events []})))))))))))

(defn prepare-send
  "Pure two-phase sealed send preparation (BIP-020 Catch 1).
   Requires explicit wall-clock `now_ms` (never falls back to `:epoch`).
   NEVER returns `ok: true` or `mesh_submitted: true` prior to shell transport confirmation via
   `commit-delivery-outcome`."
  [state cmd-map privkey-bytes]
  (let [resolved-sid (resolve-session-id state cmd-map :open)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:ok? false
       :state state
       :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)
                  "mesh_submitted" false "p2p" false "peers_targeted" 0}
       :net-envelopes []
       :stdout-events []}

      (nil? resolved-sid)
      (let [err (errors/canonical-error :session-not-open {:reason "no-open-session"})
            st-err (-> state
                       (record-eviction :session-not-open {:ts-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))})
                       (errors/record-error-diagnostic err))]
        {:ok? false
         :state st-err
         :response (errors/canonical-error->wire err {"mesh_submitted" false "p2p" false "peers_targeted" 0})
         :effects [(errors/diagnose-effect err)]
         :net-envelopes []
         :stdout-events []})

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (cond
          (not (and session (= "open" (:state session))))
          (let [err (errors/canonical-error :session-not-open {:session-id session-id})
                st-err (-> state
                           (record-eviction :session-not-open {:session-id session-id
                                                               :ts-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))})
                           (errors/record-error-diagnostic err))]
            {:ok? false
             :state st-err
             :response (errors/canonical-error->wire err {"mesh_submitted" false "p2p" false "peers_targeted" 0})
             :effects [(errors/diagnose-effect err)]
             :net-envelopes []
             :stdout-events []})

          (true? (:quarantined? session))
          (let [err (errors/canonical-error :session-quarantined
                                            {:session_id session-id
                                             :rekey_required true
                                             :reoffer_recommended true
                                             :quarantine_reason (name (or (:quarantine-reason session)
                                                                          :stale-backup-tx-seq-rollback))})
                st-err (errors/record-error-diagnostic state err)]
            {:ok? false
             :state st-err
             :response (errors/canonical-error->wire err {"session_id" session-id
                                                          "rekey_required" true
                                                          "reoffer_recommended" true
                                                          "mesh_submitted" false
                                                          "p2p" false
                                                          "peers_targeted" 0})
             :effects [(errors/diagnose-effect err)]
             :net-envelopes []
             :stdout-events []})

          (or (true? (:tx-tainted? session)) (true? (:rekey-required? session)))
          {:ok? false
           :state state
           :response {"ok" false "error" "session-key-tainted-rollback"
                      "session_id" session-id
                      "rekey_required" true
                      "reoffer_recommended" true
                      "mesh_submitted" false "p2p" false "peers_targeted" 0}
           :net-envelopes []
           :stdout-events []}

          (and (true? (:require-pqc? state))
               (not (sealed/hybrid-suite? (or (:suite session) sealed/suite-v1-chacha20poly1305))))
          {:ok? false
           :state (update-in state [:diagnostics :pqc-suite-required-rejected] (fnil inc 0))
           :response {"ok" false "error" "pqc-suite-required"
                      "session_id" session-id
                      "suite" (or (:suite session) sealed/suite-v1-chacha20poly1305)
                      "mesh_submitted" false "p2p" false "peers_targeted" 0}
           :effects [{:type :diagnose :effect :diagnose :reason :pqc-suite-required
                      :session-id session-id :suite (or (:suite session) sealed/suite-v1-chacha20poly1305)}]
           :net-envelopes []
           :stdout-events []}

          :else
          (let [pname (pubkey->petname state (:peer session))
                text (or (get cmd-map "text") (get cmd-map "message")
                         (:text cmd-map) (:message cmd-map))
                payload-hex (or (get cmd-map "payload_hex") (get cmd-map "payload-hex")
                                (:payload_hex cmd-map) (:payload-hex cmd-map))
                payload-bytes (cond (some? text) (fressian/utf8->bytes (str text))
                                    (some? payload-hex) (basalt/hex->bytes payload-hex)
                                    :else empty-bytes)]
            (if (zero? (fressian/count-bytes payload-bytes))
              {:ok? false
               :state state
               :response {"ok" false "error" "empty-payload"
                          "mesh_submitted" false "p2p" false "peers_targeted" 0}
               :net-envelopes []
               :stdout-events []}
              (let [raw-live-peers (or (get cmd-map "live_p2p_peers") (:live-p2p-peers cmd-map) (:live_p2p_peers cmd-map))
                    norm-peer (normalize-pubkey-hex (:peer session))
                    live-peer-entry (when (map? raw-live-peers)
                                      (or (get raw-live-peers norm-peer)
                                          (get raw-live-peers (:peer session))))
                    p2p-open? (or (true? (get-in session [:p2p :connected?]))
                                  (some? live-peer-entry))
                    live-tr (when (map? live-peer-entry)
                              (or (:transport live-peer-entry) (get live-peer-entry "transport")))
                    burn-amt (if p2p-open?
                               0
                               (long (or (get cmd-map "burn") (:burn cmd-map) (if (get state :economy-enabled? true) 500 0))))
                    sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id session) (:subnet-id state) "global"))
                    seq-num (inc (:tx-seq session 0))
                    suite (or (:suite session) sealed/suite-v1-chacha20poly1305)
                    sealed (sealed/seal-message (:tx-key session) seq-num payload-bytes (fressian/utf8->bytes session-id)
                                                suite {:require-pqc? (boolean (:require-pqc? state))})
                    ct-hex (basalt/bytes->hex (:ciphertext sealed))
                    ct-sha256 (crypto/sha256-hex ct-hex)
                    msg-payload {:protocol-version current-wire-version
                                 :wire-format current-wire-format
                                 :subnet-id sub-id
                                 :bitecho/type :sealed-message
                                 :session-id session-id
                                 :sender (:pubkey state)
                                 :recipient (:peer session)
                                 :epoch (effective-session-wire-epoch state session)
                                 :seq seq-num
                                 :suite suite
                                 :nonce (basalt/bytes->hex (:nonce sealed))
                                 :ciphertext ct-hex}
                    raw-gossip-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload msg-payload) burn-amt sub-id)
                    gossip-env (cond-> raw-gossip-env
                                 p2p-open? (assoc :p2p-direct? true
                                                  :p2p-peer (normalize-pubkey-hex (:peer session))
                                                  :p2p-session-id session-id))
                    max-outbox (long (or (:max-outbox-size state) 64))
                    curr-outbox (or (:outbox session) {})
                    curr-order (or (:outbox-order session) [])
                    ;; BIP-020 Catch 1: Explicit wall-clock now_ms ONLY — NEVER fall back to :epoch!
                    sent-at (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))
                    msg-id (or (:message-id (:event gossip-env)) "")
                    next-order (conj curr-order seq-num)
                    next-outbox (assoc curr-outbox seq-num {:seq seq-num
                                                            :msg-payload msg-payload
                                                            :ciphertext-sha256 ct-sha256
                                                            :burn burn-amt
                                                            :gossip-env gossip-env
                                                            :sent-at-ms sent-at
                                                            :last-sent-ms sent-at
                                                            :created-ms sent-at
                                                            :retries 0
                                                            :msg-id msg-id})
                    [final-outbox final-order evicted-seqs] (if (> (count next-order) max-outbox)
                                                              (let [overflow (- (count next-order) max-outbox)
                                                                    evicted (subvec next-order 0 overflow)
                                                                    kept (subvec next-order overflow)]
                                                                [(apply dissoc next-outbox evicted) kept (vec evicted)])
                                                              [next-outbox next-order []])
                    overflow (count evicted-seqs)
                    diag-events (if (pos? overflow)
                                  [{"event" "diagnostic"
                                    "reason" "outbox-evicted"
                                    "eviction_reason" "capacity-overflow"
                                    "session_id" session-id
                                    "evicted_seqs" evicted-seqs}]
                                  [])
                    st0 (cond-> (-> state
                                    (assoc-in [:sessions session-id :tx-seq] seq-num)
                                    (assoc-in [:sessions session-id :outbox] final-outbox)
                                    (assoc-in [:sessions session-id :outbox-order] final-order)
                                    (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt)
                                    (append-delivery-ring-entry {:msg-id msg-id
                                                                 :kind :direct
                                                                 :state :submitted
                                                                 :session-id session-id
                                                                 :subnet-id sub-id
                                                                 :seq seq-num
                                                                 :ts-ms sent-at}))
                          (and (pos? burn-amt) (some? (get-in state [:account :spendable])))
                          (update-in [:account :spendable] - burn-amt))
                    new-state (if (pos? overflow)
                                (let [st-ev (reduce (fn [s ev-sq]
                                                      (record-eviction s :capacity-overflow
                                                                       {:session-id session-id :seq ev-sq :ts-ms sent-at}))
                                                    (-> st0
                                                        (update-in [:sessions session-id :outbox-evicted] (fnil + 0) overflow)
                                                        (update-in [:sessions session-id :outbox-evicted-seqs]
                                                                   (fnil (fn [v sqs] (vec (take-last 64 (into (vec v) sqs)))) [])
                                                                   evicted-seqs))
                                                    evicted-seqs)]
                                  st-ev)
                                st0)
                    bytes-sent (fressian/count-bytes payload-bytes)
                    tr-label (if p2p-open?
                               (or live-tr
                                   (get-in session [:p2p :transport])
                                   (get-in session [:p2p-meta :preferred-transport])
                                   "p2p")
                               "mesh")
                    intent (cond-> {:kind :direct
                                    :msg-id msg-id
                                    :session-id session-id
                                    :subnet-id sub-id
                                    :seq seq-num
                                    :bytes-sent bytes-sent
                                    :burn burn-amt
                                    :transport tr-label
                                    :p2p-open? p2p-open?
                                    :ts-ms sent-at}
                             pname (assoc :peer-petname pname))]
                {:ok? true
                 :state new-state
                 :fanout-intent intent
                 :response (cond-> {"ok" false
                                    "pending" true
                                    "status" "prepared"
                                    "session_id" session-id
                                    "seq" seq-num
                                    "msg_id" msg-id
                                    "bytes_sent" bytes-sent
                                    "burn" burn-amt
                                    "transport" tr-label
                                    "p2p" false
                                    "p2p_direct" false
                                    "mesh_submitted" false
                                    "peers_targeted" 0}
                             pname (assoc "peer_petname" pname))
                 :net-envelopes [gossip-env]
                 :stdout-events diag-events}))))))))

(defn commit-delivery-outcome
  "Pure shell-confirmation reducer (BIP-020 Catch 1, Pillar 1 & 2).
   Reduces actual transport outcome (`{:mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error :now-ms}`)
   into confirmed response fields, delivery-telemetry counters, ring-buffer lifecycle entry,
   and counted `:diagnose {:reason :mesh-submit-failed}` on failure."
  [state intent outcome]
  (let [mesh-ok? (boolean (:mesh-submitted? outcome))
        p2p-ok? (boolean (:p2p-direct? outcome))
        delivered? (or mesh-ok? p2p-ok?)
        mesh-peers (long (or (:mesh-peers-targeted outcome) (if mesh-ok? 1 0)))
        p2p-peers (long (or (:p2p-peers-targeted outcome) (if p2p-ok? 1 0)))
        peers-targeted (+ mesh-peers p2p-peers)
        route (cond
                (and mesh-ok? p2p-ok?) :mesh+p2p
                mesh-ok? :mesh
                p2p-ok? :p2p
                :else :none)
        now-ms (long (or (:now-ms outcome) (:ts-ms intent) 0))
        err-str (or (:error outcome) (when-not delivered? "mesh-submit-failed"))
        kind (or (:kind intent) :broadcast)
        msg-id (or (:msg-id intent) "")
        diag-evt (when-not delivered?
                   (cond-> {"event" "diagnostic"
                            "reason" "mesh-submit-failed"
                            "kind" (name kind)
                            "msg_id" msg-id
                            "error" (str err-str)}
                     (:subnet-id intent) (assoc "subnet_id" (:subnet-id intent))
                     (:session-id intent) (assoc "session_id" (:session-id intent))
                     (:seq intent) (assoc "seq" (:seq intent))))
        st1 (if delivered?
              (cond-> (-> state
                          (update-in [:delivery-telemetry :sent] (fnil inc 0))
                          (update-in [:delivery-telemetry :fanout :peers-targeted] (fnil + 0) peers-targeted)
                          (append-delivery-ring-entry
                           (cond-> {:msg-id msg-id
                                    :kind kind
                                    :state :fanned-out
                                    :route route
                                    :peers-targeted peers-targeted
                                    :ts-ms now-ms}
                             (:subnet-id intent) (assoc :subnet-id (:subnet-id intent))
                             (:session-id intent) (assoc :session-id (:session-id intent))
                             (:seq intent) (assoc :seq (:seq intent)))))
                mesh-ok? (update-in [:delivery-telemetry :fanout :mesh-submitted] (fnil inc 0))
                p2p-ok? (update-in [:delivery-telemetry :fanout :p2p-direct] (fnil inc 0)))
              (-> state
                  (update-in [:delivery-telemetry :fanout :mesh-submit-failed] (fnil inc 0))
                  (update-in [:diagnostics :mesh-submit-failed] (fnil inc 0))
                  (update-in [:diagnostics :dropped] (fnil inc 0))
                  (append-delivery-ring-entry
                   (cond-> {:msg-id msg-id
                            :kind kind
                            :state :evicted
                            :route :none
                            :reason :mesh-disconnected
                            :error (str err-str)
                            :ts-ms now-ms}
                     (:subnet-id intent) (assoc :subnet-id (:subnet-id intent))
                     (:session-id intent) (assoc :session-id (:session-id intent))
                     (:seq intent) (assoc :seq (:seq intent))))
                  (enqueue-actionable-events [diag-evt])))
        base-resp (cond-> {"ok" delivered?
                           "mesh_submitted" mesh-ok?
                           "p2p" p2p-ok?
                           "p2p_direct" p2p-ok?
                           "peers_targeted" peers-targeted
                           "fanout" {"route" (name route)
                                     "mesh_submitted" mesh-ok?
                                     "p2p_direct" p2p-ok?
                                     "mesh_peers_targeted" mesh-peers
                                     "p2p_peers_targeted" p2p-peers
                                     "peers_targeted" peers-targeted}}
                    (:subnet-id intent) (assoc "subnet_id" (:subnet-id intent))
                    (:session-id intent) (assoc "session_id" (:session-id intent))
                    (:seq intent) (assoc "seq" (:seq intent))
                    (seq msg-id) (assoc "msg_id" msg-id)
                    (some? (:burn intent)) (assoc "burn" (:burn intent))
                    (some? (:zero-burn? intent)) (assoc "zero_burn" (:zero-burn? intent))
                    (some? (:bytes-sent intent)) (assoc "bytes_sent" (:bytes-sent intent))
                    (:transport intent) (assoc "transport" (:transport intent))
                    (:peer-petname intent) (assoc "peer_petname" (:peer-petname intent))
                    (true? (:encrypted? intent)) (assoc "encrypted" true)
                    (some? (:key-epoch intent)) (assoc "key_epoch" (:key-epoch intent))
                    (:suite-id intent) (assoc "suite_id" (:suite-id intent))
                    (not delivered?) (assoc "error" (str err-str)))]
    {:ok? delivered?
     :state st1
     :response base-resp
     :stdout-events (if diag-evt [diag-evt] [])}))

(defn- exec-broadcast
  ([state cmd-map privkey-bytes]
   (exec-broadcast state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [prep (prepare-broadcast state cmd-map privkey-bytes opts)]
     (if-not (:ok? prep)
       (dissoc prep :ok?)
       ;; Synchronous handle-command compatibility: preserves "ok" true for pure unit callers,
       ;; while keeping "mesh_submitted" false and "peers_targeted" 0 until shell commits outcome.
       (assoc (dissoc prep :ok?)
              :response (assoc (:response prep) "ok" true "pending_delivery" true))))))

(defn- exec-send [state cmd-map privkey-bytes]
  (let [prep (prepare-send state cmd-map privkey-bytes)]
    (if-not (:ok? prep)
      (dissoc prep :ok?)
      (assoc (dissoc prep :ok?)
             :response (assoc (:response prep)
                              "ok" true
                              "pending_delivery" true
                              "p2p" (boolean (get-in prep [:fanout-intent :p2p-open?])))))))

(defn- parse-optional-nonneg-seq
  "Pure parser for optional `since_seq` inbox filter. Returns `{:ok? true :value nil}` when absent,
   `{:ok? true :value <nonneg-long>}` when valid, or `{:ok? false}` on malformed/negative values."
  [cmd-map]
  (let [has-key? (some #(contains? cmd-map %) ["since_seq" "since-seq" :since_seq :since-seq])
        raw (when has-key?
              (or (get cmd-map "since_seq") (get cmd-map "since-seq")
                  (:since_seq cmd-map) (:since-seq cmd-map)))]
    (cond
      (or (not has-key?) (nil? raw))
      {:ok? true :value nil}

      (integer? raw)
      (if (>= raw 0)
        {:ok? true :value (long raw)}
        {:ok? false})

      (and (string? raw) (re-matches #"^[0-9]+$" (str/trim raw)))
      (let [s (str/trim raw)]
        (try
          {:ok? true :value #?(:clj (Long/parseLong s) :cljs (js/parseInt s 10))}
          (catch #?(:clj Exception :cljs :default) _ {:ok? false})))

      :else
      {:ok? false})))

(defn- inbox-entry-seq
  [entry]
  (let [v (or (:seq entry) (get entry "seq")
              (:broadcast_seq entry) (:broadcast-seq entry)
              (get entry "broadcast_seq") (get entry "broadcast-seq")
              (:relay_seq entry) (:relay-seq entry)
              (get entry "relay_seq") (get entry "relay-seq"))]
    (when (number? v) (long v))))

(defn- exec-inbox
  ([state] (exec-inbox state {}))
  ([state cmd-map]
   (let [raw-sub (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map)
                     (get cmd-map "subnet") (:subnet cmd-map))
         subnet-filter (when (and raw-sub (not (str/blank? (str raw-sub))))
                         (str raw-sub))
         since-res (parse-optional-nonneg-seq cmd-map)]
     (if-not (:ok? since-res)
       (let [st' (update-in state [:diagnostics :inbox-invalid-since-seq] (fnil inc 0))]
         {:state st'
          :response {"ok" false
                     "error" "invalid-since-seq"}
          :effects [{:effect :diagnose
                     :type :diagnose
                     :reason :inbox-invalid-since-seq}]
          :net-envelopes []
          :stdout-events []})
       (let [since-seq (:value since-res)
             peek? (boolean (or (get cmd-map "peek") (:peek cmd-map) (true? (get cmd-map :peek))))
             matches-subnet? (fn [entry]
                               (if (nil? subnet-filter)
                                 true
                                 (let [entry-sub (str (or (:subnet-id entry) (:subnet_id entry)
                                                          (get entry "subnet_id") (get entry "subnet-id")
                                                          ""))]
                                   (or (= subnet-filter entry-sub)
                                       (config/equivalent-subnet-id? subnet-filter entry-sub (:active-network-uri state))))))
             matches-seq? (fn [entry]
                            (if (nil? since-seq)
                              true
                              (let [s (inbox-entry-seq entry)]
                                (boolean (and (some? s) (> s since-seq))))))
             matches-entry? (fn [entry]
                              (and (matches-subnet? entry) (matches-seq? entry)))
             inbox-entries (vec (:inbox state))
             bcast-entries (vec (:broadcast-inbox state))
             matched-inbox (filterv matches-entry? inbox-entries)
             rem-inbox (if (or subnet-filter (some? since-seq))
                         (filterv (complement matches-entry?) inbox-entries)
                         [])
             matched-bcasts (filterv matches-entry? bcast-entries)
             rem-bcasts (if (or subnet-filter (some? since-seq))
                          (filterv (complement matches-entry?) bcast-entries)
                          [])
             enrich-entry (fn [m]
                            (let [clean-m (dissoc m :from_petname :from-petname "from_petname" "from-petname")
                                  sender (or (:from clean-m) (get clean-m "from"))
                                  pname (when sender (pubkey->petname state sender))
                                  sub-id (or (:subnet-id clean-m) (:subnet_id clean-m) (get clean-m "subnet_id") (get clean-m "subnet-id"))
                                  msg-id (or (:msg-id clean-m) (:msg_id clean-m) (get clean-m "msg_id") (get clean-m "msg-id"))]
                              (cond-> clean-m
                                pname (assoc :from_petname pname "from_petname" pname)
                                sub-id (assoc :subnet-id (str sub-id) :subnet_id (str sub-id) "subnet_id" (str sub-id))
                                msg-id (assoc :msg-id (str msg-id) :msg_id (str msg-id) "msg_id" (str msg-id)))))
             enriched-msgs (mapv enrich-entry matched-inbox)
             enriched-bcasts (mapv enrich-entry matched-bcasts)
             all-offers (vec (vals (:pending-offers state)))
             matched-offers (if subnet-filter (filterv matches-subnet? all-offers) all-offers)
             enriched-offers (mapv (fn [o]
                                     (let [clean-o (dissoc o :petname :nickname :caller_petname :caller-petname
                                                           "petname" "nickname" "caller_petname" "caller-petname")
                                           caller (or (:caller clean-o) (get clean-o "caller"))
                                           pname (when caller (pubkey->petname state caller))]
                                       (cond-> clean-o
                                         pname (assoc :caller_petname pname "caller_petname" pname))))
                                   matched-offers)
             all-rendezvous (vec (vals (:pending-rendezvous state)))
             matched-rendezvous (if subnet-filter (filterv matches-subnet? all-rendezvous) all-rendezvous)
             enriched-rendezvous (mapv (fn [r]
                                         (let [clean-r (dissoc r :caller_petname :caller-petname "caller_petname" "caller-petname")
                                               caller (or (:caller clean-r) (get clean-r "caller"))
                                               pname (when caller (pubkey->petname state caller))]
                                           (cond-> clean-r
                                             pname (assoc :caller_petname pname "caller_petname" pname))))
                                       matched-rendezvous)
             new-state (if peek?
                         state
                         (assoc state :inbox rem-inbox :broadcast-inbox rem-bcasts))]
         {:state new-state
          :response (cond-> {"ok" true
                             "messages" enriched-msgs
                             "broadcasts" enriched-bcasts
                             "pending_offers" enriched-offers
                             "pending_rendezvous" enriched-rendezvous}
                      peek? (assoc "peek" true)
                      (some? since-seq) (assoc "since_seq" since-seq))
          :net-envelopes []
          :stdout-events []})))))

(defn- exec-close [state cmd-map privkey-bytes]
  (let [resolved-sid (resolve-session-id state cmd-map :active)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

      (nil? resolved-sid)
      {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (if-not session
          {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}
          (let [pname (pubkey->petname state (:peer session))
                sub-id (str (or (:subnet-id state) "global"))
                burn-amt (if (get state :economy-enabled? true) 500 0)
                sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes (str "close-" session-id))))
                close-payload {:protocol-version current-wire-version
                               :wire-format current-wire-format
                               :subnet-id sub-id
                               :bitecho/type :channel-close
                               :session-id session-id
                               :sender (:pubkey state)
                               :recipient (:peer session)
                               :epoch (long (or (:epoch session) (:epoch state) 0))
                               :signature sig-hex}
                gossip-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload close-payload) burn-amt sub-id)
                closed-sess (-> session
                                (assoc :state "closed")
                                (dissoc :tx-key :rx-key :ephemeral-priv :p2p))
                new-state (assoc-in state [:sessions session-id] closed-sess)]
            {:state new-state
             :response (cond-> {"ok" true "session_id" session-id "state" "closed"}
                         pname (assoc "peer_petname" pname))
             :net-envelopes [gossip-env]
             :stdout-events []}))))))

(defn- exec-sync-account [state cmd-map]
  (let [raw-snapshots (or (get cmd-map "snapshots") (:snapshots cmd-map)
                          (when-let [s (or (get cmd-map "snapshot") (:snapshot cmd-map))]
                            [s]))]
    (if raw-snapshots
      (let [snap-ep (reduce max 0 (map (fn [s]
                                         (long (or (:finalized-epoch s)
                                                   (get s "finalized-epoch")
                                                   (get s "finalized_epoch")
                                                   0)))
                                       (if (map? raw-snapshots) [raw-snapshots] raw-snapshots)))
            trusted-validators (trusted-validators-for-epoch state snap-ep)
            q-opts {:expected-pubkey (:pubkey state)
                    :trusted-validators trusted-validators
                    :min-finalized-epoch (get-in state [:account :finalized-epoch] 0)}
            q-res (verify-chain-state-quorum raw-snapshots q-opts)]
        (if (:ok? q-res)
          (let [snap (:snapshot q-res)
                st-applied (apply-verified-chain-state-snapshot state snap)
                new-state (assoc-in st-applied [:chain-state-snapshots (:validator-pubkey snap)] snap)]
            {:state new-state
             :response {"ok" true
                        "synced" true
                        "pubkey" (:pubkey state)
                        "balance" (:balance snap)
                        "spendable" (:spendable snap)
                        "seq" (:seq snap)
                        "deps" (vec (:deps snap))
                        "finalized_epoch" (:finalized-epoch snap)
                        "escrows_count" (count (:escrows snap))
                        "quorum_count" (:quorum-count q-res)
                        "validators" (:validators q-res)}
             :net-envelopes []
             :stdout-events []})
          {:state state
           :response {"ok" false "error" (:error q-res)}
           :net-envelopes []
           :stdout-events []}))
      (if (or (contains? cmd-map "balance")
              (contains? cmd-map :balance)
              (contains? cmd-map "seq")
              (contains? cmd-map :seq)
              (contains? cmd-map "spendable")
              (contains? cmd-map :spendable)
              (map? (get cmd-map "account"))
              (map? (get cmd-map :account)))
        (let [acct (or (when (map? (get cmd-map "account")) (get cmd-map "account"))
                       (when (map? (get cmd-map :account)) (get cmd-map :account))
                       cmd-map)
              bal (long (or (get acct "balance")
                            (:balance acct)
                            (get-in state [:account :balance])
                            0))
              spendable (long (or (get cmd-map "spendable")
                                  (:spendable cmd-map)
                                  (get acct "spendable")
                                  (:spendable acct)
                                  bal))
              seq-num (long (or (get acct "seq")
                                (:seq acct)
                                (:transfer-seq state)
                                0))
              deps (vec (map str (or (get acct "deps")
                                     (:deps acct)
                                     (when-let [h (:last-transfer-hash state)] [h])
                                     [])))
              fin-ep (long (or (get cmd-map "finalized_epoch")
                               (:finalized-epoch cmd-map)
                               (get acct "finalized_epoch")
                               (:epoch state)
                               0))
              new-state (cond-> (-> state
                                    (assoc :account {:balance bal
                                                     :spendable spendable
                                                     :seq seq-num
                                                     :deps deps
                                                     :finalized-epoch fin-ep}
                                           :transfer-seq seq-num
                                           :last-transfer-hash (last deps)
                                           :epoch (max (long (or (:epoch state) 0)) fin-ep))
                                    (update :credited-tx-ids (fn [c] (into (or c #{}) (map str deps)))))
                          (pos? fin-ep) (assoc :epoch-initialized? true))]
          {:state new-state
           :response {"ok" true
                      "pubkey" (:pubkey state)
                      "balance" bal
                      "spendable" spendable
                      "seq" seq-num
                      "deps" deps
                      "finalized_epoch" fin-ep
                      "synced" true}
           :net-envelopes []
           :stdout-events []})
        (let [acct (:account state)
              bal (long (or (:balance acct) 0))
              spendable (long (or (:spendable acct) bal))
              seq-num (long (or (:seq acct) (:transfer-seq state 0)))
              deps (vec (or (:deps acct) (when-let [h (:last-transfer-hash state)] [h]) []))
              fin-ep (long (or (:finalized-epoch acct) (:epoch state 0)))]
          {:state state
           :response {"ok" true
                      "pubkey" (:pubkey state)
                      "balance" bal
                      "spendable" spendable
                      "seq" seq-num
                      "deps" deps
                      "finalized_epoch" fin-ep
                      "synced" (some? acct)}
           :net-envelopes []
           :stdout-events []})))))

(defn- effective-chain-epoch
  "Returns the best-known on-chain epoch from :epoch and [:account :finalized-epoch]."
  [state]
  (max (long (or (:epoch state) 0))
       (long (or (get-in state [:account :finalized-epoch]) 0))))

(defn- check-dac-spend-authorization
  "Checks whether the current state's DAC permits spending `amount` in `required-scopes`.
   Returns {:ok? true :new-dac-spend ...} on success or when no DAC is attached.
   Returns {:ok? false :error <reason>} if DAC is invalid, expired, revoked, scope not permitted,
   or if (+ current-spent amount) > max-spend-per-epoch.
   Tracks cumulative spend per DAC ID under :dac-spend {dac-id {:epoch current-epoch :spent new-spent}}."
  [state amount required-scopes]
  (if-let [dac (:dac state)]
    (let [curr-epoch (effective-chain-epoch state)
          dac-res (verify-dac dac {:expected-agent-pubkey (:pubkey state)
                                   :current-epoch curr-epoch
                                   :revoked-dac-ids (:revoked-dacs state)
                                   :required-scope required-scopes})]
      (if-not (:ok? dac-res)
        (let [err (:error dac-res)]
          {:ok? false :error (if (= err "dac-scope-not-permitted") "dac-scope-denied" err)})
        (let [dac-id (:dac-id (:dac dac-res))
              max-spend (long (or (:max-spend-per-epoch (:dac dac-res))
                                  (:max-spend-per-epoch dac)
                                  0))
              dac-spend-map (if (map? (:dac-spend state)) (:dac-spend state) {})
              current-record (get dac-spend-map dac-id)
              current-spent (if (and (map? current-record)
                                     (= (:epoch current-record) curr-epoch))
                              (long (or (:spent current-record) 0))
                              0)
              new-spent (+ current-spent (long amount))]
          (if (> new-spent max-spend)
            {:ok? false :error "dac-max-spend-exceeded"}
            {:ok? true
             :new-dac-spend (assoc dac-spend-map dac-id {:epoch curr-epoch :spent new-spent})}))))
    {:ok? true :new-dac-spend (:dac-spend state)}))

(defn- keystore-locked-result
  "Fail-closed result with counted `:diagnose` effect when a signing verb is invoked
   with `nil` private key bytes (Rule 5: Zero Silent Failures)."
  [state verb]
  {:state (update-in state [:diagnostics :keystore-locked-write-rejected] (fnil inc 0))
   :response {"ok" false
              "error" "keystore-locked"
              "verb" (str verb)}
   :effects [{:type :diagnose
              :effect :diagnose
              :reason :keystore-locked-write-rejected
              :verb (str verb)}]
   :net-envelopes []
   :stdout-events []})

(defn- exec-transfer
  ([state cmd-map privkey-bytes]
   (exec-transfer state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "transfer")
     (let [raw-receiver (or (get cmd-map "receiver") (get cmd-map "recipient")
                            (:receiver cmd-map) (:recipient cmd-map))
           amount (parse-long-safe (or (get cmd-map "amount") (:amount cmd-map)) 0)
           principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))]
       (if (or (nil? raw-receiver) (and (string? raw-receiver) (str/blank? raw-receiver)) (<= amount 0))
         {:state state
          :response {"ok" false "error" "invalid-transfer-params"}
          :net-envelopes []
          :stdout-events []}
         (if (and rotated? (not has-mldsa?))
           {:state (update-in state [:diagnostics :transfer-missing-mldsa65-keypair] (fnil inc 0))
            :response {"ok" false "error" "missing-mldsa65-keypair"}
            :effects [{:type :diagnose :effect :diagnose :reason :transfer-missing-mldsa65-keypair}]
            :net-envelopes []
            :stdout-events []}
           (let [dac-auth (check-dac-spend-authorization state amount "transfer")]
             (if-not (:ok? dac-auth)
               {:state state
                :response {"ok" false "error" (:error dac-auth)}
                :net-envelopes []
                :stdout-events []}
               (let [resolved (resolve-counterparty state raw-receiver)]
                 (if-not (:ok? resolved)
                   {:state state
                    :response {"ok" false "error" (:error resolved)}
                    :net-envelopes []
                    :stdout-events []}
                   (let [receiver (:pubkey resolved)
                         pname (:petname resolved)
                         burn-amt (parse-long-safe (or (get cmd-map "burn") (:burn cmd-map)) 500)
                         acct (:account state)
                         spendable (when acct (parse-long-safe (or (:spendable acct) (:balance acct)) 0))]
                     (if (and acct (< spendable (+ amount burn-amt)))
                       {:state state
                        :response {"ok" false "error" "insufficient-balance"}
                        :net-envelopes []
                        :stdout-events []}
                       (let [seq-num (parse-long-safe (or (get cmd-map "seq")
                                                          (:seq cmd-map))
                                                      (inc (long (or (when acct (:seq acct))
                                                                     (:transfer-seq state)
                                                                     0))))
                             deps (vec (or (get cmd-map "deps")
                                           (:deps cmd-map)
                                           (when (and acct (seq (:deps acct))) (:deps acct))
                                           (when-let [prev (:last-transfer-hash state)] [prev])
                                           []))
                             net-uri (or (get cmd-map "network_uri")
                                         (:network-uri cmd-map)
                                         (:network-uri state)
                                         (get-in state [:bootstrap :network-uri])
                                         (config/resolve-network-uri (:subnet-id state)))
                             pqc-opts (when rotated?
                                        (cond-> {:principal-id principal-id
                                                 :mldsa65-pk-hex (:mldsa65-pk-hex opts)
                                                 :mldsa65-privkey-bytes (:mldsa65-privkey-bytes opts)}
                                          (:dsa-provider opts) (assoc :dsa-provider (:dsa-provider opts))))
                             res (build-transfer-gossip-envelope
                                  (:pubkey state)
                                  privkey-bytes
                                  (cond-> {:receiver receiver :amount amount :seq seq-num :deps deps}
                                    (and (string? net-uri) (not (str/blank? net-uri)))
                                    (assoc :network-uri net-uri))
                                  burn-amt
                                  pqc-opts)
                             deliver-payload (mapv long (fressian/encode-canonical {:transfer (reduce-kv assoc {} (:transfer res))}))
                             deliver-env (wrap-agent-event
                                          {:type :on-deliver
                                           :payload deliver-payload
                                           :message-id (:transfer-hash res)}
                                          (:pubkey state)
                                          privkey-bytes)
                             new-state (cond-> (-> state
                                                   (assoc :transfer-seq seq-num
                                                          :pending-transfer-seq (max (long (or (:pending-transfer-seq state) 0)) seq-num)
                                                          :pending-transfer-epoch (effective-chain-epoch state)
                                                          :last-transfer-hash (:transfer-hash res)
                                                          :dac-spend (:new-dac-spend dac-auth))
                                                   (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt))
                                         acct (-> (assoc-in [:account :seq] seq-num)
                                                  (assoc-in [:account :deps] [(:transfer-hash res)])
                                                  (update-in [:account :spendable] - (+ amount burn-amt))))]
                         {:state new-state
                          :response (cond-> {"ok" true
                                             "transfer_hash" (:transfer-hash res)
                                             "tx_id" (:transfer-hash res)
                                             "receiver" receiver
                                             "recipient" receiver
                                             "amount" amount
                                             "seq" seq-num}
                                      pname (assoc "receiver_petname" pname "recipient_petname" pname))
                          :net-envelopes [(:envelope res) deliver-env]
                          :stdout-events []})))))))))))))

(defn- attach-event-principal-proof
  "Attaches an ML-DSA-65 `:principal-proof` (`:context :tx`) to an unsigned event map
   when signing on behalf of a rotated `echp1...` principal."
  [event-map opts]
  (let [pk-raw (:mldsa65-pk-hex opts)
        pk-bytes (if (string? pk-raw) (basalt/hex->bytes pk-raw) pk-raw)
        sk-bytes (:mldsa65-privkey-bytes opts)
        dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
        unsigned-ev (reduce-kv assoc (sorted-map)
                               (fressian/strip-untrusted-crypto-tags
                                (dissoc event-map :sender :sender-pubkey-bytes :rng
                                        :signature :principal-proof "principal_proof"
                                        :protocol-version :dac)))
        ev-bytes (fressian/encode-canonical unsigned-ev)
        proof-res (principal/sign-principal-proof
                   {:signer-alg :mldsa65
                    :signer-pk pk-bytes
                    :signer-sk sk-bytes
                    :context :tx}
                   ev-bytes
                   dsa-prov)]
    (when-not (:ok? proof-res)
      (throw (ex-info (str "Failed to sign event principal-proof: " (or (:error proof-res) :sign-failed))
                      {:error (:error proof-res)})))
    (assoc event-map :principal-proof (:proof proof-res))))

(defn- exec-settle-intent
  ([state cmd-map privkey-bytes]
   (exec-settle-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "settle-intent")
     (let [raw-receiver (or (get cmd-map "receiver") (get cmd-map "recipient")
                            (:receiver cmd-map) (:recipient cmd-map))
           amount (parse-long-safe (or (get cmd-map "amount") (:amount cmd-map)) 0)
           principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           payer-id (if rotated? principal-id (:pubkey state))]
       (if (or (nil? raw-receiver) (and (string? raw-receiver) (str/blank? raw-receiver)) (<= amount 0))
         {:state state
          :response {"ok" false "error" "invalid-intent-params"}
          :net-envelopes []
          :stdout-events []}
         (if (and rotated? (not has-mldsa?))
           {:state (update-in state [:diagnostics :settle-intent-missing-mldsa65-keypair] (fnil inc 0))
            :response {"ok" false "error" "missing-mldsa65-keypair"}
            :effects [{:type :diagnose :effect :diagnose :reason :settle-intent-missing-mldsa65-keypair}]
            :net-envelopes []
            :stdout-events []}
           (let [dac-auth (check-dac-spend-authorization state amount ["settle" "settle-intent"])]
             (if-not (:ok? dac-auth)
               {:state state
                :response {"ok" false "error" (:error dac-auth)}
                :net-envelopes []
                :stdout-events []}
               (let [resolved (resolve-counterparty state raw-receiver)]
                 (if-not (:ok? resolved)
                   {:state state
                    :response {"ok" false "error" (:error resolved)}
                    :net-envelopes []
                    :stdout-events []}
                   (let [receiver (:pubkey resolved)
                         pname (:petname resolved)
                         acct (:account state)
                         spendable (when acct (parse-long-safe (or (:spendable acct) (:balance acct)) 0))]
                     (if (or (= (:pubkey state) receiver)
                             (= payer-id receiver))
                       {:state state
                        :response {"ok" false "error" "cannot-settle-self"}
                        :net-envelopes []
                        :stdout-events []}
                       (if (and acct (< spendable amount))
                         {:state state
                          :response {"ok" false "error" "insufficient-balance"}
                          :net-envelopes []
                          :stdout-events []}
                         (let [next-intent-seq (inc (long (:intent-seq state 0)))
                               curr-ep (effective-chain-epoch state)
                               rid (or (get cmd-map "receipt_id")
                                       (:receipt_id cmd-map)
                                       (str "intent:" payer-id ":" receiver ":" amount ":" curr-ep ":" next-intent-seq))
                               take-amt (burn/calculate-settlement-take amount burn/default-settlement-take-bps)
                               net-amt (- amount take-amt)
                               base-ev {:type :settle-intent
                                        :payer payer-id
                                        :receiver receiver
                                        :amount amount
                                        :epoch curr-ep
                                        :receipt-id rid}
                               signed-ev (if rotated?
                                           (attach-event-principal-proof base-ev opts)
                                           base-ev)
                               intent-env (wrap-agent-event
                                           signed-ev
                                           (:pubkey state)
                                           privkey-bytes)
                               new-state (cond-> (assoc state :intent-seq next-intent-seq
                                                        :dac-spend (:new-dac-spend dac-auth))
                                           acct (update-in [:account :spendable] - amount))]
                           {:state new-state
                            :response (cond-> {"ok" true
                                               "receipt_id" rid
                                               "payer" payer-id
                                               "receiver" receiver
                                               "amount" amount
                                               "take" take-amt
                                               "net_amount" net-amt}
                                        pname (assoc "receiver_petname" pname))
                            :net-envelopes [intent-env]
                            :stdout-events []}))))))))))))))

(defn- keywordize-structured-arg
  "Recursively converts string map keys to keywords into fresh hash-maps
   (CLJS `sorted-map`-safe) while preserving vectors and scalars."
  [x]
  (cond
    (map? x)
    (reduce-kv (fn [acc k v]
                 (assoc acc
                        (if (string? k) (keyword k) k)
                        (keywordize-structured-arg v)))
               {}
               x)
    (vector? x)
    (mapv keywordize-structured-arg x)
    :else x))

(defn- parse-structured-arg
  [val]
  (if (string? val)
    (let [trimmed (str/trim val)]
      (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed "["))
        (try
          (let [parsed (parse-json-str trimmed true)]
            (if (or (map? parsed) (vector? parsed))
              parsed
              (edn/read-string trimmed)))
          (catch #?(:clj Exception :cljs :default) _
            (try
              (edn/read-string trimmed)
              (catch #?(:clj Exception :cljs :default) _ val))))
        val))
    (keywordize-structured-arg val)))

(defn- exec-lock-intent
  ([state cmd-map privkey-bytes]
   (exec-lock-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "lock-intent")
     (let [principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           payer-id (if rotated? principal-id (:pubkey state))
           raw-receiver (or (get cmd-map "receiver") (get cmd-map "recipient") (get cmd-map "to")
                            (:receiver cmd-map) (:recipient cmd-map) (:to cmd-map))
           raw-amount (or (get cmd-map "amount") (:amount cmd-map))
           amount (when (some? raw-amount) (parse-long-safe raw-amount :invalid))
           raw-dh (or (get cmd-map "deliverable_hash") (get cmd-map "deliverable-hash")
                      (:deliverable_hash cmd-map) (:deliverable-hash cmd-map))
           raw-deliv (or (get cmd-map "deliverable") (:deliverable cmd-map)
                         (get cmd-map "preimage") (:preimage cmd-map))
           raw-ph (or (get cmd-map "puzzle_hash") (get cmd-map "puzzle-hash")
                      (:puzzle_hash cmd-map) (:puzzle-hash cmd-map))
           raw-psrc (or (get cmd-map "puzzle_source") (get cmd-map "puzzle-source")
                        (:puzzle_source cmd-map) (:puzzle-source cmd-map))
           curr-ep (effective-chain-epoch state)
           raw-expires (or (get cmd-map "timeout_epoch") (get cmd-map "timeout-epoch")
                           (:timeout_epoch cmd-map) (:timeout-epoch cmd-map)
                           (get cmd-map "expires_epoch") (get cmd-map "expires-epoch")
                           (:expires_epoch cmd-map) (:expires-epoch cmd-map))
           expires-epoch (if (some? raw-expires) (parse-long-safe raw-expires :invalid) (+ curr-ep 10))
           has-ph? (and (string? raw-ph) (not (str/blank? raw-ph)))
           has-psrc? (and (string? raw-psrc) (not (str/blank? raw-psrc)))
           sci-missing? (and has-psrc? (not (puzzle/sci-loaded?)))
           ph-cid (when (and has-psrc? (not sci-missing?)) (puzzle/puzzle-cid (str raw-psrc)))
           norm-ph (when has-ph? (escrow/normalize-hex (str raw-ph)))
        ;; BIP-039 Wave B (welcome-01 Friction #3): custom SCI puzzles may omit --receiver
        ;; (e.g. bearer invites where receiver is supplied at claim time in solution).
        ;; Auto-supply a deterministic non-payer bearer placeholder receiver.
           effective-receiver (if (and (or (nil? raw-receiver)
                                           (and (string? raw-receiver) (str/blank? raw-receiver)))
                                       (or has-ph? has-psrc?))
                                (let [p1 "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
                                      p2 "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000002"]
                                  (if (= (str/lower-case (str (:pubkey state))) p1) p2 p1))
                                raw-receiver)]
       (cond
         sci-missing?
         {:state state :response {"ok" false "error" "sci-runtime-not-loaded"} :net-envelopes [] :stdout-events []}

         (and has-ph? has-psrc? (not= ph-cid norm-ph))
         {:state state :response {"ok" false "error" "puzzle-hash-mismatch"} :net-envelopes [] :stdout-events []}

         (or (nil? effective-receiver) (and (string? effective-receiver) (str/blank? effective-receiver)))
         {:state state :response {"ok" false "error" "missing-receiver"} :net-envelopes [] :stdout-events []}

         (or (nil? amount) (= amount :invalid) (<= amount 0))
         {:state state :response {"ok" false "error" "invalid-amount"} :net-envelopes [] :stdout-events []}

         :else
         (let [puzzle-hash (cond
                             has-ph? norm-ph
                             has-psrc? ph-cid
                             :else nil)]
           (if (and puzzle-hash (not (escrow/valid-deliverable-hash? puzzle-hash)))
             {:state state :response {"ok" false "error" "invalid-puzzle-hash"} :net-envelopes [] :stdout-events []}
             (let [deliverable-hash (cond
                                      (and (string? raw-dh) (escrow/valid-deliverable-hash? raw-dh)) (escrow/normalize-hex raw-dh)
                                      (and (string? raw-deliv) (not (str/blank? raw-deliv))) (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes raw-deliv)))
                                      puzzle-hash puzzle-hash
                                      :else nil)]
               (cond
                 (nil? deliverable-hash)
                 {:state state :response {"ok" false "error" (if raw-dh "invalid-deliverable-hash" "missing-deliverable-hash")} :net-envelopes [] :stdout-events []}

                 (or (= expires-epoch :invalid) (<= expires-epoch curr-ep))
                 {:state state :response {"ok" false "error" "invalid-expires-epoch"} :net-envelopes [] :stdout-events []}

                 :else
                 (let [resolved (resolve-counterparty state effective-receiver)]
                   (if-not (:ok? resolved)
                     {:state state :response {"ok" false "error" (:error resolved)} :net-envelopes [] :stdout-events []}
                     (let [receiver-pub (:pubkey resolved)
                           pname (:petname resolved)]
                       (if (or (= (:pubkey state) receiver-pub)
                               (= payer-id receiver-pub))
                         {:state state :response {"ok" false "error" "cannot-escrow-self"} :net-envelopes [] :stdout-events []}
                         (let [dac-auth (check-dac-spend-authorization state amount ["lock-intent" "settle" "settle-intent"])]
                           (if-not (:ok? dac-auth)
                             {:state state :response {"ok" false "error" (:error dac-auth)} :net-envelopes [] :stdout-events []}
                             (let [acct (:account state)
                                   spendable (when acct (parse-long-safe (or (:spendable acct) (:balance acct)) 0))]
                               (if (and acct (< spendable amount))
                                 {:state state :response {"ok" false "error" "insufficient-balance"} :net-envelopes [] :stdout-events []}
                                 (let [raw-eid (or (get cmd-map "intent_id") (get cmd-map "intent-id")
                                                   (:intent_id cmd-map) (:intent-id cmd-map)
                                                   (get cmd-map "escrow_id") (get cmd-map "escrow-id")
                                                   (:escrow_id cmd-map) (:escrow-id cmd-map))
                                       nonce (str (inc (long (count (:escrows state {})))))
                                       escrow-id (or (when (and (string? raw-eid) (not (str/blank? raw-eid))) raw-eid)
                                                     (escrow/compute-escrow-id payer-id receiver-pub amount deliverable-hash curr-ep expires-epoch nonce))
                                       base-payload (cond-> {:type :lock-intent
                                                             :escrow-id escrow-id
                                                             :payer payer-id
                                                             :receiver receiver-pub
                                                             :amount amount
                                                             :deliverable-hash deliverable-hash
                                                             :created-epoch curr-ep
                                                             :expires-epoch expires-epoch
                                                             :epoch curr-ep
                                                             :receipt-id (str "lock:" escrow-id)}
                                                      puzzle-hash (assoc :puzzle-hash puzzle-hash))]
                                   (if (and rotated? (not has-mldsa?))
                                     {:state (update-in state [:diagnostics :lock-intent-missing-mldsa65-keypair] (fnil inc 0))
                                      :response {"ok" false "error" "missing-mldsa65-keypair"}
                                      :effects [{:type :diagnose :effect :diagnose :reason :lock-intent-missing-mldsa65-keypair}]
                                      :net-envelopes []
                                      :stdout-events []}
                                     (let [intent-payload (if rotated?
                                                            (attach-event-principal-proof base-payload opts)
                                                            base-payload)
                                           active-dac (when-let [d (:dac state)]
                                                        (when (:ok? (verify-dac d {:expected-agent-pubkey (:pubkey state)
                                                                                   :current-epoch curr-ep
                                                                                   :revoked-dac-ids (:revoked-dacs state)}))
                                                          d))
                                           envelope (wrap-agent-event intent-payload (:pubkey state) privkey-bytes active-dac)
                                           local-escrow (cond-> {:escrow-id escrow-id
                                                                 :payer payer-id
                                                                 :receiver receiver-pub
                                                                 :amount amount
                                                                 :deliverable-hash deliverable-hash
                                                                 :created-epoch curr-ep
                                                                 :expires-epoch expires-epoch
                                                                 :status :locked}
                                                          puzzle-hash (assoc :puzzle-hash puzzle-hash)
                                                          (and (string? raw-psrc) (not (str/blank? raw-psrc)))
                                                          (assoc :puzzle-source raw-psrc))
                                           new-state (cond-> (-> state
                                                                 (assoc-in [:escrows escrow-id] local-escrow)
                                                                 (assoc :dac-spend (:new-dac-spend dac-auth)))
                                                       acct (update-in [:account :spendable] - amount))]
                                       {:state new-state
                                        :response (cond-> {"ok" true
                                                           "escrow_id" escrow-id
                                                           "intent_id" escrow-id
                                                           "payer" payer-id
                                                           "receiver" receiver-pub
                                                           "amount" amount
                                                           "deliverable_hash" deliverable-hash
                                                           "expires_epoch" expires-epoch
                                                           "timeout_epoch" expires-epoch
                                                           "status" "locked"}
                                                    puzzle-hash (assoc "puzzle_hash" puzzle-hash)
                                                    pname (assoc "receiver_petname" pname))
                                        :net-envelopes [envelope]
                                        :stdout-events []}))))))))))))))))))))

(defn- exec-release-intent
  ([state cmd-map privkey-bytes]
   (exec-release-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "release-intent")
     (let [principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           escrow-id (or (get cmd-map "intent_id") (get cmd-map "intent-id")
                         (:intent_id cmd-map) (:intent-id cmd-map)
                         (get cmd-map "escrow_id") (get cmd-map "escrow-id")
                         (:escrow_id cmd-map) (:escrow-id cmd-map))]
       (if (or (nil? escrow-id) (and (string? escrow-id) (str/blank? escrow-id)))
         {:state state :response {"ok" false "error" "missing-escrow-id"} :net-envelopes [] :stdout-events []}
         (let [preimage (or (get cmd-map "preimage") (:preimage cmd-map)
                            (get cmd-map "deliverable") (:deliverable cmd-map))
               raw-sig (or (get cmd-map "payer_signature") (get cmd-map "payer-signature")
                           (:payer_signature cmd-map) (:payer-signature cmd-map))
               raw-psrc (or (get cmd-map "puzzle_source") (get cmd-map "puzzle-source")
                            (:puzzle_source cmd-map) (:puzzle-source cmd-map))
               raw-sol (or (get cmd-map "solution") (:solution cmd-map))
               parsed-sol (when (some? raw-sol) (parse-structured-arg raw-sol))
               solution (if (and (map? parsed-sol)
                                 (or (string? (:mode parsed-sol))
                                     (string? (get parsed-sol "mode"))))
                          (let [m-str (or (:mode parsed-sol) (get parsed-sol "mode"))]
                            (-> parsed-sol
                                (dissoc "mode")
                                (assoc :mode (keyword m-str))))
                          parsed-sol)
               local-escrow (get-in state [:escrows escrow-id])
               d-hash (or (when local-escrow (:deliverable-hash local-escrow))
                          (get cmd-map "deliverable_hash") (get cmd-map "deliverable-hash")
                          (:deliverable_hash cmd-map) (:deliverable-hash cmd-map))
               p-src? (and (string? raw-psrc) (not (str/blank? raw-psrc)))
               sci-missing? (and p-src? (not (puzzle/sci-loaded?)))
               p-hash (or (when local-escrow (:puzzle-hash local-escrow))
                          (get cmd-map "puzzle_hash") (get cmd-map "puzzle-hash")
                          (:puzzle_hash cmd-map) (:puzzle-hash cmd-map)
                          (when (and p-src? (not sci-missing?))
                            (puzzle/puzzle-cid raw-psrc)))
               eff-psrc (or (when p-src? raw-psrc)
                            (when local-escrow (:puzzle-source local-escrow))
                            (when (= p-hash (puzzle/standard-htlc-cid))
                              puzzle/standard-htlc-puzzle-source))
               is-puzzle? (or p-src? (some? p-hash))
               eff-amount (long (or (when local-escrow (:amount local-escrow))
                                    (get cmd-map "amount") (:amount cmd-map) 0))
               eff-receiver (or (when local-escrow (:receiver local-escrow))
                                (get cmd-map "receiver") (get cmd-map "recipient")
                                (:receiver cmd-map) (:recipient cmd-map)
                                (:pubkey state))
               eff-payer (or (when local-escrow (:payer local-escrow))
                             (get cmd-map "payer") (:payer cmd-map)
                             (:pubkey state))
            ;; BIP-026 S1.3 (B8) + D3: Receiver-safe local fail-closed eval-puzzle pre-validation.
            ;; Runs whenever `eff-psrc` is known (both local puzzle escrows, even with missing solution,
            ;; and remote/unseen escrows supplied with `puzzle_source`).
               local-eval (when (and eff-psrc (not sci-missing?))
                            (executor/eval-puzzle-via-boundary
                             eff-psrc
                             (or solution {})
                             {:amount eff-amount
                              :receiver eff-receiver
                              :payer eff-payer
                              :deliverable-hash d-hash
                              :puzzle-hash p-hash
                              :epoch (effective-chain-epoch state)
                              :escrow-id escrow-id}))]
           (if (or sci-missing? (and local-eval (not (:valid? local-eval))))
             {:state (update-in state [:diagnostics :release-intent-preeval-rejected] (fnil inc 0))
              :response (cond-> {"ok" false
                                 "error" (if sci-missing?
                                           "sci-runtime-not-loaded"
                                           (name (or (:error local-eval) :puzzle-eval-failed)))}
                          (:message local-eval) (assoc "detail" (:message local-eval)))
              :net-envelopes []
              :stdout-events []}
             (let [local-payer (when local-escrow (:payer local-escrow))
                   is-payer? (or (= (:pubkey state) local-payer)
                                 (and (some? principal-id) (= principal-id local-payer)))
                   needs-pqc-proof? (and rotated? (not is-puzzle?) (nil? preimage)
                                         (or is-payer? (nil? local-escrow)))
                   final-sig (or raw-sig
                                 (when (and (not is-puzzle?)
                                            (not rotated?)
                                            (= (:pubkey state) local-payer)
                                            (string? d-hash))
                                   (escrow/sign-escrow-release privkey-bytes escrow-id d-hash)))]
               (if (and needs-pqc-proof? (not has-mldsa?))
                 {:state (update-in state [:diagnostics :release-intent-missing-mldsa65-keypair] (fnil inc 0))
                  :response {"ok" false "error" "missing-mldsa65-keypair"}
                  :effects [{:type :diagnose :effect :diagnose :reason :release-intent-missing-mldsa65-keypair}]
                  :net-envelopes []
                  :stdout-events []}
                 (let [base-payload (cond-> {:type :release-intent
                                             :escrow-id escrow-id
                                             :epoch (effective-chain-epoch state)
                                             :receipt-id (str "release:" escrow-id)}
                                      preimage (assoc :preimage preimage)
                                      final-sig (assoc :payer-signature final-sig)
                                      raw-psrc (assoc :puzzle-source raw-psrc)
                                      (some? solution) (assoc :solution solution))
                       release-payload (if (and needs-pqc-proof? has-mldsa?)
                                         (attach-event-principal-proof base-payload opts)
                                         base-payload)
                       envelope (wrap-agent-event release-payload (:pubkey state) privkey-bytes)
                       new-state (if local-escrow
                                   (assoc-in state [:escrows escrow-id :status] :release-submitted)
                                   state)]
                   {:state new-state
                    :response {"ok" true "escrow_id" escrow-id "intent_id" escrow-id "status" "release-submitted"}
                    :net-envelopes [envelope]
                    :stdout-events []}))))))))))

(defn- exec-refund-intent
  ([state cmd-map privkey-bytes]
   (exec-refund-intent state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (if (nil? privkey-bytes)
     (keystore-locked-result state "refund-intent")
     (let [principal-id (or (:principal-id state) (:principal-id opts))
           rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
           has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                           (some? (:mldsa65-pk-hex opts)))
           escrow-id (or (get cmd-map "intent_id") (get cmd-map "intent-id")
                         (:intent_id cmd-map) (:intent-id cmd-map)
                         (get cmd-map "escrow_id") (get cmd-map "escrow-id")
                         (:escrow_id cmd-map) (:escrow-id cmd-map))]
       (if (or (nil? escrow-id) (and (string? escrow-id) (str/blank? escrow-id)))
         {:state state :response {"ok" false "error" "missing-escrow-id"} :net-envelopes [] :stdout-events []}
         (if (and rotated? (not has-mldsa?))
           {:state (update-in state [:diagnostics :refund-intent-missing-mldsa65-keypair] (fnil inc 0))
            :response {"ok" false "error" "missing-mldsa65-keypair"}
            :effects [{:type :diagnose :effect :diagnose :reason :refund-intent-missing-mldsa65-keypair}]
            :net-envelopes []
            :stdout-events []}
           (let [local-escrow (get-in state [:escrows escrow-id])
                 current-epoch (long (effective-chain-epoch state))
                 expires-epoch (when-let [e (or (:expires-epoch local-escrow)
                                                (get local-escrow "expires-epoch")
                                                (:expires_epoch local-escrow)
                                                (get local-escrow "expires_epoch"))]
                                 (parse-long-safe e nil))
                 self-pk (normalize-pubkey-hex (:pubkey state))
                 raw-recv (or (:receiver local-escrow) (get local-escrow "receiver")
                              (:recipient local-escrow) (get local-escrow "recipient"))
                 receiver (normalize-pubkey-hex raw-recv)
                 receiver-voluntary? (or (and (some? self-pk) (= self-pk receiver))
                                         (and (some? principal-id) (= principal-id raw-recv)))]
             (if (and local-escrow
                      (some? expires-epoch)
                      (not receiver-voluntary?)
                      (<= current-epoch expires-epoch))
               {:state state
                :response {"ok" false
                           "error" "escrow-not-expired"
                           "escrow_id" escrow-id
                           "intent_id" escrow-id
                           "current_epoch" current-epoch
                           "expires_epoch" expires-epoch}
                :net-envelopes []
                :stdout-events []}
               (let [base-payload {:type :refund-intent
                                   :escrow-id escrow-id
                                   :epoch current-epoch
                                   :receipt-id (str "refund:" escrow-id)}
                     refund-payload (if rotated?
                                      (attach-event-principal-proof base-payload opts)
                                      base-payload)
                     envelope (wrap-agent-event refund-payload (:pubkey state) privkey-bytes)
                     new-state (if local-escrow
                                 (assoc-in state [:escrows escrow-id :status] :refund-submitted)
                                 state)]
                 {:state new-state
                  :response {"ok" true "escrow_id" escrow-id "intent_id" escrow-id "status" "refund-submitted"}
                  :net-envelopes [envelope]
                  :stdout-events []})))))))))

(defn- exec-escrows
  ([state]
   (exec-escrows state {}))
  ([state cmd-map]
   (let [raw-snapshots (or (get cmd-map "snapshots") (:snapshots cmd-map)
                           (when-let [s (or (get cmd-map "snapshot") (:snapshot cmd-map))]
                             [s]))]
     (if raw-snapshots
       (let [sync-res (exec-sync-account state cmd-map)]
         (if (get-in sync-res [:response "ok"])
           (exec-escrows (:state sync-res) (dissoc cmd-map "snapshots" :snapshots "snapshot" :snapshot))
           sync-res))
       (let [enriched (mapv (fn [[eid esc]]
                              (let [payer (:payer esc)
                                    receiver (:receiver esc)
                                    payer-pname (when payer (pubkey->petname state payer))
                                    recv-pname (when receiver (pubkey->petname state receiver))
                                    status-str (name (or (:status esc) :locked))]
                                (cond-> (assoc esc
                                               :escrow_id eid
                                               :escrow-id eid
                                               :status status-str)
                                  (:settled-epoch esc) (assoc :settled_epoch (:settled-epoch esc))
                                  (:net-amount esc) (assoc :net_amount (:net-amount esc))
                                  (:refund-reason esc) (assoc :refund_reason (:refund-reason esc))
                                  payer-pname (assoc :payer_petname payer-pname)
                                  recv-pname (assoc :receiver_petname recv-pname))))
                            (vec (:escrows state {})))]
         {:state state
          :response {"ok" true "escrows" enriched}
          :net-envelopes []
          :stdout-events []})))))

(defn- exec-submit-vouchers [state cmd-map privkey-bytes]
  (let [raw-vouchers (or (get cmd-map "vouchers")
                         (:vouchers cmd-map)
                         (:vouchers state)
                         [])
        compacted (->> raw-vouchers
                       (keep (fn [raw]
                               (let [ack-map (if (record? raw)
                                               (reduce-kv assoc {} raw)
                                               {:callee (or (get raw "callee") (:callee raw))
                                                :home-node (or (get raw "home_node") (get raw "home-node") (:home-node raw))
                                                :epoch (long (or (get raw "epoch") (:epoch raw) 0))
                                                :offer-hash (or (get raw "offer_hash") (get raw "offer-hash") (:offer-hash raw))
                                                :seq (long (or (get raw "seq") (:seq raw) 0))
                                                :cumulative-debit (long (or (get raw "cumulative_debit") (get raw "cumulative-debit") (:cumulative-debit raw) 0))
                                                :signature (or (get raw "signature") (:signature raw))})
                                     ack (try (rendezvous/map->DeliveryAck ack-map) (catch #?(:clj Exception :cljs :default) _ nil))]
                                 (when (and ack (rendezvous/verify-delivery-ack ack))
                                   ack))))
                       bundle/compact-vouchers)]
    (if (empty? compacted)
      {:state state
       :response {"ok" false "error" "no-valid-vouchers"}
       :net-envelopes []
       :stdout-events []}
      (let [voucher-env (wrap-agent-event
                         {:type :submit-vouchers
                          :vouchers (mapv #(reduce-kv assoc {} %) compacted)
                          :epoch (effective-chain-epoch state)}
                         (:pubkey state)
                         privkey-bytes)
            new-state (assoc state :vouchers [])]
        {:state new-state
         :response {"ok" true "submitted_count" (count compacted)}
         :net-envelopes [voucher-env]
         :stdout-events []}))))

(def ^:private petname-validation-reason
  "Petname must be 1-64 chars matching ^[a-zA-Z0-9._-]+$ (optional leading @) and must not be a hex pubkey or ech1... address.")

(defn- exec-petname-set [state cmd-map]
  (let [raw-pname (or (get cmd-map "petname") (get cmd-map "name") (get cmd-map "nickname")
                      (:petname cmd-map) (:name cmd-map) (:nickname cmd-map))
        raw-pub (or (get cmd-map "pubkey") (:pubkey cmd-map))
        pname (normalize-petname raw-pname)
        pub (normalize-pubkey-hex raw-pub)
        ov (if (contains? cmd-map "overwrite")
             (get cmd-map "overwrite")
             (:overwrite cmd-map))
        overwrite? (boolean (or (true? ov)
                                (and (string? ov) (= "true" (str/lower-case (str/trim ov))))))]
    (cond
      (nil? pname)
      {:state state
       :response {"ok" false "error" "invalid-petname" "reason" petname-validation-reason}
       :net-envelopes []
       :stdout-events []}

      (nil? pub)
      {:state state
       :response {"ok" false "error" "invalid-pubkey"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [existing-pub (get-in state [:petnames pname])
            existing-pname (pubkey->petname state pub)]
        (cond
          ;; Idempotent: already bound to the same pubkey
          (= existing-pub pub)
          {:state state
           :response {"ok" true "petname" pname "pubkey" pub}
           :net-envelopes []
           :stdout-events []}

          ;; Conflict without overwrite
          (and (not overwrite?) (or (some? existing-pub) (some? existing-pname)))
          {:state state
           :response (cond-> {"ok" false "error" "petname-conflict"}
                       existing-pub (assoc "existing_pubkey" existing-pub)
                       existing-pname (assoc "existing_petname" existing-pname))
           :net-envelopes []
           :stdout-events []}

          ;; Valid set or overwrite: clean old bindings and set new 1:1 binding
          :else
          (let [clean-petnames (cond-> (:petnames state {})
                                 existing-pname (dissoc existing-pname))
                new-petnames (assoc clean-petnames pname pub)
                new-state (assoc state :petnames new-petnames)]
            {:state new-state
             :response {"ok" true "petname" pname "pubkey" pub}
             :net-envelopes []
             :stdout-events []}))))))

(defn- exec-petname-list [state]
  {:state state
   :response {"ok" true
              "petnames" (into (sorted-map) (:petnames state {}))
              "count" (count (:petnames state {}))}
   :net-envelopes []
   :stdout-events []})

(defn- exec-petname-remove [state cmd-map]
  (let [raw-pname (or (get cmd-map "petname") (get cmd-map "name") (get cmd-map "nickname")
                      (:petname cmd-map) (:name cmd-map) (:nickname cmd-map))
        raw-pub (or (get cmd-map "pubkey") (:pubkey cmd-map))
        pname (or (when raw-pname (normalize-petname raw-pname))
                  (when raw-pub (pubkey->petname state raw-pub)))
        pub (when pname (get-in state [:petnames pname]))]
    (if (and pname pub)
      (let [norm-pub (or (kp/normalize-pubkey-hex pub) pub)
            prev-seq (long (or (get-in state [:petname-tombstones norm-pub :seq])
                               (get-in state [:rolodex :seq])
                               (:backup-seq state)
                               0))
            now-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))
            new-state (-> state
                          (update :petnames dissoc pname)
                          (update :petname-meta dissoc norm-pub pub)
                          (assoc-in [:petname-tombstones norm-pub]
                                    {:deleted-ms now-ms
                                     :seq (inc prev-seq)
                                     :petname pname}))]
        {:state new-state
         :response {"ok" true "removed" true "petname" pname "pubkey" pub}
         :net-envelopes []
         :stdout-events []})
      {:state state
       :response {"ok" false "error" "petname-not-found"}
       :net-envelopes []
       :stdout-events []})))

(defn- exec-petname-resolve [state cmd-map]
  (let [raw-pname (or (get cmd-map "petname") (get cmd-map "name") (get cmd-map "nickname")
                      (:petname cmd-map) (:name cmd-map) (:nickname cmd-map))
        raw-pub (or (get cmd-map "pubkey") (:pubkey cmd-map))
        raw-tgt (or (get cmd-map "target") (:target cmd-map))
        resolved (cond
                   raw-pname
                   (when-let [pname (normalize-petname raw-pname)]
                     (when-let [pub (get-in state [:petnames pname])]
                       {:petname pname :pubkey pub}))

                   raw-pub
                   (when-let [pub (normalize-pubkey-hex raw-pub)]
                     (when-let [pname (pubkey->petname state pub)]
                       {:petname pname :pubkey pub}))

                   raw-tgt
                   (let [res (resolve-counterparty state raw-tgt)]
                     (when (and (:ok? res) (:petname res))
                       {:petname (:petname res) :pubkey (:pubkey res)}))

                   :else nil)]
    (if resolved
      {:state state
       :response {"ok" true "petname" (:petname resolved) "pubkey" (:pubkey resolved)}
       :net-envelopes []
       :stdout-events []}
      {:state state
       :response {"ok" false "error" "petname-not-found"}
       :net-envelopes []
       :stdout-events []})))

(def ^:private default-faucet-spend-dac-cap-ech
  "Confirmed INC-001 faucet Spend-DAC default cap: 1,000,000 ECH."
  1000000)

(def ^:private default-faucet-spend-dac-ttl-epochs
  "Confirmed INC-001 faucet Spend-DAC default expiry: 30 days (720 hourly epochs)."
  720)

(defn- normalize-allowed-ops
  [raw-ops]
  (when (some? raw-ops)
    (let [parsed (if (string? raw-ops)
                   (let [trimmed (str/trim raw-ops)]
                     (if (or (str/starts-with? trimmed "[")
                             (str/starts-with? trimmed "#{"))
                       (parse-structured-arg trimmed)
                       (remove str/blank? (map str/trim (str/split trimmed #",")))))
                   raw-ops)]
      (when (coll? parsed)
        (let [kws (into #{}
                        (keep (fn [x]
                                (cond
                                  (keyword? x) x
                                  (and (string? x) (not (str/blank? x)))
                                  (keyword (str/replace (str/trim x) #"^:+" ""))
                                  :else nil)))
                        parsed)]
          (when (seq kws) kws))))))

(defn- exec-vault-status
  "D4: Pure `/ctl` handler inspecting local/chartered `bitecho.circles.vault` state
   and exact 7-bucket conservation."
  [state _cmd-map]
  (let [vst (or (:vault-state state) (vault/init-vaults-state {}))
        cons-chk (vault/verify-7-bucket-conservation vst)
        vaults-map (into {}
                         (map (fn [[vid v]]
                                [(str vid)
                                 {"vault_id" (str vid)
                                  "entity_uri" (:entity-uri v)
                                  "custody_bucket" (when-let [b (:custody-bucket v)] (name b))
                                  "balance" (long (or (:balance v) 0))
                                  "status" (when-let [s (:status v)] (name s))
                                  "created_epoch" (long (or (:created-epoch v) 0))}]))
                         (or (:vaults vst) {}))
        vdacs-map (into {}
                        (map (fn [[did d]]
                               [(str did)
                                {"dac_id" (str did)
                                 "vault_id" (:vault-id d)
                                 "holder_pubkey" (:holder-pubkey d)
                                 "max_per_epoch_bps" (long (or (:max-per-epoch-bps d) 0))
                                 "issued_epoch" (long (or (:issued-epoch d) 0))
                                 "expires_epoch" (long (or (:expires-epoch d) 0))
                                 "revoked" (boolean (:revoked? d))}]))
                        (or (:vault-spend-dacs vst) {}))]
    {:state state
     :response {"ok" true
                "vaults_count" (count vaults-map)
                "vault_spend_dacs_count" (count vdacs-map)
                "root_unallocated" (long (or (:root-unallocated vst) 0))
                "genesis_custody_supply" (long (or (:genesis-custody-supply vst) 0))
                "conservation_ok" (true? (:ok? cons-chk))
                "vaults" vaults-map
                "vault_spend_dacs" vdacs-map}
     :net-envelopes []
     :stdout-events []}))

(defn- effective-network-domain
  "BIP-038 (H3): Resolves the active network URI and genesis CID for domain-separated
   vault Spend-DAC signing tuples, falling back to `[:bootstrap :network-uri]` /
   `config/resolve-network-uri` just like `exec-transfer`."
  [state]
  {:network-uri (str (or (:network-uri state)
                         (get-in state [:bootstrap :network-uri])
                         (config/resolve-network-uri (:bootstrap state))
                         ""))
   :network-genesis-cid (str (or (:network-genesis-cid state)
                                 (get-in state [:bootstrap :network-genesis-cid])
                                 ""))})

(defn- exec-vault-create
  "BIP-038 Gate 3: Pure `/ctl` handler creating a persistent consensus vault (`:vault-create`).
   Signs `vault/vault-create-signing-tuple` via `crypto/sign-canonical` and emits a consensus
   `:vault-create` envelope to validators."
  [state cmd-map privkey-bytes]
  (let [vault-id (or (get cmd-map "vault_id") (get cmd-map "vault-id")
                     (:vault_id cmd-map) (:vault-id cmd-map))
        amount (long (or (parse-long-safe (or (get cmd-map "amount") (:amount cmd-map)
                                              (get cmd-map "balance") (:balance cmd-map))
                                          nil)
                         0))
        cur-ep (effective-chain-epoch state)
        entity-uri (str (or (get cmd-map "entity_uri") (get cmd-map "entity-uri")
                            (:entity_uri cmd-map) (:entity-uri cmd-map)
                            (str "bitecho://vault/" vault-id)))
        raw-bucket (or (get cmd-map "custody_bucket") (get cmd-map "custody-bucket")
                       (:custody_bucket cmd-map) (:custody-bucket cmd-map)
                       :ecosystem)
        custody-bucket (if (keyword? raw-bucket) raw-bucket (keyword (str raw-bucket)))
        payer-pk (or (:pubkey state) (get-in state [:identity :pubkey]))
        puzzle-hash (or (get cmd-map "puzzle_hash") (get cmd-map "puzzle-hash")
                        (:puzzle_hash cmd-map) (:puzzle-hash cmd-map)
                        (crypto/sha256-hex (fressian/utf8->bytes (str "vault:" vault-id ":" payer-pk))))]
    (cond
      (or (not (string? vault-id)) (str/blank? vault-id))
      {:state state
       :response {"ok" false "error" "missing-vault-id"}
       :net-envelopes []
       :stdout-events []}

      (< amount vault/default-min-vault-balance-ech)
      {:state state
       :response {"ok" false "error" "vault-below-min-balance" "min_balance" vault/default-min-vault-balance-ech}
       :net-envelopes []
       :stdout-events []}

      (nil? privkey-bytes)
      {:state state
       :response {"ok" false "error" "missing-privkey"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
            tuple (vault/vault-create-signing-tuple
                   {:network-uri network-uri
                    :network-genesis-cid network-genesis-cid
                    :vault-id (str vault-id)
                    :entity-uri entity-uri
                    :custody-bucket custody-bucket
                    :puzzle-hash puzzle-hash
                    :payer payer-pk
                    :balance amount
                    :created-epoch cur-ep})
            raw-sig (crypto/sign-canonical privkey-bytes tuple)
            sig (if (string? raw-sig) raw-sig (basalt/bytes->hex raw-sig))
            payload {:type :vault-create
                     :vault-id (str vault-id)
                     :entity-uri entity-uri
                     :custody-bucket custody-bucket
                     :puzzle-hash puzzle-hash
                     :payer payer-pk
                     :balance amount
                     :created-epoch cur-ep
                     :signature sig}
            env (wrap-agent-event payload payer-pk privkey-bytes)]
        {:state state
         :response {"ok" true
                    "mode" "consensus-vault"
                    "status" "submitted"
                    "vault_id" (str vault-id)
                    "balance" amount
                    "created_epoch" cur-ep}
         :net-envelopes [env]
         :stdout-events []}))))

(defn- exec-spend-dac-issue
  "D4 + BIP-038 Gate 2: Pure `/ctl` handler issuing a Spend-DAC.
   - When `vault_id` is supplied: signs and emits a consensus `:vault-spend-dac-issue`
     envelope (`:mode \"consensus-vault\"`).
   - Otherwise: issues a local off-chain/RPC `bitecho-spend-dac-v1` voucher
     (`:mode \"local-only\"`, `:net-envelopes []`)."
  [state cmd-map privkey-bytes]
  (let [dac-id (or (get cmd-map "dac_id") (get cmd-map "dac-id")
                   (:dac_id cmd-map) (:dac-id cmd-map))
        vault-id (or (get cmd-map "vault_id") (get cmd-map "vault-id")
                     (:vault_id cmd-map) (:vault-id cmd-map))
        raw-holder (or (get cmd-map "holder") (get cmd-map "holder_pubkey")
                       (:holder cmd-map) (:holder-pubkey cmd-map))
        resolved (when raw-holder (resolve-counterparty state raw-holder))
        holder-pk (if (and (map? resolved) (:pubkey resolved))
                    (:pubkey resolved)
                    raw-holder)
        cur-ep (effective-chain-epoch state)
        cap (long (or (parse-long-safe (or (get cmd-map "cap") (:cap cmd-map)
                                           (get cmd-map "max_amount") (get cmd-map "max-amount")
                                           (:max_amount cmd-map) (:max-amount cmd-map))
                                       nil)
                      default-faucet-spend-dac-cap-ech))
        max-bps (long (or (parse-long-safe (or (get cmd-map "max_per_epoch_bps") (get cmd-map "max-per-epoch-bps")
                                               (:max_per_epoch_bps cmd-map) (:max-per-epoch-bps cmd-map))
                                           nil)
                          500))
        ttl (long (or (parse-long-safe (or (get cmd-map "ttl_epochs") (get cmd-map "ttl-epochs")
                                           (:ttl_epochs cmd-map) (:ttl-epochs cmd-map))
                                       nil)
                      default-faucet-spend-dac-ttl-epochs))
        exp-ep (long (or (parse-long-safe (or (get cmd-map "expiry_epoch") (get cmd-map "expiry-epoch")
                                              (:expiry_epoch cmd-map) (:expiry-epoch cmd-map)
                                              (get cmd-map "expires_epoch") (get cmd-map "expires-epoch")
                                              (:expires_epoch cmd-map) (:expires-epoch cmd-map))
                                          nil)
                         (+ cur-ep ttl)))
        allowed-ops (normalize-allowed-ops (or (get cmd-map "allowed_ops") (get cmd-map "allowed-ops")
                                               (:allowed_ops cmd-map) (:allowed-ops cmd-map)))]
    (cond
      (or (nil? dac-id) (str/blank? (str dac-id)))
      {:state state :response {"ok" false "error" "missing-dac-id"} :net-envelopes [] :stdout-events []}

      (or (nil? holder-pk) (str/blank? (str holder-pk)))
      {:state state :response {"ok" false "error" "missing-holder"} :net-envelopes [] :stdout-events []}

      (and (string? vault-id) (not (str/blank? vault-id)))
      (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
            tuple (vault/dac-issue-signing-tuple
                   {:network-uri network-uri
                    :network-genesis-cid network-genesis-cid
                    :dac-id (str dac-id)
                    :vault-id (str vault-id)
                    :holder-pubkey (str holder-pk)
                    :max-per-epoch-bps max-bps
                    :issued-epoch cur-ep
                    :expires-epoch exp-ep})
            sig-hex (basalt/bytes->hex (crypto/sign-canonical privkey-bytes tuple))
            payload {:type :vault-spend-dac-issue
                     :dac-id (str dac-id)
                     :vault-id (str vault-id)
                     :holder-pubkey (str holder-pk)
                     :max-per-epoch-bps max-bps
                     :issued-epoch cur-ep
                     :expires-epoch exp-ep
                     :signer-pubkey (:pubkey state)
                     :signature sig-hex
                     :receipt-id (str "vdac-issue:" vault-id ":" dac-id)}
            envelope (wrap-agent-event payload (:pubkey state) privkey-bytes)]
        {:state state
         :response {"ok" true
                    "mode" "consensus-vault"
                    "status" "submitted"
                    "dac_id" (str dac-id)
                    "vault_id" (str vault-id)
                    "issuer" (:pubkey state)
                    "holder" (str holder-pk)
                    "max_per_epoch_bps" max-bps
                    "issued_epoch" cur-ep
                    "expires_epoch" exp-ep
                    "revoked" false}
         :net-envelopes [envelope]
         :stdout-events []})

      (not (pos? cap))
      {:state state :response {"ok" false "error" "invalid-cap"} :net-envelopes [] :stdout-events []}

      :else
      (let [eff-allowed-ops (if (seq allowed-ops)
                              allowed-ops
                              spend-dac/default-faucet-allowed-ops)
            rec (spend-dac/issue-spend-dac
                 (:pubkey state)
                 privkey-bytes
                 {:dac-id (str dac-id)
                  :holder (str holder-pk)
                  :cap cap
                  :issued-epoch cur-ep
                  :expiry-epoch exp-ep
                  :allowed-ops eff-allowed-ops})
            next-st (assoc-in state [:spend-dacs (str dac-id)] rec)]
        {:state next-st
         :response (cond-> {"ok" true
                            "mode" "local-only"
                            "dac_id" (str dac-id)
                            "issuer" (:issuer rec)
                            "holder" (:holder rec)
                            "cap" (long (:cap rec))
                            "issued_epoch" (long (:issued-epoch rec))
                            "expiry_epoch" (long (:expiry-epoch rec))
                            "revoked" false}
                     (seq (:allowed-ops rec))
                     (assoc "allowed_ops" (vec (sort (map name (:allowed-ops rec))))))
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-spend-dac-list
  "D4 + BIP-038 Gate 1: Pure `/ctl` handler listing all 3 DAC schemas cleanly separated:
   - `spend_dacs`: off-chain/RPC `bitecho-spend-dac-v1` vouchers
   - `vault_spend_dacs`: synced on-chain `:vault-spend-dac-*` allowances
   - `anchor_dac`: attached `bitecho-dac-v1` anchor delegation DAC (if any)"
  [state _cmd-map]
  (let [dacs (or (:spend-dacs state) {})
        items (vec (for [[did rec] (sort-by key dacs)]
                     (let [cap (long (or (:cap rec) 0))
                           spent (long (or (:spent rec) 0))]
                       (cond-> {"dac_id" (str did)
                                "issuer" (:issuer rec)
                                "holder" (:holder rec)
                                "cap" cap
                                "spent" spent
                                "remaining" (max 0 (- cap spent))
                                "issued_epoch" (long (or (:issued-epoch rec) 0))
                                "expiry_epoch" (long (or (:expiry-epoch rec) 0))
                                "revoked" (boolean (:revoked? rec))}
                         (seq (:allowed-ops rec))
                         (assoc "allowed_ops" (vec (sort (map name (:allowed-ops rec)))))))))
        vdacs (vec (for [[did d] (sort-by key (or (get-in state [:vault-state :vault-spend-dacs]) {}))]
                     {"dac_id" (str did)
                      "vault_id" (:vault-id d)
                      "holder" (:holder-pubkey d)
                      "max_per_epoch_bps" (long (or (:max-per-epoch-bps d) 0))
                      "issued_epoch" (long (or (:issued-epoch d) 0))
                      "expires_epoch" (long (or (:expires-epoch d) 0))
                      "revoked" (boolean (:revoked? d))}))]
    {:state state
     :response {"ok" true
                "count" (+ (count items) (count vdacs) (if (:dac state) 1 0))
                "spend_dacs_count" (count items)
                "vault_spend_dacs_count" (count vdacs)
                "spend_dacs" items
                "vault_spend_dacs" vdacs
                "anchor_dac" (:dac state)}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-spend-dac-spend
  "D4 + BIP-038 Gate 2: Pure `/ctl` handler for Spend-DAC spends.
   - When `vault_id` is supplied: signs and emits a consensus `:vault-spend-dac-spend`
     envelope (`:mode \"consensus-vault\"`).
   - Otherwise: validates and applies local off-chain `bitecho-spend-dac-v1` debit
     (`:mode \"local-only\"`, `:net-envelopes []`)."
  [state cmd-map privkey-bytes]
  (let [dac-id (or (get cmd-map "dac_id") (get cmd-map "dac-id")
                   (:dac_id cmd-map) (:dac-id cmd-map))
        vault-id (or (get cmd-map "vault_id") (get cmd-map "vault-id")
                     (:vault_id cmd-map) (:vault-id cmd-map))
        cur-ep (effective-chain-epoch state)
        raw-recip (or (get cmd-map "recipient") (get cmd-map "receiver") (get cmd-map "to")
                      (:recipient cmd-map) (:receiver cmd-map) (:to cmd-map) (:pubkey state))
        resolved (when raw-recip (resolve-counterparty state raw-recip))
        recip-pk (if (and (map? resolved) (:pubkey resolved))
                   (:pubkey resolved)
                   (str raw-recip))
        amount (long (or (parse-long-safe (or (get cmd-map "amount") (:amount cmd-map)) nil) 0))
        holder-priv-hex (or (get cmd-map "holder_privkey_hex") (get cmd-map "holder-privkey-hex")
                            (:holder_privkey_hex cmd-map) (:holder-privkey-hex cmd-map))
        holder-priv (if (and (string? holder-priv-hex) (not (str/blank? holder-priv-hex)))
                      (basalt/hex->bytes holder-priv-hex)
                      privkey-bytes)]
    (if (and (string? vault-id) (not (str/blank? vault-id)))
      (cond
        (or (nil? dac-id) (str/blank? (str dac-id)))
        {:state state :response {"ok" false "error" "missing-dac-id"} :net-envelopes [] :stdout-events []}

        (not (pos? amount))
        {:state state :response {"ok" false "error" "invalid-amount"} :net-envelopes [] :stdout-events []}

        :else
        (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
              nonce (str (or (get cmd-map "nonce") (:nonce cmd-map)
                             (str cur-ep "-" amount "-" (count (or (:used-spend-dac-nonces state) #{})))))
              tuple (vault/dac-spend-signing-tuple
                     {:network-uri network-uri
                      :network-genesis-cid network-genesis-cid
                      :dac-id (str dac-id)
                      :vault-id (str vault-id)
                      :receiver recip-pk
                      :amount amount
                      :epoch cur-ep})
              sig-hex (basalt/bytes->hex (crypto/sign-canonical holder-priv tuple))
              payload {:type :vault-spend-dac-spend
                       :dac-id (str dac-id)
                       :vault-id (str vault-id)
                       :receiver recip-pk
                       :amount amount
                       :epoch cur-ep
                       :nonce nonce
                       :signature sig-hex
                       :receipt-id (str "vdac-spend:" vault-id ":" dac-id ":" cur-ep ":" amount ":" nonce)}
              envelope (wrap-agent-event payload (:pubkey state) privkey-bytes)
              next-st (update state :used-spend-dac-nonces (fnil conj #{}) nonce)]
          {:state next-st
           :response {"ok" true
                      "mode" "consensus-vault"
                      "status" "submitted"
                      "dac_id" (str dac-id)
                      "vault_id" (str vault-id)
                      "receiver" recip-pk
                      "amount" amount
                      "epoch" cur-ep
                      "nonce" nonce}
           :net-envelopes [envelope]
           :stdout-events []}))
      (let [rec (when dac-id (get-in state [:spend-dacs (str dac-id)]))]
        (if-not rec
          {:state (update-in state [:diagnostics :spend-dac-spend-rejected] (fnil inc 0))
           :response {"ok" false "error" "unknown-spend-dac"}
           :net-envelopes []
           :stdout-events []}
          (let [raw-op (or (get cmd-map "op") (:op cmd-map) :transfer)
                op-kw (if (keyword? raw-op)
                        raw-op
                        (keyword (str/replace (str/trim (str raw-op)) #"^:+" "")))
                burn-fee (long (or (parse-long-safe (or (get cmd-map "burn_fee") (get cmd-map "burn-fee")
                                                        (get cmd-map "burn") (:burn-fee cmd-map) (:burn cmd-map))
                                                    nil)
                                   0))
                nonce (str (or (get cmd-map "nonce") (:nonce cmd-map) (str "sdac-" cur-ep "-" amount)))
                intent (spend-dac/sign-spend-dac-intent
                        holder-priv
                        {:dac-id (str dac-id)
                         :holder (:holder rec)
                         :op op-kw
                         :recipient recip-pk
                         :amount amount
                         :burn-fee burn-fee
                         :epoch cur-ep
                         :nonce nonce})
                issuer-pk (:issuer rec)
                issuer-bal (long (or (get-in state [:account :spendable])
                                     (get-in state [:account :balance])
                                     (:cap rec)
                                     0))
                ledger-ctx {:epoch cur-ep
                            :ledger {issuer-pk {:balance issuer-bal}}
                            :spend-dacs (:spend-dacs state)
                            :used-spend-dac-nonces (or (:used-spend-dac-nonces state) #{})}
                res (spend-dac/validate-and-apply-spend-dac-debit ledger-ctx intent)]
            (if (:ok? res)
              (let [st-after (:state res)
                    upd-rec (get-in st-after [:spend-dacs (str dac-id)])
                    next-st (-> state
                                (assoc :spend-dacs (:spend-dacs st-after)
                                       :used-spend-dac-nonces (:used-spend-dac-nonces st-after)))]
                {:state next-st
                 :response {"ok" true
                            "mode" "local-only"
                            "dac_id" (str dac-id)
                            "op" (name op-kw)
                            "amount" amount
                            "burn_fee" burn-fee
                            "spent" (long (or (:spent upd-rec) 0))
                            "remaining" (max 0 (- (long (or (:cap upd-rec) 0))
                                                  (long (or (:spent upd-rec) 0))))}
                 :net-envelopes []
                 :stdout-events []})
              {:state (update-in state [:diagnostics :spend-dac-spend-rejected] (fnil inc 0))
               :response {"ok" false
                          "error" (name (or (:error res) :spend-dac-rejected))}
               :net-envelopes []
               :stdout-events []})))))))

(defn- exec-spend-dac-revoke
  "D4 + BIP-038 Gate 2: Pure `/ctl` handler revoking a Spend-DAC fail-closed.
   - When `vault_id` is supplied: signs and emits a consensus `:vault-spend-dac-revoke`
     envelope (`:mode \"consensus-vault\"`).
   - Otherwise: revokes local off-chain `bitecho-spend-dac-v1` (`:mode \"local-only\"`)."
  [state cmd-map privkey-bytes]
  (let [dac-id (or (get cmd-map "dac_id") (get cmd-map "dac-id")
                   (:dac_id cmd-map) (:dac-id cmd-map))
        vault-id (or (get cmd-map "vault_id") (get cmd-map "vault-id")
                     (:vault_id cmd-map) (:vault-id cmd-map))
        cur-ep (effective-chain-epoch state)]
    (cond
      (or (nil? dac-id) (str/blank? (str dac-id)))
      {:state state :response {"ok" false "error" "missing-dac-id"} :net-envelopes [] :stdout-events []}

      (and (string? vault-id) (not (str/blank? vault-id)))
      (let [{:keys [network-uri network-genesis-cid]} (effective-network-domain state)
            tuple (vault/dac-revoke-signing-tuple
                   {:network-uri network-uri
                    :network-genesis-cid network-genesis-cid
                    :dac-id (str dac-id)
                    :vault-id (str vault-id)})
            sig-hex (basalt/bytes->hex (crypto/sign-canonical privkey-bytes tuple))
            payload {:type :vault-spend-dac-revoke
                     :dac-id (str dac-id)
                     :vault-id (str vault-id)
                     :signer-pubkey (:pubkey state)
                     :signature sig-hex
                     :receipt-id (str "vdac-revoke:" vault-id ":" dac-id)}
            envelope (wrap-agent-event payload (:pubkey state) privkey-bytes)]
        {:state state
         :response {"ok" true "mode" "consensus-vault" "status" "submitted" "dac_id" (str dac-id) "vault_id" (str vault-id) "pending_revocation" true}
         :net-envelopes [envelope]
         :stdout-events []})

      :else
      (let [res (spend-dac/revoke-spend-dac {:spend-dacs (or (:spend-dacs state) {})
                                             :epoch cur-ep}
                                            (:pubkey state)
                                            privkey-bytes
                                            (str dac-id)
                                            cur-ep)]
        (if (:ok? res)
          {:state (assoc state :spend-dacs (get-in res [:state :spend-dacs]))
           :response {"ok" true "mode" "local-only" "dac_id" (str dac-id) "revoked" true}
           :net-envelopes []
           :stdout-events []}
          {:state state
           :response {"ok" false "error" (name (or (:error res) :spend-dac-revoke-failed))}
           :net-envelopes []
           :stdout-events []})))))

(defn- parse-dac-payload-map
  "BIP-038 Gate 1 (#20): Parses an inline JSON or EDN string DAC payload into a map,
   returning `nil` fail-closed on malformed input."
  [raw]
  (cond
    (map? raw) raw
    (string? raw)
    (let [s (str/trim raw)]
      (when-not (str/blank? s)
        (or (try
              (let [parsed #?(:clj (json/read-str s)
                              :cljs (js->clj (js/JSON.parse s)))]
                (when (map? parsed) parsed))
              (catch #?(:clj Exception :cljs :default) _ nil))
            (try
              (let [parsed (edn/read-string s)]
                (when (map? parsed) parsed))
              (catch #?(:clj Exception :cljs :default) _ nil)))))
    :else nil))

(defn- exec-dac-attach
  "BIP-038 Gate 1 (#20): Attaches an anchor delegation DAC (`bitecho-dac-v1`).
   Parses inline JSON/EDN strings fail-closed and explicitly rejects `spend-dac`
   schema maps so anchor DACs and Spend-DACs are never conflated."
  [state cmd-map]
  (let [raw-input (or (get cmd-map "dac") (:dac cmd-map) cmd-map)
        parsed-dac (parse-dac-payload-map raw-input)
        raw-type (when (map? parsed-dac)
                   (or (:type parsed-dac) (get parsed-dac "type")))]
    (cond
      (nil? parsed-dac)
      {:state state
       :response {"ok" false "error" "malformed-dac"}
       :net-envelopes []
       :stdout-events []}

      (contains? #{:spend-dac "spend-dac" :vault-spend-dac "vault-spend-dac"} raw-type)
      {:state state
       :response {"ok" false "error" "wrong-dac-schema-use-spend-dac"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [cur-ep (when (:epoch-initialized? state) (:epoch state))
            res (verify-dac parsed-dac {:expected-agent-pubkey (:pubkey state)
                                        :current-epoch cur-ep
                                        :revoked-dac-ids (:revoked-dacs state)})]
        (if-not (:ok? res)
          {:state state
           :response {"ok" false "error" (:error res)}
           :net-envelopes []
           :stdout-events []}
          (let [dac (:dac res)]
            {:state (assoc state :dac dac)
             :response {"ok" true
                        "dac_id" (:dac-id res)
                        "anchor_pubkey" (:anchor-pubkey res)
                        "agent_pubkey" (:agent-pubkey res)
                        "expires_epoch" (long (or (:expires-epoch dac) (get dac "expires_epoch") 0))}
             :net-envelopes []
             :stdout-events []}))))))

(defn- exec-dac-revoke [state cmd-map]
  (let [raw-input (or (get cmd-map "revocation") (:revocation cmd-map) cmd-map)
        raw-rev (or (parse-dac-payload-map raw-input) raw-input)]
    (if-not (and (map? raw-rev) (verify-dac-revocation raw-rev))
      {:state state
       :response {"ok" false "error" "invalid-dac-revocation"}
       :net-envelopes []
       :stdout-events []}
      (let [rev-map (normalize-wire-map raw-rev)
            dac-id (:dac-id rev-map)
            new-revoked (conj (set (or (:revoked-dacs state) #{})) dac-id)
            attached-dac (:dac state)
            attached-id (or (:dac-id attached-dac) (get attached-dac "dac_id") (get attached-dac "dac-id"))
            cleared-dac? (= attached-id dac-id)
            new-state (cond-> (assoc state :revoked-dacs new-revoked)
                        cleared-dac? (assoc :dac nil))]
        {:state new-state
         :response {"ok" true "revoked" true "dac_id" dac-id}
         :net-envelopes []
         :stdout-events []}))))

(defn split-qualified-directory-name
  "Splits a possibly domain-qualified `<domain>/<path...>` string into `[domain-or-nil path]`
   while preserving BIP-024 hierarchical slash paths (e.g. `root/protocol/dev/nexus`) and
   legacy flat nicknames (`P-SOAK-2` + `BIP-024`)."
  [raw-nick explicit-domain]
  (if (and (string? raw-nick) (not (str/blank? raw-nick)))
    (let [trimmed (str/replace (str/trim raw-nick) #"^/+|/+$" "")
          first-slash (.indexOf trimmed "/")
          non-blank-dom (when (and (string? explicit-domain) (not (str/blank? explicit-domain)))
                          (str/trim explicit-domain))]
      (if (pos? first-slash)
        (let [head (subs trimmed 0 first-slash)
              tail (subs trimmed (inc first-slash))]
          (if (str/includes? head ".")
            [(or non-blank-dom head) tail]
            [non-blank-dom trimmed]))
        [non-blank-dom trimmed]))
    [explicit-domain raw-nick]))

(defn resolve-trusted-directory-pubkeys
  "Resolves the effective trusted directory authority pubkey (string) or set of
   pubkeys for directory verification/lookup.
   Precedence (per-node-owned config with `ns1..ns3` shipped defaults):
   1. Explicit per-command `directory_pubkey` / `directory-pubkey` (pinned to that single key).
   2. Node-owned `:trusted-directory-pubkeys` set on `state` (may be empty `#{}` to distrust all).
   3. Legacy persisted state without `:trusted-directory-pubkeys`: union of
      `config/default-trusted-directory-pubkeys` (`ns1..ns3`) plus any legacy
      `(:trusted-directory-pubkey state)` / bootstrap `:directory-pubkey`."
  [state cmd-map]
  (let [cmd-pub (or (get cmd-map "directory_pubkey") (get cmd-map "directory-pubkey")
                    (:directory_pubkey cmd-map) (:directory-pubkey cmd-map))]
    (cond
      (some? cmd-pub)
      cmd-pub

      (contains? state :trusted-directory-pubkeys)
      (:trusted-directory-pubkeys state)

      :else
      (into config/default-trusted-directory-pubkeys
            (keep #(when (and (string? %) (valid-pubkey-hex? %))
                     (normalize-pubkey-hex %))
                  [(:trusted-directory-pubkey state)
                   (get-in state [:bootstrap :directory-pubkey])])))))

(defn- exec-directory-verify [state cmd-map]
  (let [raw-desc (or (get cmd-map "descriptor") (:descriptor cmd-map) cmd-map)
        dir-pub (resolve-trusted-directory-pubkeys state cmd-map)
        cur-ep (when (:epoch-initialized? state) (:epoch state))
        res (verify-directory-descriptor raw-desc dir-pub cur-ep)]
    (if-not (:ok? res)
      {:state state
       :response {"ok" false "error" (:error res)}
       :net-envelopes []
       :stdout-events []}
      (let [desc-map (:descriptor res)
            nick (:nickname desc-map)
            pub (:pubkey desc-map)
            prev-pub (:prev-pubkey desc-map)
            existing (get-in state [:directory-cache nick])
            existing-pub (when existing (or (:pubkey existing) (get existing "pubkey")))
            norm-pub (normalize-pubkey-hex pub)
            norm-existing (when existing-pub (normalize-pubkey-hex existing-pub))
            norm-prev (when prev-pub (normalize-pubkey-hex prev-pub))]
        (if (and norm-existing
                 (not= norm-existing norm-pub)
                 (or (nil? norm-prev)
                     (not= norm-existing norm-prev)))
          {:state state
           :response {"ok" false "error" "broken-key-continuity"}
           :net-envelopes []
           :stdout-events []}
          (let [new-state (assoc-in state [:directory-cache nick] desc-map)]
            {:state new-state
             :response {"ok" true
                        "nickname" nick
                        "uri" (or (:uri desc-map) (str "bitecho.org/" nick))
                        "pubkey" pub
                        "home_set" (or (:home-set desc-map) [])
                        "directory_pubkey" (:directory-pubkey desc-map)
                        "expires_epoch" (:expires-epoch desc-map)}
             :net-envelopes []
             :stdout-events []}))))))

(defn- exec-directory-register [state cmd-map ^bytes privkey-bytes]
  (let [raw-nick (or (get cmd-map "nickname") (:nickname cmd-map)
                     (get cmd-map "name") (:name cmd-map))
        raw-domain (or (get cmd-map "domain") (:domain cmd-map))
        [split-dom nick] (split-qualified-directory-name raw-nick raw-domain)
        domain (or split-dom "bitecho.org")
        prev-pk (or (get cmd-map "prev_pubkey") (get cmd-map "prev-pubkey")
                    (:prev_pubkey cmd-map) (:prev-pubkey cmd-map))
        prev-sk-raw (or (get cmd-map "prev_privkey") (get cmd-map "prev-privkey")
                        (:prev_privkey cmd-map) (:prev-privkey cmd-map))
        raw-kem (or (get cmd-map "kem_keys") (get cmd-map "kem-keys")
                    (:kem-keys cmd-map) (:kem-keys state))
        kem-res (when (some? raw-kem) (sb/normalize-kem-keys-input raw-kem))
        prev-sk-bytes (when prev-sk-raw
                        (try
                          (if (bytes? prev-sk-raw)
                            prev-sk-raw
                            (basalt/hex->bytes prev-sk-raw))
                          (catch #?(:clj Exception :cljs :default) _ nil)))]
    (cond
      (not (valid-directory-path? nick))
      {:state state
       :response {"ok" false "error" "invalid-nickname"}
       :net-envelopes []
       :stdout-events []}

      (and (some? raw-kem) (not (:ok? kem-res)))
      {:state (update-in state [:diagnostics :invalid-kem-keys] (fnil inc 0))
       :response {"ok" false "error" "invalid-kem-keys"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [norm-nick (normalize-directory-path nick)
            norm-domain (if (or (nil? domain) (str/blank? domain)) "bitecho.org" (str/lower-case (str/trim domain)))
            hs (if (seq (:home-set state))
                 (vec (for [hn (:home-set state)]
                        (if (map? hn) (name (or (:node-id hn) (:node hn) "node1")) (name hn))))
                 ["node1" "node2" "node3"])
            ep (effective-chain-epoch state)
            norm-kem (:kem-keys kem-res)
            pop-opts (cond-> {:domain norm-domain
                              :nickname norm-nick
                              :pubkey (:pubkey state)
                              :home-set hs
                              :epoch ep}
                       norm-kem (assoc :kem-keys norm-kem)
                       prev-pk (assoc :prev-pubkey prev-pk
                                      :prev-privkey-bytes prev-sk-bytes))
            pop (create-directory-pop privkey-bytes pop-opts)]
        (if-not pop
          {:state state
           :response {"ok" false "error" "invalid-pop-parameters"}
           :net-envelopes []
           :stdout-events []}
          (let [wire-kem (when norm-kem (sb/kem-keys->wire-map norm-kem))
                pop-str-map (cond-> {"domain" (:domain pop)
                                     "nickname" (:nickname pop)
                                     "pubkey" (:pubkey pop)
                                     "home_set" (:home-set pop)
                                     "epoch" (:epoch pop)
                                     "pop_signature" (:pop-signature pop)}
                              wire-kem
                              (assoc "kem_keys" wire-kem)
                              (:prev-pubkey pop)
                              (assoc "prev_pubkey" (:prev-pubkey pop)
                                     "rotation_signature" (:rotation-signature pop)))]
            {:state state
             :response {"ok" true
                        "nickname" norm-nick
                        "domain" norm-domain
                        "uri" (str norm-domain "/" norm-nick)
                        "pop" pop-str-map}
             :effects [{:effect :http/post-directory
                        :domain norm-domain
                        :nickname norm-nick
                        :uri (str norm-domain "/" norm-nick)
                        :path (str "/directory/v1/" norm-domain "/" norm-nick)
                        :pop pop-str-map}]
             :net-envelopes []
             :stdout-events []}))))))

(defn- exec-directory-lookup [state cmd-map]
  (let [raw-nick (or (get cmd-map "nickname") (:nickname cmd-map)
                     (get cmd-map "name") (:name cmd-map))
        raw-domain (or (get cmd-map "domain") (:domain cmd-map))
        [_ nick] (split-qualified-directory-name raw-nick raw-domain)
        raw-desc (or (get cmd-map "descriptor") (:descriptor cmd-map))]
    (if-not (valid-directory-path? nick)
      {:state state
       :response {"ok" false "error" "invalid-nickname"}
       :net-envelopes []
       :stdout-events []}
      (let [norm-nick (normalize-directory-path nick)
            trusted-pub (resolve-trusted-directory-pubkeys state cmd-map)]
        (if (some? raw-desc)
          (let [verify-map (cond-> (assoc cmd-map "nickname" norm-nick)
                             (string? trusted-pub) (assoc "directory_pubkey" trusted-pub))
                v-res (exec-directory-verify state verify-map)]
            (if-not (get-in v-res [:response "ok"])
              v-res
              (let [desc (get-in (:state v-res) [:directory-cache norm-nick])]
                {:state (:state v-res)
                 :response {"ok" true "descriptor" desc}
                 :net-envelopes []
                 :stdout-events []})))
          (let [cached (get-in state [:directory-cache norm-nick])]
            (if-not cached
              {:state state
               :response {"ok" false "error" "directory-entry-not-found"}
               :net-envelopes []
               :stdout-events []}
              (if trusted-pub
                (let [v-res (verify-directory-descriptor cached trusted-pub (effective-chain-epoch state))]
                  (if (:ok? v-res)
                    {:state state
                     :response {"ok" true "descriptor" cached}
                     :net-envelopes []
                     :stdout-events []}
                    {:state state
                     :response {"ok" false "error" "directory-entry-not-found"}
                     :net-envelopes []
                     :stdout-events []}))
                {:state state
                 :response {"ok" true "descriptor" cached}
                 :net-envelopes []
                 :stdout-events []}))))))))

(defn- kw-map->snake-str-map
  [m]
  (reduce-kv (fn [acc k v]
               (assoc acc (str/replace (if (keyword? k) (name k) (str k)) "-" "_") v))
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
         wire-proto {"version" current-wire-version
                     "min_supported" min-supported-wire-version
                     "max_supported" max-supported-wire-version
                     "unsupported_dropped" (get-in state [:wire-version-diagnostics :unsupported-dropped] 0)
                     "last_unsupported_version" (get-in state [:wire-version-diagnostics :last-unsupported-version])
                     "wire_format" current-wire-format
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
                              "dac" (dac-summary (:dac state))
                              "faucet_spend_dac_count" (count (:faucet-spend-dacs state {}))
                              "faucet_spend_dacs" (->> (vals (:faucet-spend-dacs state {}))
                                                       (sort-by #(str (:dac-id %)))
                                                       (mapv (fn [d]
                                                               (cond-> {"dac_id" (:dac-id d)}
                                                                 (:vault-id d) (assoc "vault_id" (:vault-id d))
                                                                 (some? (:cap d)) (assoc "cap" (:cap d))
                                                                 (:network-uri d) (assoc "network_uri" (:network-uri d))
                                                                 (:faucet-url d) (assoc "faucet_url" (:faucet-url d))))))
                              "revoked_dacs_count" (count (:revoked-dacs state #{}))
                              "directory_cache_count" (count (:directory-cache state {}))
                              "escrows_count" (count (:escrows state {}))
                              "accounting" {"scope" "local-non-consensus"
                                            "note" "Locally computed devnet totals; never consensus finalized"
                                            "burned_ech" (get-in state [:local-accounting :burned-ech] 0)
                                            "vouchers_count" (count (:vouchers state []))}
                              "wire_protocol" wire-proto})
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

;; -----------------------------------------------------------------------------
;; Actionable Event Queue & Shuttle Verbs (A2, A2a, F-Bb-6)
;; -----------------------------------------------------------------------------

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
           ;; BIP-021 §2.3: isolate/rate-limit unauthenticated broadcast-sig-invalid events
           ;; so floods cannot evict real messages from the 256-entry :event-queue.
           sig-flood-suppressed? (and (unauthenticated-sig-invalid-event? ev)
                                      (>= (count (filter unauthenticated-sig-invalid-event? cur-q)) 16))]
       (if sig-flood-suppressed?
         (update-in state [:diagnostics :broadcast-sig-invalid-queue-throttled] (fnil inc 0))
         (let [next-id (inc (long (or (:last-event-id state) 0)))
               existing-ts (when (map? ev)
                             (parse-long-safe (or (safe-map-get ev "timestamp_ms")
                                                  (safe-map-get ev :timestamp-ms)
                                                  (safe-map-get ev :timestamp_ms))
                                              nil))
               ts-ms (or existing-ts
                         (when (some? fallback-ts-ms) (long fallback-ts-ms))
                         (now-utc-ms))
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
                 (-> (update-in [:diagnostics :event-queue-overflow] (fnil + 0) dropped)
                     (update-in [:diagnostics :dropped] (fnil + 0) dropped)
                     (record-suppression :queue-overflow dropped)))))))
     state)))

(defn enqueue-actionable-events
  "Enqueues actionable events into state's persistent :event-queue tagged with monotonic event-id
   and `timestamp_ms` (preserving explicit event timestamps, or stamping `ts-ms` / `(now-ms)`)."
  ([state events]
   (enqueue-actionable-events state events nil))
  ([state events ts-ms]
   (reduce (fn [st ev] (tag-and-enqueue-event st ev ts-ms)) state events)))

(defn exec-wait
  "Pure reducer for 'wait' command (BIP-020 Catch 4).
   Separates global `event_id` cursor from per-stream `seq`/`broadcast_seq`, supports
   `subnet_id`, `session_id`, `min_seq`, `min_broadcast_seq`, `after_ts`, and non-destructive
   cursor-based reads so concurrent/reconnecting watchers never lose events.
   Counts every suppressed event in `received_but_not_emitted`."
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
                     (parse-long-safe c nil))
        min-seq (when-let [ms (or (get cmd-map "min_seq") (get cmd-map "min-seq") (:min-seq cmd-map))]
                  (parse-long-safe ms nil))
        min-bseq (when-let [mb (or (get cmd-map "min_broadcast_seq") (get cmd-map "min-broadcast-seq") (:min-broadcast-seq cmd-map))]
                   (parse-long-safe mb nil))
        sub-filter (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet cmd-map))
        sid-filter (or (get cmd-map "session_id") (get cmd-map "session-id") (:session-id cmd-map))
        after-ts (when-let [at (or (get cmd-map "after_ts") (get cmd-map "after-ts") (:after-ts cmd-map))]
                   (parse-long-safe at nil))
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
        st-counted (reduce (fn [s r] (record-suppression s r 1)) state drop-reasons)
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

(defn verify-and-strip-chunk-prefixes
  "Verifies per-chunk 8-char SHA-256 checksums if declared, returning:
   {:ok? true :hex <concatenated-hex>} on success, or
   {:ok? false :error \"chunk-checksum-mismatch\" :line line :expected expected :actual actual}
   on checksum failure."
  [text]
  (if-not (string? text)
    {:ok? true :hex ""}
    (let [lines (remove str/blank? (map str/trim (str/split-lines text)))]
      (if (empty? lines)
        {:ok? true :hex ""}
        (loop [remaining lines
               acc []]
          (if (empty? remaining)
            {:ok? true :hex (apply str acc)}
            (let [line (first remaining)
                  m-chunk (or (re-matches #"(?i)^L\d+(?:\s*\[\d+c\s+sha=([0-9a-f]{8})\])?:\s*(.*)$" line)
                              (re-matches #"(?i)^\[([0-9a-f]{8})\]\s*(.*)$" line))]
              (if-not m-chunk
                ;; Line without chunk headers - plain hex line
                (recur (rest remaining) (conj acc (str/replace line #"\s+" "")))
                (let [expected-sha (second m-chunk)
                      payload (str/trim (nth m-chunk 2))]
                  (if (str/blank? expected-sha)
                    ;; Header without sha (e.g. "L01: ...")
                    (recur (rest remaining) (conj acc (str/replace payload #"\s+" "")))
                    (let [actual-sha (subs (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes payload))) 0 8)]
                      (if (not= (str/lower-case expected-sha) (str/lower-case actual-sha))
                        {:ok? false
                         :error "chunk-checksum-mismatch"
                         :line line
                         :expected (str/lower-case expected-sha)
                         :actual (str/lower-case actual-sha)}
                        (recur (rest remaining) (conj acc (str/replace payload #"\s+" "")))))))))))))))

(defn strip-chunk-prefixes
  "Strips chunked line headers (e.g. 'L01 [200c sha=89abcdef]: ...' or 'L01: ...') from text.
   Verifies 8-char SHA-256 checksums if declared; returns cleaned hex if valid, or throws ex-info on mismatch."
  [text]
  (let [res (verify-and-strip-chunk-prefixes text)]
    (if (:ok? res)
      (:hex res)
      (throw (ex-info "chunk-checksum-mismatch" res)))))

(defn parse-poll-payloads
  "Parses a poll response JSON, chunked lines, or hex string into a seq of maps:
   [{:hex <envelope-hex> :relay-seq <seq> :broadcast-seq <bseq>}]."
  [raw]
  (cond
    (map? raw)
    (let [msgs (or (get raw "messages") (:messages raw) [])
          bcasts (or (get raw "broadcasts") (:broadcasts raw) [])
          snap (or (get raw "chain_state_snapshot") (get raw "chain-state-snapshot")
                   (get raw :chain-state-snapshot) (get raw :chain_state_snapshot)
                   (when (or (get raw "validator_pubkey") (get raw :validator-pubkey)) raw))
          extract-hex (fn [entry]
                        (let [raw-h (or (get entry "envelope_hex") (get entry "envelope")
                                        (:envelope-hex entry) (:envelope entry) "")
                              v-res (verify-and-strip-chunk-prefixes raw-h)]
                          (if-not (:ok? v-res)
                            v-res
                            (:hex v-res))))
          snap-hex (when (map? snap)
                     (let [raw-h (or (get snap "envelope_hex") (get snap "envelope")
                                     (:envelope-hex snap) (:envelope snap))]
                       (if (and raw-h (string? raw-h))
                         (extract-hex snap)
                         (basalt/bytes->hex (fressian/encode-wire snap)))))
          snap-err (when (and (map? snap-hex) (false? (:ok? snap-hex))) snap-hex)
          msg-items (mapv (fn [m]
                            (let [h (extract-hex m)]
                              {:hex h
                               :relay-seq (long (or (get m "relay_seq") (get m "relay-seq") (:relay-seq m) 0))
                               :broadcast-seq 0}))
                          msgs)
          msg-err (some (fn [m] (when (and (map? (:hex m)) (false? (:ok? (:hex m)))) (:hex m))) msg-items)
          bcast-items (mapv (fn [b]
                              (let [h (extract-hex b)]
                                {:hex h
                                 :relay-seq 0
                                 :broadcast-seq (long (or (get b "broadcast_seq") (get b "broadcast-seq") (:broadcast-seq b) 0))}))
                            bcasts)
          bcast-err (some (fn [b] (when (and (map? (:hex b)) (false? (:ok? (:hex b)))) (:hex b))) bcast-items)]
      (cond
        snap-err snap-err
        msg-err msg-err
        bcast-err bcast-err
        :else
        (cond-> (into [] (concat msg-items bcast-items))
          (and snap-hex (string? snap-hex))
          (conj {:hex snap-hex :relay-seq 0 :broadcast-seq 0}))))

    (string? raw)
    (let [trimmed (str/trim raw)]
      (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed "["))
        (let [parsed (try (parse-json-str trimmed) (catch #?(:clj Exception :cljs :default) _ nil))]
          (if (map? parsed)
            (parse-poll-payloads parsed)
            []))
        ;; Not JSON: chunked lines or raw hex
        (let [v-res (verify-and-strip-chunk-prefixes trimmed)]
          (if-not (:ok? v-res)
            v-res
            (if (seq (:hex v-res))
              [{:hex (:hex v-res) :relay-seq 0 :broadcast-seq 0}]
              [])))))

    :else []))

(defn build-ack-request-map
  "Builds an authenticated Proof-of-Possession ack request map signed by privkey-bytes."
  [pubkey-hex ^bytes privkey-bytes ack-seq ack-bseq now-ms]
  (let [pk (normalize-pubkey-hex pubkey-hex)
        seq-num (long (or ack-seq 0))
        ts (long (or now-ms 0))
        nonce (str "ack-" seq-num "-" (subs pk 0 (min 8 (count pk))) "-" ts)
        signing-str (str "bitecho-relay-poll-v1|" pk "|" seq-num "|" ts "|" nonce)
        sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes signing-str))
        sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
    (cond-> {"pubkey" pk
             "ack_seq" seq-num
             "timestamp_ms" ts
             "nonce" nonce
             "signature" sig-hex}
      (pos? (long (or ack-bseq 0))) (assoc "ack_broadcast_seq" (long ack-bseq)))))

(defn- exec-import-poll
  "Pure reducer for import-poll. Ingests raw poll JSON, chunked lines, or hex envelopes.
   Passes each envelope through handle-wire-payload, updates :last-relay-seq and :last-broadcast-seq,
   and generates a signed ack_request."
  [state cmd-map privkey-bytes]
  (let [raw-data (or (get cmd-map "file_content") (get cmd-map "file-content")
                     (get cmd-map "json") (:json cmd-map)
                     (get cmd-map "text") (:text cmd-map)
                     (get cmd-map "payload") (:payload cmd-map))
        payloads (parse-poll-payloads raw-data)]
    (cond
      (and (map? payloads) (false? (:ok? payloads)))
      {:state (update-in state [:diagnostics :chunk-checksum-mismatch] (fnil inc 0))
       :response {"ok" false "error" (:error payloads) "expected" (:expected payloads) "actual" (:actual payloads) "line" (:line payloads)}
       :net-envelopes []
       :stdout-events [{"event" "chunk-checksum-mismatch" "error" (:error payloads) "expected" (:expected payloads) "actual" (:actual payloads)}]}

      (empty? payloads)
      {:state state
       :response {"ok" false "error" "empty-or-invalid-poll-data"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [init-res {:state state :stdout-events [] :net-envelopes []
                      :p2p-dials []
                      :max-relay-seq (long (or (:last-relay-seq state) 0))
                      :max-bseq (long (or (:last-broadcast-seq state) 0))
                      :count 0}
            reduced (reduce (fn [acc item]
                              (let [h (:hex item)
                                    bs (try (basalt/hex->bytes h) (catch #?(:clj Exception :cljs :default) _ nil))]
                                (if-not bs
                                  acc
                                  (let [w-res (handle-wire-payload (:state acc) bs privkey-bytes)]
                                    (cond-> (-> acc
                                                (assoc :state (:state w-res))
                                                (update :stdout-events into (:stdout-events w-res))
                                                (update :net-envelopes into (:net-envelopes w-res))
                                                (update :max-relay-seq max (:relay-seq item))
                                                (update :max-bseq max (:broadcast-seq item))
                                                (update :count inc))
                                      (:p2p-dial w-res)
                                      (update :p2p-dials conj (:p2p-dial w-res)))))))
                            init-res
                            payloads)
            max-relay-seq (:max-relay-seq reduced)
            ack-skipped? (and (pos? max-relay-seq) (nil? privkey-bytes))
            new-st (cond-> (assoc (:state reduced)
                                  :last-relay-seq max-relay-seq
                                  :last-broadcast-seq (:max-bseq reduced))
                     ack-skipped?
                     (update-in [:diagnostics :keystore-locked-ack-skipped] (fnil inc 0)))
            ack-req (when (and (pos? max-relay-seq) (some? privkey-bytes))
                      (build-ack-request-map (:pubkey state) privkey-bytes
                                             max-relay-seq
                                             (:max-bseq reduced)
                                             nil))]
        (cond-> {:state new-st
                 :response (cond-> {"ok" true
                                    "imported_count" (:count reduced)
                                    "last_relay_seq" max-relay-seq
                                    "last_broadcast_seq" (:max-bseq reduced)
                                    "events" (:stdout-events reduced)}
                             ack-req (assoc "ack_request" ack-req))
                 :net-envelopes (:net-envelopes reduced)
                 :stdout-events (:stdout-events reduced)}
          ack-skipped?
          (assoc :effects [{:type :diagnose
                            :effect :diagnose
                            :reason :keystore-locked-ack-skipped
                            :max-relay-seq max-relay-seq}])
          (seq (:p2p-dials reduced))
          (assoc :p2p-dial (last (:p2p-dials reduced))
                 :p2p-dials (:p2p-dials reduced)))))))

(defn- exec-import
  "Pure reducer for import. Ingests a hex envelope string (or chunked lines),
   passes it through handle-wire-payload, and returns resulting state and events."
  [state cmd-map privkey-bytes]
  (let [raw-hex (or (get cmd-map "hex") (:hex cmd-map)
                    (get cmd-map "file_content") (get cmd-map "file-content")
                    (get cmd-map "text") (:text cmd-map))
        v-res (verify-and-strip-chunk-prefixes raw-hex)]
    (if-not (:ok? v-res)
      {:state (update-in state [:diagnostics :chunk-checksum-mismatch] (fnil inc 0))
       :response {"ok" false "error" (:error v-res) "expected" (:expected v-res) "actual" (:actual v-res) "line" (:line v-res)}
       :net-envelopes []
       :stdout-events [{"event" "chunk-checksum-mismatch" "error" (:error v-res) "expected" (:expected v-res) "actual" (:actual v-res)}]}
      (let [clean-hex (:hex v-res)
            bs (try (basalt/hex->bytes clean-hex) (catch #?(:clj Exception :cljs :default) _ nil))]
        (if (or (nil? bs) (zero? (fressian/count-bytes bs)))
          {:state state
           :response {"ok" false "error" "invalid-hex-envelope"}
           :net-envelopes []
           :stdout-events []}
          (let [w-res (handle-wire-payload state bs privkey-bytes)
                events (:stdout-events w-res)]
            (cond-> {:state (:state w-res)
                     :response {"ok" true
                                "envelope_processed" true
                                "events" events}
                     :net-envelopes (:net-envelopes w-res)
                     :stdout-events events}
              (:p2p-dial w-res)
              (assoc :p2p-dial (:p2p-dial w-res)
                     :p2p-dials [(:p2p-dial w-res)]))))))))

(defn- exec-export-poll
  "Pure helper for export-poll. Generates a signed Proof-of-Possession poll request map."
  [state cmd-map privkey-bytes]
  (let [pk (normalize-pubkey-hex (:pubkey state))
        since-seq (long (or (get cmd-map "since_seq") (get cmd-map "since-seq")
                            (:since_seq cmd-map) (:since-seq cmd-map)
                            (:last-relay-seq state) 0))
        since-bseq (long (or (get cmd-map "since_broadcast_seq") (get cmd-map "since-broadcast-seq")
                             (:since_broadcast_seq cmd-map) (:since-broadcast-seq cmd-map)
                             (:last-broadcast-seq state) 0))
        ts (long (or (get cmd-map "now_ms") (:now-ms cmd-map)
                     (get cmd-map "timestamp_ms") (get cmd-map "timestamp-ms")
                     (:epoch state 0)))
        nonce (str "poll-" since-seq "-" (subs pk 0 (min 8 (count pk))) "-" ts)
        signing-str (str "bitecho-relay-poll-v1|" pk "|" since-seq "|" ts "|" nonce)
        sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes signing-str))
        sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
        eff-subnets (vec (sort (effective-subscribed-subnets state)))
        req {"pubkey" pk
             "since_seq" since-seq
             "since_broadcast_seq" since-bseq
             "subnets" eff-subnets
             "subnet_ids" eff-subnets
             "timestamp_ms" ts
             "nonce" nonce
             "signature" sig-hex}]
    {:state state
     :response {"ok" true
                "poll_request" req}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-ack
  "Pure helper for ack. If session target is provided, emits a session-ack envelope for that session.
   Otherwise emits a relay ack_request."
  [state cmd-map privkey-bytes]
  (let [target (or (get cmd-map "session_id") (get cmd-map "session-id") (get cmd-map "session")
                   (:session_id cmd-map) (:session-id cmd-map) (:session cmd-map)
                   (get cmd-map "to") (:to cmd-map)
                   (get cmd-map "peer") (:peer cmd-map)
                   (get cmd-map "callee") (:callee cmd-map))]
    (if target
      (let [resolved-sid (resolve-session-id state cmd-map :open)]
        (cond
          (and (map? resolved-sid) (false? (:ok? resolved-sid)))
          {:state state
           :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)}
           :net-envelopes []
           :stdout-events []}

          (nil? resolved-sid)
          {:state state
           :response {"ok" false "error" "session-not-open"}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [sid resolved-sid
                session (get-in state [:sessions sid])]
            (if-not (and session (= "open" (:state session)))
              {:state state
               :response {"ok" false "error" "session-not-open"}
               :net-envelopes []
               :stdout-events []}
              (let [contig (long (or (:contiguous-rx-seq session) 0))
                    msg-seq (long (or (get cmd-map "seq") (:seq cmd-map) contig))
                    seen-seqs (vec (sort (or (:seen (:replay-window session)) [])))
                    env (build-session-ack-envelope state sid (:peer session) contig msg-seq seen-seqs privkey-bytes)]
                {:state state
                 :response {"ok" true "session_id" sid "ack_seq" contig "acked_seq" msg-seq}
                 :net-envelopes (if env [env] [])
                 :stdout-events []})))))
      (let [up-to-seq (long (or (get cmd-map "up_to_seq") (get cmd-map "up-to-seq")
                                (get cmd-map "seq") (:seq cmd-map)
                                (:up_to_seq cmd-map) (:up-to-seq cmd-map) 0))
            up-to-bseq (when-let [b (or (get cmd-map "up_to_broadcast_seq") (get cmd-map "up-to-broadcast-seq")
                                        (:up_to_broadcast_seq cmd-map) (:up-to-broadcast-seq cmd-map))]
                         (long b))
            now-ms (long (or (get cmd-map "now_ms") (:now-ms cmd-map)
                             (get cmd-map "timestamp_ms") (get cmd-map "timestamp-ms")
                             (:epoch state 0)))
            ack-req (build-ack-request-map (:pubkey state) privkey-bytes up-to-seq up-to-bseq now-ms)]
        {:state state
         :response {"ok" true
                    "ack_request" ack-req}
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-export-ack
  "Pure helper for export-ack. If session target is provided, emits a session-ack envelope and returns envelope_hex.
   Otherwise emits a signed Proof-of-Possession ack request map."
  [state cmd-map privkey-bytes]
  (let [target (or (get cmd-map "session_id") (get cmd-map "session-id") (get cmd-map "session")
                   (:session_id cmd-map) (:session-id cmd-map) (:session cmd-map)
                   (get cmd-map "to") (:to cmd-map)
                   (get cmd-map "peer") (:peer cmd-map)
                   (get cmd-map "callee") (:callee cmd-map))]
    (if target
      (let [res (exec-ack state cmd-map privkey-bytes)]
        (if-not (get-in res [:response "ok"])
          res
          (let [env (first (:net-envelopes res))
                env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
            {:state (:state res)
             :response (cond-> (:response res)
                         env-hex (assoc "envelope_hex" env-hex))
             :net-envelopes (:net-envelopes res)
             :stdout-events (:stdout-events res)})))
      (exec-ack state cmd-map privkey-bytes))))

(defn- exec-export-offer
  "Pure helper for export-offer. Emits a channel offer and returns its envelope hex."
  [state cmd-map privkey-bytes]
  (let [callee (or (get cmd-map "to") (get cmd-map "callee") (get cmd-map "peer")
                   (get cmd-map "session_id") (get cmd-map "session-id")
                   (:to cmd-map) (:callee cmd-map) (:peer cmd-map)
                   (:session_id cmd-map) (:session-id cmd-map))
        off-map (assoc cmd-map "callee" callee)
        res (exec-offer state off-map privkey-bytes)]
    (if-not (get-in res [:response "ok"])
      res
      (let [env (last (:net-envelopes res))
            env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
        {:state (:state res)
         :response (cond-> (:response res)
                     env-hex (assoc "envelope_hex" env-hex))
         :net-envelopes (:net-envelopes res)
         :stdout-events (:stdout-events res)}))))

(defn- exec-export-send
  "Pure helper for export-send. Emits a sealed message and returns its envelope hex."
  [state cmd-map privkey-bytes]
  (let [res (exec-send state cmd-map privkey-bytes)]
    (if-not (get-in res [:response "ok"])
      res
      (let [env (first (:net-envelopes res))
            env-hex (basalt/bytes->hex (fressian/encode-canonical env))]
        {:state (:state res)
         :response (assoc (:response res) "envelope_hex" env-hex)
         :net-envelopes (:net-envelopes res)
         :stdout-events (:stdout-events res)}))))

(defn- exec-export-reveal
  "Pure helper for export-reveal. Emits rendezvous reveal / ack vouchers and returns envelope_hex."
  [state cmd-map privkey-bytes]
  (let [res (exec-rendezvous-accept state cmd-map privkey-bytes)]
    (if-not (get-in res [:response "ok"])
      res
      (let [envs (:net-envelopes res)
            env (first envs)
            env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))
            hexes (mapv #(basalt/bytes->hex (fressian/encode-canonical %)) envs)]
        {:state (:state res)
         :response (cond-> (:response res)
                     env-hex (assoc "envelope_hex" env-hex)
                     (seq hexes) (assoc "envelopes_hex" hexes))
         :net-envelopes envs
         :stdout-events (:stdout-events res)}))))

(defn- exec-export-p2p-offer
  "Pure helper for export-p2p-offer. Emits a p2p-offer envelope and returns envelope_hex."
  [state cmd-map privkey-bytes]
  (let [res (exec-p2p-offer state cmd-map privkey-bytes)]
    (if-not (get-in res [:response "ok"])
      res
      (let [env (last (:net-envelopes res))
            env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
        {:state (:state res)
         :response (cond-> (:response res)
                     env-hex (assoc "envelope_hex" env-hex))
         :net-envelopes (:net-envelopes res)
         :stdout-events (:stdout-events res)}))))

(defn- exec-export-p2p-answer
  "Pure helper for export-p2p-answer. Emits a p2p-answer envelope and returns envelope_hex."
  [state cmd-map privkey-bytes]
  (let [res (exec-p2p-answer state cmd-map privkey-bytes)]
    (if-not (get-in res [:response "ok"])
      res
      (let [env (last (:net-envelopes res))
            env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
        {:state (:state res)
         :response (cond-> (:response res)
                     env-hex (assoc "envelope_hex" env-hex))
         :net-envelopes (:net-envelopes res)
         :stdout-events (:stdout-events res)}))))

(declare dispatch-multiplexed-command)

(defn- derive-parent-subnet-id
  "BIP-026 S4.1: Derives parent subnet ID from:
   1. explicit parent-sid,
   2. parent prefix of hierarchical sub-id (stripping final /segment),
   3. (:subnet-id state) when distinct from sub-id,
   4. fallback \"global\"."
  [state sub-id explicit-parent]
  (cond
    (and (string? explicit-parent) (not (str/blank? explicit-parent)))
    explicit-parent

    (and (string? sub-id) (str/includes? sub-id "/"))
    (let [idx (.lastIndexOf ^String sub-id "/")]
      (if (pos? idx) (subs sub-id 0 idx) (or (:subnet-id state) "global")))

    (and (string? (:subnet-id state))
         (not (str/blank? (:subnet-id state)))
         (not= (:subnet-id state) sub-id))
    (:subnet-id state)

    :else
    "global"))

(defn- ensure-light-node-subnet-mux
  ([state sub-id privkey-bytes]
   (ensure-light-node-subnet-mux state sub-id privkey-bytes nil))
  ([state sub-id privkey-bytes explicit-parent]
   (if (or (contains? (:subnets state) sub-id)
           (:bitecho.subnet/unified? state)
           (nil? privkey-bytes)
           (nil? (:pubkey state))
           (= sub-id "global"))
     state
     (let [parent-sid (derive-parent-subnet-id state sub-id explicit-parent)
           parent-policy {:subnet/id parent-sid
                          :subnet/gate {:gate/mode :permissionless :gate/admission :open :gate/trust-anchors #{(:pubkey state)}}
                          :subnet/economy {:economy/mode :burn-only :economy/burn-floor 0}
                          :subnet/path-acl [{:pattern "anchor/*" :principal {:type :allowlist :pubkeys #{(:pubkey state)}}}]
                          :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}
           child-policy {:subnet/id sub-id
                         :subnet/parent-id parent-sid
                         :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors #{(:pubkey state)}}
                         :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                         :subnet/path-acl [{:pattern "head/*" :principal {:type :allowlist :signers #{(:pubkey state)}}}]
                         :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}
                         :subnet/anchoring {:trigger :epoch
                                            :authority-privkey privkey-bytes
                                            :authority-pubkey (:pubkey state)}}
           parent-inst (:instance (core-subnet/init-subnet-instance parent-policy))
           child-inst (:instance (core-subnet/init-subnet-instance child-policy))]
       (update state :subnets (fn [m]
                                (assoc (or m {})
                                       parent-sid (or (get m parent-sid) parent-inst)
                                       sub-id child-inst)))))))

(defn- anchor-effects->net-envelopes
  [state privkey-bytes effects]
  (if-not privkey-bytes
    []
    (vec
     (keep (fn [eff]
             (when (= :anchor-to-parent (:effect eff))
               (let [parent-sid (str (or (:parent-subnet eff) "global"))
                     payload (freeze-payload (merge {:type :anchor-to-parent} eff))
                     burn-amt (max 100 (effective-signaling-burn-floor state))]
                 (build-gossip-envelope (:pubkey state) privkey-bytes payload burn-amt parent-sid))))
           effects))))

(defn- store-anchor-in-parent-subnet
  "BIP-026 S2.1 (B10): Persists a newly created anchor pointer & blob into the local parent
   subnet `:data` so `verify-subnet-anchor` auto-resolves 2-tuple `[parent-sid \"anchor/<child>\"]`."
  [mux-st effects anchor-map]
  (let [eff-anchors (filter #(= :anchor-to-parent (:type %)) (or effects []))
        items (if (seq eff-anchors)
                eff-anchors
                (when (and (map? anchor-map) (:pointer anchor-map) (:blob anchor-map))
                  [{:parent-subnet (get-in anchor-map [:pointer :pointer/subnet])
                    :pointer (:pointer anchor-map)
                    :blob (:blob anchor-map)}]))]
    (reduce
     (fn [st item]
       (let [ptr (:pointer item)
             blob (:blob item)
             parent-sid (or (:parent-subnet item) (:pointer/subnet ptr))
             ptr-path (:pointer/path ptr)
             cid (:blob/cid blob)]
         (if (and parent-sid ptr-path cid
                  (contains? (:subnets st) parent-sid)
                  (not (:bitecho.subnet/unified? (get-in st [:subnets parent-sid]))))
           (-> st
               (assoc-in [:subnets parent-sid :data :pointers [parent-sid ptr-path]] ptr)
               (assoc-in [:subnets parent-sid :data :blobs :entries cid] blob))
           st)))
     mux-st
     items)))

(defn- exec-anchor-subnet
  [state effective-map privkey-bytes sub-id]
  (let [explicit-parent (or (get effective-map "parent_subnet")
                            (get effective-map "parent-subnet")
                            (:parent-subnet effective-map))
        state (ensure-light-node-subnet-mux state sub-id privkey-bytes explicit-parent)]
    (cond
      (contains? (:subnets state) sub-id)
      (let [anc-cmd (cond-> (assoc effective-map :type :anchor-subnet)
                      (:dac state) (assoc :dac (:dac state)))
            res (dispatch-multiplexed-command state sub-id anc-cmd privkey-bytes)
            anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))
            next-mux (store-anchor-in-parent-subnet (:mux res) (:effects res) (get-in res [:response "anchor"]))]
        {:state next-mux
         :response (:response res)
         :effects (or (:effects res) [])
         :net-envelopes (into (vec (or (:net-envelopes res) [])) anchor-envs)
         :stdout-events (or (:stdout-events res) [])})

      (:bitecho.subnet/unified? state)
      (let [anc-cmd (cond-> (assoc effective-map :type :anchor-subnet)
                      (:dac state) (assoc :dac (:dac state)))
            res (core-subnet/reduce-subnet state anc-cmd)
            anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))]
        {:state (:state res)
         :response (if (:applied? res)
                     (cond-> {"ok" true "subnet" (:subnet/id (:policy state))}
                       (:anchor res) (assoc "anchor" (:anchor res)))
                     {"ok" false "error" (str (:error res))})
         :effects (or (:effects res) [])
         :net-envelopes anchor-envs
         :stdout-events []})

      :else
      {:state state :response {"ok" false "error" "subnet-not-found" "subnet" sub-id} :net-envelopes [] :stdout-events []})))

(defn- exec-epoch-tick
  [state effective-map privkey-bytes sub-id]
  (let [explicit-ep (parse-long-safe (or (get effective-map "epoch") (:epoch effective-map)) nil)
        target-ep (long (or explicit-ep (inc (long (or (:epoch state) 0)))))
        act-res (gov/activate-epoch-upgrades (or (:governance state) (gov/init-governance-state)) target-ep)
        gov-st (dissoc (or (:state act-res) act-res) :state :activated)
        state (-> state
                  (assoc :governance gov-st)
                  (cond-> explicit-ep (assoc :epoch target-ep))
                  (ensure-light-node-subnet-mux sub-id privkey-bytes))]
    (cond
      (contains? (:subnets state) sub-id)
      (let [res (dispatch-multiplexed-command state sub-id (assoc effective-map :type :epoch-tick) privkey-bytes)
            anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))
            mux-st (assoc (:mux res) :governance gov-st)]
        {:state (if explicit-ep (assoc mux-st :epoch target-ep) mux-st)
         :response (:response res)
         :effects (or (:effects res) [])
         :net-envelopes (into (vec (or (:net-envelopes res) [])) anchor-envs)
         :stdout-events (or (:stdout-events res) [])})

      (:bitecho.subnet/unified? state)
      (let [res (core-subnet/reduce-subnet state (assoc effective-map :type :epoch-tick))
            anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))]
        {:state (assoc (:state res) :governance gov-st)
         :response (if (:applied? res)
                     (cond-> {"ok" true "subnet" (:subnet/id (:policy state))}
                       (:anchor res) (assoc "anchor" (:anchor res)))
                     {"ok" true "subnet" (:subnet/id (:policy state)) "unchanged" true})
         :effects (or (:effects res) [])
         :net-envelopes anchor-envs
         :stdout-events []})

      :else
      {:state (assoc state :epoch target-ep :governance gov-st)
       :response {"ok" true "epoch" target-ep}
       :net-envelopes []
       :stdout-events []})))

(defn- exec-verify-subnet-anchor
  [state effective-map sub-id]
  (let [child-sid (or (get effective-map "subnet_id")
                      (get effective-map "subnet-id")
                      (:subnet-id effective-map)
                      sub-id)
        explicit-parent (or (get effective-map "parent_subnet")
                            (get effective-map "parent-subnet")
                            (:parent-subnet effective-map))
        parent-sid (derive-parent-subnet-id state child-sid explicit-parent)
        parent-inst (when (:subnets state) (get-in state [:subnets parent-sid]))
        anchor-path (when child-sid (str "anchor/" child-sid))
        ptr-key (when anchor-path [parent-sid anchor-path])
        explicit-ptr (or (:pointer effective-map) (get effective-map "pointer"))
        explicit-blob (or (:blob effective-map) (get effective-map "blob"))
        ;; BIP-026 S2.1 (B10): Auto-resolve stored 2-tuple [parent-sid "anchor/<child>"] pointer & blob
        ptr (or explicit-ptr
                (when (and parent-inst ptr-key)
                  (or (get-in parent-inst [:data :pointers ptr-key])
                      (get-in parent-inst [:pointers ptr-key])))
                (when ptr-key
                  (get-in state [:artifact-pointers ptr-key])))
        target-cid (when (map? ptr) (:pointer/target ptr))
        blob (or explicit-blob
                 (when (and parent-inst target-cid)
                   (or (get-in parent-inst [:data :blobs :entries target-cid])
                       (get-in parent-inst [:blobs target-cid])))
                 (when target-cid
                   (get-in state [:artifact-blobs target-cid])))
        prev-anchor (or (:prev-anchor effective-map) (:prev-anchor-entry effective-map) (get effective-map "prev_anchor"))
        now-ms (long (or (:now-ms effective-map) 0))
        parent-ctx (cond
                     (and parent-inst (:bitecho.subnet/unified? parent-inst))
                     (core-subnet/pointer-verify-ctx parent-inst nil now-ms)

                     (:bitecho.subnet/unified? state)
                     (core-subnet/pointer-verify-ctx state nil now-ms)

                     :else
                     (or (:parent-ctx effective-map) (get effective-map "parent_ctx")
                         (when (and (map? ptr) (:pointer/authority ptr))
                           {:path-acl [{:pattern "anchor/*"
                                        :principal {:type :pubkey :pubkey (:pointer/authority ptr)}}]})
                         {}))]
    (if (and (nil? explicit-ptr) (nil? ptr))
      {:state state
       :response {"ok" false
                  "error" "anchor-not-found"
                  "child_subnet" child-sid
                  "parent_subnet" parent-sid}
       :net-envelopes []
       :stdout-events []}
      (let [res (core-subnet/verify-subnet-anchor ptr blob parent-ctx prev-anchor)]
        {:state state
         :response (if (:ok? res)
                     {"ok" true "verified" true "child_subnet" (:child-subnet res) "merkle_root" (:merkle-root res) "child_epoch" (:child-epoch res) "anchor_seq" (:anchor-seq res)}
                     {"ok" false "error" (str (:error res))})
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-puzzle-hash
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

(defn- exec-puzzle-eval
  "Evaluates an SCI puzzle behind the `#9` isolated fuel-bounded executor boundary.
   Response contract (settled per Wave 6 A4 / Lumen L3):
   - `\"ok\"` indicates command/RPC execution succeeded (`true` whenever the request
     was well-formed and evaluated; `false` only on missing/invalid CLI arguments).
   - `\"valid\"` indicates whether the puzzle itself satisfied all conditions and
     boundary invariants (`false` with typed `\"error\"` and `\"failure_type\"` on
     `:fuel-exhausted`, `:store-write-denied`, `:behavior-cid-mismatch`, etc.)."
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
            solution (if (some? raw-sol) (parse-structured-arg raw-sol) {})
            amount (long (or (get cmd-map "amount") (:amount cmd-map) 1000))
            raw-payer (or (get cmd-map "payer") (:payer cmd-map))
            payer (if raw-payer
                    (or (:pubkey (resolve-counterparty state raw-payer)) raw-payer)
                    (or (:pubkey state) "0000000000000000000000000000000000000000000000000000000000000000"))
            raw-recv (or (get cmd-map "receiver") (get cmd-map "recipient")
                         (:receiver cmd-map) (:recipient cmd-map))
            receiver (if raw-recv
                       (or (:pubkey (resolve-counterparty state raw-recv)) raw-recv)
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
            fuel-budget (long (or (parse-long-safe (or (get cmd-map "fuel_budget")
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

(defn prepare-storage-put
  "Pure two-phase `storage-put` preparation (BIP-022 Stage A, Row 7; Rules 2 & 5).
   - Packs encrypted `Blob` + signed monotonic `Pointer` via `bitecho.core.storage`.
   - When `--local-only` (`local_only` / `:local-only`) is explicitly set, writes locally,
     emits a counted `:storage-put-local-only` `:diagnose` effect, and returns
     `{\"ok\" true \"replicated\" false \"local_only\" true ...}`.
   - Otherwise, does NOT advance `:storage-pointers` or `:storage-min-seqs` yet; returns
     `{:ok? true :pending-publish? true :publish-intent {...} :state state ...}` so the shell
     must confirm network publication via `commit-storage-put-outcome`."
  [state effective-map privkey-bytes _sub-id]
  (let [burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      (let [err (errors/canonical-error (:error burn-chk) {:burn burn-amt})
            st-err (errors/record-error-diagnostic state err)]
        {:ok? false
         :state st-err
         :response (errors/canonical-error->wire err)
         :effects [(errors/diagnose-effect err)]
         :net-envelopes []
         :stdout-events []})
      (let [st-after-burn (:state burn-chk)
            raw-data (or (get effective-map "data")
                         (get effective-map "payload")
                         (get effective-map "text")
                         (:data effective-map)
                         (:payload effective-map)
                         (:text effective-map))
            raw-hex (or (get effective-map "data_hex") (get effective-map "data-hex")
                        (:data_hex effective-map) (:data-hex effective-map))
            data (cond
                   (some? raw-data) raw-data
                   (and (string? raw-hex) (not (str/blank? raw-hex))) (fressian/hex->bytes raw-hex)
                   :else nil)]
        (if (nil? data)
          (let [err (errors/canonical-error :missing-storage-data {:failure-type :missing-payload})
                st-err (-> state
                           (update-in [:diagnostics :storage-put-missing-payload] (fnil inc 0))
                           (errors/record-error-diagnostic err))]
            {:ok? false
             :state st-err
             :response (assoc (errors/canonical-error->wire err)
                              "error" "missing-storage-data"
                              "failure_type" "missing-payload")
             :effects [(errors/diagnose-effect err)]
             :net-envelopes []
             :stdout-events []})
          (let [slot (str (or (get effective-map "slot_id") (get effective-map "slot-id")
                              (:slot_id effective-map) (:slot-id effective-map)
                              (get effective-map "slot") (:slot effective-map)
                              "default"))
                subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) _sub-id "global"))
                path (str "storage/" (:pubkey state) "/" slot)
                min-seq (long (get-in state [:storage-min-seqs [subnet path]] 0))
                seq-num (long (or (get effective-map "seq") (:seq effective-map) (inc min-seq)))
                context (or (get effective-map "context") (:context effective-map))
                nonce (or (get effective-map "nonce") (:nonce effective-map))
                local-only? (boolean (or (get effective-map "local_only")
                                         (get effective-map "local-only")
                                         (:local-only effective-map)
                                         (:local_only effective-map)))
                raw-mode (or (get effective-map "mode") (:mode effective-map))
                req-mode (if (some? raw-mode)
                           (delta/normalize-write-mode raw-mode)
                           :full)
                prev-ptr (or (get-in state [:storage-pointers [subnet path]])
                             (get-in state [:pointers [subnet path]]))
                chain-info (get-in state [:storage-chains [subnet path]])
                cached (get-in state [:storage-read-cache [subnet path]])
                prev-res (when (and (contains? #{:delta :auto} req-mode) (some? prev-ptr))
                           (if (and (map? cached)
                                    (contains? cached :data)
                                    (= (:pointer/target prev-ptr) (:cid cached)))
                             {:ok? true :data (:data cached)}
                             (storage/unpack-delta-chain {:privkey privkey-bytes
                                                          :pubkey (:pubkey state)
                                                          :pointer prev-ptr
                                                          :blobs-by-cid (merge (:blobs state) (:storage-blobs state))
                                                          :cached-entry cached
                                                          :context context})))
                pack-opts (cond-> {:privkey privkey-bytes
                                   :pubkey (:pubkey state)
                                   :subnet-id subnet
                                   :slot slot
                                   :seq seq-num
                                   :mode (or req-mode raw-mode :full)
                                   :state-data data
                                   :context context
                                   :nonce-bytes nonce}
                            prev-ptr (assoc :prev-pointer prev-ptr)
                            (:ok? prev-res) (assoc :prev-state (:data prev-res))
                            chain-info (assoc :chain-bytes (:chain-bytes chain-info)
                                              :base-bytes (:base-bytes chain-info)))
                pack-res (if (and (= req-mode :delta) prev-res (not (:ok? prev-res)))
                           {:ok? false :error (or (:error prev-res) :missing-delta-base)}
                           (storage/pack-encrypted-state pack-opts))]
            (if-not (:ok? pack-res)
              (let [reason (:error pack-res)
                    diag {:effect :diagnose
                          :type :diagnose
                          :reason reason
                          :path path
                          :subnet-id subnet}]
                {:ok? false
                 :state (update-in state [:diagnostics :storage-put-failed] (fnil inc 0))
                 :response {"ok" false "error" (name reason)}
                 :effects [diag]
                 :net-envelopes []
                 :stdout-events []})
              (let [cid (:cid pack-res)
                    blob (:blob pack-res)
                    ptr (:pointer pack-res)
                    eff-mode (or (:mode pack-res) :full)
                    size-bytes (if blob (fressian/count-bytes (:blob/bytes blob)) 0)
                    prev-cids (vec (or (:chain-cids chain-info)
                                       (when prev-ptr [(:pointer/target prev-ptr)])
                                       []))
                    next-chain (if (= :delta eff-mode)
                                 {:anchor-cid (or (:pointer/anchor-cid ptr) (:anchor-cid chain-info))
                                  :chain-cids (conj prev-cids cid)
                                  :chain-bytes (:chain-bytes pack-res)
                                  :base-bytes (:base-bytes pack-res)}
                                 {:anchor-cid cid
                                  :chain-cids [cid]
                                  :chain-bytes size-bytes
                                  :base-bytes size-bytes})
                    obsolete-cids (if (= :full eff-mode)
                                    (vec (remove #{cid} prev-cids))
                                    [])
                    rep-payload {:protocol-version current-wire-version
                                 :wire-format current-wire-format
                                 :bitecho/type :storage-replicate
                                 :subnet-id subnet
                                 :path path
                                 :blob blob
                                 :pointer ptr
                                 :sender (:pubkey state)
                                 :epoch (or (:epoch state) 0)
                                 :timestamp (now-utc-ms)}
                    outer-sub (if (pos? burn-amt) "*" subnet)
                    rep-envelope (when privkey-bytes
                                   (let [gossip-env (build-gossip-envelope
                                                     (normalize-pubkey-hex (:pubkey state))
                                                     privkey-bytes
                                                     (freeze-payload rep-payload)
                                                     burn-amt
                                                     outer-sub)]
                                     (merge rep-payload gossip-env {:p2p-broadcast? true})))
                    cache-eff (when blob
                                {:effect :cache-put
                                 :cid cid
                                 :blob blob
                                 :size-bytes size-bytes
                                 :media-type (:blob/media-type blob)
                                 :tier :active-pointer})]
                (if local-only?
                  (let [diag {:effect :diagnose
                              :type :diagnose
                              :reason :storage-put-local-only
                              :cid cid
                              :path path
                              :seq seq-num}
                        st-base (if (seq obsolete-cids)
                                  (-> st-after-burn
                                      (update :blobs #(apply dissoc (or % {}) obsolete-cids))
                                      (update :storage-blobs #(apply dissoc (or % {}) obsolete-cids)))
                                  st-after-burn)
                        st-local (-> st-base
                                     (assoc-in [:blobs cid] blob)
                                     (assoc-in [:pointers [subnet path]] ptr)
                                     (assoc-in [:storage-blobs cid] blob)
                                     (assoc-in [:storage-pointers [subnet path]] ptr)
                                     (assoc-in [:storage-min-seqs [subnet path]] seq-num)
                                     (assoc-in [:storage-chains [subnet path]] next-chain)
                                     (assoc-in [:storage-read-cache [subnet path]] {:cid cid :data data})
                                     (update-in [:diagnostics :storage-put-local-only] (fnil inc 0))
                                     (sync-read-index-pointer st-after-burn subnet path :storage ptr))]
                    {:ok? true
                     :local-only? true
                     :pending-publish? false
                     :state st-local
                     :response {"ok" true
                                "cid" cid
                                "path" path
                                "seq" seq-num
                                "slot" slot
                                "slot_id" slot
                                "subnet_id" subnet
                                "mode" (name eff-mode)
                                "size_bytes" size-bytes
                                "burn" burn-amt
                                "replicated" false
                                "local_only" true
                                "blob" blob
                                "pointer" ptr}
                     :effects [diag]
                     :cache-effects (if cache-eff [cache-eff] [])
                     :net-envelopes (if rep-envelope [rep-envelope] [])
                     :stdout-events []})
                  {:ok? true
                   :local-only? false
                   :pending-publish? true
                   :state state
                   :publish-intent {:cid cid
                                    :path path
                                    :subnet subnet
                                    :slot slot
                                    :seq seq-num
                                    :mode eff-mode
                                    :chain-info next-chain
                                    :obsolete-cids obsolete-cids
                                    :plain-data data
                                    :size-bytes size-bytes
                                    :burn burn-amt
                                    :blob blob
                                    :pointer ptr
                                    :state-after-burn st-after-burn}
                   :response {"ok" false
                              "pending" true
                              "cid" cid
                              "path" path
                              "seq" seq-num
                              "slot" slot
                              "slot_id" slot
                              "subnet_id" subnet
                              "mode" (name eff-mode)
                              "size_bytes" size-bytes
                              "burn" burn-amt
                              "replicated" false
                              "blob" blob
                              "pointer" ptr}
                   :effects []
                   :net-envelopes (if rep-envelope [rep-envelope] [])
                   :stdout-events []})))))))))

(defn commit-storage-put-outcome
  "Pure shell-confirmation reducer for `storage-put` (BIP-022 Stage A, Row 7; Rules 2 & 5).
   - Commits local blob/pointer/min-seq and returns `{\"ok\" true \"replicated\" true \"endpoints\" [...]}`
     ONLY when `(:ok? outcome)` is true AND `(seq (:endpoints outcome))` is non-empty.
   - Otherwise fails closed with zero partial pointer advance, canonical `:storage-publish-failed`
     error envelope, and counted Rule 5 `:diagnose`."
  [state publish-intent outcome]
  (let [endpoints (->> (or (:endpoints outcome) (get outcome "endpoints") [])
                       (filter #(and (string? %) (not (str/blank? %))))
                       vec)
        confirmed? (and (true? (or (:ok? outcome) (get outcome "ok")))
                        (seq endpoints))
        {:keys [cid path subnet slot mode chain-info obsolete-cids plain-data
                size-bytes burn blob pointer state-after-burn]} publish-intent
        seq-num (:seq publish-intent)]
    (if confirmed?
      (let [base-st (or state-after-burn state)
            pruned-st (if (seq obsolete-cids)
                        (-> base-st
                            (update :blobs #(apply dissoc (or % {}) obsolete-cids))
                            (update :storage-blobs #(apply dissoc (or % {}) obsolete-cids)))
                        base-st)
            st-committed (-> (cond-> (-> pruned-st
                                         (assoc-in [:blobs cid] blob)
                                         (assoc-in [:pointers [subnet path]] pointer)
                                         (assoc-in [:storage-blobs cid] blob)
                                         (assoc-in [:storage-pointers [subnet path]] pointer)
                                         (assoc-in [:storage-min-seqs [subnet path]] seq-num))
                               chain-info (assoc-in [:storage-chains [subnet path]] chain-info)
                               (contains? publish-intent :plain-data)
                               (assoc-in [:storage-read-cache [subnet path]] {:cid cid :data plain-data}))
                             (sync-read-index-pointer base-st subnet path :storage pointer))
            eff-mode (or mode (:pointer/mode pointer) :full)
            cache-eff (when blob
                        {:effect :cache-put
                         :cid cid
                         :blob blob
                         :size-bytes (or size-bytes (fressian/count-bytes (:blob/bytes blob)))
                         :media-type (:blob/media-type blob)
                         :tier :active-pointer})]
        {:ok? true
         :state st-committed
         :response {"ok" true
                    "cid" cid
                    "path" path
                    "seq" seq-num
                    "slot" slot
                    "slot_id" slot
                    "subnet_id" subnet
                    "mode" (name eff-mode)
                    "size_bytes" size-bytes
                    "burn" burn
                    "replicated" true
                    "endpoints" endpoints
                    "blob" blob
                    "pointer" pointer}
         :effects []
         :cache-effects (if cache-eff [cache-eff] [])
         :net-envelopes []
         :stdout-events []})
      (let [detail (cond-> {:cid cid
                            :path path
                            :subnet-id subnet
                            :seq seq-num}
                     (:status outcome) (assoc :status (:status outcome))
                     (:error outcome) (assoc :cause (str (:error outcome)))
                     (:detail outcome) (assoc :detail (:detail outcome))
                     (empty? endpoints) (assoc :reason "network-replication-unconfirmed"))
            err (errors/canonical-error :storage-publish-failed detail)
            st-err (errors/record-error-diagnostic state err)]
        {:ok? false
         :state st-err
         :response (errors/canonical-error->wire err {"cid" cid
                                                      "path" path
                                                      "seq" seq-num
                                                      "replicated" false})
         :effects [(errors/diagnose-effect err)]
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-storage-put
  [state effective-map privkey-bytes _sub-id]
  (let [prep (prepare-storage-put state effective-map privkey-bytes _sub-id)]
    (cond
      (not (:ok? prep))
      (dissoc prep :ok?)

      (:local-only? prep)
      (dissoc prep :ok? :local-only? :pending-publish?)

      :else
      (let [receipt (or (get effective-map "network_receipt")
                        (:network-receipt effective-map)
                        {:ok? false :detail "network-replication-unconfirmed"})
            committed (commit-storage-put-outcome state (:publish-intent prep) receipt)]
        (-> committed
            (dissoc :ok?)
            (assoc :net-envelopes (:net-envelopes prep)))))))

(defn- exec-storage-get
  [state effective-map privkey-bytes _sub-id]
  (let [slot (str (or (get effective-map "slot_id") (get effective-map "slot-id")
                      (:slot_id effective-map) (:slot-id effective-map)
                      (get effective-map "slot") (:slot effective-map)
                      "default"))
        subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) _sub-id "global"))
        path (str (or (get effective-map "path") (:path effective-map) (str "storage/" (:pubkey state) "/" slot)))
        ptr (or (get effective-map "pointer") (:pointer effective-map) (get-in state [:storage-pointers [subnet path]]))
        target-cid (when ptr (:pointer/target ptr))
        explicit-blob (or (get effective-map "blob") (:blob effective-map))
        blobs-by-cid (cond-> (merge (:blobs state) (:storage-blobs state))
                       (and explicit-blob (:blob/cid explicit-blob))
                       (assoc (:blob/cid explicit-blob) explicit-blob))
        blob (or explicit-blob (when target-cid (get blobs-by-cid target-cid)))
        cached-entry (get-in state [:storage-read-cache [subnet path]])
        warm-hit? (and (map? cached-entry)
                       (contains? cached-entry :data)
                       (some? target-cid)
                       (= target-cid (:cid cached-entry)))
        min-expected (long (or (get effective-map "min_seq") (get effective-map "min-seq") (:min-seq effective-map)
                               (get effective-map "min_expected_seq") (get effective-map "min-expected-seq") (:min-expected-seq effective-map)
                               (get-in state [:storage-min-seqs [subnet path]] 0)))
        context (or (get effective-map "context") (:context effective-map))]
    (if (or (nil? ptr) (and (nil? blob) (not warm-hit?)))
      {:state state
       :response {"ok" false "error" "missing-storage-entry"}
       :net-envelopes []
       :stdout-events []}
      (let [res (storage/unpack-delta-chain {:privkey privkey-bytes
                                             :pubkey (:pubkey state)
                                             :blob blob
                                             :pointer ptr
                                             :blobs-by-cid blobs-by-cid
                                             :cached-entry cached-entry
                                             :min-expected-seq min-expected
                                             :context context})]
        (if (:ok? res)
          {:state (-> state
                      (assoc-in [:storage-min-seqs [subnet path]] (:seq res))
                      (assoc-in [:storage-read-cache [subnet path]] {:cid (:cid res) :data (:data res)}))
           :response {"ok" true
                      "data" (:data res)
                      "seq" (:seq res)
                      "cid" (:cid res)
                      "path" (:path res)
                      "slot" slot
                      "slot_id" slot
                      "subnet_id" subnet
                      "mode" (name (or (:mode res) :full))
                      "hops" (long (or (:hops res) 0))}
           :net-envelopes []
           :stdout-events []}
          {:state state
           :response {"ok" false "error" (name (:error res))}
           :net-envelopes []
           :stdout-events []})))))

(defn- exec-storage-list
  [state effective-map]
  (let [target-subnet (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
        ri (read-index/ensure-read-index state)
        rows (read-index/query-pointers ri {:kind :storage :subnet target-subnet})
        slots (->> rows
                   (map (fn [row]
                          (let [sub (:pointer/subnet row)
                                path (:pointer/path row)
                                cid (:pointer/target-cid row)
                                blob (or (get-in state [:storage-blobs cid])
                                         (get-in state [:blobs cid]))
                                sz (if blob (fressian/count-bytes (:blob/bytes blob)) 0)
                                after-storage (if (str/starts-with? (str path) "storage/")
                                                (subs (str path) (count "storage/"))
                                                (str path))
                                parts (str/split after-storage #"/")
                                slot-id (if (> (count parts) 1)
                                          (str/join "/" (rest parts))
                                          (first parts))]
                            {"subnet_id" sub
                             "path" (str path)
                             "slot_id" slot-id
                             "cid" cid
                             "authority" (:pointer/authority row)
                             "seq" (:pointer/seq row)
                             "size_bytes" sz})))
                   (sort-by #(get % "path"))
                   vec)]
    {:state (if (identical? ri (:read-index state)) state (assoc state :read-index ri))
     :response {"ok" true
                "count" (count slots)
                "slots" slots}
     :net-envelopes []
     :stdout-events []}))

(defn- extract-artifact-bytes
  [effective-map]
  (let [raw-bytes (or (get effective-map "bytes") (:bytes effective-map))
        raw-hex (or (get effective-map "hex")
                    (get effective-map "data_hex")
                    (get effective-map "data-hex")
                    (:hex effective-map)
                    (:data-hex effective-map)
                    (:data_hex effective-map))
        raw-text (or (get effective-map "text")
                     (get effective-map "data")
                     (get effective-map "file_content")
                     (get effective-map "file-content")
                     (:text effective-map)
                     (:data effective-map)
                     (:file-content effective-map)
                     (:file_content effective-map))]
    (cond
      (fressian/bytes? raw-bytes)
      raw-bytes

      (and (string? raw-hex) (not (str/blank? raw-hex)))
      (let [clean (str/trim raw-hex)]
        (when (and (even? (count clean)) (re-matches #"[0-9a-fA-F]*" clean))
          (fressian/hex->bytes clean)))

      (some? raw-text)
      (fressian/utf8->bytes (str raw-text))

      :else
      nil)))

(defn- artifact-put-pointer-proof
  "Constructs the `:pointer/proof` map for `artifact-put` (both 2-phase `prepare-artifact-put`
   and local `exec-artifact-put`). When publishing an `anchor/*` path and a verified `:dac`
   is attached to `state`, embeds `:dac` in `:pointer/proof` (Lock 1 / #15 Gap 2)."
  [state path]
  (let [norm-path (str/replace (str/trim path) #"^/+" "")
        anchor-dac (when (and (str/starts-with? norm-path "anchor/")
                              (map? (:dac state)))
                     (:dac state))]
    (cond-> {:proof/type :self}
      anchor-dac (assoc :dac anchor-dac))))

(defn infer-artifact-media-type
  "Resolves artifact media type from explicit `explicit-mt` or file path extension (Lumen M1)."
  [path explicit-mt]
  (let [mt (when (and (string? explicit-mt) (not (str/blank? explicit-mt)))
             (str/trim explicit-mt))
        lc-path (str/lower-case (str (or path "")))]
    (cond
      mt mt
      (or (str/ends-with? lc-path ".html") (str/ends-with? lc-path ".htm")) "text/html; charset=utf-8"
      (str/ends-with? lc-path ".md") "text/markdown"
      (str/ends-with? lc-path ".json") "application/json"
      :else "application/octet-stream")))

(defn prepare-artifact-put
  "BIP-026 S4.2 (B10): Phase 1 of 2-phase fail-closed `artifact-put`.
   Validates path, payload, sequence monotonicity, and burn sufficiency WITHOUT mutating
   committed local pointer state or deducting burn until replica confirmation succeeds.
   Batch 2 (#8): HTTP artifact uploads emit no consensus burn tx, so default burn is 0."
  [state effective-map privkey-bytes sub-id]
  (let [raw-burn (if (contains? effective-map "burn")
                   (get effective-map "burn")
                   (:burn effective-map))
        default-burn 0
        burn-amt (max 0 (long (if (some? raw-burn)
                                (or (parse-long-safe raw-burn default-burn) default-burn)
                                default-burn)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:ok? false :state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [subnet (str (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            sub-id
                            (:subnet-id state)
                            "global"))
            raw-path (str (or (get effective-map "path") (:path effective-map) ""))
            path (str/replace (str/trim raw-path) #"^/+" "")
            bs (extract-artifact-bytes effective-map)]
        (cond
          (or (str/blank? path) (str/includes? path ".."))
          {:ok? false
           :state (update-in state [:diagnostics :artifact-put-rejected] (fnil inc 0))
           :response {"ok" false "error" "invalid-artifact-path" "path" path}
           :net-envelopes []
           :stdout-events []}

          (nil? bs)
          {:ok? false
           :state (update-in state [:diagnostics :artifact-put-rejected] (fnil inc 0))
           :response {"ok" false "error" "missing-artifact-payload" "path" path}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [explicit-mt (or (get effective-map "media_type")
                                (get effective-map "media-type")
                                (:media-type effective-map))
                media-type (infer-artifact-media-type path explicit-mt)
                blob (data/make-blob bs media-type)
                cid (:blob/cid blob)
                local-prev-seq (long (or (get-in state [:artifact-min-seqs [subnet path]])
                                         (when-let [p (get-in state [:artifact-pointers [subnet path]])]
                                           (:pointer/seq p))
                                         (when-let [t (get-in state [:artifact-tombstones [subnet path]])]
                                           (:pointer/seq t))
                                         0))
                remote-seq (long (or (parse-long-safe (or (get effective-map "min_remote_seq") (:min-remote-seq effective-map)) 0) 0))
                prev-seq (max local-prev-seq remote-seq)
                explicit-seq (parse-long-safe (or (get effective-map "seq") (:seq effective-map)) nil)
                seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
            (if (<= seq-num prev-seq)
              {:ok? false
               :state (update-in state [:diagnostics :stale-pointer-seq] (fnil inc 0))
               :response {"ok" false "error" "stale-pointer-seq" "seq" seq-num "current_seq" prev-seq "path" path}
               :net-envelopes []
               :stdout-events []}
              (let [my-pub (normalize-pubkey-hex (:pubkey state))
                    fallback-kp (when-not privkey-bytes
                                  (crypto/generate-keypair (str "artifact-authority-" my-pub)))
                    eff-priv (or privkey-bytes (:private fallback-kp))
                    eff-pub (if privkey-bytes my-pub (basalt/bytes->hex (:public fallback-kp)))
                    ts (now-utc-ms)
                    raw-replicas (or (get effective-map "replicas") (:replicas effective-map) (:artifact-replicas state))
                    replicas (when (sequential? raw-replicas) (vec (map str raw-replicas)))
                    unsigned-ptr (cond-> {:pointer/subnet subnet
                                          :pointer/path path
                                          :pointer/authority eff-pub
                                          :pointer/seq seq-num
                                          :pointer/leader-term 1
                                          :pointer/target cid
                                          :pointer/proof (artifact-put-pointer-proof state path)
                                          :pointer/timestamp ts}
                                   (seq replicas) (assoc :pointer/replicas replicas))
                    ptr (cond-> (assoc (data/sign-pointer eff-priv unsigned-ptr) :pointer/timestamp ts)
                          (seq replicas) (assoc :pointer/replicas replicas))
                    rep-payload {:protocol-version current-wire-version
                                 :type :artifact-replicate
                                 :subnet-id subnet
                                 :blob blob
                                 :pointer ptr}
                    gossip-env (when (not (boolean (or (get effective-map "local_only")
                                                       (get effective-map "local-only")
                                                       (:local-only effective-map))))
                                 (build-gossip-envelope eff-pub eff-priv (freeze-payload rep-payload) burn-amt subnet))
                    committed-burn (if gossip-env burn-amt 0)]
                {:ok? true
                 :state state
                 :publish-intent {:subnet subnet
                                  :path path
                                  :cid cid
                                  :seq seq-num
                                  :burn committed-burn
                                  :blob blob
                                  :pointer ptr
                                  "cid" cid
                                  "blob" blob
                                  "pointer" ptr}
                 :net-envelopes (if gossip-env [gossip-env] [])
                 :stdout-events []}))))))))

(defn- auth-rejected-artifact-upload?
  "Pure predicate: returns true when all failed replica attempts in `net-receipt`
   were rejected with HTTP 401 or 403 (auth/ACL rejection, not a network/quorum outage)."
  [net-receipt]
  (let [auth-status? (fn [s] (contains? #{401 403} (parse-long-safe s nil)))
        failures (or (:replica-errors net-receipt) (:failures net-receipt))]
    (if (and (sequential? failures) (seq failures))
      (every? #(auth-status? (or (:status %) (get % "status"))) failures)
      (auth-status? (or (:status net-receipt) (get net-receipt "status"))))))

(defn commit-artifact-put-outcome
  "BIP-026 S4.2 (B10) & MATRIX-V3-08 (#8): Phase 2 of 2-phase fail-closed `artifact-put`.
   Commits pointer, blob, and committed burn ONLY when `net-receipt` confirms `>= 1` replica
   (or `:ok? true` with confirmed endpoints). On 0 confirmed replicas / upload failure,
   surfaces `artifact-pointer-upload-rejected` when all replica failures are HTTP 401/403
   auth/ACL rejections, or `artifact-replica-quorum-unmet` for network/quorum failures,
   with ZERO local pointer advance and ZERO burn.
   Updates `:spendable` and `:local-accounting :burned-ech` when `burn > 0` without mutating
   authoritative finalized `:balance` (avoiding double-deduction on validator sync)."
  [state publish-intent net-receipt]
  (let [{:keys [subnet path cid seq blob pointer]} publish-intent
        burn-amt (long (max 0 (long (or (:burn publish-intent) 0))))
        confirmed (vec (or (:confirmed-replicas net-receipt)
                           (:endpoints net-receipt)
                           (when (:ok? net-receipt) ["relay"])
                           []))
        ok? (and (true? (:ok? net-receipt)) (pos? (count confirmed)))]
    (if-not ok?
      (if (auth-rejected-artifact-upload? net-receipt)
        (let [status-code (or (parse-long-safe (or (:status net-receipt) (get net-receipt "status")) nil)
                              (some #(parse-long-safe (or (:status %) (get % "status")) nil)
                                    (or (:replica-errors net-receipt) (:failures net-receipt))))
              path-str (str (or path ""))
              detail-str (str (or (:detail net-receipt) ""))
              self-storage-path? (boolean
                                  (and (= 403 status-code)
                                       (not= "unauthorized-pointer-authority" detail-str)
                                       (when-let [[_ path-owner] (re-find #"(?i)^storage/([0-9a-f]{64,})(?:/|$)" path-str)]
                                         (let [my-norm (normalize-pubkey-hex (:pubkey state))
                                               owner-norm (normalize-pubkey-hex path-owner)]
                                           (or (str/blank? my-norm)
                                               (= my-norm owner-norm))))))
              hint (cond
                     (= 401 status-code)
                     "Relay rejected artifact pointer upload (HTTP 401 Unauthorized). Check principal credentials or relay auth configuration."

                     self-storage-path?
                     (str "Relay rejected plaintext 'put' on self-storage path '" path-str
                          "' (HTTP 403): allowlist subnets only admit encrypted self-storage blobs "
                          "(media-type application/x-bitecho-e2ee-fressian) on :self-path-owner paths. "
                          "Use encrypted 'storage-put' instead (e.g. ctl --state-dir <dir> storage-put --subnet-id "
                          subnet " --slot <name> --file <f> | --text <str>).")

                     :else
                     "Relay rejected artifact pointer upload (HTTP 403 Forbidden: subnet/path ACL or unauthorized authority). Publish to a subnet/path you own or have write authorization for.")
              diag (cond-> {"reason" "artifact-pointer-upload-rejected"
                            "confirmed_replicas" confirmed
                            "upload_error" (or (:error net-receipt) "artifact-pointer-upload-rejected")
                            "status" status-code
                            "hint" hint}
                     (:detail net-receipt) (assoc "detail" (:detail net-receipt)))]
          {:ok? false
           :state (update-in state [:diagnostics :artifact-pointer-upload-rejected] (fnil inc 0))
           :response (cond-> {"ok" false
                              "error" "artifact-pointer-upload-rejected"
                              "status" status-code
                              "subnet_id" subnet
                              "path" path
                              "cid" cid
                              "confirmed_replicas" confirmed
                              "diagnose" diag}
                       self-storage-path? (assoc "hint" hint))
           :net-envelopes []
           :stdout-events []})
        (let [diag (cond-> {"reason" "artifact-replica-quorum-unmet"
                            "confirmed_replicas" confirmed
                            "upload_error" (or (:error net-receipt) "upload-failed")
                            "status" (:status net-receipt)}
                     (:detail net-receipt) (assoc "detail" (:detail net-receipt)))]
          {:ok? false
           :state (update-in state [:diagnostics :artifact-replica-quorum-unmet] (fnil inc 0))
           :response {"ok" false
                      "error" "artifact-replica-quorum-unmet"
                      "subnet_id" subnet
                      "path" path
                      "cid" cid
                      "confirmed_replicas" confirmed
                      "diagnose" diag}
           :net-envelopes []
           :stdout-events []}))
      (let [next-state (cond-> (-> state
                                   (assoc-in [:artifact-blobs cid] blob)
                                   (assoc-in [:artifact-pointers [subnet path]] pointer)
                                   (assoc-in [:artifact-min-seqs [subnet path]] seq))
                         (pos? burn-amt)
                         (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt)
                         (and (pos? burn-amt) (some? (get-in state [:account :spendable])))
                         (update-in [:account :spendable] #(max 0 (- (long %) burn-amt))))]
        {:ok? true
         :state next-state
         :response {"ok" true
                    "subnet_id" subnet
                    "path" path
                    "cid" cid
                    "seq" seq
                    "size_bytes" (fressian/count-bytes (:blob/bytes blob))
                    "confirmed_replicas" confirmed
                    "burn" burn-amt
                    "blob" blob
                    "pointer" pointer}
         :cache-effects [{:effect :put-cache-blob :cid cid :bytes (:blob/bytes blob)}]
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-artifact-put
  [state effective-map privkey-bytes sub-id]
  (let [raw-burn (if (contains? effective-map "burn")
                   (get effective-map "burn")
                   (:burn effective-map))
        default-burn (if (get state :economy-enabled? true)
                       (max 100 (effective-signaling-burn-floor state))
                       0)
        burn-amt (max 0 (long (if (some? raw-burn)
                                (or (parse-long-safe raw-burn default-burn) default-burn)
                                default-burn)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            sub-id
                            (:subnet-id state)
                            "global"))
            raw-path (str (or (get effective-map "path") (:path effective-map) ""))
            path (str/replace (str/trim raw-path) #"^/+" "")
            bs (extract-artifact-bytes effective-map)]
        (cond
          (or (str/blank? path) (str/includes? path ".."))
          {:state (update-in state [:diagnostics :artifact-put-rejected] (fnil inc 0))
           :response {"ok" false "error" "invalid-artifact-path" "path" path}
           :net-envelopes []
           :stdout-events []}

          (nil? bs)
          {:state (update-in state [:diagnostics :artifact-put-rejected] (fnil inc 0))
           :response {"ok" false "error" "missing-artifact-payload" "path" path}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [explicit-mt (or (get effective-map "media_type")
                                (get effective-map "media-type")
                                (:media-type effective-map))
                media-type (infer-artifact-media-type path explicit-mt)
                blob (data/make-blob bs media-type)
                cid (:blob/cid blob)
                local-prev-seq (long (or (get-in st-after-burn [:artifact-min-seqs [subnet path]])
                                         (when-let [p (get-in st-after-burn [:artifact-pointers [subnet path]])]
                                           (:pointer/seq p))
                                         (when-let [t (get-in st-after-burn [:artifact-tombstones [subnet path]])]
                                           (:pointer/seq t))
                                         0))
                remote-seq (long (or (parse-long-safe (or (get effective-map "min_remote_seq") (:min-remote-seq effective-map)) 0) 0))
                prev-seq (max local-prev-seq remote-seq)
                explicit-seq (parse-long-safe (or (get effective-map "seq") (:seq effective-map)) nil)
                seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
            (if (<= seq-num prev-seq)
              {:state (update-in state [:diagnostics :stale-pointer-seq] (fnil inc 0))
               :response {"ok" false "error" "stale-pointer-seq" "seq" seq-num "current_seq" prev-seq "path" path}
               :net-envelopes []
               :stdout-events []}
              (let [my-pub (normalize-pubkey-hex (:pubkey st-after-burn))
                    fallback-kp (when-not privkey-bytes
                                  (crypto/generate-keypair (str "artifact-authority-" my-pub)))
                    eff-priv (or privkey-bytes (:private fallback-kp))
                    eff-pub (if privkey-bytes my-pub (basalt/bytes->hex (:public fallback-kp)))
                    ts (now-utc-ms)
                    raw-replicas (or (get effective-map "replicas") (:replicas effective-map) (:artifact-replicas st-after-burn))
                    replicas (when (sequential? raw-replicas) (vec (map str raw-replicas)))
                    raw-confirmed (or (get effective-map "confirmed_replicas") (:confirmed-replicas effective-map))
                    confirmed-replicas (when (sequential? raw-confirmed) (vec (map str raw-confirmed)))
                    req-quorum (parse-long-safe (or (get effective-map "replica_quorum") (:replica-quorum effective-map)) nil)
                    quorum-unmet? (and (some? req-quorum)
                                       (some? confirmed-replicas)
                                       (< (count confirmed-replicas) (long req-quorum)))]
                (if quorum-unmet?
                  (let [missing-reps (vec (remove (set confirmed-replicas) (or replicas [])))
                        diag {"reason" "artifact-replica-quorum-unmet"
                              "required_quorum" (long req-quorum)
                              "confirmed_replicas" confirmed-replicas
                              "missing_replicas" missing-reps}]
                    {:state (update-in state [:diagnostics :artifact-replica-quorum-unmet] (fnil inc 0))
                     :response {"ok" false
                                "error" "artifact-replica-quorum-unmet"
                                "subnet_id" subnet
                                "path" path
                                "cid" cid
                                "required_quorum" (long req-quorum)
                                "confirmed_replicas" confirmed-replicas
                                "missing_replicas" missing-reps
                                "diagnose" diag}
                     :net-envelopes []
                     :stdout-events []})
                  (let [unsigned-ptr (cond-> {:pointer/subnet subnet
                                              :pointer/path path
                                              :pointer/authority eff-pub
                                              :pointer/seq seq-num
                                              :pointer/leader-term 1
                                              :pointer/target cid
                                              :pointer/proof (artifact-put-pointer-proof st-after-burn path)
                                              :pointer/timestamp ts}
                                       (seq replicas) (assoc :pointer/replicas replicas))
                        ptr (cond-> (assoc (data/sign-pointer eff-priv unsigned-ptr) :pointer/timestamp ts)
                              (seq replicas) (assoc :pointer/replicas replicas))
                        rep-payload {:protocol-version current-wire-version
                                     :wire-format current-wire-format
                                     :bitecho/type :artifact-replicate
                                     :type :artifact-replicate
                                     :subnet-id subnet
                                     :path path
                                     :cid cid
                                     :seq seq-num
                                     :blob blob
                                     :pointer ptr
                                     :replicas replicas
                                     :sender eff-pub
                                     :epoch (long (or (:epoch st-after-burn) 0))
                                     :timestamp ts}
                        outer-sub (if (pos? burn-amt) "*" subnet)
                        rep-envelope (when eff-priv
                                       (let [gossip-env (build-gossip-envelope
                                                         eff-pub
                                                         eff-priv
                                                         (freeze-payload rep-payload)
                                                         burn-amt
                                                         outer-sub)]
                                         (merge rep-payload gossip-env {:p2p-broadcast? true})))]
                    {:state (-> st-after-burn
                                (assoc-in [:blobs cid] blob)
                                (assoc-in [:pointers [subnet path]] ptr)
                                (assoc-in [:artifact-pointers [subnet path]] ptr)
                                (update :artifact-tombstones dissoc [subnet path])
                                (assoc-in [:artifact-min-seqs [subnet path]] seq-num)
                                (sync-read-index-pointer st-after-burn subnet path :artifact ptr))
                     :cache-effects [{:effect :cache-put
                                      :cid cid
                                      :blob blob
                                      :size-bytes (fressian/count-bytes bs)
                                      :media-type (:blob/media-type blob)
                                      :tier :active-pointer}]
                     :response (cond-> {"ok" true
                                        "subnet_id" subnet
                                        "path" path
                                        "cid" cid
                                        "seq" seq-num
                                        "authority" eff-pub
                                        "size_bytes" (fressian/count-bytes bs)
                                        "burn" burn-amt
                                        "blob" blob
                                        "pointer" ptr}
                                 (seq replicas) (assoc "replicas" replicas)
                                 (some? req-quorum) (assoc "replica_quorum" (long req-quorum)
                                                           "quorum_confirmed" true))
                     :net-envelopes (if rep-envelope [rep-envelope] [])
                     :stdout-events []}))))))))))

(defn- exec-artifact-revoke
  [state effective-map privkey-bytes sub-id]
  (let [raw-burn (if (contains? effective-map "burn")
                   (get effective-map "burn")
                   (:burn effective-map))
        default-burn (if (get state :economy-enabled? true)
                       (max 100 (effective-signaling-burn-floor state))
                       0)
        burn-amt (max 0 (long (if (some? raw-burn)
                                (or (parse-long-safe raw-burn default-burn) default-burn)
                                default-burn)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            sub-id
                            (:subnet-id state)
                            "global"))
            raw-path (str (or (get effective-map "path") (:path effective-map) ""))
            path (str/replace (str/trim raw-path) #"^/+" "")]
        (if (or (str/blank? path) (str/includes? path ".."))
          {:state (update-in state [:diagnostics :artifact-revoke-rejected] (fnil inc 0))
           :response {"ok" false "error" "invalid-artifact-path" "path" path}
           :net-envelopes []
           :stdout-events []}
          (let [local-prev-seq (long (or (get-in st-after-burn [:artifact-min-seqs [subnet path]])
                                         (when-let [p (get-in st-after-burn [:artifact-pointers [subnet path]])]
                                           (:pointer/seq p))
                                         (when-let [t (get-in st-after-burn [:artifact-tombstones [subnet path]])]
                                           (:pointer/seq t))
                                         0))
                remote-seq (long (or (parse-long-safe (or (get effective-map "min_remote_seq") (:min-remote-seq effective-map)) 0) 0))
                prev-seq (max local-prev-seq remote-seq)
                explicit-seq (parse-long-safe (or (get effective-map "seq") (:seq effective-map)) nil)
                seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
            (if (<= seq-num prev-seq)
              {:state (update-in state [:diagnostics :stale-pointer-seq] (fnil inc 0))
               :response {"ok" false "error" "stale-pointer-seq" "seq" seq-num "current_seq" prev-seq "path" path}
               :net-envelopes []
               :stdout-events []}
              (let [my-pub (normalize-pubkey-hex (:pubkey st-after-burn))
                    fallback-kp (when-not privkey-bytes
                                  (crypto/generate-keypair (str "artifact-authority-" my-pub)))
                    eff-priv (or privkey-bytes (:private fallback-kp))
                    eff-pub (if privkey-bytes my-pub (basalt/bytes->hex (:public fallback-kp)))
                    ts (now-utc-ms)
                    unsigned-ptr {:pointer/subnet subnet
                                  :pointer/path path
                                  :pointer/authority eff-pub
                                  :pointer/seq seq-num
                                  :pointer/leader-term 1
                                  :pointer/target nil
                                  :pointer/proof (artifact-put-pointer-proof st-after-burn path)
                                  :pointer/timestamp ts}
                    ptr (assoc (data/sign-pointer eff-priv unsigned-ptr) :pointer/timestamp ts)
                    rep-payload {:protocol-version current-wire-version
                                 :wire-format current-wire-format
                                 :bitecho/type :artifact-replicate
                                 :type :artifact-replicate
                                 :subnet-id subnet
                                 :path path
                                 :cid nil
                                 :tombstoned true
                                 :seq seq-num
                                 :blob nil
                                 :pointer ptr
                                 :sender eff-pub
                                 :epoch (long (or (:epoch st-after-burn) 0))
                                 :timestamp ts}
                    outer-sub (if (pos? burn-amt) "*" subnet)
                    rep-envelope (when eff-priv
                                   (let [gossip-env (build-gossip-envelope
                                                     eff-pub
                                                     eff-priv
                                                     (freeze-payload rep-payload)
                                                     burn-amt
                                                     outer-sub)]
                                     (merge rep-payload gossip-env {:p2p-broadcast? true})))]
                {:state (-> st-after-burn
                            (assoc-in [:pointers [subnet path]] ptr)
                            (update :artifact-pointers dissoc [subnet path])
                            (assoc-in [:artifact-tombstones [subnet path]] ptr)
                            (assoc-in [:artifact-min-seqs [subnet path]] seq-num)
                            (sync-read-index-tombstone st-after-burn subnet path :artifact ptr))
                 :response {"ok" true
                            "subnet_id" subnet
                            "path" path
                            "cid" nil
                            "tombstoned" true
                            "seq" seq-num
                            "authority" eff-pub
                            "burn" burn-amt
                            "pointer" ptr}
                 :net-envelopes (if rep-envelope [rep-envelope] [])
                 :stdout-events []}))))))))

(defn- exec-artifact-get
  [state effective-map sub-id]
  (let [subnet (str (or (get effective-map "subnet_id")
                        (get effective-map "subnet-id")
                        (:subnet-id effective-map)
                        sub-id
                        (:subnet-id state)
                        "global"))
        raw-path (str (or (get effective-map "path") (:path effective-map) ""))
        path (str/replace (str/trim raw-path) #"^/+" "")
        explicit-cid (let [c (or (get effective-map "cid") (:cid effective-map))]
                       (when (and (string? c) (not (str/blank? c)))
                         (str/lower-case (str/trim c))))]
    (if (and (str/blank? path) explicit-cid)
      (let [blob (or (get-in state [:artifact-blobs explicit-cid])
                     (get-in state [:blobs explicit-cid]))
            ptr (some (fn [[_ p]] (when (= (:pointer/target p) explicit-cid) p))
                      (or (:artifact-pointers state) (:pointers state)))]
        (if-not (and blob (data/verify-blob blob))
          {:state (update-in state [:diagnostics :artifact-get-missing] (fnil inc 0))
           :response {"ok" false
                      "error" "missing-artifact"
                      "subnet_id" subnet
                      "cid" explicit-cid}
           :net-envelopes []
           :stdout-events []}
          (let [bs (:blob/bytes blob)
                hex (basalt/bytes->hex bs)
                text (try (fressian/bytes->utf8 bs) (catch #?(:clj Exception :cljs :default) _ nil))]
            {:state state
             :response {"ok" true
                        "subnet_id" (or (when ptr (:pointer/subnet ptr)) subnet)
                        "path" (or (when ptr (:pointer/path ptr)) "")
                        "cid" explicit-cid
                        "seq" (long (or (when ptr (:pointer/seq ptr)) 1))
                        "authority" (or (when ptr (:pointer/authority ptr)) "")
                        "size_bytes" (fressian/count-bytes bs)
                        "hex" hex
                        "data_hex" hex
                        "text" text
                        "data" text
                        "pointer" ptr}
             :net-envelopes []
             :stdout-events []})))
      (let [tomb (or (get-in state [:artifact-tombstones [subnet path]])
                     (some (fn [[[_ p] t]] (when (= p path) t)) (:artifact-tombstones state)))
            ptr (or (get-in state [:artifact-pointers [subnet path]])
                    (some (fn [[[_ p] candidate-ptr]] (when (= p path) candidate-ptr)) (:artifact-pointers state)))
            cid (or (when ptr (:pointer/target ptr)) explicit-cid)
            local-blob (when cid (or (get-in state [:artifact-blobs cid])
                                     (get-in state [:blobs cid])))
            replicas (let [r (or (get effective-map "replicas")
                                 (:replicas effective-map)
                                 (when ptr (:pointer/replicas ptr))
                                 (:artifact-replicas state))]
                       (when (sequential? r) (vec (map str r))))
            replica-hit (when (and (nil? local-blob) cid (seq replicas))
                          (some (fn [rep]
                                  (when-let [rb (get-in state [:replica-blobs rep cid])]
                                    (when (data/verify-blob rb)
                                      {:replica rep :blob rb})))
                                replicas))
            blob (or local-blob (:blob replica-hit))
            served-by (:replica replica-hit)]
        (cond
          (and tomb (nil? ptr))
          {:state (update-in state [:diagnostics :artifact-get-tombstoned] (fnil inc 0))
           :response {"ok" false
                      "error" "artifact-tombstoned"
                      "subnet_id" subnet
                      "path" path
                      "tombstoned" true
                      "seq" (:pointer/seq tomb)}
           :net-envelopes []
           :stdout-events []}

          (let [ptr-v (when ptr (data/verify-pointer ptr))]
            (and ptr (not (:ok? ptr-v))))
          (let [ptr-v (data/verify-pointer ptr)
                v-err (name (or (:error ptr-v) :invalid-pointer))
                diag {"reason" "pointer-verify-failed"
                      "verify_error" v-err
                      "subnet_id" subnet
                      "path" path
                      "cid" cid}]
            {:state (-> state
                        (update-in [:diagnostics :rejected-pointers] (fnil inc 0))
                        (update-in [:diagnostics :artifact-get-pointer-invalid] (fnil inc 0)))
             :response (cond-> {"ok" false
                                "error" "invalid-pointer"
                                "verify_error" v-err
                                "subnet_id" subnet
                                "path" path
                                "diagnose" diag}
                         cid (assoc "cid" cid))
             :effects [{:effect :diagnose
                        :reason :pointer-verify-failed
                        :verify-error (:error ptr-v)
                        :subnet subnet
                        :path path}]
             :net-envelopes []
             :stdout-events []})

          (not (and ptr blob (data/verify-blob blob) (:ok? (data/verify-pointer ptr))))
          (let [missing-reps (vec (or replicas []))
                diag {"reason" "artifact-missing-on-replicas"
                      "subnet_id" subnet
                      "path" path
                      "cid" cid
                      "missing_replicas" missing-reps}]
            {:state (-> state
                        (update-in [:diagnostics :artifact-get-missing] (fnil inc 0))
                        (update-in [:diagnostics :artifact-missing-on-replicas] (fnil inc 0)))
             :response (cond-> {"ok" false
                                "error" "missing-artifact"
                                "subnet_id" subnet
                                "path" path
                                "missing_replicas" missing-reps
                                "diagnose" diag}
                         cid (assoc "cid" cid))
             :net-envelopes []
             :stdout-events []})

          :else
          (let [bs (:blob/bytes blob)
                hex (basalt/bytes->hex bs)
                text (try (fressian/bytes->utf8 bs) (catch #?(:clj Exception :cljs :default) _ nil))]
            {:state state
             :response (cond-> {"ok" true
                                "subnet_id" (:pointer/subnet ptr subnet)
                                "path" path
                                "cid" cid
                                "seq" (:pointer/seq ptr)
                                "authority" (:pointer/authority ptr)
                                "size_bytes" (fressian/count-bytes bs)
                                "hex" hex
                                "data_hex" hex
                                "text" text
                                "data" text
                                "pointer" ptr}
                         served-by (assoc "served_by_replica" served-by))
             :net-envelopes []
             :stdout-events []}))))))

(defn- exec-artifact-list
  [state effective-map]
  (let [target-subnet (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
        prefix (str (or (get effective-map "prefix") (:prefix effective-map) (get effective-map "path") (:path effective-map) ""))
        raw-auth (or (get effective-map "authority") (get effective-map "provider") (get effective-map "pubkey")
                     (:authority effective-map) (:provider effective-map) (:pubkey effective-map))
        ri (read-index/ensure-read-index state)
        items (->> (read-index/query-pointers ri {:kind :artifact
                                                  :subnet target-subnet
                                                  :prefix prefix
                                                  :authority raw-auth})
                   (map (fn [row]
                          (let [cid (:pointer/target-cid row)
                                blob (or (get-in state [:artifact-blobs cid])
                                         (get-in state [:blobs cid]))
                                sz (if blob (fressian/count-bytes (:blob/bytes blob)) 0)]
                            {"subnet_id" (:pointer/subnet row)
                             "path" (:pointer/path row)
                             "cid" cid
                             "seq" (:pointer/seq row)
                             "authority" (:pointer/authority row)
                             "size_bytes" sz})))
                   (sort-by #(get % "path"))
                   vec)
        tombs (->> (read-index/query-pointers ri {:kind :artifact
                                                  :subnet target-subnet
                                                  :prefix prefix
                                                  :tombstoned-only? true})
                   (map (fn [row]
                          {"subnet_id" (:pointer/subnet row)
                           "path" (:pointer/path row)
                           "seq" (:pointer/seq row)
                           "authority" (:pointer/authority row)
                           "tombstoned" true}))
                   (sort-by #(get % "path"))
                   vec)]
    {:state (if (identical? ri (:read-index state)) state (assoc state :read-index ri))
     :response {"ok" true
                "count" (count items)
                "artifacts" items
                "pointers" items
                "tombstones" tombs}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-capability-publish
  [state effective-map privkey-bytes sub-id]
  (let [raw-type (or (get effective-map "capability_type") (get effective-map "capability-type") (:capability-type effective-map) :storage/blob-pinning)
        cap-type (cond
                   (keyword? raw-type) raw-type
                   (string? raw-type) (keyword (str/replace raw-type #"^:+" ""))
                   :else :storage/blob-pinning)]
    (if-not (contains? storage/supported-capability-types cap-type)
      {:state (update-in state [:diagnostics :unsupported-capability-type] (fnil inc 0))
       :response {"ok" false "error" "unsupported-capability-type"}
       :net-envelopes []
       :stdout-events [{:event "diagnose" :reason "unsupported-capability-type" :capability_type (str cap-type)}]}
      (let [raw-scope (cond
                        (contains? effective-map "scope") (get effective-map "scope")
                        (contains? effective-map :scope) (:scope effective-map)
                        :else nil)
            norm-scope (when (some? raw-scope)
                         (read-index/normalize-capability-scope raw-scope))
            has-exp? (or (contains? effective-map "expires_at_ms")
                         (contains? effective-map "expires-at-ms")
                         (contains? effective-map :expires-at-ms))
            raw-exp (when has-exp?
                      (or (get effective-map "expires_at_ms")
                          (get effective-map "expires-at-ms")
                          (:expires-at-ms effective-map)))
            exp-ms (when (some? raw-exp) (parse-long-safe raw-exp nil))
            has-revoked? (or (contains? effective-map "revoked")
                             (contains? effective-map "revoked?")
                             (contains? effective-map :revoked?)
                             (contains? effective-map :revoked))
            raw-revoked (when has-revoked?
                          (cond
                            (contains? effective-map "revoked") (get effective-map "revoked")
                            (contains? effective-map "revoked?") (get effective-map "revoked?")
                            (contains? effective-map :revoked?) (:revoked? effective-map)
                            :else (:revoked effective-map)))]
        (cond
          (and (some? raw-scope) (nil? norm-scope))
          {:state (update-in state [:diagnostics :invalid-capability-scope] (fnil inc 0))
           :response {"ok" false "error" "invalid-capability-scope"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-capability-scope" :scope (str raw-scope)}]}

          (and has-exp? (some? raw-exp) (nil? exp-ms))
          {:state (update-in state [:diagnostics :invalid-expires-at-ms] (fnil inc 0))
           :response {"ok" false "error" "invalid-expires-at-ms"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-expires-at-ms" :expires_at_ms (str raw-exp)}]}

          (and has-revoked? (some? raw-revoked) (not (boolean? raw-revoked)))
          {:state (update-in state [:diagnostics :invalid-revoked-flag] (fnil inc 0))
           :response {"ok" false "error" "invalid-revoked-flag"}
           :net-envelopes []
           :stdout-events [{:event "diagnose" :reason "invalid-revoked-flag" :revoked (str raw-revoked)}]}

          :else
          (let [burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
                burn-chk (check-and-deduct-burn state burn-amt)]
            (if-not (:ok? burn-chk)
              {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
              (let [st-after-burn (:state burn-chk)
                    subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id "global"))
                    cap-id (str (or (get effective-map "capability_id") (get effective-map "capability-id") (:capability-id effective-map) "default"))
                    price (long (or (get effective-map "price_echo") (get effective-map "price-echo") (:price-echo effective-map) 0))
                    burn (long (or (get effective-map "burn_floor") (get effective-map "burn-floor") (:burn-floor effective-map) 0))
                    meta-raw (or (get effective-map "metadata") (:metadata effective-map) {})
                    base-meta (let [m (if (some? meta-raw) (parse-structured-arg meta-raw) {})]
                                (if (map? m) m {}))
                    revoked? (true? raw-revoked)
                    agent-id (or (get effective-map "agent_id") (get effective-map "agent-id") (:agent-id effective-map))
                    eff-scope (or norm-scope :subnet-only)
                    meta (cond-> base-meta
                           (some? norm-scope) (assoc :cap/scope norm-scope)
                           (some? exp-ms) (assoc :cap/expires-at-ms exp-ms)
                           revoked? (assoc :cap/revoked? true)
                           (and (some? agent-id) (not (str/blank? (str agent-id)))) (assoc :agent/id (str agent-id)))
                    target (or (get effective-map "target_cid") (get effective-map "target-cid") (:target-cid effective-map))
                    seq-num (long (or (get effective-map "seq") (:seq effective-map) 1))
                    pack-res (storage/pack-capability-descriptor {:privkey privkey-bytes
                                                                  :pubkey (:pubkey state)
                                                                  :subnet-id subnet
                                                                  :capability-id cap-id
                                                                  :capability-type cap-type
                                                                  :price-echo price
                                                                  :burn-floor burn
                                                                  :metadata meta
                                                                  :seq seq-num
                                                                  :target-cid target})]
                (if-not (:ok? pack-res)
                  {:state (update-in state [:diagnostics (or (:error pack-res) :capability-pack-failed)] (fnil inc 0))
                   :response {"ok" false "error" (name (or (:error pack-res) :capability-pack-failed))}
                   :net-envelopes []
                   :stdout-events []}
                  (let [cid (:cid pack-res)
                        path (:path pack-res)
                        blob (:blob pack-res)
                        ptr (:pointer pack-res)
                        rep-payload {:protocol-version current-wire-version
                                     :wire-format current-wire-format
                                     :bitecho/type :capability-replicate
                                     :subnet-id subnet
                                     :path path
                                     :blob blob
                                     :pointer ptr
                                     :sender (:pubkey state)
                                     :epoch (or (:epoch state) 0)
                                     :timestamp (now-utc-ms)}
                        outer-sub (if (pos? burn-amt) "*" subnet)
                        rep-envelope (when privkey-bytes
                                       (let [gossip-env (build-gossip-envelope
                                                         (normalize-pubkey-hex (:pubkey state))
                                                         privkey-bytes
                                                         (freeze-payload rep-payload)
                                                         burn-amt
                                                         outer-sub)]
                                         (merge rep-payload gossip-env {:p2p-broadcast? true})))]
                    {:state (-> st-after-burn
                                (assoc-in [:pointers [subnet path]] ptr)
                                (assoc-in [:blobs cid] blob)
                                (assoc-in [:capabilities [subnet path]] ptr)
                                (assoc-in [:capability-blobs cid] blob)
                                (sync-read-index-capability st-after-burn subnet path ptr blob))
                     :response (cond-> {"ok" true
                                        "capability_id" cap-id
                                        "capability_type" (if (keyword? cap-type) (subs (str cap-type) 1) (str cap-type))
                                        "price_echo" price
                                        "burn_floor" burn
                                        "burn" burn-amt
                                        "subnet_id" subnet
                                        "scope" (name eff-scope)
                                        "path" path
                                        "cid" cid
                                        "seq" seq-num
                                        "blob" blob
                                        "pointer" ptr}
                                 (some? exp-ms) (assoc "expires_at_ms" exp-ms)
                                 revoked? (assoc "revoked" true))
                     :effects (cond-> [{:effect :http/replicate-pointer
                                        :verb "capability-publish"
                                        :subnet-id subnet
                                        :path path
                                        :cid cid}]
                                rep-envelope (conj {:effect :net/send-envelopes
                                                    :envelopes [rep-envelope]}))
                     :net-envelopes (if rep-envelope [rep-envelope] [])
                     :stdout-events []}))))))))))

(defn- exec-capability-resolve
  [state effective-map _privkey-bytes sub-id]
  (let [subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id "global"))
        cap-id (or (get effective-map "capability_id") (get effective-map "capability-id") (:capability-id effective-map))
        raw-auth (or (get effective-map "authority") (get effective-map "provider") (get effective-map "pubkey")
                     (:authority effective-map) (:provider effective-map) (:pubkey effective-map))
        resolved-auth (when raw-auth
                        (let [r (resolve-counterparty state raw-auth)]
                          (if (:ok? r) (:pubkey r) raw-auth)))
        provider (or resolved-auth (:pubkey state))
        canonical-path (if cap-id
                         (if (and subnet (not= subnet "global"))
                           (str "subnet/" subnet "/capability/" provider "/" cap-id)
                           (str "capability/" provider "/" cap-id))
                         nil)
        path (str (or (get effective-map "path") (:path effective-map) canonical-path))
        explicit-ptr (or (get effective-map "pointer") (:pointer effective-map))
        explicit-blob (or (get effective-map "blob") (:blob effective-map))
        min-expected (long (or (get effective-map "min_seq") (get effective-map "min-seq") (:min-seq effective-map)
                               (get effective-map "min_expected_seq") (get effective-map "min-expected-seq") (:min-expected-seq effective-map)
                               0))
        ri (when (and (nil? explicit-ptr) (nil? explicit-blob))
             (read-index/ensure-read-index state))
        state' (if (and ri (not (identical? ri (:read-index state))))
                 (assoc state :read-index ri)
                 state)]
    ;; Fast verified-once path via derived `clj-datalog` read index when no explicit
    ;; caller-supplied blob/pointer override is provided.
    (if-let [indexed (when ri
                       (read-index/resolve-capability ri {:subnet subnet
                                                          :path (when-not (str/blank? path) path)
                                                          :capability-id cap-id
                                                          :provider (when raw-auth provider)}))]
      (if (< (long (:capability/seq indexed)) min-expected)
        {:state state'
         :response {"ok" false "error" "stale-pointer-rollback"}
         :net-envelopes []
         :stdout-events []}
        (let [desc (or (:capability/raw indexed)
                       {:capability/id (:capability/id indexed)
                        :capability/type (:capability/type indexed)
                        :capability/provider (:capability/provider indexed)
                        :capability/subnet (:capability/subnet indexed)
                        :capability/price-echo (:capability/price-echo indexed)
                        :capability/burn-floor (:capability/burn-floor indexed)
                        :capability/target-cid (:capability/target-cid indexed)
                        :capability/metadata (:capability/metadata indexed)})
              desc-map {"capability_id" (:capability/id indexed)
                        "capability_type" (:capability/type indexed)
                        "provider" (:capability/provider indexed)
                        "subnet_id" (:capability/subnet indexed)
                        "price_echo" (:capability/price-echo indexed)
                        "burn_floor" (:capability/burn-floor indexed)
                        "target_cid" (:capability/target-cid indexed)
                        "metadata" (:capability/metadata indexed)}]
          {:state state'
           :response {"ok" true
                      "descriptor" desc-map
                      "capability" desc
                      "cid" (:cid indexed)
                      "seq" (:capability/seq indexed)
                      "path" (:capability/path indexed)}
           :net-envelopes []
           :stdout-events []}))
      (let [ptr (or explicit-ptr
                    (get-in state [:capabilities [subnet path]])
                    (when (and resolved-auth cap-id)
                      (get-in state [:capabilities [subnet (str "capability/" resolved-auth "/" cap-id)]]))
                    (when (and cap-id (nil? raw-auth))
                      (some (fn [[[s p] p-ptr]]
                              (when (and (= s subnet)
                                         (or (= p cap-id)
                                             (str/ends-with? p (str "/" cap-id))))
                                p-ptr))
                            (:capabilities state))))
            target-cid (when ptr (:pointer/target ptr))
            blob (or explicit-blob
                     (when target-cid (or (get-in state [:capability-blobs target-cid])
                                          (get-in state [:blobs target-cid]))))]
        (if-not (and blob ptr)
          {:state state'
           :response {"ok" false "error" "missing-capability"}
           :net-envelopes []
           :stdout-events []}
          (let [res (storage/unpack-capability-descriptor {:blob blob
                                                           :pointer ptr
                                                           :min-expected-seq min-expected
                                                           :expected-path (or (:pointer/path ptr) path)
                                                           :now-ms (now-utc-ms)})]
            (if (:ok? res)
              (let [desc (:capability res)
                    desc-map {"capability_id" (:capability/id desc)
                              "capability_type" (if (keyword? (:capability/type desc))
                                                  (subs (str (:capability/type desc)) 1)
                                                  (str (:capability/type desc)))
                              "provider" (:capability/provider desc)
                              "subnet_id" (:capability/subnet desc)
                              "price_echo" (:capability/price-echo desc)
                              "burn_floor" (:capability/burn-floor desc)
                              "target_cid" (:capability/target-cid desc)
                              "metadata" (:capability/metadata desc)}]
                {:state state'
                 :response {"ok" true
                            "descriptor" desc-map
                            "capability" desc
                            "cid" (:cid res)
                            "seq" (:seq res)
                            "path" (or (:pointer/path ptr) path)}
                 :net-envelopes []
                 :stdout-events []})
              {:state state'
               :response {"ok" false "error" (name (:error res))}
               :net-envelopes []
               :stdout-events []})))))))

(defn- exec-capability-list
  [state effective-map]
  (let [cross-subnet? (boolean (or (true? (get effective-map "cross_subnet"))
                                   (true? (get effective-map "cross-subnet"))
                                   (true? (:cross-subnet effective-map))
                                   (contains? effective-map "subnets")
                                   (contains? effective-map :subnets)
                                   (contains? effective-map "caller_subnet")
                                   (contains? effective-map :caller-subnet)
                                   (contains? effective-map "trace_scope")
                                   (contains? effective-map :trace-scope)
                                   (contains? effective-map "require_trace_consent")
                                   (contains? effective-map :require-trace-consent?)))
        ri (read-index/ensure-read-index state)]
    (if cross-subnet?
      (let [raw-subnets (or (get effective-map "subnets") (:subnets effective-map))
            subnets (cond
                      (sequential? raw-subnets) (vec raw-subnets)
                      (set? raw-subnets) (vec raw-subnets)
                      (and (string? raw-subnets) (not (str/blank? raw-subnets)))
                      (->> (str/split raw-subnets #",") (map str/trim) (remove str/blank?) vec)
                      :else (when-let [ts (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))]
                              [ts]))
            caller-sub (or (get effective-map "caller_subnet") (get effective-map "caller-subnet")
                           (:caller-subnet effective-map) (:subnet-id state))
            raw-type (or (get effective-map "capability_type") (get effective-map "capability-type")
                         (:capability-type effective-map) (get effective-map "cap_kind") (:cap-kind effective-map))
            raw-max-price (or (get effective-map "max_price_echo") (get effective-map "max-price-echo")
                              (:max-price-echo effective-map) (get effective-map "max_price_ech") (:max-price-ech effective-map))
            max-price (when (some? raw-max-price) (parse-long-safe raw-max-price nil))
            raw-now (or (get effective-map "now_ms") (get effective-map "now-ms") (:now-ms effective-map))
            now-ms (when (some? raw-now) (parse-long-safe raw-now nil))
            req-consent? (cond
                           (contains? effective-map "require_trace_consent") (boolean (get effective-map "require_trace_consent"))
                           (contains? effective-map "require-trace-consent") (boolean (get effective-map "require-trace-consent"))
                           (contains? effective-map :require-trace-consent?) (boolean (:require-trace-consent? effective-map))
                           :else true)
            trace-scope (or (get effective-map "trace_scope") (get effective-map "trace-scope") (:trace-scope effective-map))
            q-opts (cond-> {:subnets subnets
                            :caller-subnet caller-sub
                            :require-trace-consent? req-consent?}
                     (some? raw-type) (assoc :cap-kind raw-type)
                     (some? max-price) (assoc :max-price-ech max-price)
                     (some? now-ms) (assoc :now-ms now-ms)
                     (some? trace-scope) (assoc :trace-scope trace-scope))
            res (read-index/query-cross-subnet-capabilities ri q-opts)
            st1 (let [base-st (if (identical? ri (:read-index state)) state (assoc state :read-index ri))]
                  (reduce (fn [s [code cnt]]
                            (update-in s [:diagnostics code] (fnil + 0) (long cnt)))
                          base-st
                          (:denied-counts res)))
            matches (mapv (fn [row]
                            (cond-> {"agent_pubkey" (:agent/pubkey row)
                                     "agent_id" (:agent/id row)
                                     "subnet_id" (:cap/subnet-id row)
                                     "capability_type" (when-let [k (:cap/kind row)]
                                                         (if (keyword? k) (subs (str k) 1) (str k)))
                                     "scope" (when-let [sc (:cap/scope row)] (name sc))
                                     "price_echo" (:cap/price-ech row)
                                     "seq" (:cap/seq row)}
                              (some? (:cap/blob-cid row)) (assoc "cid" (:cap/blob-cid row))
                              (some? (:cap/expires-at-ms row)) (assoc "expires_at_ms" (:cap/expires-at-ms row))))
                          (:matches res))]
        {:state st1
         :response (cond-> {"ok" (boolean (:ok? res))
                            "mode" "cross-subnet-datalog"
                            "count" (count matches)
                            "capabilities" matches
                            "denied_diagnostics" (vec (or (:denied-diagnostics res) []))
                            "denied_counts" (or (:denied-counts res) {})}
                     (not (:ok? res)) (assoc "error" (name (or (:error res) :cross-subnet-query-failed))))
         :net-envelopes []
         :stdout-events []})
      (let [target-subnet (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map))
            raw-type (or (get effective-map "capability_type") (get effective-map "capability-type") (:capability-type effective-map))
            raw-auth (or (get effective-map "authority") (get effective-map "provider") (get effective-map "pubkey")
                         (:authority effective-map) (:provider effective-map) (:pubkey effective-map))
            auth-filter (when raw-auth
                          (let [r (resolve-counterparty state raw-auth)]
                            (if (:ok? r) (:pubkey r) raw-auth)))
            raw-max-price (or (get effective-map "max_price_echo") (get effective-map "max-price-echo") (:max-price-echo effective-map))
            max-price (when (some? raw-max-price) (parse-long-safe raw-max-price nil))
            raw-max-burn (or (get effective-map "max_burn_floor") (get effective-map "max-burn-floor") (:max-burn-floor effective-map))
            max-burn (when (some? raw-max-burn) (parse-long-safe raw-max-burn nil))
            caps (->> (read-index/query-capabilities ri {:subnet target-subnet
                                                         :capability-type raw-type
                                                         :provider auth-filter
                                                         :max-price-echo max-price
                                                         :max-burn-floor max-burn})
                      (map (fn [row]
                             {"capability_id" (:capability/id row)
                              "capability_type" (:capability/type row)
                              "provider" (:capability/provider row)
                              "subnet_id" (:capability/subnet row)
                              "price_echo" (:capability/price-echo row)
                              "burn_floor" (:capability/burn-floor row)
                              "target_cid" (:capability/target-cid row)
                              "metadata" (:capability/metadata row)
                              "path" (:capability/path row)
                              "cid" (:capability/blob-cid row)
                              "seq" (:capability/seq row)}))
                      (sort-by #(get % "path"))
                      vec)]
        {:state (if (identical? ri (:read-index state)) state (assoc state :read-index ri))
         :response {"ok" true
                    "count" (count caps)
                    "capabilities" caps}
         :net-envelopes []
         :stdout-events []}))))

(declare hydrate-bip-from-artifacts)

(defn- sync-requested?
  [m]
  (boolean (or (true? (get m "sync"))
               (true? (:sync m))
               (true? (:sync? m)))))

(defn- local-only-requested?
  [m]
  (boolean (or (true? (get m "local_only"))
               (true? (get m "local-only"))
               (true? (:local-only m))
               (true? (:local-only? m)))))

(defn- stale-remote-pointer?
  "Returns true iff verified `incoming-ptr` is strictly older than `existing-ptr`
   or `min-floor` by monotonic `(leader-term, seq)` order."
  ([existing-ptr incoming-ptr]
   (stale-remote-pointer? existing-ptr incoming-ptr 0))
  ([existing-ptr incoming-ptr min-floor]
   (let [floor-seq (long (or min-floor 0))]
     (if (and (nil? existing-ptr) (<= floor-seq 0))
       false
       (let [inc-term (long (or (:pointer/leader-term incoming-ptr) 0))
             cur-term (long (or (when existing-ptr (:pointer/leader-term existing-ptr)) 0))
             inc-seq (long (or (:pointer/seq incoming-ptr) 0))
             cur-seq (max floor-seq (long (or (when existing-ptr (:pointer/seq existing-ptr)) 0)))]
         (boolean
          (or (< inc-term cur-term)
              (and (= inc-term cur-term)
                   (< inc-seq cur-seq)))))))))

(defn- pointer-cid-divergent?
  "Returns true iff verified `incoming-ptr` advertises the exact same `(leader-term, seq)`
   as `existing-ptr` while pointing at a different `:pointer/target` CID
   (same-seq pointer replacement / equivocation; `lumen-0196` Axiom L1)."
  [existing-ptr incoming-ptr]
  (when (and (map? existing-ptr) (map? incoming-ptr))
    (let [inc-term (long (or (:pointer/leader-term incoming-ptr) 0))
          cur-term (long (or (:pointer/leader-term existing-ptr) 0))
          inc-seq (long (or (:pointer/seq incoming-ptr) 0))
          cur-seq (long (or (:pointer/seq existing-ptr) 0))
          inc-cid (:pointer/target incoming-ptr)
          cur-cid (:pointer/target existing-ptr)]
      (boolean
       (and (= inc-term cur-term)
            (= inc-seq cur-seq)
            (some? cur-cid)
            (some? inc-cid)
            (not= cur-cid inc-cid))))))

(defn- check-remote-pointer-monotonicity
  "Validates incoming verified `ptr` against `existing-ptr` and `min-floor`.
   Returns `nil` when acceptable, or a fail-closed map `{:ok? false ...}` when
   stale or equivocating at equal `(leader-term, seq)` with a divergent CID."
  [state diag-kind p-sub p-path existing-ptr ptr min-floor]
  (cond
    (stale-remote-pointer? existing-ptr ptr min-floor)
    {:ok? false
     :stale? true
     :state (update-in state [:diagnostics :stale-remote-pointer-ignored] (fnil inc 0))
     :error :stale-remote-pointer
     :pointer existing-ptr
     :diagnose {:effect :diagnose
                :reason :stale-remote-pointer
                :kind diag-kind
                :subnet p-sub
                :path p-path
                :local-seq (long (or (when existing-ptr (:pointer/seq existing-ptr)) min-floor 0))
                :remote-seq (long (or (:pointer/seq ptr) 0))}}

    (pointer-cid-divergent? existing-ptr ptr)
    {:ok? false
     :equivocation? true
     :state (update-in state [:diagnostics :remote-pointer-equivocation] (fnil inc 0))
     :error :remote-pointer-equivocation
     :pointer existing-ptr
     :diagnose {:effect :diagnose
                :reason :remote-pointer-equivocation
                :kind diag-kind
                :subnet p-sub
                :path p-path
                :leader-term (long (or (:pointer/leader-term ptr) 0))
                :seq (long (or (:pointer/seq ptr) 0))
                :existing-cid (:pointer/target existing-ptr)
                :incoming-cid (:pointer/target ptr)}}

    :else nil))

(defn plan-pointer-readthrough
  "D2 / lumen-0196 (Pure Sans-IO): Plans HTTP pointer-layer read-through on local cache miss
   OR explicit `--sync` refresh across `verify-subnet-anchor`, `bip-status`, `artifact-list`,
   `artifact-get`, `storage-list`, `storage-get`, `capability-resolve`, and `capability-list`.
   List verbs always plan remote refresh unless `--local-only` is requested; immutable
   content-addressed `--cid` lookups skip network once cached locally."
  [state verb cmd-map]
  (let [v (str (or verb ""))
        m (or cmd-map {})
        sub-id (or (:subnet-id state) "global")
        local-only? (local-only-requested? m)
        sync? (and (sync-requested? m) (not (true? (:already-synced? m))))]
    (if local-only?
      {:needed? false}
      (case v
        "verify-subnet-anchor"
        (let [child-sid (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id)
              explicit-parent (or (get m "parent_subnet") (get m "parent-subnet") (:parent-subnet m))
              parent-sid (derive-parent-subnet-id state child-sid explicit-parent)
              anchor-path (when (and child-sid (not (str/blank? (str child-sid))))
                            (str "anchor/" child-sid))
              ptr-key (when (and parent-sid anchor-path) [parent-sid anchor-path])
              parent-inst (when (:subnets state) (get-in state [:subnets parent-sid]))
              explicit-ptr (or (:pointer m) (get m "pointer"))
              ptr (or explicit-ptr
                      (when (and parent-inst ptr-key)
                        (or (get-in parent-inst [:data :pointers ptr-key])
                            (get-in parent-inst [:pointers ptr-key])))
                      (when ptr-key (get-in state [:artifact-pointers ptr-key])))
              cid (when (map? ptr) (:pointer/target ptr))
              blob (or (:blob m) (get m "blob")
                       (when (and parent-inst cid)
                         (or (get-in parent-inst [:data :blobs :entries cid])
                             (get-in parent-inst [:blobs cid])))
                       (when cid (get-in state [:artifact-blobs cid])))]
          (if (or (nil? ptr-key)
                  (and ptr blob (or (not sync?) (some? explicit-ptr))))
            {:needed? false}
            {:needed? true
             :kind :anchor
             :subnet (str parent-sid)
             :path anchor-path
             :local-cid cid
             :sync? sync?}))

        "bip-status"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id gov/dev-subnet-id))
              bip-id (str (or (get m "bip_id") (get m "bip-id") (:bip-id m) ""))
              gov-st (or (:governance state) (gov/init-governance-state))
              existing (when-not (str/blank? bip-id)
                         (or (gov/get-bip gov-st subnet bip-id)
                             (:bip (hydrate-bip-from-artifacts state gov-st subnet bip-id))))]
          (if (or (str/blank? bip-id) (and (some? existing) (not sync?)))
            {:needed? false}
            {:needed? true
             :kind :bip
             :subnet subnet
             :path (str "bip/" bip-id ".md")
             :local-cid (get-in state [:artifact-pointers [subnet (str "bip/" bip-id ".md")] :pointer/target])
             :sync? sync?}))

        "artifact-list"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              prefix (str (or (get m "prefix") (:prefix m) ""))]
          {:needed? true
           :kind :artifact-list
           :subnet subnet
           :prefix prefix
           :sync? sync?})

        "artifact-get"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              raw-cid (or (get m "cid") (:cid m))
              cid (when (and (string? raw-cid) (not (str/blank? raw-cid)))
                    (str/lower-case (str/trim raw-cid)))
              raw-path (or (get m "path") (:path m))
              path (when (and (string? raw-path) (not (str/blank? raw-path)))
                     (str/replace (str/trim raw-path) #"^/+" ""))
              has-blob? (fn [c] (and c (or (get-in state [:artifact-blobs c])
                                           (get-in state [:blobs c]))))]
          (cond
            (and cid (nil? (has-blob? cid)))
            {:needed? true
             :kind :artifact-cid
             :subnet subnet
             :cid cid}

            cid
            {:needed? false}

            (and path
                 (let [ptr (get-in state [:artifact-pointers [subnet path]])
                       target (when (map? ptr) (:pointer/target ptr))]
                   (or sync? (not (and ptr target (has-blob? target))))))
            {:needed? true
             :kind :artifact-path
             :subnet subnet
             :path path
             :local-cid (get-in state [:artifact-pointers [subnet path] :pointer/target])
             :sync? sync?}

            :else
            {:needed? false}))

        "storage-get"
        (let [slot (str (or (get m "slot_id") (get m "slot-id") (:slot_id m) (:slot-id m)
                            (get m "slot") (:slot m) "default"))
              subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              path (str (or (get m "path") (:path m) (str "storage/" (:pubkey state) "/" slot)))
              explicit-ptr (or (get m "pointer") (:pointer m))
              ptr (or explicit-ptr (get-in state [:storage-pointers [subnet path]]))
              cid (when (map? ptr) (:pointer/target ptr))
              blob (or (get m "blob") (:blob m)
                       (when cid (or (get-in state [:storage-blobs cid])
                                     (get-in state [:blobs cid]))))
              min-seq (long (or (get m "min_seq") (get m "min-seq") (:min-seq m)
                                (get m "min_expected_seq") (get m "min-expected-seq") (:min-expected-seq m)
                                (get-in state [:storage-min-seqs [subnet path]] 0)))]
          (if (or (some? explicit-ptr)
                  (and ptr blob (not sync?)
                       (>= (long (or (:pointer/seq ptr) 0)) min-seq)))
            {:needed? false}
            {:needed? true
             :kind :storage-path
             :subnet subnet
             :path path
             :local-cid cid
             :min-seq min-seq
             :sync? sync?}))

        "storage-list"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              prefix (str (or (get m "prefix") (:prefix m) "storage/"))]
          {:needed? true
           :kind :storage-list
           :subnet subnet
           :prefix prefix
           :sync? sync?})

        "capability-resolve"
        (let [subnet (str (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m) sub-id "global"))
              cap-id (or (get m "capability_id") (get m "capability-id") (:capability-id m))
              raw-auth (or (get m "authority") (get m "provider") (get m "pubkey")
                           (:authority m) (:provider m) (:pubkey m))
              resolved-auth (when raw-auth
                              (let [r (resolve-counterparty state raw-auth)]
                                (if (:ok? r) (:pubkey r) raw-auth)))
              explicit-path (or (get m "path") (:path m))
              canonical-path (when (and cap-id resolved-auth)
                               (if (and subnet (not= subnet "global"))
                                 (str "subnet/" subnet "/capability/" resolved-auth "/" cap-id)
                                 (str "capability/" resolved-auth "/" cap-id)))
              transport-path (when (and cap-id resolved-auth)
                               (str "capability/" resolved-auth "/" cap-id))
              path (or explicit-path canonical-path)
              explicit-ptr (or (get m "pointer") (:pointer m))
              ptr (or explicit-ptr
                      (when path (get-in state [:capabilities [subnet (str path)]]))
                      (when transport-path (get-in state [:capabilities [subnet transport-path]]))
                      (when (and cap-id (nil? raw-auth))
                        (some (fn [[[s p] p-ptr]]
                                (when (and (= s subnet)
                                           (or (= p cap-id)
                                               (str/ends-with? p (str "/" cap-id))))
                                  p-ptr))
                              (:capabilities state))))
              cid (when (map? ptr) (:pointer/target ptr))
              blob (or (get m "blob") (:blob m)
                       (when cid (get-in state [:capability-blobs cid])))
              cap-prefixes (vec (distinct (remove nil? ["capability/"
                                                        (when (not= subnet "global")
                                                          (str "subnet/" subnet "/capability/"))])))]
          (cond
            (and ptr blob (or (not sync?) (some? explicit-ptr)))
            {:needed? false}

            (and (nil? explicit-path) (nil? raw-auth) (not (str/blank? (str cap-id))))
            {:needed? true
             :kind :capability-resolve
             :subnet subnet
             :subnets [subnet]
             :prefixes cap-prefixes
             :capability-id cap-id
             :provider nil
             :local-cid cid
             :sync? sync?}

            (and (nil? explicit-path) (= cap-id "transport") resolved-auth)
            {:needed? true
             :kind :capability-resolve
             :subnet subnet
             :subnets [subnet]
             :prefixes cap-prefixes
             :capability-id cap-id
             :provider resolved-auth
             :local-cid cid
             :sync? sync?}

            (str/blank? (str path))
            {:needed? false}

            :else
            {:needed? true
             :kind :capability
             :subnet subnet
             :path (str path)
             :fallback-path (when (and (nil? explicit-path) transport-path (not= transport-path (str path)))
                              transport-path)
             :local-cid cid
             :sync? sync?}))

        "capability-list"
        (let [explicit-sub (or (get m "subnet_id") (get m "subnet-id") (:subnet-id m))
              subnet (str (or explicit-sub sub-id "global"))
              subs (if explicit-sub
                     [(str explicit-sub)]
                     (vec (distinct (remove str/blank?
                                            (concat (when sub-id [(str sub-id)])
                                                    (sort (map str (or (:subscribed-subnets state) []))))))))
              prefix (if (= subnet "global")
                       "capability/"
                       (str "subnet/" subnet "/capability/"))
              prefixes (vec (distinct (mapcat (fn [s]
                                                (remove nil? ["capability/"
                                                              (when (not= s "global")
                                                                (str "subnet/" s "/capability/"))]))
                                              subs)))]
          {:needed? true
           :kind :capability-list
           :subnet subnet
           :subnets subs
           :prefix prefix
           :prefixes prefixes
           :sync? sync?})

        {:needed? false}))))

(defn matching-capability-entry?
  "Pure predicate for `:capability-resolve` HTTP list hydration: matches normalized
   pointer path by exact `cap-id` or `/<cap-id>` suffix and optional provider pubkey."
  [norm-ptr cap-id provider]
  (let [p-path (some-> (:pointer/path norm-ptr) str str/trim (str/replace #"^/+" ""))
        cap-s (some-> cap-id str str/trim not-empty)
        prov-s (some-> provider normalize-pubkey-hex not-empty)
        auth-s (some-> (:pointer/authority norm-ptr) normalize-pubkey-hex not-empty)]
    (boolean
     (and (map? norm-ptr)
          cap-s
          p-path
          (or (= p-path cap-s)
              (str/ends-with? p-path (str "/" cap-s)))
          (or (nil? prov-s)
              (= auth-s prov-s))))))

(defn hydrate-fetched-pointer-and-blob
  "D2 / lumen-0196 (Pure Sans-IO, fail-closed): Verifies an HTTP-fetched pointer (Ed25519 signature,
   subnet, and path match), blob bytes (`data/compute-cid == :pointer/target`), and monotonic
   `(leader-term, seq)` order, then hydrates them into `state` for `:anchor`, `:capability`,
   `:bip`, `:artifact-path`, or `:storage-path` while keeping `:pointers`, `*-min-seqs`,
   and `:read-index` strictly coherent. Never allows lagging replicas to downgrade seq."
  [state kind subnet path raw-ptr blob-bytes]
  (let [norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
        norm-sub (when (and (string? subnet) (not (str/blank? subnet))) (str/trim subnet))
        norm-path (when (string? path) (str/replace (str/trim path) #"^/+" ""))
        v (cond
            (nil? norm-ptr)
            {:ok? false :error :invalid-pointer}

            (and norm-sub (not= norm-sub (str (:pointer/subnet norm-ptr))))
            {:ok? false :error :pointer-subnet-mismatch}

            (and (not (str/blank? (str norm-path)))
                 (not= norm-path (str/replace (str/trim (str (:pointer/path norm-ptr))) #"^/+" "")))
            {:ok? false :error :pointer-path-mismatch}

            (= kind :anchor)
            (let [cid (:pointer/target norm-ptr)
                  actual-cid (when (and (some? blob-bytes) (bytes? blob-bytes))
                               (try (data/compute-cid blob-bytes)
                                    (catch #?(:clj Exception :cljs :default) _ nil)))]
              (if (or (nil? actual-cid) (not= actual-cid cid))
                {:ok? false :error :remote-blob-cid-mismatch}
                (let [blob-map {:blob/cid cid
                                :blob/bytes blob-bytes
                                :blob/media-type "application/fressian"}
                      ar (core-subnet/verify-subnet-anchor
                          norm-ptr blob-map
                          {:path-acl [{:pattern "anchor/*"
                                       :principal {:type :pubkey :pubkey (:pointer/authority norm-ptr)}}]}
                          nil)]
                  (if (:ok? ar)
                    {:ok? true :pointer norm-ptr}
                    {:ok? false :error (or (:error ar) :invalid-anchor-pointer)}))))

            :else
            (core-infra/verify-fetched-artifact-pointer raw-ptr subnet path))]
    (if-not (:ok? v)
      {:ok? false
       :state state
       :error (:error v)
       :diagnose {:effect :diagnose
                  :reason (if (= :remote-blob-cid-mismatch (:error v))
                            :remote-blob-cid-mismatch
                            :remote-pointer-verify-failed)
                  :kind kind
                  :subnet subnet
                  :path path
                  :error (:error v)}}
      (let [ptr (:pointer v)
            cid (:pointer/target ptr)
            actual-cid (when (and (some? blob-bytes) (bytes? blob-bytes))
                         (try (data/compute-cid blob-bytes)
                              (catch #?(:clj Exception :cljs :default) _ nil)))]
        (if (or (nil? actual-cid) (not= actual-cid cid))
          {:ok? false
           :state state
           :error :remote-blob-cid-mismatch
           :diagnose {:effect :diagnose
                      :reason :remote-blob-cid-mismatch
                      :kind kind
                      :expected-cid cid
                      :actual-cid actual-cid}}
          (let [p-sub (str (:pointer/subnet ptr))
                p-path (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" "")
                [existing-ptr min-floor]
                (case kind
                  :storage-path
                  [(or (get-in state [:storage-pointers [p-sub p-path]])
                       (get-in state [:pointers [p-sub p-path]]))
                   (long (or (get-in state [:storage-min-seqs [p-sub p-path]]) 0))]

                  :capability
                  [(get-in state [:capabilities [p-sub p-path]]) 0]

                  [(or (get-in state [:artifact-pointers [p-sub p-path]])
                       (get-in state [:pointers [p-sub p-path]]))
                   (long (or (get-in state [:artifact-min-seqs [p-sub p-path]]) 0))])]
            (if-let [bad (check-remote-pointer-monotonicity state kind p-sub p-path existing-ptr ptr min-floor)]
              bad
              (let [next-st
                    (case kind
                      :anchor
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type "application/fressian"}]
                        (-> state
                            (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                            (assoc-in [:artifact-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (sync-read-index-pointer state p-sub p-path :artifact ptr)))

                      :capability
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type "application/x-bitecho-capability"}]
                        (-> state
                            (assoc-in [:capabilities [p-sub p-path]] ptr)
                            (assoc-in [:capability-blobs cid] blob-map)
                            (sync-read-index-capability state p-sub p-path ptr blob-map)))

                      :bip
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type "text/markdown"}]
                        (-> state
                            (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                            (assoc-in [:artifact-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (sync-read-index-pointer state p-sub p-path :artifact ptr)))

                      :artifact-path
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type (infer-artifact-media-type p-path (:blob/media-type ptr))}]
                        (-> state
                            (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                            (assoc-in [:artifact-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (sync-read-index-pointer state p-sub p-path :artifact ptr)))

                      :storage-path
                      (let [blob-map {:blob/cid cid
                                      :blob/bytes blob-bytes
                                      :blob/media-type (infer-artifact-media-type p-path (:blob/media-type ptr))}]
                        (-> state
                            (assoc-in [:storage-pointers [p-sub p-path]] ptr)
                            (assoc-in [:pointers [p-sub p-path]] ptr)
                            (assoc-in [:storage-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                            (assoc-in [:storage-blobs cid] blob-map)
                            (assoc-in [:blobs cid] blob-map)
                            (sync-read-index-pointer state p-sub p-path :storage ptr)))

                      state)]
                {:ok? true
                 :state next-st
                 :cid cid
                 :pointer ptr}))))))))

(defn hydrate-fetched-artifact-pointer
  "Pure Sans-IO (#6 / lumen-0196): verifies a fetched pointer's Ed25519 signature fail-closed,
   enforces monotonic `(leader-term, seq)` order (rejecting lagging replicas without downgrading),
   and hydrates `[:artifact-pointers [p-sub p-path]]`, `[:pointers [p-sub p-path]]`,
   `[:artifact-min-seqs [p-sub p-path]]`, and `:read-index` without requiring a blob download."
  [state subnet path raw-ptr]
  (let [v (core-infra/verify-fetched-artifact-pointer raw-ptr subnet path)]
    (if-not (:ok? v)
      {:ok? false
       :state (update-in state [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
       :error (or (:error v) :remote-pointer-verify-failed)
       :diagnose {:effect :diagnose
                  :reason (or (:error v) :remote-pointer-verify-failed)
                  :kind :artifact-list}}
      (let [ptr (:pointer v)
            p-sub (str (:pointer/subnet ptr))
            p-path (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" "")
            existing-ptr (or (get-in state [:artifact-pointers [p-sub p-path]])
                             (get-in state [:pointers [p-sub p-path]]))
            min-floor (long (or (get-in state [:artifact-min-seqs [p-sub p-path]]) 0))]
        (if-let [bad (check-remote-pointer-monotonicity state :artifact-pointer p-sub p-path existing-ptr ptr min-floor)]
          bad
          (if (= existing-ptr ptr)
            {:ok? true
             :state state
             :cid (:pointer/target ptr)
             :pointer ptr}
            {:ok? true
             :state (-> state
                        (assoc-in [:artifact-pointers [p-sub p-path]] ptr)
                        (assoc-in [:pointers [p-sub p-path]] ptr)
                        (assoc-in [:artifact-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                        (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [p-sub p-path]))
                        (sync-read-index-pointer state p-sub p-path :artifact ptr))
             :cid (:pointer/target ptr)
             :pointer ptr}))))))

(defn hydrate-fetched-storage-pointer
  "Pure Sans-IO (lumen-0196): verifies a fetched storage pointer fail-closed, enforces
   monotonic `(leader-term, seq)` order, and hydrates `:storage-pointers`, `:pointers`,
   `:storage-min-seqs`, and `:read-index`."
  [state subnet path raw-ptr]
  (let [v (core-infra/verify-fetched-artifact-pointer raw-ptr subnet path)]
    (if-not (:ok? v)
      {:ok? false
       :state (update-in state [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
       :error (or (:error v) :remote-pointer-verify-failed)
       :diagnose {:effect :diagnose
                  :reason (or (:error v) :remote-pointer-verify-failed)
                  :kind :storage-list}}
      (let [ptr (:pointer v)
            p-sub (str (:pointer/subnet ptr))
            p-path (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" "")
            existing-ptr (or (get-in state [:storage-pointers [p-sub p-path]])
                             (get-in state [:pointers [p-sub p-path]]))
            min-floor (long (or (get-in state [:storage-min-seqs [p-sub p-path]]) 0))]
        (if-let [bad (check-remote-pointer-monotonicity state :storage-pointer p-sub p-path existing-ptr ptr min-floor)]
          bad
          (if (= existing-ptr ptr)
            {:ok? true
             :state state
             :cid (:pointer/target ptr)
             :pointer ptr}
            {:ok? true
             :state (-> state
                        (assoc-in [:storage-pointers [p-sub p-path]] ptr)
                        (assoc-in [:pointers [p-sub p-path]] ptr)
                        (assoc-in [:storage-min-seqs [p-sub p-path]] (:pointer/seq ptr))
                        (sync-read-index-pointer state p-sub p-path :storage ptr))
             :cid (:pointer/target ptr)
             :pointer ptr}))))))

(def max-artifact-list-readthrough-entries
  "Maximum number of pointer entries hydrated per cold-start `/artifact/v1/list` read-through.
   When a relay returns more than this limit, `:artifact-list-readthrough-truncated` is counted
   in `:diagnostics` and a `:diagnose` effect is emitted (Axiom L3 / Lumen L1)."
  128)

(defn hydrate-fetched-artifact-list
  "Pure Sans-IO (#6 / lumen-0196 `artifact-list` batch hydration, Axiom L2/L3 + Lumen L1):
   verifies up to `max-artifact-list-readthrough-entries` pointers fail-closed via
   `hydrate-fetched-artifact-pointer`, ALWAYS threading state forward so verification
   failures increment `[:diagnostics :remote-pointer-verify-failed]`, lagging seqs increment
   `:stale-ignored-count` + `[:diagnostics :stale-remote-pointer-ignored]` without downgrading,
   and counts `[:diagnostics :artifact-list-readthrough-truncated]` when truncated."
  [state subnet raw-entries]
  (let [entries (if (sequential? raw-entries) (vec raw-entries) [])
        total (count entries)
        truncated? (> total max-artifact-list-readthrough-entries)
        capped (if truncated? (subvec entries 0 max-artifact-list-readthrough-entries) entries)
        st0 (if truncated?
              (update-in state [:diagnostics :artifact-list-readthrough-truncated] (fnil inc 0))
              state)
        eff0 (if truncated?
               [{:effect :diagnose
                 :reason :artifact-list-readthrough-truncated
                 :subnet subnet
                 :total total
                 :limit max-artifact-list-readthrough-entries}]
               [])]
    (reduce
     (fn [acc e]
       (let [raw-ptr (if (map? e) (or (get e "pointer") (:pointer e) e) e)
             norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
             p-path (when norm-ptr (:pointer/path norm-ptr))]
         (if-not (and (string? p-path) (not (str/blank? p-path)))
           (-> acc
               (update :state update-in [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
               (update :failed-count inc)
               (update :effects conj {:effect :diagnose
                                      :reason :remote-pointer-missing-path
                                      :kind :artifact-list
                                      :subnet subnet}))
           (let [hyd (hydrate-fetched-artifact-pointer (:state acc) subnet p-path raw-ptr)]
             (cond
               (:ok? hyd)
               (-> acc
                   (assoc :state (:state hyd))
                   (update :hydrated-count inc))

               (= :stale-remote-pointer (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :stale-ignored-count (fnil inc 0))
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :stale-remote-pointer
                                              :kind :artifact-list
                                              :subnet subnet})))

               (= :remote-pointer-equivocation (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :equivocation-count (fnil inc 0))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :remote-pointer-equivocation
                                              :kind :artifact-list
                                              :subnet subnet})))

               :else
               (-> acc
                   (assoc :state (:state hyd))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason (or (:error hyd) :remote-pointer-verify-failed)
                                              :kind :artifact-list
                                              :subnet subnet}))))))))
     {:state st0
      :hydrated-count 0
      :failed-count 0
      :stale-ignored-count 0
      :equivocation-count 0
      :truncated? truncated?
      :total-entries total
      :effects eff0}
     capped)))

(defn hydrate-fetched-storage-list
  "Pure Sans-IO (lumen-0196 `storage-list` batch hydration): verifies up to
   `max-artifact-list-readthrough-entries` storage pointers fail-closed via
   `hydrate-fetched-storage-pointer` with monotonic seq protection."
  [state subnet raw-entries]
  (let [entries (if (sequential? raw-entries) (vec raw-entries) [])
        total (count entries)
        truncated? (> total max-artifact-list-readthrough-entries)
        capped (if truncated? (subvec entries 0 max-artifact-list-readthrough-entries) entries)
        st0 (if truncated?
              (update-in state [:diagnostics :artifact-list-readthrough-truncated] (fnil inc 0))
              state)
        eff0 (if truncated?
               [{:effect :diagnose
                 :reason :artifact-list-readthrough-truncated
                 :subnet subnet
                 :total total
                 :limit max-artifact-list-readthrough-entries}]
               [])]
    (reduce
     (fn [acc e]
       (let [raw-ptr (if (map? e) (or (get e "pointer") (:pointer e) e) e)
             norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
             p-path (when norm-ptr (:pointer/path norm-ptr))]
         (if-not (and (string? p-path) (not (str/blank? p-path)))
           (-> acc
               (update :state update-in [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
               (update :failed-count inc)
               (update :effects conj {:effect :diagnose
                                      :reason :remote-pointer-missing-path
                                      :kind :storage-list
                                      :subnet subnet}))
           (let [hyd (hydrate-fetched-storage-pointer (:state acc) subnet p-path raw-ptr)]
             (cond
               (:ok? hyd)
               (-> acc
                   (assoc :state (:state hyd))
                   (update :hydrated-count inc))

               (= :stale-remote-pointer (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :stale-ignored-count (fnil inc 0))
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :stale-remote-pointer
                                              :kind :storage-list
                                              :subnet subnet})))

               (= :remote-pointer-equivocation (:error hyd))
               (-> acc
                   (assoc :state (:state hyd))
                   (update :equivocation-count (fnil inc 0))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason :remote-pointer-equivocation
                                              :kind :storage-list
                                              :subnet subnet})))

               :else
               (-> acc
                   (assoc :state (:state hyd))
                   (update :failed-count inc)
                   (update :effects conj (or (:diagnose hyd)
                                             {:effect :diagnose
                                              :reason (or (:error hyd) :remote-pointer-verify-failed)
                                              :kind :storage-list
                                              :subnet subnet}))))))))
     {:state st0
      :hydrated-count 0
      :failed-count 0
      :stale-ignored-count 0
      :equivocation-count 0
      :truncated? truncated?
      :total-entries total
      :effects eff0}
     capped)))

(def max-capability-list-readthrough-entries
  "Maximum number of entries hydrated per `:capability-list` read-through."
  32)

(defn plan-capability-list-readthrough-entries
  "Pure Sans-IO helper capping `:capability-list` HTTP read-through entries at
   `max-capability-list-readthrough-entries` (32), counting
   `[:diagnostics :capability-list-readthrough-truncated]` and emitting a `:diagnose`
   effect when truncated (MAINT-CAPABILITY-LIST-TRUNCATION / Rule 5)."
  [state subnet raw-entries]
  (let [entries (if (sequential? raw-entries) (vec raw-entries) [])
        total (count entries)
        truncated? (> total max-capability-list-readthrough-entries)
        capped (if truncated? (subvec entries 0 max-capability-list-readthrough-entries) entries)
        st' (if truncated?
              (update-in state [:diagnostics :capability-list-readthrough-truncated] (fnil inc 0))
              state)
        effs (if truncated?
               [{:effect :diagnose
                 :reason :capability-list-readthrough-truncated
                 :subnet subnet
                 :total total
                 :limit max-capability-list-readthrough-entries}]
               [])]
    {:state st'
     :entries capped
     :truncated? truncated?
     :total-entries total
     :effects effs}))

(def ^:private permanent-relay-send-errors
  #{"not-found" "forbidden" "unauthorized" "bad-request"
    "invalid-envelope" "invalid-signature" "payload-too-large"
    "rate-limited" "policy-denied" "insufficient-burn"
    "insufficient-balance" "stale-pointer-seq" "pointer-conflict"
    "invalid-nonce" "duplicate-tx" "conflict" "unprocessable-entity"
    "invalid-dac" "invalid-dac-id" "invalid-dac-signature" "dac-required"})

(defn permanent-relay-send-error?
  "Pure predicate (Lumen L2): returns true when an HTTP relay `/relay/v1/send` error
   represents a permanent 4xx / validation / policy rejection that must fail closed
   immediately without wasting a validator reconnect retry."
  [err]
  (let [s (cond
            (keyword? err) (name err)
            (string? err) (str/lower-case (str/trim err))
            :else nil)]
    (boolean (and s (contains? permanent-relay-send-errors s)))))

(defn classify-relay-send-result
  "Pure Sans-IO classifier for HTTP relay `/relay/v1/send` responses (`BUG-JVM-CTL-PUT-RELAY-SEND-FAILED`).
   Distinguishes:
   - `:ok` (`{:ok? true :kind :ok}`) — requires explicit ok AND non-error HTTP status (never lets `:ok true`
     override a non-2xx HTTP status `>= 400`).
   - `:semantic-rejection` (`{:ok? false :kind :semantic-rejection :permanent? true :error ... :status ...}`)
     for application/validator 4xx rejections (excluding HTTP `408` timeout and `429` backpressure) or known
     permanent error codes (e.g., `insufficient-burn`, `invalid-signature`, `stale-pointer-seq`). Must NOT tear
     down a healthy light-node relay transport.
   - `:transport-failure` (`{:ok? false :kind :transport-failure :permanent? false :error ... :status ...}`)
     for network errors, timeouts (`408`), backpressure (`429`, preserving `:retry-after-ms`), or `5xx` responses."
  [resp]
  (let [raw-status (when (map? resp)
                     (or (:status resp) (get resp "status")))
        status (when (integer? raw-status) (long raw-status))
        http-error-status? (boolean (and status (not (<= 200 status 299))))
        ok? (and (not http-error-status?)
                 (cond
                   (map? resp) (boolean (or (true? (:ok? resp))
                                            (true? (:ok resp))
                                            (true? (get resp "ok"))))
                   (true? resp) true
                   :else false))]
    (if ok?
      {:ok? true :kind :ok}
      (let [raw-err (when (map? resp)
                      (or (:error resp) (get resp "error")))
            err-str (let [s (cond
                              (keyword? raw-err) (name raw-err)
                              (string? raw-err) (str/trim raw-err)
                              (some? raw-err) (str raw-err)
                              :else nil)]
                      (if (and s (not (str/blank? s)))
                        s
                        (if status
                          (str "http-" status)
                          "relay-send-failed")))
            raw-retry (when (map? resp)
                        (or (:retry-after-ms resp)
                            (:retry_after_ms resp)
                            (get resp "retry_after_ms")
                            (get resp "retry-after-ms")))
            retry-after-ms (when (and (number? raw-retry) (not (neg? raw-retry)))
                             (long raw-retry))
            http-transient-status? (boolean (and status
                                                 (or (= 408 status)
                                                     (= 429 status)
                                                     (>= status 500))))
            http-4xx-semantic? (boolean (and status
                                             (<= 400 status 499)
                                             (not= 408 status)
                                             (not= 429 status)))
            semantic? (boolean (and (not http-transient-status?)
                                    (or (permanent-relay-send-error? err-str)
                                        http-4xx-semantic?)))]
        (cond-> {:ok? false
                 :kind (if semantic? :semantic-rejection :transport-failure)
                 :permanent? semantic?
                 :error err-str
                 :status status}
          (some? retry-after-ms) (assoc :retry-after-ms retry-after-ms))))))

(defn hydrate-fetched-artifact-blob
  "Pure Sans-IO (#6 cold-start `artifact-get --cid`): verifies `sha256(blob-bytes) == cid`
   fail-closed and hydrates `[:artifact-blobs cid]`."
  [state expected-cid blob-bytes]
  (let [cid (when (string? expected-cid) (str/lower-case (str/trim expected-cid)))
        actual-cid (when (fressian/bytes? blob-bytes)
                     (str/lower-case (data/compute-cid blob-bytes)))]
    (if-not (and cid actual-cid (= cid actual-cid))
      {:ok? false
       :state (update-in state [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0))
       :error :remote-blob-cid-mismatch
       :diagnose {:effect :diagnose
                  :reason :remote-blob-cid-mismatch
                  :kind :artifact-cid
                  :expected-cid cid
                  :actual-cid actual-cid}}
      {:ok? true
       :state (assoc-in state [:artifact-blobs cid]
                        {:blob/cid cid
                         :blob/bytes blob-bytes
                         :blob/media-type "application/octet-stream"})
       :cid cid})))

(defn extract-publishable-pointer-artifact
  "D2 (Pure Sans-IO): After `anchor-subnet` or `capability-publish` succeeds in `handle-command`,
   extracts `{:subnet :path :pointer :blob-bytes :cid :media-type}` for shell HTTP pointer-layer
   replication (`POST /artifact/v1/blob` + `POST /artifact/v1/pointer`), or `nil` otherwise."
  [state verb res]
  (let [v (str (or verb ""))
        resp (:response res)]
    (when (true? (get resp "ok"))
      (case v
        "anchor-subnet"
        (let [anc (get resp "anchor")
              raw-ptr (or (:pointer anc) (get anc "pointer"))
              ptr (core-infra/normalize-artifact-pointer raw-ptr)
              cid (when ptr (:pointer/target ptr))
              p-sub (when ptr (str (:pointer/subnet ptr)))
              p-path (when ptr (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" ""))
              parent-inst (when (and p-sub (:subnets state)) (get-in state [:subnets p-sub]))
              blob (or (when (and parent-inst cid)
                         (or (get-in parent-inst [:data :blobs :entries cid])
                             (get-in parent-inst [:blobs cid])))
                       (when cid (get-in state [:artifact-blobs cid]))
                       (:blob anc)
                       (get anc "blob"))
              bs (or (:blob/bytes blob) (:bytes blob))]
          (when (and ptr cid p-sub p-path (bytes? bs))
            {:subnet p-sub
             :path p-path
             :pointer ptr
             :blob-bytes bs
             :cid cid
             :media-type (or (:blob/media-type blob) "application/fressian")}))

        "capability-publish"
        (let [raw-ptr (or (get resp "pointer") (:pointer resp))
              ptr (core-infra/normalize-artifact-pointer raw-ptr)
              cid (or (when ptr (:pointer/target ptr)) (get resp "cid"))
              p-sub (when ptr (str (:pointer/subnet ptr)))
              p-path (when ptr (str/replace (str/trim (str (:pointer/path ptr))) #"^/+" ""))
              blob (when cid (get-in state [:capability-blobs cid]))
              bs (or (:blob/bytes blob) (:bytes blob))]
          (when (and ptr cid p-sub p-path (bytes? bs))
            {:subnet p-sub
             :path p-path
             :pointer ptr
             :blob-bytes bs
             :cid cid
             :media-type (or (:blob/media-type blob) "application/x-bitecho-capability")}))

        nil))))

(defn commit-pointer-replication-outcome
  "Pure shell-outcome commit reducer (`BIP-037` Wave 2 #1 & #8; Rules 2 & 5).
   Takes the shell's HTTP replication outcome `{:ok? bool :status int :stage kw :body str}`
   for `capability-publish` / `anchor-subnet` and returns `{:state st' :response resp' :effects [...]}`.
   Never silently swallows non-2xx HTTP responses: `403` emits typed `:capability-denied`,
   other failures emit `:remote-pointer-publish-failed` and fail closed (`ok: false`)."
  [state res outcome]
  (let [resp (or (:response res) {})
        ok? (true? (:ok? outcome))
        status (:status outcome)
        stage (:stage outcome)]
    (if ok?
      {:state state
       :response (cond-> (assoc resp "replicated" true)
                   status (assoc "http_status" status))
       :effects []}
      (let [failure-type (if (= 403 status) :capability-denied :remote-pointer-publish-failed)
            err-str (if (= 403 status) "capability-denied" "remote-pointer-publish-failed")
            diag {:effect :diagnose
                  :type :diagnose
                  :reason failure-type
                  :status status
                  :stage stage}
            st' (-> state
                    (update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                    (cond-> (= 403 status)
                      (update-in [:diagnostics :capability-denied] (fnil inc 0))))]
        {:state st'
         :response (cond-> (assoc resp
                                  "ok" false
                                  "replicated" false
                                  "error" err-str
                                  "failure_type" (name failure-type))
                     status (assoc "http_status" status)
                     stage (assoc "stage" (name stage)))
         :effects [diag]}))))

(defn commit-directory-register-outcome
  "Pure shell-outcome commit reducer (`BIP-037` Wave 2 #1 & Wave 3 F4; Axiom M1).
   Ingests the full-node `POST /directory/v1/<domain>/<nickname>` HTTP outcome.
   When a signed `:descriptor` is returned, verifies it via `exec-directory-verify`
   without ever weakening `verify-directory-descriptor`."
  [state res outcome]
  (let [resp (or (:response res) {})
        ok? (true? (:ok? outcome))
        status (:status outcome)
        raw-desc (or (:descriptor outcome)
                     (get outcome "descriptor"))]
    (if-not ok?
      (let [st' (update-in state [:diagnostics :directory-register-failed] (fnil inc 0))]
        {:state st'
         :response (cond-> (assoc resp
                                  "ok" false
                                  "registered" false
                                  "error" (or (:error outcome) "directory-register-failed")
                                  "failure_type" (if (= 403 status) "capability-denied" "directory-register-failed"))
                     status (assoc "http_status" status))
         :effects [{:effect :diagnose
                    :type :diagnose
                    :reason :directory-register-failed
                    :status status}]})
      (if (some? raw-desc)
        (let [nick (or (get resp "nickname") (:nickname outcome))
              v-res (exec-directory-verify state {"nickname" nick "descriptor" raw-desc})]
          (if (true? (get-in v-res [:response "ok"]))
            {:state (:state v-res)
             :response (assoc resp
                              "ok" true
                              "registered" true
                              "verified" true
                              "descriptor" raw-desc)
             :effects []}
            {:state (-> state
                        (update-in [:diagnostics :directory-register-verify-failed] (fnil inc 0))
                        (update-in [:diagnostics :protocol-mismatch] (fnil inc 0)))
             :response (assoc resp
                              "ok" false
                              "registered" false
                              "error" (or (get-in v-res [:response "error"]) "directory-descriptor-invalid")
                              "failure_type" "protocol-mismatch")
             :effects [{:effect :diagnose
                        :type :diagnose
                        :reason :protocol-mismatch
                        :detail :directory-register-verify-failed}]}))
        {:state state
         :response (cond-> (assoc resp "ok" true "registered" true)
                     status (assoc "http_status" status))
         :effects []}))))

(defn prepare-faucet-claim
  "Pure Sans-IO pre-flight validator for `faucet-claim` (BIP-038 onboarding DX).
   Validates `invite_code`, `faucet_url`, and local `pubkey-hex`, failing closed
   with counted `:faucet-claim-invalid-request` diagnostics (Rule 5)."
  [state cmd-map]
  (let [fail! (fn [err detail]
                (let [st' (update-in state [:diagnostics :faucet-claim-invalid-request] (fnil inc 0))]
                  {:ok? false
                   :state st'
                   :response {"ok" false
                              "cmd" "faucet-claim"
                              "claimed" false
                              "error" err
                              "detail" detail}
                   :effects [{:effect :diagnose
                              :type :diagnose
                              :reason :faucet-claim-invalid-request
                              :detail detail}]
                   :net-envelopes []
                   :stdout-events []}))
        raw-url (or (get cmd-map "faucet_url")
                    (get cmd-map "faucet-url")
                    (:faucet-url cmd-map))
        faucet-base (faucet/normalize-faucet-base-url raw-url)
        raw-invite (or (get cmd-map "invite_code")
                       (get cmd-map "invite-code")
                       (:invite-code cmd-map))
        invite-code (when (and (string? raw-invite) (not (str/blank? raw-invite)))
                      (str/trim raw-invite))
        net-uri (let [s (or (get cmd-map "subnet_id")
                            (get cmd-map "subnet-id")
                            (:subnet-id cmd-map)
                            (:subnet-id state)
                            "devnet.bitecho.org")]
                  (if (or (nil? s) (str/blank? (str s)) (= "global" (str s)))
                    "devnet.bitecho.org"
                    (str/trim (str s))))
        holder-pk (or (:pubkey-hex state) (:pubkey state))]
    (cond
      (nil? invite-code)
      (fail! "missing-invite-code" "missing-or-blank-invite-code")

      (nil? faucet-base)
      (fail! "invalid-faucet-url" "faucet-url-must-use-http-or-https")

      (or (not (string? holder-pk)) (str/blank? holder-pk))
      (fail! "missing-holder-pubkey" "local-node-identity-pubkey-missing")

      :else
      {:ok? true
       :state state
       :faucet-url faucet-base
       :challenge-url (str faucet-base "/faucet/v1/challenge")
       :spend-dac-url (str faucet-base "/faucet/v1/spend-dac")
       :network-uri net-uri
       :invite-code invite-code
       :holder-pubkey holder-pk
       :response {"ok" true
                  "cmd" "faucet-claim"
                  "prepared" true
                  "faucet_url" faucet-base
                  "network_uri" net-uri
                  "holder_pubkey" holder-pk}
       :effects []
       :net-envelopes []
       :stdout-events []})))

(defn commit-faucet-claim-outcome
  "Pure Sans-IO post-HTTP outcome reducer for `faucet-claim` (BIP-038 onboarding DX).
   Records claimed Spend-DAC metadata in local state on HTTP 2xx, or increments
   `:faucet-claim-failed` and emits a counted `:diagnose` effect on failure (Rule 5)."
  [state prep outcome]
  (let [ok? (true? (:ok? outcome))
        status (:status outcome)
        stage (:stage outcome)
        parsed (when (map? (:parsed outcome)) (:parsed outcome))]
    (if-not ok?
      (let [err (str (or (:error outcome)
                         (when parsed (get parsed "error"))
                         "faucet-claim-failed"))
            st' (update-in state [:diagnostics :faucet-claim-failed] (fnil inc 0))]
        {:state st'
         :response (cond-> {"ok" false
                            "cmd" "faucet-claim"
                            "claimed" false
                            "error" err
                            "faucet_url" (:faucet-url prep)
                            "network_uri" (:network-uri prep)}
                     status (assoc "http_status" status)
                     stage (assoc "stage" (name stage)))
         :effects [{:effect :diagnose
                    :type :diagnose
                    :reason :faucet-claim-failed
                    :stage stage
                    :status status
                    :detail err}]
         :net-envelopes []
         :stdout-events []})
      (let [dac-id (or (get parsed "dac_id") (get-in parsed ["spend_dac" "dac_id"]))
            vault-id (or (get parsed "vault_id") (get-in parsed ["spend_dac" "vault_id"]))
            cap-val (or (get parsed "cap") (get parsed "cap_ech") (get-in parsed ["spend_dac" "cap"]))
            spend-dac-map (get parsed "spend_dac")
            st' (if (and (string? dac-id) (not (str/blank? dac-id)))
                  (assoc-in state [:faucet-spend-dacs dac-id]
                            (cond-> {:dac-id dac-id
                                     :vault-id vault-id
                                     :cap cap-val
                                     :holder-pubkey (:holder-pubkey prep)
                                     :network-uri (:network-uri prep)
                                     :faucet-url (:faucet-url prep)}
                              (map? spend-dac-map) (assoc :spend-dac spend-dac-map)))
                  state)]
        {:state st'
         :response (cond-> {"ok" true
                            "cmd" "faucet-claim"
                            "claimed" true
                            "faucet_url" (:faucet-url prep)
                            "network_uri" (:network-uri prep)
                            "holder_pubkey" (:holder-pubkey prep)}
                     status (assoc "http_status" status)
                     dac-id (assoc "dac_id" dac-id)
                     vault-id (assoc "vault_id" vault-id)
                     (some? cap-val) (assoc "cap" cap-val)
                     (contains? parsed "consensus_submitted")
                     (assoc "consensus_submitted" (boolean (get parsed "consensus_submitted")))
                     (map? spend-dac-map) (assoc "spend_dac" spend-dac-map))
         :effects []
         :net-envelopes []
         :stdout-events []}))))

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
  "Purely extracts a known peer label (e.g. `\"ns2\"` from `\"https://ns2.bitecho.org/relay/v1\"`),
   returning `nil` if the URL host does not identify a specific peer."
  [url]
  (when (and (string? url) (not (str/blank? url)))
    (let [raw (str/lower-case (str/trim url))
          no-scheme (str/replace raw #"^https?://" "")
          host (first (str/split no-scheme #"[/:?#]"))
          label (first (str/split (or host "") #"\."))]
      (when (contains? #{"ns1" "ns2" "ns3" "node1" "node2" "node3"} label)
        label))))

(defn- normalize-bootstrap-node-maps
  "Normalizes bootstrap `:nodes` whether stored as a map (`{:node1 {...} :ns1 {...}}`,
   the canonical `parse-bootstrap-descriptor-pure` shape) or a sequential collection of maps,
   always returning a vector of node maps with lowercase `:node-id` strings (never `MapEntry`s)."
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
  "Pure Sans-IO target node resolver for `ctl statusz` (`H1` + `M1`):
   - Normalizes both map-shaped (`{:ns1 {...} :node1 {...}}`) and vector-shaped `:nodes`.
   - Matches explicit `--peer` first (never silently substituting a different peer if explicit
     `--peer` is not present in bootstrap).
   - Otherwise matches the peer label inferred from `--relay-url` (e.g. `https://ns2.bitecho.org` -> `ns2`).
   - Otherwise prefers infra peers (`ns1..ns3`) sorted deterministically ahead of standalone validators.
   - Always returns a node map or `nil`."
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
  "Pure declarative shell-effect planner (`BIP-037` Wave 2 #1 & #2).
   Computes the canonical `:effects` vector for any command result so JVM, CLJS, and Hive
   shells execute identically with zero per-verb envelope-dropping branches:
   - ALWAYS emits `:net/send-envelopes` whenever `(seq (:net-envelopes res))`.
   - Emits `:http/replicate-pointer` for `capability-publish` / `anchor-subnet`.
   - Emits `:http/post-directory` for `directory-register`."
  [state eff-verb _cmd-map res]
  (let [base-effs (vec (or (:effects res) []))
        has-eff? (fn [k] (boolean (some #(= k (:effect %)) base-effs)))
        envs (vec (or (:net-envelopes res) []))
        pub-art (when (and (contains? #{"anchor-subnet" "capability-publish"} eff-verb)
                           (true? (get-in res [:response "ok"])))
                  (extract-publishable-pointer-artifact (or (:state res) state) eff-verb res))]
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
  "Pure schema migration (`BIP-037` Wave 4 §A3): upgrades persisted light-node state
   from v1 (or unversioned) to `current-state-schema-version` while preserving all
   durable state and initializing atomic `:events-cursor`."
  [state]
  (let [v (long (or (:state-schema-version state) 1))]
    (cond-> (or state {})
      (< v 2) (assoc :state-schema-version current-state-schema-version)
      (nil? (:events-cursor state)) (assoc :events-cursor {:seq 0 :offset 0}))))

(defn record-events-cursor
  "Pure atomic state+events-cursor update (`BIP-037` Wave 4 §A3): binds the latest
   `events.jsonl` cursor directly into `state` so atomic `state.fressian` rename commits
   state and cursor in one crash-safe step."
  [state cursor-map]
  (-> (migrate-light-state-schema state)
      (assoc :events-cursor (merge {:seq 0 :offset 0} (or cursor-map {})))))

(defn- exec-protocols
  "BIP-037 Wave 4 §B #5 & Wave 5 §C #6: Protocol introspection verb returning supported verbs,
   core-declared command specs, wire protocol versions, canonical behavior CID,
   executor boundary contract version, and indexed capabilities."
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
                "wire_versions" {"min" 1 "max" 2 "current" current-wire-version}
                "capabilities_count" (count caps)
                "capabilities" (vec caps)}
     :net-envelopes []
     :stdout-events []}))

(defn- canonical-governance-replicate-payload
  [subnet-id op sender epoch body]
  ["bitecho-governance-replicate-v1"
   (str subnet-id)
   (if (keyword? op) (name op) (str op))
   (str sender)
   (long (or epoch 0))
   body])

(defn- build-governance-replicate-envelope
  [state privkey-bytes subnet-id op body burn-amt]
  (when privkey-bytes
    (let [sender (normalize-pubkey-hex (:pubkey state))
          ep (long (or (:epoch state) 0))
          signing-payload (canonical-governance-replicate-payload subnet-id op sender ep body)
          sig-hex (basalt/bytes->hex (crypto/sign-canonical privkey-bytes signing-payload))
          rep-payload {:protocol-version current-wire-version
                       :wire-format current-wire-format
                       :bitecho/type :governance-replicate
                       :type :governance-replicate
                       :subnet-id subnet-id
                       :op op
                       :sender sender
                       :epoch ep
                       :timestamp (now-utc-ms)
                       :body body
                       :signature sig-hex}
          outer-sub (if (pos? burn-amt) "*" subnet-id)
          gossip-env (build-gossip-envelope
                      sender
                      privkey-bytes
                      (freeze-payload rep-payload)
                      burn-amt
                      outer-sub)]
      (merge rep-payload gossip-env {:p2p-broadcast? true}))))

(defn- parse-edn-safe
  [v]
  (cond
    (map? v) v
    (and (string? v) (not (str/blank? v)))
    (try (edn/read-string v) (catch #?(:clj Exception :cljs :default) _ nil))
    :else nil))

(defn- exec-bip-submit
  [state effective-map privkey-bytes sub-id]
  (let [burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
            spec-map (or (parse-edn-safe (or (get effective-map "spec_edn") (get effective-map "spec-edn") (:spec-edn effective-map))) {})
            policy-map (parse-edn-safe (or (get effective-map "policy_edn") (get effective-map "policy-edn") (:policy-edn effective-map)))
            oracle-map (parse-edn-safe (or (get effective-map "oracle_receipts_edn") (get effective-map "oracle-receipts-edn") (:oracle-receipts-edn effective-map)))
            defspec-csv (or (get effective-map "defspec_vars") (get effective-map "defspec-vars") (:defspec-vars effective-map))
            bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) (:bip-id spec-map) ""))
            title (str (or (get effective-map "title") (:title effective-map) (:title spec-map) bip-id))
            act-ep (or (parse-long-safe (or (get effective-map "activate_at_epoch") (get effective-map "activate-at-epoch") (:activate-at-epoch effective-map)) nil)
                       (:activate-at-epoch spec-map))
            defspec-vec (when (and (string? defspec-csv) (not (str/blank? defspec-csv)))
                          (vec (remove str/blank? (map str/trim (str/split defspec-csv #",")))))
            jurisdiction-map (or (parse-edn-safe (or (get effective-map "jurisdiction_map") (get effective-map "jurisdiction-map") (:jurisdiction-map effective-map)))
                                 (:jurisdiction-map spec-map))
            human-anchor-sunset (or (get effective-map "human_anchor_sunset") (get effective-map "human-anchor-sunset") (:human-anchor-sunset effective-map)
                                    (:human-anchor-sunset spec-map))
            inv-map (or (parse-edn-safe (or (get effective-map "invariant_diff_edn") (get effective-map "invariant-diff-edn") (:invariant-diff-edn effective-map)))
                        (:invariant-diff spec-map))
            eff-inv (cond
                      (and (map? inv-map) (seq defspec-vec) (empty? (:defspec-vars inv-map)))
                      (assoc inv-map :defspec-vars defspec-vec)
                      (map? inv-map)
                      inv-map
                      :else nil)
            bip-payload (cond-> (merge spec-map
                                       {:subnet-id subnet
                                        :bip-id bip-id
                                        :title title
                                        :author-pubkey (or (:author-pubkey spec-map) (:pubkey state))})
                          eff-inv (assoc :invariant-diff eff-inv)
                          jurisdiction-map (assoc :jurisdiction-map jurisdiction-map)
                          human-anchor-sunset (assoc :human-anchor-sunset human-anchor-sunset)
                          (map? policy-map) (assoc :policy-theta policy-map)
                          (map? oracle-map) (assoc :oracle-receipts oracle-map)
                          (some? act-ep) (assoc :activate-at-epoch (long act-ep)))
            fallback-kp (when-not privkey-bytes
                          (crypto/generate-keypair (str "bip-author-" (:pubkey state))))
            eff-priv (or privkey-bytes (:private fallback-kp))
            gov-st (or (:governance st-after-burn) (gov/init-governance-state))
            res (gov/submit-bip gov-st bip-payload eff-priv)]
        (if-not (:ok? res)
          {:state (-> st-after-burn
                      (assoc :governance (:state res))
                      (update-in [:diagnostics :bip-admission-rejected] (fnil inc 0)))
           :response {"ok" false
                      "error" "bip-admission-rejected"
                      "missing_gates" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) (:missing-gates res))}
           :net-envelopes []
           :stdout-events []}
          (let [bip-rec (gov/get-bip (:state res) subnet bip-id)
                rep-env (build-governance-replicate-envelope
                         st-after-burn
                         privkey-bytes
                         subnet
                         :bip-submit
                         {:subnet-id subnet
                          :bip-id bip-id
                          :bip bip-rec
                          :cid (:cid res)
                          :blob (:blob res)
                          :pointer (:pointer res)}
                         burn-amt)]
            {:state (assoc st-after-burn :governance (:state res))
             :response {"ok" true
                        "subnet_id" subnet
                        "bip_id" bip-id
                        "cid" (:cid res)
                        "status" "under-review"
                        "burn" burn-amt}
             :net-envelopes (if rep-env [rep-env] [])
             :stdout-events []}))))))

(defn- normalize-circle-kw
  [raw-circle]
  (cond
    (keyword? raw-circle) raw-circle
    (string? raw-circle) (keyword (str/replace (str/trim raw-circle) #"^:+" ""))
    :else :builders-stewards))

(defn- ensure-default-circle-member
  [gov-st subnet circle-kw pubkey weight]
  (let [existing (or (get-in gov-st [:circles [subnet circle-kw] pubkey])
                     (when (= subnet gov/dev-subnet-id)
                       (get-in gov-st [:circles circle-kw pubkey])))]
    (if (and existing (pos? (double (:weight existing 0.0))))
      gov-st
      (let [w (max 1 (long (or weight 100)))]
        (gov/register-circle-member
         gov-st
         subnet
         circle-kw
         pubkey
         {:verified-commits w
          :participation 1.0
          :stake (max 250000 w)
          :trailing-burned-ech w})))))

(defn- exec-bip-consent
  [state effective-map privkey-bytes sub-id]
  (let [burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
            bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
            circle-kw (normalize-circle-kw (or (get effective-map "circle") (:circle effective-map)))
            weight (parse-long-safe (or (get effective-map "weight") (:weight effective-map)) 100)
            my-pub (normalize-pubkey-hex (:pubkey state))
            gov-st0 (or (:governance st-after-burn) (gov/init-governance-state))
            gov-st1 (ensure-default-circle-member gov-st0 subnet circle-kw my-pub weight)
            resp-res (gov/submit-circle-response gov-st1 subnet bip-id circle-kw my-pub {:stance :consent :subnet-id subnet})
            eval-res (gov/evaluate-tri-circle-consent (:state resp-res) subnet bip-id)
            member-weight (long (or (get-in (:state eval-res) [:circles [subnet circle-kw] my-pub :weight]) weight 100))
            rep-env (build-governance-replicate-envelope
                     st-after-burn
                     privkey-bytes
                     subnet
                     :bip-response
                     {:subnet-id subnet
                      :bip-id bip-id
                      :circle circle-kw
                      :member-pubkey my-pub
                      :weight member-weight
                      :response {:stance :consent :subnet-id subnet}}
                     burn-amt)]
        {:state (assoc st-after-burn :governance (:state eval-res))
         :response {"ok" (boolean (:ok? resp-res))
                    "subnet_id" subnet
                    "bip_id" bip-id
                    "circle" (name circle-kw)
                    "recorded_stance" (name (or (:recorded-stance resp-res) :consent))
                    "ratified" (boolean (:ratified? eval-res))
                    "status" (name (or (:status eval-res) :under-review))
                    "burn" burn-amt}
         :net-envelopes (if rep-env [rep-env] [])
         :stdout-events []}))))

(defn- exec-bip-object
  [state effective-map privkey-bytes sub-id]
  (let [burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
        burn-chk (check-and-deduct-burn state burn-amt)]
    (if-not (:ok? burn-chk)
      {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
      (let [st-after-burn (:state burn-chk)
            subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
            bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
            circle-kw (normalize-circle-kw (or (get effective-map "circle") (:circle effective-map)))
            ce (parse-edn-safe (or (get effective-map "counterexample_edn") (get effective-map "counterexample-edn") (:counterexample-edn effective-map)))
            weight (parse-long-safe (or (get effective-map "weight") (:weight effective-map)) 100)
            my-pub (normalize-pubkey-hex (:pubkey state))
            gov-st0 (or (:governance st-after-burn) (gov/init-governance-state))
            gov-st1 (ensure-default-circle-member gov-st0 subnet circle-kw my-pub weight)
            response-map {:stance :paramount-objection :counterexample ce :subnet-id subnet}
            resp-res (gov/submit-circle-response gov-st1 subnet bip-id circle-kw my-pub response-map)
            eval-res (gov/evaluate-tri-circle-consent (:state resp-res) subnet bip-id)
            member-weight (long (or (get-in (:state eval-res) [:circles [subnet circle-kw] my-pub :weight]) weight 100))
            rep-env (build-governance-replicate-envelope
                     st-after-burn
                     privkey-bytes
                     subnet
                     :bip-response
                     {:subnet-id subnet
                      :bip-id bip-id
                      :circle circle-kw
                      :member-pubkey my-pub
                      :weight member-weight
                      :response response-map}
                     burn-amt)]
        {:state (assoc st-after-burn :governance (:state eval-res))
         :response {"ok" (boolean (:ok? resp-res))
                    "subnet_id" subnet
                    "bip_id" bip-id
                    "circle" (name circle-kw)
                    "recorded_stance" (name (or (:recorded-stance resp-res) :consent))
                    "ignored_objection" (boolean (:ignored-objection? resp-res))
                    "ratified" (boolean (:ratified? eval-res))
                    "status" (name (or (:status eval-res) :under-review))
                    "burn" burn-amt}
         :net-envelopes (if rep-env [rep-env] [])
         :stdout-events []}))))

(defn- hydrate-bip-from-artifacts
  "Batch 2 (#14): Hydrates a local `[:governance :bips]` entry from replicated/local
   `:artifact-pointers` matching `bip/<id>` or `web/bip/<id>` (with optional `.md`)."
  [state gov-st subnet bip-id]
  (when-not (str/blank? bip-id)
    (let [art-ptrs (or (:artifact-pointers state) {})
          id-low (str/lower-case bip-id)
          candidate-subs (distinct [subnet gov/dev-subnet-id "bitecho.org/infra"])
          candidate-paths (distinct [(str "bip/" bip-id)
                                     (str "bip/" bip-id ".md")
                                     (str "bip/" id-low)
                                     (str "bip/" id-low ".md")
                                     (str "web/bip/" bip-id)
                                     (str "web/bip/" bip-id ".md")
                                     (str "web/bip/" id-low)
                                     (str "web/bip/" id-low ".md")])
          found (some (fn [s]
                        (some (fn [p]
                                (when-let [ptr (get art-ptrs [s p])]
                                  {:subnet s :path p :pointer ptr}))
                              candidate-paths))
                      candidate-subs)]
      (when found
        (let [ptr (:pointer found)
              cid (:pointer/target ptr)
              bip {:bip-id bip-id
                   :cid cid
                   :title bip-id
                   :status :proposed
                   :path (:path found)
                   :hydrated-from-artifact? true}
              gov-st' (-> gov-st
                          (assoc-in [:bips [subnet bip-id]] bip)
                          (assoc-in [:bips bip-id] bip))]
          {:gov-st gov-st' :bip bip})))))

(defn- exec-bip-status
  [state effective-map sub-id]
  (let [subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
        bip-id (str (or (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
        gov-st0 (or (:governance state) (gov/init-governance-state))
        existing-bip (gov/get-bip gov-st0 subnet bip-id)
        hydrated (when-not existing-bip
                   (hydrate-bip-from-artifacts state gov-st0 subnet bip-id))
        gov-st (or (:gov-st hydrated) gov-st0)
        eval-res (gov/evaluate-tri-circle-consent gov-st subnet bip-id)
        gov-st' (:state eval-res)
        bip (or (gov/get-bip gov-st' subnet bip-id) (:bip hydrated))
        status-kw (or (:status bip) (:status eval-res) :unknown-bip)
        reg-vecs (gov/get-subnet-regression-vectors gov-st' subnet)]
    {:state (assoc state :governance gov-st')
     :response {"ok" (some? bip)
                "subnet_id" subnet
                "bip_id" bip-id
                "cid" (:cid bip)
                "title" (:title bip)
                "status" (name status-kw)
                "ratified" (= :ratified status-kw)
                "circle_quorums" (into {} (map (fn [[k v]] [(name k) v]) (:circle-quorums eval-res)))
                "regression_vectors" reg-vecs
                "regression_vectors_count" (count reg-vecs)
                "active_policy" (get-in gov-st' [:subnet-policies subnet])}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-bounty-create
  ([state effective-map privkey-bytes sub-id]
   (exec-bounty-create state effective-map privkey-bytes sub-id nil))
  ([state effective-map privkey-bytes sub-id opts]
   (let [principal-id (or (:principal-id state) (:principal-id opts))
         rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
         has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                         (some? (:mldsa65-pk-hex opts)))
         subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
         bounty-id (str/trim (str (or (get effective-map "bounty_id") (get effective-map "bounty-id") (:bounty-id effective-map) "")))
         target-cid (str (or (get effective-map "target_bip_cid") (get effective-map "target-bip-cid") (:target-bip-cid effective-map)
                             (get effective-map "bip_id") (get effective-map "bip-id") (:bip-id effective-map) ""))
         gross (long (or (parse-long-safe (or (get effective-map "gross_amount") (get effective-map "gross-amount") (:gross-amount effective-map)
                                              (get effective-map "amount") (:amount effective-map)) 0) 0))
         burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))]
     (cond
       (str/blank? bounty-id)
       {:state state :response {"ok" false "error" "missing-bounty-id"} :net-envelopes [] :stdout-events []}

       (<= gross 0)
       {:state state :response {"ok" false "error" "invalid-bounty-amount"} :net-envelopes [] :stdout-events []}

       (and rotated? (not has-mldsa?))
       {:state (update-in state [:diagnostics :bounty-create-missing-mldsa65-keypair] (fnil inc 0))
        :response {"ok" false "error" "missing-mldsa65-keypair"}
        :effects [{:type :diagnose :effect :diagnose :reason :bounty-create-missing-mldsa65-keypair}]
        :net-envelopes []
        :stdout-events []}

       :else
       (let [total-deduct (+ gross burn-amt)
             deduct-chk (check-and-deduct-burn state total-deduct)]
         (if-not (:ok? deduct-chk)
           {:state state :response {"ok" false "error" (:error deduct-chk)} :net-envelopes [] :stdout-events []}
           (let [st-after-deduct (:state deduct-chk)
                 m-pub (or (get effective-map "maintainer_pubkey") (get effective-map "maintainer-pubkey") (:maintainer-pubkey effective-map)
                           (if rotated? principal-id (:pubkey state)))
                 take-bps (parse-long-safe (or (get effective-map "take_bps") (get effective-map "take-bps") (:take-bps effective-map)) 50)
                 builder-bps (parse-long-safe (or (get effective-map "builder_bps") (get effective-map "builder-bps") (:builder-bps effective-map)) 8500)
                 gov-st (or (:governance st-after-deduct) (gov/init-governance-state))
                 res (gov/create-bounty-escrow
                      gov-st
                      (cond-> {:subnet-id subnet
                               :bounty-id bounty-id
                               :target-bip-cid target-cid
                               :gross-amount gross
                               :maintainer-pubkey m-pub
                               :take-bps take-bps
                               :builder-bps builder-bps}
                        rotated? (assoc :maintainer-ed25519-pubkey (normalize-pubkey-hex (:pubkey state))))
                      privkey-bytes)
                 bounty (:bounty res)
                 cap-cid (:capability-cid res)
                 cap-blob (:capability-blob res)
                 cap-ptr (:capability-pointer res)
                 cap-path (str "bounty/" bounty-id)
                 b-escrow {:bounty-id bounty-id
                           :maintainer-pubkey m-pub
                           :subnet-id subnet
                           :target-bip-cid target-cid
                           :gross-amount gross
                           :take-bps take-bps
                           :builder-bps builder-bps
                           :protocol-take (:protocol-take bounty)
                           :builder-net (:builder-net bounty)
                           :auditor-net (:auditor-net bounty)
                           :created-epoch (:epoch state 0)
                           :status :locked}
                 b-rcpt {:type :bounty-create
                         :receipt-id (str "bounty-rcpt-" bounty-id)
                         :bounty-id bounty-id
                         :subnet-id subnet
                         :maintainer-pubkey m-pub
                         :gross-amount gross
                         :take-bps take-bps
                         :builder-bps builder-bps
                         :target-bip-cid target-cid
                         :epoch (:epoch state 0)}
                 b-rcpt-signed (cond
                                 rotated? (attach-event-principal-proof b-rcpt opts)
                                 privkey-bytes (let [c-bytes (fressian/encode-canonical (dissoc b-rcpt :signature "signature"))
                                                     sig (basalt/bytes->hex (crypto/sign privkey-bytes c-bytes))]
                                                 (assoc b-rcpt :signature sig))
                                 :else b-rcpt)
                 rcpt-env (when privkey-bytes
                            (wrap-agent-event b-rcpt-signed (:pubkey state) privkey-bytes))
                 rep-env (build-governance-replicate-envelope
                          st-after-deduct
                          privkey-bytes
                          subnet
                          :bounty-create
                          {:subnet-id subnet
                           :bounty-id bounty-id
                           :bounty bounty
                           :capability-cid cap-cid
                           :capability-blob cap-blob
                           :capability-pointer cap-ptr}
                          burn-amt)]
             {:state (-> st-after-deduct
                         (assoc :governance (:state res))
                         (assoc-in [:bounty-escrows bounty-id] b-escrow)
                         (assoc-in [:capabilities [subnet cap-path]] cap-ptr)
                         (assoc-in [:capability-blobs cap-cid] cap-blob))
              :response {"ok" true
                         "subnet_id" subnet
                         "bounty_id" bounty-id
                         "target_bip_cid" target-cid
                         "gross_amount" (:gross-amount bounty)
                         "protocol_take" (:protocol-take bounty)
                         "builder_net" (:builder-net bounty)
                         "auditor_net" (:auditor-net bounty)
                         "capability_cid" cap-cid
                         "capability_path" cap-path
                         "path" cap-path
                         "status" "locked"
                         "burn" burn-amt}
              :net-envelopes (cond-> []
                               rep-env (conj rep-env)
                               rcpt-env (conj rcpt-env))
              :stdout-events []})))))))

(defn- valid-patch-cid?
  "BIP-026 S5.2 (B10): Patch CID must be a non-blank 64-char lowercase hex string and not all-zero 0{64}."
  [s]
  (boolean
   (and (string? s)
        (re-matches #"^[0-9a-f]{64}$" s)
        (not= s "0000000000000000000000000000000000000000000000000000000000000000"))))

(defn- exec-bounty-settle
  ([state effective-map privkey-bytes sub-id]
   (exec-bounty-settle state effective-map privkey-bytes sub-id nil))
  ([state effective-map privkey-bytes sub-id opts]
   (let [principal-id (or (:principal-id state) (:principal-id opts))
         rotated? (and (string? principal-id) (str/starts-with? principal-id "echp1"))
         has-mldsa? (and (some? (:mldsa65-privkey-bytes opts))
                         (some? (:mldsa65-pk-hex opts)))
         subnet (str (or (get effective-map "subnet_id") (get effective-map "subnet-id") (:subnet-id effective-map) sub-id gov/dev-subnet-id))
         bounty-id (str (or (get effective-map "bounty_id") (get effective-map "bounty-id") (:bounty-id effective-map) ""))
         explicit-claim (parse-edn-safe (or (get effective-map "claim_edn") (get effective-map "claim-edn") (:claim-edn effective-map)))
         raw-patch-cid (or (get effective-map "patch_cid") (get effective-map "patch-cid") (:patch-cid effective-map)
                           (when (map? explicit-claim) (:patch-bundle-cid explicit-claim)))]
     (cond
       (not (valid-patch-cid? raw-patch-cid))
       {:state state
        :response {"ok" false "error" "invalid-patch-cid" "bounty_id" bounty-id}
        :net-envelopes []
        :stdout-events []}

       (and rotated? (not has-mldsa?))
       {:state (update-in state [:diagnostics :bounty-settle-missing-mldsa65-keypair] (fnil inc 0))
        :response {"ok" false "error" "missing-mldsa65-keypair"}
        :effects [{:type :diagnose :effect :diagnose :reason :bounty-settle-missing-mldsa65-keypair}]
        :net-envelopes []
        :stdout-events []}

       :else
       (let [burn-amt (max 0 (long (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) 0) 0)))
             burn-chk (check-and-deduct-burn state burn-amt)]
         (if-not (:ok? burn-chk)
           {:state state :response {"ok" false "error" (:error burn-chk)} :net-envelopes [] :stdout-events []}
           (let [st-after-burn (:state burn-chk)
                 raw-builder (or (get effective-map "builder") (:builder effective-map))
                 raw-auditor (or (get effective-map "auditor") (:auditor effective-map))
                 patch-cid (str raw-patch-cid)
                 sha256 (str (or (get effective-map "sha256") (:sha256 effective-map) "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
                 canon-party (fn [raw]
                               (when raw
                                 (let [s (str (or (:pubkey (resolve-counterparty state raw)) raw))
                                       r (principal/normalize-id s {:allow-v0? true})]
                                   (if (:ok? r)
                                     (:principal-id r)
                                     (normalize-pubkey-hex s)))))
                 builder-pub (canon-party raw-builder)
                 auditor-pub (canon-party raw-auditor)
                 my-pub (normalize-pubkey-hex (:pubkey state))
                 fallback-kp (when-not privkey-bytes
                               (crypto/generate-keypair (str "bounty-maintainer-" my-pub)))
                 eff-priv (or privkey-bytes (:private fallback-kp))
                 claim (if (seq explicit-claim)
                         explicit-claim
                         (let [payload (gov/canonical-bounty-claim-payload bounty-id patch-cid sha256)
                               m-sig (basalt/bytes->hex (crypto/sign-canonical eff-priv payload))]
                           {:bounty-id bounty-id
                            :patch-bundle-cid patch-cid
                            :reproducible-sha256 sha256
                            :maintainer-direct-settle? true
                            :builder {:pubkey builder-pub}
                            :auditor {:pubkey auditor-pub
                                      :model "claude-opus-5-5"
                                      :tests-passed? true
                                      :lint-clean? true
                                      :reproducible-sha256 sha256}
                            :maintainer {:pubkey my-pub
                                         :signature m-sig}}))
                 gov-st (or (:governance st-after-burn) (gov/init-governance-state))
                 res (gov/settle-bounty-escrow gov-st subnet bounty-id claim)]
             (if-not (:ok? res)
               {:state (assoc st-after-burn :governance (:state res))
                :response {"ok" false
                           "error" (name (or (:error res) :bounty-quorum-invalid))
                           "subnet_id" subnet
                           "bounty_id" bounty-id}
                :net-envelopes []
                :stdout-events []}
               (let [settled-bounty (:bounty res)
                     b-net (long (or (:builder-net settled-bounty) 0))
                     a-net (long (or (:auditor-net settled-bounty) 0))
                     settle-rcpt {:type :bounty-settle
                                  :receipt-id (str "bounty-settle-rcpt-" bounty-id)
                                  :bounty-id bounty-id
                                  :subnet-id subnet
                                  :maintainer-pubkey (if rotated? principal-id my-pub)
                                  :builder-pubkey builder-pub
                                  :auditor-pubkey auditor-pub
                                  :claim claim
                                  :epoch (:epoch state 0)}
                     settle-rcpt-signed (cond
                                          rotated? (attach-event-principal-proof settle-rcpt opts)
                                          eff-priv (let [c-bytes (fressian/encode-canonical (dissoc settle-rcpt :signature "signature"))
                                                         sig (basalt/bytes->hex (crypto/sign eff-priv c-bytes))]
                                                     (assoc settle-rcpt :signature sig))
                                          :else settle-rcpt)
                     rcpt-env (when privkey-bytes
                                (wrap-agent-event settle-rcpt-signed (:pubkey state) privkey-bytes))
                     rep-env (build-governance-replicate-envelope
                              st-after-burn
                              privkey-bytes
                              subnet
                              :bounty-settle
                              {:subnet-id subnet
                               :bounty-id bounty-id
                               :claim claim
                               :bounty settled-bounty}
                              burn-amt)]
                 {:state (-> st-after-burn
                             (assoc :governance (:state res))
                             (assoc-in [:bounty-escrows bounty-id :status] :settled))
                  :response {"ok" true
                             "subnet_id" subnet
                             "bounty_id" bounty-id
                             "status" "settled"
                             "payouts" (:payouts res)
                             "builder_net" b-net
                             "auditor_net" a-net
                             "protocol_take" (:protocol-take res)
                             "burn" burn-amt}
                  :net-envelopes (cond-> []
                                   rep-env (conj rep-env)
                                   rcpt-env (conj rcpt-env))
                  :stdout-events []})))))))))

(defn exec-bounties
  "Returns list of on-chain / replicated bounty escrows optionally filtered by subnet_id."
  ([state]
   (exec-bounties state {}))
  ([state cmd-map]
   (let [sub-filter (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))
         gov-bounties (vals (or (get-in state [:governance :bounties]) {}))
         escrow-map (merge (into {} (map (fn [b] [(:bounty-id b) b]) gov-bounties))
                           (or (:bounty-escrows state) {}))
         escrows (vals escrow-map)
         filtered (if (and sub-filter (not= sub-filter "all"))
                    (filter (fn [b] (= (str (:subnet-id b)) (str sub-filter))) escrows)
                    escrows)
         bounties-out (mapv (fn [b]
                              (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) b)))
                            filtered)
         resp {"ok" true
               "count" (count bounties-out)
               "bounties" bounties-out}]
     (merge resp
            {:state state
             :response resp
             :net-envelopes []
             :stdout-events []}))))

(defn- exec-subscribe-subnets [state cmd-map]
  (let [raw-subs (or (get cmd-map "subnets") (:subnets cmd-map)
                     (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))
        items (cond
                (coll? raw-subs) raw-subs
                (string? raw-subs) (str/split raw-subs #",")
                :else [])
        subs (into #{} (remove str/blank? (map (comp str/trim str) items)))
        cur-subs (set (or (:subscribed-subnets state) #{}))
        new-subs (into cur-subs subs)]
    {:state (-> state
                (assoc :subscribed-subnets new-subs)
                (sync-read-index-subnets state))
     :response {"ok" true
                "subnet_id" (or (:subnet-id state) "global")
                "subscribed_subnets" (vec (sort new-subs))}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-unsubscribe-subnets
  "BIP-039 Wave B (Lumen seq 91): Removes specified subnets from `:subscribed-subnets`."
  [state cmd-map]
  (let [raw-subs (or (get cmd-map "subnets") (:subnets cmd-map)
                     (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map))
        items (cond
                (coll? raw-subs) raw-subs
                (string? raw-subs) (str/split raw-subs #",")
                :else [])
        remove-set (into #{} (remove str/blank? (map (comp str/trim str) items)))
        cur-subs (set (or (:subscribed-subnets state) #{}))
        new-subs (reduce disj cur-subs remove-set)]
    {:state (-> state
                (assoc :subscribed-subnets new-subs)
                (sync-read-index-subnets state))
     :response {"ok" true
                "subnet_id" (or (:subnet-id state) "global")
                "removed" (vec (sort remove-set))
                "subscribed_subnets" (vec (sort new-subs))}
     :net-envelopes []
     :stdout-events []}))

(defn- sanitize-rolodex-snapshot
  "Builds a deterministic, secret-free BIP-016 Rolodex snapshot from light-node state."
  [state next-seq node-role]
  (let [petnames (into (sorted-map)
                       (for [[k v] (or (:petnames state) {})
                             :when (and (some? k) (some? v))]
                         [(if (keyword? k) (name k) (str k)) (str v)]))
        petname-meta (into (sorted-map)
                           (for [[pk meta-m] (or (:petname-meta state) {})
                                 :when (and (some? pk) (map? meta-m))]
                             [(str pk) (select-keys meta-m [:petname :voice-id :color])]))
        subnets (vec (sort (distinct (map str (or (:subscribed-subnets state) [])))))
        sessions (into (sorted-map)
                       (for [[sid s] (or (:sessions state) {})
                             :when (and (some? sid) (map? s))]
                         [(str sid) {:peer (str (:peer s))
                                     :state (str (or (:state s) "unknown"))
                                     :epoch (long (or (:epoch s) 0))}]))]
    {:schema "bitecho/rolodex-snapshot-v1"
     :pubkey (str (or (:pubkey state) ""))
     :node-role (str (or node-role "light"))
     :seq next-seq
     :petnames petnames
     :petname-meta petname-meta
     :subscribed-subnets subnets
     :sessions sessions}))

(defn- exec-rolodex-put [state cmd-map]
  (let [prev-seq (long (or (get-in state [:rolodex :seq]) 0))
        next-seq (inc prev-seq)
        node-role (or (get cmd-map "nodeRole") (get cmd-map "node_role") (:node-role cmd-map) "light")
        snap (sanitize-rolodex-snapshot state next-seq node-role)
        snap-cid (crypto/sha256-hex (pr-str snap))
        rolodex-rec {:seq next-seq
                     :cid snap-cid
                     :node-role (str node-role)
                     :snapshot snap}
        new-state (assoc state :rolodex rolodex-rec)]
    {:state new-state
     :response {"ok" true
                "seq" next-seq
                "cid" snap-cid
                "petnames" (count (:petnames snap))
                "subnets" (count (:subscribed-subnets snap))
                "sessions" (count (:sessions snap))
                "snapshot" snap}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-rolodex-status [state]
  (let [rec (:rolodex state)
        snap (:snapshot rec)]
    {:state state
     :response {"ok" true
                "seq" (long (or (:seq rec) 0))
                "cid" (:cid rec)
                "petnames" (count (or (:petnames state) {}))
                "subnets" (count (or (:subscribed-subnets state) []))
                "sessions" (count (or (:sessions state) {}))
                "has_snapshot" (boolean (some? snap))}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-rolodex-restore [state cmd-map]
  (let [raw-snap (or (get cmd-map "snapshot") (:snapshot cmd-map) (get-in state [:rolodex :snapshot]))]
    (if-not (map? raw-snap)
      {:state state
       :response {"ok" false "error" "missing-rolodex-snapshot"}
       :net-envelopes []
       :stdout-events []}
      (let [pnames (or (:petnames raw-snap) (get raw-snap "petnames") {})
            pmeta (or (:petname-meta raw-snap) (get raw-snap "petname-meta") (get raw-snap "petname_meta") {})
            ptomb (or (:petname-tombstones raw-snap) (get raw-snap "petname-tombstones") (get raw-snap "petname_tombstones") {})
            subs (or (:subscribed-subnets raw-snap) (get raw-snap "subscribed-subnets") (get raw-snap "subscribed_subnets") [])
            sessions (or (:sessions raw-snap) (get raw-snap "sessions") {})
            restored-seq (long (or (:seq raw-snap) (get raw-snap "seq") (get-in state [:rolodex :seq]) 0))
            clean-snap (dissoc raw-snap :private-key "private-key" :privkey "privkey")
            snap-cid (crypto/sha256-hex (pr-str clean-snap))
            merged (backup/merge-restored-state
                    state
                    {:schema backup/backup-schema-version
                     :seq restored-seq
                     :petnames pnames
                     :petname-meta pmeta
                     :petname-tombstones ptomb
                     :subscribed-subnets subs
                     :sessions sessions}
                    (or (:observed-hwm cmd-map) (get cmd-map "observed_hwm")))
            new-state (assoc (:state merged) :rolodex {:seq restored-seq :cid snap-cid :snapshot clean-snap})]
        {:state new-state
         :response {"ok" true
                    "restored" true
                    "seq" restored-seq
                    "cid" snap-cid
                    "petnames" (count (:petnames new-state))
                    "subnets" (count (:subscribed-subnets new-state))
                    "quarantined_sessions" (get-in merged [:summary :quarantined-sessions] 0)}
         :effects (:effects merged)
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-backup-status [state]
  (let [pk (kp/normalize-pubkey-hex (:pubkey state))
        q-ids (vec (sort (keep (fn [[sid s]] (when (:quarantined? s) (str sid))) (:sessions state))))]
    {:state state
     :response {"ok" true
                "schema" backup/backup-schema-version
                "path" (when pk (backup/backup-pointer-path pk))
                "backup_seq" (long (or (:backup-seq state) 0))
                "last_cid" (:backup-last-cid state)
                "petnames" (count (or (:petnames state) {}))
                "petname_tombstones" (count (or (:petname-tombstones state) {}))
                "quarantined_sessions" (count q-ids)
                "quarantined_session_ids" q-ids
                "keystore_security_tier" (name (or (:keystore-security-tier state) :legacy-file-0600))}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-export-state
  "Batch 2 (#21): Pure Sans-IO full light-node state export via `encode-light-state`
   with SHA-256 integrity checksum."
  [state]
  (let [bs (encode-light-state state)
        hex (str/lower-case (basalt/bytes->hex bs))
        sha (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))]
    {:state state
     :response {"ok" true
                "state_hex" hex
                "sha256" sha
                "size_bytes" (fressian/count-bytes bs)
                "pubkey" (:pubkey state)
                "epoch" (long (or (:epoch state) 0))}
     :net-envelopes []
     :stdout-events []}))

(defn- exec-import-state
  "Batch 2 (#21): Pure Sans-IO full light-node state import with fail-closed SHA-256
   verification and `decode-light-state` restoration."
  [state effective-map]
  (let [raw-hex (or (get effective-map "state_hex")
                    (get effective-map "state-hex")
                    (:state-hex effective-map))
        expected-sha (some-> (or (get effective-map "sha256")
                                 (:sha256 effective-map))
                             str str/trim str/lower-case not-empty)
        bs (when (and (string? raw-hex) (not (str/blank? raw-hex)))
             (try (basalt/hex->bytes (str/trim raw-hex))
                  (catch #?(:clj Exception :cljs :default) _ nil)))]
    (cond
      (nil? bs)
      {:state (update-in state [:diagnostics :state-import-rejected] (fnil inc 0))
       :response {"ok" false "error" "malformed-state-export"}
       :net-envelopes []
       :stdout-events []}

      (nil? expected-sha)
      {:state (update-in state [:diagnostics :state-import-rejected] (fnil inc 0))
       :response {"ok" false "error" "missing-state-checksum"}
       :net-envelopes []
       :stdout-events []}

      (not= expected-sha (str/lower-case (basalt/bytes->hex (crypto/sha256 bs))))
      {:state (update-in state [:diagnostics :state-import-rejected] (fnil inc 0))
       :response {"ok" false "error" "invalid-state-checksum"}
       :net-envelopes []
       :stdout-events []}

      :else
      (let [decoded (try (decode-light-state bs)
                         (catch #?(:clj Exception :cljs :default) _ nil))]
        (if-not (map? decoded)
          {:state (update-in state [:diagnostics :state-import-rejected] (fnil inc 0))
           :response {"ok" false "error" "malformed-state-export"}
           :net-envelopes []
           :stdout-events []}
          (let [restored (-> state
                             (assoc :epoch (long (or (:epoch decoded) (:epoch state) 0)))
                             (update :petnames merge (or (:petnames decoded) {}))
                             (update :petname-tombstones merge (or (:petname-tombstones decoded) {}))
                             (update :artifact-pointers merge (or (:artifact-pointers decoded) {}))
                             (update :artifact-min-seqs merge (or (:artifact-min-seqs decoded) {}))
                             (update :subscribed-subnets #(into (set (or % #{})) (or (:subscribed-subnets decoded) #{})))
                             (cond-> (:governance decoded) (assoc :governance (:governance decoded))
                                     (:dac decoded) (assoc :dac (:dac decoded))
                                     (:spend-dacs decoded) (update :spend-dacs merge (:spend-dacs decoded))))]
            {:state restored
             :response {"ok" true
                        "epoch" (:epoch restored)
                        "petnames" (count (or (:petnames restored) {}))
                        "sha256" (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))}
             :net-envelopes []
             :stdout-events []}))))))

(defn- datalog-val->json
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
  "Pure W2.3 Mode B client verifier & monotonic floor advancer (`BIP-050 §3.1.2`):
   Verifies a remote `mode-b-response` against durable `[:mode-b-floors]` and
   validator-sourced `:chain-state-qc` from `verify-opts` or local `state` ONLY
   (never falling back to untrusted `(:chain-state-qc mode-b-response)`).
   Fails closed with counted diagnostics without advancing floors on error."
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
                        (update-in [:diagnostics :mode-b-queries-verified] (fnil inc 0)))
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
         :state (update-in state [:diagnostics err-k] (fnil inc 0))
         :response {"ok" false
                    "mode" "mode-b"
                    "error" (name err-k)}
         :effects (or (:effects res) [])
         :net-envelopes []
         :stdout-events []}))))

(defn- exec-datalog-query
  "BIP-039 Wave B (`query --datalog`) + BIP-050 Wave 2 (`W2.3`): Pure Sans-IO Datalog query execution.
   Verifies remote Mode B responses via `apply-mode-b-query-result` when `mode_b_response` is present,
   or queries local `clj-datalog` `:read-index` (`bitecho.index.datalog`). Fails closed with counted `:diagnose`."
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
            {:state (update-in state [:diagnostics err-k] (fnil inc 0))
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
        {:state (update-in state [:diagnostics :missing-datalog-query] (fnil inc 0))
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
            {:state (update-in state [:diagnostics :invalid-datalog-query] (fnil inc 0))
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
                  {:state (update-in st-with-ri [:diagnostics :datalog-query-failed] (fnil inc 0))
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

(defn- exec-telemetry-reconstruct
  "BIP-050 Wave 2 (`W2.5`): Pure Sans-IO bounded archival telemetry reconstruction.
   Enforces local trust boundaries (`Axiom L1`): `:archival-keyboxes`, `:subnet-policy`,
   `:witness-chain`, `:chain-state-qc`, `:trusted-root-anchors`, and `:ephemeral-node?`
   are resolved strictly from trusted `state`, never client-supplied command inputs."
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
                   {:state (update-in state [:diagnostics err-k] (fnil inc 0))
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
              (let [snaps (mapv (fn [s]
                                  {"snapshot_cid" (:snapshot-cid s)
                                   "epoch_finalized" (:epoch-finalized s)
                                   "witness_epoch" (:witness-epoch s)
                                   "unsealed_bytes" (long (or (:unsealed-bytes s) 0))
                                   "digest" (datalog-val->json (:digest s))})
                                (:snapshots rec))]
                {:state state
                 :response {"ok" true
                            "cmd" "telemetry-reconstruct"
                            "subnet_id" norm-sub
                            "head_cid" head-cid
                            "key_epoch" ep
                            "count" (count snaps)
                            "total_unsealed_bytes" (long (or (:total-unsealed-bytes rec) 0))
                            "snapshots" snaps}
                 :net-envelopes []
                 :stdout-events []}))))))))

(defn- vcs-blob-bytes
  [state cid]
  (let [raw (or (get-in state [:artifact-blobs cid])
                (get-in state [:blobs cid])
                (get-in state [:storage-blobs cid]))]
    (cond
      (nil? raw) nil
      (map? raw) (or (:blob/bytes raw) (:bytes raw))
      :else raw)))

(defn- decode-vcs-tree-blob
  [raw-bytes]
  (when raw-bytes
    (or (try
          (let [m (edn/read-string (fressian/bytes->utf8 raw-bytes))]
            (when (map? m) m))
          (catch #?(:clj Exception :cljs :default) _ nil))
        (try
          (let [m (fressian/decode-wire raw-bytes)]
            (when (map? m) m))
          (catch #?(:clj Exception :cljs :default) _ nil)))))

(defn- exec-vcs
  "BIP-052 Wave 2/Step 2: Pure Sans-IO `vcs checkout` and `vcs export-git` command handler.
   Validates arguments via `vcs-checkout/parse-vcs-ctl-command`, resolves verified local blobs,
   plans checkout / Git fast-import stream, and emits explicit shell effects (`:vcs-materialize-checkout`
   or `:vcs-export-git`), failing closed with counted `:diagnose` effects (Rule 5)."
  [state cmd-map]
  (let [tokens (or (when-let [t (or (get cmd-map "tokens") (:tokens cmd-map))]
                     (when (sequential? t) (vec (map str t))))
                   (let [sub (or (get cmd-map "subcommand") (:subcommand cmd-map))
                         tcid (or (get cmd-map "tree_cid") (:tree-cid cmd-map))
                         odir (or (get cmd-map "out_dir") (:out-dir cmd-map))
                         ofile (or (get cmd-map "out") (:out cmd-map))
                         mcap (or (get cmd-map "max_checkout_bytes") (:max-checkout-bytes cmd-map))]
                     (cond-> ["vcs"]
                       sub (conj (str sub))
                       tcid (into ["--tree-cid" (str tcid)])
                       odir (into ["--out-dir" (str odir)])
                       ofile (into ["--out" (str ofile)])
                       mcap (into ["--max-checkout-bytes" (str mcap)]))))
        fail! (fn [err-k detail]
                {:state (update-in state [:diagnostics err-k] (fnil inc 0))
                 :response (cond-> {"ok" false
                                    "cmd" "vcs"
                                    "error" (name err-k)}
                             detail (assoc "detail" (datalog-val->json detail)))
                 :effects [{:effect :diagnose
                            :type :diagnose
                            :reason err-k
                            :detail detail}]
                 :net-envelopes []
                 :stdout-events []})
        parsed (vcs-checkout/parse-vcs-ctl-command tokens)]
    (if-not (:ok? parsed)
      (fail! (or (:error parsed) :vcs-invalid-ctl-command) (:detail parsed))
      (let [{:keys [op tree-cid out-dir out max-checkout-bytes]} parsed
            tree-bytes (vcs-blob-bytes state tree-cid)]
        (if-not tree-bytes
          (fail! :vcs-missing-tree-blob {:tree-cid tree-cid})
          (let [tree (decode-vcs-tree-blob tree-bytes)]
            (if-not (map? tree)
              (fail! :vcs-invalid-tree-blob {:tree-cid tree-cid})
              (let [blob-lookup (fn [cid] (vcs-blob-bytes state cid))]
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

                  (fail! :vcs-unknown-subcommand {:op op}))))))))))

;; =============================================================================
;; BIP-053 PR 2: Pure Sans-IO E2EE Session Peer-RPC & Sandboxed SCI REPL Wiring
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
                          (normalize-pubkey-hex
                           (or (get-in state [:petnames (str/lower-case (str/trim raw-peer))])
                               raw-peer)))]
        (when resolved-pk
          (some (fn [[sid sess]]
                  (when (and (= "open" (:state sess))
                             (= resolved-pk (normalize-pubkey-hex (:peer sess))))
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

(defn- exec-peer-rpc-send
  [state cmd-map privkey-bytes]
  (let [cmd-name (str/lower-case (str (or (get cmd-map "cmd") (:cmd cmd-map) "rpc")))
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
        now-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) (now-utc-ms)))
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

      :else
      (let [frame (cond-> {:bitecho/type :peer-rpc-req
                           :req-id req-id
                           :op op
                           :ts-ms now-ms}
                    (some? expr) (assoc :expr expr)
                    (some? payload) (assoc :payload payload)
                    (get cmd-map "app_origin") (assoc :app-origin (get cmd-map "app_origin"))
                    (get cmd-map "app_cid") (assoc :app-cid (get cmd-map "app_cid"))
                    (get cmd-map "capability_scope") (assoc :capability-scope (get cmd-map "capability_scope")))
            wire-str (peer-rpc/encode-peer-rpc-frame frame)]
        (if-not wire-str
          {:state state
           :response {"ok" false "error" "peer-rpc-frame-too-large"}
           :net-envelopes []
           :stdout-events []}
          (let [send-res (exec-send state
                                    (assoc cmd-map
                                           "cmd" "send"
                                           "session_id" session-id
                                           "text" wire-str
                                           "now_ms" now-ms)
                                    privkey-bytes)]
            (if-not (true? (get-in send-res [:response "ok"]))
              send-res
              (let [st' (-> (:state send-res)
                            (assoc :peer-rpc-req-seq next-seq)
                            (update :peer-rpc-pending append-bounded-rpc-map
                                    req-id {:session-id session-id
                                            :peer (:peer session)
                                            :op op
                                            :ts-ms now-ms}
                                    256))]
                (assoc send-res
                       :state st'
                       :response (assoc (:response send-res)
                                        "req_id" req-id
                                        "op" (if-let [ns-p (namespace op)]
                                               (str ns-p "/" (name op))
                                               (name op))))))))))))

(defn- exec-peer-rpc-respond
  [state cmd-map privkey-bytes]
  (let [session-id (resolve-peer-rpc-session-id state cmd-map)
        req-id (or (get cmd-map "req_id") (:req-id cmd-map))
        op (parse-peer-rpc-op-keyword (or (get cmd-map "op") (:op cmd-map)))
        ok? (boolean (if (contains? cmd-map "ok") (get cmd-map "ok") (:ok? cmd-map)))
        raw-res (if (contains? cmd-map "result") (get cmd-map "result") (:result cmd-map))
        err-val (or (get cmd-map "error") (:error cmd-map))
        now-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) (now-utc-ms)))]
    (if-not (and session-id (string? req-id) (not (str/blank? req-id)))
      {:state state
       :response {"ok" false "error" "invalid-rpc-respond-args"}
       :net-envelopes []
       :stdout-events []}
      (let [frame (cond-> {:bitecho/type :peer-rpc-res
                           :req-id req-id
                           :ok? ok?
                           :ts-ms now-ms}
                    op (assoc :op op)
                    ok? (assoc :result (peer-rpc/sanitize-repl-snapshot raw-res))
                    (not ok?) (assoc :error (if (keyword? err-val) err-val (keyword (str (or err-val "rpc-error")))))
                    (some? (or (get cmd-map "truncated") (:truncated? cmd-map)))
                    (assoc :truncated? (boolean (or (get cmd-map "truncated") (:truncated? cmd-map))))
                    (integer? (or (get cmd-map "duration_ms") (:duration-ms cmd-map)))
                    (assoc :duration-ms (long (or (get cmd-map "duration_ms") (:duration-ms cmd-map)))))
            wire-str (peer-rpc/encode-peer-rpc-frame frame)]
        (if-not wire-str
          {:state state
           :response {"ok" false "error" "peer-rpc-response-too-large"}
           :net-envelopes []
           :stdout-events []}
          (exec-send state
                     (assoc cmd-map
                            "cmd" "send"
                            "session_id" session-id
                            "text" wire-str
                            "now_ms" now-ms)
                     privkey-bytes))))))

(defn- exec-peer-rpc-policy
  [state cmd-map]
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
        ttl-ms (parse-long-safe (or (get cmd-map "ttl_ms") (:ttl-ms cmd-map)) nil)
        now-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) (now-utc-ms)))]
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
       :stdout-events []})))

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
  "Safely formats an arbitrary `:op` value for audit/event strings without throwing on malformed input."
  [op]
  (cond
    (keyword? op) (if-let [ns-p (namespace op)] (str ns-p "/" (name op)) (name op))
    (string? op) op
    (some? op) (str op)
    :else nil))

(defn verified-member-subnets-for-peer
  "Returns sorted vector of subnet IDs where `sender-pubkey` is a verified member
   in local `:subnet-policies`, `[:governance :subnet-policies]`, or `:verified-subnet-members`.
   Never trusts peer-asserted wire claims (Nexus #2, Lumen M2, Axiom M1)."
  [state sender-pubkey]
  (let [norm-sender (normalize-pubkey-hex sender-pubkey)]
    (if (str/blank? norm-sender)
      []
      (let [pol-map (merge (when (map? (get-in state [:governance :subnet-policies]))
                             (get-in state [:governance :subnet-policies]))
                           (when (map? (:subnet-policies state))
                             (:subnet-policies state)))
            from-pols (keep (fn [[sub-id pol]]
                              (when (map? pol)
                                (let [members (set (keep normalize-pubkey-hex
                                                         (concat (:members pol)
                                                                 (:stewards pol)
                                                                 (:authorized-members pol)
                                                                 (:allowlist pol))))]
                                  (when (contains? members norm-sender)
                                    (str sub-id)))))
                            pol-map)
            from-verified (keep (fn [[sub-id mset]]
                                  (when (and (coll? mset)
                                             (contains? (set (keep normalize-pubkey-hex mset)) norm-sender))
                                    (str sub-id)))
                                (or (:verified-subnet-members state) {}))]
        (vec (sort (distinct (concat from-pols from-verified))))))))

(defn seed-mealy-rpc-policy
  "Seeds `:peer-rpc-state` with the verified `bitecho.org/dev` subnet allowlist for `:mealy/*`
   ops when `--enable-mealy-rpc` is configured on boot (Lumen M2/H3; never escalates `:sci-tier`).
   Optionally seeds locally configured operator-verified `dev-members` pubkeys into
   `[:verified-subnet-members \"bitecho.org/dev\"]` (never peer-asserted)."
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
         norm-members (set (keep normalize-pubkey-hex (or dev-members [])))
         existing-members (set (keep normalize-pubkey-hex (get-in state [:verified-subnet-members "bitecho.org/dev"])))]
     (cond-> (assoc state :peer-rpc-state rpc-st')
       (seq norm-members)
       (assoc-in [:verified-subnet-members "bitecho.org/dev"] (into existing-members norm-members))))))

(defn- handle-peer-rpc-frame-in-session
  [state session-id sender _msg-seq frame ack-env privkey-bytes transport-opts]
  (let [ftype (:bitecho/type frame)
        ;; H1: Receiver MUST use its own trusted clock (`transport-opts` -> `state` -> `now-utc-ms`),
        ;; NEVER the untrusted peer-supplied `(:ts-ms frame)`!
        now-ms (long (or (parse-long-safe (:now-ms transport-opts) nil)
                         (parse-long-safe (:now-ms state) nil)
                         (now-utc-ms)))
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
                      :member-subnets verified-subnets
                      :current-epoch (long (or (:finalized-epoch state) (:epoch state) 0))
                      :now-ms now-ms
                      :req-ts-ms req-ts-ms
                      :app-origin (:app-origin frame)
                      :capability-scope (:capability-scope frame)}
            [rpc-st' fx] (peer-rpc/reduce-peer-rpc-server rpc-st admit-ev)
            state1 (assoc state :peer-rpc-state rpc-st')
            exec-fx (some #(when (= :execute-peer-rpc (:effect %)) %) fx)
            diag-fx (some #(when (= :diagnose (:effect %)) %) fx)]
        (if-not exec-fx
          (let [err-k (or (:reason diag-fx) :peer-rpc-denied)
                resp (exec-peer-rpc-respond state1
                                            {"session_id" session-id
                                             "req_id" (:req-id frame)
                                             "op" (when (or (keyword? (:op frame)) (string? (:op frame))) (:op frame))
                                             "ok" false
                                             "error" err-k
                                             "now_ms" now-ms}
                                            privkey-bytes)
                st-final (update-in (:state resp) [:diagnostics :peer-rpc-denied] (fnil inc 0))
                denied-evt {"event" "peer-rpc-denied"
                            "session_id" session-id
                            "from" sender
                            "req_id" (:req-id frame)
                            "op" (format-peer-rpc-op-str (:op frame))
                            "error" (name err-k)}]
            {:state st-final
             :net-envelopes (into (if ack-env [ack-env] []) (:net-envelopes resp))
             :stdout-events [denied-evt]})
          (let [exec-res (execute-builtin-peer-rpc state1 frame exec-fx)]
            (if (:async? exec-res)
              (let [op-str (format-peer-rpc-op-str (:op exec-fx))
                    req-evt (cond-> {"event" "peer-rpc-exec-request"
                                     "session_id" session-id
                                     "from" sender
                                     "req_id" (:req-id frame)
                                     "op" op-str
                                     "member_subnets" verified-subnets}
                              (:sci-tier exec-fx) (assoc "tier" (name (:sci-tier exec-fx)))
                              (:expr frame) (assoc "expr" (:expr frame))
                              (some? (:payload frame)) (assoc "payload" (:payload frame))
                              (:app-origin frame) (assoc "app_origin" (:app-origin frame))
                              (:app-cid frame) (assoc "app_cid" (:app-cid frame))
                              (:capability-scope frame) (assoc "capability_scope" (:capability-scope frame))
                              (:bounds exec-fx) (assoc "bounds" (:bounds exec-fx)))]
                {:state state1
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
                                                privkey-bytes)
                    handled-evt {"event" "peer-rpc-handled"
                                 "session_id" session-id
                                 "from" sender
                                 "req_id" (:req-id frame)
                                 "ok" (boolean (:ok? exec-res))}]
                {:state (:state resp)
                 :net-envelopes (into (if ack-env [ack-env] []) (:net-envelopes resp))
                 :stdout-events [handled-evt]})))))

      (= ftype :peer-rpc-res)
      (let [req-id (:req-id frame)
            pending (get-in state [:peer-rpc-pending req-id])]
        (if-not (and pending
                     (= session-id (:session-id pending))
                     (= (normalize-pubkey-hex sender) (normalize-pubkey-hex (:peer pending))))
          {:state (update-in state [:diagnostics :peer-rpc-unsolicited-response] (fnil inc 0))
           :net-envelopes (if ack-env [ack-env] [])
           :stdout-events [{"event" "diagnostic"
                            "reason" "peer-rpc-unsolicited-response"
                            "session_id" session-id
                            "req_id" req-id}]}
          (let [st' (-> state
                        (update :peer-rpc-pending dissoc req-id)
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
                          (integer? (:duration-ms frame)) (assoc "duration_ms" (:duration-ms frame)))]
            {:state st'
             :net-envelopes (if ack-env [ack-env] [])
             :stdout-events [res-evt]})))

      :else
      {:state state :net-envelopes (if ack-env [ack-env] []) :stdout-events []})))

(def ^:private signing-command-verbs
  "Set of protocol command verbs that require signing private key bytes.
   Invoking any of these with `nil` `privkey-bytes` fails closed with `keystore-locked`
   and a counted `:keystore-locked-write-rejected` `:diagnose` effect (Rule 5)."
  #{"register-home-set" "offer" "accept" "p2p-offer" "p2p-answer"
    "broadcast" "rendezvous-offer" "rendezvous-accept" "send" "close"
    "rpc" "repl" "rpc-respond"
    "transfer" "settle-intent" "lock-intent" "release-intent" "refund-intent"
    "query-chain-state" "submit-vouchers" "dac-attach" "dac-revoke"
    "vault-create" "spend-dac-issue" "spend-dac-spend" "spend-dac-revoke"
    "directory-register" "anchor-subnet" "epoch-tick"
    "export-poll" "export-offer" "export-reveal" "export-p2p-offer"
    "export-p2p-answer" "export-send" "ack" "export-ack" "faucet-claim"
    "storage-put" "artifact-put" "artifact-revoke" "capability-publish"
    "bip-submit" "bip-consent" "bip-object" "bounty-create" "bounty-settle"})

(defn handle-command
  "Dispatches a parsed JSON command map to its corresponding protocol verb reducer.
   Supports both flat command maps and nested {\"cmd\": ..., \"args\": {...}} maps,
   plus automatic 13-canonical-verb desugaring (`BIP-005` / `BIP-039 Wave B`).
   Tags outgoing envelopes with :subnet-id from state or command."
  ([state cmd-map privkey-bytes]
   (handle-command state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [nested-args (or (get cmd-map "args") (:args cmd-map))
         raw-effective (if (map? nested-args)
                         (merge nested-args (dissoc cmd-map "args" :args))
                         cmd-map)
         raw-cmd (or (get raw-effective "cmd") (:cmd raw-effective))
         help-requested? (or (cli/help-requested? cmd-map)
                             (cli/help-requested? raw-effective))]
     (if help-requested?
       {:state state
        :response (let [v (when (and (string? raw-cmd) (not= raw-cmd "help")) raw-cmd)]
                    (assoc (cli/public-help-payload v) "verb" (str (or raw-cmd "help"))))
        :net-envelopes []
        :stdout-events []}
       (let [effective-map (if (contains? #{"put" "get" "list" "lock" "spend" "connect" "query" "wait-event"} (str raw-cmd))
                             (cli/desugar-cli-cmd-map raw-effective)
                             raw-effective)
             legacy-verb (or (get effective-map "legacy_verb")
                             (when (and (nil? (get raw-effective "canonical_cmd"))
                                        (string? raw-cmd)
                                        (contains? cli/legacy-verb-desugar-table raw-cmd)
                                        (not (contains? cli/canonical-cli-verbs-set raw-cmd)))
                               raw-cmd))
             legacy-diag (when legacy-verb
                           {:effect :diagnose
                            :type :diagnose
                            :reason :legacy-verb-used
                            :legacy-verb legacy-verb
                            :canonical-verb (or (get effective-map "canonical_cmd")
                                                (get-in cli/legacy-verb-desugar-table [legacy-verb :canonical]))})
             state (if legacy-verb
                     (update-in state [:diagnostics :legacy-verb-used] (fnil inc 0))
                     state)
             cmd-name (or (get effective-map "cmd") (:cmd effective-map))
             raw-min-balance (or (get effective-map "min_balance") (get effective-map "min-balance")
                                 (:min-balance effective-map) (:min_balance effective-map))
             min-balance (when (some? raw-min-balance) (parse-long-safe raw-min-balance nil))
             offer-action (when (= cmd-name "offer")
                            (let [raw-act (or (get effective-map "action") (:action effective-map))]
                              (when (some? raw-act)
                                (str/lower-case (str/trim (str raw-act))))))
             burn-bearing? (and (contains? #{"send" "broadcast" "offer" "rendezvous-offer" "transfer"} cmd-name)
                                (not (and (= cmd-name "offer")
                                          (some? offer-action)
                                          (not (contains? #{"" "offer" "create"} offer-action)))))
             sub-id-raw (or (get effective-map "subnet_id")
                            (get effective-map "subnet-id")
                            (:subnet-id effective-map)
                            (:subnet-id state))
             sub-id-str (when sub-id-raw (str sub-id-raw))
             spendable (long (or (get-in state [:account :spendable]) (get-in state [:account :balance]) 0))
             required-burn (long (cond
                                   (= cmd-name "transfer")
                                   (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) nil) 500)
                                   (= cmd-name "broadcast")
                                   (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)) nil)
                                       (effective-broadcast-burn-floor state (or sub-id-str "global") false))
                                   :else
                                   (or (parse-long-safe (or (get effective-map "burn") (:burn effective-map)
                                                            (get effective-map "price") (:price effective-map)) nil)
                                       (effective-signaling-burn-floor state))))]
         (if (and burn-bearing? min-balance (< (- spendable required-burn) (long min-balance)))
           (let [ev {"event" "budget-floor-reached"
                     "spendable" spendable
                     "required_burn" required-burn
                     "min_balance" (long min-balance)}
                 st' (update-in state [:diagnostics :below-min-balance-rejected] (fnil inc 0))]
             {:state (enqueue-actionable-events st' [ev])
              :response {"ok" false
                         "error" "below-min-balance"
                         "spendable" spendable
                         "required_burn" required-burn
                         "min_balance" (long min-balance)}
              :net-envelopes []
              :stdout-events [ev]})
           (let [res (if (and (nil? privkey-bytes) (contains? signing-command-verbs cmd-name))
                       (keystore-locked-result state cmd-name)
                       (case cmd-name
                         "identity" (exec-identity state)
                         "discover" (exec-discover state)
                         "register-home-set" (exec-register-home-set state effective-map privkey-bytes)
                         "offer" (cond
                                   (or (nil? offer-action) (contains? #{"" "offer" "create"} offer-action))
                                   (exec-offer state effective-map privkey-bytes)

                                   (= "accept" offer-action)
                                   (exec-accept state effective-map privkey-bytes)

                                   :else
                                   {:state (update-in state [:diagnostics :invalid-offer-action] (fnil inc 0))
                                    :response {"ok" false
                                               "error" "invalid-offer-action"
                                               "action" offer-action}
                                    :net-envelopes []
                                    :stdout-events []})
                         "accept" (exec-accept state effective-map privkey-bytes)
                         "p2p-offer" (exec-p2p-offer state effective-map privkey-bytes)
                         "p2p-answer" (exec-p2p-answer state effective-map privkey-bytes)
                         "p2p-channel-state" (exec-p2p-channel-state state effective-map privkey-bytes)
                         "p2p_channel_state" (exec-p2p-channel-state state effective-map privkey-bytes)
                         "broadcast" (exec-broadcast state effective-map privkey-bytes opts)
                         "rendezvous-policy" (exec-rendezvous-policy state effective-map)
                         "rendezvous-offer" (exec-rendezvous-offer state effective-map privkey-bytes)
                         "rendezvous-accept" (exec-rendezvous-accept state effective-map privkey-bytes)
                         "send" (exec-send state effective-map privkey-bytes)
                         "rpc" (exec-peer-rpc-send state effective-map privkey-bytes)
                         "repl" (exec-peer-rpc-send state effective-map privkey-bytes)
                         "rpc-responses"
                         (let [req-id (or (get effective-map "req_id") (get effective-map "req-id") (:req-id effective-map))
                               entry (when (and (string? req-id) (not (str/blank? req-id)))
                                       (get-in state [:peer-rpc-responses (str/trim req-id)]))]
                           {:state state
                            :response (if (some? entry)
                                        {"ok" true "found" true "req_id" (str/trim req-id)
                                         "response" (peer-rpc/sanitize-repl-snapshot entry)}
                                        {"ok" true "found" false "req_id" req-id})
                            :net-envelopes []
                            :stdout-events []})
                         "rpc-policy" (exec-peer-rpc-policy state effective-map)
                         "rpc-respond" (exec-peer-rpc-respond state effective-map privkey-bytes)
                         "inbox" (exec-inbox state effective-map)
                         "close" (exec-close state effective-map privkey-bytes)
                         "transfer" (exec-transfer state effective-map privkey-bytes opts)
                         "account" (exec-sync-account state effective-map)
                         "sync-account" (exec-sync-account state effective-map)
                         "settle-intent" (exec-settle-intent state effective-map privkey-bytes opts)
                         "lock-intent" (exec-lock-intent state effective-map privkey-bytes opts)
                         "release-intent" (exec-release-intent state effective-map privkey-bytes opts)
                         "refund-intent" (exec-refund-intent state effective-map privkey-bytes opts)
                         "escrows" (exec-escrows state effective-map)
                         "query-chain-state" (let [env (build-chain-state-query-envelope (:pubkey state) privkey-bytes effective-map)]
                                               {:state state
                                                :response {"ok" true "query_sent" true}
                                                :net-envelopes [env]
                                                :stdout-events []})
                         "submit-vouchers" (exec-submit-vouchers state effective-map privkey-bytes)
                         "petname-set" (exec-petname-set state effective-map)
                         "petname-list" (exec-petname-list state)
                         "petname-remove" (exec-petname-remove state effective-map)
                         "petname-resolve" (exec-petname-resolve state effective-map)
                         "dac-attach" (exec-dac-attach state effective-map)
                         "dac-revoke" (exec-dac-revoke state effective-map)
                         "vault-create" (exec-vault-create state effective-map privkey-bytes)
                         "vault-status" (exec-vault-status state effective-map)
                         "spend-dac-issue" (exec-spend-dac-issue state effective-map privkey-bytes)
                         "spend-dac-list" (exec-spend-dac-list state effective-map)
                         "spend-dac-spend" (exec-spend-dac-spend state effective-map privkey-bytes)
                         "spend-dac-revoke" (exec-spend-dac-revoke state effective-map privkey-bytes)
                         "directory-verify" (exec-directory-verify state effective-map)
                         "directory-register" (exec-directory-register state effective-map privkey-bytes)
                         "directory-lookup" (exec-directory-lookup state effective-map)
                         "anchor-subnet" (exec-anchor-subnet state effective-map privkey-bytes (or sub-id-str "global"))
                         "epoch-tick" (exec-epoch-tick state effective-map privkey-bytes (or sub-id-str "global"))
                         "verify-subnet-anchor" (exec-verify-subnet-anchor state effective-map (or sub-id-str "global"))
                         "wait" (exec-wait state effective-map)
                         "retransmit-outbox" (exec-retransmit-outbox state effective-map privkey-bytes)
                         "export-poll" (exec-export-poll state effective-map privkey-bytes)
                         "import-poll" (exec-import-poll state effective-map privkey-bytes)
                         "import" (exec-import state effective-map privkey-bytes)
                         "import-envelope" (exec-import state effective-map privkey-bytes)
                         "export-offer" (exec-export-offer state effective-map privkey-bytes)
                         "export-reveal" (exec-export-reveal state effective-map privkey-bytes)
                         "export-p2p-offer" (exec-export-p2p-offer state effective-map privkey-bytes)
                         "export-p2p-answer" (exec-export-p2p-answer state effective-map privkey-bytes)
                         "export-send" (exec-export-send state effective-map privkey-bytes)
                         "ack" (exec-ack state effective-map privkey-bytes)
                         "export-ack" (exec-export-ack state effective-map privkey-bytes)
                         "storage-put" (exec-storage-put state effective-map privkey-bytes sub-id-str)
                         "storage-get" (exec-storage-get state effective-map privkey-bytes sub-id-str)
                         "storage-list" (exec-storage-list state effective-map)
                         "artifact-put" (exec-artifact-put state effective-map privkey-bytes sub-id-str)
                         "artifact-get" (exec-artifact-get state effective-map sub-id-str)
                         "artifact-list" (exec-artifact-list state effective-map)
                         "artifact-revoke" (exec-artifact-revoke state effective-map privkey-bytes sub-id-str)
                         "capability-publish" (exec-capability-publish state effective-map privkey-bytes sub-id-str)
                         "capability-resolve" (exec-capability-resolve state effective-map privkey-bytes sub-id-str)
                         "capability-list" (exec-capability-list state effective-map)
                         "protocols" (exec-protocols state effective-map)
                         "puzzle-hash" (exec-puzzle-hash state effective-map)
                         "puzzle-eval" (exec-puzzle-eval state effective-map)
                         "bip-submit" (exec-bip-submit state effective-map privkey-bytes sub-id-str)
                         "bip-consent" (exec-bip-consent state effective-map privkey-bytes sub-id-str)
                         "bip-object" (exec-bip-object state effective-map privkey-bytes sub-id-str)
                         "bip-status" (exec-bip-status state effective-map sub-id-str)
                         "bounty-create" (exec-bounty-create state effective-map privkey-bytes sub-id-str opts)
                         "bounty-settle" (exec-bounty-settle state effective-map privkey-bytes sub-id-str opts)
                         "bounties" (exec-bounties state effective-map)
                         "status" (exec-status state)
                         "datalog-query" (exec-datalog-query state effective-map)
                         "telemetry-reconstruct" (exec-telemetry-reconstruct state effective-map)
                         "vcs" (exec-vcs state effective-map)
                         "help" {:state state
                                 :response (cli/public-help-payload)
                                 :net-envelopes []
                                 :stdout-events []}
                         "subscribe-subnets" (exec-subscribe-subnets state effective-map)
                         "unsubscribe-subnets" (exec-unsubscribe-subnets state effective-map)
                         "rolodex-put" (exec-rolodex-put state effective-map)
                         "rolodex-status" (exec-rolodex-status state)
                         "rolodex-restore" (exec-rolodex-restore state effective-map)
                         "backup-status" (exec-backup-status state)
                         "export-state" (exec-export-state state)
                         "import-state" (exec-import-state state effective-map)
                         "faucet-claim" (dissoc (prepare-faucet-claim state effective-map) :ok?)
                         "statusz" {:state state
                                    :response {"ok" true
                                               "cmd" "statusz"
                                               "prepared" true
                                               "http_url" (:http-url (prepare-statusz-query state effective-map {}))}
                                    :net-envelopes []
                                    :stdout-events []}
                         {:state (update-in state [:diagnostics :protocol-mismatch] (fnil inc 0))
                          :response {"ok" false
                                     "error" "unknown-command"
                                     "failure_type" "protocol-mismatch"}
                          :effects [{:effect :diagnose
                                     :type :diagnose
                                     :reason :protocol-mismatch
                                     :cmd (or (get effective-map "cmd") (:cmd effective-map))}]
                          :net-envelopes []
                          :stdout-events []}))
                 res' (cond-> (if (seq (:net-envelopes res))
                                (update res :net-envelopes (fn [envs]
                                                             (mapv (fn [e]
                                                                     (if (or (nil? (:subnet-id e)) (= (:subnet-id e) "global"))
                                                                       (assoc e :subnet-id (or sub-id-str (:subnet-id e) "global"))
                                                                       e))
                                                                   envs)))
                                res)
                        legacy-diag (update :effects (fnil conj []) legacy-diag))]
             (if (seq (:stdout-events res'))
               (update res' :state enqueue-actionable-events (:stdout-events res'))
               res'))))))))

;; -----------------------------------------------------------------------------
;; Inbound Wire Payload Handlers (Pure Helpers)
;; -----------------------------------------------------------------------------

(defn unwrap-wire-message
  "Pure helper recursively unpacking and canonicalizing wire envelopes, thawed payloads, and inner events."
  [raw-payload-or-event]
  (cond
    (bytes? raw-payload-or-event)
    (if-let [thawed (try (thaw-payload raw-payload-or-event) (catch #?(:clj Exception :cljs :default) _ nil))]
      (recur thawed)
      nil)

    (and (map? raw-payload-or-event) (map? (:event raw-payload-or-event)))
    (let [ver (or (:protocol-version raw-payload-or-event) (get raw-payload-or-event "protocol_version"))
          sub (or (:subnet-id raw-payload-or-event) (get raw-payload-or-event "subnet_id") (get raw-payload-or-event "subnet-id"))
          unwrapped (unwrap-wire-message (:event raw-payload-or-event))]
      (cond-> unwrapped
        (and (map? unwrapped) ver (not (contains? unwrapped :protocol-version)) (not (contains? unwrapped "protocol_version")))
        (assoc :protocol-version ver)
        (and (map? unwrapped) sub (not (contains? unwrapped :subnet-id)) (not (contains? unwrapped "subnet_id")) (not (contains? unwrapped "subnet-id")))
        (assoc :subnet-id (str sub))))

    (and (map? raw-payload-or-event) (map? (:message raw-payload-or-event)))
    (let [ver (or (:protocol-version raw-payload-or-event) (get raw-payload-or-event "protocol_version"))
          sub (or (:subnet-id raw-payload-or-event) (get raw-payload-or-event "subnet_id") (get raw-payload-or-event "subnet-id"))
          p (:payload (:message raw-payload-or-event))
          unwrapped (if (bytes? p)
                      (unwrap-wire-message (try (thaw-payload p) (catch #?(:clj Exception :cljs :default) _ nil)))
                      (if (map? p) (unwrap-wire-message p) nil))]
      (cond-> unwrapped
        (and (map? unwrapped) ver (not (contains? unwrapped :protocol-version)) (not (contains? unwrapped "protocol_version")))
        (assoc :protocol-version ver)
        (and (map? unwrapped) sub (not (contains? unwrapped :subnet-id)) (not (contains? unwrapped "subnet_id")) (not (contains? unwrapped "subnet-id")))
        (assoc :subnet-id (str sub))))

    (and (map? raw-payload-or-event)
         (or (= :receive-gossip (:type raw-payload-or-event))
             (= :receive-gossip (:bitecho/type raw-payload-or-event))
             (= "receive-gossip" (:type raw-payload-or-event))
             (= "receive-gossip" (get raw-payload-or-event "type"))))
    (let [inner (or (:envelope raw-payload-or-event)
                    (:message raw-payload-or-event)
                    (:payload raw-payload-or-event)
                    (get raw-payload-or-event "envelope")
                    (get raw-payload-or-event "message")
                    (get raw-payload-or-event "payload"))]
      (if (bytes? inner)
        (unwrap-wire-message (try (thaw-payload inner) (catch #?(:clj Exception :cljs :default) _ nil)))
        (unwrap-wire-message inner)))

    (and (map? raw-payload-or-event)
         (or (contains? raw-payload-or-event :bitecho/type)
             (contains? raw-payload-or-event :type)
             (contains? raw-payload-or-event "type")
             (contains? raw-payload-or-event "cmd")
             (contains? raw-payload-or-event :transfer)
             (contains? raw-payload-or-event "transfer")
             (contains? raw-payload-or-event :validator-pubkey)
             (contains? raw-payload-or-event "validator-pubkey")
             (contains? raw-payload-or-event "validator_pubkey")))
    (fressian/strip-untrusted-crypto-tags raw-payload-or-event)

    (and (map? raw-payload-or-event)
         (or (contains? raw-payload-or-event :protocol-version)
             (contains? raw-payload-or-event "protocol_version")))
    (fressian/strip-untrusted-crypto-tags raw-payload-or-event)

    :else nil))

(defn handle-wire-offer
  "Handles incoming wire channel-offer message, validating signatures, hashes, and network-uri."
  ([state msg] (handle-wire-offer state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
           st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
           network-mismatch? (or (and (string? msg-net) (string? st-net)
                                      (not= (str/trim msg-net) (str/trim st-net))
                                      (not (and (= (str/trim msg-net) "global") (true? (:allow-legacy-global-offers? state)))))
                                 (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
       (if network-mismatch?
         {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
          :net-envelopes []
          :stdout-events []}
         (if-not (and (map? msg)
                      (string? (:caller msg))
                      (string? (:callee msg))
                      (= (normalize-pubkey-hex (:callee msg)) (normalize-pubkey-hex (:pubkey state)))
                      (string? (:caller-ephemeral-pub msg))
                      (string? (:signature msg))
                      (integer? (:epoch msg))
                      (valid-pubkey-hex? (:caller msg))
                      (valid-pubkey-hex? (:callee msg)))
           {:state state :net-envelopes [] :stdout-events []}
           (let [caller-pub (try (basalt/hex->bytes (:caller msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 expected-sid (compute-session-id (:caller msg) (:callee msg) (:caller-ephemeral-pub msg))
                 expected-hash-legacy (compute-offer-hash msg)
                 expected-hash-sealed (sealed/offer-hash msg)
                 wire-dac (or (:dac msg) (get msg "dac"))
                 dac-id (or (:dac-id msg) (get msg "dac_id")
                            (when wire-dac (or (:dac-id wire-dac) (get wire-dac "dac_id") (get wire-dac "dac-id"))))
                 burn-num (parse-long-safe (or (:price msg) (:burn msg)) 0)
                 epoch-num (parse-long-safe (:epoch msg) 0)
                 net-str (when (and (string? msg-net) (not (str/blank? msg-net))) (str/trim msg-net))
                 expected-hash-5field (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str (:caller msg) "-" (:callee msg) "-" (:caller-ephemeral-pub msg) "-" epoch-num "-" burn-num
                                                                                                   (when (and (string? dac-id) (not (str/blank? dac-id))) (str "|" dac-id))
                                                                                                   (when net-str (str "|net:" net-str))))))
                 valid-hashes? (and (= (:session-id msg) expected-sid)
                                    (or (= (:offer-hash msg) expected-hash-legacy)
                                        (= (:offer-hash msg) expected-hash-sealed)
                                        (= (:offer-hash msg) expected-hash-5field)
                                        (matching-offer-hash? msg state (:offer-hash msg))))
                 caller-suites (or (:crypto-suites msg) (get msg "crypto_suites") (get msg "crypto-suites"))
                 callee-suites (or (:crypto-suites state) sealed/default-crypto-suites)
                 suite-negotiation (sealed/negotiate-crypto-suite (or caller-suites [sealed/suite-v1-chacha20poly1305])
                                                                  callee-suites
                                                                  {:require-pqc? (boolean (:require-pqc? state))})
                 valid-suite? (:ok? suite-negotiation)
                 selected-suite (:selected-suite suite-negotiation)
                 hybrid-selected? (and valid-suite? (sealed/hybrid-suite? selected-suite))
                 caller-mlkem-ek (or (:caller-mlkem-ek msg) (get msg "caller_mlkem_ek"))
                 caller-mlkem-sig (or (:caller-mlkem-sig msg) (get msg "caller_mlkem_sig"))
                 valid-hybrid-kem? (if-not hybrid-selected?
                                     true
                                     (let [ek-bytes (when (and (string? caller-mlkem-ek)
                                                               (= (* 2 pqc/mlkem768-ek-bytes) (count caller-mlkem-ek)))
                                                      (try (basalt/hex->bytes caller-mlkem-ek)
                                                           (catch #?(:clj Exception :cljs :default) _ nil)))
                                           kem-sig-bytes (when (string? caller-mlkem-sig)
                                                           (try (basalt/hex->bytes caller-mlkem-sig)
                                                                (catch #?(:clj Exception :cljs :default) _ nil)))]
                                       (boolean (and ek-bytes kem-sig-bytes caller-pub
                                                     (crypto/verify caller-pub
                                                                    (fressian/utf8->bytes (str (:offer-hash msg) "|" caller-mlkem-ek))
                                                                    kem-sig-bytes)))))
                 valid-sig? (and valid-hashes?
                                 valid-suite?
                                 caller-pub sig-bytes
                                 (crypto/verify caller-pub (fressian/utf8->bytes (:offer-hash msg)) sig-bytes))
                 ref-epoch (:epoch state)
                 wire-dac (or (:dac msg) (get msg "dac"))
                 dac-check (when wire-dac
                             (verify-dac wire-dac {:expected-agent-pubkey (:caller msg)
                                                   :current-epoch ref-epoch
                                                   :revoked-dac-ids (:revoked-dacs state)
                                                   :required-scope "offer"}))
                 economy-enabled? (get state :economy-enabled? true)
                 burn-floor (effective-signaling-burn-floor state)
                 actual-burn (long (or (:burn msg) 0))]
             (cond
               (and (true? (:require-pqc? state)) (not valid-suite?))
               {:state (update-in state [:diagnostics :pqc-suite-required-rejected] (fnil inc 0))
                :effects [{:type :diagnose :effect :diagnose :reason :pqc-suite-required :session-id (:session-id msg)}]
                :net-envelopes []
                :stdout-events []}

               (and hybrid-selected? (not valid-hybrid-kem?))
               {:state (update-in state [:diagnostics :pqc-offer-kem-invalid] (fnil inc 0))
                :net-envelopes []
                :stdout-events []}

               (or (not valid-sig?)
                   (not valid-suite?)
                   (and economy-enabled? (< actual-burn burn-floor))
                   (and wire-dac (not (:ok? dac-check))))
               {:state state :net-envelopes [] :stdout-events []}

               :else
               (let [sid (:session-id msg)
                     clean-offer (cond-> (select-keys msg [:bitecho/type :session-id :subnet-id :caller :callee :caller-ephemeral-pub :epoch :price :home-node :offer-hash :burn :signature :crypto-suites :network-uri :caller-mlkem-ek :caller-mlkem-sig])
                                   selected-suite (assoc :selected-suite selected-suite)
                                   (and wire-dac (:ok? dac-check)) (assoc :dac (:dac dac-check)))]
                 (cond
                   (contains? (:sessions state) sid)
                   (let [new-state (update-in state [:sessions sid :replays-deduped] (fnil inc 0))]
                     {:state new-state :net-envelopes [] :stdout-events []})

                   (contains? (:pending-offers state) sid)
                   {:state state :net-envelopes [] :stdout-events []}

                   (:autonomous? state)
                   (let [accept-res (exec-accept (assoc-in state [:pending-offers sid] clean-offer)
                                                 {"session_id" sid}
                                                 privkey-bytes)]
                     {:state (:state accept-res)
                      :net-envelopes (:net-envelopes accept-res)
                      :stdout-events (:stdout-events accept-res)})

                   :else
                   (let [caller-pname (pubkey->petname state (:caller clean-offer))
                         offer-dac (:dac clean-offer)
                         dac-anchor (when offer-dac (or (:anchor-pubkey offer-dac) (get offer-dac "anchor_pubkey")))
                         dac-id (when offer-dac (or (:dac-id offer-dac) (get offer-dac "dac_id")))
                         event (cond-> {"event" "offer-received"
                                        "session_id" sid
                                        "caller" (:caller clean-offer)
                                        "price" (:price clean-offer)}
                                 caller-pname (assoc "caller_petname" caller-pname)
                                 dac-anchor (assoc "anchor_pubkey" dac-anchor)
                                 dac-id (assoc "dac_id" dac-id))]
                     {:state (assoc-in state [:pending-offers sid] clean-offer)
                      :net-envelopes []
                      :stdout-events [event]}))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn handle-wire-accept
  "Handles incoming wire channel-accept message, validating delivery ack and network-uri."
  ([state msg] (handle-wire-accept state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
           st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
           network-mismatch? (and (string? msg-net) (string? st-net)
                                  (not= (str/trim msg-net) (str/trim st-net)))]
       (if network-mismatch?
         {:state (update-in state [:diagnostics :cross-network-accept-rejected] (fnil inc 0))
          :net-envelopes []
          :stdout-events []}
         (if-not (and (map? msg)
                      (string? (:session-id msg))
                      (or (nil? (:caller msg)) (= (normalize-pubkey-hex (:caller msg)) (normalize-pubkey-hex (:pubkey state)))))
           {:state state :net-envelopes [] :stdout-events []}
           (let [session-id (:session-id msg)
                 session (get-in state [:sessions session-id])]
             (cond
               (and session (or (= "open" (:state session)) (= :open (:phase session))))
               {:state (update-in state [:sessions session-id :replays-deduped] (fnil inc 0))
                :net-envelopes []
                :stdout-events []}

               (not (and session (or (= "offered" (:state session)) (= :offered (:phase session)))))
               {:state state :net-envelopes [] :stdout-events []}

               :else
               (let [callee-pub (try (basalt/hex->bytes (:callee msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                     sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                     raw-sel-suite (or (:selected-suite msg) (:suite msg))
                     sel-str (when raw-sel-suite (if (keyword? raw-sel-suite) (name raw-sel-suite) (str raw-sel-suite)))
                     offered-suites (set (map #(if (keyword? %) (name %) (str %))
                                              (or (:crypto-suites session) sealed/default-crypto-suites)))
                     suite-valid? (if sel-str
                                    (and (contains? offered-suites sel-str)
                                         (contains? sealed/supported-crypto-suites sel-str))
                                    (contains? offered-suites sealed/suite-v1-chacha20poly1305))
                     effective-suite (or sel-str sealed/suite-v1-chacha20poly1305)
                     hybrid-effective? (sealed/hybrid-suite? effective-suite)
                     callee-mlkem-ct (when hybrid-effective?
                                       (or (:callee-mlkem-ct msg) (get msg "callee_mlkem_ct")))
                     valid-ct-shape? (or (not hybrid-effective?)
                                         (and (string? callee-mlkem-ct)
                                              (= (* 2 pqc/mlkem768-ct-bytes) (count callee-mlkem-ct))))
                     sig-input (cond
                                 (and sel-str hybrid-effective? callee-mlkem-ct)
                                 (str session-id "-" (:callee-ephemeral-pub msg) "|" sel-str "|" callee-mlkem-ct)

                                 sel-str
                                 (str session-id "-" (:callee-ephemeral-pub msg) "|" sel-str)

                                 :else
                                 (str session-id "-" (:callee-ephemeral-pub msg)))
                     valid-ack? (rendezvous/verify-delivery-ack (:delivery-ack msg) (:callee msg))
                     valid-sig? (and suite-valid?
                                     valid-ct-shape?
                                     callee-pub sig-bytes
                                     (crypto/verify callee-pub
                                                    (fressian/utf8->bytes sig-input)
                                                    sig-bytes))]
                 (cond
                   (and hybrid-effective? (not (and valid-ct-shape? valid-sig?)))
                   {:state (update-in state [:diagnostics :pqc-accept-kem-failed] (fnil inc 0))
                    :net-envelopes []
                    :stdout-events []}

                   (not (and valid-ack? valid-sig?))
                   {:state state :net-envelopes [] :stdout-events []}

                   :else
                   (let [callee-eph (try (basalt/hex->bytes (:callee-ephemeral-pub msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                         eph-priv (or (:ephemeral-priv session)
                                      (when (and (:offer-nonce session) privkey-bytes)
                                        (:private (sealed/derive-offer-x25519-keypair privkey-bytes (:offer-nonce session) (:caller msg) (:callee msg)))))
                         keys-res (if hybrid-effective?
                                    (let [ct-bytes (try (basalt/hex->bytes callee-mlkem-ct) (catch #?(:clj Exception :cljs :default) _ nil))
                                          kem-dk (or (:ephemeral-kem-dk session)
                                                     (when (and (:offer-nonce session) privkey-bytes)
                                                       (:private-key (sealed/derive-offer-mlkem768-keypair privkey-bytes
                                                                                                           (:offer-nonce session)
                                                                                                           (:caller msg)
                                                                                                           (:callee msg)))))
                                          dec-res (when (and ct-bytes kem-dk)
                                                    (pqc/mlkem768-decapsulate (pqc/default-mlkem768-provider) kem-dk ct-bytes))]
                                      (if (and callee-eph eph-priv (:ok? dec-res))
                                        (sealed/derive-hybrid-session-keys eph-priv callee-eph (:shared-secret dec-res) session-id :initiator)
                                        {:ok? false :error :pqc-accept-kem-failed}))
                                    (let [shared-sec (when (and callee-eph eph-priv) (sealed/x25519-shared-secret eph-priv callee-eph))]
                                      (if shared-sec
                                        (assoc (sealed/derive-channel-keys shared-sec session-id :initiator) :ok? true)
                                        {:ok? false :error :x25519-failed})))]
                     (if-not (:ok? keys-res)
                       {:state (if hybrid-effective?
                                 (update-in state [:diagnostics :pqc-accept-kem-failed] (fnil inc 0))
                                 state)
                        :net-envelopes []
                        :stdout-events []}
                       (let [keys keys-res
                             updated-sess (-> session
                                              (assoc :state "open"
                                                     :suite effective-suite
                                                     :tx-seq 0
                                                     :acked-seq 0
                                                     :rx-high-seq 0
                                                     :contiguous-rx-seq 0
                                                     :replays-deduped 0
                                                     :outbox-evicted 0
                                                     :outbox {}
                                                     :outbox-order []
                                                     :tx-key (:tx-key keys)
                                                     :rx-key (:rx-key keys)
                                                     :replay-window (sealed/init-replay-window))
                                              (dissoc :ephemeral-priv :offer-nonce :ephemeral-kem-dk))
                             new-state (-> state
                                           (assoc-in [:sessions session-id] updated-sess)
                                           (update :vouchers (fnil conj []) (:delivery-ack msg)))
                             callee-pname (pubkey->petname state (:callee msg))
                             event (cond-> {"event" "channel-opened" "session_id" session-id "peer" (:callee msg)}
                                     callee-pname (assoc "peer_petname" callee-pname))]
                         {:state new-state
                          :net-envelopes []
                          :stdout-events [event]}))))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn- advance-contiguous-rx-seq
  "Advances the contiguous received sequence number starting from contiguous-seq
   as long as contiguous-seq + 1 is present in seen-set or past the window horizon."
  [contiguous-seq seen-set ^long highest-seq]
  (let [window-size 64
        horizon (- highest-seq window-size)]
    (loop [curr (long (or contiguous-seq 0))]
      (let [next-seq (inc curr)]
        (cond
          (contains? seen-set next-seq) (recur next-seq)
          (and (pos? horizon) (<= next-seq horizon)) (recur next-seq)
          :else curr)))))

(def ^:private max-safe-js-seq 9007199254740991)

(defn- ack-has-rollback-fields? [m]
  (or (contains? m :replay-rejected?)
      (contains? m :rejected-seq)
      (contains? m :peer-high-seq)
      (contains? m :accepted-ciphertext-sha256)))

(defn- compute-ack-sign-bytes
  "Computes canonical bytes signed in `:session-ack`.
   BIP-021 §2.4: when ANY rollback field is present, binds all rollback fields with
   ZERO legacy-signature fallback."
  [session-id contiguous-ack-seq msg-seq seen-vec rollback-opts]
  (let [base (str "ack-" session-id "-" contiguous-ack-seq "-" msg-seq "-" (str/join "," seen-vec))]
    (if (ack-has-rollback-fields? (or rollback-opts {}))
      (fressian/utf8->bytes
       (str base "|rb:"
            (boolean (:replay-rejected? rollback-opts)) ":"
            (or (:rejected-seq rollback-opts) "") ":"
            (or (:peer-high-seq rollback-opts) "") ":"
            (or (:accepted-ciphertext-sha256 rollback-opts) "")))
      (fressian/utf8->bytes base))))

(defn build-session-ack-envelope
  "Builds and signs a :session-ack envelope wrapping Ed25519 signature."
  ([state session-id peer-pub contiguous-ack-seq msg-seq privkey-bytes]
   (build-session-ack-envelope state session-id peer-pub contiguous-ack-seq msg-seq nil privkey-bytes nil))
  ([state session-id peer-pub contiguous-ack-seq msg-seq seen-seqs privkey-bytes]
   (build-session-ack-envelope state session-id peer-pub contiguous-ack-seq msg-seq seen-seqs privkey-bytes nil))
  ([state session-id peer-pub contiguous-ack-seq msg-seq seen-seqs privkey-bytes rollback-opts]
   (when privkey-bytes
     (let [seen-vec (vec (sort (or seen-seqs [])))
           ack-sign-bytes (compute-ack-sign-bytes session-id contiguous-ack-seq msg-seq seen-vec rollback-opts)
           sig (crypto/sign privkey-bytes ack-sign-bytes)
           sig-hex (if (string? sig) sig (basalt/bytes->hex sig))
           sess (get-in state [:sessions session-id])
           p2p-open? (true? (get-in sess [:p2p :connected?]))
           burn-amt (if p2p-open? 0 100)
           sub-id (str (or (:subnet-id sess) (:subnet-id state) "global"))
           ack-payload (cond-> {:protocol-version current-wire-version
                                :wire-format current-wire-format
                                :subnet-id sub-id
                                :bitecho/type :session-ack
                                :session-id session-id
                                :sender (:pubkey state)
                                :recipient peer-pub
                                :epoch (effective-session-wire-epoch state sess)
                                :ack-seq contiguous-ack-seq
                                :acked-seq msg-seq
                                :seen-seqs seen-vec
                                :signature sig-hex}
                         (ack-has-rollback-fields? (or rollback-opts {}))
                         (merge (select-keys rollback-opts [:replay-rejected? :rejected-seq :peer-high-seq :accepted-ciphertext-sha256])))
           outer-sub (if (and (pos? burn-amt) (config/root-subnet-id? sub-id)) "*" sub-id)
           raw-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload ack-payload) burn-amt outer-sub)]
       (cond-> raw-env
         p2p-open? (assoc :p2p-direct? true
                          :p2p-peer (normalize-pubkey-hex peer-pub)
                          :p2p-session-id session-id))))))

(defn- prune-rx-ciphertext-hashes
  "Retains at most 64 most recent seq -> ciphertext-sha256 entries in the replay window."
  [hashes highest-seq]
  (let [horizon (- (long highest-seq) 64)]
    (reduce-kv (fn [acc k v]
                 (if (> (long k) horizon)
                   (assoc acc k v)
                   acc))
               {}
               (or hashes {}))))

(defn- handle-wire-sealed-msg
  ([state msg privkey-bytes]
   (handle-wire-sealed-msg state msg privkey-bytes nil))
  ([state msg privkey-bytes transport-opts]
   (try
     (if-not (and (map? msg)
                  (string? (:recipient msg)) (= (normalize-pubkey-hex (:recipient msg)) (normalize-pubkey-hex (:pubkey state)))
                  (string? (:session-id msg))
                  (integer? (:seq msg))
                  (string? (:nonce msg))
                  (string? (:ciphertext msg)))
       {:state state :net-envelopes [] :stdout-events []}
       (let [session-id (:session-id msg)
             session (get-in state [:sessions session-id])]
         (if-not (and session (= "open" (:state session)))
           (let [early-sessions (get state :early-sealed-messages {})
                 cur-buf (get early-sessions session-id [])
                 max-per-session 8
                 max-sessions 32
                 within-caps? (and (< (count cur-buf) max-per-session)
                                   (or (contains? early-sessions session-id)
                                       (< (count early-sessions) max-sessions)))
                 new-state (if within-caps?
                             (-> state
                                 (assoc-in [:early-sealed-messages session-id] (conj cur-buf msg))
                                 (update-in [:diagnostics :early-sealed-message-buffered] (fnil inc 0)))
                             (update-in state [:diagnostics :early-sealed-message-dropped] (fnil inc 0)))]
             {:state new-state :net-envelopes [] :stdout-events []})
           (let [msg-seq (long (:seq msg))
                 incoming-ct-sha256 (crypto/sha256-hex (:ciphertext msg))
                 prev-rx-high (long (:rx-high-seq session 0))
                 chk (sealed/check-and-advance-replay-window (:replay-window session) msg-seq)]
             (cond
               (:accepted? chk)
               (let [ct (try (basalt/hex->bytes (:ciphertext msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                     pqc-req? (boolean (:require-pqc? state))
                     decrypted (when ct (sealed/open-message (:rx-key session) msg-seq ct (fressian/utf8->bytes session-id)
                                                             (:suite session) (:suite msg) {:require-pqc? pqc-req?}))]
                 (if-not decrypted
                   {:state (if (and pqc-req?
                                    (not (sealed/hybrid-suite? (or (:suite msg) (:suite session)))))
                             (update-in state [:diagnostics :pqc-suite-required-rejected] (fnil inc 0))
                             state)
                    :net-envelopes [] :stdout-events []}
                   (let [rx-gap? (> msg-seq (inc prev-rx-high))
                         new-rx-high-seq (max prev-rx-high msg-seq)
                         new-contiguous (advance-contiguous-rx-seq (:contiguous-rx-seq session 0)
                                                                   (:seen (:window chk))
                                                                   (:highest-seq (:window chk) 0))
                         seen-seqs (vec (sort (:seen (:window chk))))
                         ack-env (build-session-ack-envelope state session-id (:sender msg) new-contiguous msg-seq seen-seqs privkey-bytes)
                         text (try (fressian/bytes->utf8 decrypted) (catch #?(:clj Exception :cljs :default) _ nil))
                         rpc-frame (peer-rpc/decode-peer-rpc-frame text)
                         sender-pname (pubkey->petname state (:sender msg))
                         next-hashes (-> (or (:rx-ciphertext-hashes session) {})
                                         (assoc msg-seq incoming-ct-sha256)
                                         (prune-rx-ciphertext-hashes new-rx-high-seq))
                         updated-sess (assoc session
                                             :replay-window (:window chk)
                                             :rx-high-seq new-rx-high-seq
                                             :contiguous-rx-seq new-contiguous
                                             :rx-ciphertext-hashes next-hashes)
                         base-state (cond-> (assoc-in state [:sessions session-id] updated-sess)
                                      rx-gap? (update-in [:diagnostics :session-rx-gap-detected] (fnil inc 0)))]
                     (if rpc-frame
                       (handle-peer-rpc-frame-in-session base-state session-id (:sender msg) msg-seq rpc-frame ack-env privkey-bytes transport-opts)
                       (let [inbox-item {:type :direct
                                         :session-id session-id
                                         :session_id session-id
                                         :from (:sender msg)
                                         :seq msg-seq
                                         :text text
                                         :payload-hex (basalt/bytes->hex decrypted)
                                         :payload_hex (basalt/bytes->hex decrypted)}
                             new-state (update base-state :inbox append-bounded-inbox inbox-item)
                             event (cond-> {"event" "message-received"
                                            "session_id" session-id
                                            "from" (:sender msg)
                                            "seq" msg-seq}
                                     text (assoc "text" text)
                                     sender-pname (assoc "from_petname" sender-pname))]
                         {:state new-state
                          :net-envelopes (if ack-env [ack-env] [])
                          :stdout-events [event]})))))

               (contains? #{:replayed-seq :stale-seq} (:error chk))
               (let [err-kind (:error chk)
                     stored-digest (get-in session [:rx-ciphertext-hashes msg-seq])
                     identical-retransmit? (and (= err-kind :replayed-seq)
                                                (some? stored-digest)
                                                (= stored-digest incoming-ct-sha256))
                     contig (:contiguous-rx-seq session 0)
                     seen-seqs (vec (sort (:seen (:replay-window session))))]
                 (if identical-retransmit?
                  ;; Benign duplicate retransmit of identical ciphertext (lost ACK retry)
                   (let [ack-env (build-session-ack-envelope state session-id (:sender msg) contig msg-seq seen-seqs privkey-bytes)
                         new-state (-> state
                                       (update-in [:sessions session-id :replays-deduped] (fnil inc 0))
                                       (record-suppression :duplicate-replay))]
                     {:state new-state
                      :net-envelopes (if ack-env [ack-env] [])
                      :stdout-events []})
                  ;; BIP-021 §2.4: Rollback / conflicting replay or >= 64 :stale-seq!
                  ;; Never decrement :rx-high-seq or deliver to :inbox; emit signed rollback ACK.
                   (let [rollback-opts (cond-> {:replay-rejected? true
                                                :rejected-seq msg-seq
                                                :peer-high-seq prev-rx-high}
                                         stored-digest (assoc :accepted-ciphertext-sha256 stored-digest))
                         ack-env (build-session-ack-envelope state session-id (:sender msg) contig msg-seq seen-seqs privkey-bytes rollback-opts)
                         replay-evt {"event" "session-replay-detected"
                                     "session_id" session-id
                                     "from" (:sender msg)
                                     "seq" msg-seq
                                     "rx_high_seq" prev-rx-high
                                     "reason" (name err-kind)}
                         new-state (cond-> (-> state
                                               (update-in [:sessions session-id :replays-deduped] (fnil inc 0))
                                               (update-in [:diagnostics :session-replay-detected] (fnil inc 0))
                                               (record-suppression :duplicate-replay))
                                     (= err-kind :stale-seq)
                                     (update-in [:diagnostics :session-stale-seq-detected] (fnil inc 0)))]
                     {:state new-state
                      :net-envelopes (if ack-env [ack-env] [])
                      :stdout-events [replay-evt]})))

               :else
               {:state state :net-envelopes [] :stdout-events []})))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn- handle-wire-session-ack
  ([state msg]
   (handle-wire-session-ack state msg nil))
  ([state msg privkey-bytes]
   (try
     (if-not (and (map? msg)
                  (string? (:recipient msg)) (= (normalize-pubkey-hex (:recipient msg)) (normalize-pubkey-hex (:pubkey state)))
                  (string? (:session-id msg))
                  (string? (:signature msg))
                  (integer? (:ack-seq msg))
                  (integer? (:acked-seq msg))
                  (coll? (:seen-seqs msg)))
       {:state state :net-envelopes [] :stdout-events []}
       (let [session-id (:session-id msg)
             session (get-in state [:sessions session-id])]
         (if-not (and session
                      (= "open" (:state session))
                      (= (:sender msg) (:peer session)))
           {:state state :net-envelopes [] :stdout-events []}
           (let [peer-pub (try (basalt/hex->bytes (:peer session)) (catch #?(:clj Exception :cljs :default) _ nil))
                 sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 ack-seq (long (or (:ack-seq msg) 0))
                 acked-seq (long (or (:acked-seq msg) 0))
                 raw-peer-high (:peer-high-seq msg)
                 peer-high-seq (long (or raw-peer-high (max ack-seq acked-seq)))
                 overflow? (or (> peer-high-seq max-safe-js-seq)
                               (> ack-seq max-safe-js-seq)
                               (> acked-seq max-safe-js-seq)
                               (neg? peer-high-seq))
                 seen-vec (vec (sort (or (:seen-seqs msg) [])))
                 rollback-fields (select-keys msg [:replay-rejected? :rejected-seq :peer-high-seq :accepted-ciphertext-sha256])
                 ;; BIP-021 §2.4: zero legacy-signature fallback when any rollback field is present
                 canonical-bytes (compute-ack-sign-bytes session-id ack-seq acked-seq seen-vec rollback-fields)
                 valid-sig? (and (not overflow?)
                                 peer-pub sig-bytes
                                 (crypto/verify peer-pub canonical-bytes sig-bytes))]
             (if-not valid-sig?
               {:state (if overflow?
                         (update-in state [:diagnostics :session-ack-invalid] (fnil inc 0))
                         state)
                :net-envelopes []
                :stdout-events []}
               (let [local-tx-seq (long (:tx-seq session 0))
                     curr-outbox (or (:outbox session) {})
                     curr-order (or (:outbox-order session) [])
                     rejected-seq (when (integer? (:rejected-seq msg)) (long (:rejected-seq msg)))
                     accepted-ct (:accepted-ciphertext-sha256 msg)
                     digest-mismatch? (boolean
                                       (when (and accepted-ct rejected-seq)
                                         (when-let [ob-item (get curr-outbox rejected-seq)]
                                           (and (:ciphertext-sha256 ob-item)
                                                (not= accepted-ct (:ciphertext-sha256 ob-item))))))
                     rollback-detected? (or (> peer-high-seq local-tx-seq)
                                            (true? (:replay-rejected? msg))
                                            digest-mismatch?)]
                 (if rollback-detected?
                   ;; Strict ordering: evict colliding outbox entries BEFORE (acked? s) purge!
                   (let [colliding-seqs (vec (sort (filter (fn [s]
                                                             (let [sl (long s)]
                                                               (or (<= sl peer-high-seq)
                                                                   (and rejected-seq (= sl rejected-seq)))))
                                                           (keys curr-outbox))))
                         rem-outbox (apply dissoc curr-outbox colliding-seqs)
                         colliding-set (set colliding-seqs)
                         rem-order (filterv #(not (contains? colliding-set %)) curr-order)
                         st-evicted (reduce (fn [s ev-sq]
                                              (record-eviction s :rollback-collision
                                                               {:session-id session-id :seq ev-sq}))
                                            state
                                            colliding-seqs)
                         fence-seq (max local-tx-seq peer-high-seq)
                         updated-sess (assoc session
                                             :tx-seq fence-seq
                                             :acked-seq (max (long (:acked-seq session 0)) ack-seq)
                                             :tx-tainted? true
                                             :rekey-required? true
                                             :reoffer-recommended? true
                                             :outbox rem-outbox
                                             :outbox-order rem-order
                                             :outbox-evicted (+ (long (:outbox-evicted session 0)) (count colliding-seqs)))
                         mismatch-evt {"event" "session-seq-mismatch"
                                       "session_id" session-id
                                       "peer" (:peer session)
                                       "local_tx_seq" local-tx-seq
                                       "peer_high_seq" peer-high-seq
                                       "affected_seqs" colliding-seqs
                                       "rekey_required" true
                                       "reoffer_recommended" true}
                         st1 (-> st-evicted
                                 (assoc-in [:sessions session-id] updated-sess)
                                 (update-in [:diagnostics :session-tx-seq-rollback-detected] (fnil inc 0))
                                 (update-in [:diagnostics :session-tx-seq-rollback-evicted] (fnil + 0) (count colliding-seqs)))
                         ;; Autonomous mode: auto-initiate real X25519 key-rotating channel-offer (NEVER p2p-offer!)
                         rekey-res (when (and (true? (:autonomous? st1)) privkey-bytes)
                                     (exec-offer st1
                                                 {"cmd" "offer"
                                                  "callee" (:peer session)
                                                  "subnet_id" (or (:subnet-id session) (:subnet-id st1) "global")
                                                  "price" (long (or (:price session) 0))
                                                  "burn" (if (get st1 :economy-enabled? true)
                                                           (effective-signaling-burn-floor st1)
                                                           0)}
                                                 privkey-bytes))]
                     {:state (if rekey-res (:state rekey-res) st1)
                      :net-envelopes (if rekey-res (:net-envelopes rekey-res) [])
                      :stdout-events (into [mismatch-evt] (when rekey-res (:stdout-events rekey-res)))})
                   (let [new-acked-seq (max (long (:acked-seq session 0)) ack-seq)
                         seen-set (set (map long seen-vec))
                         acked? (fn [s] (or (<= (long s) ack-seq) (= (long s) acked-seq) (contains? seen-set (long s))))
                         purged-outbox (reduce-kv (fn [m s item]
                                                    (if (acked? s)
                                                      m
                                                      (assoc m s item)))
                                                  {}
                                                  curr-outbox)
                         purged-order (filterv #(not (acked? %)) curr-order)
                         newly-acked (max 0 (- (count curr-outbox) (count purged-outbox)))
                         updated-sess (assoc session
                                             :acked-seq new-acked-seq
                                             :outbox purged-outbox
                                             :outbox-order purged-order)
                         new-state (cond-> (assoc-in state [:sessions session-id] updated-sess)
                                     (pos? newly-acked)
                                     (update-in [:delivery-telemetry :acked] (fnil + 0) newly-acked))]
                     {:state new-state
                      :net-envelopes []
                      :stdout-events []}))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn build-unacked-replay-envelopes
  "Extracts unacknowledged session outbox messages and returns signed gossip envelopes
   for failover/reconnect replay, reusing existing signed gossip envelopes to preserve
   message-id deduplication and prevent double-burn."
  ([state privkey-bytes]
   (build-unacked-replay-envelopes state privkey-bytes nil))
  ([state privkey-bytes session-id-filter]
   (if-not privkey-bytes
     []
     (let [sessions (into (sorted-map)
                          (filter (fn [[sid s]]
                                    (and (= "open" (:state s))
                                         (or (nil? session-id-filter)
                                             (= sid session-id-filter))))
                                  (:sessions state)))]
       (vec
        (for [[_ sess] sessions
              seq-num (or (seq (:outbox-order sess)) (sort (keys (or (:outbox sess) {}))))
              :let [item (get-in sess [:outbox seq-num])]
              :when item
              :let [env (:gossip-env item)]]
          (if env
            env
            (let [msg (:msg-payload item)
                  burn (or (:burn item) 500)]
              (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload msg) burn)))))))))

(defn- handle-wire-close [state msg]
  (try
    (if-not (and (map? msg)
                 (string? (:session-id msg)) (not (str/blank? (:session-id msg)))
                 (string? (:sender msg)) (valid-pubkey-hex? (:sender msg))
                 (string? (:signature msg)) (not (str/blank? (:signature msg))))
      {:state state :net-envelopes [] :stdout-events []}
      (let [session-id (:session-id msg)
            session (get-in state [:sessions session-id])]
        (if-not (and session (not= "closed" (:state session)))
          {:state state :net-envelopes [] :stdout-events []}
          (let [sender-pub (try (basalt/hex->bytes (:sender msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                valid-sig? (and sender-pub sig-bytes
                                (crypto/verify sender-pub (fressian/utf8->bytes (str "close-" session-id)) sig-bytes))]
            (if-not valid-sig?
              {:state state :net-envelopes [] :stdout-events []}
              (let [closed-sess (-> session
                                    (assoc :state "closed")
                                    (dissoc :tx-key :rx-key :ephemeral-priv))
                    new-state (assoc-in state [:sessions session-id] closed-sess)
                    peer-pname (pubkey->petname state (:sender msg))
                    event (cond-> {"event" "channel-closed" "session_id" session-id "peer" (:sender msg)}
                            peer-pname (assoc "peer_petname" peer-pname))]
                {:state new-state
                 :net-envelopes []
                 :stdout-events [event]}))))))
    (catch #?(:clj Exception :cljs :default) _
      {:state state :net-envelopes [] :stdout-events []})))

(defn- handle-wire-rendezvous-header
  "Callee receives Phase 1 :rendezvous-offer-header wire payload.
   Evaluates callee policy (min-burn, allowlist) and either auto-accepts or buffers in :pending-rendezvous."
  [state msg privkey-bytes]
  (try
    (if-not (and (map? msg)
                 (string? (:caller msg)) (valid-pubkey-hex? (:caller msg))
                 (string? (:callee msg)) (valid-pubkey-hex? (:callee msg))
                 (string? (:offer-hash msg)) (not (str/blank? (:offer-hash msg)))
                 (string? (:home-node msg)) (not (str/blank? (:home-node msg)))
                 (string? (:signature msg)) (not (str/blank? (:signature msg)))
                 (integer? (:epoch msg))
                 (integer? (:burn msg))
                 (>= (long (:burn msg)) 0)
                 (or (nil? (:topic msg)) (string? (:topic msg)))
                 (= (normalize-pubkey-hex (:callee msg)) (normalize-pubkey-hex (:pubkey state))))
      {:state state :net-envelopes [] :stdout-events []}
      (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
            st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
            network-mismatch? (or (and (string? msg-net) (string? st-net)
                                       (not= (str/trim msg-net) (str/trim st-net)))
                                  (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
        (if network-mismatch?
          {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
           :net-envelopes []
           :stdout-events []}
          (let [caller (:caller msg)
                callee (:callee msg)
                offer-hash (:offer-hash msg)
                epoch (long (:epoch msg))
                burn (long (:burn msg))
                topic (str (or (:topic msg) ""))
                home-node (:home-node msg)
                wire-dac (or (:dac msg) (get msg "dac"))
                dac-check (when wire-dac
                            (verify-dac wire-dac {:expected-agent-pubkey caller
                                                  :current-epoch (:epoch state)
                                                  :revoked-dac-ids (:revoked-dacs state)}))]
            (if (and wire-dac (not (:ok? dac-check)))
              {:state state :net-envelopes [] :stdout-events []}
              (let [dac-id (when (and wire-dac (:ok? dac-check))
                             (or (:dac-id (:dac dac-check)) (get (:dac dac-check) "dac_id")))
                    suites (or (:crypto-suites msg) (get msg "crypto_suites") (get msg "crypto-suites"))
                    header-str (canonical-rendezvous-header-str caller callee offer-hash epoch burn topic home-node dac-id suites)
                    caller-pub (try (basalt/hex->bytes caller) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                    suite-neg (sealed/negotiate-crypto-suite (or suites [sealed/suite-v1-chacha20poly1305])
                                                             (rendezvous-classical-suites (:crypto-suites state)))
                    valid-sig? (and (:ok? suite-neg)
                                    caller-pub sig-bytes
                                    (crypto/verify caller-pub (fressian/utf8->bytes header-str) sig-bytes))]
                (if-not valid-sig?
                  {:state state :net-envelopes [] :stdout-events []}
                  (let [pol (or (:rendezvous-policy state)
                                {:auto-accept? false :min-burn 0 :price 10 :allowlist #{} :home-node "default-home"})
                        min-burn (long (or (:min-burn pol) 0))
                        allowlist (or (:allowlist pol) #{})
                        rejected-allowlist? (and (seq allowlist) (not (contains? (set allowlist) caller)))
                        rejected-burn? (< burn min-burn)]
                    (if (or rejected-allowlist? rejected-burn?)
                      {:state state :net-envelopes [] :stdout-events []}
                      (let [clean-header (cond-> (select-keys msg [:bitecho/type :type :caller :callee :offer-hash :epoch :burn :topic :home-node :signature :crypto-suites :subnet-id])
                                           (:selected-suite suite-neg) (assoc :selected-suite (:selected-suite suite-neg))
                                           (and wire-dac (:ok? dac-check)) (assoc :dac (:dac dac-check)))
                            caller-pname (pubkey->petname state caller)
                            header-evt (cond-> {"event" "rendezvous-header-received"
                                                "offer_hash" offer-hash
                                                "from" caller
                                                "burn" burn
                                                "topic" topic}
                                         caller-pname (assoc "from_petname" caller-pname))]
                        (if (or (:auto-accept? pol) (:autonomous? state))
                          (let [ack-res (callee-issue-rendezvous-ack state clean-header privkey-bytes)]
                            {:state (:state ack-res)
                             :net-envelopes (:net-envelopes ack-res)
                             :stdout-events [header-evt]})
                          {:state (assoc-in state [:pending-rendezvous offer-hash] clean-header)
                           :net-envelopes []
                           :stdout-events [header-evt]})))))))))))
    (catch #?(:clj Exception :cljs :default) _
      {:state state :net-envelopes [] :stdout-events []})))

(defn- handle-wire-rendezvous-ack
  "Caller receives Phase 1b :rendezvous-ack-voucher wire payload.
   Verifies callee DeliveryAck voucher, derives session keys, establishes active sealed session,
   and emits Phase 2 :rendezvous-reveal (plus any queued initial message)."
  [state msg privkey-bytes]
  (try
    (if-not (and (map? msg)
                 (string? (:caller msg)) (= (normalize-pubkey-hex (:caller msg)) (normalize-pubkey-hex (:pubkey state)))
                 (string? (:callee msg)) (valid-pubkey-hex? (:callee msg))
                 (string? (:offer-hash msg)) (not (str/blank? (:offer-hash msg)))
                 (string? (:callee-x25519 msg)) (not (str/blank? (:callee-x25519 msg)))
                 (string? (:signature msg)) (not (str/blank? (:signature msg)))
                 (integer? (:epoch msg))
                 (map? (:delivery-ack msg)))
      {:state state :net-envelopes [] :stdout-events []}
      (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
            st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
            network-mismatch? (or (and (string? msg-net) (string? st-net)
                                       (not= (str/trim msg-net) (str/trim st-net)))
                                  (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
        (if network-mismatch?
          {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
           :net-envelopes []
           :stdout-events []}
          (let [offer-hash (:offer-hash msg)
                outbound (get-in state [:outbound-rendezvous offer-hash])]
            (if-not (and outbound
                         (= (normalize-pubkey-hex (:callee msg)) (normalize-pubkey-hex (:callee outbound))))
              {:state state :net-envelopes [] :stdout-events []}
              (let [ack (:delivery-ack msg)
                    ack-valid? (and (map? ack)
                                    (= (:offer-hash ack) offer-hash)
                                    (= (normalize-pubkey-hex (:callee ack)) (normalize-pubkey-hex (:callee msg)))
                                    (rendezvous/verify-delivery-ack ack (:callee msg)))
                    ack-sig (str (or (:signature ack) (get ack "signature") ""))
                    callee-x25519 (:callee-x25519 msg)
                    epoch (long (:epoch msg))
                    raw-sel-suite (or (:selected-suite msg) (:suite msg))
                    sel-str (when raw-sel-suite (if (keyword? raw-sel-suite) (name raw-sel-suite) (str raw-sel-suite)))
                    offered-suites (set (map #(if (keyword? %) (name %) (str %))
                                             (rendezvous-classical-suites (:crypto-suites outbound))))
                    suite-valid? (if sel-str
                                   (and (not (sealed/hybrid-suite? sel-str))
                                        (contains? offered-suites sel-str)
                                        (contains? sealed/supported-crypto-suites sel-str))
                                   (contains? offered-suites sealed/suite-v1-chacha20poly1305))
                    effective-suite (or sel-str sealed/suite-v1-chacha20poly1305)
                    ack-str (canonical-rendezvous-ack-str (:caller msg) (:callee msg) offer-hash callee-x25519 epoch ack-sig sel-str)
                    callee-pub (try (basalt/hex->bytes (:callee msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-valid? (and suite-valid?
                                    callee-pub sig-bytes
                                    (crypto/verify callee-pub (fressian/utf8->bytes ack-str) sig-bytes))]
                (if-not (and ack-valid? sig-valid?)
                  {:state state :net-envelopes [] :stdout-events []}
                  (let [session-id (:session-id outbound)
                        callee-eph (try (basalt/hex->bytes callee-x25519) (catch #?(:clj Exception :cljs :default) _ nil))
                        keys (when callee-eph
                               (sealed/derive-session-keys (:caller-x25519-priv outbound) callee-eph
                                                           (:caller outbound) (:callee outbound)
                                                           offer-hash :initiator))]
                    (if-not keys
                      {:state state :net-envelopes [] :stdout-events []}
                      (let [sub-id (str (or (:subnet-id outbound) (:subnet-id state) "global"))
                            reveal-str (canonical-rendezvous-reveal-str session-id (:pubkey state) (:callee outbound)
                                                                        offer-hash (:caller-x25519-pub outbound) (:epoch state))
                            reveal-sig (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes reveal-str)))
                            reveal-payload {:protocol-version current-wire-version
                                            :wire-format current-wire-format
                                            :subnet-id sub-id
                                            :bitecho/type :rendezvous-reveal
                                            :type :rendezvous-reveal
                                            :session-id session-id
                                            :caller (:pubkey state)
                                            :callee (:callee outbound)
                                            :offer-hash offer-hash
                                            :caller-x25519 (:caller-x25519-pub outbound)
                                            :epoch (:epoch state)
                                            :signature reveal-sig}
                            reveal-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload reveal-payload) 500 sub-id)
                            initial-text (:initial-text outbound)
                            [session-with-tx net-envs]
                            (if (and initial-text (not (str/blank? initial-text)))
                              (let [text-bytes (fressian/utf8->bytes initial-text)
                                    seq-num 1
                                    ;; Q5 §4 rendezvous exemption: 2-phase rendezvous uses X25519 without ML-KEM until rendezvous PQC upgrade.
                                    sealed-m (sealed/seal-message (:tx-key keys) seq-num text-bytes (fressian/utf8->bytes session-id) effective-suite)
                                    msg-payload {:protocol-version current-wire-version
                                                 :wire-format current-wire-format
                                                 :subnet-id sub-id
                                                 :bitecho/type :sealed-message
                                                 :session-id session-id
                                                 :sender (:pubkey state)
                                                 :recipient (:callee outbound)
                                                 :epoch (long (or (:epoch outbound) (:epoch state) 0))
                                                 :seq seq-num
                                                 :suite effective-suite
                                                 :nonce (basalt/bytes->hex (:nonce sealed-m))
                                                 :ciphertext (basalt/bytes->hex (:ciphertext sealed-m))}
                                    msg-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload msg-payload) 500 sub-id)]
                                [{:session-id session-id
                                  :peer (:callee outbound)
                                  :role :initiator
                                  :state "open"
                                  :tx-seq seq-num
                                  :acked-seq 0
                                  :rx-high-seq 0
                                  :contiguous-rx-seq 0
                                  :replays-deduped 0
                                  :outbox-evicted 0
                                  :outbox {seq-num {:seq seq-num :msg-payload msg-payload :burn 500 :gossip-env msg-env}}
                                  :outbox-order [seq-num]
                                  :epoch (long (or (:epoch outbound) (:epoch state) 0))
                                  :tx-key (:tx-key keys)
                                  :rx-key (:rx-key keys)
                                  :suite effective-suite
                                  :replay-window (sealed/init-replay-window)}
                                 [reveal-env msg-env]])
                              [{:session-id session-id
                                :peer (:callee outbound)
                                :role :initiator
                                :state "open"
                                :tx-seq 0
                                :acked-seq 0
                                :rx-high-seq 0
                                :contiguous-rx-seq 0
                                :replays-deduped 0
                                :outbox-evicted 0
                                :outbox {}
                                :outbox-order []
                                :epoch (long (or (:epoch outbound) (:epoch state) 0))
                                :tx-key (:tx-key keys)
                                :rx-key (:rx-key keys)
                                :suite effective-suite
                                :replay-window (sealed/init-replay-window)}
                               [reveal-env]])
                            new-state (-> state
                                          (update :outbound-rendezvous dissoc offer-hash)
                                          (assoc-in [:sessions session-id] session-with-tx)
                                          (update :vouchers (fnil conj []) (reduce-kv assoc {} ack)))
                            callee-pname (pubkey->petname state (:callee outbound))
                            est-evt (cond-> {"event" "rendezvous-session-established"
                                             "session_id" session-id
                                             "peer" (:callee outbound)
                                             "offer_hash" offer-hash}
                                      callee-pname (assoc "peer_petname" callee-pname))]
                        {:state new-state
                         :net-envelopes net-envs
                         :stdout-events [est-evt]}))))))))))
    (catch #?(:clj Exception :cljs :default) _
      {:state state :net-envelopes [] :stdout-events []})))

(defn- handle-wire-rendezvous-reveal
  "Callee receives Phase 2 :rendezvous-reveal wire payload.
   Verifies commitment binding of :caller-x25519 against Phase 1 offer-hash,
   verifies caller signature, derives matching keys, and establishes active sealed session."
  [state msg privkey-bytes]
  (try
    (if-not (and (map? msg)
                 (string? (:session-id msg)) (not (str/blank? (:session-id msg)))
                 (string? (:caller msg)) (valid-pubkey-hex? (:caller msg))
                 (string? (:callee msg)) (= (normalize-pubkey-hex (:callee msg)) (normalize-pubkey-hex (:pubkey state)))
                 (string? (:offer-hash msg)) (not (str/blank? (:offer-hash msg)))
                 (string? (:caller-x25519 msg)) (not (str/blank? (:caller-x25519 msg)))
                 (string? (:signature msg)) (not (str/blank? (:signature msg)))
                 (integer? (:epoch msg)))
      {:state state :net-envelopes [] :stdout-events []}
      (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
            st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
            network-mismatch? (or (and (string? msg-net) (string? st-net)
                                       (not= (str/trim msg-net) (str/trim st-net)))
                                  (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
        (if network-mismatch?
          {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
           :net-envelopes []
           :stdout-events []}
          (let [offer-hash (:offer-hash msg)
                pending (get-in state [:pending-rendezvous-accepts offer-hash])]
            (if-not (and pending
                         (= (normalize-pubkey-hex (:caller msg)) (normalize-pubkey-hex (:caller pending))))
              {:state state :net-envelopes [] :stdout-events []}
              (let [caller (:caller msg)
                    callee (:callee msg)
                    caller-x25519 (:caller-x25519 msg)
                    sid (:session-id msg)
                    header (:header pending)
                    expected-sid (compute-session-id caller callee caller-x25519)
                    offer-base {:session-id sid
                                :caller caller
                                :callee callee
                                :caller-ephemeral-pub caller-x25519
                                :epoch (:epoch header)
                                :price (:burn header)
                                :burn (:burn header)
                                :home-node (:home-node header)
                                :crypto-suites (:crypto-suites header)
                                :dac (:dac header)
                                :subnet-id (:subnet-id header)}
                    commitment-valid? (and (= sid expected-sid)
                                           (matching-offer-hash? offer-base state offer-hash))]
                (if-not commitment-valid?
                  {:state state :net-envelopes [] :stdout-events []}
                  (let [reveal-str (canonical-rendezvous-reveal-str sid caller callee offer-hash caller-x25519 (long (:epoch msg)))
                        caller-pub (try (basalt/hex->bytes caller) (catch #?(:clj Exception :cljs :default) _ nil))
                        sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                        sig-valid? (and caller-pub sig-bytes
                                        (crypto/verify caller-pub (fressian/utf8->bytes reveal-str) sig-bytes))]
                    (if-not sig-valid?
                      {:state state :net-envelopes [] :stdout-events []}
                      (let [caller-eph (try (basalt/hex->bytes caller-x25519) (catch #?(:clj Exception :cljs :default) _ nil))
                            keys (when caller-eph
                                   (sealed/derive-session-keys (:callee-x25519-priv pending) caller-eph
                                                               caller callee offer-hash :responder))]
                        (if-not keys
                          {:state state :net-envelopes [] :stdout-events []}
                          (let [session-entry {:session-id sid
                                               :peer caller
                                               :role :responder
                                               :state "open"
                                               :tx-seq 0
                                               :acked-seq 0
                                               :rx-high-seq 0
                                               :contiguous-rx-seq 0
                                               :replays-deduped 0
                                               :outbox-evicted 0
                                               :outbox {}
                                               :outbox-order []
                                               :epoch (long (or (:epoch header) (:epoch state) 0))
                                               :tx-key (:tx-key keys)
                                               :rx-key (:rx-key keys)
                                               :suite (or (:selected-suite pending) (:selected-suite header) (first (:crypto-suites header)) sealed/suite-v1-chacha20poly1305)
                                               :replay-window (sealed/init-replay-window)}
                                new-state (-> state
                                              (update :pending-rendezvous-accepts dissoc offer-hash)
                                              (assoc-in [:sessions sid] session-entry))
                                caller-pname (pubkey->petname state caller)
                                est-evt (cond-> {"event" "rendezvous-session-established"
                                                 "session_id" sid
                                                 "peer" caller
                                                 "offer_hash" offer-hash}
                                          caller-pname (assoc "peer_petname" caller-pname))
                                early-msgs (get-in state [:early-sealed-messages sid] [])
                                state-after-clear (update new-state :early-sealed-messages dissoc sid)
                                [final-state replayed-envs replayed-events]
                                (reduce (fn [[cur-st acc-envs acc-evts] early-msg]
                                          (let [res (handle-wire-sealed-msg cur-st early-msg privkey-bytes)]
                                            [(:state res)
                                             (into acc-envs (:net-envelopes res))
                                             (into acc-evts (:stdout-events res))]))
                                        [state-after-clear [] [est-evt]]
                                        early-msgs)]
                            {:state final-state
                             :net-envelopes replayed-envs
                             :stdout-events replayed-events}))))))))))))
    (catch #?(:clj Exception :cljs :default) _
      {:state state :net-envelopes [] :stdout-events []})))

(defn handle-wire-p2p-offer
  "Handles an incoming wire :p2p-offer envelope, validating sequence and answering or dialing."
  ([state msg]
   (handle-wire-p2p-offer state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [recip (when-let [r (:recipient msg)] (normalize-pubkey-hex r))
           my-pk (normalize-pubkey-hex (:pubkey state))]
       (if (and recip (not= recip my-pk))
         {:state state :net-envelopes [] :stdout-events []}
         (let [sid (:session-id msg)
               session (get-in state [:sessions sid])
               signal-seq (long (or (:signal-seq msg) 0))
               last-seq (max (long (or (get-in session [:p2p :remote-offer-seq]) 0))
                             (long (or (get-in session [:p2p-meta :remote-offer-seq]) 0)))]
           (if (and (pos? signal-seq) (<= signal-seq last-seq))
             {:state (update-in state [:diagnostics :p2p-signal-deduped] (fnil inc 0))
              :net-envelopes []
              :stdout-events []}
             (let [valid-seq? (and (pos? signal-seq) (> signal-seq last-seq))
                   valid-session? (and session (= "open" (:state session)))
                   valid-endpoints? (and (string? (:sender msg))
                                         (string? (:recipient msg))
                                         (= recip my-pk)
                                         (= (normalize-pubkey-hex (:sender msg)) (normalize-pubkey-hex (:peer session))))
                   valid-sig-field? (and (string? (:signature msg)) (not (str/blank? (:signature msg))))]
               (if-not (and valid-session? valid-endpoints? valid-sig-field? valid-seq?)
                 (let [diag-evt {"event" "p2p-signaling-rejected"
                                 "type" (name (or (:type msg) :unknown))
                                 "session_id" (str (or sid ""))}]
                   {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                    :net-envelopes []
                    :stdout-events [diag-evt]})
                 (let [transport (str (or (:transport msg) "udp"))
                       candidates (vec (map str (or (:candidates msg) [])))
                       ice-ufrag (str (or (:ice-ufrag msg) ""))
                       ice-pwd (str (or (:ice-pwd msg) ""))
                       fp (str (or (:fingerprint msg) ""))
                       epoch (long (or (:epoch msg) 0))
                       sig-str (canonical-p2p-signal-str :offer sid (:sender msg) (:recipient msg) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                       sender-pub (try (basalt/hex->bytes (:sender msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                       sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                       sig-valid? (and sender-pub sig-bytes
                                       (crypto/verify sender-pub (fressian/utf8->bytes sig-str) sig-bytes))]
                   (if-not sig-valid?
                     (let [diag-evt {"event" "p2p-signaling-rejected"
                                     "type" (name (or (:type msg) :unknown))
                                     "session_id" (str (or sid ""))}]
                       {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                        :net-envelopes []
                        :stdout-events [diag-evt]})
                     (let [already-connected? (or (true? (get-in session [:p2p :connected?]))
                                                  (= :open (get-in session [:p2p :phase])))
                           effective-sk (or privkey-bytes
                                            (when-let [pk (:privkey state)]
                                              (try (if (bytes? pk) pk (basalt/hex->bytes pk)) (catch #?(:clj Exception :cljs :default) _ nil)))
                                            (when-let [pk-b (get-in state [:identity :privkey-bytes])] pk-b))
                           auto-answer? (or already-connected?
                                            (and (boolean (:autonomous? state))
                                                 (some? effective-sk)))
                           p2p-base (get session :p2p {})
                           pname (pubkey->petname state (:sender msg))
                           evt (cond-> {"event" "p2p-offer-received"
                                        "session_id" sid
                                        "from" (normalize-pubkey-hex (:sender msg))
                                        "transport" transport
                                        "candidates" candidates}
                                 pname (assoc "from_petname" pname))]
                       (if auto-answer?
                         (let [_now-ms (long (or (:now-ms msg) (:epoch state 0)))
                               answer-seq (inc (max (long (or (get-in session [:p2p-meta :local-signal-seq]) (get-in session [:p2p :local-signal-seq]) 0))
                                                    (long (or (:signal-seq msg) 0))))
                               tr (str (or (get-in session [:p2p :local-transport])
                                           (get-in session [:p2p-meta :preferred-transport])
                                           transport
                                           "udp"))
                               incoming-relay-cands (filterv shared-http-relay-candidate? candidates)
                               existing-relay-cands (filterv shared-http-relay-candidate?
                                                             (concat (get-in session [:p2p :local-candidates])
                                                                     (get-in session [:p2p-meta :local-candidates])
                                                                     (get-in session [:p2p-meta :preferred-candidates])
                                                                     (get-in session [:p2p :remote-candidates])
                                                                     (get-in session [:p2p-meta :remote-candidates])))
                               all-relay-cands (vec (distinct (concat incoming-relay-cands existing-relay-cands)))
                               base-cands (->> (or (not-empty (get-in session [:p2p :local-candidates]))
                                                   (not-empty (get-in session [:p2p-meta :local-candidates]))
                                                   (not-empty (get-in session [:p2p-meta :preferred-candidates]))
                                                   (:default-p2p-candidates state []))
                                               (map str)
                                               (remove connect-proxy-candidate?)
                                               vec)
                               cands (if (seq all-relay-cands)
                                       (if (or (empty? base-cands) (every? private-or-mdns-candidate? base-cands))
                                         all-relay-cands
                                         (vec (distinct (concat base-cands all-relay-cands))))
                                       base-cands)
                               ice-u (str (or (get-in session [:p2p :local-ice-ufrag]) (get-in state [:ice-creds :ufrag]) "ufrag"))
                               ice-p (str (or (get-in session [:p2p :local-ice-pwd]) (get-in state [:ice-creds :pwd]) "pwd"))
                               local-fp (str (or (get-in session [:p2p :local-fingerprint]) (:fingerprint state) ""))
                               ep (effective-session-wire-epoch state session)
                               ans-sig-str (canonical-p2p-signal-str :answer sid (:pubkey state) (:sender msg) tr cands ice-u ice-p local-fp ep answer-seq)
                               ans-sig-bytes (when effective-sk (crypto/sign effective-sk (fressian/utf8->bytes ans-sig-str)))
                               ans-sig-hex (when ans-sig-bytes (if (string? ans-sig-bytes) ans-sig-bytes (basalt/bytes->hex ans-sig-bytes)))
                               answer-payload (when ans-sig-hex
                                                {:protocol-version current-wire-version
                                                 :wire-format current-wire-format
                                                 :subnet-id (str (or (:subnet-id session) (:subnet-id state) "global"))
                                                 :bitecho/type :p2p-answer
                                                 :type :p2p-answer
                                                 :session-id sid
                                                 :sender (:pubkey state)
                                                 :recipient (:sender msg)
                                                 :transport tr
                                                 :candidates cands
                                                 :ice-ufrag ice-u
                                                 :ice-pwd ice-p
                                                 :fingerprint local-fp
                                                 :epoch ep
                                                 :signal-seq answer-seq
                                                 :signature ans-sig-hex})
                               burn-fl (effective-signaling-burn-floor state)
                               outer-sub (if (pos? (long burn-fl)) "*" (:subnet-id answer-payload))
                               raw-env (when (and effective-sk answer-payload)
                                         (build-gossip-envelope (:pubkey state) effective-sk (freeze-payload answer-payload) (long burn-fl) outer-sub))
                               env (when raw-env
                                     (assoc raw-env
                                            :p2p-broadcast? true
                                            :p2p-peer (normalize-pubkey-hex (:sender msg))
                                            :p2p-session-id sid))
                               ans-evt {"event" "p2p-offer-answered-while-open"
                                        :event "p2p-offer-answered-while-open"
                                        "session_id" sid
                                        :session_id sid
                                        "to" (normalize-pubkey-hex (:sender msg))
                                        :to (normalize-pubkey-hex (:sender msg))
                                        "signal_seq" answer-seq
                                        :signal_seq answer-seq}
                               p2p-entry (assoc p2p-base
                                                :phase (if already-connected? :open :connecting)
                                                :connected? (boolean already-connected?)
                                                :role :responder
                                                :local-transport tr
                                                :local-candidates cands
                                                :local-ice-ufrag ice-u
                                                :local-ice-pwd ice-p
                                                :local-fingerprint local-fp
                                                :remote-candidates (vec candidates)
                                                :remote-transport transport
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-offer-seq signal-seq
                                                :local-signal-seq answer-seq
                                                :updated-epoch (long (or (:epoch state) 0)))
                               p2p-meta (merge (get session :p2p-meta {})
                                               {:remote-candidates (vec candidates)
                                                :remote-transport transport
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-offer-seq signal-seq
                                                :local-signal-seq answer-seq})
                               local-cands-set (set (concat (get-in session [:p2p :local-candidates])
                                                            (get-in session [:p2p-meta :local-candidates])
                                                            (get-in session [:p2p-meta :preferred-candidates])))
                               {:keys [dialable fallback?]} (filter-p2p-remote-candidates local-cands-set candidates)
                               dialable-candidates dialable
                               new-state (cond-> (-> state
                                                     (assoc-in [:sessions sid :p2p] p2p-entry)
                                                     (assoc-in [:sessions sid :p2p-meta] p2p-meta)
                                                     (update-in [:diagnostics :p2p-offer-answered-while-open] (fnil inc 0)))
                                           fallback? (update-in [:diagnostics :p2p-offer-candidate-self-filter-fallback] (fnil inc 0)))
                               dial-effect (when (seq dialable-candidates)
                                             {:session-id sid
                                              :peer (normalize-pubkey-hex (:sender msg))
                                              :role :responder
                                              :force-redial? true
                                              :transport transport
                                              :remote-candidates dialable-candidates
                                              :remote-ice-ufrag ice-ufrag
                                              :remote-ice-pwd ice-pwd
                                              :remote-fingerprint fp})]
                           (cond-> {:state new-state
                                    :net-envelopes (if env [env] [])
                                    :stdout-events (if already-connected? [ans-evt] [evt ans-evt])}
                             dial-effect (assoc :p2p-dial dial-effect)))
                         (let [p2p-entry (merge p2p-base
                                                {:phase :offer-received
                                                 :connected? false
                                                 :remote-transport transport
                                                 :remote-candidates (vec candidates)
                                                 :remote-ice-ufrag ice-ufrag
                                                 :remote-ice-pwd ice-pwd
                                                 :remote-fingerprint fp
                                                 :remote-offer-seq signal-seq})
                               p2p-meta (merge (get session :p2p-meta {})
                                               {:remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-offer-seq signal-seq})
                               new-state (-> state
                                             (assoc-in [:sessions sid :p2p] p2p-entry)
                                             (assoc-in [:sessions sid :p2p-meta] p2p-meta))]
                           {:state new-state
                            :net-envelopes []
                            :stdout-events [evt]})))))))))))
     (catch #?(:clj Exception :cljs :default) _
       (let [diag-evt {"event" "p2p-signaling-rejected"
                       "type" (name (or (:type msg) :unknown))
                       "session_id" (str (or (:session-id msg) ""))}]
         {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
          :net-envelopes []
          :stdout-events [diag-evt]})))))

(defn- handle-wire-p2p-answer
  [state msg]
  (try
    (let [recip (when-let [r (:recipient msg)] (normalize-pubkey-hex r))
          my-pk (normalize-pubkey-hex (:pubkey state))]
      (if (and recip (not= recip my-pk))
        {:state state :net-envelopes [] :stdout-events []}
        (let [sid (:session-id msg)
              session (get-in state [:sessions sid])
              signal-seq (long (or (:signal-seq msg) 0))
              last-seq (max (long (or (get-in session [:p2p :remote-answer-seq]) 0))
                            (long (or (get-in session [:p2p-meta :remote-answer-seq]) 0)))]
          (if (and (pos? signal-seq) (<= signal-seq last-seq))
            {:state (update-in state [:diagnostics :p2p-signal-deduped] (fnil inc 0))
             :net-envelopes []
             :stdout-events []}
            (let [valid-seq? (and (pos? signal-seq) (> signal-seq last-seq))
                  valid-session? (and session (= "open" (:state session)))
                  valid-endpoints? (and (string? (:sender msg))
                                        (string? (:recipient msg))
                                        (= recip my-pk)
                                        (= (normalize-pubkey-hex (:sender msg)) (normalize-pubkey-hex (:peer session))))
                  valid-sig-field? (and (string? (:signature msg)) (not (str/blank? (:signature msg))))]
              (if-not (and valid-session? valid-endpoints? valid-sig-field? valid-seq?)
                (let [diag-evt {"event" "p2p-signaling-rejected"
                                "type" (name (or (:type msg) :unknown))
                                "session_id" (str (or sid ""))}]
                  {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                   :net-envelopes []
                   :stdout-events [diag-evt]})
                (let [transport (str (or (:transport msg) "udp"))
                      candidates (vec (map str (or (:candidates msg) [])))
                      ice-ufrag (str (or (:ice-ufrag msg) ""))
                      ice-pwd (str (or (:ice-pwd msg) ""))
                      fp (str (or (:fingerprint msg) ""))
                      epoch (long (or (:epoch msg) 0))
                      sig-str (canonical-p2p-signal-str :answer sid (:sender msg) (:recipient msg) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                      sender-pub (try (basalt/hex->bytes (:sender msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                      sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                      sig-valid? (and sender-pub sig-bytes
                                      (crypto/verify sender-pub (fressian/utf8->bytes sig-str) sig-bytes))]
                  (if-not sig-valid?
                    (let [diag-evt {"event" "p2p-signaling-rejected"
                                    "type" (name (or (:type msg) :unknown))
                                    "session_id" (str (or sid ""))}]
                      {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                       :net-envelopes []
                       :stdout-events [diag-evt]})
                    (let [norm-sender (normalize-pubkey-hex (:sender msg))
                          force-redial? (true? (get-in session [:p2p :force-redial?]))
                          already-connected? (and (not force-redial?)
                                                  (or (true? (get-in session [:p2p :connected?]))
                                                      (= :open (get-in session [:p2p :phase]))))
                          local-cands-set (set (concat (get-in session [:p2p :local-candidates])
                                                       (get-in session [:p2p-meta :local-candidates])
                                                       (get-in session [:p2p-meta :preferred-candidates])))
                          {:keys [dialable fallback?]} (filter-p2p-remote-candidates local-cands-set candidates false)
                          dialable-candidates dialable
                          has-candidates? (boolean (seq dialable-candidates))
                          has-local-candidates? (boolean (seq (get-in session [:p2p :local-candidates])))
                          p2p-base (get session :p2p {})
                          pname (pubkey->petname state norm-sender)
                          evt (cond-> {"event" "p2p-answer-received"
                                       "session_id" sid
                                       "peer" norm-sender
                                       "transport" transport
                                       "candidates" candidates}
                                pname (assoc "peer_petname" pname))]
                      (cond
                        already-connected?
                        (let [p2p-entry (assoc p2p-base
                                               :phase :open
                                               :connected? true
                                               :remote-candidates (vec candidates)
                                               :remote-transport transport
                                               :remote-ice-ufrag ice-ufrag
                                               :remote-ice-pwd ice-pwd
                                               :remote-fingerprint fp
                                               :remote-answer-seq signal-seq
                                               :updated-epoch (long (or (:epoch state) 0)))
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (update-in [:diagnostics :p2p-signal-deduped] (fnil inc 0)))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events []
                           :p2p-dial nil})

                        has-candidates?
                        (let [p2p-entry (merge p2p-base
                                               {:phase :connecting
                                                :connected? false
                                                :force-redial? false
                                                :zero-burn? false
                                                :remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-answer-seq signal-seq})
                              new-state (cond-> (-> state
                                                    (assoc-in [:sessions sid :p2p] p2p-entry)
                                                    (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq))
                                          fallback? (update-in [:diagnostics :p2p-answer-candidate-self-filter-fallback] (fnil inc 0)))
                              p2p-dial (cond-> {:session-id sid
                                                :peer norm-sender
                                                :role :initiator
                                                :transport transport
                                                :local-candidates (get-in session [:p2p :local-candidates])
                                                :remote-candidates dialable-candidates
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp}
                                         force-redial? (assoc :force-redial? true))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events [evt]
                           :p2p-dial p2p-dial})

                        has-local-candidates?
                        (let [p2p-entry (merge p2p-base
                                               {:phase (or (get-in session [:p2p :phase]) :offered)
                                                :connected? false
                                                :zero-burn? false
                                                :remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-answer-seq signal-seq})
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (update-in [:diagnostics :p2p-answer-empty-candidates] (fnil inc 0)))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events [evt]
                           :p2p-dial nil})

                        :else
                        (let [p2p-entry (merge p2p-base
                                               {:phase :closed
                                                :connected? false
                                                :zero-burn? false
                                                :error "p2p-dial-failed"
                                                :remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-answer-seq signal-seq})
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (update-in [:diagnostics :p2p-dial-failed] (fnil inc 0)))
                              disconn-evt {"event" "p2p-disconnected"
                                           "session_id" sid
                                           "peer" norm-sender
                                           "reason" "p2p-dial-failed"}]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events [evt disconn-evt]
                           :p2p-dial nil})))))))))))
    (catch #?(:clj Exception :cljs :default) _
      (let [diag-evt {"event" "p2p-signaling-rejected"
                      "type" (name (or (:type msg) :unknown))
                      "session_id" (str (or (:session-id msg) ""))}]
        {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
         :net-envelopes []
         :stdout-events [diag-evt]}))))

(defn- sender-has-open-session?
  "Returns true iff `norm-sender` matches the `:peer` of an open session in `state`."
  [state norm-sender]
  (boolean
   (and (string? norm-sender)
        (some (fn [[_ s]]
                (and (= "open" (:state s))
                     (string? (:peer s))
                     (= norm-sender (normalize-pubkey-hex (:peer s)))))
              (or (:sessions state) {})))))

(defn handle-wire-p2p-hub-relay-guarded
  "BIP-030 Phase 1 guarded P2P hub-relay ingress handler (Rules 2, 4, 5).
   Runs the strict 5-step pre-crypto `defense/evaluate-zero-burn-relay-frame` pipeline
   before forwarding or delivering `:p2p-hub-relay` frames, enforces `HARD-MAX-RELAY-HOPS`
   (forwarding strictly only when `hop-count < max-hops`, Axiom F2), derives per-peer
   source & open-session authentication class when shell transport metadata is absent
   (Axiom F1), increments `:hop-count` on forward, and records counted diagnostics."
  ([state msg privkey-bytes]
   (handle-wire-p2p-hub-relay-guarded state msg privkey-bytes nil))
  ([state msg privkey-bytes opts]
   (try
     (let [opts-map (or opts {})
           def-st (or (:defense state) (defense/init-defense-state))
           norm-sender-hint (when (and (map? msg) (string? (:sender msg)) (valid-pubkey-hex? (:sender msg)))
                              (normalize-pubkey-hex (:sender msg)))
           auth? (if (contains? opts-map :authenticated?)
                   (boolean (:authenticated? opts-map))
                   (sender-has-open-session? state norm-sender-hint))
           t-class (or (:traffic-class opts-map)
                       (if auth? :zero-burn-relay-authenticated :zero-burn-relay-unanchored))
           raw-src-ip (or (:transport-ip opts-map)
                          (:source-ip opts-map)
                          (:remote-addr opts-map)
                          (:source-ip msg)
                          (:transport-ip msg)
                          (:remote-addr msg))
           src-ip (if (and raw-src-ip (not= "unknown-transport" (defense/extract-transport-ip raw-src-ip)))
                    (defense/extract-transport-ip raw-src-ip)
                    (or (when norm-sender-hint (str "peer:" norm-sender-hint))
                        "unknown-peer"))
           raw-len (long (or (:raw-bytes-len opts-map) (:raw-bytes-len msg) (count (pr-str msg))))
           now-ms (long (or (:now-ms opts-map) (:now-ms state) 0))
           active-legs (long (or (:active-relay-legs opts-map)
                                 (count (filter (fn [[_ s]] (get-in s [:p2p :connected?]))
                                                (or (:sessions state) {})))
                                 0))
           decode-fn (fn []
                       (when (and (map? msg)
                                  (string? (:sender msg)) (valid-pubkey-hex? (:sender msg))
                                  (string? (:target-pubkey msg)) (valid-pubkey-hex? (:target-pubkey msg))
                                  (some? (:sealed-envelope msg))
                                  (string? (:signature msg)) (not (str/blank? (:signature msg))))
                         msg))
           verify-sig-fn (fn [m]
                           (let [norm-sender (normalize-pubkey-hex (:sender m))
                                 norm-target (normalize-pubkey-hex (:target-pubkey m))
                                 sub-id (str (or (:subnet-id m) (:subnet-id state) "global"))
                                 sid (str (or (:session-id m) ""))
                                 canonical-str (str "bitecho-p2p-hub-relay-v1|" sub-id "|" norm-sender "|" norm-target "|" sid)
                                 sender-pub (try (basalt/hex->bytes norm-sender) (catch #?(:clj Exception :cljs :default) _ nil))
                                 sig-bytes (try (basalt/hex->bytes (:signature m)) (catch #?(:clj Exception :cljs :default) _ nil))]
                             (boolean (and sender-pub sig-bytes
                                           (crypto/verify sender-pub (fressian/utf8->bytes canonical-str) sig-bytes)))))
           [st-def decision effs]
           (defense/evaluate-zero-burn-relay-frame
            def-st
            {:transport-ip src-ip
             :source-ip src-ip
             :raw-bytes-len raw-len
             :traffic-class t-class
             :authenticated? auth?
             :now-ms now-ms
             :active-relay-legs active-legs
             :self-pubkey (:pubkey state)
             :route (or (:route opts-map) "/p2p/hub-relay")
             :decode-fn decode-fn
             :verify-sig-fn verify-sig-fn})
           state' (assoc state :defense st-def)]
       (if (not= :allow (:action decision))
         (let [reason-kw (or (:reason decision) (:violation decision))
               diag-evt (cond-> {"event" "p2p-signaling-rejected"
                                 "type" (name (or (:type msg) :p2p-hub-relay))
                                 "session_id" (str (or (:session-id msg) ""))
                                 "defense_action" (name (:action decision))}
                          reason-kw (assoc "defense_reason" (name reason-kw)))]
           {:state (-> state'
                       (update-in [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                       (update-in [:diagnostics :p2p-relay-defense-rejected] (fnil inc 0)))
            :net-envelopes []
            :stdout-events [diag-evt]
            :defense-decision decision
            :defense-effects effs})
         (let [norm-target (normalize-pubkey-hex (:target-pubkey msg))]
           (if (= norm-target (normalize-pubkey-hex (:pubkey state')))
             (assoc (handle-wire-payload state' (:sealed-envelope msg) privkey-bytes)
                    :defense-decision decision
                    :defense-effects effs)
             (let [cur-hop (long (or (:hop-count msg) 0))
                   max-hops (defense/effective-max-relay-hops (:policy st-def))]
               (if (>= cur-hop max-hops)
                 (let [[st-hop dec-hop effs-hop]
                       (defense/evaluate-request
                        st-def
                        {:source-id (str "pk:" (or norm-sender-hint "unknown"))
                         :source-pubkey norm-sender-hint
                         :traffic-class t-class
                         :authenticated? auth?
                         :violation :relay-loop-or-ttl
                         :route "/p2p/hub-relay"
                         :now-ms now-ms})
                       hop-diag {:effect :diagnose
                                 :type :diagnose
                                 :reason :relay-loop-or-ttl
                                 :hop-count cur-hop
                                 :max-relay-hops max-hops}
                       diag-evt {"event" "p2p-signaling-rejected"
                                 "type" (name (or (:type msg) :p2p-hub-relay))
                                 "session_id" (str (or (:session-id msg) ""))
                                 "defense_action" (name (if (= :allow (:action dec-hop)) :drop (:action dec-hop)))
                                 "defense_reason" "relay-loop-or-ttl"}]
                   {:state (-> state'
                               (assoc :defense st-hop)
                               (update-in [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                               (update-in [:diagnostics :p2p-relay-defense-rejected] (fnil inc 0)))
                    :net-envelopes []
                    :stdout-events [diag-evt]
                    :defense-decision (assoc dec-hop
                                             :action (if (= :allow (:action dec-hop)) :drop (:action dec-hop))
                                             :violation :relay-loop-or-ttl
                                             :reason :relay-loop-or-ttl)
                    :defense-effects (conj (into (vec effs) effs-hop) hop-diag)})
                 (let [next-hop (inc cur-hop)
                       relay-env (assoc (:sealed-envelope msg)
                                        :p2p-direct? true
                                        :p2p-peer norm-target
                                        :hop-count next-hop)]
                   {:state (update-in state' [:diagnostics :p2p-relayed] (fnil inc 0))
                    :net-envelopes [relay-env]
                    :stdout-events []
                    :defense-decision decision
                    :defense-effects effs})))))))
     (catch #?(:clj Exception :cljs :default) _
       (let [diag-evt {"event" "p2p-signaling-rejected"
                       "type" (name (or (:type msg) :p2p-hub-relay))
                       "session_id" (str (or (:session-id msg) ""))}]
         {:state (update-in state [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
          :net-envelopes []
          :stdout-events [diag-evt]})))))

(defn- verify-p2p-link-bind-msg
  "Verifies a `:p2p-link-bind` wire message signature (`bitecho-p2p-link-bind-v1|<norm-sender>|<sid>`)."
  [msg]
  (when (and (map? msg)
             (= :p2p-link-bind (or (:type msg) (:bitecho/type msg)))
             (string? (:sender msg))
             (valid-pubkey-hex? (:sender msg))
             (string? (:session-id msg))
             (not (str/blank? (:session-id msg)))
             (string? (:signature msg))
             (not (str/blank? (:signature msg))))
    (try
      (let [norm-sender (normalize-pubkey-hex (:sender msg))
            sid (:session-id msg)
            sig-str (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid)
            pub-bytes (basalt/hex->bytes norm-sender)
            sig-bytes (basalt/hex->bytes (:signature msg))]
        (boolean (and pub-bytes sig-bytes
                      (crypto/verify pub-bytes (fressian/utf8->bytes sig-str) sig-bytes))))
      (catch #?(:clj Exception :cljs :default) _ false))))

(defn handle-wire-p2p-link-bind
  "Handles an incoming `:p2p-link-bind` wire envelope (`P-LEG-1`, `BIP-030` F3).
   Guards link-bind ingress through `defense/evaluate-request` (tracking strikes/bans on
   forged/unmatched link-bind frames) and transitions the session's P2P leg to `:open`
   (`:connected? true`, `:zero-burn? true`) only if defense allows, the signature is valid,
   and `:sender` matches the open session's `:peer`."
  ([state msg]
   (handle-wire-p2p-link-bind state msg nil nil))
  ([state msg privkey-bytes]
   (handle-wire-p2p-link-bind state msg privkey-bytes nil))
  ([state msg privkey-bytes opts]
   (let [opts-map (or opts {})
         sid (or (:session-id msg) (get msg "session_id"))
         raw-sender (or (:sender msg) (get msg "sender"))
         norm-sender (when (and (string? raw-sender) (valid-pubkey-hex? raw-sender))
                       (normalize-pubkey-hex raw-sender))
         sess (when (and sid (string? sid)) (get-in state [:sessions sid]))
         expected-peer (when sess (normalize-pubkey-hex (:peer sess)))
         known-session-peer? (boolean (and (some? sess)
                                           (= "open" (:state sess))
                                           (some? norm-sender)
                                           (= norm-sender expected-peer)))
         valid? (and known-session-peer? (verify-p2p-link-bind-msg msg))
         def-st (or (:defense state) (defense/init-defense-state))
         raw-src-ip (or (:transport-ip opts-map)
                        (:source-ip opts-map)
                        (:remote-addr opts-map)
                        (:source-ip msg)
                        (:transport-ip msg))
         src-id (if (and raw-src-ip (not= "unknown-transport" (defense/extract-transport-ip raw-src-ip)))
                  (defense/extract-transport-ip raw-src-ip)
                  (or (when norm-sender (str "peer:" norm-sender))
                      "unknown-peer"))
         t-class (if known-session-peer? :p2p-session :zero-burn-relay-unanchored)
         now-ms (long (or (:now-ms opts-map) (:now-ms msg) (:now-ms state) 0))
         [st-def dec-def effs-def] (defense/evaluate-request
                                    def-st
                                    {:source-id src-id
                                     :source-pubkey norm-sender
                                     :traffic-class t-class
                                     :authenticated? valid?
                                     :violation (when-not valid? :invalid-sig)
                                     :route "/p2p/link-bind"
                                     :now-ms now-ms})
         state' (assoc state :defense st-def)]
     (if (and valid? (= :allow (:action dec-def)))
       (let [tr (str (or (:transport msg)
                         (get-in sess [:p2p :remote-transport])
                         (get-in sess [:p2p :local-transport])
                         "https"))]
         (assoc (exec-p2p-channel-state state'
                                        {"cmd" "p2p-channel-state"
                                         "session_id" sid
                                         "connected" true
                                         "transport" tr}
                                        privkey-bytes)
                :defense-decision dec-def
                :defense-effects effs-def))
       (let [diag-evt {"event" "diagnostic"
                       "reason" "p2p-link-bind-rejected"
                       "session_id" (str (or sid ""))
                       "defense_action" (name (:action dec-def))}]
         {:state (-> state'
                     (update-in [:diagnostics :p2p-link-bind-rejected] (fnil inc 0))
                     (update-in [:diagnostics :p2p-signaling-rejected] (fnil inc 0))
                     (update-in [:diagnostics :p2p-relay-defense-rejected] (fnil inc 0)))
          :net-envelopes []
          :stdout-events [diag-evt]
          :defense-decision dec-def
          :defense-effects effs-def})))))

(defn handle-wire-broadcast
  "Processes an incoming broadcast gossip message across both map and wire-unpacked formats."
  ([state msg]
   (handle-wire-broadcast state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [raw-sender (or (:sender msg) (:from msg) (get msg "sender") (get msg "from"))
           raw-seq (or (:seq msg) (get msg "seq"))
           parsed-seq (when raw-seq (parse-long-safe raw-seq nil))
           raw-msg-id (or (:msg-id msg) (:msg_id msg) (get msg "msg-id") (get msg "msg_id"))
           raw-text (or (:text msg) (get msg "text") (:message msg) (get msg "message"))
           raw-sig (or (:signature msg) (:sig msg) (get msg "signature") (get msg "sig"))
           raw-sub (or (:subnet-id msg) (:subnet_id msg) (get msg "subnet-id") (get msg "subnet_id"))
           raw-epoch (or (:epoch msg) (get msg "epoch"))]
       (if-not (and (string? raw-sender) (valid-pubkey-hex? raw-sender)
                    (integer? parsed-seq) (pos? (long parsed-seq))
                    (string? raw-msg-id) (not (str/blank? raw-msg-id))
                    (string? raw-text) (not (str/blank? raw-text))
                    (string? raw-sig) (not (str/blank? raw-sig)))
         (let [evt {"event" "broadcast-rejected"
                    "reason" "broadcast-malformed"
                    "local_epoch" (long (or (:epoch state) 0))}]
           {:state (-> state
                       (update-in [:diagnostics :broadcast-malformed] (fnil inc 0))
                       (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                       (record-suppression :broadcast-malformed))
            :net-envelopes []
            :stdout-events [evt]})
         (let [norm-sender (normalize-pubkey-hex raw-sender)
               seq-num (long parsed-seq)
               msg-id raw-msg-id
               text raw-text
               sub-id (str (or raw-sub (:subnet-id state) "global"))
               epoch (long (or (when raw-epoch (parse-long-safe raw-epoch nil)) (:epoch state) 0))
               wire-dac (or (:dac msg) (get msg "dac"))
               dac-id (when (map? wire-dac) (or (:dac-id wire-dac) (get wire-dac "dac_id") (get wire-dac "dac-id")))
               expected-msg-id (compute-broadcast-msg-id sub-id norm-sender seq-num text)
               sig-str (canonical-broadcast-str sub-id norm-sender seq-num msg-id text epoch dac-id)
               sender-pub (try (basalt/hex->bytes norm-sender) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-bytes (try (basalt/hex->bytes raw-sig) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-valid? (and (= msg-id expected-msg-id)
                               sender-pub sig-bytes
                               (crypto/verify sender-pub (fressian/utf8->bytes sig-str) sig-bytes))
               trusted-anchors (into #{} (concat (:trusted-dac-anchors state) (get-in state [:account :trusted-dac-anchors])))
               requires-dac? (boolean (seq trusted-anchors))
               dac-check (when (and sig-valid? (map? wire-dac))
                           (verify-dac wire-dac {:expected-agent-pubkey norm-sender
                                                 :current-epoch (:epoch state)
                                                 :revoked-dac-ids (:revoked-dacs state)
                                                 :required-scope "broadcast"}))
               dac-anchor (when (map? wire-dac)
                            (or (get-in dac-check [:dac :anchor-pubkey])
                                (:anchor-pubkey wire-dac)
                                (get wire-dac "anchor_pubkey")
                                (get wire-dac "anchor-pubkey")))
               dac-valid? (cond
                            (nil? wire-dac) (not requires-dac?)
                            (not (map? wire-dac)) false
                            (not (:ok? dac-check)) false
                            requires-dac? (contains? trusted-anchors (normalize-pubkey-hex dac-anchor))
                            :else true)]
           (cond
             (not sig-valid?)
             (let [evt {"event" "broadcast-rejected"
                        "reason" "broadcast-sig-invalid"
                        "subnet_id" sub-id
                        "from" norm-sender
                        "seq" seq-num
                        "msg_id" msg-id
                        "local_epoch" (long (or (:epoch state) 0))}]
               {:state (-> state
                           (update-in [:diagnostics :broadcast-sig-invalid] (fnil inc 0))
                           (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                           (record-suppression :broadcast-sig-invalid))
                :net-envelopes []
                :stdout-events [evt]})

             (and requires-dac? (nil? wire-dac))
             (let [evt {"event" "broadcast-rejected"
                        "reason" "dac-required-missing"
                        "subnet_id" sub-id
                        "from" norm-sender
                        "seq" seq-num
                        "msg_id" msg-id
                        "local_epoch" (long (or (:epoch state) 0))}]
               {:state (-> state
                           (update-in [:diagnostics :broadcast-dac-missing] (fnil inc 0))
                           (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                           (record-suppression :dac-required-missing))
                :net-envelopes []
                :stdout-events [evt]})

             (and (some? wire-dac) (or (not (map? wire-dac)) (not dac-valid?)))
             (let [dac-err (cond
                             (not (map? wire-dac)) "malformed-dac-not-a-map"
                             (not (:ok? dac-check)) (str (or (:error dac-check) "dac-verification-failed"))
                             :else "untrusted-dac-anchor")
                   evt (cond-> {"event" "broadcast-rejected"
                                "reason" "broadcast-dac-invalid"
                                "subnet_id" sub-id
                                "from" norm-sender
                                "seq" seq-num
                                "msg_id" msg-id
                                "local_epoch" (long (or (:epoch state) 0))
                                "dac_error" dac-err}
                         dac-id (assoc "dac_id" (str dac-id))
                         dac-anchor (assoc "anchor_pubkey" (str dac-anchor)))]
               {:state (-> state
                           (update-in [:diagnostics :broadcast-dac-invalid] (fnil inc 0))
                           (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                           (record-suppression :broadcast-dac-invalid))
                :net-envelopes []
                :stdout-events [evt]})

             :else
             (let [dedup-key [norm-sender seq-num msg-id]
                   seen (:broadcast-seen state #{})]
               (if (contains? seen dedup-key)
                 {:state (-> state
                             (update-in [:diagnostics :broadcast-duplicates-dropped] (fnil inc 0))
                             (record-suppression :duplicate-replay))
                  :net-envelopes []
                  :stdout-events []}
                 (let [pname (pubkey->petname state norm-sender)
                       b-entry (cond-> {:type :broadcast
                                        :from norm-sender
                                        :seq seq-num
                                        :broadcast-seq seq-num
                                        :msg-id msg-id
                                        :msg_id msg-id
                                        "msg_id" msg-id
                                        :text text
                                        :subnet-id sub-id
                                        :subnet_id sub-id
                                        "subnet_id" sub-id
                                        :epoch epoch
                                        :broadcast? true}
                                 pname (assoc :from_petname pname "from_petname" pname))
                       evt (cond-> {"event" "broadcast-received"
                                    "subnet_id" sub-id
                                    "from" norm-sender
                                    "seq" seq-num
                                    "broadcast_seq" seq-num
                                    "msg_id" msg-id
                                    "text" text}
                             pname (assoc "from_petname" pname))
                       open-p2p-peers (->> (:sessions state)
                                           (keep (fn [[sid s]]
                                                   (when (and (= "open" (:state s))
                                                              (true? (get-in s [:p2p :connected?]))
                                                              (not= (normalize-pubkey-hex (:peer s)) norm-sender))
                                                     {:peer (normalize-pubkey-hex (:peer s))
                                                      :session-id sid})))
                                           (distinct)
                                           vec)
                       relay-pub (or (:pubkey state) norm-sender)
                       relay-payload (cond-> msg
                                       wire-dac (assoc :dac wire-dac))
                       relay-envs (mapv (fn [target]
                                          (assoc (build-gossip-envelope relay-pub privkey-bytes (freeze-payload relay-payload) 0 sub-id)
                                                 :p2p-direct? true
                                                 :p2p-peer (:peer target)
                                                 :p2p-session-id (:session-id target)))
                                        open-p2p-peers)
                       new-state (-> state
                                     (record-broadcast-seen dedup-key)
                                     (update :broadcast-inbox append-bounded-inbox b-entry)
                                     (update-in [:diagnostics :p2p-relayed] (fnil + 0) (count relay-envs)))]
                   {:state new-state
                    :net-envelopes relay-envs
                    :stdout-events [evt]})))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state (update-in state [:diagnostics :broadcast-rejected] (fnil inc 0))
        :net-envelopes []
        :stdout-events []}))))

(def ^:private max-pending-encrypted-broadcasts-per-subnet 64)

(defn- encrypted-broadcast-pending-key
  [msg]
  [(normalize-pubkey-hex (or (:sender msg) (get msg "sender")))
   (parse-long-safe (or (:seq msg) (get msg "seq")) 0)
   (str (or (:ct msg) (get msg "ct") ""))])

(defn- append-bounded-pending-encrypted
  [state sub-key msg]
  (let [existing (vec (or (get-in state [:pending-encrypted-broadcasts sub-key]) []))
        pk (encrypted-broadcast-pending-key msg)
        already? (some #(= pk (encrypted-broadcast-pending-key %)) existing)]
    (if already?
      state
      (let [appended (conj existing msg)
            trimmed (if (> (count appended) max-pending-encrypted-broadcasts-per-subnet)
                      (subvec appended (- (count appended) max-pending-encrypted-broadcasts-per-subnet))
                      appended)]
        (assoc-in state [:pending-encrypted-broadcasts sub-key] trimmed)))))

(defn handle-wire-encrypted-broadcast
  "Processes an incoming BIP B `:p2p-encrypted-broadcast` envelope without flipping `:reject-cleartext?`.
   Enforces `T-ENC-2` strict ordering via `sb/open-subnet-broadcast`: validates outer shape, bounds,
   min-key-epoch, and outer signature BEFORE invoking keyring lookup, AEAD decryption, dedup, or
   bounded `:http/fetch-keybox-bundle` planning."
  ([state msg]
   (handle-wire-encrypted-broadcast state msg nil nil))
  ([state msg privkey-bytes]
   (handle-wire-encrypted-broadcast state msg privkey-bytes nil))
  ([state msg _privkey-bytes opts]
   (try
     (let [kr (or (:keybox-keyring state) (sb/init-keybox-keyring-state))
           raw-sub (or (:subnet-id msg) (:subnet_id msg) (get msg "subnet-id") (get msg "subnet_id")
                       (:subnet-id state) "global")
           eff-sub (str raw-sub)
           sub-key (str/lower-case (str/trim eff-sub))
           min-k-ep (or (get-in kr [:subnets sub-key :min-key-epoch])
                        (get-in kr [:subnets eff-sub :min-key-epoch]))
           resolved-atom (atom nil)
           open-opts (cond-> {:key-resolver (fn [sid ep]
                                              (let [r (sb/resolve-decrypt-epoch-key kr sid ep)]
                                                (reset! resolved-atom r)
                                                (when (:ok? r)
                                                  (:epoch-master-key r))))
                              :require-pqc? (boolean (or (:require-pqc? opts) (:require-pqc? state)))}
                       (some? min-k-ep) (assoc :min-key-epoch min-k-ep))
           open-res (sb/open-subnet-broadcast msg open-opts)]
       (if (:ok? open-res)
         (let [inner (:inner open-res)
               norm-sender (normalize-pubkey-hex (:sender inner))
               seq-num (long (:seq inner))
               text (str (:text inner))
               msg-id (str (or (:msg-id inner)
                               (compute-broadcast-msg-id eff-sub norm-sender seq-num text)))
               epoch (long (or (parse-long-safe (or (:epoch msg) (get msg "epoch")) nil)
                               (:inner-epoch inner)
                               (:epoch state)
                               0))
               key-ep (long (or (parse-long-safe (or (:key-epoch msg) (get msg "key-epoch") (get msg "key_epoch")) 1) 1))
               suite-id (or (:suite-id msg) (get msg "suite-id") (get msg "suite_id") sb/mti-cipher-suite)
               wire-dac (or (:dac msg) (get msg "dac"))
               dac-id (when (map? wire-dac) (or (:dac-id wire-dac) (get wire-dac "dac_id") (get wire-dac "dac-id")))
               trusted-anchors (into #{} (concat (:trusted-dac-anchors state) (get-in state [:account :trusted-dac-anchors])))
               requires-dac? (boolean (seq trusted-anchors))
               dac-check (when (map? wire-dac)
                           (verify-dac wire-dac {:expected-agent-pubkey norm-sender
                                                 :current-epoch (:epoch state)
                                                 :revoked-dac-ids (:revoked-dacs state)
                                                 :required-scope "broadcast"}))
               dac-anchor (when (map? wire-dac)
                            (or (get-in dac-check [:dac :anchor-pubkey])
                                (:anchor-pubkey wire-dac)
                                (get wire-dac "anchor_pubkey")
                                (get wire-dac "anchor-pubkey")))
               dac-valid? (cond
                            (nil? wire-dac) (not requires-dac?)
                            (not (map? wire-dac)) false
                            (not (:ok? dac-check)) false
                            requires-dac? (contains? trusted-anchors (normalize-pubkey-hex dac-anchor))
                            :else true)]
           (cond
             (and requires-dac? (nil? wire-dac))
             (let [evt {"event" "broadcast-rejected"
                        "reason" "dac-required-missing"
                        "subnet_id" eff-sub
                        "from" norm-sender
                        "seq" seq-num
                        "msg_id" msg-id
                        "local_epoch" (long (or (:epoch state) 0))}]
               {:state (-> state
                           (update-in [:diagnostics :broadcast-dac-missing] (fnil inc 0))
                           (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                           (record-suppression :dac-required-missing))
                :response {"ok" false "error" "dac-required-missing"}
                :net-envelopes []
                :stdout-events [evt]})

             (and (some? wire-dac) (or (not (map? wire-dac)) (not dac-valid?)))
             (let [dac-err (cond
                             (not (map? wire-dac)) "malformed-dac-not-a-map"
                             (not (:ok? dac-check)) (str (or (:error dac-check) "dac-verification-failed"))
                             :else "untrusted-dac-anchor")
                   evt (cond-> {"event" "broadcast-rejected"
                                "reason" "broadcast-dac-invalid"
                                "subnet_id" eff-sub
                                "from" norm-sender
                                "seq" seq-num
                                "msg_id" msg-id
                                "local_epoch" (long (or (:epoch state) 0))
                                "dac_error" dac-err}
                         dac-id (assoc "dac_id" (str dac-id))
                         dac-anchor (assoc "anchor_pubkey" (str dac-anchor)))]
               {:state (-> state
                           (update-in [:diagnostics :broadcast-dac-invalid] (fnil inc 0))
                           (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                           (record-suppression :broadcast-dac-invalid))
                :response {"ok" false "error" "broadcast-dac-invalid"}
                :net-envelopes []
                :stdout-events [evt]})

             :else
             (let [dres (sb/dedup-encrypted-broadcast (or (:encrypted-broadcast-dedup state) {}) msg)]
               (if (:duplicate? dres)
                 {:state (-> state
                             (assoc :encrypted-broadcast-dedup (:state dres))
                             (update-in [:diagnostics :broadcast-duplicates-dropped] (fnil inc 0))
                             (record-suppression :duplicate-replay))
                  :response {"ok" true "duplicate" true}
                  :net-envelopes []
                  :stdout-events []}
                 (let [pname (pubkey->petname state norm-sender)
                       b-entry (cond-> {:type :broadcast
                                        :from norm-sender
                                        :seq seq-num
                                        :broadcast-seq seq-num
                                        :msg-id msg-id
                                        :msg_id msg-id
                                        "msg_id" msg-id
                                        :text text
                                        :subnet-id eff-sub
                                        :subnet_id eff-sub
                                        "subnet_id" eff-sub
                                        :epoch epoch
                                        :broadcast? true
                                        :encrypted? true
                                        :key-epoch key-ep
                                        :suite-id suite-id}
                                 pname (assoc :from_petname pname "from_petname" pname))
                       evt (cond-> {"event" "broadcast-received"
                                    "subnet_id" eff-sub
                                    "from" norm-sender
                                    "seq" seq-num
                                    "broadcast_seq" seq-num
                                    "msg_id" msg-id
                                    "text" text
                                    "encrypted" true
                                    "key_epoch" key-ep
                                    "suite_id" (str suite-id)}
                             pname (assoc "from_petname" pname))
                       new-state (-> state
                                     (assoc :encrypted-broadcast-dedup (:state dres))
                                     (update :broadcast-inbox append-bounded-inbox b-entry))]
                   {:state new-state
                    :response {"ok" true "encrypted" true "subnet_id" eff-sub "seq" seq-num "msg_id" msg-id}
                    :net-envelopes []
                    :stdout-events [evt]})))))
         (let [resolved @resolved-atom
               missing-key? (and (some? resolved)
                                 (or (= :missing-epoch-key (get-in resolved [:diagnose :detail]))
                                     (= :missing-epoch-key (get-in open-res [:diagnose :detail]))))]
           (if missing-key?
             (let [key-ep (long (or (parse-long-safe (or (:key-epoch msg) (get msg "key-epoch") (get msg "key_epoch")) 1) 1))
                   now-ms (long (or (:now-ms opts) (:now-ms state) 0))
                   skip-fetch? (boolean (:skip-keybox-fetch? opts))
                   admit-res (when-not skip-fetch?
                               (sb/admit-keybox-fetch kr eff-sub key-ep true now-ms))
                   next-kr (if skip-fetch? kr (:state admit-res))
                   prev-rl (long (or (get-in kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                   next-rl (long (or (get-in next-kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                   rl-delta (max 0 (- next-rl prev-rl))
                   fetch-effs (if (and (not skip-fetch?) (:admitted? admit-res))
                                [{:effect :http/fetch-keybox-bundle
                                  :subnet-id eff-sub
                                  :key-epoch key-ep
                                  :path (sb/keybox-bundle-path eff-sub key-ep)
                                  :min-key-epoch min-k-ep}]
                                [])
                   diag-evt {"event" "diagnostic"
                             "reason" "encrypted-broadcast-missing-key"
                             "subnet_id" eff-sub
                             "key_epoch" key-ep}
                   next-state (-> state
                                  (assoc :keybox-keyring next-kr)
                                  (update-in [:keybox-known-epochs sub-key]
                                             (fn [prev]
                                               {:key-epoch (max (long (or (:key-epoch prev) 0)) key-ep)
                                                :min-key-epoch (max (long (or (:min-key-epoch prev) 1))
                                                                    (long (or min-k-ep 1)))}))
                                  (update-in [:diagnostics :encrypted-broadcast-decrypt-failed] (fnil inc 0))
                                  (cond-> (pos? rl-delta)
                                    (update-in [:diagnostics :keybox-fetch-rate-limited] (fnil + 0) rl-delta))
                                  (append-bounded-pending-encrypted sub-key msg))]
               {:state next-state
                :response {"ok" false "error" "missing-epoch-key" "pending" true}
                :net-envelopes []
                :stdout-events [diag-evt]
                :effects fetch-effs})
             (let [err-kw (or (when (map? resolved) (:error resolved))
                              (:error open-res)
                              :encrypted-broadcast-decrypt-failed)
                   diag-kw (case err-kw
                             :broadcast-sig-invalid :broadcast-sig-invalid
                             :encrypted-broadcast-epoch-revoked :encrypted-broadcast-epoch-revoked
                             :broadcast-malformed :broadcast-malformed
                             :encrypted-broadcast-decrypt-failed)
                   evt {"event" "broadcast-rejected"
                        "reason" (name err-kw)
                        "subnet_id" eff-sub
                        "local_epoch" (long (or (:epoch state) 0))}
                   next-state (-> state
                                  (update-in [:diagnostics diag-kw] (fnil inc 0))
                                  (cond-> (not= err-kw diag-kw)
                                    (update-in [:diagnostics err-kw] (fnil inc 0)))
                                  (update-in [:diagnostics :broadcast-rejected] (fnil inc 0))
                                  (record-suppression err-kw))]
               {:state next-state
                :response {"ok" false "error" (name err-kw)}
                :net-envelopes []
                :stdout-events [evt]
                :effects []})))))
     (catch #?(:clj Exception :cljs :default) _
       {:state (-> state
                   (update-in [:diagnostics :encrypted-broadcast-decrypt-failed] (fnil inc 0))
                   (update-in [:diagnostics :broadcast-rejected] (fnil inc 0)))
        :response {"ok" false "error" "encrypted-broadcast-decrypt-failed"}
        :net-envelopes []
        :stdout-events []
        :effects []}))))

(defn resolve-keybox-trusted-stewards
  "FIX-KEYBOX-TRUSTED-STEWARDS-BOOTSTRAP-FALLBACK (Pure Sans-IO):
   Resolves trusted BIP B epoch keybox steward principals and quorum threshold from
   light-node `state` with strict precedence:
   1. Explicit `[:bootstrap :stewards]` (non-empty)
   2. Signed W4_MS bootstrap quorum `[:bootstrap :principal-proof :multisig-descriptor]`
      (`{:members [...] :threshold k}`)
   3. Subnet policy stewards `[:subnet-policies <sub-key> :stewards]`
   Returns `{:trusted-stewards [...] :threshold k}` (omitting `:threshold` when not specified)
   or `{}` when no stewards are configured (so `sb/verify-epoch-keybox-bundle` fails closed)."
  [state eff-sub]
  (let [norm-list (fn [xs]
                    (into []
                          (keep (fn [x]
                                  (when (some? x)
                                    (let [s (str/trim (str x))]
                                      (when-not (str/blank? s) s)))))
                          (or xs [])))
        sub-key (when (string? eff-sub) (str/lower-case (str/trim eff-sub)))
        boot (:bootstrap state)
        boot-stewards (norm-list (or (:stewards boot) (get boot "stewards")))
        ms-desc (or (get-in boot [:principal-proof :multisig-descriptor])
                    (get-in boot ["principal-proof" "multisig-descriptor"]))
        ms-members (norm-list (or (:members ms-desc) (get ms-desc "members")))
        ms-thresh (parse-long-safe (or (:threshold ms-desc) (get ms-desc "threshold")) nil)
        pol-stewards (when sub-key
                       (norm-list (or (get-in state [:subnet-policies sub-key :stewards])
                                      (get-in state [:subnet-policies eff-sub :stewards]))))]
    (cond
      (seq boot-stewards)
      (let [t (parse-long-safe (or (:steward-threshold boot) (get boot "steward-threshold")) nil)]
        (cond-> {:trusted-stewards boot-stewards}
          (and (integer? t) (pos? t)) (assoc :threshold t)))

      (seq ms-members)
      (cond-> {:trusted-stewards ms-members}
        (and (integer? ms-thresh) (pos? ms-thresh)) (assoc :threshold ms-thresh))

      (seq pol-stewards)
      {:trusted-stewards pol-stewards}

      :else {})))

(defn commit-keybox-bundle-fetch-outcome
  "Commits the result of a bounded `:http/fetch-keybox-bundle` side effect via
   `sb/apply-verified-keybox-bundle`, then retries pending encrypted broadcasts for the subnet."
  [state eff outcome]
  (if-not (true? (:ok? outcome))
    (let [err-kw (or (:error outcome) :keybox-bundle-fetch-failed)]
      {:ok? false
       :error err-kw
       :state (-> state
                  (update-in [:diagnostics :keybox-bundle-fetch-failed] (fnil inc 0))
                  (record-suppression :keybox-bundle-fetch-failed))
       :stdout-events []
       :net-envelopes []
       :effects []})
    (let [eff-sub (str (or (:subnet-id eff) (:subnet-id outcome) (:subnet-id state) ""))
          sub-key (str/lower-case (str/trim eff-sub))
          eff-key-ep (parse-long-safe (or (:key-epoch eff) (:key-epoch outcome)) nil)
          kr0 (or (:keybox-keyring state) (sb/init-keybox-keyring-state))
          raw-mkeys (or (:member-keys outcome)
                        (:kem-member-keys outcome)
                        (:kem-member-keys eff)
                        (:kem-member-keys state))
          mkeys (if (and (map? raw-mkeys)
                         (nil? (:member-id raw-mkeys))
                         (string? (:pubkey state))
                         (not (str/blank? (:pubkey state))))
                  (assoc raw-mkeys :member-id (:pubkey state))
                  raw-mkeys)
          raw-bundle (or (:bundle outcome)
                         (when-let [bs (:body-bytes outcome)]
                           (try (let [s (fressian/bytes->utf8 bs)] (edn/read-string s))
                                (catch #?(:clj Exception :cljs :default) _ nil)))
                         (when-let [s (:body-str outcome)]
                           (try (edn/read-string s)
                                (catch #?(:clj Exception :cljs :default) _ nil))))
          derived-stewards (resolve-keybox-trusted-stewards state eff-sub)
          caller-vopts (let [vo (or (:verify-opts outcome) {})]
                         (cond-> vo
                           (and (contains? vo :trusted-stewards) (empty? (:trusted-stewards vo)))
                           (dissoc :trusted-stewards)))
          use-derived? (not (seq (:trusted-stewards caller-vopts)))
          vopts (merge (cond-> {:subnet-id eff-sub}
                         (seq (:trusted-directory-pubkeys state))
                         (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys state))
                         (and use-derived? (seq (:trusted-stewards derived-stewards)))
                         (assoc :trusted-stewards (:trusted-stewards derived-stewards))
                         (and use-derived? (some? (:threshold derived-stewards)))
                         (assoc :threshold (:threshold derived-stewards)))
                       caller-vopts)
          apply-res (sb/apply-verified-keybox-bundle kr0 raw-bundle mkeys vopts)]
      (if-not (:ok? apply-res)
        {:ok? false
         :error (or (:error apply-res) :keybox-bundle-verify-failed)
         :diagnose (:diagnose apply-res)
         :state (-> state
                    (assoc :keybox-keyring (or (:state apply-res) kr0))
                    (update-in [:diagnostics :keybox-bundle-verify-failed] (fnil inc 0))
                    (record-suppression :keybox-bundle-verify-failed))
         :stdout-events []
         :net-envelopes []
         :effects []}
        (let [purged (long (or (:purged-count apply-res) 0))
              next-kr (:state apply-res)
              sub-kr (get-in next-kr [:subnets sub-key])
              committed-ep (long (or (parse-long-safe (or (:current-key-epoch sub-kr) eff-key-ep) 1) 1))
              committed-min (long (or (parse-long-safe (:min-key-epoch sub-kr) 1) 1))
              prev-known (get-in state [:keybox-known-epochs sub-key])
              prev-ep (long (or (parse-long-safe (:key-epoch prev-known) 0) 0))
              prev-min (long (or (parse-long-safe (:min-key-epoch prev-known) 1) 1))
              st1 (-> state
                      (assoc :keybox-keyring next-kr)
                      (assoc-in [:keybox-known-epochs sub-key]
                                {:key-epoch (max prev-ep committed-ep)
                                 :min-key-epoch (max prev-min committed-min)})
                      (cond-> (pos? purged)
                        (update-in [:diagnostics :keybox-purged-on-revocation] (fnil + 0) purged)))
              pending (vec (or (get-in st1 [:pending-encrypted-broadcasts sub-key]) []))
              st2 (update st1 :pending-encrypted-broadcasts dissoc sub-key)
              replay-now (long (or (:now-ms outcome) (:now-ms vopts) (:now-ms state) 0))
              reduced (reduce
                       (fn [{:keys [st evts effs delivered]} p-msg]
                         (let [res (handle-wire-encrypted-broadcast
                                    st p-msg nil {:now-ms replay-now :skip-keybox-fetch? true})
                               ok-del? (true? (get-in res [:response "ok"]))
                               still-miss? (= "missing-epoch-key" (get-in res [:response "error"]))
                               p-ep (parse-long-safe (or (:key-epoch p-msg) (get p-msg "key-epoch") (get p-msg "key_epoch")) nil)
                               next-st (if (and still-miss? (some? eff-key-ep) (= p-ep eff-key-ep))
                                         (update-in (:state res) [:pending-encrypted-broadcasts sub-key]
                                                    (fn [v]
                                                      (let [pk (encrypted-broadcast-pending-key p-msg)]
                                                        (vec (remove #(= pk (encrypted-broadcast-pending-key %)) (or v []))))))
                                         (:state res))]
                           {:st next-st
                            :evts (if ok-del? (into evts (:stdout-events res)) evts)
                            :effs (into effs (or (:effects res) []))
                            :delivered (if (and ok-del? (not (get-in res [:response "duplicate"])))
                                         (inc delivered)
                                         delivered)}))
                       {:st st2 :evts [] :effs [] :delivered 0}
                       pending)
              st-final (enqueue-actionable-events (:st reduced) (:evts reduced))]
          {:ok? true
           :state st-final
           :delivered-count (:delivered reduced)
           :stdout-events (:evts reduced)
           :net-envelopes []
           :effects (:effs reduced)})))))

(defn handle-wire-chain-state-snapshot
  "Handles incoming validator :chain-state-snapshot over wire.
   Verifies against epoch-indexed trusted validators (`trusted-validators-for-epoch`, BIP-026 P2.3)
   and min finalized epoch. Buffers snapshot in :chain-state-snapshots, prunes stale snapshots, and applies
   ONLY when verified BFT quorum is reached across trusted validators."
  [state msg]
  (let [snap-ep (long (or (:finalized-epoch msg)
                          (get msg "finalized-epoch")
                          (get msg "finalized_epoch")
                          (get-in state [:account :finalized-epoch])
                          0))
        trusted (trusted-validators-for-epoch state snap-ep)
        curr-gen (long (or (:network-generation state) 1))
        min-fin-ep (long (or (get-in state [:account :finalized-epoch]) 0))
        opts {:expected-pubkey (:pubkey state)
              :trusted-validators trusted
              :min-network-generation curr-gen
              :min-finalized-epoch min-fin-ep}
        v-res (verify-chain-state-snapshot msg opts)]
    (if-not (:ok? v-res)
      {:state state :net-envelopes [] :stdout-events []}
      (let [snap (:snapshot v-res)
            val-pk (:validator-pubkey snap)
            snap-gen (long (or (:network-generation snap) curr-gen))
            fin-ep (long (or (:finalized-epoch snap) 0))
            existing-snaps (:chain-state-snapshots state {})
            ;; Prune stale snapshots older than (fin-ep - 2) or from an older network generation
            fresh-snaps (into {} (filter (fn [[_ s]]
                                           (let [s-gen (long (or (:network-generation s) curr-gen))]
                                             (if (> snap-gen s-gen)
                                               false
                                               (>= (long (or (:finalized-epoch s) 0)) (- fin-ep 2)))))
                                         existing-snaps))
            buffered-snaps (assoc fresh-snaps val-pk snap)
            buffered-state (assoc state :chain-state-snapshots buffered-snaps)
            q-res (verify-chain-state-quorum (vals buffered-snaps) opts)]
        (if (:ok? q-res)
          (let [agreed-snap (:snapshot q-res)
                agreed-gen (long (or (:network-generation agreed-snap) curr-gen))
                gen-resynced? (> agreed-gen curr-gen)
                st-applied (apply-verified-chain-state-snapshot buffered-state agreed-snap)
                stdout-evt {"event" "chain-state-synced"
                            "pubkey" (:pubkey state)
                            "balance" (:balance agreed-snap)
                            "spendable" (:spendable agreed-snap)
                            "seq" (:seq agreed-snap)
                            "finalized_epoch" (:finalized-epoch agreed-snap)
                            "quorum_count" (:quorum-count q-res)
                            "validator" (:validator-pubkey agreed-snap)}
                gen-evt (when gen-resynced?
                          {"event" "network-generation-resynced"
                           "pubkey" (:pubkey state)
                           "from_generation" curr-gen
                           "to_generation" agreed-gen
                           "finalized_epoch" (:finalized-epoch agreed-snap)
                           "balance" (:balance agreed-snap)
                           "seq" (:seq agreed-snap)})]
            {:state st-applied
             :net-envelopes []
             :stdout-events (cond-> [stdout-evt]
                              gen-evt (conj gen-evt))})
          {:state buffered-state
           :net-envelopes []
           :stdout-events []})))))

(defn- normalize-wire-blob [b]
  (when (map? b)
    (let [cid (str (or (:blob/cid b) (get b "blob/cid") (:cid b) (get b "cid")))
          media (str (or (:blob/media-type b) (get b "blob/media-type") (:media-type b) (get b "media_type") "application/octet-stream"))
          raw-bytes (or (:blob/bytes b) (get b "blob/bytes") (:bytes b) (get b "bytes"))
          bs (cond
               (fressian/bytes? raw-bytes) raw-bytes
               (and (string? raw-bytes) (re-matches #"[0-9a-fA-F]+" raw-bytes) (even? (count raw-bytes)))
               (fressian/hex->bytes raw-bytes)
               (string? raw-bytes) (fressian/utf8->bytes raw-bytes)
               :else raw-bytes)]
      {:blob/cid cid
       :blob/media-type media
       :blob/bytes bs})))

(defn- normalize-wire-pointer [p]
  (when (map? p)
    (let [sub (str (or (:pointer/subnet p) (get p "pointer/subnet") (:subnet p) (get p "subnet")))
          path (str (or (:pointer/path p) (get p "pointer/path") (:path p) (get p "path")))
          auth (str (or (:pointer/authority p) (get p "pointer/authority") (:authority p) (get p "authority")))
          seq-num (long (or (:pointer/seq p) (get p "pointer/seq") (:seq p) (get p "seq") 0))
          raw-term (or (:pointer/leader-term p) (get p "pointer/leader-term") (:leader-term p) (get p "leader_term"))
          raw-target (or (:pointer/target p) (get p "pointer/target") (:target p) (get p "target") (:cid p) (get p "cid"))
          target (when (and (some? raw-target) (not (str/blank? (str raw-target))))
                   (str raw-target))
          sig (str (or (:pointer/sig p) (get p "pointer/sig") (:sig p) (get p "sig")))
          raw-proof (or (:pointer/proof p) (get p "pointer/proof") (:proof p) (get p "proof"))
          proof (if (map? raw-proof)
                  (let [pt (or (:proof/type raw-proof) (get raw-proof "proof/type") (:type raw-proof) (get raw-proof "type") :self)]
                    (-> raw-proof
                        (dissoc "proof/type" "type" :type)
                        (assoc :proof/type (if (keyword? pt) pt (keyword (str/replace (str pt) #"^:+" ""))))))
                  {:proof/type :self})
          mode-raw (or (:pointer/mode p) (get p "pointer/mode") (:mode p) (get p "mode"))
          mode (when (some? mode-raw)
                 (keyword (str/lower-case (str/trim (if (keyword? mode-raw) (name mode-raw) (str mode-raw))))))
          prev-cid (or (:pointer/prev-cid p) (get p "pointer/prev-cid") (:prev-cid p) (get p "prev-cid"))
          anchor-cid (or (:pointer/anchor-cid p) (get p "pointer/anchor-cid") (:anchor-cid p) (get p "anchor-cid"))
          depth-raw (or (:pointer/chain-depth p) (get p "pointer/chain-depth") (:chain-depth p) (get p "chain-depth"))
          sig-alg-raw (or (:pointer/sig-alg p) (get p "pointer/sig-alg") (:sig-alg p) (get p "sig_alg") (get p "sig-alg"))
          sig-alg (when (some? sig-alg-raw)
                    (let [s (str/lower-case (str/trim (if (keyword? sig-alg-raw)
                                                        (name sig-alg-raw)
                                                        (str/replace (str sig-alg-raw) #"^:+" ""))))]
                      (when-not (str/blank? s) (keyword s))))
          dsa-pk (or (:pointer/mldsa65-pk p) (get p "pointer/mldsa65-pk") (:mldsa65-pk p) (get p "mldsa65_pk") (get p "mldsa65-pk"))
          dsa-sig (or (:pointer/mldsa65-sig p) (get p "pointer/mldsa65-sig") (:mldsa65-sig p) (get p "mldsa65_sig") (get p "mldsa65-sig"))
          dsa-pk-sig (or (:pointer/mldsa65-pk-sig p) (get p "pointer/mldsa65-pk-sig") (:mldsa65-pk-sig p) (get p "mldsa65_pk_sig") (get p "mldsa65-pk-sig"))]
      (cond-> {:pointer/subnet sub
               :pointer/path path
               :pointer/authority auth
               :pointer/seq seq-num
               :pointer/target target
               :pointer/sig sig
               :pointer/proof proof}
        (some? raw-term) (assoc :pointer/leader-term (long raw-term))
        (some? mode) (assoc :pointer/mode mode)
        (and (some? prev-cid) (not (str/blank? (str prev-cid)))) (assoc :pointer/prev-cid (str/lower-case (str/trim (str prev-cid))))
        (and (some? anchor-cid) (not (str/blank? (str anchor-cid)))) (assoc :pointer/anchor-cid (str/lower-case (str/trim (str anchor-cid))))
        (some? depth-raw) (assoc :pointer/chain-depth (or (parse-long-safe depth-raw nil) depth-raw))
        (some? sig-alg) (assoc :pointer/sig-alg sig-alg)
        (and (some? dsa-pk) (not (str/blank? (str dsa-pk)))) (assoc :pointer/mldsa65-pk (str/lower-case (str/trim (str dsa-pk))))
        (and (some? dsa-sig) (not (str/blank? (str dsa-sig)))) (assoc :pointer/mldsa65-sig (str/lower-case (str/trim (str dsa-sig))))
        (and (some? dsa-pk-sig) (not (str/blank? (str dsa-pk-sig)))) (assoc :pointer/mldsa65-pk-sig (str/lower-case (str/trim (str dsa-pk-sig))))))))

(defn- handle-wire-storage-replicate [state msg]
  (let [blob (normalize-wire-blob (or (:blob msg) (get msg "blob")))
        ptr (normalize-wire-pointer (or (:pointer msg) (get msg "pointer")))
        subnet (str (or (:subnet-id msg) (get msg "subnet_id") (when ptr (:pointer/subnet ptr)) "global"))
        path (str (or (:path msg) (get msg "path") (when ptr (:pointer/path ptr))))
        existing-ptr (or (get-in state [:storage-pointers [subnet path]])
                         (get-in state [:pointers [subnet path]]))
        current-seq (long (or (get-in state [:storage-min-seqs [subnet path]])
                              (when existing-ptr (:pointer/seq existing-ptr))
                              0))
        valid-blob? (boolean (and (map? blob) (data/verify-blob blob)))
        valid-ptr? (boolean (and (map? ptr) (:ok? (data/verify-pointer ptr))))
        target-match? (boolean (and valid-blob? valid-ptr? (= (:pointer/target ptr) (:blob/cid blob))))
        seq-valid? (boolean (and valid-ptr? (> (long (:pointer/seq ptr)) current-seq)))
        valid? (and valid-blob? valid-ptr? target-match? seq-valid?)]
    (if-not valid?
      (let [reason (cond
                     (not valid-blob?) "invalid-blob"
                     (not valid-ptr?) "invalid-pointer"
                     (not target-match?) "target-mismatch"
                     (not seq-valid?) "stale-sequence"
                     :else "invalid-replicate")
            diag-event {"event" "diagnostic"
                        "reason" "storage-replication-rejected"
                        "cause" reason
                        "subnet_id" subnet
                        "path" path}]
        {:state (-> state
                    (update-in [:diagnostics :replication-rejected] (fnil inc 0)))
         :net-envelopes []
         :stdout-events [diag-event]})
      (let [cid (:blob/cid blob)
            sz (fressian/count-bytes (:blob/bytes blob))
            prev-chain (get-in state [:storage-chains [subnet path]])
            prev-cids (vec (or (:chain-cids prev-chain)
                               (when existing-ptr [(:pointer/target existing-ptr)])
                               []))
            delta-mode? (= :delta (:pointer/mode ptr))
            obsolete-cids (if delta-mode? [] (vec (remove #{cid} prev-cids)))
            next-chain (if delta-mode?
                         {:anchor-cid (or (:pointer/anchor-cid ptr) (:anchor-cid prev-chain))
                          :chain-cids (conj prev-cids cid)
                          :chain-bytes (+ (long (or (:chain-bytes prev-chain) (:base-bytes prev-chain) 0)) sz)
                          :base-bytes (long (or (:base-bytes prev-chain) sz))}
                         {:anchor-cid cid
                          :chain-cids [cid]
                          :chain-bytes sz
                          :base-bytes sz})
            evt {"event" "storage-replicated"
                 "subnet_id" subnet
                 "path" path
                 "cid" cid
                 "seq" (:pointer/seq ptr)
                 "authority" (:pointer/authority ptr)}]
        {:state (-> state
                    (assoc :blobs (assoc (reduce dissoc (or (:blobs state) {}) obsolete-cids) cid blob))
                    (assoc :storage-blobs (assoc (reduce dissoc (or (:storage-blobs state) {}) obsolete-cids) cid blob))
                    (assoc-in [:pointers [subnet path]] ptr)
                    (assoc-in [:storage-pointers [subnet path]] ptr)
                    (assoc-in [:storage-min-seqs [subnet path]] (:pointer/seq ptr))
                    (assoc-in [:storage-chains [subnet path]] next-chain)
                    (sync-read-index-pointer state subnet path :storage ptr))
         :cache-effects [{:effect :cache-put
                          :cid cid
                          :blob blob
                          :size-bytes sz
                          :media-type (:blob/media-type blob)
                          :tier :active-pointer}]
         :net-envelopes []
         :stdout-events [evt]}))))

(defn- handle-wire-artifact-replicate [state msg]
  (let [blob (normalize-wire-blob (or (:blob msg) (get msg "blob")))
        ptr (normalize-wire-pointer (or (:pointer msg) (get msg "pointer") msg))
        subnet (str (or (:subnet-id msg) (get msg "subnet_id") (when ptr (:pointer/subnet ptr)) "global"))
        path (str/replace (str/trim (str (or (:path msg) (get msg "path") (when ptr (:pointer/path ptr)) ""))) #"^/+" "")
        existing-ptr (or (get-in state [:artifact-pointers [subnet path]])
                         (get-in state [:artifact-tombstones [subnet path]])
                         (get-in state [:pointers [subnet path]]))
        current-seq (long (or (get-in state [:artifact-min-seqs [subnet path]])
                              (when existing-ptr (:pointer/seq existing-ptr))
                              0))
        valid-ptr? (boolean (and (map? ptr) (not (str/blank? path)) (:ok? (data/verify-pointer ptr))))
        tombstone? (boolean (and valid-ptr? (nil? (:pointer/target ptr))))
        valid-blob? (boolean (and (map? blob) (data/verify-blob blob)))
        target-match? (if tombstone?
                        true
                        (if (some? blob)
                          (and valid-blob? (= (:pointer/target ptr) (:blob/cid blob)))
                          (or (some? (get-in state [:artifact-blobs (:pointer/target ptr)]))
                              (some? (get-in state [:blobs (:pointer/target ptr)])))))
        duplicate-ptr? (boolean (and valid-ptr?
                                     target-match?
                                     existing-ptr
                                     (= (:pointer/authority ptr) (:pointer/authority existing-ptr))
                                     (= (long (:pointer/seq ptr)) (long (:pointer/seq existing-ptr)))
                                     (= (:pointer/target ptr) (:pointer/target existing-ptr))))
        seq-valid? (boolean (and valid-ptr?
                                 (if existing-ptr
                                   (pos? (compare (data/pointer-order-tuple ptr)
                                                  (data/pointer-order-tuple existing-ptr)))
                                   (> (long (:pointer/seq ptr)) current-seq))))
        valid? (and valid-ptr? target-match? seq-valid?)]
    (if duplicate-ptr?
      {:state (cond-> state
                valid-blob? (assoc-in [:blobs (:blob/cid blob)] blob))
       :cache-effects (if valid-blob?
                        [{:effect :cache-put
                          :cid (:blob/cid blob)
                          :blob blob
                          :size-bytes (fressian/count-bytes (:blob/bytes blob))
                          :media-type (:blob/media-type blob)
                          :tier :active-pointer}]
                        [])
       :net-envelopes []
       :stdout-events []}
      (if-not valid?
        (let [reason (cond
                       (not valid-ptr?) "invalid-pointer"
                       (not target-match?) "target-mismatch"
                       (not seq-valid?) "stale-sequence"
                       :else "invalid-replicate")
              diag-event {"event" "diagnostic"
                          "reason" "artifact-replication-rejected"
                          "cause" reason
                          "subnet_id" subnet
                          "path" path}]
          {:state (-> state
                      (update-in [:diagnostics :replication-rejected] (fnil inc 0)))
           :net-envelopes []
           :stdout-events [diag-event]})
        (if tombstone?
          (let [evt {"event" "artifact-revoked"
                     "subnet_id" subnet
                     "path" path
                     "cid" nil
                     "tombstoned" true
                     "seq" (:pointer/seq ptr)
                     "authority" (:pointer/authority ptr)}]
            {:state (-> state
                        (assoc-in [:pointers [subnet path]] ptr)
                        (assoc :artifact-pointers (dissoc (or (:artifact-pointers state) {}) [subnet path]))
                        (assoc :artifact-tombstones (assoc (or (:artifact-tombstones state) {}) [subnet path] ptr))
                        (assoc-in [:artifact-min-seqs [subnet path]] (:pointer/seq ptr))
                        (sync-read-index-tombstone state subnet path :artifact ptr))
             :net-envelopes []
             :stdout-events [evt]})
          (let [evt {"event" "artifact-replicated"
                     "subnet_id" subnet
                     "path" path
                     "cid" (:pointer/target ptr)
                     "seq" (:pointer/seq ptr)
                     "authority" (:pointer/authority ptr)}]
            {:state (-> state
                        (cond-> valid-blob? (assoc-in [:blobs (:blob/cid blob)] blob))
                        (assoc-in [:pointers [subnet path]] ptr)
                        (assoc :artifact-pointers (assoc (or (:artifact-pointers state) {}) [subnet path] ptr))
                        (assoc :artifact-tombstones (dissoc (or (:artifact-tombstones state) {}) [subnet path]))
                        (assoc-in [:artifact-min-seqs [subnet path]] (:pointer/seq ptr))
                        (sync-read-index-pointer state subnet path :artifact ptr))
             :cache-effects (if valid-blob?
                              [{:effect :cache-put
                                :cid (:blob/cid blob)
                                :blob blob
                                :size-bytes (fressian/count-bytes (:blob/bytes blob))
                                :media-type (:blob/media-type blob)
                                :tier :active-pointer}]
                              [])
             :net-envelopes []
             :stdout-events [evt]}))))))

(defn- handle-wire-capability-replicate [state msg]
  (let [blob (normalize-wire-blob (or (:blob msg) (get msg "blob")))
        ptr (normalize-wire-pointer (or (:pointer msg) (get msg "pointer")))
        subnet (str (or (:subnet-id msg) (get msg "subnet_id") (when ptr (:pointer/subnet ptr)) "global"))
        path (str (or (:path msg) (get msg "path") (when ptr (:pointer/path ptr))))
        existing-ptr (get-in state [:capabilities [subnet path]])
        current-seq (long (or (when existing-ptr (:pointer/seq existing-ptr)) 0))
        valid-blob? (boolean (and (map? blob) (data/verify-blob blob)))
        valid-ptr? (boolean (and (map? ptr) (:ok? (data/verify-pointer ptr))))
        target-match? (boolean (and valid-blob? valid-ptr? (= (:pointer/target ptr) (:blob/cid blob))))
        duplicate-ptr? (boolean (and valid-ptr?
                                     target-match?
                                     existing-ptr
                                     (= (:pointer/authority ptr) (:pointer/authority existing-ptr))
                                     (= (long (:pointer/seq ptr)) (long (:pointer/seq existing-ptr)))
                                     (= (:pointer/target ptr) (:pointer/target existing-ptr))))
        seq-valid? (boolean (and valid-ptr? (> (long (:pointer/seq ptr)) current-seq)))
        valid? (and valid-blob? valid-ptr? target-match? seq-valid?)]
    (if duplicate-ptr?
      {:state state :net-envelopes [] :stdout-events []}
      (if-not valid?
        (let [reason (cond
                       (not valid-blob?) "invalid-blob"
                       (not valid-ptr?) "invalid-pointer"
                       (not target-match?) "target-mismatch"
                       (not seq-valid?) "stale-sequence"
                       :else "invalid-replicate")
              diag-event {"event" "diagnostic"
                          "reason" "capability-replication-rejected"
                          "cause" reason
                          "subnet_id" subnet
                          "path" path}]
          {:state (-> state
                      (update-in [:diagnostics :replication-rejected] (fnil inc 0)))
           :net-envelopes []
           :stdout-events [diag-event]})
        (let [evt {"event" "capability-published"
                   "subnet_id" subnet
                   "path" path
                   "cid" (:blob/cid blob)
                   "seq" (:pointer/seq ptr)
                   "authority" (:pointer/authority ptr)}]
          {:state (-> state
                      (assoc-in [:blobs (:blob/cid blob)] blob)
                      (assoc-in [:pointers [subnet path]] ptr)
                      (assoc-in [:capability-blobs (:blob/cid blob)] blob)
                      (assoc-in [:capabilities [subnet path]] ptr)
                      (sync-read-index-capability state subnet path ptr blob))
           :net-envelopes []
           :stdout-events [evt]})))))

(defn- handle-wire-governance-replicate [state msg]
  (let [subnet (str (or (:subnet-id msg) (get msg "subnet_id") gov/dev-subnet-id))
        op (keyword (or (:op msg) (get msg "op")))
        sender (normalize-pubkey-hex (str (or (:sender msg) (get msg "sender") "")))
        ep (long (or (:epoch msg) (get msg "epoch") 0))
        body (or (:body msg) (get msg "body") {})
        sig-hex (str (or (:signature msg) (get msg "signature") ""))
        valid-sig? (boolean
                    (when (and (valid-pubkey-hex? sender)
                               (not (str/blank? sig-hex))
                               (contains? #{:bip-submit :bip-response :bounty-create :bounty-settle} op))
                      (try
                        (let [sender-bytes (basalt/hex->bytes sender)
                              sig-bytes (basalt/hex->bytes sig-hex)
                              cand-bodies (distinct
                                           (cond-> [body]
                                             (and (map? body) (number? (:weight body)))
                                             (conj (assoc body :weight (long (:weight body)))
                                                   (assoc body :weight (double (:weight body))))))]
                          (and sender-bytes sig-bytes
                               (some (fn [b]
                                       (crypto/verify-canonical
                                        sender-bytes
                                        (canonical-governance-replicate-payload subnet op sender ep b)
                                        sig-bytes))
                                     cand-bodies)))
                        (catch #?(:clj Exception :cljs :default) _ false))))]
    (if-not valid-sig?
      (let [diag-event {"event" "diagnostic"
                        "reason" "governance-replication-rejected"
                        "subnet_id" subnet
                        "op" (if op (name op) "unknown")}]
        {:state (update-in state [:diagnostics :governance-replication-rejected] (fnil inc 0))
         :net-envelopes []
         :stdout-events [diag-event]})
      (let [gov-st0 (or (:governance state) (gov/init-governance-state))
            evt {"event" "governance-replicated"
                 "subnet_id" subnet
                 "op" (name op)
                 "sender" sender}]
        (case op
          :bip-submit
          (let [bip (:bip body)
                bip-id (str (or (:bip-id body) (:bip-id bip) ""))
                blob (normalize-wire-blob (:blob body))
                ptr (normalize-wire-pointer (:pointer body))
                cid (or (:cid body) (:blob/cid blob))
                path (str "bip/" bip-id)
                gov-st' (-> gov-st0
                            (cond-> (and cid blob) (assoc-in [:blobs cid] blob))
                            (cond-> ptr (assoc-in [:pointers [subnet path]] ptr))
                            (assoc-in [:bips [subnet bip-id]] bip)
                            (assoc-in [:bips bip-id] bip))]
            {:state (assoc state :governance gov-st')
             :net-envelopes []
             :stdout-events [evt]})

          :bip-response
          (let [bip-id (str (or (:bip-id body) ""))
                circle-kw (normalize-circle-kw (:circle body))
                member-pub (normalize-pubkey-hex (str (or (:member-pubkey body) sender)))
                weight (double (or (:weight body) 100.0))
                response (:response body)
                gov-st1 (ensure-default-circle-member gov-st0 subnet circle-kw member-pub weight)
                resp-res (gov/submit-circle-response gov-st1 subnet bip-id circle-kw member-pub response)
                eval-res (gov/evaluate-tri-circle-consent (:state resp-res) subnet bip-id)]
            {:state (assoc state :governance (:state eval-res))
             :net-envelopes []
             :stdout-events [evt]})

          :bounty-create
          (let [bounty (:bounty body)
                bounty-id (str (or (:bounty-id body) (:bounty-id bounty) ""))
                cap-cid (:capability-cid body)
                cap-blob (normalize-wire-blob (:capability-blob body))
                cap-ptr (normalize-wire-pointer (:capability-pointer body))
                cap-path (str "bounty/" bounty-id)
                gov-st' (-> gov-st0
                            (cond-> (and cap-cid cap-blob) (assoc-in [:blobs cap-cid] cap-blob))
                            (cond-> cap-ptr (assoc-in [:pointers [subnet cap-path]] cap-ptr))
                            (assoc-in [:bounties [subnet bounty-id]] bounty)
                            (assoc-in [:bounties bounty-id] bounty))]
            {:state (-> state
                        (assoc :governance gov-st')
                        (cond-> cap-ptr (assoc-in [:capabilities [subnet cap-path]] cap-ptr))
                        (cond-> (and cap-cid cap-blob) (assoc-in [:capability-blobs cap-cid] cap-blob)))
             :net-envelopes []
             :stdout-events [evt]})

          :bounty-settle
          (let [bounty-id (str (or (:bounty-id body) ""))
                claim (:claim body)
                settle-res (gov/settle-bounty-escrow gov-st0 subnet bounty-id claim)
                my-pub (normalize-pubkey-hex (str (or (:pubkey state) "")))
                my-payout (when (:ok? settle-res)
                            (long (or (get (:payouts settle-res) my-pub) 0)))]
            {:state (cond-> (assoc state :governance (:state settle-res))
                      (and my-payout (pos? my-payout))
                      (-> (update-in [:account :balance] (fn [b] (+ (long (or b 0)) my-payout)))
                          (update-in [:account :spendable] (fn [s] (+ (long (or s 0)) my-payout)))))
             :net-envelopes []
             :stdout-events [evt]}))))))

(defn- handle-wire-transfer [state msg]
  (let [raw-tf (or (:transfer msg) (get msg "transfer"))
        tf-net-uri (when (map? raw-tf)
                     (or (:network-uri raw-tf)
                         (get raw-tf "network-uri")
                         (get raw-tf "network_uri")))
        tf (when (map? raw-tf)
             (cond-> {:sender (normalize-pubkey-hex (str (or (:sender raw-tf) (get raw-tf "sender") "")))
                      :receiver (normalize-pubkey-hex (str (or (:receiver raw-tf) (get raw-tf "receiver") "")))
                      :amount (long (or (:amount raw-tf) (get raw-tf "amount") 0))
                      :seq (long (or (:seq raw-tf) (get raw-tf "seq") 0))
                      :deps (vec (or (:deps raw-tf) (get raw-tf "deps") []))
                      :signature (or (:signature raw-tf) (get raw-tf "signature"))}
               (and (string? tf-net-uri) (not (str/blank? tf-net-uri)))
               (assoc :network-uri (str/trim tf-net-uri))))
        expected-net-uri (or (:network-uri state)
                             (config/resolve-network-uri (:bootstrap state))
                             (when (contains? (set (vals config/network-uris)) (str (:subnet-id state)))
                               (str (:subnet-id state)))
                             "devnet.bitecho.org")
        strict-net? (or (= expected-net-uri "mainnet.bitecho.org")
                        (= (:network state) :mainnet)
                        (= (get-in state [:bootstrap :network]) :mainnet))
        replay? (and (map? tf)
                     (or (and (string? (:network-uri tf))
                              (not (str/blank? (:network-uri tf)))
                              (not= (:network-uri tf) expected-net-uri))
                         (and strict-net?
                              (or (not (string? (:network-uri tf)))
                                  (str/blank? (:network-uri tf))))))
        my-pub (normalize-pubkey-hex (str (or (:pubkey state) "")))
        for-me? (and (map? tf) (not (str/blank? my-pub)) (= (:receiver tf) my-pub))
        valid-sig? (boolean
                    (when (and for-me? (not replay?) (pos? (:amount tf)))
                      (try
                        (let [sender-bytes (basalt/hex->bytes (:sender tf))
                              unsigned-tf (into (sorted-map) (fressian/strip-untrusted-crypto-tags (dissoc tf :signature)))
                              sig-raw (:signature tf)
                              sig-bytes (cond
                                          (fressian/bytes? sig-raw) sig-raw
                                          (string? sig-raw) (basalt/hex->bytes sig-raw)
                                          (coll? sig-raw) #?(:clj (byte-array (map byte sig-raw))
                                                             :cljs (js/Uint8Array. (clj->js sig-raw)))
                                          :else nil)]
                          (and sender-bytes sig-bytes
                               (crypto/verify-canonical sender-bytes unsigned-tf sig-bytes)))
                        (catch #?(:clj Exception :cljs :default) _ false))))]
    (cond
      replay?
      {:state (update-in state [:diagnostics :network-replay-rejected] (fnil inc 0))
       :net-envelopes []
       :stdout-events [{"event" "diagnostic"
                        "reason" "network-replay-rejected"
                        "expected_network_uri" expected-net-uri
                        "actual_network_uri" (:network-uri tf)}]}

      (not for-me?)
      {:state state :net-envelopes [] :stdout-events []}

      (not valid-sig?)
      {:state (update-in state [:diagnostics :invalid-transfer-dropped] (fnil inc 0))
       :net-envelopes []
       :stdout-events [{"event" "diagnostic" "reason" "invalid-transfer-signature"}]}

      :else
      (let [tx-id (account/transfer-hash tf)
            credited? (contains? (set (or (:credited-tx-ids state) #{})) tx-id)]
        (if credited?
          {:state state :net-envelopes [] :stdout-events []}
          (let [amt (:amount tf)
                evt {"event" "transfer-received"
                     "tx_id" tx-id
                     "from" (:sender tf)
                     "to" (:receiver tf)
                     "amount" amt
                     "seq" (:seq tf)}
                inbox-entry {:type "transfer-received"
                             :tx-id tx-id
                             :from (:sender tf)
                             :amount amt
                             :seq (:seq tf)
                             :message (str "Received " amt " ECH transfer from " (:sender tf))}]
            {:state (-> state
                        (update :credited-tx-ids (fn [s] (conj (set (or s #{})) tx-id)))
                        (update-in [:account :balance] (fn [b] (+ (long (or b 0)) amt)))
                        (update-in [:account :spendable] (fn [s] (+ (long (or s 0)) amt)))
                        (update :inbox (fn [ib] (conj (vec (or ib [])) inbox-entry))))
             :net-envelopes []
             :stdout-events [evt]}))))))

(defn- handle-wire-sync-pointer
  "Unified `:sync-pointer` wire handler (`BIP-005` / `F-U4`).
   Dispatches by path/op to governance, storage, capability, or artifact pointer replication,
   keeping both unified `:pointers` / `:blobs` and domain views in sync."
  [state msg]
  (let [op (keyword (or (:op msg) (get msg "op")))
        ptr (or (:pointer msg) (get msg "pointer") msg)
        path (str (or (:path msg) (get msg "path") (when (map? ptr) (:pointer/path ptr)) ""))]
    (cond
      (contains? #{:bip-submit :bip-response :bounty-create :bounty-settle} op)
      (handle-wire-governance-replicate state msg)

      (str/starts-with? path "storage/")
      (handle-wire-storage-replicate state msg)

      (or (str/starts-with? path "capability/")
          (str/includes? path "/capability/"))
      (handle-wire-capability-replicate state msg)

      :else
      (handle-wire-artifact-replicate state msg))))

(defn handle-wire-payload
  "Processes an incoming network event or raw payload. Enforces wire protocol version compatibility,
   2-epoch skew tolerance, and anti-replay protections before dispatching to message-specific reducers.
   Optional 4th arg `transport-opts` carries real shell transport metadata (`:transport-ip`,
   `:raw-bytes-len`, `:now-ms`, `:authenticated?`, `:traffic-class`) for BIP-030 F1 defense."
  ([state raw-payload-or-event privkey-bytes]
   (handle-wire-payload state raw-payload-or-event privkey-bytes nil))
  ([state raw-payload-or-event privkey-bytes transport-opts]
   (let [raw-len (long (or (:raw-bytes-len transport-opts)
                           (when (fressian/bytes? raw-payload-or-event)
                             #?(:clj (alength ^bytes raw-payload-or-event)
                                :cljs (.-length raw-payload-or-event)))
                           (when (string? raw-payload-or-event) (count raw-payload-or-event))
                           0))
         eff-transport-opts (when (or (map? transport-opts) (pos? raw-len))
                              (cond-> (or transport-opts {})
                                (and (pos? raw-len) (nil? (:raw-bytes-len transport-opts)))
                                (assoc :raw-bytes-len raw-len)))
         msg (unwrap-wire-message raw-payload-or-event)]
     (if-not (map? msg)
       {:state state :net-envelopes [] :stdout-events []}
       (let [v-chk (check-wire-version-compatibility msg)]
         (if-not (:ok? v-chk)
           (let [unsupported-ver (:version v-chk)
                 err-msg (:error v-chk)
                 new-state (-> state
                               (update-in [:wire-version-diagnostics :unsupported-dropped] (fnil inc 0))
                               (assoc-in [:wire-version-diagnostics :last-unsupported-version] unsupported-ver)
                               (assoc-in [:wire-version-diagnostics :last-error] err-msg))
                 diag-event {"event" "wire-version-rejected"
                             "error" err-msg
                             "version" unsupported-ver
                             "min_supported" min-supported-wire-version
                             "max_supported" max-supported-wire-version}]
             {:state new-state
              :response {"ok" false "error" err-msg "version" unsupported-ver}
              :net-envelopes []
              :stdout-events [diag-event]})
           (let [f-chk (check-wire-format-compatibility msg)]
             (if-not (:ok? f-chk)
               (let [unsupported-fmt (:wire-format f-chk)
                     err-msg (:error f-chk)
                     new-state (-> state
                                   (update-in [:wire-version-diagnostics :unsupported-format-dropped] (fnil inc 0))
                                   (assoc-in [:wire-version-diagnostics :last-unsupported-format] unsupported-fmt)
                                   (assoc-in [:wire-version-diagnostics :last-error] err-msg))
                     diag-event {"event" "wire-format-rejected"
                                 "error" err-msg
                                 "wire_format" unsupported-fmt
                                 "supported_formats" ["fressian-v1"]}]
                 {:state new-state
                  :response {"ok" false "error" err-msg "wire_format" unsupported-fmt}
                  :net-envelopes []
                  :stdout-events [diag-event]})
               (let [expected-subnet (str (or (:subnet-id state) "global"))
                     active-net-uri (or (:network-uri state)
                                        (config/resolve-network-uri (:bootstrap state))
                                        (when (contains? (set (vals config/network-uris)) expected-subnet)
                                          expected-subnet)
                                        "devnet.bitecho.org")
                     outer-subnet (when-let [s (when (map? raw-payload-or-event)
                                                 (or (:subnet-id raw-payload-or-event)
                                                     (get raw-payload-or-event "subnet-id")
                                                     (get raw-payload-or-event "subnet_id")))]
                                    (str s))
                     inner-subnet (when (map? msg)
                                    (when-let [s (or (:subnet-id msg)
                                                     (get msg "subnet-id")
                                                     (get msg "subnet_id"))]
                                      (str s)))
                     msg-type (keyword (or (:bitecho/type msg)
                                           (:type msg)
                                           (when (or (:transfer msg) (get msg "transfer")) :transfer)
                                           (when (or (:validator-pubkey msg) (get msg "validator_pubkey")) :chain-state-snapshot)))
                     storage-or-cap? (or (= msg-type :sync-pointer)
                                         (= msg-type :storage-replicate)
                                         (= msg-type :artifact-replicate)
                                         (= msg-type :replicate-pointer)
                                         (= msg-type :capability-replicate)
                                         (= msg-type :governance-replicate)
                                         (= msg-type :transfer)
                                         (= msg-type :p2p-link-bind)
                                         (= msg-type :chain-state-snapshot))
                     eff-inner (or inner-subnet outer-subnet "global")
                     sub-set (effective-subscribed-subnets state)
                     sub-wildcard? (contains? sub-set "*")
                     admitted-subnet? (fn [s]
                                        (or sub-wildcard?
                                            (contains? sub-set s)
                                            (boolean (some #(config/equivalent-subnet-id? s % active-net-uri) sub-set))))
                     bcast-type? (contains? #{:p2p-broadcast :p2p-encrypted-broadcast} msg-type)
                     sub-bcast? (when bcast-type?
                                  (admitted-subnet? eff-inner))
                     unsolicited-direct? (contains? #{:channel-offer :rendezvous-offer-header} msg-type)
                     eff-direct-sub (or inner-subnet (when (not= outer-subnet "*") outer-subnet))
                     spoofed-direct? (and (not storage-or-cap?)
                                          (not bcast-type?)
                                          (not sub-wildcard?)
                                          (or (= inner-subnet "*")
                                              (and (nil? inner-subnet) (= outer-subnet "*"))
                                              (and unsolicited-direct?
                                                   (nil? outer-subnet)
                                                   (nil? inner-subnet)
                                                   (not= expected-subnet "global"))))
                     subnet-mismatch? (or (and outer-subnet inner-subnet (not= outer-subnet "*") (not= inner-subnet "*")
                                               (not (config/equivalent-subnet-id? outer-subnet inner-subnet active-net-uri)))
                                          spoofed-direct?
                                          (if bcast-type?
                                            (not sub-bcast?)
                                            (and (not storage-or-cap?)
                                                 (some? eff-direct-sub)
                                                 (not (admitted-subnet? eff-direct-sub)))))]
                 (if subnet-mismatch?
                   (let [eff-subnet (or outer-subnet inner-subnet "unknown")
                         new-state (-> state
                                       (update :subnet-mismatch-dropped (fnil inc 0))
                                       (update-in [:diagnostics :subnet-mismatch-dropped] (fnil inc 0))
                                       (update-in [:wire-version-diagnostics :subnet-mismatch-dropped] (fnil inc 0))
                                       (record-suppression :subnet-mismatch))
                         diag-event {"event" "subnet-mismatch-dropped"
                                     "error" "subnet-mismatch"
                                     "outer_subnet" outer-subnet
                                     "inner_subnet" inner-subnet
                                     "event_subnet" eff-subnet
                                     "node_subnet" expected-subnet}]
                     {:state new-state
                      :response {"ok" false "error" "subnet-mismatch" "subnet" eff-subnet}
                      :net-envelopes []
                      :stdout-events [diag-event]})
                   (let [msg-type (keyword (or (:bitecho/type msg)
                                               (:type msg)
                                               (when (or (:transfer msg) (get msg "transfer")) :transfer)
                                               (when (or (:validator-pubkey msg) (get msg "validator_pubkey")) :chain-state-snapshot)))
                         msg-epoch (when (integer? (:epoch msg)) (long (:epoch msg)))
                         target-sid (or (:session-id msg) (get msg "session_id"))
                         sess-epoch (when target-sid
                                      (let [ep (get-in state [:sessions target-sid :epoch])]
                                        (when (integer? ep)
                                          (long ep))))
                         open-session? (and (contains? #{:sealed-message :session-ack :p2p-offer :p2p-answer :p2p-link-bind} msg-type)
                                            (some? target-sid)
                                            (= "open" (get-in state [:sessions target-sid :state])))
                         pending-offer-reply? (or (and (= msg-type :rendezvous-ack-voucher)
                                                       (some? (:offer-hash msg))
                                                       (contains? (:outbound-rendezvous state) (:offer-hash msg)))
                                                  (and (= msg-type :rendezvous-reveal)
                                                       (some? (:offer-hash msg))
                                                       (contains? (:pending-rendezvous-accepts state) (:offer-hash msg)))
                                                  (and (= msg-type :channel-accept)
                                                       (some? target-sid)
                                                       (= "offered" (get-in state [:sessions target-sid :state]))))
                         unicast-types #{:channel-offer :rendezvous-offer-header :channel-accept
                                         :rendezvous-ack-voucher :rendezvous-reveal :sealed-message
                                         :session-ack :p2p-offer :p2p-answer}
                         target-recip (when (contains? unicast-types msg-type)
                                        (case msg-type
                                          (:channel-offer :rendezvous-offer-header :rendezvous-reveal)
                                          (or (:callee msg) (get msg "callee"))
                                          (:channel-accept :rendezvous-ack-voucher)
                                          (or (:caller msg) (get msg "caller"))
                                          (:sealed-message :session-ack :p2p-answer)
                                          (or (:recipient msg) (get msg "recipient"))
                                          :p2p-offer
                                          (or (:recipient msg) (get msg "recipient") (:callee msg) (get msg "callee"))
                                          nil))
                         foreign-unicast? (and target-recip
                                               (:pubkey state)
                                               (not= (normalize-pubkey-hex target-recip)
                                                     (normalize-pubkey-hex (:pubkey state))))
                         ref-epoch (if (or (:epoch-initialized? state)
                                           (and (integer? (:epoch state)) (pos? (long (:epoch state)))))
                                     (:epoch state)
                                     (or sess-epoch msg-epoch))
                         max-skew (max 1 (long (or (:max-epoch-skew state) 15)))
                         skew-exceeded? (and (not open-session?)
                                             (not pending-offer-reply?)
                                             (not (contains? #{:chain-state-snapshot
                                                               :query-chain-state
                                                               :register-home-set
                                                               :p2p-link-bind
                                                               :p2p-hub-relay
                                                               :p2p-broadcast
                                                               :p2p-encrypted-broadcast
                                                               :sync-pointer
                                                               :storage-replicate
                                                               :artifact-replicate
                                                               :replicate-pointer
                                                               :capability-replicate
                                                               :governance-replicate}
                                                             msg-type))
                                             msg-epoch ref-epoch
                                             (> (math-abs (- msg-epoch (long ref-epoch))) max-skew))]
                     (if foreign-unicast?
                       {:state (-> state
                                   (update-in [:diagnostics :foreign-unicast-dropped] (fnil inc 0))
                                   (record-suppression :foreign-unicast))
                        :net-envelopes []
                        :stdout-events []}
                       (if skew-exceeded?
                         (let [p2p-sig? (contains? #{:p2p-offer :p2p-answer} msg-type)
                               sid (or target-sid (:offer-hash msg) (get msg "offer_hash"))
                               caller-pub (or (:caller msg) (:sender msg) (get msg "caller") (get msg "sender"))
                               diag-event (cond-> {"event" "diagnostic"
                                                   "reason" "epoch-skew-dropped"
                                                   "msg_type" (name (or msg-type :unknown))
                                                   "offer_epoch" (or msg-epoch 0)
                                                   "local_epoch" (long (or ref-epoch 0))}
                                            sid (assoc "session_id" (str sid))
                                            caller-pub (assoc "from" (str caller-pub)))
                               p2p-event (when p2p-sig?
                                           {"event" "p2p-signaling-rejected" "reason" "epoch-skew-exceeded"})
                               evts (cond-> [diag-event]
                                      p2p-event (conj p2p-event))
                               new-state (cond-> (-> state
                                                     (update-in [:diagnostics :epoch-skew-dropped] (fnil inc 0))
                                                     (record-suppression :admission-drop))
                                           p2p-sig? (update-in [:diagnostics :p2p-signaling-rejected] (fnil inc 0)))
                               st-enq (enqueue-actionable-events new-state evts)]
                           {:state st-enq
                            :net-envelopes []
                            :stdout-events evts})
                         (let [res (case msg-type
                                     :channel-offer (handle-wire-offer state msg privkey-bytes)
                                     :channel-accept (handle-wire-accept state msg privkey-bytes)
                                     :sealed-message (handle-wire-sealed-msg state msg privkey-bytes eff-transport-opts)
                                     :session-ack (handle-wire-session-ack state msg privkey-bytes)
                                     :channel-close (handle-wire-close state msg)
                                     :rendezvous-offer-header (handle-wire-rendezvous-header state msg privkey-bytes)
                                     :rendezvous-ack-voucher (handle-wire-rendezvous-ack state msg privkey-bytes)
                                     :rendezvous-reveal (handle-wire-rendezvous-reveal state msg privkey-bytes)
                                     :chain-state-snapshot (handle-wire-chain-state-snapshot state msg)
                                     :p2p-offer (handle-wire-p2p-offer state msg privkey-bytes)
                                     :p2p-answer (handle-wire-p2p-answer state msg)
                                     :p2p-link-bind (handle-wire-p2p-link-bind state msg privkey-bytes eff-transport-opts)
                                     :p2p-hub-relay (handle-wire-p2p-hub-relay-guarded state msg privkey-bytes eff-transport-opts)
                                     :p2p-broadcast (handle-wire-broadcast state msg privkey-bytes)
                                     :p2p-encrypted-broadcast (handle-wire-encrypted-broadcast state msg privkey-bytes eff-transport-opts)
                                     :sync-pointer (handle-wire-sync-pointer state msg)
                                     :storage-replicate (handle-wire-storage-replicate state msg)
                                     :artifact-replicate (handle-wire-artifact-replicate state msg)
                                     :replicate-pointer (handle-wire-artifact-replicate state msg)
                                     :capability-replicate (handle-wire-capability-replicate state msg)
                                     :governance-replicate (handle-wire-governance-replicate state msg)
                                     :transfer (handle-wire-transfer state msg)
                                     {:state state :net-envelopes [] :stdout-events []})
                               res' (if (and (not= msg-type :chain-state-snapshot)
                                             msg-epoch
                                             (not (:epoch-initialized? (:state res))))
                                      (update res :state assoc :epoch msg-epoch :epoch-initialized? true)
                                      res)
                               res'' (if (and open-session? (get-in (:state res') [:sessions target-sid]))
                                       (update-in res' [:state :sessions target-sid :epoch]
                                                  (fn [curr-ep]
                                                    (max (long (or curr-ep 0))
                                                         (long (or msg-epoch 0))
                                                         (long (or (:epoch (:state res')) 0)))))
                                       res')
                               st-enq (enqueue-actionable-events (:state res'') (:stdout-events res''))]
                           (assoc res'' :state st-enq)))))))))))))))

;; -----------------------------------------------------------------------------
;; JSONL Line Processor
;; -----------------------------------------------------------------------------

(defn process-jsonl-line
  "Parses a single JSONL line, executes the command, and returns the updated state and response."
  [state line-str privkey-bytes]
  (let [trimmed (when (string? line-str) (str/trim line-str))]
    (if (or (nil? trimmed) (str/blank? trimmed))
      {:state state :response {"ok" false "error" "empty-line"} :net-envelopes [] :stdout-events []}
      (try
        (let [cmd-map (parse-json-str trimmed)]
          (if (and (map? cmd-map) (contains? cmd-map "cmd"))
            (handle-command state cmd-map privkey-bytes)
            {:state state :response {"ok" false "error" "malformed-request"} :net-envelopes [] :stdout-events []}))
        (catch #?(:clj Exception :cljs :default) _
          {:state state :response {"ok" false "error" "malformed-request"} :net-envelopes [] :stdout-events []})))))

;; -----------------------------------------------------------------------------
;; Multi-Subnet Multiplexer (Milestone 12 - Step 12A)
;; -----------------------------------------------------------------------------

(defn init-multi-subnet-multiplexer
  "Initializes a pure multi-subnet multiplexer state map over a single Rule 4 connection pool.
   Maintains isolated per-subnet state-machine instances without splitting connection liveness."
  [opts]
  {:subnets (or (:subnets opts) {})
   :conn (or (:conn opts) nil)
   :diagnostics (merge {:unroutable-dropped 0} (:diagnostics opts))})

(defn register-subnet-instance
  "Registers or updates a subnet state machine instance in the multiplexer."
  [mux subnet-id instance-state]
  (let [sid (str (or subnet-id "global"))
        inst (or (:instance instance-state) instance-state)]
    (assoc-in mux [:subnets sid] (assoc inst :subnet-id sid))))

(defn remove-subnet-instance
  "Removes a subnet state machine instance from the multiplexer."
  [mux subnet-id]
  (let [sid (str (or subnet-id "global"))]
    (update mux :subnets dissoc sid)))

(defn- handle-multiplexed-anchor-effects
  "Propagates any child-to-parent :anchor-to-parent effects across registered subnets in `mux`."
  [mux effects now-ms]
  (reduce (fn [{:keys [mux effs]} eff]
            (if (= :anchor-to-parent (:effect eff))
              (let [parent-id (str (:parent-subnet eff))
                    parent-inst (get-in mux [:subnets parent-id])]
                (if-not (and parent-inst (:bitecho.subnet/unified? parent-inst))
                  ;; Parent subnet not locally hosted on this multiplexer; keep effect for network propagation
                  {:mux mux :effs (conj effs eff)}
                  (let [auth (or (get-in eff [:pointer :pointer/authority])
                                 (get-in eff [:pointer :authority]))
                        dac (or (:dac eff) (get-in eff [:pointer :pointer/proof :dac]))
                        cur-ep (or (:epoch mux) (get-in eff [:state-root :parent-epoch]))
                        b-res (core-subnet/reduce-subnet parent-inst
                                                         (cond-> {:type :put-blob
                                                                  :blob (:blob eff)
                                                                  :sender auth
                                                                  :now-ms now-ms}
                                                           dac (assoc :dac dac)
                                                           (some? cur-ep) (assoc :epoch cur-ep)))
                        p-res (core-subnet/reduce-subnet (:state b-res)
                                                         (cond-> {:type :publish-pointer
                                                                  :pointer (:pointer eff)
                                                                  :sender auth
                                                                  :now-ms now-ms}
                                                           dac (assoc :dac dac)
                                                           (some? cur-ep) (assoc :epoch cur-ep)))
                        updated-mux (assoc-in mux [:subnets parent-id] (:state p-res))
                        parent-effs (into (vec (or (:effects b-res) []))
                                          (or (:effects p-res) []))
                        nested (handle-multiplexed-anchor-effects updated-mux parent-effs now-ms)]
                    {:mux (:mux nested)
                     :effs (into (conj effs eff) (:effs nested))})))
              {:mux mux :effs (conj effs eff)}))
          {:mux mux :effs []}
          effects))

(defn route-multiplexed-envelope
  "Routes an incoming wire envelope to the matching registered subnet state machine by :subnet-id.
   If envelope targets an unregistered subnet, drops fail-closed, increments :unroutable-dropped,
   and surfaces a counted :diagnose effect (Rule 5)."
  [mux envelope privkey-bytes]
  (let [sub-id (str (or (when (map? envelope)
                          (or (:subnet-id envelope)
                              (get envelope "subnet-id")
                              (get envelope "subnet_id")))
                        "global"))
        instance (get-in mux [:subnets sub-id])]
    (if-not instance
      (let [new-mux (update-in mux [:diagnostics :unroutable-dropped] (fnil inc 0))
            diag-event {"event" "unroutable-subnet-dropped"
                        "effect" :diagnose
                        "reason" :unroutable-subnet-dropped
                        "subnet" sub-id}]
        {:mux new-mux
         :net-envelopes []
         :stdout-events [diag-event]})
      (if (:bitecho.subnet/unified? instance)
        (let [sub-event (or (:event envelope) envelope)
              res (core-subnet/reduce-subnet instance sub-event)
              now-ms (long (or (:now-ms sub-event) (:now-ms envelope) 0))
              handled (handle-multiplexed-anchor-effects (assoc-in mux [:subnets sub-id] (:state res))
                                                         (or (:effects res) [])
                                                         now-ms)]
          {:mux (:mux handled)
           :effects (:effs handled)
           :net-envelopes []
           :stdout-events []})
        (let [res (handle-wire-payload instance envelope privkey-bytes)
              old-mismatch (or (get-in instance [:diagnostics :subnet-mismatch-dropped])
                               (:subnet-mismatch-dropped instance)
                               0)
              new-mismatch (or (get-in (:state res) [:diagnostics :subnet-mismatch-dropped])
                               (:subnet-mismatch-dropped (:state res))
                               0)
              delta (max 0 (- (long new-mismatch) (long old-mismatch)))
              new-mux (-> mux
                          (assoc-in [:subnets sub-id] (:state res))
                          (cond-> (pos? delta)
                            (update-in [:diagnostics :subnet-mismatch-dropped] (fnil + 0) delta)))]
          {:mux new-mux
           :net-envelopes (or (:net-envelopes res) [])
           :stdout-events (or (:stdout-events res) [])})))))

(defn dispatch-multiplexed-command
  "Dispatches a command map to a specific subnet instance in the multiplexer.
   Tags outgoing network envelopes with the instance's :subnet-id."
  [mux subnet-id cmd-map privkey-bytes]
  (let [sub-id (str (or subnet-id
                        (get cmd-map "subnet_id")
                        (get cmd-map "subnet-id")
                        (:subnet-id cmd-map)
                        "global"))
        instance (get-in mux [:subnets sub-id])]
    (if-not instance
      {:mux mux
       :response {"ok" false "error" "subnet-not-found" "subnet" sub-id}
       :net-envelopes []
       :stdout-events []}
      (if (:bitecho.subnet/unified? instance)
        (let [now-ms (long (or (:now-ms cmd-map) 0))
              res (core-subnet/reduce-subnet instance cmd-map)
              handled (handle-multiplexed-anchor-effects (assoc-in mux [:subnets sub-id] (:state res))
                                                         (or (:effects res) [])
                                                         now-ms)]
          {:mux (:mux handled)
           :response (if (:applied? res)
                       (cond-> {"ok" true "subnet" sub-id}
                         (:anchor res) (assoc "anchor" (:anchor res)))
                       (if (= :epoch-tick (:type cmd-map))
                         {"ok" true "subnet" sub-id "unchanged" true}
                         {"ok" false "error" (str (:error res)) "subnet" sub-id}))
           :effects (:effs handled)
           :net-envelopes []
           :stdout-events []})
        (let [res (handle-command instance cmd-map privkey-bytes)
              tagged-envs (mapv (fn [e]
                                  (cond-> e
                                    (or (nil? (:subnet-id e)) (= (:subnet-id e) "global"))
                                    (assoc :subnet-id sub-id)))
                                (or (:net-envelopes res) []))
              new-mux (assoc-in mux [:subnets sub-id] (:state res))]
          {:mux new-mux
           :response (:response res)
           :net-envelopes tagged-envs
           :stdout-events (or (:stdout-events res) [])})))))

;; -----------------------------------------------------------------------------
;; Authority-Signed Bootstrap & Domain Discovery (Milestone 12 - Step 12B)
;; -----------------------------------------------------------------------------

(defn normalize-nodes-for-bootstrap
  "Deterministically sorts and canonicalizes a collection or map of validator node descriptors."
  [nodes]
  (let [node-seq (cond
                   (map? nodes) (map (fn [[k v]] (assoc v :node-id (name k))) nodes)
                   (sequential? nodes) nodes
                   :else [])
        canon (mapv (fn [n]
                      (cond-> {:node-id (str (or (:node-id n) (:id n) "node"))
                               :ip (str (:ip n "127.0.0.1"))
                               :port (long (or (:port n) 9000))
                               :agent-port (long (or (:agent-port n) 9001))
                               :pubkey (str (or (:pubkey n) ""))
                               :fingerprint (str (or (:fingerprint n) ""))
                               :ice-ufrag (str (or (:ice-ufrag n) ""))
                               :ice-pwd (str (or (:ice-pwd n) ""))}
                        (:agent-tcp-port n) (assoc :agent-tcp-port (long (:agent-tcp-port n)))
                        (:ingress-host n) (assoc :ingress-host (str (:ingress-host n)))
                        (:ingress-port n) (assoc :ingress-port (long (:ingress-port n)))))
                    node-seq)]
    (vec (sort-by (fn [n] (str (:node-id n) "|" (:pubkey n))) canon))))

(defn canonical-bootstrap-payload
  "Constructs the canonical tuple for Ed25519 signing and verification of a bootstrap descriptor."
  [descriptor]
  ["bitecho-bootstrap-descriptor-v1"
   (str (:domain descriptor))
   (normalize-nodes-for-bootstrap (:nodes descriptor))
   (str (:authority-pubkey descriptor))
   (long (or (:issued-epoch descriptor) 0))
   (long (or (:expires-epoch descriptor) 0))])

(defn- bootstrap-valid-long?
  [x]
  (and (integer? x)
       #?(:clj (<= Long/MIN_VALUE x Long/MAX_VALUE)
          :cljs (and (>= x -9007199254740991) (<= x 9007199254740991)))))

(defn- normalize-bootstrap-authority
  "Normalizes classical hex authority pubkeys to lowercase, and strictly validates
   v1 `echp1...` Principal IDs (failing closed on uppercase or bad checksum)."
  [s]
  (when (string? s)
    (let [tr (str/trim s)]
      (when-not (str/blank? tr)
        (if (str/starts-with? (str/lower-case tr) "echp1")
          (let [r (principal/normalize-id tr {:allow-v0? false})]
            (when (:ok? r) (:principal-id r)))
          (str/lower-case tr))))))

(defn sign-bootstrap-descriptor
  "Signs a bootstrap descriptor map using either:
   - a classical Ed25519 private key (bytes/hex), returning `:signature`, OR
   - a PQC signer-ctx map (`{:signer-alg :mldsa65|:multisig-mldsa65 ...}`),
     returning `:principal-proof` (`:context :pointer`)."
  [authority-signer descriptor]
  (if (map? authority-signer)
    (let [canon-bytes (crypto/canonical-signing-bytes (canonical-bootstrap-payload descriptor))
          proof (if (= :multisig-mldsa65 (:signer-alg authority-signer))
                  (let [ms-desc (or (:multisig-descriptor authority-signer) (:descriptor authority-signer))
                        ms-id-res (principal/derive-principal-id :multisig-mldsa65 ms-desc)
                        member-proofs (mapv (fn [s]
                                              (let [r (principal/sign-principal-proof
                                                       {:signer-alg :mldsa65
                                                        :signer-pk (:signer-pk s)
                                                        :signer-sk (:signer-sk s)
                                                        :context :pointer}
                                                       canon-bytes
                                                       (pqc/default-mldsa65-provider))]
                                                (when-not (:ok? r)
                                                  (throw (ex-info (str "Failed to sign multisig bootstrap member proof: " (:error r))
                                                                  {:error (:error r)})))
                                                (:proof r)))
                                            (:signers authority-signer))]
                    (when-not (:ok? ms-id-res)
                      (throw (ex-info (str "Failed to derive multisig bootstrap principal ID: " (:error ms-id-res))
                                      {:error (:error ms-id-res)})))
                    {:principal-id (:principal-id ms-id-res)
                     :signer-alg :multisig-mldsa65
                     :multisig-descriptor ms-desc
                     :member-proofs member-proofs
                     :context :pointer})
                  (let [proof-res (principal/sign-principal-proof
                                   (assoc authority-signer :context :pointer)
                                   canon-bytes
                                   (pqc/default-mldsa65-provider))]
                    (when-not (:ok? proof-res)
                      (throw (ex-info (str "Failed to sign bootstrap descriptor principal-proof: " (:error proof-res))
                                      {:error (:error proof-res)})))
                    (:proof proof-res)))]
      (assoc descriptor :principal-proof proof))
    (let [payload (canonical-bootstrap-payload descriptor)
          sig (crypto/sign-canonical authority-signer payload)
          sig-hex (if (string? sig) sig (basalt/bytes->hex sig))]
      (assoc descriptor :signature sig-hex))))

(defn verify-bootstrap-descriptor
  "Cryptographically verifies an authority-signed bootstrap descriptor against
   `expected-authority-pubkey` (single authority string or non-empty collection of
   trusted authorities — Ed25519 SPKI/raw hex or `echp1...` Principal ID) and `current-epoch`.
   Supports optional 4th `opts` `{:require-pqc-identity? <bool>}`.
   Fails closed on classical Ed25519 when `:require-pqc-identity?` is true or authority is `echp1...`."
  ([expected-authority-pubkey descriptor current-epoch]
   (verify-bootstrap-descriptor expected-authority-pubkey descriptor current-epoch nil))
  ([expected-authority-pubkey descriptor current-epoch opts]
   (let [[expected-auths desc epoch]
         (if (and (map? expected-authority-pubkey)
                  (or (string? descriptor) (set? descriptor) (sequential? descriptor)))
           [descriptor expected-authority-pubkey current-epoch]
           [expected-authority-pubkey descriptor current-epoch])]
     (try
       (let [raw-auth-seq (cond
                            (string? expected-auths) [expected-auths]
                            (or (set? expected-auths) (sequential? expected-auths)) (seq expected-auths)
                            :else nil)
             valid-expected? (when raw-auth-seq
                               (every? #(some? (normalize-bootstrap-authority %)) raw-auth-seq))
             trusted-auths (when (and raw-auth-seq valid-expected?)
                             (into #{} (keep normalize-bootstrap-authority) raw-auth-seq))]
         (cond
           (or (nil? raw-auth-seq) (not valid-expected?) (empty? trusted-auths))
           {:ok? false :valid? false :error :missing-expected-authority-pubkey}

           (not (map? desc))
           {:ok? false :valid? false :error "invalid-descriptor-map"}

           :else
           (let [raw-auth-pub (:authority-pubkey desc)
                 auth-pub (when (some? raw-auth-pub)
                            (normalize-bootstrap-authority (str raw-auth-pub)))
                 sig (:signature desc)
                 pproof (or (:principal-proof desc) (get desc "principal_proof"))
                 single-trusted (when (= 1 (count trusted-auths)) (first trusted-auths))
                 eff-auth (or auth-pub single-trusted)]
             (cond
               (and (not (map? pproof)) (str/blank? (str sig)))
               {:ok? false :valid? false :error "missing-signature"}

               (and (some? raw-auth-pub) (nil? auth-pub))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (and (some? auth-pub) (not (contains? trusted-auths auth-pub)))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (some? (:principal-proof-error desc))
               {:ok? false :valid? false :error "invalid-principal-proof"}

               (and (nil? auth-pub) (nil? single-trusted))
               {:ok? false :valid? false :error :authority-pubkey-mismatch}

               (and (some? epoch) (not (bootstrap-valid-long? epoch)))
               {:ok? false :valid? false :error "verification-failed: invalid-current-epoch"}

               (and (some? (:expires-epoch desc)) (not (bootstrap-valid-long? (:expires-epoch desc))))
               {:ok? false :valid? false :error "verification-failed: invalid-expires-epoch"}

               (and (some? (:issued-epoch desc)) (not (bootstrap-valid-long? (:issued-epoch desc))))
               {:ok? false :valid? false :error "verification-failed: invalid-issued-epoch"}

               (and (some? epoch) (integer? (:expires-epoch desc))
                    (> (long epoch) (long (:expires-epoch desc))))
               {:ok? false :valid? false :error "descriptor-expired"}

               (and (some? epoch) (integer? (:issued-epoch desc))
                    (< (long epoch) (long (:issued-epoch desc))))
               {:ok? false :valid? false :error "descriptor-not-yet-valid"}

               :else
               (let [req-pqc? (boolean (:require-pqc-identity? opts))
                     pqc-auth? (boolean (and (string? eff-auth) (str/starts-with? eff-auth "echp1")))
                     allow-v0? (and (not req-pqc?) (not pqc-auth?))
                     payload (canonical-bootstrap-payload desc)
                     valid? (cond
                              (map? pproof)
                              (let [canon-bytes (crypto/canonical-signing-bytes payload)
                                    ver (principal/verify-principal-proof
                                         eff-auth canon-bytes pproof
                                         (pqc/default-mldsa65-provider)
                                         {:context :pointer :allow-v0? allow-v0?})]
                                (and (true? (:ok? ver))
                                     (or allow-v0?
                                         (principal/pqc-signer-alg? (:signer-alg ver)))))

                              (and allow-v0? (string? sig) (not (str/blank? sig)))
                              (crypto/verify-canonical eff-auth payload sig)

                              :else false)]
                 (if valid?
                   {:ok? true :valid? true :descriptor desc}
                   {:ok? false :valid? false :error "invalid-authority-signature"}))))))
       (catch #?(:clj Exception :cljs :default) e
         {:ok? false :valid? false :error (str "verification-failed: " #?(:clj (.getMessage e) :cljs (.-message e)))})))))

(defn- parse-single-node-txt-block-pure
  "Extracts a validator node map from a text block starting with 'Node: <id>' in pure .cljc."
  [block-str]
  (let [id-match (re-find #"(?i)Node:\s*([a-zA-Z0-9_\-]+)" block-str)
        node-id (when id-match (keyword (second id-match)))
        cluster-match (re-find #"(?i)Cluster Address:\s*([^\s:]+):([0-9]+)" block-str)
        agent-match (re-find #"(?i)Agent Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        agent-tcp-match (re-find #"(?i)Agent TCP Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        agent-proxy-match (re-find #"(?i)Agent HTTPS/Proxy Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        pubkey-match (re-find #"(?i)Ed25519 Pubkey:\s*([0-9a-fA-F]+)" block-str)
        fp-match (re-find #"(?i)DTLS Fingerprint:\s*([0-9a-fA-F:]+)" block-str)
        ice-match (re-find #"(?i)ICE Credentials:\s*ufrag=([^\s]+)\s+pwd=([^\s]+)" block-str)]
    (when node-id
      [node-id
       (cond-> {:node-id (name node-id)
                :ip (when cluster-match (nth cluster-match 1))
                :port (when cluster-match (parse-long-safe (nth cluster-match 2) 9000))
                :agent-port (when agent-match (parse-long-safe (nth agent-match 2) 9001))
                :pubkey (when pubkey-match (str/lower-case (second pubkey-match)))
                :fingerprint (when fp-match (str/upper-case (second fp-match)))
                :ice-ufrag (when ice-match (nth ice-match 1))
                :ice-pwd (when ice-match (nth ice-match 2))}
         agent-tcp-match (assoc :agent-tcp-port (parse-long-safe (nth agent-tcp-match 2) 9002))
         agent-proxy-match (assoc :ingress-host (nth agent-proxy-match 1)
                                  :ingress-port (parse-long-safe (nth agent-proxy-match 2) 443)))])))

(defn format-bootstrap-txt-pure
  "Renders a bootstrap descriptor map into canonical bootstrap.txt string format in pure .cljc."
  [desc]
  (let [header-lines (cond-> [(str "Network: " (name (or (:network desc) :devnet)))]
                       (:domain desc) (conj (str "Domain: " (:domain desc)))
                       (:authority-pubkey desc) (conj (str "Authority Pubkey: " (:authority-pubkey desc)))
                       (:issued-epoch desc) (conj (str "Issued Epoch: " (:issued-epoch desc)))
                       (:expires-epoch desc) (conj (str "Expires Epoch: " (:expires-epoch desc)))
                       (:signature desc) (conj (str "Authority Signature: " (:signature desc)))
                       (map? (:principal-proof desc))
                       (conj (str "Authority Principal Proof: "
                                  (fressian/bytes->hex (fressian/encode-wire (:principal-proof desc)))))
                       (:treasury-pubkey desc) (conj (str "Treasury Public Key: " (:treasury-pubkey desc)))
                       (:custody-pubkey desc) (conj (str "Custody Public Key: " (:custody-pubkey desc)))
                       (:directory-pubkey desc) (conj (str "Directory Authority Public Key: " (:directory-pubkey desc)))
                       (contains? desc :economy-enabled?) (conj (str "Economy Enabled: " (boolean (:economy-enabled? desc))))
                       (:burn-floor desc) (conj (str "Burn Floor: " (:burn-floor desc)))
                       (:min-signaling-burn desc) (conj (str "Min Signaling Burn: " (:min-signaling-burn desc))))
        norm-nodes (normalize-nodes-for-bootstrap (:nodes desc))
        node-blocks (map (fn [n]
                           (str "Node: " (:node-id n) "\n"
                                "Cluster Address: " (:ip n) ":" (:port n) "\n"
                                "Agent Ingress: " (:ip n) ":" (:agent-port n) "\n"
                                (when-let [atp (:agent-tcp-port n)]
                                  (str "Agent TCP Ingress: " (:ip n) ":" atp "\n"))
                                (when-let [ih (:ingress-host n)]
                                  (str "Agent HTTPS/Proxy Ingress: " ih ":" (or (:ingress-port n) 443) "\n"))
                                "Ed25519 Pubkey: " (:pubkey n) "\n"
                                "DTLS Fingerprint: " (:fingerprint n) "\n"
                                "ICE Credentials: ufrag=" (:ice-ufrag n) " pwd=" (:ice-pwd n) "\n"))
                         norm-nodes)]
    (str (str/join "\n" header-lines) "\n\n" (str/join "\n" node-blocks))))

(defn parse-bootstrap-descriptor-pure
  "Parses an EDN or text format bootstrap descriptor into a map (including Node: blocks).
   Pure Sans-IO cross-platform helper for JVM and JS runtimes."
  [str-or-map]
  (let [parsed
        (cond
          (map? str-or-map) str-or-map
          (string? str-or-map)
          (let [trimmed (str/trim str-or-map)]
            (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed ";;"))
              (try
                (edn/read-string trimmed)
                (catch #?(:clj Exception :cljs :default) _ nil))
              (let [lines (str/split-lines trimmed)
                    node-blocks (rest (str/split trimmed #"(?im)(?=^Node:\s*)"))
                    nodes-map (into {} (keep parse-single-node-txt-block-pure node-blocks))]
                (reduce (fn [acc line]
                          (let [t (str/trim line)]
                            (cond
                              (re-find #"^Network:\s*(.+)$" t)
                              (assoc acc :network (keyword (str/lower-case (str/trim (second (re-find #"^Network:\s*(.+)$" t))))))
                              (re-find #"^Domain:\s*(.+)$" t)
                              (assoc acc :domain (str/trim (second (re-find #"^Domain:\s*(.+)$" t))))
                              (re-find #"^Authority Pubkey:\s*(.+)$" t)
                              (assoc acc :authority-pubkey (str/trim (second (re-find #"^Authority Pubkey:\s*(.+)$" t))))
                              (re-find #"^Issued Epoch:\s*(\d+)$" t)
                              (assoc acc :issued-epoch (parse-long-safe (second (re-find #"^Issued Epoch:\s*(\d+)$" t)) 0))
                              (re-find #"^Expires Epoch:\s*(\d+)$" t)
                              (assoc acc :expires-epoch (parse-long-safe (second (re-find #"^Expires Epoch:\s*(\d+)$" t)) 0))
                              (re-find #"^Authority Signature:\s*(.+)$" t)
                              (assoc acc :signature (str/trim (second (re-find #"^Authority Signature:\s*(.+)$" t))))
                              (re-find #"^Authority Principal Proof:\s*([^\s]+)$" t)
                              (let [raw-pp (str/trim (second (re-find #"^Authority Principal Proof:\s*([^\s]+)$" t)))
                                    parsed-pp (when (and (<= (count raw-pp) 262144) (even? (count raw-pp)))
                                                (try (fressian/decode-wire (fressian/hex->bytes raw-pp))
                                                     (catch #?(:clj Exception :cljs :default) _ nil)))]
                                (if (map? parsed-pp)
                                  (assoc acc :principal-proof parsed-pp)
                                  (assoc acc :principal-proof-error :invalid-principal-proof)))
                              (re-find #"^Treasury Public Key:\s*(.+)$" t)
                              (assoc acc :treasury-pubkey (str/trim (second (re-find #"^Treasury Public Key:\s*(.+)$" t))))
                              (re-find #"^Custody Public Key:\s*(.+)$" t)
                              (assoc acc :custody-pubkey (str/trim (second (re-find #"^Custody Public Key:\s*(.+)$" t))))
                              (re-find #"^Directory Authority Public Key:\s*(.+)$" t)
                              (assoc acc :directory-pubkey (str/trim (second (re-find #"^Directory Authority Public Key:\s*(.+)$" t))))
                              (re-find #"(?i)^Economy Enabled:\s*(.+)$" t)
                              (assoc acc :economy-enabled? (= "true" (str/lower-case (str/trim (second (re-find #"(?i)^Economy Enabled:\s*(.+)$" t))))))
                              (re-find #"(?i)^Burn Floor:\s*(\d+)$" t)
                              (assoc acc :burn-floor (parse-long-safe (second (re-find #"(?i)^Burn Floor:\s*(\d+)$" t)) 0))
                              (re-find #"(?i)^Min Signaling Burn:\s*(\d+)$" t)
                              (assoc acc :min-signaling-burn (parse-long-safe (second (re-find #"(?i)^Min Signaling Burn:\s*(\d+)$" t)) 0))
                              (re-find #"(?i)^(?:Relay URL|relay)[=:]\s*(.+)$" t)
                              (assoc acc :relay-url (str/trim (second (re-find #"(?i)^(?:Relay URL|relay)[=:]\s*(.+)$" t))))
                              :else acc)))
                        {:nodes nodes-map}
                        lines))))
          :else nil)]
    (when (map? parsed)
      (cond-> parsed
        (and (nil? (:relay-url parsed))
             (= "bitecho.org" (:domain parsed)))
        (assoc :relay-url "https://ns1.bitecho.org")))))

(defn verify-federated-domain-bootstrap
  "Validates that a domain descriptor (EDN or text) was signed by expected authority pubkey
   (or `echp1...` Principal ID / collection) and has not expired."
  ([domain _doh-or-edn-txt _current-epoch]
   {:ok? false :valid? false :error :missing-expected-authority-pubkey :domain domain})
  ([domain doh-or-edn-txt current-epoch expected-authority-pubkey]
   (verify-federated-domain-bootstrap domain doh-or-edn-txt current-epoch expected-authority-pubkey nil))
  ([domain doh-or-edn-txt current-epoch expected-authority-pubkey opts]
   (let [trusted-check (verify-bootstrap-descriptor expected-authority-pubkey {} current-epoch opts)]
     (if (= :missing-expected-authority-pubkey (:error trusted-check))
       {:ok? false :valid? false :error :missing-expected-authority-pubkey :domain domain}
       (let [desc (parse-bootstrap-descriptor-pure doh-or-edn-txt)]
         (cond
           (nil? desc)
           {:ok? false :valid? false :error "malformed-descriptor" :domain domain}

           (and domain (not= (str (:domain desc)) (str domain)))
           {:ok? false :valid? false :error "domain-mismatch" :domain domain :descriptor-domain (:domain desc)}

           :else
           (let [res (verify-bootstrap-descriptor expected-authority-pubkey desc current-epoch opts)]
             (assoc res :domain domain))))))))

;; -----------------------------------------------------------------------------
;; Rendezvous Subnet Advertisements
;; -----------------------------------------------------------------------------

(def build-subnet-advertisement
  "Constructs and signs an authority rendezvous advertisement for a subnet."
  rendezvous/build-subnet-advertisement)

(def parse-subnet-advertisement
  "Validates structure and signature of a rendezvous subnet advertisement map."
  rendezvous/parse-subnet-advertisement)

;; -----------------------------------------------------------------------------
;; Milestone 12 Demonstrations (Step 12A & Step 12B)
;; -----------------------------------------------------------------------------

(defn run-zero-burn-team-subnet-demo
  "Demonstrates an isolated zero-burn team subnet processing offer, accept, and sealed messaging
   without requiring ECH balance or incurring burn fees."
  []
  (let [kp-alice (crypto/generate-keypair)
        kp-bob (crypto/generate-keypair)
        alice-pub (basalt/bytes->hex (:public-key kp-alice))
        bob-pub (basalt/bytes->hex (:public-key kp-bob))
        subnet "team-subnet-engineering"
        alice-init (init-light-state {:pubkey-hex alice-pub}
                                     {:subnet-id subnet :economy-enabled? false :burn-floor 0})
        bob-init (init-light-state {:pubkey-hex bob-pub}
                                   {:subnet-id subnet :economy-enabled? false :burn-floor 0})
        ;; 1. Alice initiates offer
        offer-res (handle-command alice-init
                                  {"cmd" "offer" "callee" bob-pub "peer" bob-pub "price" 0 "burn" 0}
                                  (:private-key kp-alice))
        session-id (get-in offer-res [:response "session_id"])
        ;; 2. Deliver all offer envelopes to Bob
        bob-after-offer (reduce (fn [st env]
                                  (:state (handle-wire-payload st env (:private-key kp-bob))))
                                bob-init
                                (:net-envelopes offer-res))
        ;; 3. Bob accepts offer
        accept-res (handle-command bob-after-offer
                                   {"cmd" "accept" "session_id" session-id}
                                   (:private-key kp-bob))
        ;; 4. Deliver accept envelopes to Alice
        alice-after-accept (reduce (fn [st env]
                                     (:state (handle-wire-payload st env (:private-key kp-alice))))
                                   (:state offer-res)
                                   (:net-envelopes accept-res))
        ;; 5. Alice sends message
        send-res (handle-command alice-after-accept
                                 {"cmd" "send" "session_id" session-id "text" "Deploying v2.4 to staging..."}
                                 (:private-key kp-alice))
        ;; 6. Deliver send envelopes to Bob
        bob-final (reduce (fn [st env]
                            (:state (handle-wire-payload st env (:private-key kp-bob))))
                          (:state accept-res)
                          (:net-envelopes send-res))
        alice-final (:state send-res)
        alice-burned (get-in alice-final [:local-accounting :burned-ech] 0)
        bob-burned (get-in bob-final [:local-accounting :burned-ech] 0)
        inbox (:inbox bob-final)]
    {:ok? (and (= 0 alice-burned)
               (= 0 bob-burned)
               (= 1 (count inbox))
               (= "Deploying v2.4 to staging..." (:text (first inbox))))
     :subnet-id subnet
     :economy-enabled? false
     :alice-pubkey alice-pub
     :bob-pubkey bob-pub
     :session-id session-id
     :alice-burned alice-burned
     :bob-burned bob-burned
     :messages-received (count inbox)
     :last-message (first inbox)
     :verified? true}))

(defn run-two-domain-federation-demo
  "Demonstrates cross-domain federation between alpha.bitecho.local and beta.bitecho.local
   with descriptor verification, rendezvous relay, and inter-subnet envelope multiplexing."
  []
  (let [kp-a (crypto/generate-keypair)
        kp-b (crypto/generate-keypair)
        pub-a (basalt/bytes->hex (:public-key kp-a))
        pub-b (basalt/bytes->hex (:public-key kp-b))
        domain-a "alpha.bitecho.local"
        domain-b "beta.bitecho.local"
        current-epoch 42
        desc-a {:domain domain-a
                :authority-pubkey pub-a
                :issued-epoch current-epoch
                :expires-epoch (+ current-epoch 100)
                :nodes [{:node-id "alpha-node-1" :ip "10.0.1.1" :port 9000 :agent-port 9001 :pubkey pub-a
                         :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                         :ice-ufrag "ufrag-a" :ice-pwd "pwd-a"}]}
        desc-b {:domain domain-b
                :authority-pubkey pub-b
                :issued-epoch current-epoch
                :expires-epoch (+ current-epoch 100)
                :nodes [{:node-id "beta-node-1" :ip "10.0.2.1" :port 9000 :agent-port 9001 :pubkey pub-b
                         :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                         :ice-ufrag "ufrag-b" :ice-pwd "pwd-b"}]}
        signed-a (sign-bootstrap-descriptor (:private-key kp-a) desc-a)
        signed-b (sign-bootstrap-descriptor (:private-key kp-b) desc-b)
        v-a (verify-bootstrap-descriptor pub-a signed-a current-epoch)
        v-b (verify-bootstrap-descriptor pub-b signed-b current-epoch)
        fed-a (verify-federated-domain-bootstrap domain-a signed-a current-epoch pub-a)
        fed-b (verify-federated-domain-bootstrap domain-b signed-b current-epoch pub-b)
        ;; Rendezvous subnet advertisement for domain B
        ad-b (rendezvous/build-subnet-advertisement pub-b (:private-key kp-b)
                                                    {:subnet-id "beta-subnet"
                                                     :domain domain-b
                                                     :topic "subnet/beta-subnet"
                                                     :economy-enabled? false
                                                     :burn-floor 0})
        parsed-ad (rendezvous/parse-subnet-advertisement ad-b)
        ;; Multiplexer with isolated subnets
        node-a-state (init-light-state {:pubkey-hex pub-a} {:subnet-id "alpha-subnet"})
        node-b-state (init-light-state {:pubkey-hex pub-b} {:subnet-id "beta-subnet"})
        mux (-> (init-multi-subnet-multiplexer {})
                (register-subnet-instance "alpha-subnet" node-a-state)
                (register-subnet-instance "beta-subnet" node-b-state))
        ;; Route envelope targeting beta-subnet
        env-for-b {:protocol-version current-wire-version
                   :wire-format current-wire-format
                   :subnet-id "beta-subnet"
                   :agent-pubkey pub-a
                   :event {:type :tick :epoch current-epoch}}
        routed-res (route-multiplexed-envelope mux env-for-b (:private-key kp-b))
        ;; Attempt to route envelope targeting unknown-subnet (fail-closed, Rule 5)
        env-unroutable {:protocol-version current-wire-version
                        :wire-format current-wire-format
                        :subnet-id "unknown-subnet"
                        :event {:type :tick}}
        unroutable-res (route-multiplexed-envelope (:mux routed-res) env-unroutable (:private-key kp-a))]
    {:ok? (and (:ok? v-a) (:ok? v-b)
               (:ok? fed-a) (:ok? fed-b)
               (:ok? parsed-ad)
               (= 1 (get-in unroutable-res [:mux :diagnostics :unroutable-dropped])))
     :domain-a domain-a
     :domain-b domain-b
     :domain-a-verified? (:ok? v-a)
     :domain-b-verified? (:ok? v-b)
     :advertisement-verified? (:ok? parsed-ad)
     :inter-subnet-routed? true
     :unroutable-dropped (get-in unroutable-res [:mux :diagnostics :unroutable-dropped])
     :verified? true}))

;; -----------------------------------------------------------------------------
;; Milestone 16 Demonstration: 3-Way Zero-Burn P2P & Broadcast Mesh (Step 16B/16C)
;; -----------------------------------------------------------------------------

(defn run-three-way-p2p-broadcast-demo
  "Demonstrates 3-way zero-burn P2P & broadcast mesh across Browser, JVM, and Node.js
   on a caller-specified subnet (defaulting to `config/default-network-uri`) with DAC anchor
   verification, mDNS/direct ICE candidate signaling, and gossip deduplication."
  ([] (run-three-way-p2p-broadcast-demo config/default-network-uri))
  ([subnet-id]
   (let [kp-anchor (crypto/generate-keypair)
         anchor-pub (basalt/bytes->hex (:public kp-anchor))
         kp-simon (crypto/generate-keypair)
         kp-nexus (crypto/generate-keypair)
         kp-axiom (crypto/generate-keypair)
         pub-simon (basalt/bytes->hex (:public kp-simon))
         pub-nexus (basalt/bytes->hex (:public kp-nexus))
         pub-axiom (basalt/bytes->hex (:public kp-axiom))
         subnet-id (or subnet-id config/default-network-uri)
         issue-dac (fn [delegate-pub]
                     (create-dac (:private kp-anchor)
                                 {:anchor-pubkey anchor-pub
                                  :agent-pubkey delegate-pub
                                  :issued-epoch 10
                                  :expires-epoch 100
                                  :max-spend-per-epoch 1000
                                  :scopes ["broadcast" "gossip" "offer" "send"]}))
         dac-simon (issue-dac pub-simon)
         dac-nexus (issue-dac pub-nexus)
         dac-axiom (issue-dac pub-axiom)
         init-peer (fn [pub dac]
                     (-> (init-light-state {:pubkey-hex pub}
                                           {:subnet-id subnet-id
                                            :economy-enabled? false
                                            :burn-floor 0
                                            :trusted-dac-anchors #{anchor-pub}
                                            :epoch 10})
                         (assoc :dac dac)))
         simon-0 (init-peer pub-simon dac-simon)
         nexus-0 (init-peer pub-nexus dac-nexus)
         axiom-0 (init-peer pub-axiom dac-axiom)
        ;; 1. Open 1-to-1 channel Simon <-> Nexus and upgrade via p2p-offer / p2p-answer
         offer-sn (handle-command simon-0
                                  {"cmd" "offer" "callee" pub-nexus "peer" pub-nexus "price" 0 "burn" 0}
                                  (:private kp-simon))
         sid-sn (get-in offer-sn [:response "session_id"])
         nexus-1 (reduce (fn [st env] (:state (handle-wire-payload st env (:private kp-nexus))))
                         nexus-0
                         (:net-envelopes offer-sn))
         accept-sn (handle-command nexus-1
                                   {"cmd" "accept" "session_id" sid-sn}
                                   (:private kp-nexus))
         simon-1 (reduce (fn [st env] (:state (handle-wire-payload st env (:private kp-simon))))
                         (:state offer-sn)
                         (:net-envelopes accept-sn))
         p2p-off (handle-command simon-1
                                 {"cmd" "p2p-offer"
                                  "session_id" sid-sn
                                  "candidates" ["a=candidate:1 1 UDP 2122260223 a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d.local 54321 typ host"]
                                  "ice_ufrag" "simon-ufrag"
                                  "ice_pwd" "simon-pwd"
                                  "dtls_fingerprint" "AA:BB:CC:DD"}
                                 (:private kp-simon))
         nexus-2 (:state (handle-wire-payload (:state accept-sn)
                                              (first (:net-envelopes p2p-off))
                                              (:private kp-nexus)))
         p2p-ans (handle-command nexus-2
                                 {"cmd" "p2p-answer"
                                  "session_id" sid-sn
                                  "candidates" ["a=candidate:1 1 UDP 2122260223 nexus.ingress.bitecho.org 18443 typ srflx"]
                                  "ice_ufrag" "nexus-ufrag"
                                  "ice_pwd" "nexus-pwd"
                                  "dtls_fingerprint" "11:22:33:44"
                                  "transport" "direct-p2p"}
                                 (:private kp-nexus))
         simon-2 (:state (handle-wire-payload (:state p2p-off)
                                              (first (:net-envelopes p2p-ans))
                                              (:private kp-simon)))
        ;; P2P channel opens -> transition p2p-channel-state to connected: true on both sides
         nexus-p2p (handle-command (:state p2p-ans)
                                   {"cmd" "p2p-channel-state" "session_id" sid-sn "connected" true}
                                   (:private kp-nexus))
         simon-p2p (handle-command simon-2
                                   {"cmd" "p2p-channel-state" "session_id" sid-sn "connected" true}
                                   (:private kp-simon))
        ;; 2. 3-way Broadcast across Simon, Nexus, and Axiom on chat/simon-nexus-axiom
         b-simon (handle-command (:state simon-p2p)
                                 {"cmd" "broadcast" "text" "Browser ready on chat/simon-nexus-axiom" "subnet_id" subnet-id}
                                 (:private kp-simon))
         b-nexus (handle-command (:state nexus-p2p)
                                 {"cmd" "broadcast" "text" "JVM Light-Node ready on chat/simon-nexus-axiom" "subnet_id" subnet-id}
                                 (:private kp-nexus))
         b-axiom (handle-command axiom-0
                                 {"cmd" "broadcast" "text" "Node.js Light-Node ready on chat/simon-nexus-axiom" "subnet_id" subnet-id}
                                 (:private kp-axiom))
         env-s (first (:net-envelopes b-simon))
         env-n (first (:net-envelopes b-nexus))
         env-a (first (:net-envelopes b-axiom))
        ;; Deliver each peer's remote broadcasts (plus a duplicate of env-s to Nexus to test deduplication)
         nexus-final (reduce (fn [st env]
                               (:state (handle-wire-payload st env (:private kp-nexus))))
                             (:state b-nexus)
                             [env-s env-s env-a])
         simon-final (reduce (fn [st env]
                               (:state (handle-wire-payload st env (:private kp-simon))))
                             (:state b-simon)
                             [env-n env-a])
         axiom-final (reduce (fn [st env]
                               (:state (handle-wire-payload st env (:private kp-axiom))))
                             (:state b-axiom)
                             [env-s env-n])
         total-burned (+ (get-in simon-final [:local-accounting :burned-ech] 0)
                         (get-in nexus-final [:local-accounting :burned-ech] 0)
                         (get-in axiom-final [:local-accounting :burned-ech] 0))
         dups-dropped (get-in nexus-final [:diagnostics :broadcast-duplicates-dropped] 0)]
     {:ok? (and (= 0 total-burned)
                (= 3 (count (:broadcast-inbox nexus-final)))
                (= 3 (count (:broadcast-inbox simon-final)))
                (= 3 (count (:broadcast-inbox axiom-final)))
                (= 1 dups-dropped)
                (true? (get-in simon-final [:sessions sid-sn :p2p :connected?]))
                (true? (get-in nexus-final [:sessions sid-sn :p2p :connected?])))
      :subnet-id subnet-id
      :session-id sid-sn
      :p2p-status (if (get-in simon-final [:sessions sid-sn :p2p :connected?]) :connected :idle)
      :total-ech-burned total-burned
      :broadcast-count (count (:broadcast-inbox nexus-final))
      :duplicates-dropped dups-dropped
      :verified? true})))

;; -----------------------------------------------------------------------------
;; Human Anchor State & Command Reducer (Folded from bitecho.anchor.core in D31)
;; -----------------------------------------------------------------------------

(defn init-anchor-state
  "Initializes Human Anchor state wrapping light-node core with human-in-the-loop policy.
   Default policy enforces autonomous? false (human approval required)."
  ([] (init-anchor-state {} {}))
  ([identity-pub-map] (init-anchor-state identity-pub-map {}))
  ([identity-pub-map opts]
   (let [base-node (init-light-state (or identity-pub-map {}) (merge {:autonomous? false} opts))
         key-mode (or (:key-mode opts) :yubikey-discoverable)
         anchor-pub (:pubkey base-node)
         anchor-addr (when anchor-pub (bech32m/pubkey->bech32m anchor-pub "ech"))]
     (assoc base-node
            :anchor/role :human-anchor
            :key-mode key-mode
            :anchor-pubkey anchor-pub
            :anchor-address anchor-addr
            :hot-pubkey (or (:hot-pubkey opts) anchor-pub)
            :active-dac (:dac base-node)
            :privkey-bytes (:privkey-bytes opts)
            :service-offers (or (:service-offers opts) {})
            :pending-offers (or (:pending-offers opts) [])
            :supervised-agents (or (:supervised-agents opts) {})
            :offers-approved 0
            :offers-denied 0
            :last-denied-reason nil
            :fido-strength (fido/evaluate-authenticator-strength
                            {:aaguid (or (:aaguid opts) "2fc0579f-8113-47ea-b116-bb5a8db9202a")
                             :up? true :uv? true :be? true :bs? false})
            :team-call-subnet nil))))

(defn set-service-offer
  "Configures a service offer with price and burn floor in the anchor menu."
  [state service-id {:keys [name price burn-floor description]}]
  (assoc-in state [:service-offers (keyword service-id)]
            {:service-id (keyword service-id)
             :name (or name (clojure.core/name service-id))
             :price (or price 10)
             :burn-floor (or burn-floor 100)
             :description (or description "")}))

(defn queue-incoming-offer
  "Queues an incoming offer into pending-offers for human inspection and approval."
  [state offer]
  (let [offer-id (or (:offer-id offer) (:session-id offer) (str "offer-" (count (:pending-offers state))))
        offer-record (assoc offer :offer-id offer-id
                            :queued-at (or (:epoch state) 0))]
    (update state :pending-offers (fnil conj []) offer-record)))

(defn approve-offer
  "Human-in-the-loop action: approves a pending offer.
   Removes offer from pending-offers, increments :offers-approved,
   and returns [new-state effects]."
  [state offer-id & [accept-opts]]
  (let [pending (:pending-offers state)
        matching (first (filter #(= (:offer-id %) offer-id) pending))]
    (if-not matching
      [state [{:effect :diagnose :reason :offer-not-found :offer-id offer-id}]]
      (let [new-pending (vec (remove #(= (:offer-id %) offer-id) pending))
            new-state (-> state
                          (assoc :pending-offers new-pending)
                          (update :offers-approved (fnil inc 0)))
            effect {:effect :accept-offer
                    :offer-id offer-id
                    :peer-id (:peer-id matching)
                    :accepted-at (or (:epoch state) 0)
                    :opts accept-opts}]
        [new-state [effect]]))))

(defn deny-offer
  "Human-in-the-loop action: denies a pending offer with an explicit reason.
   Removes offer from pending-offers, increments :offers-denied,
   and returns [new-state effects]."
  [state offer-id & [reason]]
  (let [pending (:pending-offers state)
        matching (first (filter #(= (:offer-id %) offer-id) pending))
        rej-reason (or reason "denied-by-human-anchor")]
    (if-not matching
      [state [{:effect :diagnose :reason :offer-not-found :offer-id offer-id}]]
      (let [new-pending (vec (remove #(= (:offer-id %) offer-id) pending))
            new-state (-> state
                          (assoc :pending-offers new-pending)
                          (assoc :last-denied-reason rej-reason)
                          (update :offers-denied (fnil inc 0)))
            effect {:effect :diagnose
                    :reason :offer-denied-by-anchor
                    :offer-id offer-id
                    :peer-id (:peer-id matching)
                    :denial-reason rej-reason}]
        [new-state [effect]]))))

(def ^:private anchor-trust-boundary-disclosure
  "Trust boundary: when using user.id/PRF seed recovery, the 32-byte seed is reconstructed in browser memory during signing; the local device and JavaScript bundle (verified via SRI) must be trusted.")

(def ^:private anchor-origin-scoping-disclosure
  "Credentials are scoped per WebAuthn RP ID / origin; self-hosted origins must re-register or import via backup seed.")

(defn register-supervised-agent
  "Registers an autonomous or semi-autonomous agent supervised by this human anchor.
   Requires a valid signed DAC (either explicitly provided or signed using cold key in state).
   If no signed DAC can be established, fails closed and returns state unchanged."
  [state {:keys [agent-id hot-pubkey dac permissions max-spend scopes issued-epoch expires-epoch]}]
  (let [anchor-pub (:anchor-pubkey state)
        agent-key-hex (cond
                        (string? hot-pubkey) (normalize-pubkey-hex hot-pubkey)
                        (some? hot-pubkey) (normalize-pubkey-hex (basalt/bytes->hex hot-pubkey))
                        :else nil)
        effective-dac (or dac
                          (when (and (:privkey-bytes state) agent-key-hex anchor-pub)
                            (create-dac
                             (:privkey-bytes state)
                             {:anchor-pubkey (normalize-pubkey-hex anchor-pub)
                              :agent-pubkey agent-key-hex
                              :issued-epoch (or issued-epoch 0)
                              :expires-epoch (or expires-epoch 1000)
                              :max-spend-per-epoch (or max-spend 10000)
                              :scopes (or scopes ["gossip" "offer" "settle-intent" "transfer"])})))]
    (if-not (and (map? effective-dac) (:signature effective-dac) (:dac-id effective-dac))
      state
      (let [agent-record {:agent-id agent-id
                          :hot-pubkey agent-key-hex
                          :hot-address (when agent-key-hex (bech32m/pubkey->bech32m agent-key-hex "ech"))
                          :dac effective-dac
                          :status :active
                          :permissions (or permissions scopes [:offer :message :escrow])
                          :activity-log []
                          :registered-at (or (:epoch state) 0)}]
        (assoc-in state [:supervised-agents agent-id] agent-record)))))

(defn log-agent-activity
  "Appends an activity event to a supervised agent's activity log."
  [state agent-id event]
  (if (get-in state [:supervised-agents agent-id])
    (update-in state [:supervised-agents agent-id :activity-log]
               (fnil conj [])
               (assoc event :logged-at (or (:epoch state) 0)))
    state))

(defn pause-agent
  "Pauses an agent's delegated authority."
  [state agent-id]
  (if (get-in state [:supervised-agents agent-id])
    (assoc-in state [:supervised-agents agent-id :status] :paused)
    state))

(defn resume-agent
  "Resumes an agent's delegated authority."
  [state agent-id]
  (if (get-in state [:supervised-agents agent-id])
    (assoc-in state [:supervised-agents agent-id :status] :active)
    state))

(defn revoke-agent-dac
  "Emergency revocation of a supervised agent's DAC.
   Immediately updates status to :revoked, constructs signed DAC revocation,
   records revocation in state, and returns [new-state effects].
   Only emits :broadcast-dac-revocation effect if signed revocation was constructed."
  [state agent-id & [reason]]
  (let [agent (get-in state [:supervised-agents agent-id])]
    (if-not agent
      [state [{:effect :diagnose :reason :agent-not-found :agent-id agent-id}]]
      (let [rev-reason (or reason "emergency-human-anchor-revocation")
            dac (:dac agent)
            dac-id (:dac-id dac)
            anchor-priv (:privkey-bytes state)
            anchor-pub (:anchor-pubkey state)
            agent-pub (:hot-pubkey agent)
            revocation (when (and anchor-priv anchor-pub agent-pub dac-id)
                         (create-dac-revocation
                          anchor-priv
                          {:anchor-pubkey anchor-pub
                           :agent-pubkey agent-pub
                           :dac-id dac-id
                           :revoked-epoch (or (:epoch state) 0)}))
            new-state (cond-> (assoc-in state [:supervised-agents agent-id :status] :revoked)
                        revocation (assoc-in [:supervised-agents agent-id :revocation] revocation)
                        revocation (update :revoked-dacs (fnil conj #{}) (or (:dac-id revocation) revocation)))
            effects (cond-> [{:effect :diagnose
                              :reason :supervised-agent-dac-revoked
                              :agent-id agent-id
                              :dac-id dac-id
                              :revocation-reason rev-reason}]
                      revocation (conj {:effect :broadcast-dac-revocation
                                        :agent-id agent-id
                                        :dac-id dac-id
                                        :revocation revocation}))]
        [new-state effects]))))

(defn sanitize-anchor-state-for-persistence
  "Sanitizes anchor state for persistence to disk or IndexedDB.
   Strips all private key material (:privkey-bytes, :cold-privkey, :private-key, :seed),
   raw keypairs, and non-serializable objects."
  [state]
  (let [clean (dissoc state :privkey-bytes :cold-privkey :private-key :seed :keypair)]
    (cond-> clean
      (:backup-key clean)
      (update :backup-key dissoc :private-key :backup-seed :public-key)
      (:identity clean)
      (update :identity dissoc :private-key :seed :keypair))))

(defn create-team-call-subnet
  "Creates a team-call subnet state demonstrating how a team in a call forms a subnet.
   Supports zero or minimal burn floor for close collaboration."
  [state {:keys [topic-name peers burn-floor]}]
  (let [subnet-id (str "team-call/" (or topic-name "main-room"))
        subnet-record {:subnet-id subnet-id
                       :topic-name (or topic-name "main-room")
                       :peers (or peers [])
                       :burn-floor (or burn-floor 0)
                       :created-at (or (:epoch state) 0)
                       :status :active}]
    (assoc state :team-call-subnet subnet-record)))

(defn anchor-dashboard-view
  "Computes a clean, presentation-ready view model of the Human Anchor dashboard."
  [state]
  (let [anchor-pub (:anchor-pubkey state)
        anchor-addr (or (:anchor-address state)
                        (when anchor-pub (bech32m/pubkey->bech32m anchor-pub "ech")))
        fido-hint (or (:fido-strength state)
                      (fido/evaluate-authenticator-strength (:aaguid state "2fc0579f-8113-47ea-b116-bb5a8db9202a")))
        supervised-summary (into {}
                                 (map (fn [[id a]]
                                        [id {:agent-id id
                                             :status (:status a)
                                             :address (:hot-address a)
                                             :dac-id (get-in a [:dac :dac-id])
                                             :activity-count (count (:activity-log a))}])
                                      (:supervised-agents state)))
        petnames-view (into {}
                            (map (fn [[k v]]
                                   [k {:pubkey v
                                       :address (bech32m/pubkey->bech32m v "ech")}])
                                 (or (:petnames state) {})))
        hw-locked? (if (contains? state :hardware-locked?)
                     (boolean (:hardware-locked? state))
                     (nil? (:privkey-bytes state)))]
    {:hardware-locked hw-locked?
     :hardware-locked? hw-locked?
     :unlocked? (not hw-locked?)
     :identity {:anchor-pubkey anchor-pub
                :address anchor-addr
                :hot-pubkey (:hot-pubkey state)
                :key-mode (or (:key-mode state) :yubikey-discoverable)
                :hardware-locked hw-locked?
                :hardware-locked? hw-locked?
                :unlocked? (not hw-locked?)
                :active-dac-id (get-in state [:active-dac :dac-id])}
     :fido-authenticator {:strength (:strength fido-hint)
                          :score (:score fido-hint)
                          :verification-status (:verification-status fido-hint)
                          :label (:label fido-hint)
                          :warning (:warning fido-hint)
                          :yubico-enrollment (:yubico-enrollment fido-hint)}
     :accounting {:balance (get-in state [:accounts anchor-pub :balance] 0)
                  :burned-ech (or (get-in state [:local-accounting :burned-ech])
                                  (get-in state [:accounting :burned-ech])
                                  0)
                  :vouchers-count (or (some-> (get-in state [:local-accounting :vouchers]) count)
                                      (get-in state [:accounting :vouchers-count])
                                      0)
                  :offers-approved (:offers-approved state 0)
                  :offers-denied (:offers-denied state 0)}
     :pending-offers (vec (:pending-offers state []))
     :service-offers (:service-offers state {})
     :supervised-agents supervised-summary
     :petnames petnames-view
     :directory-cache (:directory-cache state {})
     :team-call-subnet (:team-call-subnet state)
     :trust-boundary anchor-trust-boundary-disclosure
     :origin-scoping anchor-origin-scoping-disclosure}))
