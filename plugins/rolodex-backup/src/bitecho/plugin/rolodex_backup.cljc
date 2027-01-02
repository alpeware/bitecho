(ns bitecho.plugin.rolodex-backup
  "Pure Sans-IO Encrypted On-Network State Backup & Restore Non-Consensus Plugin
   (`:bitecho.backup/v1`, `BIP-082-W3a`, Blueprint §5, Rules 2, 4, 5):
   - 100% pure `.cljc` shared identically across Browser, Node.js Light, JVM Light, and Full Node
     (`0` mutable cells, `0` wall-clock/RNG, `0` I/O, `0` host interop).
   - Domain-separated XSalsa20-Poly1305 AEAD encryption via `IKeyProvider` (zero plaintext bytes in blob;
     shells supply `:nonce-bytes`, with deterministic HKDF-SIV fallback when omitted in pure tests).
   - 64-char raw Ed25519 vs 88-char SPKI-DER / Bech32m `echp1` normalization for `storage/<pubkey>/<slot>`.
   - BIP-016 grow-only deletion tombstones (`:petname-tombstones`, `:artifact-tombstones`).
   - Lumen `seq 7` per-session auto-quarantine on stale `tx-seq` rollback.
   - Rule 4 purity: strips all derived runtime liveness and raw private-key fields."
  (:require [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.pointer :as record]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def backup-schema-version
  "Canonical encrypted backup payload schema version."
  "bitecho.backup/v1")

(def backup-domain-context
  "Domain separation string passed to `IKeyProvider/derive-domain-key`."
  "bitecho-e2ee-backup-v1")

(def default-backup-slot
  "Default self-owned backup pointer slot under `storage/<pubkey>/<slot>`."
  "state-backup-v1")

(def excluded-runtime-liveness-keys
  "Rule 4: Derived runtime liveness and raw private-key fields MUST NEVER be serialized into on-network backups."
  #{:connected? :connection-error :conn-diagnostics :p2p :active-ws
    :mesh-conns :auto-sync-in-flight? :instance-lock :private-key :privkey})

(def excluded-local-cache-keys
  "BIP-025 §2.3: Local blob cache bytes and cache index MUST NEVER be included in encrypted on-network backups."
  #{:blobs :artifact-blobs :storage-blobs :capability-blobs :blob-index :cache-index})

(defn backup-pointer-path
  "Returns canonical self-owned storage path: `\"storage/<id>/<slot>\"` (supports checksum-verified `echp1...` and v0 hex)."
  ([pubkey-hex] (backup-pointer-path pubkey-hex default-backup-slot))
  ([pubkey-hex slot]
   (let [s (when (string? pubkey-hex) (str/trim pubkey-hex))
         is-echp? (and s (str/starts-with? (str/lower-case s) "echp1"))
         norm-pk (if is-echp?
                   (let [r (crypto/bech32m->principal (str/lower-case s))]
                     (when (:ok? r) (:principal-id r)))
                   (or (kp/normalize-pubkey-hex pubkey-hex) (str pubkey-hex)))
         slot-str (if (schema/non-blank-str? slot) (str/trim slot) default-backup-slot)]
     (when norm-pk
       (str "storage/" norm-pk "/" slot-str)))))

(defn- sanitize-petname-map [m]
  (into (sorted-map)
        (for [[k v] (or m {}) :when (and (some? k) (some? v))]
          [(if (keyword? k) (name k) (str k)) (str v)])))

(defn- sanitize-petname-meta [m]
  (into (sorted-map)
        (for [[pk meta-m] (or m {}) :when (and (some? pk) (map? meta-m))]
          [(or (kp/normalize-pubkey-hex pk) (str pk))
           (select-keys meta-m [:petname :voice-id :color])])))

(defn- sanitize-petname-tombstones [m]
  (into (sorted-map)
        (for [[pk rec] (or m {}) :when (and (some? pk) (map? rec))]
          [(or (kp/normalize-pubkey-hex pk) (str pk))
           (cond-> {:deleted-ms (schema/long0 (schema/safe-map-get rec :deleted-ms))
                    :seq (schema/long0 (schema/safe-map-get rec :seq))}
             (schema/safe-map-get rec :petname)
             (assoc :petname (str (schema/safe-map-get rec :petname))))])))

(defn- sanitize-artifact-tombstones [m]
  (into (sorted-map)
        (for [[k v] (or m {}) :when (and (some? k) (some? v))]
          [(if (vector? k) (mapv str k) (str k)) v])))

(defn- sanitize-sessions [m]
  (into (sorted-map)
        (for [[sid s] (or m {}) :when (and (some? sid) (map? s))]
          [(str sid)
           (cond-> {:peer (str (schema/safe-map-get s :peer))
                    :subnet-id (str (or (schema/safe-map-get s :subnet-id) "global"))
                    :state (str (or (schema/safe-map-get s :state) "unknown"))
                    :epoch (schema/long0 (schema/safe-map-get s :epoch))
                    :tx-seq (schema/long0 (schema/safe-map-get s :tx-seq))
                    :rx-high-seq (schema/long0 (schema/safe-map-get s :rx-high-seq))
                    :acked-seq (schema/long0 (schema/safe-map-get s :acked-seq))}
             (true? (schema/safe-map-get s :tx-tainted?)) (assoc :tx-tainted? true)
             (true? (schema/safe-map-get s :rekey-required?)) (assoc :rekey-required? true)
             (true? (schema/safe-map-get s :quarantined?)) (assoc :quarantined? true)
             (schema/safe-map-get s :quarantine-reason) (assoc :quarantine-reason (schema/safe-map-get s :quarantine-reason)))])))

(defn- build-session-high-water [state sessions-map]
  (let [existing (or (schema/safe-map-get state :session-high-water) {})
        from-sessions (reduce-kv (fn [acc sid s]
                                   (let [prev (schema/safe-map-get existing sid {})
                                         tx (max (schema/long0 (schema/safe-map-get s :tx-seq))
                                                 (schema/long0 (schema/safe-map-get prev :tx-seq)))
                                         rx (max (schema/long0 (schema/safe-map-get s :rx-high-seq))
                                                 (schema/long0 (schema/safe-map-get prev :rx-high-seq)))]
                                     (assoc acc sid {:tx-seq tx :rx-high-seq rx})))
                                 (sorted-map)
                                 sessions-map)]
    (reduce-kv (fn [acc sid prev]
                 (if (contains? acc (str sid))
                   acc
                   (assoc acc (str sid)
                          {:tx-seq (schema/long0 (schema/safe-map-get prev :tx-seq))
                           :rx-high-seq (schema/long0 (schema/safe-map-get prev :rx-high-seq))})))
               from-sessions
               existing)))

(defn extract-backup-payload
  "Purely extracts a deterministic, Rule-4-compliant, secret-free `:bitecho.backup/v1` payload."
  [state {:keys [node-role seq now-ms pubkey]}]
  (let [clean-state (apply dissoc (or state {}) (concat excluded-runtime-liveness-keys excluded-local-cache-keys))
        norm-pk (or (kp/normalize-pubkey-hex (or pubkey (schema/safe-map-get clean-state :pubkey))) "")
        sessions-map (sanitize-sessions (schema/safe-map-get clean-state :sessions))
        subs-vec (vec (sort (distinct (map str (or (schema/safe-map-get clean-state :subscribed-subnets) [])))))
        pinned-vec (vec (sort (distinct (keep #(when (string? %) (schema/lower-trim %))
                                              (or (schema/safe-map-get clean-state :pinned-cids) #{})))))]
    (cond-> {:schema backup-schema-version
             :pubkey norm-pk
             :node-role (or node-role :light)
             :seq (max 1 (long (or seq (inc (schema/long0 (schema/safe-map-get clean-state :backup-seq))))))
             :created-ms (schema/long0 now-ms)
             :subnet-id (str (or (schema/safe-map-get clean-state :subnet-id) "global"))
             :subscribed-subnets subs-vec
             :petnames (sanitize-petname-map (schema/safe-map-get clean-state :petnames))
             :petname-meta (sanitize-petname-meta (schema/safe-map-get clean-state :petname-meta))
             :petname-tombstones (sanitize-petname-tombstones (schema/safe-map-get clean-state :petname-tombstones))
             :artifact-tombstones (sanitize-artifact-tombstones (record/state-all-tombstones clean-state))
             :sessions sessions-map
             :session-high-water (build-session-high-water clean-state sessions-map)
             :rolodex-seq (long (or (schema/safe-map-get (schema/safe-map-get clean-state :rolodex) :seq)
                                    (schema/safe-map-get clean-state :rolodex-seq)
                                    0))}
      (pos? (count pinned-vec)) (assoc :pinned-cids pinned-vec))))

(defn- provider-error? [x]
  (and (map? x) (false? (:ok? x)) (some? (:error x))))

(defn- derive-deterministic-siv-nonce
  [sym-key pt-bytes sub-id path seq-num term-num]
  (sealed/hkdf-sha256
   sym-key
   (crypto/sha256 pt-bytes)
   (fressian/encode-canonical ["bitecho-backup-siv-nonce-v1" sub-id path seq-num term-num])
   24))

(defn prepare-encrypted-backup-unsigned
  "Purely encodes `backup-payload` as canonical Fressian, derives the 32-byte backup key via
   `(kp/derive-domain-key key-provider \"bitecho-e2ee-backup-v1\")`, encrypts with XSalsa20-Poly1305,
   and builds canonical unsigned `Pointer` + signing bytes."
  [{:keys [key-provider state subnet-id slot seq leader-term nonce-bytes node-role now-ms]}]
  (let [own-pk (when key-provider (kp/public-key key-provider))]
    (if (or (nil? key-provider) (str/blank? (str own-pk)))
      {:ok? false :error :hardware-unlock-required
       :effects [{:fx/type :fx/diagnose :reason :hardware-unlock-required :stage :backup-pack}]}
      (let [sym-key (kp/derive-domain-key key-provider backup-domain-context)]
        (if (provider-error? sym-key)
          {:ok? false :error (:error sym-key)
           :effects [{:fx/type :fx/diagnose :reason (:error sym-key) :stage :backup-derive-key}]}
          (let [sub-id (str (or subnet-id "bitecho.org/infra"))
                slot-name (if (schema/non-blank-str? slot) slot default-backup-slot)
                seq-num (max 1 (long (or seq 1)))
                term-num (max 1 (long (or leader-term 1)))
                path (backup-pointer-path own-pk slot-name)
                payload (extract-backup-payload state {:node-role node-role :seq seq-num :now-ms now-ms :pubkey own-pk})
                pt-bytes (fressian/encode-canonical payload)
                nonce (or nonce-bytes (derive-deterministic-siv-nonce sym-key pt-bytes sub-id path seq-num term-num))
                enc-bytes (storage/encrypt-storage-payload sym-key nonce pt-bytes)
                blob (data/make-blob enc-bytes "application/x-bitecho-e2ee-fressian")
                canon-ptr (record/canonical-pointer-map {:pointer/subnet sub-id
                                                         :pointer/path path
                                                         :pointer/authority own-pk
                                                         :pointer/seq seq-num
                                                         :pointer/leader-term term-num
                                                         :pointer/target (:blob/cid blob)
                                                         :pointer/proof {:proof/type :self}})
                signing-bytes (principal/encode-signing-payload
                               (record/canonical-pointer-signing-payload canon-ptr))]
            {:ok? true :blob blob :canon-ptr canon-ptr :pointer-signing-bytes signing-bytes
             :cid (:blob/cid blob) :path path :subnet-id sub-id :seq seq-num :effects []}))))))

(defn finalize-encrypted-backup-pointer
  "Finalizes an unsigned encrypted backup prepared by `prepare-encrypted-backup-unsigned`
   by attaching 64-byte Ed25519 `sig-bytes`."
  [{:keys [blob canon-ptr path subnet-id seq]} sig-bytes]
  (cond
    (provider-error? sig-bytes)
    {:ok? false :error (:error sig-bytes)
     :effects [{:fx/type :fx/diagnose :reason (:error sig-bytes) :stage :backup-sign-pointer}]}

    (not (and (fressian/bytes? sig-bytes) (= 64 (fressian/count-bytes sig-bytes))))
    {:ok? false :error :invalid-pointer-signature
     :effects [{:fx/type :fx/diagnose :reason :invalid-pointer-signature :stage :backup-sign-pointer}]}

    :else
    {:ok? true
     :blob blob
     :pointer (assoc canon-ptr :pointer/sig (str/lower-case (fressian/bytes->hex sig-bytes)))
     :cid (:blob/cid blob)
     :path path
     :subnet-id subnet-id
     :seq seq
     :effects []}))

(defn pack-encrypted-backup
  "Purely packs and signs a monotonic `Pointer` + encrypted `Blob` at `storage/<pubkey>/<slot>`."
  [{:keys [key-provider] :as opts}]
  (let [prep (prepare-encrypted-backup-unsigned opts)]
    (if-not (:ok? prep)
      prep
      (finalize-encrypted-backup-pointer prep (kp/sign key-provider (:pointer-signing-bytes prep))))))

(defn- fail-unpack [err detail]
  {:ok? false :error err :effects [(merge {:fx/type :fx/diagnose :reason err :stage :backup-unpack} detail)]})

(defn unpack-encrypted-backup
  "Purely verifies blob CID, self-owned pointer signature, target CID, path owner, and monotonic seq,
   then decrypts and decodes canonical Fressian."
  [{:keys [key-provider blob pointer slot min-expected-seq]}]
  (let [own-pk (when key-provider (kp/normalize-pubkey-hex (kp/public-key key-provider)))
        ptr-auth (kp/normalize-pubkey-hex (:pointer/authority pointer))
        expected-slot (if (schema/non-blank-str? slot) slot default-backup-slot)
        expected-path (when own-pk (backup-pointer-path own-pk expected-slot))
        ptr-path (:pointer/path pointer)
        matched-path (when ptr-path (grant/match-path-pattern "storage/<pubkey>/*" ptr-path))
        path-owner (kp/normalize-pubkey-hex (:owner matched-path))]
    (cond
      (nil? own-pk) (fail-unpack :hardware-unlock-required {})
      (not (data/verify-blob blob)) (fail-unpack :invalid-blob-cid {:cid (:blob/cid blob)})
      (let [v-ptr (record/verify-pointer pointer)] (or (not (:ok? v-ptr)) (not= ptr-auth own-pk)))
      (fail-unpack :invalid-pointer-signature {:authority ptr-auth :expected-owner own-pk})
      (not= (:pointer/target pointer) (:blob/cid blob))
      (fail-unpack :pointer-target-mismatch {:pointer-target (:pointer/target pointer) :blob-cid (:blob/cid blob)})
      (or (not (:matched? matched-path)) (not= path-owner own-pk) (and slot (not= ptr-path expected-path)))
      (fail-unpack :backup-path-owner-mismatch {:path ptr-path :expected-path expected-path})
      (< (long (:pointer/seq pointer 0)) (schema/long0 min-expected-seq))
      (fail-unpack :stale-pointer-rollback {:pointer-seq (:pointer/seq pointer 0)
                                            :min-expected-seq (schema/long0 min-expected-seq)})
      :else
      (let [sym-key (kp/derive-domain-key key-provider backup-domain-context)]
        (if (provider-error? sym-key)
          (fail-unpack (:error sym-key) {})
          (let [dec-res (storage/decrypt-and-decode-canonical-payload sym-key (:blob/bytes blob))]
            (cond
              (and (not (:ok? dec-res)) (= :decryption-failed (:error dec-res)))
              (fail-unpack :decryption-failed {:cid (:blob/cid blob)})
              (or (not (:ok? dec-res)) (not (map? (:decoded dec-res))))
              (fail-unpack :corrupt-backup-payload {:cid (:blob/cid blob)})
              :else
              (cond-> {:ok? true :payload (:decoded dec-res) :seq (long (:pointer/seq pointer))
                       :cid (:blob/cid blob) :path ptr-path
                       :effects (if (:legacy-salsa20-ctr? dec-res)
                                  [{:fx/type :fx/diagnose :reason :backup-legacy-salsa20-ctr-opened
                                    :cid (:blob/cid blob) :stage :backup-unpack}]
                                  [])}
                (:legacy-salsa20-ctr? dec-res) (assoc :legacy-salsa20-ctr? true)))))))))

;; =============================================================================
;; Pure Restore Reducer (BIP-016 Grow-Only Tombstones + Lumen seq 7 Quarantine)
;; =============================================================================

(defn- merge-tombstone-entry [a b]
  (cond
    (nil? a) b
    (nil? b) a
    :else
    (let [pn (or (schema/safe-map-get b :petname) (schema/safe-map-get a :petname))]
      (cond-> {:seq (max (schema/long0 (schema/safe-map-get a :seq)) (schema/long0 (schema/safe-map-get b :seq)))
               :deleted-ms (max (schema/long0 (schema/safe-map-get a :deleted-ms)) (schema/long0 (schema/safe-map-get b :deleted-ms)))}
        pn (assoc :petname pn)))))

(defn- merge-petname-tombstones [local-tombs restored-tombs]
  (reduce-kv (fn [acc pk rec] (assoc acc pk (merge-tombstone-entry (schema/safe-map-get acc pk) rec)))
             (sanitize-petname-tombstones local-tombs)
             (sanitize-petname-tombstones restored-tombs)))

(defn- merge-artifact-tombstones [local-tombs restored-tombs]
  (reduce-kv (fn [acc k ptr]
               (let [prev (schema/safe-map-get acc k)
                     prev-seq (schema/long0 (when (map? prev) (schema/safe-map-get prev :pointer/seq)))
                     next-seq (schema/long0 (when (map? ptr) (schema/safe-map-get ptr :pointer/seq)))]
                 (if (or (nil? prev) (>= next-seq prev-seq)) (assoc acc k ptr) acc)))
             (sanitize-artifact-tombstones local-tombs)
             (sanitize-artifact-tombstones restored-tombs)))

(defn- tombstoned-entry? [tombstone-set k v]
  (let [k-str (str k) v-str (str v)
        k-norm (kp/normalize-pubkey-hex k-str)
        v-norm (kp/normalize-pubkey-hex v-str)]
    (or (contains? tombstone-set k-str)
        (contains? tombstone-set v-str)
        (and k-norm (contains? tombstone-set k-norm))
        (and v-norm (contains? tombstone-set v-norm)))))

(defn- lookup-sid-entry [m sid]
  (when (map? m)
    (or (schema/safe-map-get m sid)
        (when (string? sid) (schema/safe-map-get m (keyword sid)))
        (when (keyword? sid) (schema/safe-map-get m (name sid))))))

(defn- extract-observed-tx-seq [obs]
  (cond
    (number? obs) (long obs)
    (map? obs)
    (reduce max 0
            (map #(schema/long0 (schema/safe-map-get obs %))
                 [:observed-peer-high-seq :observed_peer_high_seq "observed-peer-high-seq" "observed_peer_high_seq"
                  :local-tx-seq :local_tx_seq "local-tx-seq" "local_tx_seq"
                  :tx-seq :tx_seq "tx-seq" "tx_seq"
                  :high-water :high_water "high-water" "high_water"]))
    :else 0))

(defn merge-restored-state
  "Pure restore reducer shared identically across Browser, Node.js, JVM, and Full Node."
  [local-state restored-payload observed-hwm]
  (let [base-local (apply dissoc (or local-state {}) excluded-runtime-liveness-keys)
        payload (or restored-payload {})
        obs-hwm (let [raw (or observed-hwm {})]
                  (or (when (map? raw)
                        (some #(schema/safe-map-get raw %)
                              [:observed-hwm :observed_hwm "observed-hwm" "observed_hwm"]))
                      raw))
        merged-petname-tombs (merge-petname-tombstones
                              (schema/safe-map-get base-local :petname-tombstones)
                              (schema/safe-map-get payload :petname-tombstones))
        tomb-keys (set (keys merged-petname-tombs))
        merged-artifact-tombs (merge-artifact-tombstones
                               (record/state-all-tombstones base-local)
                               (schema/safe-map-get payload :artifact-tombstones))
        raw-petnames (merge (sanitize-petname-map (schema/safe-map-get base-local :petnames))
                            (sanitize-petname-map (schema/safe-map-get payload :petnames)))
        clean-petnames (into (sorted-map) (remove (fn [[k v]] (tombstoned-entry? tomb-keys k v)) raw-petnames))
        raw-meta (merge (sanitize-petname-meta (schema/safe-map-get base-local :petname-meta))
                        (sanitize-petname-meta (schema/safe-map-get payload :petname-meta)))
        clean-meta (into (sorted-map) (remove (fn [[pk _]] (tombstoned-entry? tomb-keys pk pk)) raw-meta))
        merged-subs (vec (sort (distinct (concat (map str (or (schema/safe-map-get base-local :subscribed-subnets) []))
                                                 (map str (or (schema/safe-map-get payload :subscribed-subnets) []))))))
        local-sessions (or (schema/safe-map-get base-local :sessions) {})
        restored-sessions (or (schema/safe-map-get payload :sessions) {})
        local-hwm (or (schema/safe-map-get base-local :session-high-water) {})
        payload-hwm (or (schema/safe-map-get payload :session-high-water) {})
        all-sids (sort (distinct (concat (map str (keys local-sessions)) (map str (keys restored-sessions)))))
        {:keys [sessions session-hwm effects quarantined-ids healthy-ids]}
        (reduce
         (fn [acc sid]
           (let [loc-s (lookup-sid-entry local-sessions sid)
                 res-s (lookup-sid-entry restored-sessions sid)
                 obs (lookup-sid-entry obs-hwm sid)
                 loc-h (lookup-sid-entry local-hwm sid)
                 pay-h (lookup-sid-entry payload-hwm sid)
                 r-tx (schema/long0 (schema/safe-map-get res-s :tx-seq))
                 l-tx (schema/long0 (schema/safe-map-get loc-s :tx-seq))
                 obs-tx (max (extract-observed-tx-seq obs) (schema/long0 (schema/safe-map-get loc-h :tx-seq)) l-tx)
                 merged-s (merge (or loc-s {}) (or res-s {}))
                 incoming-tainted? (or (true? (schema/safe-map-get res-s :tx-tainted?))
                                       (true? (schema/safe-map-get res-s :rekey-required?))
                                       (true? (schema/safe-map-get res-s :quarantined?))
                                       (true? (schema/safe-map-get loc-s :quarantined?)))
                 rollback? (and (some? res-s) (< r-tx obs-tx))
                 quarantine? (or rollback? incoming-tainted?)
                 fenced-tx (max r-tx obs-tx (schema/long0 (schema/safe-map-get pay-h :tx-seq)))
                 fenced-rx (max (schema/long0 (schema/safe-map-get res-s :rx-high-seq))
                                (schema/long0 (schema/safe-map-get loc-s :rx-high-seq))
                                (schema/long0 (schema/safe-map-get loc-h :rx-high-seq))
                                (schema/long0 (schema/safe-map-get pay-h :rx-high-seq)))
                 final-s (if quarantine?
                           (assoc merged-s
                                  :quarantined? true :tx-tainted? true
                                  :rekey-required? true :reoffer-recommended? true
                                  :quarantine-reason (or (when rollback? :stale-backup-tx-seq-rollback)
                                                         (schema/safe-map-get merged-s :quarantine-reason)
                                                         :stale-backup-tx-seq-rollback)
                                  :tx-seq fenced-tx :rx-high-seq fenced-rx)
                           (assoc merged-s :tx-seq fenced-tx :rx-high-seq fenced-rx))
                 diag (when quarantine?
                        {:fx/type :fx/diagnose :reason :session-rollback-quarantined :session-id sid
                         :restored-tx-seq r-tx :observed-high-water obs-tx :rekey-required? true})]
             (-> acc
                 (assoc-in [:sessions sid] final-s)
                 (assoc-in [:session-hwm sid] {:tx-seq fenced-tx :rx-high-seq fenced-rx})
                 (cond->
                  quarantine? (-> (update :effects conj diag) (update :quarantined-ids conj sid))
                  (not quarantine?) (update :healthy-ids conj sid)))))
         {:sessions (sorted-map) :session-hwm (sorted-map) :effects [] :quarantined-ids [] :healthy-ids []}
         all-sids)
        q-count (count quarantined-ids)
        restored-seq (max (schema/long0 (schema/safe-map-get base-local :backup-seq))
                          (schema/long0 (schema/safe-map-get payload :seq)))
        tomb-fold (record/fold-tombstones base-local merged-artifact-tombs)
        new-state (cond-> (-> (:state tomb-fold)
                              (assoc :petnames clean-petnames
                                     :petname-meta clean-meta
                                     :petname-tombstones merged-petname-tombs
                                     :subscribed-subnets merged-subs
                                     :sessions sessions
                                     :session-high-water session-hwm
                                     :backup-seq restored-seq))
                    (pos? q-count)
                    (update-in [:diagnostics :session-rollback-quarantined] (fnil + 0) q-count)
                    (and (str/blank? (str (schema/safe-map-get base-local :pubkey)))
                         (not (str/blank? (str (schema/safe-map-get payload :pubkey)))))
                    (assoc :pubkey (schema/safe-map-get payload :pubkey))
                    (and (nil? (schema/safe-map-get base-local :subnet-id))
                         (some? (schema/safe-map-get payload :subnet-id)))
                    (assoc :subnet-id (schema/safe-map-get payload :subnet-id)))
        pure-state (apply dissoc new-state excluded-runtime-liveness-keys)]
    {:state pure-state
     :summary {:restored-seq restored-seq
               :petnames (count clean-petnames)
               :petname-tombstones (count merged-petname-tombs)
               :artifact-tombstones (count merged-artifact-tombs)
               :subscribed-subnets (count merged-subs)
               :healthy-sessions (count healthy-ids)
               :quarantined-sessions q-count
               :quarantined-session-ids quarantined-ids}
     :effects (into effects (:effects tomb-fold))}))
