(ns bitecho.core.data
  "Universal Sans-IO Data Plane for Bitecho Unification (UNIFICATION.md §§3-4):
   1. `Blob`: Immutable content-addressed byte store keyed by lowercase SHA-256 hex CID,
      with pin refcounting, deterministic unpinned LRU eviction, bounded hot RAM (`128 MiB` default),
      and pure counted `:fetch-blob` cache-miss effects (zero impure read-through callbacks).
   2. `Pointer`: Authority-signed mutable reference `(subnet, path) -> target-cid` (or `nil` tombstone),
      verified against policy-versioned `:subnet/path-acl`, typed proof verifiers (`:self`, `:pop`,
      `:quorum`, `:acme-key-auth`, `:cert`, `:zone`, `:dac`, `:home-set`), clock-free
      `:pointer/leader-term` lexicographic fencing, and per-type expiry skew tolerance.
   100% pure `.cljc` portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.core.delta :as delta]
            [bitecho.core.grant :as grant]
            [bitecho.core.protocol.acme :as acme]
            [bitecho.core.record :as record]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)
(def ^:private inc0 (fnil inc 0))

(def default-max-hot-bytes
  "Default maximum hot in-memory Blob byte budget (128 MiB general default)."
  (* 128 1024 1024))

(def default-infra-max-hot-bytes
  "Default maximum hot in-memory Blob byte budget for 1 GB e2-micro infra nodes (32 MiB, BIP-018 Track 2)."
  (* 32 1024 1024))

(def default-infra-max-hot-blob-bytes
  "Default maximum single-blob byte size kept hot in RAM on 1 GB e2-micro infra nodes (64 KiB, BIP-018-SOAK-F1).
   Larger immutable disk-persisted chunks (e.g. 512 KiB BIP-017a chunks) are stored cold (`:bytes nil`)
   so the Linux OS page cache serves them with zero V8 ArrayBuffer / RssAnon retention."
  (* 64 1024))

(def default-pinned-app-max-bytes
  "Default maximum hot byte budget for pinned web-app release blobs (16 MiB, BIP-018 Track 2)."
  (* 16 1024 1024))

(def default-max-unpinned-bytes
  "Default maximum logical byte budget for unpinned Blobs (128 MiB)."
  (* 128 1024 1024))

(def default-pointer-skew-ms
  "Default clock-skew tolerance for Pointer expiration (5 minutes)."
  300000)

(def acme-pointer-skew-ms
  "Tighter clock-skew tolerance for short-lived ACME challenge Pointers (60 seconds)."
  60000)

;; =============================================================================
;; 1. Blob Primitives & Pure Store Reducer
;; =============================================================================

(defn compute-cid
  "Computes lowercase 64-character SHA-256 hex CID for a byte array."
  [bs]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 bs))))

(defn make-blob
  "Constructs a canonical Blob map from raw bytes (or UTF-8 string) and media-type."
  ([content]
   (make-blob content "application/octet-stream"))
  ([content media-type]
   (let [bs (if (string? content) (fressian/utf8->bytes content) content)
         cid (compute-cid bs)]
     {:blob/cid cid
      :blob/media-type (str (or media-type "application/octet-stream"))
      :blob/bytes bs})))

(defn verify-blob
  "Verifies that a Blob map has valid structure and matching SHA-256 content CID."
  [blob]
  (and (map? blob)
       (string? (:blob/cid blob))
       (some? (:blob/bytes blob))
       (= (str/lower-case (:blob/cid blob))
          (compute-cid (:blob/bytes blob)))))

(defn init-blob-store
  "Initializes an empty pure Blob store state map."
  ([] (init-blob-store nil))
  ([opts]
   {:entries {}
    :hot-bytes 0
    :committed-bytes 0
    :unpinned-bytes 0
    :pinned-app-bytes 0
    :access-seq 0
    :max-hot-bytes (long (or (:max-hot-bytes opts) default-max-hot-bytes))
    :hot-evict-low-water-ratio (double (or (:hot-evict-low-water-ratio opts) 0.85))
    :scan-resistant-admission? (boolean (or (:scan-resistant-admission? opts)
                                            (:cold-on-first-write? opts)))
    :max-hot-blob-bytes (when-let [m (:max-hot-blob-bytes opts)] (long m))
    :max-unpinned-bytes (long (or (:max-unpinned-bytes opts) default-max-unpinned-bytes))
    :max-pinned-app-bytes (long (or (:max-pinned-app-bytes opts) default-pinned-app-max-bytes))
    :diagnostics {:cid-mismatch 0
                  :cache-misses 0
                  :dangling-pointers 0
                  :evicted-unpinned 0
                  :evicted-hot 0
                  :blob-hot-evicted 0
                  :blob-stored-cold 0
                  :pinned-app-cap-exceeded 0}}))

(defn committed-blob-bytes
  "O(1) total bytes across all tracked unique blobs in `store` (hot + cold).
   Falls back to scanning `:entries` only for legacy deserialized stores lacking `:committed-bytes`."
  [store]
  (if (contains? store :committed-bytes)
    (long (or (:committed-bytes store) 0))
    (reduce (fn [acc [_ entry]]
              (+ acc (long (or (:size entry)
                               (when (:bytes entry) (fressian/count-bytes (:bytes entry)))
                               0))))
            0
            (or (:entries store) store))))

(defn has-blob?
  "Returns true if CID is logically tracked in the Blob store (either hot in RAM or cold/pinned)."
  [store cid]
  (contains? (:entries store) (when cid (str/lower-case (str cid)))))

(defn blob-pinned?
  "Returns true if CID currently has a positive pin reference count."
  [store cid]
  (pos? (long (get-in store [:entries (when cid (str/lower-case (str cid))) :pins] 0))))

(defn- evict-unpinned-lru
  "Evicts unpinned entries in deterministic oldest-access-first order until :unpinned-bytes <= :max-unpinned-bytes."
  [store keep-cid]
  (let [max-u (long (:max-unpinned-bytes store default-max-unpinned-bytes))]
    (loop [st store]
      (if (<= (long (:unpinned-bytes st 0)) max-u)
        st
        (let [candidates (->> (:entries st)
                              (keep (fn [[cid entry]]
                                      (when (and (zero? (long (:pins entry 0)))
                                                 (not= cid keep-cid))
                                        [cid entry])))
                              (sort-by (fn [[cid entry]] [(:last-access entry 0) cid])))]
          (if-let [[victim-cid victim] (first candidates)]
            (let [sz (long (:size victim 0))
                  was-hot? (some? (:bytes victim))]
              (recur (-> st
                         (update :entries dissoc victim-cid)
                         (update :committed-bytes #(max 0 (- (long (or % 0)) sz)))
                         (update :unpinned-bytes #(max 0 (- (long (or % 0)) sz)))
                         (cond-> was-hot?
                           (update :hot-bytes #(max 0 (- (long (or % 0)) sz))))
                         (update-in [:diagnostics :evicted-unpinned] inc0))))
            st))))))

(defn evict-hot-lru
  "Demotes hot `:bytes` to `nil` (cold metadata) in oldest-access-first order when `:hot-bytes > :max-hot-bytes`,
   evicting down to `low-water = :hot-evict-low-water-ratio * :max-hot-bytes` (BIP-025 §4.3 hysteresis,
   default `0.85` when configured or exact `max-h` when `low-water-ratio` is 1.0) to eliminate single-entry
   boundary churn. Protects `:app-pinned?` web-app entries while any non-app-pinned hot entry is available.
   Emits counted `:diagnose` `{:reason :blob-hot-evicted}` effects for every evicted blob.
   Returns `[updated-store effects]`."
  ([store]
   (evict-hot-lru store nil))
  ([store keep-cid]
   (let [max-h (long (:max-hot-bytes store default-max-hot-bytes))
         ratio (double (or (:hot-evict-low-water-ratio store) 0.85))
         low-water (max 0 (min max-h (long (* (double max-h) ratio))))]
     (if (<= (long (:hot-bytes store 0)) max-h)
       [store []]
       (loop [st store
              effs []]
         (if (<= (long (:hot-bytes st 0)) low-water)
           [st effs]
           (let [regular-cands (->> (:entries st)
                                    (keep (fn [[cid entry]]
                                            (when (and (some? (:bytes entry))
                                                       (not (:app-pinned? entry))
                                                       (not= cid keep-cid))
                                              [cid entry])))
                                    (sort-by (fn [[cid entry]] [(:last-access entry 0) cid])))
                 candidates (if (seq regular-cands)
                              regular-cands
                              (->> (:entries st)
                                   (keep (fn [[cid entry]]
                                           (when (and (some? (:bytes entry))
                                                      (not= cid keep-cid))
                                             [cid entry])))
                                   (sort-by (fn [[cid entry]] [(:last-access entry 0) cid]))))]
             (if-let [[victim-cid victim] (first candidates)]
               (let [sz (long (:size victim 0))
                     was-app-pinned? (boolean (:app-pinned? victim))
                     diag {:effect :diagnose
                           :type :diagnose
                           :reason :blob-hot-evicted
                           :cid victim-cid
                           :size sz}]
                 (recur (-> st
                            (assoc-in [:entries victim-cid :bytes] nil)
                            (update :hot-bytes #(max 0 (- (long (or % 0)) sz)))
                            (cond-> was-app-pinned?
                              (update :pinned-app-bytes #(max 0 (- (long (or % 0)) sz))))
                            (update-in [:diagnostics :evicted-hot] inc0)
                            (update-in [:diagnostics :blob-hot-evicted] inc0))
                        (conj effs diag)))
               [st effs]))))))))

(defn demote-blob-to-cold
  "BIP-021 §2.7: Demotes an unpinned (or superseded) hot blob in `store` to cold metadata,
   releasing off-heap `:bytes` references while retaining CID metadata for disk-backed reload.
   Refuses to demote pinned blobs unless `:force? true` is passed."
  ([store cid]
   (demote-blob-to-cold store cid nil))
  ([store cid opts]
   (let [entry (get-in store [:entries cid])]
     (cond
       (nil? entry)
       {:demoted? false :reason :not-found :store store}

       (nil? (:bytes entry))
       {:demoted? false :reason :already-cold :store store}

       (and (not (:force? opts))
            (or (pos? (long (:pins entry 0))) (true? (:app-pinned? entry))))
       {:demoted? false :reason :pinned :store store}

       :else
       (let [sz (long (:size entry 0))
             was-app-pinned? (boolean (:app-pinned? entry))
             st' (-> store
                     (assoc-in [:entries cid :bytes] nil)
                     (assoc-in [:entries cid :cold?] true)
                     (update :hot-bytes #(max 0 (- (long (or % 0)) sz)))
                     (cond-> was-app-pinned?
                       (update :pinned-app-bytes #(max 0 (- (long (or % 0)) sz))))
                     (update-in [:diagnostics :blob-demoted-cold] inc0))]
         {:demoted? true :cid cid :freed-bytes sz :store st'})))))

(defn put-blob
  "Purely inserts or warms a Blob in store after verifying `sha256(:blob/bytes) == :blob/cid`.
   Idempotent if CID is already hot in store. Fails closed with counted `:diagnose` on hash mismatch.
   Returns `{:ok? boolean :store updated-store :cid cid :effects [...]}`."
  ([store blob]
   (put-blob store blob 0))
  ([store blob _now-ms]
   (let [raw-cid (:blob/cid blob)
         bs (:blob/bytes blob)
         media-type (str (or (:blob/media-type blob) "application/octet-stream"))]
     (if (or (not (string? raw-cid)) (str/blank? raw-cid) (not (bytes? bs)))
       (let [diag {:effect :diagnose :reason :malformed-blob}
             st' (update-in store [:diagnostics :cid-mismatch] inc0)]
         {:ok? false :error :malformed-blob :store st' :effects [diag]})
       (let [norm-cid (str/lower-case (str/trim raw-cid))
             actual-cid (compute-cid bs)]
         (if (not= norm-cid actual-cid)
           (let [diag {:effect :diagnose
                       :reason :blob-cid-mismatch
                       :expected norm-cid
                       :actual actual-cid}
                 st' (update-in store [:diagnostics :cid-mismatch] inc0)]
             {:ok? false :error :blob-cid-mismatch :store st' :effects [diag]})
           (let [existing (get-in store [:entries norm-cid])
                 sz (fressian/count-bytes bs)
                 next-seq (inc (long (:access-seq store 0)))
                 prev-mt (:media-type existing)
                 resolved-mt (if (and (some? media-type)
                                      (not (str/blank? media-type))
                                      (not= media-type "application/octet-stream"))
                               media-type
                               (if (and (some? prev-mt)
                                        (not (str/blank? prev-mt))
                                        (not= prev-mt "application/octet-stream"))
                                 prev-mt
                                 (or media-type prev-mt "application/octet-stream")))]
             (if (and existing (some? (:bytes existing)))
               ;; Already present and hot -> idempotent touch (upgrading octet-stream media-type per L-D1)
               {:ok? true
                :cid norm-cid
                :store (-> store
                           (assoc :access-seq next-seq)
                           (assoc-in [:entries norm-cid :last-access] next-seq)
                           (assoc-in [:entries norm-cid :media-type] resolved-mt))
                :effects []}
               (let [pins (long (or (:pins existing) 0))
                     app-pinned? (boolean (:app-pinned? existing))
                     was-present? (some? existing)
                     old-sz (long (or (:size existing) 0))
                     delta-sz (- sz old-sz)
                     max-entry (:max-hot-blob-bytes store)
                     oversize-cold? (and (some? max-entry)
                                         (pos? (long max-entry))
                                         (> sz (long max-entry))
                                         (not app-pinned?))
                     scan-resist? (boolean (or (:scan-resistant-admission? store)
                                               (:cold-on-first-write? store)))
                     ;; BIP-025 §4.3: 2-hit scan-resistant admission — first write of unpinned
                     ;; blob stores cold so one-shot pass-through traffic does not evict warm working set;
                     ;; second hit promotes to hot RAM.
                     first-hit-cold? (and scan-resist?
                                          (not was-present?)
                                          (not app-pinned?)
                                          (zero? pins))
                     store-cold? (or oversize-cold? first-hit-cold?)]
                 (if store-cold?
                   (if (and existing (nil? (:bytes existing)) (= sz (long (or (:size existing) 0))))
                     {:ok? true
                      :cid norm-cid
                      :store (-> store
                                 (assoc :access-seq next-seq)
                                 (assoc-in [:entries norm-cid :last-access] next-seq)
                                 (assoc-in [:entries norm-cid :media-type] resolved-mt))
                      :effects []}
                     (let [entry {:cid norm-cid
                                  :media-type resolved-mt
                                  :bytes nil
                                  :size sz
                                  :pins pins
                                  :app-pinned? app-pinned?
                                  :last-access next-seq}
                           diag {:effect :diagnose
                                 :type :diagnose
                                 :reason :blob-stored-cold
                                 :cid norm-cid
                                 :size sz}
                           st1 (-> store
                                   (assoc :access-seq next-seq)
                                   (assoc-in [:entries norm-cid] entry)
                                   (update :committed-bytes #(max 0 (+ (long (or % 0)) delta-sz)))
                                   (cond-> (zero? pins)
                                     (update :unpinned-bytes #(max 0 (+ (long (or % 0)) delta-sz))))
                                   (update-in [:diagnostics :blob-stored-cold] inc0))
                           st2 (evict-unpinned-lru st1 norm-cid)]
                       {:ok? true :cid norm-cid :store st2 :effects [diag]}))
                   (let [entry {:cid norm-cid
                                :media-type resolved-mt
                                :bytes bs
                                :size sz
                                :pins pins
                                :app-pinned? app-pinned?
                                :last-access next-seq}
                         st1 (-> store
                                 (assoc :access-seq next-seq)
                                 (assoc-in [:entries norm-cid] entry)
                                 (update :hot-bytes (fnil + 0) sz)
                                 (update :committed-bytes #(max 0 (+ (long (or % 0)) delta-sz)))
                                 (cond-> app-pinned?
                                   (update :pinned-app-bytes (fnil + 0) sz))
                                 (cond-> (zero? pins)
                                   (update :unpinned-bytes #(max 0 (+ (long (or % 0)) delta-sz)))))
                         st2 (evict-unpinned-lru st1 norm-cid)
                         [st3 evict-effs] (evict-hot-lru st2 norm-cid)]
                     {:ok? true :cid norm-cid :store st3 :effects evict-effs})))))))))))

(defn pin-app-blob
  "Pins a web-app release blob under the isolated `<= max-pinned-app-bytes` (`16 MiB`) cap.
   Fails closed with a counted `:diagnose` `{:reason :pinned-app-cap-exceeded}` if pinning would exceed the cap.
   Returns `{:ok? bool :cid cid :store store :effects [...]}`."
  [store cid]
  (if (or (nil? cid) (str/blank? (str cid)))
    {:ok? false :error :invalid-cid :store store :effects []}
    (let [norm-cid (str/lower-case (str/trim (str cid)))
          existing (get-in store [:entries norm-cid])
          sz (long (or (:size existing) 0))
          max-app (long (or (:max-pinned-app-bytes store) default-pinned-app-max-bytes))
          curr-app (long (or (:pinned-app-bytes store) 0))
          already-app? (boolean (:app-pinned? existing))]
      (cond
        already-app?
        {:ok? true :cid norm-cid :store store :effects []}

        (> (+ curr-app sz) max-app)
        (let [diag {:effect :diagnose
                    :type :diagnose
                    :reason :pinned-app-cap-exceeded
                    :cid norm-cid
                    :size sz
                    :pinned-app-bytes curr-app
                    :max-pinned-app-bytes max-app}
              st' (update-in store [:diagnostics :pinned-app-cap-exceeded] inc0)]
          {:ok? false :error :pinned-app-cap-exceeded :cid norm-cid :store st' :effects [diag]})

        :else
        (let [prev-pins (long (or (:pins existing) 0))
              st' (if existing
                    (-> store
                        (assoc-in [:entries norm-cid :app-pinned?] true)
                        (assoc-in [:entries norm-cid :pins] (inc prev-pins))
                        (update :pinned-app-bytes (fnil + 0) sz)
                        (cond-> (zero? prev-pins)
                          (update :unpinned-bytes #(max 0 (- (long (or % 0)) sz)))))
                    (assoc-in store [:entries norm-cid]
                              {:cid norm-cid
                               :media-type "application/octet-stream"
                               :bytes nil
                               :size 0
                               :pins 1
                               :app-pinned? true
                               :last-access (long (:access-seq store 0))}))]
          {:ok? true :cid norm-cid :store st' :effects []})))))

(defn pin-blob
  "Increments the pin reference count for `cid` (creating a cold pinned placeholder if not yet fetched)."
  [store cid]
  (if (or (nil? cid) (str/blank? (str cid)))
    store
    (let [norm-cid (str/lower-case (str/trim (str cid)))
          existing (get-in store [:entries norm-cid])]
      (if existing
        (let [prev-pins (long (:pins existing 0))
              sz (long (:size existing 0))]
          (-> store
              (assoc-in [:entries norm-cid :pins] (inc prev-pins))
              (cond-> (zero? prev-pins)
                (update :unpinned-bytes #(max 0 (- (long (or % 0)) sz))))))
        (assoc-in store [:entries norm-cid]
                  {:cid norm-cid
                   :media-type "application/octet-stream"
                   :bytes nil
                   :size 0
                   :pins 1
                   :last-access (long (:access-seq store 0))})))))

(defn unpin-blob
  "Decrements the pin reference count for `cid`. When pins reach 0, its bytes count toward
   `:unpinned-bytes` and become eligible for LRU eviction."
  [store cid]
  (if (or (nil? cid) (str/blank? (str cid)))
    store
    (let [norm-cid (str/lower-case (str/trim (str cid)))
          existing (get-in store [:entries norm-cid])]
      (if-not existing
        store
        (let [prev-pins (long (:pins existing 0))
              next-pins (max 0 (dec prev-pins))
              sz (long (:size existing 0))
              became-unpinned? (and (pos? prev-pins) (zero? next-pins))]
          (-> store
              (assoc-in [:entries norm-cid :pins] next-pins)
              (cond-> became-unpinned?
                (update :unpinned-bytes (fnil + 0) sz))
              (evict-unpinned-lru nil)))))))

(defn get-blob
  "Purely looks up `cid` in `store`.
   - On hot RAM hit: updates LRU `:last-access` and returns `{:hit? true :blob {...} :store st' :effects []}`.
   - On cold/missing miss: increments `:cache-misses` and emits a pure counted
     `{:effect :fetch-blob :cid cid :subnet ... :pinned? boolean}` effect for the shell to fulfill."
  ([store cid]
   (get-blob store cid nil))
  ([store cid opts]
   (let [norm-cid (when cid (str/lower-case (str/trim (str cid))))
         entry (when norm-cid (get-in store [:entries norm-cid]))]
     (if (and entry (some? (:bytes entry)))
       (let [next-seq (inc (long (:access-seq store 0)))
             st' (-> store
                     (assoc :access-seq next-seq)
                     (assoc-in [:entries norm-cid :last-access] next-seq))]
         {:hit? true
          :blob {:blob/cid norm-cid
                 :blob/media-type (:media-type entry)
                 :blob/bytes (:bytes entry)}
          :store st'
          :effects []})
       (let [pinned? (boolean (and entry (pos? (long (:pins entry 0)))))
             eff (cond-> {:effect :fetch-blob
                          :cid norm-cid
                          :pinned? pinned?}
                   (:subnet opts) (assoc :subnet (:subnet opts)))
             st' (update-in store [:diagnostics :cache-misses] inc0)]
         {:hit? false
          :blob nil
          :store st'
          :effects [eff]})))))

;; =============================================================================
;; 2. Pointer Schema, Path-Prefix ACL, Proofs, Fencing & Tombstones
;; =============================================================================

(def ^:private ed25519-spki-prefix-hex principal/ed25519-spki-prefix-hex)

(defn- normalize-hex
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- normalize-pubkey-hex
  "Normalizes 88-char X.509 SPKI-DER Ed25519 hex and 64-char raw Ed25519 hex identically."
  [s]
  (or (principal/canonical-raw32-hex s)
      (normalize-hex s)))

(defn canonical-pointer-map
  "Produces the canonical Pointer map (without `:pointer/sig`) used for deterministic Fressian signing.
   BIP-035: Keeps `:full` (`reset!`) maps byte-identical to v1 (`0` extra keys);
   `:delta` (`swap!`) pointers include `:pointer/mode :delta`, `:pointer/prev-cid`,
   `:pointer/anchor-cid`, and `:pointer/chain-depth`."
  [pointer]
  (let [auth (normalize-hex (:pointer/authority pointer))
        sub (str (:pointer/subnet pointer))
        path (str (:pointer/path pointer))
        seq-num (long (:pointer/seq pointer 0))
        target (when-let [t (:pointer/target pointer)] (normalize-hex t))
        proof (or (:pointer/proof pointer) {:proof/type :self})
        raw-mode (:pointer/mode pointer)
        delta? (or (= raw-mode :delta) (= (str raw-mode) "delta"))]
    (cond-> {:pointer/authority auth
             :pointer/subnet sub
             :pointer/path path
             :pointer/seq seq-num
             :pointer/target target
             :pointer/proof proof}
      delta?
      (assoc :pointer/mode :delta
             :pointer/prev-cid (normalize-hex (:pointer/prev-cid pointer))
             :pointer/anchor-cid (normalize-hex (:pointer/anchor-cid pointer))
             :pointer/chain-depth (long (or (:pointer/chain-depth pointer) 0)))
      (some? (:pointer/leader-term pointer))
      (assoc :pointer/leader-term (long (:pointer/leader-term pointer)))
      (some? (:pointer/expires pointer))
      (assoc :pointer/expires (long (:pointer/expires pointer)))
      (some? (:pointer/issued-epoch pointer))
      (assoc :pointer/issued-epoch (long (:pointer/issued-epoch pointer)))
      (some? (:pointer/expires-epoch pointer))
      (assoc :pointer/expires-epoch (long (:pointer/expires-epoch pointer))))))

(defn canonical-pointer-signing-payload
  "Returns the domain-separated canonical structure signed by `:pointer/authority`.
   Uses `\"bitecho-pointer-v1\"` for standard `:full` moves and `\"bitecho-pointer-v2\"`
   for BIP-035 `:delta` (`swap!`) moves so legacy v1 validators fail closed."
  [pointer]
  (let [canon (canonical-pointer-map pointer)
        tag (if (= :delta (:pointer/mode canon))
              "bitecho-pointer-v2"
              "bitecho-pointer-v1")]
    [tag canon]))

(defn sign-pointer
  "Signs `pointer` with `authority-privkey` over its canonical Fressian payload."
  [authority-privkey pointer]
  (let [canon (canonical-pointer-map pointer)
        payload (canonical-pointer-signing-payload canon)
        sig-bytes (crypto/sign-canonical authority-privkey payload)
        sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
    (assoc canon :pointer/sig (str/lower-case sig-hex))))

(defn create-pop-proof
  "Constructs an agent Proof-of-Possession (`:pop`) map for a directory Pointer,
   supporting optional `:prev-privkey` / `:prev-pubkey` key-rotation continuity."
  ([agent-privkey agent-pubkey authority-pubkey subnet path target-cid]
   (create-pop-proof agent-privkey agent-pubkey authority-pubkey subnet path target-cid nil))
  ([agent-privkey agent-pubkey authority-pubkey subnet path target-cid opts]
   (let [norm-agent (normalize-hex agent-pubkey)
         norm-auth (normalize-hex authority-pubkey)
         norm-prev (normalize-hex (:prev-pubkey opts))
         norm-target (normalize-hex target-cid)
         tuple ["bitecho-pointer-pop-v1"
                norm-auth
                (str subnet)
                (str path)
                norm-target
                norm-agent
                (or norm-prev "")]
         pop-sig (basalt/bytes->hex (crypto/sign-canonical agent-privkey tuple))
         rot-sig (when (and (:prev-privkey opts) norm-prev)
                   (basalt/bytes->hex (crypto/sign-canonical (:prev-privkey opts) tuple)))]
     (cond-> {:proof/type :pop
              :agent-pubkey norm-agent
              :pop-sig (str/lower-case pop-sig)}
       (and norm-prev rot-sig)
       (assoc :prev-pubkey norm-prev
              :rotation-sig (str/lower-case rot-sig))))))

(defn valid-principal-or-spki?
  "Returns true iff `s` is a checksum-verified v1 `echp1...` Principal ID or a legacy v0 64/88-hex Ed25519 key."
  [s]
  (boolean
   (when-let [h (normalize-hex s)]
     (cond
       (str/starts-with? h "echp1") (:ok? (bech32m/bech32m->principal h))
       (and (= 88 (count h)) (str/starts-with? h ed25519-spki-prefix-hex)) (re-matches #"[0-9a-f]{88}" h)
       (= 64 (count h)) (re-matches #"[0-9a-f]{64}" h)
       :else false))))

(defn- normalize-spki-hex
  "Canonicalizes checksum-verified v1 `echp1...` Principal IDs, 64-char raw, or 88-char SPKI DER Ed25519 hex."
  [s]
  (principal/canonical-principal-id s {:allow-v0? true}))

(defn create-directory-entity-proof
  "Constructs a BIP-024 `:directory-entity` quorum proof (`threshold >= 1`, supporting 1-of-1
   sovereign individuals and k-of-n circles) with canonical 88-char SPKI DER pubkeys and
   optional `:incoming-pop-signatures` for key rotation."
  ([signer-maps subnet path seq-num target-cid owner-threshold owner-pubkeys]
   (create-directory-entity-proof signer-maps subnet path seq-num target-cid owner-threshold owner-pubkeys nil))
  ([signer-maps subnet path seq-num target-cid owner-threshold owner-pubkeys opts]
   (let [norm-target (normalize-hex target-cid)
         canon-owners (->> owner-pubkeys (keep normalize-spki-hex) distinct sort vec)
         tuple ["bitecho-pointer-directory-entity-v2"
                (str subnet)
                (str path)
                (long seq-num)
                (or norm-target "tombstone")]
         sigs (into (sorted-map)
                    (keep (fn [{:keys [pubkey privkey]}]
                            (when-let [pk (normalize-spki-hex pubkey)]
                              [pk (str/lower-case (basalt/bytes->hex (crypto/sign-canonical privkey tuple)))])))
                    signer-maps)
         incoming-pops (when (seq (:incoming-signers opts))
                         (into (sorted-map)
                               (keep (fn [{:keys [pubkey privkey]}]
                                       (when-let [pk (normalize-spki-hex pubkey)]
                                         (let [pt ["bitecho-pointer-incoming-pop-v2" (str subnet) (str path) (long seq-num) pk]]
                                           [pk (str/lower-case (basalt/bytes->hex (crypto/sign-canonical privkey pt)))]))))
                               (:incoming-signers opts)))]
     (cond-> {:proof/type :directory-entity
              :owner-threshold (long owner-threshold)
              :owner-pubkeys canon-owners
              :signatures sigs}
       incoming-pops (assoc :incoming-pop-signatures incoming-pops)))))

(defn create-quorum-proof
  "Constructs a threshold `:quorum` proof signed by a collection of `{:pubkey :privkey}` signers."
  [signer-maps subnet path seq-num target-cid]
  (let [norm-target (normalize-hex target-cid)
        tuple ["bitecho-pointer-quorum-v1" (str subnet) (str path) (long seq-num) (or norm-target "tombstone")]
        sigs (into {}
                   (map (fn [{:keys [pubkey privkey]}]
                          (let [pk (normalize-spki-hex pubkey)
                                s (basalt/bytes->hex (crypto/sign-canonical privkey tuple))]
                            [pk (str/lower-case s)])))
                   signer-maps)]
    {:proof/type :quorum
     :signatures sigs}))

(defn match-path-pattern
  "Matches a Pointer `:pointer/path` against a policy ACL `:pattern` (delegates to `bitecho.core.grant/match-path-pattern`)."
  [pattern path]
  (grant/match-path-pattern pattern path))

(defn canonical-dac-string
  "Canonical signing string for a `bitecho-dac-v1` delegation/anchor DAC:
   `bitecho-dac-v1|<anchor-pk>|<agent-pk>|<issued-epoch>|<expires-epoch>|<max-spend>|<sorted-scopes-csv>`."
  [dac]
  (when (map? dac)
    (let [anchor-pk (normalize-hex (or (:anchor-pubkey dac) (get dac "anchor_pubkey") (get dac "anchor-pubkey")))
          agent-pk (normalize-hex (or (:agent-pubkey dac) (get dac "agent_pubkey") (get dac "agent-pubkey")))
          iss-ep (long (or (:issued-epoch dac) (get dac "issued_epoch") 0))
          exp-ep (long (or (:expires-epoch dac) (get dac "expires_epoch") 0))
          max-spend (long (or (:max-spend-per-epoch dac) (get dac "max_spend_per_epoch") 0))
          raw-scopes (or (:scopes dac) (get dac "scopes"))
          sorted-scopes (when (sequential? raw-scopes)
                          (vec (sort (distinct (map #(str/lower-case (name %)) raw-scopes)))))]
      (when (and anchor-pk agent-pk (seq sorted-scopes))
        (str "bitecho-dac-v1|" anchor-pk "|" agent-pk "|" iss-ep "|" exp-ep "|" max-spend "|" (str/join "," sorted-scopes))))))

(defn canonical-dac-id
  "Canonical `dac_id` for a `bitecho-dac-v1` DAC: lowercase hex SHA-256 of `(canonical-dac-string dac)`."
  [dac]
  (when-let [s (canonical-dac-string dac)]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes s))))))

(defn- valid-dac-pubkey-hex?
  [s]
  (let [h (normalize-hex s)]
    (boolean (and h
                  (re-matches #"[0-9a-f]+" h)
                  (or (= 64 (count h)) (= 88 (count h)))))))

(defn verify-dac
  "BIP-040 Wave A1: Single canonical pure `.cljc` verifier for Delegated Agent Certificates (DACs).
   Enforces:
   - Well-formed fields & non-empty scopes,
   - Valid pubkeys & `anchor != agent` (`\"invalid-dac-keys\"`),
   - Optional `:expected-agent-pubkey` match (`\"dac-agent-mismatch\"`, SPKI-normalized),
   - Optional `:trust-anchors` membership (`\"dac-anchor-untrusted\"`, SPKI-normalized),
   - Expiry: when `expires-epoch > 0`, requires `expires-epoch >= issued-epoch` and
     `(<= current-epoch expires-epoch)`; preserves live `expires-epoch == 0` (never-expires)
     compatibility unless `:disallow-never-expires?` is true,
   - Future clock-skew bound: `issued-epoch <= current-epoch + 2` (`\"dac-future-epoch\"`),
   - Revocations (`\"dac-revoked\"`),
   - Optional `:required-scope` (`\"dac-scope-not-permitted\"`),
   - Canonical `dac_id == sha256(\"bitecho-dac-v1|...\")` (`\"invalid-dac-id\"` + `:expected_dac_id`),
   - Ed25519 signature over canonical string (`\"invalid-dac-signature\"`).
   Always returns a canonical `{:ok? <bool> :valid? <bool> :error <str-or-nil> ...}` map."
  [dac {:keys [expected-agent-pubkey trust-anchors current-epoch revoked-dac-ids required-scope disallow-never-expires? rotation-registry]}]
  (try
    (if-not (map? dac)
      {:ok? false :valid? false :error "malformed-dac"}
      (let [raw-anchor (or (:anchor-pubkey dac) (get dac "anchor_pubkey") (get dac "anchor-pubkey"))
            raw-agent (or (:agent-pubkey dac) (get dac "agent_pubkey") (get dac "agent-pubkey"))
            raw-id (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id"))
            raw-sig (or (:signature dac) (get dac "signature"))
            raw-iss (or (:issued-epoch dac) (get dac "issued_epoch") (get dac "issued-epoch"))
            raw-exp (or (:expires-epoch dac) (get dac "expires_epoch") (get dac "expires-epoch"))
            raw-max (if (contains? dac :max-spend-per-epoch)
                      (:max-spend-per-epoch dac)
                      (or (get dac "max_spend_per_epoch") (get dac "max-spend-per-epoch") 0))
            raw-scopes (or (:scopes dac) (get dac "scopes"))
            valid-agent-id? (fn [s]
                              (boolean (or (valid-dac-pubkey-hex? s)
                                           (principal/canonical-principal-id s {:allow-v0? false}))))]
        (cond
          (or (not (string? raw-anchor)) (str/blank? raw-anchor)
              (not (string? raw-agent)) (str/blank? raw-agent)
              (not (string? raw-id)) (str/blank? raw-id)
              (not (string? raw-sig)) (str/blank? raw-sig)
              (not (integer? raw-iss))
              (not (integer? raw-exp))
              (not (integer? raw-max))
              (< (long raw-max) 0)
              (and (some? current-epoch) (not (integer? current-epoch)))
              (and (some? expected-agent-pubkey) (not (string? expected-agent-pubkey)))
              (not (coll? raw-scopes))
              (empty? raw-scopes)
              (not (every? (fn [x] (and (or (string? x) (keyword? x) (symbol? x))
                                        (not (str/blank? (name x)))))
                           raw-scopes)))
          {:ok? false :valid? false :error "malformed-dac"}

          (or (not (valid-dac-pubkey-hex? raw-anchor))
              (not (valid-agent-id? raw-agent))
              (and (valid-dac-pubkey-hex? raw-agent)
                   (= (normalize-spki-hex raw-anchor) (normalize-spki-hex raw-agent))))
          {:ok? false :valid? false :error "invalid-dac-keys"}

          (and expected-agent-pubkey
               (or (not (valid-agent-id? expected-agent-pubkey))
                   (not (or (and (valid-dac-pubkey-hex? expected-agent-pubkey)
                                 (valid-dac-pubkey-hex? raw-agent)
                                 (= (normalize-spki-hex expected-agent-pubkey)
                                    (normalize-spki-hex raw-agent)))
                            (principal/principal-equal? expected-agent-pubkey raw-agent rotation-registry)))))
          {:ok? false :valid? false :error "dac-agent-mismatch"}

          (and (some? trust-anchors)
               (let [norm-anchors (set (keep normalize-hex trust-anchors))
                     norm-anchors-spki (set (keep normalize-spki-hex norm-anchors))
                     anchor-hex (normalize-hex raw-anchor)
                     anchor-spki (normalize-spki-hex raw-anchor)]
                 (not (or (contains? norm-anchors anchor-hex)
                          (and anchor-spki (contains? norm-anchors-spki anchor-spki))
                          (some #(principal/principal-equal? raw-anchor % rotation-registry) norm-anchors)))))
          {:ok? false :valid? false :error "dac-anchor-untrusted"}

          (let [iss-ep (long raw-iss)
                exp-ep (long raw-exp)]
            (or (and disallow-never-expires? (zero? exp-ep))
                (and (pos? exp-ep) (< exp-ep iss-ep))
                (neg? exp-ep)
                (and (integer? current-epoch)
                     (pos? exp-ep)
                     (< exp-ep (long current-epoch)))))
          {:ok? false :valid? false :error "dac-expired"}

          (and (integer? current-epoch) (> (long raw-iss) (+ (long current-epoch) 2)))
          {:ok? false :valid? false :error "dac-future-epoch"}

          (contains? (set (keep normalize-hex (or revoked-dac-ids []))) (normalize-hex raw-id))
          {:ok? false :valid? false :error "dac-revoked"}

          :else
          (let [norm-anchor (normalize-hex raw-anchor)
                norm-agent (normalize-hex raw-agent)
                iss-ep (long raw-iss)
                exp-ep (long raw-exp)
                max-spend (long raw-max)
                sorted-scopes (vec (sort (distinct (map #(str/lower-case (name %)) raw-scopes))))]
            (if (and required-scope
                     (let [req-set (if (coll? required-scope)
                                     (set (map #(str/lower-case (name %)) required-scope))
                                     #{(str/lower-case (name required-scope))})]
                       (not (some req-set sorted-scopes))))
              {:ok? false :valid? false :error "dac-scope-not-permitted"}
              (let [canonical-str (str "bitecho-dac-v1|" norm-anchor "|" norm-agent "|" iss-ep "|" exp-ep "|" max-spend "|" (str/join "," sorted-scopes))
                    expected-id (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes canonical-str))))
                    supplied-id (normalize-hex raw-id)
                    anchor-pub-bytes (try (basalt/hex->bytes norm-anchor) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-bytes (try (basalt/hex->bytes (normalize-hex raw-sig)) (catch #?(:clj Exception :cljs :default) _ nil))]
                (cond
                  (not= supplied-id expected-id)
                  {:ok? false :valid? false :error "invalid-dac-id" :expected_dac_id expected-id}

                  (not (and anchor-pub-bytes
                            sig-bytes
                            (try (crypto/verify anchor-pub-bytes (fressian/utf8->bytes canonical-str) sig-bytes)
                                 (catch #?(:clj Exception :cljs :default) _ false))))
                  {:ok? false :valid? false :error "invalid-dac-signature"}

                  :else
                  (let [canonical-dac {:bitecho/type :dac
                                       :dac-id expected-id
                                       :anchor-pubkey norm-anchor
                                       :agent-pubkey norm-agent
                                       :issued-epoch iss-ep
                                       :expires-epoch exp-ep
                                       :max-spend-per-epoch max-spend
                                       :scopes sorted-scopes
                                       :signature (normalize-hex raw-sig)}]
                    {:ok? true
                     :valid? true
                     :dac canonical-dac
                     :dac-id expected-id
                     :anchor-pubkey norm-anchor
                     :agent-pubkey norm-agent
                     :issued-epoch iss-ep
                     :expires-epoch exp-ep
                     :max-spend-per-epoch max-spend
                     :scopes sorted-scopes}))))))))
    (catch #?(:clj Exception :cljs :default) _
      {:ok? false :valid? false :error "malformed-dac"})))

(defn verify-anchor-dac
  "Pure Sans-IO Lock 1 (#15) verifier for a parent-issued `bitecho-dac-v1` DAC
   authorizing `expected-agent-hex` to publish `anchor/*` pointers.
   Delegates directly to the canonical `verify-dac` (BIP-040 Wave A1)."
  [dac expected-agent-hex trust-anchor-set current-epoch revoked-dac-ids]
  (boolean
   (:ok? (verify-dac dac {:expected-agent-pubkey expected-agent-hex
                          :trust-anchors trust-anchor-set
                          :current-epoch current-epoch
                          :revoked-dac-ids revoked-dac-ids
                          :required-scope "anchor"}))))

(defn- authorize-path-acl
  "Checks whether `:pointer/authority` (and proof) is authorized for `:pointer/path` under `ctx`."
  [pointer ctx]
  (let [path (:pointer/path pointer)
        auth (normalize-hex (:pointer/authority pointer))
        proof (:pointer/proof pointer)
        path-acl (:path-acl ctx)]
    (if (empty? path-acl)
      {:ok? false :error :missing-path-acl}
      (let [matched-entry (some (fn [rule]
                                  (let [m (match-path-pattern (:pattern rule) path)]
                                    (when (:matched? m)
                                      (assoc rule :match m))))
                                path-acl)]
        (if-not matched-entry
          {:ok? false :error :unauthorized-pointer-path}
          (let [p-entry (:principal matched-entry)
                ptype (:type p-entry)
                match-info (:match matched-entry)
                rot-reg (:rotation-registry ctx)
                match-id? #(or (= %1 %2) (principal/principal-equal? %1 %2 rot-reg))]
            (case ptype
              :pubkey
              (if (match-id? auth (normalize-hex (:pubkey p-entry)))
                {:ok? true :principal-type :pubkey}
                {:ok? false :error :unauthorized-pointer-authority})

              :self-path-owner
              (let [owner (normalize-pubkey-hex (:owner match-info))
                    norm-auth (normalize-pubkey-hex auth)
                    admitted (:admitted-members ctx)]
                (if (and owner norm-auth
                         (match-id? norm-auth owner)
                         (or (nil? admitted)
                             (some #(match-id? norm-auth (normalize-pubkey-hex %)) admitted)))
                  {:ok? true :principal-type :self-path-owner}
                  {:ok? false :error :unauthorized-pointer-authority}))

              :leader
              (let [raw-leaders (:leader-pubkeys ctx)
                    leaders (set (map normalize-hex (or raw-leaders #{})))
                    curr-leader (normalize-hex (:current-leader ctx))
                    term (:pointer/leader-term pointer)]
                (cond
                  (empty? leaders)
                  {:ok? false
                   :error :missing-leader-pubkeys
                   :diagnose {:effect :diagnose :reason :missing-leader-pubkeys :path path}}

                  (not (integer? term))
                  {:ok? false :error :missing-leader-term}

                  (and (:min-leader-term ctx) (< (long term) (long (:min-leader-term ctx))))
                  {:ok? false :error :stale-leader-term}

                  (not (contains? leaders auth))
                  {:ok? false :error :unauthorized-pointer-authority}

                  (and curr-leader (= (long term) (long (or (:min-leader-term ctx) term))) (not= auth curr-leader))
                  {:ok? false :error :not-active-leader}

                  :else
                  {:ok? true :principal-type :leader}))

              :allowlist
              (let [explicit-signers (or (:signers p-entry) (:pubkeys p-entry))
                    allowed (set (map normalize-hex (or explicit-signers #{})))
                    allowed-spki (set (keep normalize-spki-hex allowed))
                    norm-auth-spki (normalize-spki-hex auth)]
                (cond
                  (empty? allowed)
                  {:ok? false
                   :error :missing-allowlist-signers
                   :diagnose {:effect :diagnose :reason :missing-allowlist-signers :path path}}

                  (or (contains? allowed auth)
                      (and norm-auth-spki (contains? allowed-spki norm-auth-spki))
                      (some #(match-id? auth %) allowed))
                  {:ok? true
                   :principal-type :allowlist
                   :signers allowed-spki
                   :threshold (max 1 (long (or (:threshold p-entry) 1)))}

                  :else
                  {:ok? false :error :unauthorized-pointer-authority}))

              :anchor-authority-or-dac
              (let [anchors (set (map normalize-hex
                                      (into (set (or (:trust-anchors ctx) #{}))
                                            (or (:signers p-entry) #{}))))
                    anchors-spki (set (keep normalize-spki-hex anchors))
                    norm-auth-spki (normalize-spki-hex auth)
                    direct-authority? (or (contains? anchors auth)
                                          (and norm-auth-spki (contains? anchors-spki norm-auth-spki))
                                          (some #(match-id? auth %) anchors))
                    dac (or (:dac ctx) (:dac proof))
                    dac-authorized? (and (not direct-authority?)
                                         (verify-anchor-dac dac auth anchors (:current-epoch ctx) (:revoked-dac-ids ctx)))]
                (if (or direct-authority? dac-authorized?)
                  {:ok? true
                   :principal-type :anchor-authority-or-dac}
                  {:ok? false :error :unauthorized-pointer-authority}))

              :quorum
              (let [norm-id (fn [pk]
                              (cond
                                (and (string? pk) (str/starts-with? (str/lower-case (str/trim pk)) "echp1"))
                                (let [r (principal/normalize-id pk {:allow-v0? false})]
                                  (when (:ok? r) (:principal-id r)))
                                :else (normalize-spki-hex pk)))
                    circle-entry (when-let [spath (:signers-path p-entry)]
                                   (get (:circle-signers ctx) spath))
                    raw-signers (or (:signers circle-entry) (:signers p-entry) #{})
                    signers (set (keep norm-id raw-signers))
                    norm-auth (norm-id auth)
                    threshold (long (or (:threshold circle-entry) (:threshold p-entry) 2))]
                (cond
                  (empty? signers)
                  {:ok? false
                   :error :missing-quorum-signers
                   :diagnose {:effect :diagnose :reason :missing-quorum-signers :path path}}

                  (and (= :quorum (:proof/type proof))
                       (contains? signers norm-auth))
                  {:ok? true :principal-type :quorum :signers signers :threshold threshold}

                  :else
                  {:ok? false
                   :error :quorum-proof-required
                   :diagnose {:effect :diagnose :reason :quorum-proof-required :path path}}))

              :directory-entity
              (let [norm-id (fn [pk]
                              (cond
                                (and (string? pk) (str/starts-with? (str/lower-case (str/trim pk)) "echp1"))
                                (let [r (principal/normalize-id pk {:allow-v0? false})]
                                  (when (:ok? r) (:principal-id r)))
                                :else (normalize-spki-hex pk)))
                    expected-auth (when (:authority p-entry) (norm-id (:authority p-entry)))
                    norm-auth (norm-id auth)
                    ;; F7: NEVER fall back to untrusted proof-claimed owners; require prior :owner-multisig from principal or ctx
                    ms (or (:owner-multisig p-entry) (:owner-multisig ctx))
                    owners (when (map? ms) (set (keep norm-id (:pubkeys ms))))
                    threshold (when (map? ms) (long (or (:threshold ms) 0)))]
                (cond
                  (and expected-auth (not= norm-auth expected-auth))
                  {:ok? false :error :unauthorized-pointer-authority}

                  (not= :directory-entity (:proof/type proof))
                  {:ok? false :error :directory-entity-proof-required}

                  (or (not (map? ms)) (empty? owners))
                  {:ok? false :error :missing-prior-owner-multisig}

                  (or (< threshold 1) (> threshold (count owners)))
                  {:ok? false :error :invalid-owner-multisig}

                  :else
                  {:ok? true
                   :principal-type :directory-entity
                   :signers owners
                   :threshold threshold
                   :incoming-pubkeys (set (keep norm-id (or (:incoming-pubkeys ctx) [])))}))

              :governance
              (let [gov (or (:governance p-entry) (:governance ctx) {})
                    gtype (:governance/type gov)
                    cold-pk (normalize-hex (:cold-pubkey gov))
                    anchors (set (map normalize-hex (or (:signers gov) (:signers p-entry) #{})))
                    threshold (long (or (:threshold gov) 2))]
                (case gtype
                  :cold-key
                  (if (and cold-pk (= auth cold-pk))
                    {:ok? true :principal-type :cold-key}
                    {:ok? false :error :unauthorized-governance-authority})

                  :quorum
                  (cond
                    (empty? anchors)
                    {:ok? false
                     :error :missing-governance-signers
                     :diagnose {:effect :diagnose :reason :missing-governance-signers :path path}}

                    (and (= :quorum (:proof/type proof)) (contains? anchors auth))
                    {:ok? true :principal-type :quorum :signers anchors :threshold threshold}

                    :else
                    {:ok? false :error :unauthorized-governance-authority})

                  :cold-key-or-quorum
                  (cond
                    (and cold-pk (= auth cold-pk))
                    {:ok? true :principal-type :cold-key}

                    (and (= :quorum (:proof/type proof)) (contains? anchors auth))
                    {:ok? true :principal-type :quorum :signers anchors :threshold threshold}

                    :else
                    {:ok? false :error :unauthorized-governance-authority})

                  {:ok? false :error :invalid-governance-policy}))

              {:ok? false :error :unknown-principal-type})))))))

(defn- verify-pointer-proof
  "Verifies `:pointer/proof` according to `:proof/type` and ACL context."
  [pointer acl-res ctx]
  (let [proof (or (:pointer/proof pointer) {})
        ptype (:proof/type proof)
        target (normalize-hex (:pointer/target pointer))
        path (str (:pointer/path pointer))
        dir-path? (str/starts-with? path "dir/")
        legacy-flat-dir? (and dir-path?
                              (some? target)
                              (= :pubkey (:principal-type acl-res))
                              (not= path "dir/root")
                              (not (str/starts-with? path "dir/root/"))
                              (= 2 (count (str/split path #"/"))))]
    ;; BIP-024 Blocker 2: dir/* paths MUST reject :proof/type :self for all hierarchical writes,
    ;; dir/root, :directory-entity ACLs, and ALL tombstones!
    ;; (n+1 legacy flat single-segment dir/<nick> with non-nil target & :pubkey ACL remains readable during n+1)
    (cond
      (and dir-path? (= ptype :self) (not legacy-flat-dir?))
      {:ok? false :error :directory-self-proof-forbidden}

      ;; Explicit tombstones (:pointer/target nil) may use :self on non-dir/* non-quorum paths
      (and (nil? target) (= ptype :self)
           (not= :quorum (:principal-type acl-res))
           (not= :directory-entity (:principal-type acl-res)))
      {:ok? true}

      :else
      (case ptype
        :self
        (if (contains? #{:quorum :directory-entity} (:principal-type acl-res))
          {:ok? false :error :quorum-proof-required}
          {:ok? true})

        :directory-entity
        (let [sigs (:signatures proof)
              allow-v0? (not (boolean (:require-pqc-identity? ctx)))
              norm-signer (fn [pk]
                            (cond
                              (and (string? pk) (str/starts-with? (str/lower-case (str/trim pk)) "echp1"))
                              (let [r (principal/normalize-id pk {:allow-v0? false})]
                                (when (:ok? r) (:principal-id r)))
                              :else (normalize-spki-hex pk)))
              verify-entry (fn [sid t s]
                             (cond
                               (map? s)
                               (let [ver (principal/verify-principal-proof
                                          sid (crypto/canonical-signing-bytes t) s
                                          (pqc/default-mldsa65-provider)
                                          {:context :pointer :allow-v0? allow-v0?})]
                                 (and (true? (:ok? ver))
                                      (or allow-v0? (principal/pqc-signer-alg? (:signer-alg ver)))))
                               (and allow-v0? (string? s) (not (str/starts-with? sid "echp1")))
                               (boolean (crypto/verify-canonical sid t s))
                               :else false))
              ;; F7: Strictly use ACL-verified prior owners & threshold, never untrusted proof-claimed owners
              allowed (set (keep norm-signer (:signers acl-res)))
              threshold (long (or (:threshold acl-res) 0))
              tuple ["bitecho-pointer-directory-entity-v2"
                     (str (:pointer/subnet pointer))
                     path
                     (long (:pointer/seq pointer 0))
                     (or target "tombstone")]
              valid-signers (keep (fn [[pk sig]]
                                    (let [sid (norm-signer pk)]
                                      (when (and sid
                                                 (contains? allowed sid)
                                                 (verify-entry sid tuple sig))
                                        sid)))
                                  sigs)
              incoming-pks (or (:incoming-pubkeys acl-res) #{})
              pop-sigs (or (:incoming-pop-signatures proof) {})
              incoming-ok? (every? (fn [pk]
                                     (let [sid (norm-signer pk)
                                           sig (or (get pop-sigs sid) (get pop-sigs pk))
                                           pt ["bitecho-pointer-incoming-pop-v2"
                                               (str (:pointer/subnet pointer))
                                               path
                                               (long (:pointer/seq pointer 0))
                                               sid]]
                                       (and sid (verify-entry sid pt sig))))
                                   incoming-pks)]
          (cond
            (< threshold 1)
            {:ok? false :error :invalid-owner-multisig}

            (< (count (distinct valid-signers)) threshold)
            {:ok? false :error :insufficient-directory-entity-signatures}

            (not incoming-ok?)
            {:ok? false :error :missing-or-invalid-incoming-pop}

            :else
            {:ok? true}))

        :pop
        (let [agent-pub (normalize-hex (:agent-pubkey proof))
              pop-sig (:pop-sig proof)
              prev-pub (normalize-hex (:prev-pubkey proof))
              rot-sig (:rotation-sig proof)
              tuple ["bitecho-pointer-pop-v1"
                     (normalize-hex (:pointer/authority pointer))
                     (str (:pointer/subnet pointer))
                     (str (:pointer/path pointer))
                     target
                     agent-pub
                     (or prev-pub "")]]
          (cond
            (or (nil? agent-pub) (str/blank? (str pop-sig)) (nil? target))
            {:ok? false :error :malformed-pop-proof}

            (not (crypto/verify-canonical agent-pub tuple pop-sig))
            {:ok? false :error :invalid-pop-signature}

            (and prev-pub (not (and (string? rot-sig)
                                    (crypto/verify-canonical prev-pub tuple rot-sig))))
            {:ok? false :error :invalid-rotation-signature}

            :else
            {:ok? true}))

        :quorum
        (let [sigs (:signatures proof)
              allow-v0? (not (boolean (:require-pqc-identity? ctx)))
              threshold (long (or (:threshold acl-res) 2))
              tuple ["bitecho-pointer-quorum-v1"
                     (str (:pointer/subnet pointer))
                     (str (:pointer/path pointer))
                     (long (:pointer/seq pointer 0))
                     (or target "tombstone")]
              msg-bytes (crypto/canonical-signing-bytes tuple)
              res (principal/verify-threshold
                   (:signers acl-res) msg-bytes sigs threshold
                   {:context :pointer
                    :allow-v0? allow-v0?
                    :pqc-only? (not allow-v0?)
                    :dsa-provider (pqc/default-mldsa65-provider)
                    :skip-context-wrap? true})]
          (if (:ok? res)
            {:ok? true}
            {:ok? false :error :insufficient-quorum-signatures}))

        :acme-key-auth
        (let [tok (:token proof)
              ka (:key-auth proof)
              path (str (:pointer/path pointer))
              expected-tok (when (str/starts-with? path "acme/challenge/")
                             (subs path (count "acme/challenge/")))
              expected-thumb (:acme-thumbprint ctx)
              blob-entry (when (and target (:blobs ctx))
                           (get-in (:blobs ctx) [:entries target]))
              blob-bs (when blob-entry (:bytes blob-entry))
              blob-ka (when (bytes? blob-bs)
                        (if (= "application/fressian" (:media-type blob-entry))
                          (let [d (try (fressian/decode-wire blob-bs)
                                       (catch #?(:clj Exception :cljs :default) _ nil))]
                            (when (map? d) (:key-auth d)))
                          (str/trim (fressian/bytes->utf8 blob-bs))))]
          (if (and (string? tok)
                   (not (str/blank? tok))
                   (or (nil? expected-tok) (= tok expected-tok))
                   (string? ka)
                   (str/starts-with? ka (str tok "."))
                   (> (count ka) (inc (count tok)))
                   (or (nil? expected-thumb) (= ka (str tok "." expected-thumb)))
                   (or (nil? blob-ka) (= ka blob-ka)))
            {:ok? true}
            {:ok? false :error :invalid-acme-proof}))

        :cert
        (let [raw-fp (:fingerprint proof)
              norm-fp (when (string? raw-fp)
                        (-> raw-fp
                            str/trim
                            str/lower-case
                            (str/replace #"^sha-?256:" "")
                            (str/replace ":" "")
                            str/trim))]
          (if-not (and norm-fp (re-matches #"[0-9a-f]{64}" norm-fp))
            {:ok? false :error :invalid-cert-proof}
            (let [blob-entry (when (and target (:blobs ctx))
                               (get-in (:blobs ctx) [:entries target]))
                  blob-bs (or (when blob-entry (or (:bytes blob-entry) (:blob/bytes blob-entry)))
                              (get-in ctx [:blob :blob/bytes])
                              (get-in ctx [:blob :bytes]))]
              (if-not (bytes? blob-bs)
                {:ok? false :error :missing-cert-blob}
                (let [decoded (when (and blob-entry (= "application/fressian" (:media-type blob-entry)))
                                (try (fressian/decode-wire blob-bs)
                                     (catch #?(:clj Exception :cljs :default) _ nil)))
                      cert-der (cond
                                 (and (map? decoded) (bytes? (:cert-der decoded)))
                                 (:cert-der decoded)

                                 (and (map? decoded) (string? (:cert-pem decoded)))
                                 (acme/extract-first-pem-cert-der (:cert-pem decoded))

                                 (map? decoded)
                                 nil

                                 :else
                                 (or (acme/extract-first-pem-cert-der (fressian/bytes->utf8 blob-bs))
                                     blob-bs))
                      actual-fp (when (bytes? cert-der)
                                  (str/lower-case (basalt/bytes->hex (crypto/sha256 cert-der))))]
                  (if (and actual-fp (= norm-fp actual-fp))
                    {:ok? true}
                    {:ok? false :error :cert-fingerprint-mismatch}))))))

        :zone
        (if (and (integer? (:serial proof)) (not (neg? (long (:serial proof)))))
          {:ok? true}
          {:ok? false :error :invalid-zone-proof})

        :dac
        (let [agent-pub (normalize-spki-hex (:agent-pubkey proof))
              caps (:capabilities proof)
              path (str (:pointer/path pointer))
              path-owner (when (str/starts-with? path "dac/")
                           (let [s (subs path 4)]
                             (when (>= (count s) 64) (normalize-spki-hex s))))
              norm-cap (fn [c] (str/lower-case (str/trim (if (keyword? c) (name c) (str c)))))
              proof-caps (when (and (sequential? caps) (seq caps))
                           (set (map norm-cap caps)))
              ctx-allowed (when (seq (:allowed-dac-capabilities ctx))
                            (set (map norm-cap (:allowed-dac-capabilities ctx))))
              blob-entry (when (and target (:blobs ctx))
                           (get-in (:blobs ctx) [:entries target]))
              blob-bs (when blob-entry (:bytes blob-entry))
              decoded (when (and (bytes? blob-bs) (= "application/fressian" (:media-type blob-entry)))
                        (try (fressian/decode-wire blob-bs)
                             (catch #?(:clj Exception :cljs :default) _ nil)))
              blob-scopes (when (and (map? decoded) (seq (:scopes decoded)))
                            (set (map norm-cap (:scopes decoded))))
              blob-agent (when (and (map? decoded) (string? (:agent-pubkey decoded)))
                           (normalize-spki-hex (:agent-pubkey decoded)))
              full-dac? (and (map? decoded) (or (contains? decoded :dac-id) (contains? decoded :signature)))
              dac-ver (when full-dac?
                        (verify-dac decoded {:expected-agent-pubkey agent-pub
                                             :trust-anchors #{(:pointer/authority pointer)}
                                             :current-epoch (:current-epoch ctx)
                                             :revoked-dac-ids (:revoked-dac-ids ctx)}))]
          (cond
            (or (nil? agent-pub)
                (nil? proof-caps)
                (and path-owner (not (principal/principal-equal? path-owner agent-pub)))
                (and blob-agent (not (principal/principal-equal? blob-agent agent-pub))))
            {:ok? false :error :invalid-dac-proof}

            (and full-dac? (not (:ok? dac-ver)))
            {:ok? false :error :invalid-dac-proof :detail (:error dac-ver)}

            (or (and ctx-allowed (not (every? ctx-allowed proof-caps)))
                (and blob-scopes (not (every? blob-scopes proof-caps))))
            {:ok? false :error :dac-capability-escalation}

            :else
            {:ok? true}))

        :home-set
        (if (and (sequential? (:candidates proof)) (seq (:candidates proof)))
          {:ok? true}
          {:ok? false :error :invalid-home-set-proof})

        :anchor
        (let [child-sid (:child-subnet proof)
              m-root (normalize-hex (:merkle-root proof))
              child-ep (:child-epoch proof)
              path (str (:pointer/path pointer))
              expected-path (str "anchor/" child-sid)]
          (cond
            (or (not (str/starts-with? path "anchor/"))
                (nil? child-sid)
                (not= path expected-path))
            {:ok? false :error :invalid-anchor-path}

            (or (nil? m-root)
                (not (re-matches #"[0-9a-f]{64}" m-root))
                (not (integer? child-ep))
                (neg? (long child-ep)))
            {:ok? false :error :malformed-anchor-proof}

            :else
            (let [blob-entry (when (and target (:blobs ctx))
                               (get-in (:blobs ctx) [:entries target]))
                  blob-bs (or (when blob-entry (or (:bytes blob-entry) (:blob/bytes blob-entry)))
                              (get-in ctx [:blob :blob/bytes])
                              (get-in ctx [:blob :bytes]))]
              (if-not (bytes? blob-bs)
                {:ok? false :error :missing-anchor-blob}
                (let [decoded (try (fressian/decode-wire blob-bs)
                                   (catch #?(:clj Exception :cljs :default) _ nil))]
                  (if-not (and (map? decoded)
                               (= :subnet-state-root (:bitecho/type decoded))
                               (= (str child-sid) (str (:child-subnet decoded)))
                               (= (str (:pointer/subnet pointer)) (str (:parent-subnet decoded)))
                               (= m-root (normalize-hex (:merkle-root decoded)))
                               (= (long child-ep) (long (:child-epoch decoded -1)))
                               (= (long (:pointer/seq pointer)) (long (:anchor-seq decoded -1)))
                               (= (normalize-hex (:prev-anchor-cid proof)) (normalize-hex (:prev-anchor-cid decoded))))
                    {:ok? false :error :anchor-blob-mismatch}
                    {:ok? true}))))))

        {:ok? false :error :unknown-proof-type}))))

(defn pointer-skew-tolerance-ms
  "Returns clock-skew tolerance in ms for a Pointer (`60s` for `acme/challenge/*`, `5m` default)."
  [pointer ctx]
  (let [path (str (:pointer/path pointer))]
    (cond
      (some? (:skew-tolerance-ms ctx)) (long (:skew-tolerance-ms ctx))
      (str/starts-with? path "acme/challenge/") acme-pointer-skew-ms
      :else default-pointer-skew-ms)))

(defn- cid64-hex?
  [s]
  (boolean (and (string? s)
                (= 64 (count s))
                (re-matches #"[0-9a-f]{64}" (str/lower-case s)))))

(defn verify-pointer
  "Purely verifies a Pointer's structure, subnet match, path-prefix ACL, Ed25519 authority signature,
   expiry window (with per-type skew tolerance), BIP-035 `:delta` invariants, and typed proof.
   Returns `{:ok? true :pointer canon-ptr}` or `{:ok? false :error <kw>}`."
  ([pointer]
   (verify-pointer pointer nil))
  ([pointer ctx]
   (let [raw-mode (:pointer/mode pointer)
         delta? (and (some? raw-mode) (or (= raw-mode :delta) (= (str raw-mode) "delta")))
         depth (when delta? (:pointer/chain-depth pointer))]
     (cond
       (not (and (map? pointer)
                 (string? (:pointer/authority pointer))
                 (not (str/blank? (:pointer/authority pointer)))
                 (string? (:pointer/subnet pointer))
                 (not (str/blank? (:pointer/subnet pointer)))
                 (string? (:pointer/path pointer))
                 (not (str/blank? (:pointer/path pointer)))
                 (schema/safe-long-int? (:pointer/seq pointer))
                 (pos? (long (:pointer/seq pointer)))
                 (or (nil? (:pointer/leader-term pointer))
                     (schema/safe-long-int? (:pointer/leader-term pointer)))
                 (or (nil? (:pointer/expires pointer))
                     (schema/safe-long-int? (:pointer/expires pointer)))
                 (or (nil? (:pointer/issued-epoch pointer))
                     (schema/safe-long-int? (:pointer/issued-epoch pointer)))
                 (or (nil? (:pointer/expires-epoch pointer))
                     (schema/safe-long-int? (:pointer/expires-epoch pointer)))
                 (or (and (string? (:pointer/sig pointer))
                          (not (str/blank? (:pointer/sig pointer))))
                     (map? (:pointer/principal-proof pointer))
                     (map? (:principal-proof pointer)))))
       {:ok? false :error :malformed-pointer}

       (nil? (record/canonical-record-path (:pointer/path pointer)))
       {:ok? false :error :invalid-pointer-path}

       (and delta?
            (schema/safe-long-int? depth)
            (> (long depth) (long delta/max-delta-depth)))
       {:ok? false :error :delta-depth-exceeded}

       (and delta?
            (not (and (cid64-hex? (:pointer/target pointer))
                      (cid64-hex? (:pointer/prev-cid pointer))
                      (cid64-hex? (:pointer/anchor-cid pointer))
                      (schema/safe-long-int? depth)
                      (<= 1 (long depth) (long delta/max-delta-depth)))))
       {:ok? false :error :malformed-pointer}

       :else
       (let [expected-subnet (:subnet ctx)
             hosted-subnets (:hosted-subnets ctx)
             ptr-subnet (str (:pointer/subnet pointer))
             subnet-ok? (or (nil? expected-subnet)
                            (= (str expected-subnet) ptr-subnet)
                            (and (set? hosted-subnets)
                                 (contains? hosted-subnets ptr-subnet)))]
         (if-not subnet-ok?
           {:ok? false :error :pointer-subnet-mismatch}
           (let [expires (:pointer/expires pointer)
                 expires-epoch (:pointer/expires-epoch pointer)
                 now-ms (:now-ms ctx)
                 current-epoch (:current-epoch ctx)
                 skew-epochs (max 0 (long (or (:skew-epochs ctx) 0)))
                 acme-path? (str/starts-with? (str (:pointer/path pointer)) "acme/challenge/")
                 epoch-primary? (and (not acme-path?)
                                     (some? expires-epoch)
                                     (integer? current-epoch)
                                     (pos? (long current-epoch)))
                 wc-fallback? (boolean (and (not epoch-primary?)
                                            (not acme-path?)
                                            (some? expires)
                                            (some? now-ms)))
                 skew-ms (pointer-skew-tolerance-ms pointer ctx)
                 ms-expired? (and (not epoch-primary?)
                                  (some? expires)
                                  (some? now-ms)
                                  (>= (long now-ms) (+ (long expires) skew-ms)))
                 epoch-expired? (and (some? expires-epoch)
                                     (some? current-epoch)
                                     (>= (long current-epoch) (+ (long expires-epoch) skew-epochs)))
                 prev-ptr (:prev-pointer ctx)
                 seq-regressed? (and (map? prev-ptr)
                                     (<= (long (:pointer/seq pointer))
                                         (long (:pointer/seq prev-ptr 0))))]
             (cond
               (or ms-expired? epoch-expired?)
               {:ok? false :error :pointer-expired}

               seq-regressed?
               {:ok? false :error :non-monotonic-pointer-seq}

               :else
               (let [ver-res
                     (let [dir-path? (str/starts-with? (str (:pointer/path pointer)) "dir/")
                           acl-res (cond
                                     (and (not dir-path?)
                                          (or (nil? ctx)
                                              (and (empty? (:path-acl ctx))
                                                   (true? (:replication-pin-only? ctx)))))
                                     {:ok? true :principal-type :self-path-owner}

                                     (or (nil? ctx) (empty? (:path-acl ctx)))
                                     {:ok? false :error :missing-path-acl}

                                     :else
                                     (authorize-path-acl pointer ctx))]
                       (if-not (:ok? acl-res)
                         acl-res
                         (let [canon (canonical-pointer-map pointer)
                               payload (canonical-pointer-signing-payload canon)
                               auth (:pointer/authority canon)
                               norm-auth64 (kp/normalize-pubkey-hex auth)
                               sig (:pointer/sig pointer)
                               sig-alg (:pointer/sig-alg pointer)
                               pinned-dsa (when (some? norm-auth64)
                                            (some (fn [[k v]]
                                                    (when (and (= norm-auth64 (kp/normalize-pubkey-hex k))
                                                               (string? v) (not (str/blank? v)))
                                                      (str/lower-case (str/trim v))))
                                                  (:trusted-mldsa65-pubkeys ctx)))
                               principal-proof (or (:pointer/principal-proof pointer) (:principal-proof pointer))
                               require-pqc-id? (boolean (:require-pqc-identity? ctx))
                               pqc-sig-alg? (or (= :mldsa65 sig-alg) (= :multisig-mldsa65 sig-alg))]
                           (cond
                             (not (or (nil? sig-alg) (= :ed25519 sig-alg) (= :hybrid-ed25519-mldsa65 sig-alg) pqc-sig-alg?))
                             {:ok? false
                              :error :unsupported-pointer-sig-alg
                              :sig-alg sig-alg
                              :diagnose {:effect :diagnose :reason :unsupported-pointer-sig-alg :sig-alg sig-alg}}

                             (and pqc-sig-alg? (map? principal-proof))
                             (let [ver (principal/verify-principal-proof
                                        auth
                                        (crypto/canonical-signing-bytes payload)
                                        principal-proof
                                        (or (:dsa-provider ctx) (pqc/default-mldsa65-provider))
                                        {:context :pointer :allow-v0? false})
                                   alg-matches? (and (:ok? ver)
                                                     (= sig-alg (:signer-alg ver))
                                                     (principal/pqc-signer-alg? (:signer-alg ver)))
                                   proof-pk-hex (when (and (= :mldsa65 sig-alg) (some? (:signer-pk principal-proof)))
                                                  (let [pk (:signer-pk principal-proof)]
                                                    (str/lower-case (if (string? pk) (str/trim pk) (basalt/bytes->hex pk)))))
                                   pin-mismatch? (and pinned-dsa (= :mldsa65 sig-alg) (not= pinned-dsa proof-pk-hex))]
                               (cond
                                 pin-mismatch?
                                 {:ok? false
                                  :error :pqc-downgrade-rejected
                                  :diagnose {:effect :diagnose :reason :pqc-downgrade-rejected}}

                                 (not alg-matches?)
                                 {:ok? false
                                  :error :invalid-pointer-pqc-signature
                                  :detail (or (:error ver) :sig-alg-mismatch)
                                  :diagnose {:effect :diagnose :reason :invalid-pointer-pqc-signature}}

                                 :else
                                 (let [proof-res (verify-pointer-proof canon acl-res ctx)]
                                   (if-not (:ok? proof-res)
                                     proof-res
                                     {:ok? true
                                      :principal-type (:principal-type acl-res)
                                      :pointer (assoc canon
                                                      :pointer/sig-alg sig-alg
                                                      :pointer/principal-proof principal-proof)}))))

                             pqc-sig-alg?
                             {:ok? false
                              :error :invalid-pointer-pqc-signature
                              :diagnose {:effect :diagnose :reason :invalid-pointer-pqc-signature}}

                             (and require-pqc-id? (not= :hybrid-ed25519-mldsa65 sig-alg))
                             {:ok? false
                              :error :pqc-identity-required
                              :diagnose {:effect :diagnose :reason :pqc-identity-required}}

                             (and pinned-dsa (not= :hybrid-ed25519-mldsa65 sig-alg))
                             {:ok? false
                              :error :pqc-downgrade-rejected
                              :diagnose {:effect :diagnose :reason :pqc-downgrade-rejected}}

                             (not (crypto/verify-canonical auth payload sig))
                             {:ok? false :error :invalid-pointer-signature}

                             :else
                             (let [dsa-pk-hex (when (= :hybrid-ed25519-mldsa65 sig-alg)
                                                (when (string? (:pointer/mldsa65-pk pointer))
                                                  (str/lower-case (str/trim (:pointer/mldsa65-pk pointer)))))
                                   pin-mismatch? (and pinned-dsa (not= pinned-dsa dsa-pk-hex))]
                               (if pin-mismatch?
                                 {:ok? false
                                  :error :pqc-mldsa65-pk-mismatch
                                  :diagnose {:effect :diagnose :reason :pqc-mldsa65-pk-mismatch}}
                                 (let [pqc-ok? (if-not (= :hybrid-ed25519-mldsa65 sig-alg)
                                                 true
                                                 (let [dsa-sig-hex (:pointer/mldsa65-sig pointer)
                                                       pk-sig-hex (:pointer/mldsa65-pk-sig pointer)
                                                       bind-ok? (and (string? dsa-pk-hex)
                                                                     (string? pk-sig-hex)
                                                                     (= (* 2 pqc/mldsa65-pk-bytes) (count dsa-pk-hex))
                                                                     (= 128 (count pk-sig-hex))
                                                                     (boolean (crypto/verify auth
                                                                                             (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex)
                                                                                             pk-sig-hex)))
                                                       dsa-pk-b (when bind-ok?
                                                                  (try (fressian/hex->bytes dsa-pk-hex)
                                                                       (catch #?(:clj Throwable :cljs :default) _ nil)))
                                                       dsa-sig-b (when (and bind-ok?
                                                                            (string? dsa-sig-hex)
                                                                            (= (* 2 pqc/mldsa65-sig-bytes) (count dsa-sig-hex)))
                                                                   (try (fressian/hex->bytes dsa-sig-hex)
                                                                        (catch #?(:clj Throwable :cljs :default) _ nil)))
                                                       res (when (and dsa-pk-b dsa-sig-b)
                                                             (pqc/mldsa65-verify (pqc/default-mldsa65-provider)
                                                                                 dsa-pk-b
                                                                                 (crypto/canonical-signing-bytes payload)
                                                                                 dsa-sig-b))]
                                                   (boolean (:ok? res))))]
                                   (if-not pqc-ok?
                                     {:ok? false
                                      :error :invalid-pointer-pqc-signature
                                      :diagnose {:effect :diagnose :reason :invalid-pointer-pqc-signature}}
                                     (let [proof-res (verify-pointer-proof canon acl-res ctx)]
                                       (if-not (:ok? proof-res)
                                         proof-res
                                         (let [ipk (when (not= :hybrid-ed25519-mldsa65 sig-alg) (normalize-hex (:pointer/mldsa65-pk pointer)))
                                               isig (when ipk (normalize-hex (:pointer/mldsa65-pk-sig pointer)))
                                               ibind? (and ipk isig (= (* 2 pqc/mldsa65-pk-bytes) (count ipk)) (= 128 (count isig))
                                                           (boolean (crypto/verify auth (pqc/mldsa65-pk-binding-bytes norm-auth64 ipk) isig)))]
                                           {:ok? true
                                            :principal-type (:principal-type acl-res)
                                            :pointer (cond-> (assoc canon :pointer/sig (normalize-hex sig))
                                                       (= :hybrid-ed25519-mldsa65 sig-alg)
                                                       (assoc :pointer/sig-alg :hybrid-ed25519-mldsa65
                                                              :pointer/mldsa65-sig (normalize-hex (:pointer/mldsa65-sig pointer))
                                                              :pointer/mldsa65-pk (normalize-hex (:pointer/mldsa65-pk pointer))
                                                              :pointer/mldsa65-pk-sig (normalize-hex (:pointer/mldsa65-pk-sig pointer)))
                                                       ibind? (assoc :pointer/mldsa65-pk ipk :pointer/mldsa65-pk-sig isig))})))))))))))]
                 (cond-> ver-res
                   (and (:ok? ver-res) wc-fallback?) (assoc :wallclock-fallback? true)))))))))))

(defn- verify-pointer-mldsa65-pk-binding
  [auth norm-auth64 dsa-pk-hex pk-sig-hex]
  (and norm-auth64 (string? dsa-pk-hex) (string? pk-sig-hex)
       (= (* 2 pqc/mldsa65-pk-bytes) (count dsa-pk-hex))
       (= 128 (count pk-sig-hex))
       (boolean (crypto/verify auth (pqc/mldsa65-pk-binding-bytes norm-auth64 dsa-pk-hex) pk-sig-hex))))

(defn pointer-inline-mldsa65-binding-valid?
  "Bug B4: Fail-closed verifier proving an unrotated single-authority Ed25519 pointer's inline
   `:pointer/mldsa65-pk` + `:pointer/mldsa65-pk-sig` binds `:pointer/authority` to `verified-sender`."
  ([pointer verified-sender]
   (pointer-inline-mldsa65-binding-valid? pointer verified-sender nil))
  ([pointer verified-sender rot-reg]
   (boolean
    (when (and (map? pointer) (string? verified-sender) (not (str/blank? verified-sender)))
      (let [auth (normalize-hex (:pointer/authority pointer))
            ptype (get-in pointer [:pointer/proof :proof/type])
            norm64 (when (and auth (not (str/starts-with? auth "echp1")))
                     (principal/canonical-raw32-hex auth))
            p2n (:prev->new rot-reg)
            rotated? (and (map? p2n) (seq p2n)
                          (or (not (:ok? (principal/check-dual-identity-write rot-reg auth)))
                              (contains? p2n auth) (contains? p2n norm64)
                              (some #(let [k (normalize-hex (key %))]
                                       (or (= k auth) (= k norm64) (= (kp/normalize-pubkey-hex k) norm64)))
                                    p2n)))
            dsa-pk (normalize-hex (:pointer/mldsa65-pk pointer))
            pk-sig (normalize-hex (:pointer/mldsa65-pk-sig pointer))]
        (when (and norm64 (not rotated?)
                   (not (contains? #{:quorum :directory-entity} ptype))
                   (not (map? (:pointer/principal-proof pointer)))
                   (verify-pointer-mldsa65-pk-binding (or (kp/pubkey-hex->spki-hex norm64) auth) norm64 dsa-pk pk-sig))
          (try
            (let [d (principal/derive-principal-id :mldsa65 (fressian/hex->bytes dsa-pk))]
              (and (:ok? d) (principal/principal-equal? verified-sender (:principal-id d) rot-reg)))
            (catch #?(:clj Throwable :cljs :default) _ false))))))))

(defn sign-pointer-hybrid
  "BIP-047 Phase 2B: Signs a Pointer with BOTH Ed25519 (`:pointer/sig`, N+1 compatible with v1
   verifiers) and ML-DSA-65 (`:pointer/sig-alg :hybrid-ed25519-mldsa65`, `:pointer/mldsa65-sig`,
   `:pointer/mldsa65-pk`, `:pointer/mldsa65-pk-sig`) using an `IHybridKeyProvider`."
  [pointer hybrid-provider]
  (let [auth-raw64 (kp/normalize-pubkey-hex (kp/public-key hybrid-provider))
        auth-spki (kp/pubkey-hex->spki-hex auth-raw64)
        canon (canonical-pointer-map (assoc pointer :pointer/authority auth-spki))
        payload (canonical-pointer-signing-payload canon)
        payload-bytes (crypto/canonical-signing-bytes payload)
        hyb-sig (kp/sign-hybrid hybrid-provider payload-bytes)
        hyb-pk (kp/hybrid-public-key hybrid-provider)
        _ (when-not (:ok? hyb-sig)
            (throw (ex-info "Hybrid pointer signing failed" hyb-sig)))
        dsa-pk-hex (str/lower-case (basalt/bytes->hex (:mldsa65-pk hyb-pk)))
        bind-sig-hex (str/lower-case (basalt/bytes->hex (kp/sign hybrid-provider
                                                                 (pqc/mldsa65-pk-binding-bytes auth-raw64 dsa-pk-hex))))]
    (assoc canon
           :pointer/sig (str/lower-case (basalt/bytes->hex (:ed25519-sig hyb-sig)))
           :pointer/sig-alg :hybrid-ed25519-mldsa65
           :pointer/mldsa65-sig (str/lower-case (basalt/bytes->hex (:mldsa65-sig hyb-sig)))
           :pointer/mldsa65-pk dsa-pk-hex
           :pointer/mldsa65-pk-sig bind-sig-hex)))

;; =============================================================================
;; 3. Combined Pure Data State (Blobs + Pointers Table)
;; =============================================================================

(defn init-data-state
  "Initializes a combined pure Data Plane state (`{:blobs ... :pointers {} :diagnostics ...}`)."
  ([] (init-data-state nil))
  ([opts]
   {:blobs (init-blob-store opts)
    :pointers {}
    :diagnostics {:rejected-pointers 0
                  :stale-pointers 0}}))

(defn put-data-blob
  "Inserts a Blob into `(:blobs state)`, returning `{:ok? ... :state ... :effects [...]}`."
  ([state blob]
   (put-data-blob state blob 0))
  ([state blob now-ms]
   (let [res (put-blob (:blobs state) blob now-ms)]
     (assoc res :state (assoc state :blobs (:store res))))))

(defn- bump-data-diag
  [state k]
  (assoc state :diagnostics (update (or (:diagnostics state) {}) k inc0)))

(defn pointer-order-tuple
  "Returns `[leader-term seq]` for deterministic supersession comparison (never includes `:target`
   or `:sig` so equal-`(leader-term, seq)` equivocation can never silently overwrite the head)."
  [pointer]
  [(long (or (:pointer/leader-term pointer) 0))
   (long (or (:pointer/seq pointer) 0))])

(defn apply-pointer
  "Verifies and applies a Pointer to `state` keyed by `[subnet path]`, delegating ordering,
   equal-`(leader-term, seq)` equivocation rejection, and BIP-035 `:delta` invariants to
   `bitecho.core.record/apply-record` (`BIP-059 S3-internal`):
   - Invalid/unauthorized/expired/equivocating -> fails closed with counted `:diagnose` effect (Rule 5).
   - Lower `(leader-term, seq)` (or lower zone `:serial` on `:zone` proofs) or idempotent replay
     -> stale/idempotent no-op without mutating head.
   - BIP-035 `:delta` (`swap!`): verifies optimistic CAS `:pointer/prev-cid == (:pointer/target existing)`,
     authority match, `:full` anchor continuity (`depth 1`) / uniform `:anchor-cid` & monotonic depth
     (`depth > 1`), and keeps `[:pointer-chains [subnet path]]` pinned (`B_0, D_1..D_k`).
   - `:full` (`reset!`) / tombstone: unpins all obsolete CIDs in `[:pointer-chains [subnet path]]`
     (or `old-target`) and pins new target CID."
  [state pointer ctx]
  (let [full-ctx (when (some? ctx)
                   (cond-> ctx
                     (nil? (:blobs ctx)) (assoc :blobs (:blobs state))))
        v-res (verify-pointer pointer full-ctx)]
    (if-not (:ok? v-res)
      (let [err (:error v-res)
            diag {:effect :diagnose
                  :reason err
                  :subnet (:pointer/subnet pointer)
                  :path (:pointer/path pointer)}
            st' (bump-data-diag state :rejected-pointers)]
        {:ok? false :applied? false :error err :state st' :effects [diag]})
      (let [valid-ptr (:pointer v-res)
            k [(:pointer/subnet valid-ptr) (:pointer/path valid-ptr)]
            existing (get-in state [:pointers k])
            old-target (:pointer/target existing)
            prev-chain-cids (vec (or (get-in state [:pointer-chains k])
                                     (when old-target [old-target])
                                     []))
            ;; Build minimal single-key record table view so core/record/apply-record is single authority
            existing-norm (when existing (:record (record/normalize-record existing)))
            chain-entries (mapv (fn [c] {:target c :cid c}) prev-chain-cids)
            t0 (cond-> (record/init-record-table {:retention-policy :retention/latest})
                 existing-norm (assoc-in [:records k] existing-norm)
                 (seq chain-entries) (assoc-in [:chains k] chain-entries))
            rec-res (record/apply-record t0 valid-ptr {:principal-type (:principal-type v-res)
                                                       :strict-delta? true})]
        (cond
          (:equivocation? rec-res)
          (let [diag {:effect :diagnose
                      :reason :remote-pointer-equivocation
                      :subnet (:pointer/subnet valid-ptr)
                      :path (:pointer/path valid-ptr)
                      :existing-cid old-target
                      :incoming-cid (:pointer/target valid-ptr)}
                st' (bump-data-diag state :rejected-pointers)]
            {:ok? false :applied? false :error :remote-pointer-equivocation :state st' :effects [diag]})

          (or (:stale? rec-res) (:idempotent? rec-res))
          {:ok? true
           :applied? false
           :stale? true
           :state (bump-data-diag state :stale-pointers)
           :effects []}

          (not (:ok? rec-res))
          (let [err (:error rec-res)
                diag {:effect :diagnose
                      :reason err
                      :subnet (:pointer/subnet valid-ptr)
                      :path (:pointer/path valid-ptr)}
                st' (bump-data-diag state :rejected-pointers)]
            {:ok? false :applied? false :error err :state st' :effects [diag]})

          :else
          (let [new-target (:pointer/target valid-ptr)
                delta? (= :delta (:pointer/mode valid-ptr))
                wc-fb? (true? (:wallclock-fallback? v-res))
                fb-fx (if wc-fb?
                        [{:effect :diagnose :type :diagnose :reason :pointer-wallclock-fallback
                          :subnet (:pointer/subnet valid-ptr) :path (:pointer/path valid-ptr)}]
                        [])
                blobs1 (if new-target (pin-blob (:blobs state) new-target) (:blobs state))
                blobs' (if delta? blobs1 (reduce unpin-blob blobs1 prev-chain-cids))
                st' (-> state
                        (assoc :blobs blobs')
                        (assoc-in [:pointers k] valid-ptr)
                        (cond->
                         delta? (assoc-in [:pointer-chains k] (if new-target (conj prev-chain-cids new-target) prev-chain-cids))
                         (not delta?) (update :pointer-chains dissoc k)
                         wc-fb? (bump-data-diag :pointer-wallclock-fallback)))]
            {:ok? true :applied? true :pointer valid-ptr :state st' :effects fb-fx}))))))

(defn resolve-pointer
  "Resolves the active Pointer at `(subnet, path)`. Returns `nil` if absent, tombstoned (`:pointer/target nil`),
   or expired relative to optional `now-ms` + skew tolerance or `{:anchor-epoch ...}`."
  ([state subnet path]
   (resolve-pointer state subnet path nil))
  ([state subnet path time-or-opts]
   (let [data-st (or (:data state) state)
         ptr (get-in data-st [:pointers [(str subnet) (str path)]])]
     (when (and ptr (some? (:pointer/target ptr)))
       (let [now-ms (if (map? time-or-opts) (:now-ms time-or-opts) time-or-opts)
             anchor-epoch (when (map? time-or-opts) (or (:anchor-epoch time-or-opts) (:current-epoch time-or-opts)))
             exp (:pointer/expires ptr)
             issued-ep (or (:pointer/issued-epoch ptr) (:pointer/epoch ptr))
             exp-ep (:pointer/expires-epoch ptr)
             acme-path? (str/starts-with? (str (:pointer/path ptr)) "acme/challenge/")
             epoch-primary? (and (not acme-path?)
                                 (some? exp-ep)
                                 (integer? anchor-epoch)
                                 (pos? (long anchor-epoch)))
             skew (pointer-skew-tolerance-ms ptr nil)
             ms-expired? (and (not epoch-primary?) (some? exp) (some? now-ms) (>= (long now-ms) (+ (long exp) skew)))
             ep-expired? (and (some? exp-ep) (some? anchor-epoch) (>= (long anchor-epoch) (long exp-ep)))
             ep-future? (and (some? issued-ep) (some? anchor-epoch) (> (long issued-ep) (long anchor-epoch)))]
         (if (or ms-expired? ep-expired? ep-future?)
           nil
           ptr))))))

;; =============================================================================
;; 3. Binary Merkle Tree & Inclusion Proofs (Milestone 12 / RFC 6962)
;; =============================================================================

(defn- prefix-bytes
  "Prepends a single byte `b` to byte sequence `bs` portably across JVM and JS."
  [b bs]
  #?(:clj (let [out (byte-array (inc (alength ^bytes bs)))]
            (aset out 0 (byte b))
            (System/arraycopy bs 0 out 1 (alength ^bytes bs))
            out)
     :cljs (let [out (js/Uint8Array. (inc (.-length bs)))]
             (.set out (js/Uint8Array. #js [(byte b)]) 0)
             (.set out (js/Uint8Array. bs) 1)
             out)))

(defn active-subnet-pointers
  "Returns all active (non-tombstoned, non-expired at `now-ms`) Pointers for `subnet-id`
   in `state`, sorted deterministically by `[(str (:pointer/subnet ptr)) (str (:pointer/path ptr)) (str (:pointer/target ptr))]`."
  ([state subnet-id]
   (active-subnet-pointers state subnet-id nil))
  ([state subnet-id now-ms]
   (let [inst (or (:instance state) state)
         data-st (or (:data inst) inst)
         sid (str subnet-id)]
     (->> (:pointers data-st)
          (keep (fn [[[s p] _ptr]]
                  (when (= (str s) sid)
                    (resolve-pointer data-st sid p now-ms))))
          (sort-by (fn [ptr]
                     [(str (:pointer/subnet ptr))
                      (str (:pointer/path ptr))
                      (str (:pointer/target ptr))]))
          vec))))

(defn merkle-leaf-hash
  "Computes RFC 6962 leaf hash (0x00 prefix) for a Pointer:
   `sha256(0x00 || fressian([\"bitecho-merkle-leaf-v1\" (canonical-pointer-map ptr) sig]))`."
  [pointer]
  (let [canon (canonical-pointer-map pointer)
        sig (normalize-hex (:pointer/sig pointer))
        encoded (fressian/encode-canonical ["bitecho-merkle-leaf-v1" canon sig])
        prefixed (prefix-bytes 0 encoded)]
    (compute-cid prefixed)))

(defn merkle-branch-hash
  "Computes RFC 6962 branch hash (0x01 prefix) for two sibling hashes:
   `sha256(0x01 || fressian([\"bitecho-merkle-branch-v1\" left right]))`."
  [left-hash right-hash]
  (let [l (normalize-hex left-hash)
        r (normalize-hex right-hash)
        encoded (fressian/encode-canonical ["bitecho-merkle-branch-v1" l r])
        prefixed (prefix-bytes 1 encoded)]
    (compute-cid prefixed)))

(defn merkle-empty-root
  "Computes deterministic empty-tree root hash for a subnet."
  [subnet-id]
  (compute-cid (fressian/encode-canonical ["bitecho-merkle-empty-v1" (str subnet-id)])))

(defn compute-merkle-root
  "Computes the deterministic binary Merkle root hash over active Pointers for `subnet-id`."
  ([state subnet-id]
   (compute-merkle-root state subnet-id nil))
  ([state subnet-id now-ms]
   (let [leaves (mapv merkle-leaf-hash (active-subnet-pointers state subnet-id now-ms))]
     (if (empty? leaves)
       (merkle-empty-root subnet-id)
       (loop [level leaves]
         (if (= 1 (count level))
           (first level)
           (recur (mapv (fn [pair]
                          (if (= 2 (count pair))
                            (merkle-branch-hash (first pair) (second pair))
                            (first pair)))
                        (partition-all 2 level)))))))))

(defn- raw-rfc6962-leaf-hash
  "Computes RFC 6962 domain-separated leaf hash (`0x00 || leaf-bytes`) for a raw (non-Pointer) leaf."
  [leaf]
  (let [leaf-bytes (cond
                     (fressian/bytes? leaf) leaf
                     (string? leaf) (fressian/utf8->bytes leaf)
                     :else (fressian/encode-canonical leaf))]
    (crypto/sha256 (prefix-bytes 0 leaf-bytes))))

(defn- raw-rfc6962-node-hash
  "Computes RFC 6962 domain-separated internal node hash (`0x01 || left || right`) for raw byte hashes."
  [left-bytes right-bytes]
  (crypto/sha256 (fressian/concat-bytes (prefix-bytes 1 left-bytes) right-bytes)))

(defn compute-rfc6962-merkle-root
  "Unified RFC 6962 domain-separated binary Merkle root (64-char lowercase hex) over `leaves`:
   - When `leaves` are Pointer maps (`:pointer/path`), uses `merkle-leaf-hash` and `merkle-branch-hash`
     (matching `compute-merkle-root`, `generate-merkle-proof`, and `verify-merkle-proof`).
   - When `leaves` are raw byte/string/EDN values, uses `0x00` leaf and `0x01` internal node prefixes."
  [leaves]
  (cond
    (empty? leaves)
    (compute-cid (fressian/utf8->bytes ""))

    (every? #(and (map? %) (contains? % :pointer/path)) leaves)
    (loop [level (mapv merkle-leaf-hash leaves)]
      (if (= 1 (count level))
        (first level)
        (recur (mapv (fn [pair]
                       (if (= 2 (count pair))
                         (merkle-branch-hash (first pair) (second pair))
                         (first pair)))
                     (partition-all 2 level)))))

    :else
    (loop [level (mapv raw-rfc6962-leaf-hash leaves)]
      (if (= 1 (count level))
        (str/lower-case (basalt/bytes->hex (first level)))
        (recur (mapv (fn [pair]
                       (if (= 2 (count pair))
                         (raw-rfc6962-node-hash (first pair) (second pair))
                         (first pair)))
                     (partition-all 2 level)))))))

(defn generate-merkle-proof
  "Generates an RFC 6962 Merkle inclusion proof for the active Pointer at `(subnet-id, path)`."
  ([state subnet-id path]
   (generate-merkle-proof state subnet-id path nil))
  ([state subnet-id path now-ms]
   (let [active (active-subnet-pointers state subnet-id now-ms)
         target-path (str path)
         target-idx (first (keep-indexed (fn [i ptr]
                                           (when (= (str (:pointer/path ptr)) target-path)
                                             i))
                                         active))]
     (when (some? target-idx)
       (let [ptr (nth active target-idx)
             leaves (mapv merkle-leaf-hash active)
             root (compute-merkle-root state subnet-id now-ms)]
         (loop [level leaves
                idx target-idx
                steps []]
           (if (= 1 (count level))
             {:proof/version "bitecho-merkle-proof-v1"
              :subnet-id (str subnet-id)
              :path target-path
              :pointer ptr
              :leaf-hash (merkle-leaf-hash ptr)
              :leaf-index target-idx
              :leaf-count (count active)
              :steps steps
              :root root}
             (let [next-step (if (even? idx)
                               (when (< (inc idx) (count level))
                                 {:position :right :hash (nth level (inc idx))})
                               {:position :left :hash (nth level (dec idx))})
                   next-level (mapv (fn [pair]
                                      (if (= 2 (count pair))
                                        (merkle-branch-hash (first pair) (second pair))
                                        (first pair)))
                                    (partition-all 2 level))
                   next-idx (quot idx 2)
                   new-steps (cond-> steps next-step (conj next-step))]
               (recur next-level next-idx new-steps)))))))))

(defn verify-merkle-proof
  "Purely verifies an RFC 6962 binary Merkle inclusion proof against optional `expected-root`."
  ([proof]
   (verify-merkle-proof proof nil))
  ([proof expected-root]
   (if-not (and (map? proof)
                (= "bitecho-merkle-proof-v1" (:proof/version proof))
                (map? (:pointer proof))
                (string? (:subnet-id proof))
                (string? (:path proof))
                (= (str (:pointer/subnet (:pointer proof))) (:subnet-id proof))
                (= (str (:pointer/path (:pointer proof))) (:path proof))
                (integer? (:leaf-index proof))
                (integer? (:leaf-count proof))
                (<= 0 (:leaf-index proof))
                (< (:leaf-index proof) (:leaf-count proof))
                (string? (:root proof))
                (re-matches #"[0-9a-f]{64}" (normalize-hex (:root proof)))
                (sequential? (:steps proof)))
     {:ok? false :error :malformed-merkle-proof}
     (let [ptr (:pointer proof)
           auth (:pointer/authority ptr)
           sig (:pointer/sig ptr)
           canon (canonical-pointer-map ptr)
           payload (canonical-pointer-signing-payload canon)]
       (if-not (and (string? auth) (string? sig) (crypto/verify-canonical auth payload sig))
         {:ok? false :error :invalid-pointer-signature}
         (let [actual-leaf (merkle-leaf-hash ptr)
               proof-leaf (normalize-hex (:leaf-hash proof))]
           (if-not (= actual-leaf proof-leaf)
             {:ok? false :error :leaf-hash-mismatch}
             (let [fold-res
                   (reduce (fn [acc step]
                             (if-not (:ok? acc)
                               (reduced acc)
                               (let [h (normalize-hex (:hash step))
                                     pos (:position step)]
                                 (if-not (and h (re-matches #"[0-9a-f]{64}" h) (contains? #{:left :right} pos))
                                   (reduced {:ok? false :error :invalid-merkle-step})
                                   (let [curr (:hash acc)
                                         nxt (if (= pos :left)
                                               (merkle-branch-hash h curr)
                                               (merkle-branch-hash curr h))]
                                     {:ok? true :hash nxt})))))
                           {:ok? true :hash actual-leaf}
                           (:steps proof))]
               (if-not (:ok? fold-res)
                 fold-res
                 (let [computed-root (:hash fold-res)
                       proof-root (normalize-hex (:root proof))]
                   (cond
                     (not= computed-root proof-root)
                     {:ok? false :error :root-mismatch :computed-root computed-root}

                     (and (some? expected-root)
                          (not= computed-root (normalize-hex expected-root)))
                     {:ok? false :error :expected-root-mismatch :computed-root computed-root}

                     :else
                     {:ok? true :root computed-root :pointer ptr})))))))))))

