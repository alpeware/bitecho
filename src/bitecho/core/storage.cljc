(ns bitecho.core.storage
  "Universal Sans-IO Fractal E2EE Storage & Capability Service.
   Built 100% on Bitecho data primitives (`Blob` + `Pointer` + `Subnet`):
   - Domain-separated on-device symmetric key derivation from Ed25519 seed/private-key
   - Pure XSalsa20-Poly1305 payload encryption with anti-tamper authentication
   - Anti-rollback monotonic versioning enforced via Pointer sequence numbers
   - Zero plaintext leakage to Nexus / storage subnets
   - Fractal capability advertising for UOp kernels, GPU access, relay, and weights."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.core.data :as data]
            [bitecho.core.delta :as delta]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Domain-Separated Key Derivation & Secretbox Payload Encryption
;; =============================================================================

(defn derive-storage-key
  "Computes a 32-byte symmetric key using crypto/sha256 over
   [\"bitecho-e2ee-storage-v1:\" || privkey-bytes || \":\" || context-str].
   Private keys never leave the host device."
  ([privkey-bytes-or-hex]
   (derive-storage-key privkey-bytes-or-hex "default"))
  ([privkey-bytes-or-hex context-str]
   (let [p-bytes (cond
                   (string? privkey-bytes-or-hex)
                   (if (and (= (count privkey-bytes-or-hex) 64)
                            (re-matches #"[0-9a-fA-F]{64}" privkey-bytes-or-hex))
                     (fressian/hex->bytes privkey-bytes-or-hex)
                     (fressian/utf8->bytes privkey-bytes-or-hex))
                   :else privkey-bytes-or-hex)
         prefix (fressian/utf8->bytes "bitecho-e2ee-storage-v1:")
         sep (fressian/utf8->bytes ":")
         ctx-bytes (fressian/utf8->bytes (str (or context-str "default")))
         p-len (fressian/count-bytes p-bytes)
         pref-len (fressian/count-bytes prefix)
         sep-len (fressian/count-bytes sep)
         ctx-len (fressian/count-bytes ctx-bytes)
         total-len (+ pref-len p-len sep-len ctx-len)
         combined #?(:clj (byte-array total-len) :cljs (js/Uint8Array. total-len))]
     #?(:clj
        (do
          (System/arraycopy prefix 0 combined 0 pref-len)
          (System/arraycopy p-bytes 0 combined pref-len p-len)
          (System/arraycopy sep 0 combined (+ pref-len p-len) sep-len)
          (System/arraycopy ctx-bytes 0 combined (+ pref-len p-len sep-len) ctx-len))
        :cljs
        (do
          (.set combined prefix 0)
          (.set combined p-bytes pref-len)
          (.set combined sep (+ pref-len p-len))
          (.set combined ctx-bytes (+ pref-len p-len sep-len))))
     (crypto/sha256 combined))))

(defn encrypt-storage-payload
  "Encrypts plaintext using XSalsa20-Poly1305 and prepends the 24-byte nonce
   to the ciphertext bytes ([24-byte nonce || 16-byte tag || ciphertext])."
  [key-32-bytes nonce-24-bytes plaintext-bytes]
  (let [nonce (or nonce-24-bytes (crypto/random-bytes 24))
        pt (if (string? plaintext-bytes) (fressian/utf8->bytes plaintext-bytes) plaintext-bytes)
        boxed (crypto/secretbox key-32-bytes nonce pt)
        n-len (fressian/count-bytes nonce)
        b-len (fressian/count-bytes boxed)
        total-len (+ n-len b-len)
        res #?(:clj (byte-array total-len) :cljs (js/Uint8Array. total-len))]
    #?(:clj
       (do
         (System/arraycopy nonce 0 res 0 n-len)
         (System/arraycopy boxed 0 res n-len b-len))
       :cljs
       (do
         (.set res nonce 0)
         (.set res boxed n-len)))
    res))

(defn decrypt-storage-payload
  "Extracts the 24-byte nonce and ciphertext, calls crypto/secretbox-open,
   and returns {:ok? true :plaintext ...} or {:ok? false :error :decryption-failed}."
  [key-32-bytes packed-ciphertext-bytes]
  (let [total-len (if packed-ciphertext-bytes (fressian/count-bytes packed-ciphertext-bytes) 0)]
    (if (< total-len 40)
      {:ok? false :error :decryption-failed}
      (let [nonce #?(:clj (byte-array 24) :cljs (js/Uint8Array. 24))
            ct-len (- total-len 24)
            boxed #?(:clj (byte-array ct-len) :cljs (js/Uint8Array. ct-len))]
        #?(:clj
           (do
             (System/arraycopy packed-ciphertext-bytes 0 nonce 0 24)
             (System/arraycopy packed-ciphertext-bytes 24 boxed 0 ct-len))
           :cljs
           (do
             (.set nonce (.subarray packed-ciphertext-bytes 0 24) 0)
             (.set boxed (.subarray packed-ciphertext-bytes 24 total-len) 0)))
        (if-let [pt (crypto/secretbox-open key-32-bytes nonce boxed)]
          {:ok? true :plaintext pt}
          {:ok? false :error :decryption-failed})))))

(defn- decrypt-storage-payload-legacy-js-ctr
  "Poly1305-authenticated backward-compat decryption for pre-fix CLJS-written
   storage blobs (>32B) affected by BUG-CRYPTO-SALSA20-JS-SHIFT32."
  [key-32-bytes packed-ciphertext-bytes]
  (let [total-len (if packed-ciphertext-bytes (fressian/count-bytes packed-ciphertext-bytes) 0)]
    (if (< total-len 40)
      {:ok? false :error :decryption-failed}
      (let [nonce #?(:clj (byte-array 24) :cljs (js/Uint8Array. 24))
            ct-len (- total-len 24)
            boxed #?(:clj (byte-array ct-len) :cljs (js/Uint8Array. ct-len))]
        #?(:clj
           (do
             (System/arraycopy packed-ciphertext-bytes 0 nonce 0 24)
             (System/arraycopy packed-ciphertext-bytes 24 boxed 0 ct-len))
           :cljs
           (do
             (.set nonce (.subarray packed-ciphertext-bytes 0 24) 0)
             (.set boxed (.subarray packed-ciphertext-bytes 24 total-len) 0)))
        (if-let [pt (crypto/secretbox-open-legacy-js-ctr key-32-bytes nonce boxed)]
          {:ok? true :plaintext pt}
          {:ok? false :error :decryption-failed})))))

;; =============================================================================
;; 2. Browser / Light-Node E2EE State Backup & Restore over Blob + Pointer
;; =============================================================================

(defn pack-encrypted-state
  "Encodes and encrypts user state data on-device into a content-addressed Blob
   and monotonic authority-signed Pointer. Supports BIP-035 `:mode` (`:full`/`:reset`,
   `:delta`/`:swap`, `:auto`)."
  [{:keys [privkey pubkey subnet-id slot seq leader-term nonce-bytes state-data context
           mode prev-state prev-pointer chain-bytes base-bytes]
    :as opts}]
  (let [sub-id (str (or subnet-id "global"))
        slot-name (str (or slot "default"))
        ctx-str (str (or context slot-name "state"))
        term-num (long (or leader-term 1))
        pubkey-str (str pubkey)
        path (str "storage/" pubkey-str "/" slot-name)
        req-mode (if (contains? opts :mode)
                   (delta/normalize-write-mode mode)
                   :full)]
    (if (nil? req-mode)
      {:ok? false :error :invalid-storage-mode :mode mode}
      (let [seq-num (long (or seq (when prev-pointer (inc (long (:pointer/seq prev-pointer 0)))) 1))
            prev-depth (long (or (:pointer/chain-depth prev-pointer) 0))
            has-prev-state? (contains? opts :prev-state)
            raw-bytes? (fressian/bytes? state-data)
            sym-key (derive-storage-key privkey ctx-str)
            encrypt-doc (fn [doc-or-bytes]
                          (let [bs (if (fressian/bytes? doc-or-bytes)
                                     doc-or-bytes
                                     (fressian/encode-canonical doc-or-bytes))
                                nonce (or nonce-bytes (crypto/random-bytes 24))
                                enc (encrypt-storage-payload sym-key nonce bs)]
                            (data/make-blob enc "application/x-bitecho-e2ee-fressian")))]
        (case req-mode
          :full
          (let [blob (encrypt-doc state-data)
                b-len (fressian/count-bytes (:blob/bytes blob))
                ptr-template {:pointer/subnet sub-id
                              :pointer/path path
                              :pointer/authority pubkey-str
                              :pointer/seq seq-num
                              :pointer/leader-term term-num
                              :pointer/target (:blob/cid blob)
                              :pointer/proof {:proof/type :self}}
                sign-res (rc/sign-record-pointer privkey ptr-template)]
            (if-not (:ok? sign-res)
              sign-res
              {:ok? true
               :blob blob
               :pointer (:pointer sign-res)
               :cid (:blob/cid blob)
               :path path
               :subnet-id sub-id
               :seq seq-num
               :mode :full
               :base-bytes b-len
               :chain-bytes b-len}))

          :delta
          (cond
            raw-bytes?
            {:ok? false :error :unsupported-delta-kind :kind :raw-bytes}

            (or (nil? prev-pointer) (not has-prev-state?))
            {:ok? false :error :missing-delta-base}

            (>= prev-depth delta/max-delta-depth)
            {:ok? false :error :delta-depth-exceeded :chain-depth prev-depth}

            :else
            (let [anchor-cid (or (:pointer/anchor-cid prev-pointer)
                                 (:pointer/target prev-pointer))
                  prev-cid (:pointer/target prev-pointer)
                  ops (delta/diff-values prev-state state-data)
                  env (delta/build-delta-envelope {:anchor-cid anchor-cid
                                                   :prev-cid prev-cid
                                                   :ops ops
                                                   :post-state state-data})
                  delta-blob (encrypt-doc env)
                  d-len (fressian/count-bytes (:blob/bytes delta-blob))
                  b-bytes (long (or base-bytes
                                    (when (and has-prev-state? (zero? prev-depth))
                                      (fressian/count-bytes (:blob/bytes (encrypt-doc prev-state))))
                                    d-len))
                  c-bytes (long (if (some? chain-bytes)
                                  (+ (long chain-bytes) d-len)
                                  (+ b-bytes d-len)))
                  ptr-template {:pointer/subnet sub-id
                                :pointer/path path
                                :pointer/authority pubkey-str
                                :pointer/seq seq-num
                                :pointer/leader-term term-num
                                :pointer/target (:blob/cid delta-blob)
                                :pointer/mode :delta
                                :pointer/prev-cid prev-cid
                                :pointer/anchor-cid anchor-cid
                                :pointer/chain-depth (inc prev-depth)
                                :pointer/proof {:proof/type :self}}
                  sign-res (rc/sign-record-pointer privkey ptr-template)]
              (if-not (:ok? sign-res)
                sign-res
                {:ok? true
                 :blob delta-blob
                 :pointer (:pointer sign-res)
                 :cid (:blob/cid delta-blob)
                 :path path
                 :subnet-id sub-id
                 :seq seq-num
                 :mode :delta
                 :base-bytes b-bytes
                 :chain-bytes c-bytes})))

          :auto
          (if (or (nil? prev-pointer)
                  (not has-prev-state?)
                  raw-bytes?
                  (>= prev-depth delta/max-delta-depth))
            (let [blob (encrypt-doc state-data)
                  b-len (fressian/count-bytes (:blob/bytes blob))
                  ptr-template {:pointer/subnet sub-id
                                :pointer/path path
                                :pointer/authority pubkey-str
                                :pointer/seq seq-num
                                :pointer/leader-term term-num
                                :pointer/target (:blob/cid blob)
                                :pointer/proof {:proof/type :self}}
                  sign-res (rc/sign-record-pointer privkey ptr-template)]
              (if-not (:ok? sign-res)
                sign-res
                {:ok? true
                 :blob blob
                 :pointer (:pointer sign-res)
                 :cid (:blob/cid blob)
                 :path path
                 :subnet-id sub-id
                 :seq seq-num
                 :mode :full
                 :base-bytes b-len
                 :chain-bytes b-len}))
            (let [full-blob (encrypt-doc state-data)
                  anchor-cid (or (:pointer/anchor-cid prev-pointer)
                                 (:pointer/target prev-pointer))
                  prev-cid (:pointer/target prev-pointer)
                  ops (delta/diff-values prev-state state-data)
                  env (delta/build-delta-envelope {:anchor-cid anchor-cid
                                                   :prev-cid prev-cid
                                                   :ops ops
                                                   :post-state state-data})
                  delta-blob (encrypt-doc env)
                  full-bytes (fressian/count-bytes (:blob/bytes full-blob))
                  delta-bytes (fressian/count-bytes (:blob/bytes delta-blob))
                  sel (delta/select-write-mode {:requested-mode :auto
                                                :prev-pointer prev-pointer
                                                :prev-depth prev-depth
                                                :full-bytes full-bytes
                                                :delta-bytes delta-bytes
                                                :chain-bytes (or chain-bytes base-bytes full-bytes)
                                                :base-bytes (or base-bytes full-bytes)})]
              (if (= :delta (:effective-mode sel))
                (let [b-bytes (long (or base-bytes full-bytes))
                      c-bytes (long (if (some? chain-bytes)
                                      (+ (long chain-bytes) delta-bytes)
                                      (+ b-bytes delta-bytes)))
                      ptr-template {:pointer/subnet sub-id
                                    :pointer/path path
                                    :pointer/authority pubkey-str
                                    :pointer/seq seq-num
                                    :pointer/leader-term term-num
                                    :pointer/target (:blob/cid delta-blob)
                                    :pointer/mode :delta
                                    :pointer/prev-cid prev-cid
                                    :pointer/anchor-cid anchor-cid
                                    :pointer/chain-depth (inc prev-depth)
                                    :pointer/proof {:proof/type :self}}
                      sign-res (rc/sign-record-pointer privkey ptr-template)]
                  (if-not (:ok? sign-res)
                    sign-res
                    {:ok? true
                     :blob delta-blob
                     :pointer (:pointer sign-res)
                     :cid (:blob/cid delta-blob)
                     :path path
                     :subnet-id sub-id
                     :seq seq-num
                     :mode :delta
                     :base-bytes b-bytes
                     :chain-bytes c-bytes}))
                (let [ptr-template {:pointer/subnet sub-id
                                    :pointer/path path
                                    :pointer/authority pubkey-str
                                    :pointer/seq seq-num
                                    :pointer/leader-term term-num
                                    :pointer/target (:blob/cid full-blob)
                                    :pointer/proof {:proof/type :self}}
                      sign-res (rc/sign-record-pointer privkey ptr-template)]
                  (if-not (:ok? sign-res)
                    sign-res
                    {:ok? true
                     :blob full-blob
                     :pointer (:pointer sign-res)
                     :cid (:blob/cid full-blob)
                     :path path
                     :subnet-id sub-id
                     :seq seq-num
                     :mode :full
                     :base-bytes full-bytes
                     :chain-bytes full-bytes}))))))))))

(defn- canonical-fressian-decode-exact
  "Decodes `pt` with `fressian/decode-canonical` and verifies exact canonical
   re-encoding parity (`encode-canonical(decoded) == pt`). Required on CLJS where
   `clj-fressian` may return partial/tagged garbage on corrupted trailing bytes
   instead of throwing."
  [pt]
  (try
    (let [decoded (fressian/decode-canonical pt)
          re-encoded (fressian/encode-canonical decoded)]
      (when (= (fressian/bytes->hex re-encoded) (fressian/bytes->hex pt))
        {:ok? true :decoded decoded}))
    (catch #?(:clj Throwable :cljs :default) _
      nil)))

(defn decrypt-and-decode-canonical-payload
  "Decrypts and strictly Fressian-decodes a canonical storage/backup blob.
   If standard XSalsa20-Poly1305 MAC-authenticates but exact canonical Fressian
   round-trip verification fails on a >32B payload, attempts Poly1305-authenticated
   legacy-JS-ctr fallback (BUG-CRYPTO-SALSA20-JS-SHIFT32) with counted :diagnose.
   Fails closed with `{:ok? false :error :corrupt-payload}` if neither standard nor
   legacy plaintext decodes to exact canonical Fressian."
  [sym-key packed-ciphertext-bytes]
  (let [dec-res (decrypt-storage-payload sym-key packed-ciphertext-bytes)]
    (if-not (:ok? dec-res)
      dec-res
      (let [pt (:plaintext dec-res)]
        (if-let [exact (canonical-fressian-decode-exact pt)]
          exact
          (or (when (> (fressian/count-bytes pt) 32)
                (let [leg-res (decrypt-storage-payload-legacy-js-ctr sym-key packed-ciphertext-bytes)]
                  (when (:ok? leg-res)
                    (when-let [leg-exact (canonical-fressian-decode-exact (:plaintext leg-res))]
                      (assoc leg-exact
                             :legacy-salsa20-ctr? true
                             :diagnose {:effect :diagnose :reason :storage-legacy-salsa20-ctr-opened})))))
              {:ok? false :error :corrupt-payload :plaintext pt}))))))

(defn- decrypt-and-decode-storage-payload
  "Decrypts and Fressian-decodes a storage blob via `decrypt-and-decode-canonical-payload`,
   preserving raw byte-array payloads written by `pack-encrypted-state` (`raw-bytes?`)
   without invoking a second non-exact Fressian decode."
  [sym-key packed-ciphertext-bytes]
  (let [res (decrypt-and-decode-canonical-payload sym-key packed-ciphertext-bytes)]
    (cond
      (:ok? res) res
      (= :corrupt-payload (:error res)) {:ok? true :decoded (:plaintext res)}
      :else res)))

(defn unpack-delta-chain
  "Reconstructs a BIP-035 delta storage chain (`B_0 -> D_1 -> ... -> D_k`) or `:full`
   snapshot fail-closed. Uses `cached-entry` (`{:cid ... :data ...}`) for 1-RTT warm
   reads, otherwise walks backward via `:delta/prev-cid` up to `delta/max-delta-depth`."
  [{:keys [privkey pubkey pointer blob blobs-by-cid cached-entry min-expected-seq context]}]
  (let [v-ptr (data/verify-pointer pointer)
        ptr (or (:pointer v-ptr) pointer)]
    (cond
      (or (not (:ok? v-ptr))
          (not= (:pointer/authority ptr) (str pubkey)))
      {:ok? false :error :invalid-pointer-signature}

      (< (long (:pointer/seq ptr 0)) (long (or min-expected-seq 0)))
      {:ok? false :error :stale-pointer-rollback}

      :else
      (let [path (:pointer/path ptr)
            pubkey-str (str pubkey)
            slot (when (and path (str/starts-with? path (str "storage/" pubkey-str "/")))
                   (subs path (count (str "storage/" pubkey-str "/"))))
            ctx-str (str (or context slot "state"))
            sym-key (derive-storage-key privkey ctx-str)
            head-cid (:pointer/target ptr)
            lookup-blob (fn [cid]
                          (or (get blobs-by-cid cid)
                              (when (and blob (= (:blob/cid blob) cid)) blob)))
            decrypt-cid (fn [cid]
                          (let [b (lookup-blob cid)]
                            (cond
                              (nil? b)
                              {:ok? false :error :missing-delta-ancestor :cid cid}

                              (or (not (data/verify-blob b))
                                  (not= (:blob/cid b) cid))
                              {:ok? false :error :invalid-blob-cid :cid cid}

                              :else
                              (decrypt-and-decode-storage-payload sym-key (:blob/bytes b)))))]
        (if (not= :delta (:pointer/mode ptr))
          (if (and (map? cached-entry)
                   (contains? cached-entry :data)
                   (= head-cid (:cid cached-entry)))
            {:ok? true
             :data (:data cached-entry)
             :seq (:pointer/seq ptr)
             :cid head-cid
             :path path
             :mode :full
             :hops 0}
            (let [res (decrypt-cid head-cid)]
              (if-not (:ok? res)
                res
                (let [decoded (:decoded res)]
                  (if (delta/delta-envelope? decoded)
                    {:ok? false :error :delta-anchor-not-full :cid head-cid}
                    (cond-> {:ok? true
                             :data decoded
                             :seq (:pointer/seq ptr)
                             :cid head-cid
                             :path path
                             :mode :full
                             :hops 0}
                      (:legacy-salsa20-ctr? res)
                      (assoc :legacy-salsa20-ctr? true
                             :diagnose (:diagnose res))))))))
          (let [walk-res
                (loop [cid head-cid
                       hops []
                       visited #{}
                       legacy-diag nil]
                  (cond
                    (and (map? cached-entry)
                         (contains? cached-entry :data)
                         (= cid (:cid cached-entry)))
                    {:ok? true :base-state (:data cached-entry) :hops (rseq hops) :legacy-diag legacy-diag}

                    (contains? visited cid)
                    {:ok? false :error :delta-cycle-detected :cid cid}

                    :else
                    (let [dec-res (decrypt-cid cid)]
                      (if-not (:ok? dec-res)
                        dec-res
                        (let [decoded (:decoded dec-res)
                              next-diag (or legacy-diag (:diagnose dec-res))]
                          (if (delta/delta-envelope? decoded)
                            (cond
                              (= cid (:pointer/anchor-cid ptr))
                              {:ok? false :error :delta-anchor-not-full :cid cid}

                              (not (contains? delta/supported-delta-kinds (:delta/kind decoded)))
                              {:ok? false :error :unsupported-delta-kind :kind (:delta/kind decoded)}

                              (>= (count hops) delta/max-delta-depth)
                              {:ok? false :error :delta-depth-exceeded :chain-depth (inc (count hops))}

                              (and (empty? hops)
                                   (some? (:pointer/prev-cid ptr))
                                   (not= (:delta/prev-cid decoded) (:pointer/prev-cid ptr)))
                              {:ok? false :error :delta-prev-mismatch :cid cid}

                              (and (some? (:pointer/anchor-cid ptr))
                                   (not= (:delta/anchor-cid decoded) (:pointer/anchor-cid ptr)))
                              {:ok? false :error :delta-anchor-mismatch :cid cid}

                              :else
                              (recur (:delta/prev-cid decoded)
                                     (conj hops decoded)
                                     (conj visited cid)
                                     next-diag))
                            (if (and (some? (:pointer/anchor-cid ptr))
                                     (not= cid (:pointer/anchor-cid ptr)))
                              {:ok? false :error :delta-anchor-mismatch :cid cid}
                              {:ok? true :base-state decoded :hops (rseq hops) :legacy-diag next-diag})))))))]
            (if-not (:ok? walk-res)
              walk-res
              (let [hops-seq (:hops walk-res)
                    fold-res (reduce (fn [{:keys [state]} env]
                                       (let [applied (delta/apply-delta-envelope state env)]
                                         (if (:ok? applied)
                                           {:ok? true :state (:state applied)}
                                           (reduced applied))))
                                     {:ok? true :state (:base-state walk-res)}
                                     hops-seq)]
                (if-not (:ok? fold-res)
                  fold-res
                  (cond-> {:ok? true
                           :data (:state fold-res)
                           :seq (:pointer/seq ptr)
                           :cid head-cid
                           :path path
                           :mode :delta
                           :hops (count hops-seq)}
                    (:legacy-diag walk-res)
                    (assoc :legacy-salsa20-ctr? true
                           :diagnose (:legacy-diag walk-res))))))))))))

(defn unpack-encrypted-state
  "Verifies Blob and Pointer, checks anti-rollback monotonicity, decrypts, and decodes state.
   Delegates to `unpack-delta-chain` when `:pointer/mode` is `:delta`."
  [{:keys [privkey pubkey blob pointer min-expected-seq context] :as opts}]
  (if (= :delta (:pointer/mode pointer))
    (unpack-delta-chain opts)
    (cond
      (not (data/verify-blob blob))
      {:ok? false :error :invalid-blob-cid}

      (let [v-ptr (data/verify-pointer pointer)]
        (or (not (:ok? v-ptr))
            (not= (:pointer/authority pointer) (str pubkey))))
      {:ok? false :error :invalid-pointer-signature}

      (not= (:pointer/target pointer) (:blob/cid blob))
      {:ok? false :error :pointer-target-mismatch}

      (< (long (:pointer/seq pointer 0)) (long (or min-expected-seq 0)))
      {:ok? false :error :stale-pointer-rollback}

      :else
      (let [path (:pointer/path pointer)
            pubkey-str (str pubkey)
            slot (when (and path (str/starts-with? path (str "storage/" pubkey-str "/")))
                   (subs path (count (str "storage/" pubkey-str "/"))))
            ctx-str (str (or context slot "state"))
            sym-key (derive-storage-key privkey ctx-str)
            dec-res (decrypt-and-decode-storage-payload sym-key (:blob/bytes blob))]
        (if-not (:ok? dec-res)
          dec-res
          (let [decoded (:decoded dec-res)]
            (if (delta/delta-envelope? decoded)
              {:ok? false :error :delta-anchor-not-full :cid (:blob/cid blob)}
              (cond-> {:ok? true
                       :data decoded
                       :seq (:pointer/seq pointer)
                       :cid (:blob/cid blob)
                       :path path}
                (:legacy-salsa20-ctr? dec-res)
                (assoc :legacy-salsa20-ctr? true
                       :diagnose (:diagnose dec-res))))))))))

;; =============================================================================
;; 3. Fractal Capability Descriptors on Blob + Pointer
;; =============================================================================

(def supported-capability-types
  "Set of supported network capability type identifiers."
  #{:storage/blob-pinning
    :compute/uop-kernel
    :compute/gpu-access
    :model/weights
    :network/turn-relay
    :network/gateway
    :network/transport
    :governance/bounty
    :capability/traces
    :capability/code-review
    :capability/inference
    :capability/research
    :capability/rpc-service})

(def max-capability-descriptor-bytes
  "BIP-057 Phase 2 (`Lumen #4`): Hard 192 KiB cap on encoded capability descriptor blobs."
  196608)

(defn normalize-capability-id
  "Normalizes a capability provider/path identity: validates full Bech32m checksum for v1 `echp1...`
   (failing closed to nil on bad checksum) and normalizes legacy v0 64/88-hex Ed25519 SPKI."
  [s]
  (principal/canonical-principal-id s {:allow-v0? true}))

(defn- normalize-cap-spki-hex
  [s]
  (normalize-capability-id s))

(defn- extract-capability-path-pk
  "Extracts `<node-pk>` from `capability/<node-pk>/<cap-id>` or `subnet/<sid>/capability/<node-pk>/<cap-id>`.
   Supports multi-segment `<sid>` and `<cap-id>` paths containing `/`."
  [path]
  (when (string? path)
    (let [parts (str/split path #"/")
          n (count parts)]
      (cond
        (and (>= n 3) (= "capability" (first parts)))
        (second parts)

        (and (>= n 5) (= "subnet" (first parts)))
        (when-let [cap-idx (some (fn [idx]
                                   (when (= "capability" (nth parts idx))
                                     idx))
                                 (range 2 (- n 2)))]
          (nth parts (inc cap-idx)))

        :else nil))))

(defn pack-capability-descriptor
  "Creates a canonical capability descriptor Blob and signed Pointer.
   BIP-042 §2.1: actively enforces `supported-capability-types` membership."
  [{:keys [privkey pubkey subnet-id capability-id capability-type price-echo burn-floor metadata seq leader-term target-cid path]}]
  (if-not (contains? supported-capability-types capability-type)
    {:ok? false
     :error :unsupported-capability-type
     :diagnose {:effect :diagnose
                :type :diagnose
                :reason :unsupported-capability-type
                :capability-type capability-type}}
    (let [sub-id (str (or subnet-id "global"))
          cap-id (str (or capability-id (when (= :network/transport capability-type) "transport")))
          pubkey-str (str pubkey)
          cap-path (or path
                       (if (= :network/transport capability-type)
                         (str "capability/" pubkey-str "/transport")
                         (if (and subnet-id (not= subnet-id "global"))
                           (str "subnet/" subnet-id "/capability/" pubkey-str "/" cap-id)
                           (str "capability/" pubkey-str "/" cap-id))))
          seq-num (long (or seq 1))
          term-num (long (or leader-term 1))
          cap-map {:capability/id cap-id
                   :capability/type capability-type
                   :capability/provider pubkey-str
                   :capability/subnet sub-id
                   :capability/price-echo (long (or price-echo 0))
                   :capability/burn-floor (long (or burn-floor 0))
                   :capability/target-cid target-cid
                   :capability/metadata (or metadata {})}
          cap-bytes (fressian/encode-canonical cap-map)]
      (if (> (fressian/count-bytes cap-bytes) max-capability-descriptor-bytes)
        {:ok? false
         :error :capability-descriptor-too-large
         :diagnose {:effect :diagnose
                    :type :diagnose
                    :reason :capability-descriptor-too-large
                    :size-bytes (fressian/count-bytes cap-bytes)
                    :max-bytes max-capability-descriptor-bytes}}
        (let [blob (data/make-blob cap-bytes "application/x-bitecho-capability")
              ptr-template {:pointer/subnet sub-id
                            :pointer/path cap-path
                            :pointer/authority pubkey-str
                            :pointer/seq seq-num
                            :pointer/leader-term term-num
                            :pointer/target (:blob/cid blob)
                            :pointer/proof {:proof/type :self}}
              sign-res (rc/sign-record-pointer privkey ptr-template)]
          (if-not (:ok? sign-res)
            sign-res
            {:ok? true
             :blob blob
             :pointer (:pointer sign-res)
             :cid (:blob/cid blob)
             :path cap-path
             :subnet-id sub-id
             :seq seq-num}))))))

(def default-transport-skew-epochs
  "Wave 10C (BIP-EPOCH-AUTH Site #4): Default epoch skew tolerance (60 epochs ~= 120s at
   devnet ~2s/epoch cadence, per Axiom 2922 L1 / Lumen 487) for `:network/transport`
   capability descriptor `:expires-epoch` expiry checks."
  60)

(defn transport-entry-expired?
  "Pure Sans-IO transport entry expiry check (Wave 10C):
   - When `:expires-epoch` is a safe integer AND `current-epoch` is a positive integer,
     validates strictly by consensus epoch (`current-epoch > expires-epoch + skew-epochs`)
     with ZERO wall-clock dependency.
   - Otherwise falls back (N-1 dual-accept) to legacy `:expires` ms timestamp."
  [t current-epoch skew-epochs now-ms skew-tolerance-ms]
  (let [exp-ep (:expires-epoch t)]
    (if (and (integer? exp-ep)
             (integer? current-epoch)
             (pos? (long current-epoch)))
      (> (long current-epoch) (+ (long exp-ep) (max 0 (long (or skew-epochs default-transport-skew-epochs)))))
      (let [exp (:expires t)]
        (and (integer? now-ms)
             (integer? exp)
             (> (long now-ms) (+ (long exp) (long skew-tolerance-ms))))))))

(defn unpack-capability-descriptor
  "Verifies Blob and Pointer, checks size cap (`<= 192 KiB`), anti-rollback, active `supported-capability-types`,
   3-way authority/path/provider binding (`expected-path`), same-seq equivocation (`hwm-entry`),
   and transport expiry (`:expires-epoch` primary with `default-transport-skew-epochs` = 60,
   N-1 fallback to `:expires` + `120000 ms` clock-skew tolerance)."
  [{:keys [blob pointer min-expected-seq expected-path hwm-entry current-epoch skew-epochs now-ms skew-tolerance-ms]
    :or {skew-epochs default-transport-skew-epochs
         skew-tolerance-ms 120000}}]
  (cond
    (and (map? blob)
         (some? (:blob/bytes blob))
         (> (fressian/count-bytes (:blob/bytes blob)) max-capability-descriptor-bytes))
    {:ok? false :error :capability-descriptor-too-large
     :diagnose {:effect :diagnose :type :diagnose :reason :capability-descriptor-too-large
                :size-bytes (fressian/count-bytes (:blob/bytes blob))
                :max-bytes max-capability-descriptor-bytes}}

    (not (data/verify-blob blob))
    {:ok? false :error :invalid-blob-cid
     :diagnose {:effect :diagnose :type :diagnose :reason :invalid-blob-cid}}

    (not (:ok? (data/verify-pointer pointer)))
    {:ok? false :error :invalid-pointer-signature
     :diagnose {:effect :diagnose :type :diagnose :reason :invalid-pointer-signature}}

    (not= (:pointer/target pointer) (:blob/cid blob))
    {:ok? false :error :pointer-target-mismatch
     :diagnose {:effect :diagnose :type :diagnose :reason :pointer-target-mismatch}}

    (< (long (:pointer/seq pointer 0)) (long (or min-expected-seq 0)))
    {:ok? false :error :stale-pointer-rollback
     :diagnose {:effect :diagnose :type :diagnose :reason :stale-pointer-rollback
                :seq (:pointer/seq pointer) :min-expected-seq min-expected-seq}}

    (and (map? hwm-entry)
         (integer? (:seq hwm-entry))
         (= (long (:pointer/seq pointer 0)) (long (:seq hwm-entry)))
         (some? (:cid hwm-entry))
         (not= (:blob/cid blob) (:cid hwm-entry)))
    {:ok? false :error :capability-equivocation
     :diagnose {:effect :diagnose :type :diagnose :reason :capability-equivocation
                :seq (:pointer/seq pointer)
                :expected-cid (:cid hwm-entry)
                :incoming-cid (:blob/cid blob)}}

    :else
    (let [decoded (fressian/decode-canonical (:blob/bytes blob))
          cap-type (:capability/type decoded)
          ptr-path (:pointer/path pointer)
          path-pk (extract-capability-path-pk (or expected-path ptr-path))
          norm-auth (normalize-cap-spki-hex (:pointer/authority pointer))
          norm-path-pk (normalize-cap-spki-hex path-pk)
          norm-prov (normalize-cap-spki-hex (:capability/provider decoded))
          transports (get-in decoded [:capability/metadata :transports])
          expired-transport? (and (= :network/transport cap-type)
                                  (seq transports)
                                  (every? (fn [t]
                                            (transport-entry-expired?
                                             t current-epoch skew-epochs now-ms skew-tolerance-ms))
                                          transports))]
      (cond
        (not (contains? supported-capability-types cap-type))
        {:ok? false :error :unsupported-capability-type
         :diagnose {:effect :diagnose :type :diagnose :reason :unsupported-capability-type
                    :capability-type cap-type}}

        (and (some? expected-path) (not= expected-path ptr-path))
        {:ok? false :error :capability-authority-mismatch
         :diagnose {:effect :diagnose :type :diagnose :reason :capability-authority-mismatch
                    :expected-path expected-path :pointer-path ptr-path}}

        (or (nil? norm-auth)
            (nil? norm-prov)
            (not= norm-auth norm-prov))
        {:ok? false :error :capability-authority-mismatch
         :diagnose {:effect :diagnose :type :diagnose :reason :capability-authority-mismatch
                    :authority norm-auth :path-pk norm-path-pk :provider norm-prov}}

        (and (some? norm-path-pk)
             (not= norm-auth norm-path-pk))
        {:ok? false :error :capability-authority-mismatch
         :diagnose {:effect :diagnose :type :diagnose :reason :capability-authority-mismatch
                    :authority norm-auth :path-pk norm-path-pk :provider norm-prov}}

        (and (some? expected-path)
             (nil? norm-path-pk)
             (not (and (= :governance/bounty cap-type)
                       (string? ptr-path)
                       (str/starts-with? ptr-path "bounty/")
                       (let [bid (subs ptr-path 7)]
                         (and (pos? (count bid))
                              (not (re-find #"[/\|\s\r\n\x00-\x1f]" bid)))))))
        {:ok? false :error :capability-authority-mismatch
         :diagnose {:effect :diagnose :type :diagnose :reason :capability-authority-mismatch
                    :expected-path expected-path :pointer-path ptr-path}}

        expired-transport?
        {:ok? false :error :expired-transport-descriptor
         :diagnose {:effect :diagnose :type :diagnose :reason :expired-transport-descriptor
                    :path ptr-path :current-epoch current-epoch :skew-epochs skew-epochs
                    :now-ms now-ms :skew-tolerance-ms skew-tolerance-ms}}

        :else
        {:ok? true
         :capability decoded
         :cid (:blob/cid blob)
         :seq (:pointer/seq pointer)}))))
