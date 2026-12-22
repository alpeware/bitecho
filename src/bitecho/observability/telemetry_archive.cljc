(ns bitecho.observability.telemetry-archive
  "BIP-050 Wave 1b (§3): Pure 0-atom Sans-IO Encrypted Telemetry Archive & Bounded Range Reconstruction.
   - Enforces `P-OBS-4` redaction (`0` raw IPs) + `<= 16 KiB` pre-seal byte ceiling.
   - Encrypts canonical Fressian bytes via `ChaCha20-Poly1305` (explicit per-snapshot 32-byte DEK
     wrapped under `suite-v2` X25519 + ML-KEM-768) and links `:prev-cid` under `physics/storage`
     `:retention/archive`.
   - Implements bounded `reconstruct-range` (`<= 256` snapshots, `<= 4 MiB` / `16 MiB` caps,
     cycle & continuity checks, fast SHA-256 `bitecho-merkle-proof-v1` marginal verification).
   - Implements mandatory Keybox-First write planning & non-blocking crash recovery (`Prism seq 43 L3`)."
  (:require [bitecho.cap.witness :as witness]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.observability.core :as obs]
            [bitecho.physics.storage :as storage]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [fressian.core :as fcore])
  #?(:clj (:import [java.util HexFormat])))

;; =============================================================================
;; 1. Constants & Bounds (`BIP-050 §3.1`)
;; =============================================================================

(def ^:const archive-schema-version
  "Canonical sealed telemetry snapshot schema."
  "bitecho.telemetry-snapshot/v1")

(def ^:const max-telemetry-pre-seal-bytes
  "Strict `<= 16 KiB` pre-seal serialized telemetry digest cap."
  16384)

(def ^:const max-range-snapshots
  "Maximum snapshots walked by a single bounded `reconstruct-range` call."
  256)

(def ^:const max-range-unsealed-bytes
  "Maximum cumulative plaintext bytes unsealed by a single `reconstruct-range` call (4 MiB)."
  4194304)

(def ^:const global-max-unsealed-bytes
  "Global cumulative plaintext ceiling across concurrent archival range sessions (16 MiB)."
  16777216)

(def max-entitlement-epoch-span
  "Single canonical alias of `sb/max-entitlement-epoch-span` (`Axiom seq 2673 L2`)."
  sb/max-entitlement-epoch-span)

#?(:cljs
   (def ^:private hex-lut
     (let [arr (make-array 256)
           chars "0123456789abcdef"]
       (dotimes [i 256]
         (aset arr i (str (.charAt chars (unsigned-bit-shift-right i 4))
                          (.charAt chars (bit-and i 0x0f)))))
       arr)))

(defn- fast-bytes->hex
  [bs]
  #?(:clj (.formatHex (HexFormat/of) ^bytes bs)
     :cljs (let [n (.-length bs)
                 parts (make-array n)]
             (loop [i 0]
               (if (< i n)
                 (do (aset parts i (aget hex-lut (aget bs i)))
                     (recur (inc i)))
                 (.join parts ""))))))

(defn- fast-sha256-hex
  [bs]
  (fast-bytes->hex (crypto/sha256 bs)))

(defn- ascii-lower-cid64?
  [s]
  (and (string? s)
       (= 64 (count s))
       (loop [i 0]
         (if (>= i 64)
           true
           (let [c #?(:clj (.charAt ^String s i) :cljs (.charCodeAt s i))]
             (if #?(:clj (or (<= (int \0) (int c) (int \9))
                             (<= (int \a) (int c) (int \f)))
                    :cljs (or (<= 48 c 57) (<= 97 c 102)))
               (recur (inc i))
               false))))))

(def ^:private merkle-branch-prefix-bytes
  "Exact `0x01 || fressian([\"bitecho-merkle-branch-v1\" <str64> <str64>])` constant header before arg 1."
  (let [hdr [0x01 0xe7 0xe3 0x18
             0x62 0x69 0x74 0x65 0x63 0x68 0x6f 0x2d
             0x6d 0x65 0x72 0x6b 0x6c 0x65 0x2d
             0x62 0x72 0x61 0x6e 0x63 0x68 0x2d
             0x76 0x31
             0xe3 0x50 0x40]]
    #?(:clj (byte-array (map unchecked-byte hdr))
       :cljs (js/Uint8Array. (clj->js hdr)))))

(def ^:private merkle-branch-mid-bytes
  (let [mid [0xe3 0x50 0x40]]
    #?(:clj (byte-array (map unchecked-byte mid))
       :cljs (js/Uint8Array. (clj->js mid)))))

(defn fast-merkle-branch-hash
  "Computes exact `data/merkle-branch-hash` (`0x01 || fressian([\"bitecho-merkle-branch-v1\" l r])`)
   for valid 64-hex lowercase child hashes without Fressian writer allocation overhead."
  [left-hash right-hash]
  (if (and (ascii-lower-cid64? left-hash) (ascii-lower-cid64? right-hash))
    (let [buf #?(:clj (byte-array 162) :cljs (js/Uint8Array. 162))]
      #?(:clj (do (System/arraycopy ^bytes merkle-branch-prefix-bytes 0 buf 0 31)
                  (loop [i 0]
                    (when (< i 64)
                      (aset-byte buf (+ 31 i) (unchecked-byte (int (.charAt ^String left-hash i))))
                      (aset-byte buf (+ 98 i) (unchecked-byte (int (.charAt ^String right-hash i))))
                      (recur (inc i))))
                  (System/arraycopy ^bytes merkle-branch-mid-bytes 0 buf 95 3))
         :cljs (do (.set buf merkle-branch-prefix-bytes 0)
                   (dotimes [i 64]
                     (aset buf (+ 31 i) (.charCodeAt left-hash i))
                     (aset buf (+ 98 i) (.charCodeAt right-hash i)))
                   (.set buf merkle-branch-mid-bytes 95)))
      (fast-sha256-hex buf))
    (data/merkle-branch-hash left-hash right-hash)))

(defn- arch-fail
  ([code]
   (arch-fail code {}))
  ([code detail]
   {:ok? false
    :error code
    :effects [(merge {:fx/type :fx/diagnose
                      :code code
                      :phase :telemetry-archive
                      :last-error code
                      :dropped 1}
                     detail)]}))

(defn- slice-bytes
  [bs start end]
  (let [n (- end start)
        out #?(:clj (byte-array n)
               :cljs (js/Uint8Array. n))]
    #?(:clj (System/arraycopy ^bytes bs (int start) out 0 (int n))
       :cljs (.set out (.subarray bs start end) 0))
    out))

(defn- snapshot-aad
  [norm-sub key-epoch ep-fin prev-cid]
  (fressian/encode-canonical
   ["bitecho-telemetry-snapshot-v1"
    norm-sub
    (long key-epoch)
    (long ep-fin)
    (if (some? prev-cid) (str/lower-case (str prev-cid)) "")]))

;; =============================================================================
;; 2. Redaction, Suite-v2 DEK Wrapping & Sealing (`P-OBS-4`)
;; =============================================================================

(defn seal-telemetry-snapshot
  "Purely redacts and seals a `P-OBS-4` telemetry digest into an immutable `:retention/archive`
   snapshot encrypted with ChaCha20-Poly1305 + per-snapshot 32-byte `DEK` wrapped under `reader`'s
   `suite-v2` hybrid KEM (`X25519 + ML-KEM-768`). Rejects oversized digests `> 16 KiB` fail-closed
   with `:telemetry-digest-too-large`."
  [{:keys [subnet-id key-epoch epoch-finalized witness-epoch prev-cid digest dek reader kem-provider]}]
  (let [norm-sub (sb/normalize-subnet-id subnet-id)
        norm-prev (when (some? prev-cid) (str/lower-case (str/trim (str prev-cid))))]
    (cond
      (nil? norm-sub)
      (arch-fail :invalid-subnet-id)

      (or (not (integer? key-epoch)) (not (pos? (long key-epoch)))
          (not (integer? epoch-finalized)) (neg? (long epoch-finalized))
          (not (integer? witness-epoch)) (neg? (long witness-epoch)))
      (arch-fail :invalid-telemetry-metadata)

      (and (some? norm-prev) (not (schema/valid-cid64? norm-prev)))
      (arch-fail :telemetry-chain-broken {:prev-cid prev-cid})

      (not (map? digest))
      (arch-fail :invalid-telemetry-digest)

      (or (not (map? reader))
          (nil? (:x25519-pub reader))
          (nil? (:mlkem768-ek reader)))
      (arch-fail :invalid-kem-keys)

      :else
      (let [clean-digest (obs/strip-raw-ip-fields digest)
            pt-bytes (fressian/encode-canonical clean-digest)
            pt-len (fressian/count-bytes pt-bytes)]
        (if (> pt-len max-telemetry-pre-seal-bytes)
          (arch-fail :telemetry-digest-too-large {:byte-size pt-len :max-bytes max-telemetry-pre-seal-bytes})
          (let [snap-dek (if (and (fressian/bytes? dek) (= 32 (fressian/count-bytes dek)))
                           dek
                           (crypto/random-bytes 32))
                nonce (crypto/random-bytes 12)
                aad (snapshot-aad norm-sub key-epoch epoch-finalized norm-prev)
                ct (sealed/chacha-poly-seal snap-dek nonce pt-bytes aad)
                x-res (sb/strip-x25519-pub-spki (:x25519-pub reader))
                kem-res (sb/strip-mlkem768-ek-spki (:mlkem768-ek reader))]
            (if-not (and (:ok? x-res) (:ok? kem-res))
              (arch-fail :invalid-kem-keys)
              (let [eph (sealed/generate-x25519-keypair)
                    x-ss (sealed/x25519-shared-secret (:private eph) (:bytes x-res))
                    enc (pqc/mlkem768-encapsulate (or kem-provider (pqc/default-mlkem768-provider))
                                                  (:bytes kem-res))
                    ctx (str "bitecho-snap-dek-wrap-v1|" norm-sub "|" (long key-epoch) "|" (long epoch-finalized))
                    comb (when (:ok? enc)
                           (pqc/combine-hybrid-shared-secret x-ss (:shared-secret enc) ctx sealed/hkdf-sha256))]
                (if-not (and (:ok? enc) (:ok? comb))
                  (arch-fail :telemetry-seal-failed)
                  (let [wrap-salt (crypto/random-bytes 16)
                        prk (sealed/hkdf-extract wrap-salt (:shared-secret comb))
                        kn (sealed/hkdf-expand prk (fressian/utf8->bytes "bitecho-snap-dek-v1") 44)
                        w-key (slice-bytes kn 0 32)
                        w-nonce (slice-bytes kn 32 44)
                        wrapped-dek (sealed/chacha-poly-seal w-key w-nonce snap-dek aad)
                        envelope {:schema archive-schema-version
                                  :retention-policy :retention/archive
                                  :subnet-id norm-sub
                                  :key-epoch (long key-epoch)
                                  :epoch-finalized (long epoch-finalized)
                                  :witness-epoch (long witness-epoch)
                                  :prev-cid norm-prev
                                  :cipher "chacha20-poly1305"
                                  :nonce nonce
                                  :ciphertext ct
                                  :unsealed-bytes pt-len
                                  :wrapped-dek {:suite sb/mti-cipher-suite
                                                :eph-x25519-pub (:public eph)
                                                :mlkem768-ct (:ciphertext enc)
                                                :wrap-salt wrap-salt
                                                :wrapped-key wrapped-dek}}
                        sealed-bytes (fressian/encode-canonical envelope)
                        snap-cid (fast-sha256-hex sealed-bytes)
                        put-check (storage/validate-chunk snap-cid sealed-bytes)]
                    (if-not (:ok? put-check)
                      (arch-fail (or (:error put-check) :telemetry-seal-failed))
                      (assoc envelope
                             :ok? true
                             :dek snap-dek
                             :snapshot-cid snap-cid
                             :sealed-bytes sealed-bytes
                             :size-bytes (:size-bytes put-check)
                             :effects []))))))))))))

(defn unseal-telemetry-snapshot
  "Decrypts and authenticates a sealed telemetry snapshot using either an explicit `dek`
   or hybrid KEM unwrapping via `reader`."
  ([snap reader]
   (unseal-telemetry-snapshot snap reader nil))
  ([snap reader opts]
   (let [norm-sub (sb/normalize-subnet-id (:subnet-id snap))
         snap-cid (some-> (:snapshot-cid snap) str/lower-case str/trim)
         sealed-bytes (:sealed-bytes snap)]
     (if-not (and (map? snap) norm-sub (fressian/bytes? sealed-bytes)
                  (string? snap-cid)
                  (= 64 (count snap-cid))
                  (= snap-cid (fast-sha256-hex sealed-bytes)))
       (arch-fail :telemetry-chain-broken {:snapshot-cid snap-cid})
       (let [aad (snapshot-aad norm-sub (:key-epoch snap) (:epoch-finalized snap) (:prev-cid snap))
             explicit-dek (or (:dek opts) (:dek snap))
             snap-dek
             (cond
               (and (fressian/bytes? explicit-dek) (= 32 (fressian/count-bytes explicit-dek)))
               explicit-dek

               (and (map? reader) (:x25519-priv reader) (:mlkem768-dk reader))
               (let [wd (:wrapped-dek snap)
                     x-ss (sealed/x25519-shared-secret (:x25519-priv reader) (:eph-x25519-pub wd))
                     dec-res (pqc/mlkem768-decapsulate
                              (or (:kem-provider opts) (pqc/default-mlkem768-provider))
                              (:mlkem768-dk reader)
                              (:mlkem768-ct wd))
                     ctx (str "bitecho-snap-dek-wrap-v1|" norm-sub "|" (long (:key-epoch snap)) "|" (long (:epoch-finalized snap)))
                     comb (when (:ok? dec-res)
                            (pqc/combine-hybrid-shared-secret x-ss (:shared-secret dec-res) ctx sealed/hkdf-sha256))]
                 (when (and (:ok? dec-res) (:ok? comb))
                   (let [prk (sealed/hkdf-extract (:wrap-salt wd) (:shared-secret comb))
                         kn (sealed/hkdf-expand prk (fressian/utf8->bytes "bitecho-snap-dek-v1") 44)
                         w-key (slice-bytes kn 0 32)
                         w-nonce (slice-bytes kn 32 44)]
                     (sealed/chacha-poly-open w-key w-nonce (:wrapped-key wd) aad))))

               :else nil)
             pt-bytes (when (fressian/bytes? snap-dek)
                        (sealed/chacha-poly-open snap-dek (:nonce snap) (:ciphertext snap) aad))]
         (if-not (fressian/bytes? pt-bytes)
           (arch-fail :telemetry-decrypt-failed {:snapshot-cid snap-cid})
           (let [pt-len (fressian/count-bytes pt-bytes)
                 hdr-len (:unsealed-bytes snap)]
             (if-not (and (integer? hdr-len) (= pt-len (long hdr-len)))
               (arch-fail :telemetry-chain-broken {:reason :unsealed-bytes-mismatch
                                                   :snapshot-cid snap-cid
                                                   :header-bytes hdr-len
                                                   :actual-bytes pt-len})
               (try
                 (assoc (fcore/decode pt-bytes)
                        :snapshot-cid snap-cid
                        :unsealed-bytes pt-len
                        :ok? true)
                 (catch #?(:clj Exception :cljs :default) _
                   (arch-fail :telemetry-decrypt-failed {:snapshot-cid snap-cid})))))))))))

;; =============================================================================
;; 3. Fast Marginal Merkle Inclusion & Bounded `reconstruct-range`
;; =============================================================================

(defn- fast-merkle-leaf-hash
  [ptr]
  (let [canon (data/canonical-pointer-map ptr)
        sig (when-let [s (:pointer/sig ptr)] (str/lower-case (str/trim (str s))))
        enc (fressian/encode-canonical ["bitecho-merkle-leaf-v1" canon sig])
        prefixed #?(:clj (let [n (alength ^bytes enc)
                               out (byte-array (inc n))]
                           (aset-byte out 0 (byte 0))
                           (System/arraycopy ^bytes enc 0 out 1 n)
                           out)
                    :cljs (let [n (.-length enc)
                                out (js/Uint8Array. (inc n))]
                            (aset out 0 0)
                            (.set out enc 1)
                            out))]
    (fast-sha256-hex prefixed)))

(defn- verify-cached-merkle-inclusion
  "Verifies a cached-batch `bitecho-merkle-proof-v1` inclusion proof against `expected-root`.
   When `verify-pointers?` is false (batch root is signed by PQC witness quorum), executes
   O(log N) SHA-256 leaf + branch inclusion checks (`<= 500 us/snapshot`) matching `Axiom L1`.
   Returns updated `branch-cache` map `{[left right] parent}` when valid, or `nil` when invalid."
  [mp expected-root expected-snap-cid verify-pointers? branch-cache]
  (if (true? verify-pointers?)
    (let [r (data/verify-merkle-proof mp expected-root)]
      (when (and (:ok? r)
                 (= (str/lower-case (str expected-snap-cid))
                    (str/lower-case (str (get-in mp [:pointer :pointer/target])))))
        (or branch-cache {})))
    (let [ptr (:pointer mp)]
      (when (and (map? mp)
                 (= "bitecho-merkle-proof-v1" (:proof/version mp))
                 (map? ptr)
                 (= expected-snap-cid (:pointer/target ptr)))
        (let [leaf-h (fast-merkle-leaf-hash ptr)]
          (when (= leaf-h (:leaf-hash mp))
            (let [[cur-h next-cache]
                  (reduce (fn [[cur bcache] step]
                            (if-not cur
                              (reduced [nil bcache])
                              (let [h (:hash step)
                                    pos (:position step)]
                                (if (and (string? h) (contains? #{:left :right} pos))
                                  (let [l (if (= pos :left) h cur)
                                        r (if (= pos :left) cur h)
                                        k [l r]]
                                    (if-let [cached (get bcache k)]
                                      [cached bcache]
                                      (let [bh (fast-merkle-branch-hash l r)]
                                        [bh (assoc bcache k bh)])))
                                  (reduced [nil bcache])))))
                          [leaf-h (or branch-cache {})]
                          (:steps mp))]
              (when (and cur-h
                         (= expected-root cur-h))
                next-cache))))))))

(defn reconstruct-range
  "Walks `:prev-cid` backward from `head-cid` over `store-map`, enforcing:
   - Exact `SHA-256(sealed-bytes) == expected-cid`
   - Cycle detection & unbroken chain continuity (`:telemetry-chain-broken`)
   - Strict `<= :max-range-snapshots` (`256`) and `<= :max-unsealed-bytes` (`4 MiB`) / `global` (`16 MiB`)
   - Cached PQC witness batch Merkle inclusion (`<= 500 us/snapshot` median marginal CPU)."
  ([head-cid store-map reader]
   (reconstruct-range head-cid store-map reader {}))
  ([head-cid store-map reader {:keys [global-used-bytes cached-witness-batch skip-witness-verify? verify-pointers? kem-provider]
                               :as opts
                               :or {verify-pointers? false}}]
   (let [req-snaps (:max-range-snapshots opts)
         req-bytes (:max-unsealed-bytes opts)
         lim-snaps (min max-range-snapshots (max 1 (long (or req-snaps max-range-snapshots))))
         lim-bytes (min max-range-unsealed-bytes (max 1 (long (or req-bytes max-range-unsealed-bytes))))
         glob-used (max 0 (long (or global-used-bytes 0)))
         eff-kem (or kem-provider (pqc/default-mlkem768-provider))
         batch-ok? (true? (:batch-verified? cached-witness-batch))
         batch-root (:merkle-root cached-witness-batch)
         batch-proofs (:merkle-proofs cached-witness-batch)
         skip-w? (true? skip-witness-verify?)]
     (loop [cur-cid (some-> head-cid str/lower-case str/trim)
            seen #{}
            acc []
            total-bytes 0
            branch-cache {}]
       (if (nil? cur-cid)
         {:ok? true
          :snapshots (vec (reverse acc))
          :total-unsealed-bytes total-bytes
          :effects []}
         (cond
           (contains? seen cur-cid)
           (arch-fail :telemetry-chain-broken {:reason :cycle :snapshot-cid cur-cid})

           (>= (count acc) lim-snaps)
           (arch-fail :telemetry-range-cap-exceeded {:reason :max-range-snapshots :limit lim-snaps})

           :else
           (let [snap (get store-map cur-cid)]
             (if-not (map? snap)
               (arch-fail :telemetry-chain-broken {:reason :missing-snapshot :snapshot-cid cur-cid})
               (let [u-bytes (long (or (:unsealed-bytes snap) 0))
                     next-total (+ total-bytes u-bytes)]
                 (cond
                   (or (> next-total lim-bytes)
                       (> (+ glob-used next-total) global-max-unsealed-bytes))
                   (arch-fail :telemetry-range-cap-exceeded {:reason :max-unsealed-bytes :total-bytes next-total})

                   :else
                   (let [next-bcache (if skip-w?
                                       branch-cache
                                       (when batch-ok?
                                         (verify-cached-merkle-inclusion
                                          (get batch-proofs cur-cid)
                                          batch-root
                                          cur-cid
                                          verify-pointers?
                                          branch-cache)))]
                     (if (nil? next-bcache)
                       (arch-fail :unwitnessed-historical-snapshot {:snapshot-cid cur-cid})
                       (let [unsealed (unseal-telemetry-snapshot snap reader {:kem-provider eff-kem})]
                         (if-not (:ok? unsealed)
                           unsealed
                           (let [actual-len (long (or (:unsealed-bytes unsealed) 0))
                                 actual-next (+ total-bytes actual-len)]
                             (if (or (> actual-next lim-bytes)
                                     (> (+ glob-used actual-next) global-max-unsealed-bytes))
                               (arch-fail :telemetry-range-cap-exceeded {:reason :max-unsealed-bytes
                                                                         :total-bytes actual-next})
                               (recur (when-let [p (:prev-cid snap)] (str/lower-case (str/trim (str p))))
                                      (conj seen cur-cid)
                                      (conj acc unsealed)
                                      actual-next
                                      next-bcache)))))))))))))))))

;; =============================================================================
;; 4. Signed Reader Entitlement & Keybox-First Write Recovery (`§3.2`, `Prism seq 43 L3`)
;; =============================================================================

(defn reader-entitlement-signing-tuple
  "Domain-separated canonical signing tuple for historical archival decrypt permission (`Axiom L2`).
   Binds optional `:expires-at-epoch` when supplied; callers enforce `<= max-entitlement-epoch-span` (`512`)."
  [{:keys [subnet-id reader-pubkey epoch-range nonce expires-at-epoch]}]
  (let [norm-sub (sb/normalize-subnet-id subnet-id)
        norm-pk (or (witness/normalize-witness-pubkey reader-pubkey)
                    (some-> reader-pubkey str/lower-case str/trim))
        from-ep (long (first epoch-range))
        to-ep (long (second epoch-range))
        base ["bitecho-archival-decrypt-v1" norm-sub norm-pk from-ep to-ep (str nonce)]]
    (if (some? expires-at-epoch)
      (conj base (long expires-at-epoch))
      base)))

(defn sign-reader-entitlement
  "Constructs a signed `:reader-entitlement` proof for 4-arity `resolve-decrypt-epoch-key`."
  ([kp req]
   (sign-reader-entitlement kp req nil))
  ([kp {:keys [subnet-id epoch-range nonce expires-at-epoch]} dsa-provider]
   (let [ent (cond-> {:subnet-id (sb/normalize-subnet-id subnet-id)
                      :reader-pubkey (:pub-hex kp)
                      :epoch-range [(long (first epoch-range)) (long (second epoch-range))]
                      :nonce (str nonce)
                      :sig-alg (or (:alg kp) :ed25519)}
               (some? expires-at-epoch)
               (assoc :expires-at-epoch (long expires-at-epoch)))
         sig (witness/sign-canonical-witness kp (reader-entitlement-signing-tuple ent) dsa-provider)]
     (assoc ent :sig sig))))

(defn plan-keybox-first-write
  "Enforces mandatory write ordering (`BIP-050 §3.2`):
   1. Persist encrypted archival keybox into `keystore.enc.edn` (`0600` + `fsync` + dir `fsync`) FIRST.
   2. Persist non-secret settled entitlement receipt into `state.fressian` AFTER."
  [{:keys [subnet-id key-epoch charges]}]
  {:ok? true
   :subnet-id (sb/normalize-subnet-id subnet-id)
   :key-epoch (long key-epoch)
   :write-order [:keystore-enc-edn :state-fressian]
   :charges (long (or charges 0))})

(defn reconcile-archival-write-crash
  "Non-blocking crash recovery for keybox-first persistence (`BIP-050 §3.2`, `Prism seq 43 L3`):
   - Receipt without keybox -> free idempotent keybox re-fetch (`0` additional charges).
   - Keybox without receipt -> reconciles receipt from chain anchor (`0` additional charges)
     or emits `:archival-entitlement-receipt-missing` without blocking node startup."
  [{:keys [keystore-has-keybox? state-has-receipt?]} {:keys [chain-receipt-exists?]}]
  (cond
    (and (not keystore-has-keybox?) state-has-receipt?)
    {:ok? true
     :recovery-action :refetch-keybox-free
     :additional-charges 0
     :blocks-startup? false
     :effects []}

    (and keystore-has-keybox? (not state-has-receipt?))
    (if (true? chain-receipt-exists?)
      {:ok? true
       :recovery-action :reconciled-from-chain
       :additional-charges 0
       :blocks-startup? false
       :effects []}
      {:ok? false
       :error :archival-entitlement-receipt-missing
       :recovery-action :reconcile-failed
       :additional-charges 0
       :blocks-startup? false
       :effects [{:fx/type :fx/diagnose
                  :code :archival-entitlement-receipt-missing
                  :phase :startup-recovery
                  :last-error :archival-entitlement-receipt-missing
                  :dropped 1}]})

    :else
    {:ok? true
     :recovery-action :ok-complete
     :additional-charges 0
     :blocks-startup? false
     :effects []}))

(defn reconcile-archival-startup
  "Non-blocking startup reconciler scanning persisted `[:archival-entitlement-receipts]`
   against unlocked `keystore.enc.edn` `:archival-keyboxes` (`W2.5`, `Prism seq 43 L3`).
   - Never blocks startup (`:blocks-startup? false`) and incurs `0` additional charges.
   - Enqueues missing keyboxes into `:pending-archival-keybox-refetches`.
   - Reconciles missing receipts from `:chain-receipts` or emits counted
     `:archival-entitlement-receipt-missing` diagnostics."
  [state archival-keyboxes {:keys [chain-receipts]}]
  (let [st0 (if (map? state) state {})
        kboxes (if (map? archival-keyboxes) archival-keyboxes {})
        rcpts (if (map? (:archival-entitlement-receipts st0))
                (:archival-entitlement-receipts st0)
                {})
        pairs (distinct
               (concat
                (for [[sub eps] rcpts
                      :when (map? eps)
                      [ep _] eps]
                  [(sb/normalize-subnet-id sub) (long ep)])
                (for [[sub eps] kboxes
                      :when (map? eps)
                      [ep _] eps]
                  [(sb/normalize-subnet-id sub) (long ep)])))
        result (reduce
                (fn [{:keys [state effects] :as acc} [norm-sub ep]]
                  (if (or (nil? norm-sub) (not (pos? (long ep))))
                    acc
                    (let [has-kb? (map? (or (get-in kboxes [norm-sub ep])
                                            (some (fn [[s m]]
                                                    (when (= (sb/normalize-subnet-id s) norm-sub)
                                                      (get m ep)))
                                                  kboxes)))
                          rcpt-entry (or (get-in rcpts [norm-sub ep])
                                         (some (fn [[s m]]
                                                 (when (= (sb/normalize-subnet-id s) norm-sub)
                                                   (get m ep)))
                                               rcpts))
                          has-rcpt? (map? rcpt-entry)
                          chain-r (or (get-in chain-receipts [norm-sub ep])
                                      (get-in chain-receipts [norm-sub (str ep)])
                                      (get chain-receipts [norm-sub ep])
                                      (get chain-receipts [norm-sub (str ep)])
                                      (some (fn [[k v]]
                                              (when (and (vector? k)
                                                         (= 2 (count k))
                                                         (= (sb/normalize-subnet-id (first k)) norm-sub)
                                                         (= (long (second k)) ep))
                                                v))
                                            chain-receipts))
                          rec (reconcile-archival-write-crash
                               {:keystore-has-keybox? has-kb?
                                :state-has-receipt? has-rcpt?}
                               {:chain-receipt-exists? (or (true? (:settled? chain-r))
                                                           (map? chain-r))})
                          act (:recovery-action rec)
                          next-effs (into effects (or (:effects rec) []))
                          next-st (case act
                                    :refetch-keybox-free
                                    (let [existing (vec (or (:pending-archival-keybox-refetches state) []))
                                          dup? (some #(and (= norm-sub (:subnet-id %))
                                                           (= ep (long (:key-epoch % -1))))
                                                     existing)]
                                      (if dup?
                                        state
                                        (assoc state :pending-archival-keybox-refetches
                                               (conj existing (cond-> {:subnet-id norm-sub :key-epoch ep}
                                                                (:bundle-cid rcpt-entry)
                                                                (assoc :bundle-cid (:bundle-cid rcpt-entry)))))))

                                    :reconciled-from-chain
                                    (assoc-in state [:archival-entitlement-receipts norm-sub ep]
                                              {:bundle-cid (or (:bundle-cid chain-r)
                                                               (get-in kboxes [norm-sub ep :bundle-cid]))
                                               :settled-epoch (long (or (:settled-epoch chain-r)
                                                                        (:epoch state)
                                                                        0))})

                                    :reconcile-failed
                                    (update-in state [:diagnostics :archival-entitlement-receipt-missing] (fnil inc 0))

                                    state)]
                      {:state next-st :effects next-effs})))
                {:state st0 :effects []}
                pairs)]
    {:ok? true
     :blocks-startup? false
     :additional-charges 0
     :state (:state result)
     :effects (:effects result)}))

;; =============================================================================
;; 5. Wave 11C (`BIP-050-DATALOG-TELEMETRY-HYDRATION`): Pure Fact Normalization
;; =============================================================================

(def ^:const max-telemetry-stall-events
  "Maximum per-digest / per-node `:stall` events projected into `clj-datalog`."
  64)

(def ^:const max-telemetry-daily-rollups
  "Maximum per-digest / per-node `:daily-rollup` entries projected into `clj-datalog` (>= 35d SLA)."
  40)

(def ^:const max-utc-day-ms
  "Exact duration of a UTC day in milliseconds."
  86400000)

(def ^:private max-safe-telemetry-int
  "Exact IEEE-754 double-safe positive integer bound for JS/CLJS parity."
  9007199254740991)

(def ^:private extra-forbidden-ip-keys
  #{"client-ip" "client_ip" "clientip"
    "source-ip" "source_ip" "sourceip"
    "remote-addr" "remote_addr" "remoteaddr"
    "remote-ip" "remote_ip" "remoteip"
    "peer-ip" "peer_ip" "peerip"
    "ip-addr" "ip_addr" "ipaddr"
    "raw-ip" "raw_ip" "rawip"
    "ip"})

(def ^:private ipv4-literal-re
  #"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])")

(def ^:private ipv6-literal-re
  #"(?i)(?<![0-9a-f:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))(?![0-9a-f:])")

(defn- forbidden-ip-key?
  [k]
  (let [raw (cond
              (keyword? k) (name k)
              (string? k) k
              :else nil)]
    (when raw
      (contains? extra-forbidden-ip-keys (str/lower-case (str/trim raw))))))

(defn- redact-ip-str
  "Replaces embedded IPv4 and IPv6 literals inside `s` with `[redacted-ip]`.
   Returns `[clean-str redaction-count]`."
  [s]
  (let [s0 (str s)
        n4 (count (re-seq ipv4-literal-re s0))
        s1 (if (pos? n4) (str/replace s0 ipv4-literal-re "[redacted-ip]") s0)
        n6 (count (re-seq ipv6-literal-re s1))
        s2 (if (pos? n6) (str/replace s1 ipv6-literal-re "[redacted-ip]") s1)]
    [s2 (+ n4 n6)]))

(defn- scrub-telemetry-deep
  "Runs `obs/strip-raw-ip-fields` plus case-insensitive IP-key stripping and embedded IPv4/IPv6
   literal redaction across nested maps, vectors, and strings. Returns `[clean-val redacted-count]`."
  [x]
  (let [counter (fn walk [v cnt]
                  (cond
                    (map? v)
                    (reduce-kv
                     (fn [[acc c] k val]
                       (if (forbidden-ip-key? k)
                         [acc (inc c)]
                         (let [[clean-v c'] (walk val c)]
                           [(assoc acc k clean-v) c'])))
                     [{} cnt]
                     v)

                    (vector? v)
                    (reduce
                     (fn [[acc c] item]
                       (let [[clean-i c'] (walk item c)]
                         [(conj acc clean-i) c']))
                     [[] cnt]
                     v)

                    (sequential? v)
                    (reduce
                     (fn [[acc c] item]
                       (let [[clean-i c'] (walk item c)]
                         [(conj acc clean-i) c']))
                     [[] cnt]
                     v)

                    (set? v)
                    (reduce
                     (fn [[acc c] item]
                       (let [[clean-i c'] (walk item c)]
                         [(conj acc clean-i) c']))
                     [#{} cnt]
                     v)

                    (string? v)
                    (let [[clean-s n] (redact-ip-str v)]
                      [clean-s (+ cnt n)])

                    :else [v cnt]))]
    (counter (obs/strip-raw-ip-fields x) 0)))

(defn- map-get-alias
  "Reads the first present key in `keys-seq` without CLJS `{:keys [foo-bar foo_bar]}` shadowing."
  [m keys-seq]
  (when (map? m)
    (reduce (fn [_ k]
              (if (contains? m k)
                (reduced (get m k))
                nil))
            nil
            keys-seq)))

(defn- safe-nonneg-long
  [x default]
  (cond
    (integer? x) (long (max 0 (min max-safe-telemetry-int (long x))))
    (number? x)
    (let [d (double x)]
      (if #?(:clj (Double/isFinite d) :cljs (js/isFinite d))
        (long (max 0 (min max-safe-telemetry-int (long d))))
        default))
    :else default))

(defn- safe-opt-long
  [x]
  (when (some? x)
    (cond
      (integer? x) (safe-nonneg-long x nil)
      (number? x)
      (let [d (double x)]
        (when #?(:clj (Double/isFinite d) :cljs (js/isFinite d))
          (long (max 0 (min max-safe-telemetry-int (long d))))))
      :else nil)))

(defn- safe-opt-double
  [x]
  (when (number? x)
    (let [d (double x)]
      (when (and #?(:clj (Double/isFinite d) :cljs (js/isFinite d))
                 (>= d 0.0))
        d))))

(defn- safe-clean-str
  [x max-len]
  (when (and (some? x) (not (str/blank? (str x))))
    (let [s (str/trim (str x))
          [redacted _] (redact-ip-str s)]
      (if (> (count redacted) max-len)
        (subs redacted 0 max-len)
        redacted))))

(defn- safe-day-utc
  [x]
  (when (string? x)
    (let [s (str/trim x)]
      (when (re-matches #"\d{4}-\d{2}-\d{2}" s)
        (let [mo (long #?(:clj (Long/parseLong (subs s 5 7))
                          :cljs (js/parseInt (subs s 5 7) 10)))
              dy (long #?(:clj (Long/parseLong (subs s 8 10))
                          :cljs (js/parseInt (subs s 8 10) 10)))]
          (when (and (<= 1 mo 12) (<= 1 dy 31))
            s))))))

(defn- safe-cause-kw
  [x]
  (cond
    (keyword? x)
    (if-let [s (safe-clean-str (name x) 64)]
      (keyword s)
      :unknown)
    (and (string? x) (not (str/blank? x)))
    (let [clean (-> (str/trim x)
                    (str/replace #"^:+" "")
                    (str/lower-case)
                    (str/replace #"[^a-z0-9_-]" "-"))]
      (if (str/blank? clean)
        :unknown
        (keyword (if (> (count clean) 64) (subs clean 0 64) clean))))
    :else :unknown))

(defn- normalize-daily-rollup-fact
  [norm-node-id norm-sub entry]
  (when (map? entry)
    (when-let [day-utc (safe-day-utc (map-get-alias entry [:day-utc :day_utc "day_utc" "day-utc"]))]
      (let [first-ms (safe-nonneg-long (map-get-alias entry [:first-sample-ms :first_sample_ms "first_sample_ms" "first-sample-ms" :started-ms "started_ms"]) 0)
            last-ms (safe-nonneg-long (map-get-alias entry [:last-sample-ms :last_sample_ms "last_sample_ms" "last-sample-ms" :ended-ms "ended_ms"]) first-ms)
            end-ms (max first-ms last-ms)
            raw-obs (safe-nonneg-long (map-get-alias entry [:observed-ms :observed_ms "observed_ms" "observed-ms"]) 0)
            obs-ms (min max-utc-day-ms raw-obs)
            stall-ms (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:stall-ms :stall_ms "stall_ms" "stall-ms"]) 0))
            deploy-ms (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:deploy-ms :deploy_ms "deploy_ms" "deploy-ms"]) 0))
            crash-ms (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:crash-ms :crash_ms "crash_ms" "crash-ms"]) 0))
            stall-cnt (safe-nonneg-long (map-get-alias entry [:stall-count :stall_count "stall_count" "stall-count"]) 0)
            max-stall (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:max-stall-ms :max_stall_ms "max_stall_ms" "max-stall-ms"]) 0))]
        (cond-> {:telemetry/key ["daily-rollup" norm-node-id day-utc]
                 :telemetry/node-id norm-node-id
                 :telemetry/kind :daily-rollup
                 :telemetry/day-utc day-utc
                 :telemetry/window :day
                 :telemetry/observed-ms obs-ms
                 :telemetry/stall-ms stall-ms
                 :telemetry/deploy-ms deploy-ms
                 :telemetry/crash-ms crash-ms
                 :telemetry/stall-count stall-cnt
                 :telemetry/max-stall-ms max-stall
                 :telemetry/first-sample-ms first-ms
                 :telemetry/last-sample-ms end-ms
                 :telemetry/started-ms first-ms
                 :telemetry/ended-ms end-ms}
          norm-sub (assoc :telemetry/subnet norm-sub))))))

(defn- normalize-stall-fact
  [norm-node-id norm-sub head-ep fin-ep wit-ep entry]
  (when (map? entry)
    (let [cause (safe-cause-kw (map-get-alias entry [:cause :reason :type "cause" "reason" "type"]))
          started-ms (safe-nonneg-long (map-get-alias entry [:started-ms :started_ms "started_ms" "started-ms" :start-ms "start_ms" :ts-ms "ts_ms"]) 0)
          raw-ended (safe-opt-long (map-get-alias entry [:ended-ms :ended_ms "ended_ms" "ended-ms" :end-ms "end_ms"]))
          raw-dur (safe-opt-long (map-get-alias entry [:duration-ms :duration_ms "duration_ms" "duration-ms"]))
          ended-ms (cond
                     (some? raw-ended) (max started-ms raw-ended)
                     (some? raw-dur) (+ started-ms raw-dur)
                     :else started-ms)
          dur-ms (if (some? raw-dur) raw-dur (max 0 (- ended-ms started-ms)))
          day-utc (safe-day-utc (map-get-alias entry [:day-utc :day_utc "day_utc" "day-utc"]))]
      (cond-> {:telemetry/key ["stall" norm-node-id started-ms ended-ms (name cause)]
               :telemetry/node-id norm-node-id
               :telemetry/kind :stall
               :telemetry/cause cause
               :telemetry/started-ms started-ms
               :telemetry/ended-ms ended-ms
               :telemetry/duration-ms dur-ms}
        norm-sub (assoc :telemetry/subnet norm-sub)
        (some? wit-ep) (assoc :telemetry/epoch wit-ep)
        (some? fin-ep) (assoc :telemetry/finalized-epoch fin-ep)
        (some? head-ep) (assoc :telemetry/head-epoch head-ep)
        day-utc (assoc :telemetry/day-utc day-utc)))))

(defn digest->telemetry-facts
  "Purely normalizes a decoded P-OBS-4 telemetry digest into bounded, IP-redacted
   `:telemetry/*` fact maps ready for `bitecho.index.datalog`.
   - Applies `obs/strip-raw-ip-fields` + case-insensitive IP key removal + embedded IPv4/IPv6 redaction.
   - Enforces `<= max-telemetry-pre-seal-bytes` (16 KiB) pre-seal canonical byte cap.
   - Bounds per-digest `:downtime-events` to `64` and `:daily-rollups` to `40` (most recent).
   - Implements the locked `Nexus 2325` `:daily-rollups` contract verbatim:
     `{:day-utc \"YYYY-MM-DD\" :observed-ms N :stall-ms N :deploy-ms N :crash-ms N
       :stall-count N :max-stall-ms N :first-sample-ms T0 :last-sample-ms T1}`."
  ([digest] (digest->telemetry-facts digest {}))
  ([digest {:keys [snapshot-cid subnet-id epoch-finalized witness-epoch]}]
   (if-not (map? digest)
     (arch-fail :invalid-telemetry-digest)
     (let [[clean-digest redacted-cnt] (scrub-telemetry-deep digest)
           encoded-res (try
                         {:ok? true :bytes (fressian/encode-canonical clean-digest)}
                         (catch #?(:clj Throwable :cljs :default) _
                           {:ok? false}))]
       (if-not (:ok? encoded-res)
         (arch-fail :invalid-telemetry-digest)
         (let [pt-len (fressian/count-bytes (:bytes encoded-res))]
           (if (> pt-len max-telemetry-pre-seal-bytes)
             (arch-fail :telemetry-digest-too-large
                        {:byte-size pt-len :max-bytes max-telemetry-pre-seal-bytes})
             (let [norm-node (or (safe-clean-str
                                  (map-get-alias clean-digest [:node-id :node_id "node_id" "node-id"])
                                  128)
                                 "unknown")
                   norm-sub (when-let [s (or subnet-id
                                             (map-get-alias clean-digest [:subnet :subnet-id :subnet_id "subnet" "subnet_id"]))]
                              (sb/normalize-subnet-id s))
                   norm-snap (when (and (string? snapshot-cid) (not (str/blank? snapshot-cid)))
                               (let [c (str/lower-case (str/trim snapshot-cid))]
                                 (when (schema/valid-cid64? c) c)))
                   head-ep (safe-nonneg-long (map-get-alias clean-digest [:head-epoch :head_epoch "head_epoch" "head-epoch"]) 0)
                   fin-ep (safe-nonneg-long (or epoch-finalized
                                                (map-get-alias clean-digest [:finalized-epoch :finalized_epoch "finalized_epoch" "finalized-epoch"]))
                                            0)
                   wit-ep (safe-nonneg-long (or witness-epoch
                                                (map-get-alias clean-digest [:witness-epoch :witness_epoch "witness_epoch" "witness-epoch"])
                                                head-ep)
                                            0)
                   runtime-sum (or (map-get-alias clean-digest [:runtime-summary :runtime_summary "runtime_summary" "runtime-summary"]) {})
                   lag-p99 (safe-opt-double
                            (or (map-get-alias clean-digest [:lag-p99-ms :lag_p99_ms "lag_p99_ms" "lag-p99-ms"])
                                (map-get-alias runtime-sum [:lag-p99-ms :lag_p99_ms :event-loop-lag-p99-ms :event_loop_lag_p99_ms
                                                            "lag_p99_ms" "event_loop_lag_p99_ms"])))
                   rss-bytes (safe-opt-long
                              (or (map-get-alias clean-digest [:rss-bytes :rss_bytes "rss_bytes" "rss-bytes"])
                                  (map-get-alias runtime-sum [:rss-bytes :rss_bytes :memory-rss-bytes :memory_rss_bytes
                                                              "rss_bytes" "memory_rss_bytes"])))
                   uptime-ms (safe-opt-long (map-get-alias clean-digest [:uptime-ms :uptime_ms "uptime_ms" "uptime-ms"]))
                   ver (safe-clean-str (map-get-alias clean-digest [:version "version"]) 64)
                   bsha (safe-clean-str (map-get-alias clean-digest [:bundle-sha256 :bundle_sha256 "bundle_sha256" "bundle-sha256"]) 64)
                   raw-stalls (or (map-get-alias clean-digest [:downtime-events :downtime_events "downtime_events" "downtime-events"]) [])
                   stall-seq (if (sequential? raw-stalls) raw-stalls [])
                   all-stalls (->> stall-seq
                                   (keep #(normalize-stall-fact norm-node norm-sub head-ep fin-ep wit-ep %))
                                   (reduce (fn [m f] (assoc m (:telemetry/key f) f)) {})
                                   vals
                                   (sort-by (fn [f] [(:telemetry/started-ms f)
                                                     (:telemetry/ended-ms f)
                                                     (name (:telemetry/cause f))]))
                                   vec)
                   dropped-stalls (max 0 (- (count all-stalls) max-telemetry-stall-events))
                   stall-facts (if (> (count all-stalls) max-telemetry-stall-events)
                                 (vec (take-last max-telemetry-stall-events all-stalls))
                                 all-stalls)
                   raw-rollups (or (map-get-alias clean-digest [:daily-rollups :daily_rollups "daily_rollups" "daily-rollups"]) [])
                   rollup-seq (if (sequential? raw-rollups) raw-rollups [])
                   all-rollups (->> rollup-seq
                                    (keep #(normalize-daily-rollup-fact norm-node norm-sub %))
                                    (reduce (fn [m f]
                                              (let [k (:telemetry/key f)
                                                    prev (get m k)]
                                                (if (or (nil? prev)
                                                        (>= (long (:telemetry/last-sample-ms f))
                                                            (long (:telemetry/last-sample-ms prev)))
                                                        (>= (long (:telemetry/observed-ms f))
                                                            (long (:telemetry/observed-ms prev))))
                                                  (assoc m k f)
                                                  m)))
                                            {})
                                    vals
                                    (sort-by :telemetry/day-utc)
                                    vec)
                   dropped-rollups (max 0 (- (count all-rollups) max-telemetry-daily-rollups))
                   rollup-facts (if (> (count all-rollups) max-telemetry-daily-rollups)
                                  (vec (take-last max-telemetry-daily-rollups all-rollups))
                                  all-rollups)
                   obs-total (if (seq rollup-facts)
                               (reduce + 0 (map :telemetry/observed-ms rollup-facts))
                               (safe-opt-long (map-get-alias clean-digest [:observed-ms :observed_ms "observed_ms" "observed-ms"])))
                   stall-total (if (seq rollup-facts)
                                 (reduce + 0 (map :telemetry/stall-ms rollup-facts))
                                 (when (seq stall-facts)
                                   (reduce + 0 (map :telemetry/duration-ms stall-facts))))
                   stall-cnt-total (if (seq rollup-facts)
                                     (reduce + 0 (map :telemetry/stall-count rollup-facts))
                                     (when (seq stall-facts) (count stall-facts)))
                   digest-key ["digest" norm-node (or norm-sub "") (or norm-snap "latest")]
                   digest-fact (cond-> {:telemetry/key digest-key
                                        :telemetry/node-id norm-node
                                        :telemetry/kind :digest
                                        :telemetry/epoch wit-ep
                                        :telemetry/finalized-epoch fin-ep
                                        :telemetry/head-epoch head-ep}
                                 norm-sub (assoc :telemetry/subnet norm-sub)
                                 norm-snap (assoc :telemetry/snapshot-cid norm-snap)
                                 (some? uptime-ms) (assoc :telemetry/uptime-ms uptime-ms)
                                 (some? lag-p99) (assoc :telemetry/lag-p99-ms lag-p99)
                                 (some? rss-bytes) (assoc :telemetry/rss-bytes rss-bytes)
                                 (some? obs-total) (assoc :telemetry/observed-ms (safe-nonneg-long obs-total 0))
                                 (some? stall-total) (assoc :telemetry/stall-ms (safe-nonneg-long stall-total 0))
                                 (some? stall-cnt-total) (assoc :telemetry/stall-count (safe-nonneg-long stall-cnt-total 0))
                                 ver (assoc :telemetry/version ver)
                                 bsha (assoc :telemetry/bundle-sha256 bsha))]
               {:ok? true
                :node-id norm-node
                :redacted-ip-count redacted-cnt
                :digest-fact digest-fact
                :stall-facts stall-facts
                :daily-rollup-facts rollup-facts
                :facts (into [digest-fact] (concat stall-facts rollup-facts))
                :truncated-stalls dropped-stalls
                :truncated-rollups dropped-rollups
                :byte-size pt-len}))))))))
