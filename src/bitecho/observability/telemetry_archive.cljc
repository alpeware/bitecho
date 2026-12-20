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
