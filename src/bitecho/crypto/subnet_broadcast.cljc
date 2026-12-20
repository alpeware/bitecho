(ns bitecho.crypto.subnet-broadcast
  "Pure Sans-IO BIP B Phase 0 + Phase 1a — Encrypted Subnet Broadcasts, Bucket Padding,
   Encrypt-Then-Sign PQC Envelopes (`Vector L1`), Confidentiality Policy Anti-Downgrade,
   Steward-Quorum Keybox Manifests (`Axiom M1`), Static Hybrid `:kem-keys` Validation (`U11`),
   and Keyring Grace-Epoch Purge + Bounded Fetch Guard (BIP B r2 `e447b86c...`, Rules 1, 2, 5).

   Strictly additive pure `.cljc` portable across JVM and ClojureScript (Node/Browser).
   Zero enforcement flip, zero side effects."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)

;; =============================================================================
;; 1. Constants, Identity Normalization & Policy Validation (BIP B §2–§3, T-ENC-3)
;; =============================================================================

(def mti-cipher-suite
  "Mandatory-to-Implement hybrid PQC broadcast cipher suite."
  "suite-v2-x25519-mlkem768-chacha20poly1305")

(def secondary-cipher-suite
  "Supported secondary hybrid PQC broadcast cipher suite."
  "suite-v2-x25519-mlkem768-aes256gcm")

(def supported-hybrid-suites
  "Set of supported BIP-047 hybrid PQC suites for encrypted subnet broadcasts."
  #{mti-cipher-suite secondary-cipher-suite})

(def pqc-envelope-sig-algs
  "Post-quantum outer signature algorithms permitted under `--require-pqc` (`Vector L1`)."
  #{:mldsa65 :hybrid-ed25519-mldsa65 :multisig-mldsa65})

(def supported-envelope-sig-algs
  "Supported outer signature algorithms for `:p2p-encrypted-broadcast` and keybox manifests."
  (conj pqc-envelope-sig-algs :ed25519))

(def hybrid-kem-keys-alg
  "Canonical BIP B §3 static member `:kem-keys` algorithm tag."
  "hybrid-x25519-mlkem768-v1")

(def max-padded-plaintext-bytes
  "Hard 192 KiB ceiling on framed+padded inner plaintext so full outer envelope stays <= 256 KiB SCTP MTU."
  196608)

(def max-ciphertext-hex-chars
  "Hard ceiling on `:ciphertext-hex` length (2 * (192 KiB + 16 B AEAD tag)) checked BEFORE hex decode (Axiom M2)."
  (* 2 (+ max-padded-plaintext-bytes 16)))

(def ^:private small-bucket-threshold 4096)
(def ^:private small-bucket-step 256)
(def ^:private large-bucket-step 1024)

(def ^:private ed25519-spki-prefix-hex "302a300506032b6570032100")
(def ^:private x25519-spki-prefix-bytes (fressian/hex->bytes "302a300506032b656e032100"))
(def ^:private mlkem768-spki-prefix-bytes (fressian/hex->bytes "308204b2300b0609608648016503040402038204a100"))

(def ^:private allowed-keybox-bundle-keys
  "Exact top-level key allowlist for `:subnet/epoch-key-bundle` manifests (`M1`)."
  #{:bitecho/type :subnet-id :key-epoch :min-key-epoch :reason :revoked-before-epoch
    :issued-epoch :stewards-mode :member-keyboxes :prev-bundle-cid :steward-signatures})

(defn- safe-get
  "Map lookup resilient to non-maps and mismatched-comparator `sorted-map`s."
  [m k]
  (when (map? m)
    (try
      (get m k)
      (catch #?(:clj Exception :cljs :default) _ nil))))

(defn- safe-int64?
  "True only when `x` is an integer fitting in signed 64-bit integer without BigInt overflow."
  [x]
  #?(:clj (and (integer? x)
               (>= x Long/MIN_VALUE)
               (<= x Long/MAX_VALUE))
     :cljs (and (integer? x)
                (>= x js/Number.MIN_SAFE_INTEGER)
                (<= x js/Number.MAX_SAFE_INTEGER))))

(defn- safe-long
  [x default]
  (if (safe-int64? x) (long x) default))

(defn- safe-kw
  [x]
  (cond
    (keyword? x) x
    (string? x) (let [s (str/trim x)]
                  (when-not (str/blank? s)
                    (keyword (str/lower-case (str/replace s #"^:+" "")))))
    (symbol? x) (keyword (name x))
    :else nil))

(defn normalize-subnet-id
  "Normalizes a subnet ID string by trimming and lowercasing."
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- normalize-hex-id [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- valid-even-hex? [s]
  (and (string? s)
       (let [t (str/trim s)]
         (and (pos? (count t))
              (even? (count t))
              (boolean (re-matches #"[0-9a-fA-F]+" t))))))

(defn normalize-sig-alg
  "Normalizes an outer `:sig-alg` keyword/string into a canonical lowercase keyword."
  [sig-alg]
  (cond
    (keyword? sig-alg) (keyword (str/lower-case (name sig-alg)))
    (string? sig-alg) (let [s (-> sig-alg str/trim (str/replace #"^:+" "") str/lower-case)]
                        (when-not (str/blank? s) (keyword s)))
    :else nil))

(defn normalize-steward-id
  "Canonicalizes a steward signer ID to either checksum-verified lowercase `echp1...`
   Principal ID or canonical 88-char SPKI DER Ed25519 hex (blocking 64-vs-88 duplicates)."
  [pk]
  (let [raw-s (cond
                (string? pk) (str/lower-case (str/trim pk))
                (bytes? pk) (str/lower-case (basalt/bytes->hex pk))
                :else nil)]
    (when (string? raw-s)
      (cond
        (str/starts-with? raw-s "echp1")
        (when (:ok? (bech32m/bech32m->principal raw-s)) raw-s)

        (and (= 88 (count raw-s))
             (str/starts-with? raw-s ed25519-spki-prefix-hex)
             (re-matches #"[0-9a-f]{88}" raw-s))
        raw-s

        (and (= 64 (count raw-s))
             (re-matches #"[0-9a-f]{64}" raw-s))
        (str ed25519-spki-prefix-hex raw-s)

        :else nil))))

(defn- fail-diag
  ([err] (fail-diag err {}))
  ([err detail]
   {:ok? false
    :error err
    :diagnose (merge {:effect :diagnose :reason err} detail)}))

(defn- prefix-bytes=? [bs prefix-bs]
  (let [pn (fressian/count-bytes prefix-bs)]
    (and (>= (fressian/count-bytes bs) pn)
         (loop [i 0]
           (if (>= i pn)
             true
             (let [a #?(:clj (bit-and 0xff (aget ^bytes bs (int i))) :cljs (aget bs i))
                   b #?(:clj (bit-and 0xff (aget ^bytes prefix-bs (int i))) :cljs (aget prefix-bs i))]
               (if (= a b)
                 (recur (inc i))
                 false)))))))

(defn- extract-bytes [bs start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int start) (int end))
     :cljs (.slice bs start end)))

(defn strip-x25519-pub-spki
  "Extracts raw 32-byte X25519 public key from 32 B raw, 44 B SPKI DER, or hex."
  [pk]
  (let [bs (cond
             (bytes? pk) pk
             (valid-even-hex? pk) (try (basalt/hex->bytes (str/lower-case (str/trim pk)))
                                       (catch #?(:clj Exception :cljs :default) _ nil))
             :else nil)]
    (if-not (bytes? bs)
      (fail-diag :invalid-kem-keys {:field :x25519-pub})
      (let [n (fressian/count-bytes bs)]
        (cond
          (= 32 n)
          {:ok? true :bytes bs :hex (str/lower-case (basalt/bytes->hex bs))}

          (and (= 44 n) (prefix-bytes=? bs x25519-spki-prefix-bytes))
          (let [raw (extract-bytes bs 12 44)]
            {:ok? true :bytes raw :hex (str/lower-case (basalt/bytes->hex raw))})

          :else
          (fail-diag :invalid-kem-keys {:field :x25519-pub :length n}))))))

(defn strip-mlkem768-ek-spki
  "Extracts raw 1,184-byte ML-KEM-768 encapsulation key from 1,184 B raw, 1,206 B SPKI DER, or hex."
  [ek]
  (let [bs (cond
             (bytes? ek) ek
             (valid-even-hex? ek) (try (basalt/hex->bytes (str/lower-case (str/trim ek)))
                                       (catch #?(:clj Exception :cljs :default) _ nil))
             :else nil)]
    (if-not (bytes? bs)
      (fail-diag :pqc-kem-invalid-key {:field :mlkem768-ek})
      (let [n (fressian/count-bytes bs)]
        (cond
          (= pqc/mlkem768-ek-bytes n)
          {:ok? true :bytes bs :hex (str/lower-case (basalt/bytes->hex bs))}

          (and (= pqc/mlkem768-spki-ek-bytes n) (prefix-bytes=? bs mlkem768-spki-prefix-bytes))
          (let [raw (extract-bytes bs 22 pqc/mlkem768-spki-ek-bytes)]
            {:ok? true :bytes raw :hex (str/lower-case (basalt/bytes->hex raw))})

          :else
          (fail-diag :pqc-kem-invalid-key {:field :mlkem768-ek :length n}))))))

(defn validate-kem-keys
  "Pure BIP B §3 validator for member static hybrid `:kem-keys` records (`U11`).
   Verifies `:kem/seq >= 1`, `:kem/alg = \"hybrid-x25519-mlkem768-v1\"`, X25519 public key (32B/44B SPKI),
   and FIPS 203 ML-KEM-768 encapsulation key (1184B/1206B SPKI)."
  [kem-keys]
  (try
    (if-not (map? kem-keys)
      (fail-diag :invalid-kem-keys)
      (let [kseq (safe-get kem-keys :kem/seq)
            kalg (safe-get kem-keys :kem/alg)]
        (cond
          (not (and (safe-int64? kseq) (pos? (long kseq))))
          (fail-diag :invalid-kem-keys {:field :kem/seq :kem/seq kseq})

          (not= hybrid-kem-keys-alg kalg)
          (fail-diag :pqc-suite-required {:field :kem/alg :kem/alg kalg})

          :else
          (let [xres (strip-x25519-pub-spki (safe-get kem-keys :x25519-pub))
                kres (strip-mlkem768-ek-spki (safe-get kem-keys :mlkem768-ek))]
            (cond
              (not (:ok? xres)) xres
              (not (:ok? kres)) kres
              :else
              {:ok? true
               :kem-keys {:kem/seq (long kseq)
                          :kem/alg hybrid-kem-keys-alg
                          :x25519-pub (:hex xres)
                          :x25519-pub-bytes (:bytes xres)
                          :mlkem768-ek (:hex kres)
                          :mlkem768-ek-bytes (:bytes kres)}})))))
    (catch #?(:clj Exception :cljs :default) _
      (fail-diag :invalid-kem-keys))))

(defn validate-kem-keys-transition
  "Validates a member static `:kem-keys` update against optional `prev-kem-seq`, enforcing monotonic `:kem/seq`."
  [prev-kem-seq next-kem-keys]
  (let [v (validate-kem-keys next-kem-keys)]
    (if-not (:ok? v)
      v
      (let [new-seq (get-in v [:kem-keys :kem/seq])]
        (if (and (safe-int64? prev-kem-seq) (<= new-seq (long prev-kem-seq)))
          (fail-diag :stale-kem-seq {:prev-seq (long prev-kem-seq) :new-seq new-seq})
          v)))))

(defn normalize-kem-keys-input
  "Normalizes keywordized EDN or snake_case JSON `:kem-keys` maps and validates them
   fail-closed via `validate-kem-keys`. Strips byte-array fields, returning canonical serializable map."
  [raw-kem]
  (if-not (map? raw-kem)
    (fail-diag :invalid-kem-keys)
    (let [kseq (or (safe-get raw-kem :kem/seq)
                   (safe-get raw-kem :kem-seq)
                   (safe-get raw-kem :kem_seq)
                   (safe-get raw-kem "kem_seq")
                   (safe-get raw-kem "kem/seq")
                   (safe-get raw-kem "kem-seq"))
          kalg (or (safe-get raw-kem :kem/alg)
                   (safe-get raw-kem :kem-alg)
                   (safe-get raw-kem :kem_alg)
                   (safe-get raw-kem "kem_alg")
                   (safe-get raw-kem "kem/alg")
                   (safe-get raw-kem "kem-alg"))
          xpub (or (safe-get raw-kem :x25519-pub)
                   (safe-get raw-kem :x25519_pub)
                   (safe-get raw-kem :kem/x25519-pub)
                   (safe-get raw-kem "x25519_pub")
                   (safe-get raw-kem "x25519-pub"))
          mek (or (safe-get raw-kem :mlkem768-ek)
                  (safe-get raw-kem :mlkem768_ek)
                  (safe-get raw-kem :kem/mlkem768-ek)
                  (safe-get raw-kem "mlkem768_ek")
                  (safe-get raw-kem "mlkem768-ek"))
          vr (validate-kem-keys {:kem/seq kseq
                                 :kem/alg kalg
                                 :x25519-pub xpub
                                 :mlkem768-ek mek})]
      (if (:ok? vr)
        {:ok? true
         :kem-keys (dissoc (:kem-keys vr) :x25519-pub-bytes :mlkem768-ek-bytes)
         :x25519-pub-bytes (get-in vr [:kem-keys :x25519-pub-bytes])
         :mlkem768-ek-bytes (get-in vr [:kem-keys :mlkem768-ek-bytes])}
        (fail-diag :invalid-kem-keys {:cause (:error vr)})))))

(defn kem-keys->wire-map
  "Converts a canonical `:kem-keys` map into snake_case wire JSON map (`kem_seq`, `kem_alg`, `x25519_pub`, `mlkem768_ek`)."
  [kem-keys]
  (let [norm (normalize-kem-keys-input kem-keys)]
    (when (:ok? norm)
      (let [k (:kem-keys norm)]
        {"kem_seq" (:kem/seq k)
         "kem_alg" (:kem/alg k)
         "x25519_pub" (:x25519-pub k)
         "mlkem768_ek" (:mlkem768-ek k)}))))

(defn canonical-kem-keys-str
  "Returns deterministic pipe-free canonical string representation of `:kem-keys` for directory signatures."
  [kem-keys]
  (let [norm (normalize-kem-keys-input kem-keys)]
    (when (:ok? norm)
      (let [k (:kem-keys norm)]
        (str "kem-v1:" (:kem/seq k) ":" (:kem/alg k) ":" (:x25519-pub k) ":" (:mlkem768-ek k))))))

(defn validate-confidentiality-policy
  "Pure BIP B §2.1 policy validator (`T-ENC-3`).
   - Private/Circle subnets (`config/private-by-default-subnet?` or `:permissioned? true`) cannot declare
     `:public-cleartext` without explicit `:confidentiality/governance-override? true`.
   - `:encrypted-members` requires a supported BIP-047 hybrid PQC suite (`supported-hybrid-suites`)
     and positive `:confidentiality/min-key-epoch` -> `:pqc-suite-required`."
  ([subnet-id policy]
   (validate-confidentiality-policy subnet-id policy nil))
  ([subnet-id policy opts]
   (try
     (if (and (some? policy) (not (map? policy)))
       (fail-diag :invalid-confidentiality-policy {:subnet-id (normalize-subnet-id subnet-id)})
       (let [norm-sub (normalize-subnet-id subnet-id)
             permissioned? (boolean (safe-get opts :permissioned?))
             private-sub? (boolean (or permissioned? (and norm-sub (config/private-by-default-subnet? norm-sub))))
             raw-mode (safe-get policy :confidentiality/mode)
             mode (if (contains? (or policy {}) :confidentiality/mode)
                    raw-mode
                    (if private-sub? :encrypted-members :public-cleartext))
             cipher (safe-get policy :confidentiality/cipher)
             raw-min (safe-get policy :confidentiality/min-key-epoch)
             valid-min? (or (nil? raw-min) (safe-int64? raw-min))
             min-ep (if (safe-int64? raw-min) (long raw-min) 1)]
         (cond
           (nil? norm-sub)
           (fail-diag :invalid-subnet-id {:subnet-id subnet-id})

           (not valid-min?)
           (fail-diag :invalid-min-key-epoch {:subnet-id norm-sub :min-key-epoch raw-min})

           (and (= :public-cleartext mode)
                private-sub?
                (not (safe-get policy :confidentiality/governance-override?)))
           (fail-diag :private-subnet-requires-encryption {:subnet-id norm-sub})

           (= :public-cleartext mode)
           {:ok? true :mode :public-cleartext :subnet-id norm-sub}

           (= :encrypted-members mode)
           (cond
             (not (contains? supported-hybrid-suites cipher))
             (fail-diag :pqc-suite-required {:subnet-id norm-sub :cipher cipher})

             (<= min-ep 0)
             (fail-diag :invalid-min-key-epoch {:subnet-id norm-sub :min-key-epoch min-ep})

             :else
             {:ok? true :mode :encrypted-members :cipher cipher :min-key-epoch min-ep :subnet-id norm-sub})

           :else
           (fail-diag :invalid-confidentiality-mode {:subnet-id norm-sub :mode mode}))))
     (catch #?(:clj Exception :cljs :default) _
       (fail-diag :invalid-confidentiality-policy)))))

(defn check-broadcast-confidentiality
  "Pure BIP B §2.1 / §6.3 ingress gate (`T-ENC-3`, `T-ENC-4`):
   - Rejects cleartext `:p2p-broadcast` when `:confidentiality/mode :encrypted-members` and
     `:confidentiality/reject-cleartext? true` -> `:cleartext-rejected-on-encrypted-subnet`.
   - Rejects `:p2p-encrypted-broadcast` with `key-epoch < min-key-epoch` -> `:encrypted-broadcast-epoch-revoked`."
  [policy envelope]
  (try
    (cond
      (and (some? policy) (not (map? policy)))
      (fail-diag :invalid-confidentiality-policy)

      (not (map? envelope))
      (fail-diag :malformed-encrypted-broadcast)

      :else
      (let [mode (safe-get policy :confidentiality/mode)
            reject-clear? (boolean (safe-get policy :confidentiality/reject-cleartext?))
            raw-min (safe-get policy :confidentiality/min-key-epoch)
            min-ep (safe-long raw-min 1)
            raw-btype (or (safe-get envelope :bitecho/type) (safe-get envelope :type))
            btype (safe-kw raw-btype)
            raw-ep (safe-get envelope :key-epoch)]
        (cond
          (and (some? raw-min) (not (safe-int64? raw-min)))
          (fail-diag :invalid-min-key-epoch {:min-key-epoch raw-min})

          (and (some? raw-btype) (nil? btype))
          (fail-diag :malformed-encrypted-broadcast)

          (and (= :encrypted-members mode)
               reject-clear?
               (= :p2p-broadcast btype))
          (fail-diag :cleartext-rejected-on-encrypted-subnet
                     {:subnet-id (normalize-subnet-id (safe-get envelope :subnet-id))})

          (and (= :encrypted-members mode)
               (= :p2p-encrypted-broadcast btype)
               (not (safe-int64? raw-ep)))
          (fail-diag :malformed-encrypted-broadcast)

          (and (= :encrypted-members mode)
               (= :p2p-encrypted-broadcast btype)
               (< (long raw-ep) min-ep))
          (fail-diag :encrypted-broadcast-epoch-revoked
                     {:subnet-id (normalize-subnet-id (safe-get envelope :subnet-id))
                      :key-epoch (long raw-ep)
                      :min-key-epoch min-ep})

          :else
          {:ok? true})))
    (catch #?(:clj Exception :cljs :default) _
      (fail-diag :malformed-encrypted-broadcast))))

;; =============================================================================
;; 2. Byte Utilities & Bucket Padding (BIP B §4.2, T-ENC-5, T-ENC-6)
;; =============================================================================

(defn- alloc-bytes [n]
  #?(:clj (byte-array n)
     :cljs (js/Uint8Array. n)))

(defn- byte-at [bs idx]
  #?(:clj (bit-and 0xff (aget ^bytes bs (int idx)))
     :cljs (aget bs idx)))

(defn- set-byte! [bs idx v]
  #?(:clj (aset ^bytes bs (int idx) (unchecked-byte v))
     :cljs (aset bs idx (bit-and 0xff v))))

(defn- slice-bytes [bs start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int start) (int end))
     :cljs (.slice bs start end)))

(defn- bytes-equal? [a b]
  (and (bytes? a)
       (bytes? b)
       (= (fressian/count-bytes a) (fressian/count-bytes b))
       (let [n (fressian/count-bytes a)]
         (loop [i 0]
           (if (>= i n)
             true
             (if (= (byte-at a i) (byte-at b i))
               (recur (inc i))
               false))))))

(defn compute-bucket-size
  "Computes BIP B §4.2 bucket-padded byte size for framed length `(+ 4 raw-len)`:
   - 256 B increments for framed len <= 4096 B (min 256 B)
   - 1024 B increments above 4096 B"
  [framed-len]
  (let [n (max 0 (safe-long framed-len 0))]
    (if (<= n small-bucket-threshold)
      (max small-bucket-step (* small-bucket-step (quot (+ n (dec small-bucket-step)) small-bucket-step)))
      (* large-bucket-step (quot (+ n (dec large-bucket-step)) large-bucket-step)))))

(defn pad-plaintext-bytes
  "Frames `raw-bytes` as `u32-be(len) || raw-bytes || 0x00...` to the BIP B §4.2 bucket size.
   Returns `{:ok? true :padded <bytes>}` or fail-closed `{:ok? false :error :encrypted-broadcast-too-large}`."
  [raw-bytes]
  (if-not (and (bytes? raw-bytes) (pos? (fressian/count-bytes raw-bytes)))
    (fail-diag :invalid-plaintext)
    (let [raw-len (fressian/count-bytes raw-bytes)
          framed-len (+ 4 raw-len)
          padded-len (compute-bucket-size framed-len)]
      (if (> padded-len max-padded-plaintext-bytes)
        (fail-diag :encrypted-broadcast-too-large {:padded-len padded-len :max max-padded-plaintext-bytes})
        (let [out (alloc-bytes padded-len)]
          (set-byte! out 0 (unsigned-bit-shift-right raw-len 24))
          (set-byte! out 1 (unsigned-bit-shift-right raw-len 16))
          (set-byte! out 2 (unsigned-bit-shift-right raw-len 8))
          (set-byte! out 3 raw-len)
          (dotimes [i raw-len]
            (set-byte! out (+ 4 i) (byte-at raw-bytes i)))
          {:ok? true :padded out})))))

(defn unpad-plaintext-bytes
  "Fail-closed unpadding: verifies `padded-len >= 4`, `0 < u32_len <= padded-len - 4`,
   and every trailing padding byte equals `0x00`."
  [padded-bytes]
  (if-not (and (bytes? padded-bytes) (>= (fressian/count-bytes padded-bytes) 4))
    (fail-diag :encrypted-broadcast-decrypt-failed {:detail :invalid-padding-length})
    (let [total (fressian/count-bytes padded-bytes)
          raw-len (+ (bit-shift-left (byte-at padded-bytes 0) 24)
                     (bit-shift-left (byte-at padded-bytes 1) 16)
                     (bit-shift-left (byte-at padded-bytes 2) 8)
                     (byte-at padded-bytes 3))]
      (if (or (<= raw-len 0) (> (+ 4 raw-len) total))
        (fail-diag :encrypted-broadcast-decrypt-failed {:detail :invalid-frame-length})
        (let [zeros-ok? (loop [i (+ 4 raw-len)]
                          (if (>= i total)
                            true
                            (if (zero? (byte-at padded-bytes i))
                              (recur (inc i))
                              false)))]
          (if-not zeros-ok?
            (fail-diag :encrypted-broadcast-decrypt-failed {:detail :nonzero-padding})
            {:ok? true :raw (slice-bytes padded-bytes 4 (+ 4 raw-len))}))))))

;; =============================================================================
;; 3. Two-Step HKDF Key Derivation & Encrypt-Then-Sign (BIP B §4.1 & §5)
;; =============================================================================

(defn derive-sender-epoch-key
  "Step 1 HKDF-SHA256: derives 32-byte sender-epoch subkey from `epoch-master-key`."
  [epoch-master-key norm-subnet-id norm-sender key-epoch]
  (let [salt (crypto/sha256 (fressian/utf8->bytes (str norm-subnet-id)))
        info (fressian/utf8->bytes (str "bitecho-bcast-sender-v1|" norm-sender "|" (safe-long key-epoch 0)))]
    (sealed/hkdf-sha256 epoch-master-key salt info 32)))

(defn derive-message-key-and-nonce
  "Step 2 HKDF-SHA256: derives single-use 32-byte AEAD key + 12-byte nonce from `sender-epoch-key` and `msg-salt`."
  [sender-epoch-key msg-salt norm-suite-id sender-seq]
  (let [prk (sealed/hkdf-extract msg-salt sender-epoch-key)
        info (fressian/utf8->bytes (str "bitecho-bcast-msg-v1|" norm-suite-id "|" (safe-long sender-seq 0)))
        kn (sealed/hkdf-expand prk info 44)]
    {:msg-key (slice-bytes kn 0 32)
     :msg-nonce (slice-bytes kn 32 44)}))

(defn canonical-aad-bytes
  "Canonical Fressian AEAD Associated Data binding subnet, key-epoch, sender, seq, salt, and suite."
  [norm-subnet-id key-epoch norm-sender sender-seq msg-salt-hex norm-suite-id]
  (fressian/encode-canonical
   ["bitecho-bcast-enc-aad-v1"
    norm-subnet-id
    (safe-long key-epoch 0)
    norm-sender
    (safe-long sender-seq 0)
    msg-salt-hex
    norm-suite-id]))

(defn canonical-sig-tuple
  "Canonical Encrypt-Then-Sign signing tuple binding outer metadata and `sha256(ciphertext-bytes)`."
  [envelope]
  (let [ct-hex (safe-get envelope :ciphertext-hex)
        ct-str (when (and (valid-even-hex? ct-hex)
                          (<= (count (str/trim (str ct-hex))) max-ciphertext-hex-chars))
                 (str/trim (str ct-hex)))
        ct-bytes (when ct-str
                   (try (basalt/hex->bytes ct-str) (catch #?(:clj Exception :cljs :default) _ nil)))
        ct-hash (when (bytes? ct-bytes) (str/lower-case (basalt/bytes->hex (crypto/sha256 ct-bytes))))
        dac (safe-get envelope :dac)
        dac-id (when (map? dac)
                 (or (safe-get dac :dac-id) (safe-get dac "dac_id") (safe-get dac "dac-id") ""))]
    ["bitecho-bcast-enc-sig-v1"
     (normalize-subnet-id (safe-get envelope :subnet-id))
     (safe-long (safe-get envelope :key-epoch) 0)
     (str (or (safe-get envelope :suite-id) ""))
     (normalize-hex-id (safe-get envelope :sender))
     (safe-long (safe-get envelope :seq) 0)
     (normalize-hex-id (safe-get envelope :msg-salt-hex))
     (or ct-hash "")
     (safe-long (safe-get envelope :burn-amount) 0)
     (safe-long (safe-get envelope :epoch) 0)
     (str (or dac-id ""))]))

(defn sign-encrypted-broadcast-envelope
  "Signs an outer `:p2p-encrypted-broadcast` envelope via `crypto/sign-canonical` (returns lowercase hex)."
  [privkey envelope]
  (let [sig (crypto/sign-canonical privkey (canonical-sig-tuple envelope))]
    (str/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))))

(defn verify-encrypted-broadcast-signature-detailed
  "Fail-closed outer Encrypt-Then-Sign verifier returning `{:ok? true :sig-alg ...}` or `{:ok? false :error ... :diagnose ...}`.
   Enforces PQC `:sig-alg` (`:mldsa65`, `:hybrid-ed25519-mldsa65`, `:multisig-mldsa65`) when `:require-pqc?` /
   `:require-pqc-identity?` is true or `:sender` is a `echp1...` Principal ID (`Vector L1`)."
  ([envelope]
   (verify-encrypted-broadcast-signature-detailed envelope nil))
  ([envelope opts]
   (try
     (cond
       (not (map? envelope))
       (fail-diag :malformed-encrypted-broadcast)

       (and (some? opts) (not (map? opts)))
       (fail-diag :malformed-encrypted-broadcast)

       :else
       (let [require-pqc? (safe-get opts :require-pqc?)
             require-pqc-identity? (safe-get opts :require-pqc-identity?)
             pinned-mldsa65-pk (safe-get opts :pinned-mldsa65-pk)
             dsa-provider (safe-get opts :dsa-provider)
             req-pqc? (boolean (or require-pqc? require-pqc-identity?))
             raw-sender (normalize-hex-id (safe-get envelope :sender))
             echp-sender? (boolean (and raw-sender (str/starts-with? raw-sender "echp1")))
             pproof (safe-get envelope :principal-proof)
             raw-alg (normalize-sig-alg (safe-get envelope :sig-alg))
             eff-alg (or raw-alg
                         (when (map? pproof) (normalize-sig-alg (safe-get pproof :signer-alg)))
                         (if echp-sender? :mldsa65 :ed25519))
             raw-ct-hex (safe-get envelope :ciphertext-hex)
             dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))]
         (cond
           (nil? raw-sender)
           (fail-diag :malformed-encrypted-broadcast)

           (not (contains? supported-envelope-sig-algs eff-alg))
           (fail-diag :pqc-unsupported-sig-alg {:sig-alg (safe-get envelope :sig-alg)})

           (and (or req-pqc? echp-sender?) (not (contains? pqc-envelope-sig-algs eff-alg)))
           (fail-diag :pqc-sig-required {:sig-alg eff-alg :sender raw-sender})

           (not (valid-even-hex? raw-ct-hex))
           (fail-diag :malformed-encrypted-broadcast)

           (> (count (str/trim raw-ct-hex)) max-ciphertext-hex-chars)
           (fail-diag :encrypted-broadcast-too-large
                      {:ct-hex-chars (count (str/trim raw-ct-hex)) :max max-ciphertext-hex-chars})

           :else
           (let [tuple (canonical-sig-tuple envelope)
                 canon-bytes (crypto/canonical-signing-bytes tuple)
                 allow-v0? (and (not req-pqc?) (not echp-sender?))]
             (cond
               (map? pproof)
               (let [proof-alg (normalize-sig-alg (safe-get pproof :signer-alg))]
                 (cond
                   (and (some? raw-alg) (not= raw-alg proof-alg))
                   (fail-diag :broadcast-sig-invalid {:detail :sig-alg-mismatch :sig-alg raw-alg :proof-alg proof-alg})

                   (and pinned-mldsa65-pk (= :mldsa65 proof-alg)
                        (let [pin-s (principal/strip-mldsa65-spki pinned-mldsa65-pk)
                              pk-s (principal/strip-mldsa65-spki (safe-get pproof :signer-pk))]
                          (or (not (:ok? pin-s))
                              (not (:ok? pk-s))
                              (not (bytes-equal? (:bytes pin-s) (:bytes pk-s))))))
                   (fail-diag :pqc-mldsa65-pk-mismatch)

                   :else
                   (let [v (principal/verify-principal-proof
                            raw-sender canon-bytes pproof dsa-prov {:context :tx :allow-v0? allow-v0?})]
                     (if (and (true? (:ok? v))
                              (or allow-v0? (principal/pqc-signer-alg? (:signer-alg v))))
                       {:ok? true :sig-alg (:signer-alg v)}
                       (fail-diag :broadcast-sig-invalid {:detail (:error v)})))))

               (= :hybrid-ed25519-mldsa65 eff-alg)
               (let [ed-res (principal/strip-ed25519-spki raw-sender)
                     norm-sender64 (when (:ok? ed-res) (str/lower-case (basalt/bytes->hex (:bytes ed-res))))
                     sig-hex (normalize-hex-id (safe-get envelope :signature))
                     sig-bytes (when (valid-even-hex? sig-hex) (basalt/hex->bytes sig-hex))
                     ed-ok? (and (:ok? ed-res) (bytes? sig-bytes)
                                 (crypto/verify-canonical (:bytes ed-res) tuple sig-bytes))
                     raw-dsa-pk (normalize-hex-id (safe-get envelope :mldsa65-pk))
                     dsa-strip (when raw-dsa-pk (principal/strip-mldsa65-spki raw-dsa-pk))
                     pin-strip (when pinned-mldsa65-pk (principal/strip-mldsa65-spki pinned-mldsa65-pk))
                     pin-mismatch? (and pinned-mldsa65-pk
                                        (or (not (:ok? pin-strip))
                                            (not (:ok? dsa-strip))
                                            (not (bytes-equal? (:bytes pin-strip) (:bytes dsa-strip)))))
                     pk-sig-hex (normalize-hex-id (safe-get envelope :mldsa65-pk-sig))
                     dsa-sig-hex (normalize-hex-id (safe-get envelope :mldsa65-sig))
                     dsa-sig-bytes (when (and (valid-even-hex? dsa-sig-hex)
                                              (= (* 2 pqc/mldsa65-sig-bytes) (count dsa-sig-hex)))
                                     (basalt/hex->bytes dsa-sig-hex))
                     bind-ok? (and ed-ok? norm-sender64 (:ok? dsa-strip)
                                   (valid-even-hex? pk-sig-hex) (= 128 (count pk-sig-hex))
                                   (crypto/verify (:bytes ed-res)
                                                  (pqc/mldsa65-pk-binding-bytes norm-sender64 raw-dsa-pk)
                                                  (basalt/hex->bytes pk-sig-hex)))
                     dsa-res (when (and bind-ok? (not pin-mismatch?) (bytes? dsa-sig-bytes))
                               (pqc/mldsa65-verify dsa-prov (:bytes dsa-strip) canon-bytes dsa-sig-bytes))]
                 (cond
                   pin-mismatch? (fail-diag :pqc-mldsa65-pk-mismatch)
                   (true? (:ok? dsa-res)) {:ok? true :sig-alg :hybrid-ed25519-mldsa65}
                   :else (fail-diag :broadcast-sig-invalid)))

               (= :ed25519 eff-alg)
               (let [ed-res (principal/strip-ed25519-spki raw-sender)
                     sig-hex (normalize-hex-id (safe-get envelope :signature))
                     sig-bytes (when (valid-even-hex? sig-hex) (basalt/hex->bytes sig-hex))]
                 (if (and (:ok? ed-res) (bytes? sig-bytes)
                          (crypto/verify-canonical (:bytes ed-res) tuple sig-bytes))
                   {:ok? true :sig-alg :ed25519}
                   (fail-diag :broadcast-sig-invalid)))

               :else
               (fail-diag :broadcast-sig-invalid {:detail :missing-principal-proof}))))))
     (catch #?(:clj Exception :cljs :default) _
       (fail-diag :broadcast-sig-invalid)))))

(defn verify-encrypted-broadcast-signature
  "Verifies the outer Encrypt-Then-Sign signature over `canonical-sig-tuple` fail-closed.
   Optional `opts`: `{:require-pqc? true :pinned-mldsa65-pk ... :dsa-provider ...}`."
  ([envelope]
   (verify-encrypted-broadcast-signature envelope nil))
  ([envelope opts]
   (boolean (:ok? (verify-encrypted-broadcast-signature-detailed envelope opts)))))

(defn- aead-seal [suite-id msg-key msg-nonce padded-pt aad-bytes]
  (cond
    (= suite-id mti-cipher-suite)
    (sealed/chacha-poly-seal msg-key msg-nonce padded-pt aad-bytes)

    (= suite-id secondary-cipher-suite)
    (sealed/aes-gcm-seal msg-key msg-nonce padded-pt aad-bytes)

    :else nil))

(defn- aead-open [suite-id msg-key msg-nonce ct-bytes aad-bytes]
  (try
    (cond
      (= suite-id mti-cipher-suite)
      (sealed/chacha-poly-open msg-key msg-nonce ct-bytes aad-bytes)

      (= suite-id secondary-cipher-suite)
      (sealed/aes-gcm-open msg-key msg-nonce ct-bytes aad-bytes)

      :else nil)
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn seal-subnet-broadcast
  "Pure BIP B §4–§5 Encrypt-Then-Sign builder for `:p2p-encrypted-broadcast`.
   Accepts optional `:msg-salt` (16 bytes), `:sig-alg` (`:ed25519` | `:hybrid-ed25519-mldsa65` |
   `:mldsa65` | `:multisig-mldsa65`), `:mldsa65-pk`, `:mldsa65-sk`, `:mldsa65-pk-sig`,
   `:principal-signer`, and `:require-pqc?` (`Vector L1`)."
  [opts]
  (try
    (if-not (map? opts)
      (fail-diag :malformed-encrypted-broadcast)
      (let [subnet-id (safe-get opts :subnet-id)
            key-epoch (safe-get opts :key-epoch)
            suite-id (safe-get opts :suite-id)
            sender (safe-get opts :sender)
            privkey (safe-get opts :privkey)
            raw-seq (safe-get opts :seq)
            text (safe-get opts :text)
            raw-epoch (safe-get opts :epoch)
            raw-burn (safe-get opts :burn-amount)
            meta-v (safe-get opts :meta)
            dac (safe-get opts :dac)
            epoch-master-key (safe-get opts :epoch-master-key)
            msg-salt (safe-get opts :msg-salt)
            sig-alg (safe-get opts :sig-alg)
            mldsa65-pk (safe-get opts :mldsa65-pk)
            mldsa65-sk (safe-get opts :mldsa65-sk)
            mldsa65-pk-sig (safe-get opts :mldsa65-pk-sig)
            principal-signer (safe-get opts :principal-signer)
            require-pqc? (safe-get opts :require-pqc?)
            dsa-provider (safe-get opts :dsa-provider)
            norm-sub (normalize-subnet-id subnet-id)
            norm-sender (normalize-hex-id sender)
            norm-suite (or suite-id mti-cipher-suite)
            ep-k (when (safe-int64? key-epoch) (long key-epoch))
            seq-valid? (or (nil? raw-seq) (safe-int64? raw-seq))
            epoch-valid? (or (nil? raw-epoch) (safe-int64? raw-epoch))
            burn-valid? (or (nil? raw-burn) (safe-int64? raw-burn))
            seq-n (safe-long raw-seq 0)
            chain-ep (safe-long raw-epoch 0)
            burn-n (safe-long raw-burn 0)
            echp-sender? (boolean (and norm-sender (str/starts-with? norm-sender "echp1")))
            eff-alg (or (normalize-sig-alg sig-alg)
                        (when (map? principal-signer)
                          (normalize-sig-alg (safe-get principal-signer :signer-alg)))
                        (if echp-sender? :mldsa65 :ed25519))
            dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))]
        (cond
          (nil? norm-sub) (fail-diag :invalid-subnet-id)
          (nil? norm-sender) (fail-diag :invalid-sender)
          (or (nil? ep-k) (<= ep-k 0)) (fail-diag :invalid-key-epoch)
          (not (and seq-valid? epoch-valid? burn-valid?)) (fail-diag :malformed-encrypted-broadcast)
          (not (contains? supported-hybrid-suites norm-suite)) (fail-diag :pqc-suite-required {:suite-id norm-suite})
          (not (contains? supported-envelope-sig-algs eff-alg)) (fail-diag :pqc-unsupported-sig-alg {:sig-alg sig-alg})
          (and (or require-pqc? echp-sender?) (not (contains? pqc-envelope-sig-algs eff-alg)))
          (fail-diag :pqc-sig-required {:sig-alg eff-alg})
          (not (and (bytes? epoch-master-key) (= 32 (fressian/count-bytes epoch-master-key))))
          (fail-diag :invalid-epoch-master-key)
          (and (some? msg-salt) (not (and (bytes? msg-salt) (= 16 (fressian/count-bytes msg-salt)))))
          (fail-diag :invalid-msg-salt)
          (not (string? text)) (fail-diag :invalid-plaintext)
          :else
          (let [salt-bytes (or msg-salt (crypto/random-bytes 16))
                salt-hex (str/lower-case (basalt/bytes->hex salt-bytes))
                inner-msg-id (str/lower-case
                              (basalt/bytes->hex
                               (crypto/sha256
                                (fressian/utf8->bytes
                                 (str "bitecho-bcast-inner-id-v1|" norm-sub "|" norm-sender "|" seq-n "|" salt-hex "|" text)))))
                inner-map (cond-> {:bitecho/type :p2p-encrypted-broadcast-inner
                                   :subnet-id norm-sub
                                   :sender norm-sender
                                   :seq seq-n
                                   :msg-id inner-msg-id
                                   :text text
                                   :inner-epoch chain-ep}
                            (some? meta-v) (assoc :meta meta-v))
                pt-raw (fressian/encode-canonical inner-map)
                pad-res (pad-plaintext-bytes pt-raw)]
            (if-not (:ok? pad-res)
              pad-res
              (let [sender-key (derive-sender-epoch-key epoch-master-key norm-sub norm-sender ep-k)
                    {:keys [msg-key msg-nonce]} (derive-message-key-and-nonce sender-key salt-bytes norm-suite seq-n)
                    aad (canonical-aad-bytes norm-sub ep-k norm-sender seq-n salt-hex norm-suite)
                    ct-bytes (aead-seal norm-suite msg-key msg-nonce (:padded pad-res) aad)
                    ct-hex (str/lower-case (basalt/bytes->hex ct-bytes))
                    base-env (cond-> {:bitecho/type :p2p-encrypted-broadcast
                                      :type :p2p-encrypted-broadcast
                                      :subnet-id norm-sub
                                      :key-epoch ep-k
                                      :suite-id norm-suite
                                      :sender norm-sender
                                      :seq seq-n
                                      :msg-salt-hex salt-hex
                                      :ciphertext-hex ct-hex
                                      :burn-amount burn-n
                                      :epoch chain-ep
                                      :sig-alg eff-alg}
                               (map? dac) (assoc :dac dac))
                    tuple (canonical-sig-tuple base-env)
                    canon-bytes (crypto/canonical-signing-bytes tuple)]
                (cond
                  (map? principal-signer)
                  (let [pr (if (= :multisig-mldsa65 eff-alg)
                             (let [pproof (safe-get principal-signer :principal-proof)
                                   desc (safe-get principal-signer :multisig-descriptor)
                                   msigners (safe-get principal-signer :member-signers)]
                               (cond
                                 (and (map? desc) (coll? msigners) (seq msigners))
                                 (let [mproofs (reduce
                                                (fn [acc ms]
                                                  (if-not (map? ms)
                                                    (reduced nil)
                                                    (let [mpr (principal/sign-principal-proof
                                                               (assoc ms :context :tx)
                                                               canon-bytes dsa-prov)]
                                                      (if (:ok? mpr)
                                                        (conj acc (:proof mpr))
                                                        (reduced nil)))))
                                                [] msigners)
                                       built (when (seq mproofs)
                                               {:principal-id norm-sender
                                                :signer-alg :multisig-mldsa65
                                                :multisig-descriptor desc
                                                :member-proofs mproofs})
                                       vr (when built
                                            (principal/verify-principal-proof
                                             norm-sender canon-bytes built dsa-prov {:context :tx :allow-v0? false}))]
                                   (if (:ok? vr)
                                     {:ok? true :proof built}
                                     (fail-diag :broadcast-sig-invalid {:detail (or (:error vr) :invalid-multisig-proof)})))

                                 (and (map? pproof)
                                      (= :multisig-mldsa65 (normalize-sig-alg (safe-get pproof :signer-alg)))
                                      (= norm-sender (normalize-hex-id (safe-get pproof :principal-id)))
                                      (map? (safe-get pproof :multisig-descriptor)))
                                 (let [mproofs (safe-get pproof :member-proofs)]
                                   (if (seq mproofs)
                                     (let [vr (principal/verify-principal-proof
                                               norm-sender canon-bytes pproof dsa-prov {:context :tx :allow-v0? false})]
                                       (if (:ok? vr)
                                         {:ok? true :proof pproof}
                                         (fail-diag :broadcast-sig-invalid {:detail (:error vr)})))
                                     (if (true? (safe-get opts :allow-unsigned-multisig-template?))
                                       {:ok? true :proof pproof}
                                       (fail-diag :broadcast-sig-invalid {:detail :empty-multisig-member-proofs}))))

                                 :else
                                 (fail-diag :pqc-dsa-invalid-key {:sig-alg :multisig-mldsa65})))
                             (principal/sign-principal-proof
                              (assoc principal-signer :signer-alg eff-alg :context :tx)
                              canon-bytes dsa-prov))]
                    (if-not (and (:ok? pr) (map? (:proof pr)))
                      (if (false? (:ok? pr)) pr (fail-diag :pqc-dsa-invalid-key))
                      {:ok? true
                       :envelope (assoc base-env
                                        :principal-proof (:proof pr)
                                        :signature (or (when (bytes? (safe-get (:proof pr) :sig))
                                                         (str/lower-case (basalt/bytes->hex (safe-get (:proof pr) :sig))))
                                                       (when (string? (safe-get (:proof pr) :sig))
                                                         (str/lower-case (safe-get (:proof pr) :sig)))
                                                       ""))}))

                  (= :hybrid-ed25519-mldsa65 eff-alg)
                  (let [ed-strip (principal/strip-ed25519-spki norm-sender)
                        norm64 (when (:ok? ed-strip) (str/lower-case (basalt/bytes->hex (:bytes ed-strip))))
                        raw-dsa-pk (when mldsa65-pk
                                     (normalize-hex-id (if (bytes? mldsa65-pk)
                                                         (basalt/bytes->hex mldsa65-pk)
                                                         mldsa65-pk)))
                        dsa-strip (when raw-dsa-pk (principal/strip-mldsa65-spki raw-dsa-pk))
                        dsa-sig-res (when (and norm64 privkey mldsa65-sk (:ok? dsa-strip))
                                      (pqc/mldsa65-sign dsa-prov mldsa65-sk canon-bytes))]
                    (cond
                      (not (and norm64 privkey (:ok? dsa-strip) mldsa65-sk))
                      (fail-diag :pqc-dsa-invalid-key {:sig-alg :hybrid-ed25519-mldsa65})

                      (not (:ok? dsa-sig-res))
                      dsa-sig-res

                      :else
                      (let [ed-sig-hex (sign-encrypted-broadcast-envelope privkey base-env)
                            bind-hex (or (when mldsa65-pk-sig (normalize-hex-id mldsa65-pk-sig))
                                         (let [bs (crypto/sign privkey (pqc/mldsa65-pk-binding-bytes norm64 raw-dsa-pk))]
                                           (str/lower-case (if (string? bs) bs (basalt/bytes->hex bs)))))]
                        {:ok? true
                         :envelope (assoc base-env
                                          :signature ed-sig-hex
                                          :mldsa65-pk raw-dsa-pk
                                          :mldsa65-pk-sig bind-hex
                                          :mldsa65-sig (str/lower-case (basalt/bytes->hex (:signature dsa-sig-res))))})))

                  (= :mldsa65 eff-alg)
                  (let [pr (principal/sign-principal-proof
                            {:signer-alg :mldsa65
                             :signer-pk mldsa65-pk
                             :signer-sk mldsa65-sk
                             :context :tx}
                            canon-bytes dsa-prov)]
                    (if-not (:ok? pr)
                      pr
                      {:ok? true
                       :envelope (assoc base-env
                                        :principal-proof (:proof pr)
                                        :signature (str/lower-case (basalt/bytes->hex (:sig (:proof pr)))))}))

                  (= :ed25519 eff-alg)
                  (if-not privkey
                    (fail-diag :invalid-signing-key)
                    {:ok? true
                     :envelope (assoc base-env :signature (sign-encrypted-broadcast-envelope privkey base-env))})

                  :else
                  (fail-diag :pqc-dsa-invalid-key {:sig-alg eff-alg}))))))))
    (catch #?(:clj Exception :cljs :default) _
      (fail-diag :malformed-encrypted-broadcast))))

(defn open-subnet-broadcast
  "Pure BIP B §5.2 fail-closed verifier & decryptor (`T-ENC-1`, `T-ENC-2`, `T-ENC-4`).
   STRICT ORDER:
   1. Validate outer shape, integer fields, ciphertext hex cap (`<= max-ciphertext-hex-chars`),
      hybrid suite, `key-epoch >= min-key-epoch`, outer `:sig-alg` / `--require-pqc`, and outer `:signature`
      BEFORE invoking `:key-resolver` or AEAD decryption.
   2. Derive per-message key/nonce, AEAD-open with canonical AAD, unpad, exact canonical decode,
      and assert inner `subnet-id`, `sender`, and `seq` match outer envelope.
   Never throws on malformed input (Axiom M2)."
  [envelope opts]
  (try
    (if (or (not (map? envelope))
            (and (some? opts) (not (map? opts))))
      (fail-diag :malformed-encrypted-broadcast)
      (let [epoch-master-key (safe-get opts :epoch-master-key)
            key-resolver (safe-get opts :key-resolver)
            min-key-epoch (safe-get opts :min-key-epoch)
            norm-sub (normalize-subnet-id (safe-get envelope :subnet-id))
            norm-sender (normalize-hex-id (safe-get envelope :sender))
            norm-suite (safe-get envelope :suite-id)
            raw-ep (safe-get envelope :key-epoch)
            raw-seq (safe-get envelope :seq)
            min-ep (safe-long min-key-epoch 1)
            btype (safe-kw (or (safe-get envelope :bitecho/type) (safe-get envelope :type)))
            salt-hex (normalize-hex-id (safe-get envelope :msg-salt-hex))
            ct-hex (normalize-hex-id (safe-get envelope :ciphertext-hex))]
        (cond
          (or (not= :p2p-encrypted-broadcast btype)
              (nil? norm-sub) (nil? norm-sender) (nil? salt-hex) (nil? ct-hex)
              (not (safe-int64? raw-ep)) (not (safe-int64? raw-seq))
              (not (valid-even-hex? salt-hex)) (not= 32 (count salt-hex))
              (not (valid-even-hex? ct-hex)))
          (fail-diag :malformed-encrypted-broadcast)

          (> (count ct-hex) max-ciphertext-hex-chars)
          (fail-diag :encrypted-broadcast-too-large {:ct-hex-chars (count ct-hex) :max max-ciphertext-hex-chars})

          (not (contains? supported-hybrid-suites norm-suite))
          (fail-diag :pqc-suite-required {:suite-id norm-suite})

          (< (long raw-ep) min-ep)
          (fail-diag :encrypted-broadcast-epoch-revoked {:key-epoch (long raw-ep) :min-key-epoch min-ep})

          :else
          (let [sig-res (verify-encrypted-broadcast-signature-detailed envelope opts)]
            (if-not (:ok? sig-res)
              sig-res
              (let [ep-k (long raw-ep)
                    seq-n (long raw-seq)
                    mk (or epoch-master-key (when (fn? key-resolver) (key-resolver norm-sub ep-k)))]
                (if-not (and (bytes? mk) (= 32 (fressian/count-bytes mk)))
                  (fail-diag :encrypted-broadcast-decrypt-failed {:detail :missing-epoch-key})
                  (let [salt-bytes (try (basalt/hex->bytes salt-hex) (catch #?(:clj Exception :cljs :default) _ nil))
                        ct-bytes (try (basalt/hex->bytes ct-hex) (catch #?(:clj Exception :cljs :default) _ nil))]
                    (if-not (and (bytes? salt-bytes) (= 16 (fressian/count-bytes salt-bytes)) (bytes? ct-bytes))
                      (fail-diag :encrypted-broadcast-decrypt-failed {:detail :invalid-hex-encoding})
                      (let [sender-key (derive-sender-epoch-key mk norm-sub norm-sender ep-k)
                            {:keys [msg-key msg-nonce]} (derive-message-key-and-nonce sender-key salt-bytes norm-suite seq-n)
                            aad (canonical-aad-bytes norm-sub ep-k norm-sender seq-n salt-hex norm-suite)
                            padded (aead-open norm-suite msg-key msg-nonce ct-bytes aad)]
                        (if-not (bytes? padded)
                          (fail-diag :encrypted-broadcast-decrypt-failed {:detail :aead-auth-failed})
                          (let [unpad (unpad-plaintext-bytes padded)]
                            (if-not (:ok? unpad)
                              unpad
                              (let [raw (:raw unpad)
                                    inner (try (fressian/decode-wire raw) (catch #?(:clj Exception :cljs :default) _ nil))
                                    exact? (and (map? inner)
                                                (try (bytes-equal? raw (fressian/encode-canonical inner))
                                                     (catch #?(:clj Exception :cljs :default) _ false)))
                                    in-seq (safe-get inner :seq)]
                                (if-not (and exact?
                                             (= :p2p-encrypted-broadcast-inner (safe-get inner :bitecho/type))
                                             (= norm-sub (safe-get inner :subnet-id))
                                             (= norm-sender (safe-get inner :sender))
                                             (safe-int64? in-seq)
                                             (= seq-n (long in-seq)))
                                  (fail-diag :encrypted-broadcast-decrypt-failed {:detail :inner-outer-mismatch})
                                  {:ok? true :inner inner})))))))))))))))
    (catch #?(:clj Exception :cljs :default) _
      (fail-diag :malformed-encrypted-broadcast))))

;; =============================================================================
;; 4. Hybrid X25519 + ML-KEM-768 Epoch Keyboxes & Steward Quorum Auth (BIP B §6)
;; =============================================================================

(defn blinded-keybox-member-index
  "Blinded per-epoch member index: `sha256-hex(norm-subnet-id | key-epoch | norm-member-id)`."
  [norm-subnet-id key-epoch norm-member-id]
  (str/lower-case
   (basalt/bytes->hex
    (crypto/sha256
     (fressian/utf8->bytes (str norm-subnet-id "|" (safe-long key-epoch 0) "|" norm-member-id))))))

(defn keybox-bundle-path
  "Canonical epoch keybox bundle path per BIP B §6:
   `keys/<sha256-32(norm-subnet-id)>/<key-epoch>/bundle.edn`."
  [subnet-id key-epoch]
  (let [norm-sub (normalize-subnet-id subnet-id)]
    (when (and norm-sub (safe-int64? key-epoch) (pos? (long key-epoch)))
      (let [sub-hash (subs (str/lower-case
                            (basalt/bytes->hex
                             (crypto/sha256 (fressian/utf8->bytes norm-sub))))
                           0 32)]
        (str "keys/" sub-hash "/" (long key-epoch) "/bundle.edn")))))

(defn- keybox-context-id
  "Pinned BIP B r2 `context_id` for `pqc/combine-hybrid-shared-secret`."
  [norm-subnet-id key-epoch norm-member-id]
  (str "bitecho-keybox-v1|" norm-subnet-id "|" (safe-long key-epoch 0) "|" norm-member-id))

(defn- keybox-aad-bytes
  [norm-subnet-id key-epoch norm-member-id]
  (fressian/encode-canonical
   ["bitecho-subnet-keybox-v1" norm-subnet-id (safe-long key-epoch 0) norm-member-id]))

(defn canonical-keybox-manifest-tuple
  "Domain-separated canonical signing tuple for `:subnet/epoch-key-bundle` manifests (Axiom M1).
   Binds subnet, epochs, reason, revocation monotonicity, prev-bundle CID, steward mode, and
   `sha256(encode-canonical(:member-keyboxes))`."
  [bundle]
  (let [raw-boxes (safe-get bundle :member-keyboxes)
        member-boxes (if (map? raw-boxes) raw-boxes {})
        boxes-cid (try
                    (str/lower-case
                     (basalt/bytes->hex
                      (crypto/sha256 (fressian/encode-canonical member-boxes))))
                    (catch #?(:clj Exception :cljs :default) _ ""))]
    ["bitecho-subnet-keybox-manifest-v1"
     (normalize-subnet-id (safe-get bundle :subnet-id))
     (safe-long (safe-get bundle :key-epoch) 0)
     (safe-long (safe-get bundle :min-key-epoch) 0)
     (or (safe-kw (safe-get bundle :reason)) :scheduled)
     (safe-long (safe-get bundle :revoked-before-epoch) 0)
     (str/lower-case (str (or (safe-get bundle :prev-bundle-cid) "")))
     (safe-long (safe-get bundle :issued-epoch) 0)
     (or (safe-kw (safe-get bundle :stewards-mode)) :governance-multisig)
     boxes-cid]))

(defn- normalize-canonical-ints
  [v]
  (cond
    (safe-int64? v) (long v)
    (map? v) (into (empty v) (map (fn [[k val]] [k (normalize-canonical-ints val)])) v)
    (vector? v) (mapv normalize-canonical-ints v)
    :else v))

(defn keybox-bundle-cid
  "Computes the deterministic 64-char SHA-256 CID of an epoch keybox manifest over canonical allowed non-signature fields."
  [bundle]
  (when (map? bundle)
    (try
      (let [clean (normalize-canonical-ints
                   (select-keys bundle (disj allowed-keybox-bundle-keys :steward-signatures)))]
        (str/lower-case
         (basalt/bytes->hex
          (crypto/sha256 (fressian/encode-canonical clean)))))
      (catch #?(:clj Exception :cljs :default) _ nil))))

(defn sign-epoch-keybox-bundle
  "Co-signs a `:subnet/epoch-key-bundle` manifest with `stewards` (preserving existing `:steward-signatures`).
   Each steward signer map is either:
   - Classical Ed25519: `{:signer-id <64|88-hex> :privkey <sk-bytes|hex>}`
   - PQC / Principal proof (`:mldsa65`, `:hybrid-ed25519-mldsa65`, `:multisig-mldsa65`):
     `{:signer-id <echp1...> :signer-alg <kw> :signer-pk <pk> :signer-sk <sk>}` (optional `:principal-proof` pass-through)."
  ([bundle stewards]
   (sign-epoch-keybox-bundle bundle stewards nil))
  ([bundle stewards opts]
   (try
     (cond
       (not (map? bundle))
       (fail-diag :keybox-unauthenticated {:detail :invalid-bundle-type})

       (and (some? opts) (not (map? opts)))
       (fail-diag :invalid-steward-signer)

       (not (coll? stewards))
       (fail-diag :invalid-steward-signer)

       :else
       (let [tuple (canonical-keybox-manifest-tuple bundle)
             canon-bytes (crypto/canonical-signing-bytes tuple)
             dsa-provider (or (safe-get opts :dsa-provider) (pqc/default-mldsa65-provider))
             raw-existing (safe-get bundle :steward-signatures)
             existing (if (map? raw-existing) raw-existing {})
             res (reduce
                  (fn [acc s]
                    (if-not (map? s)
                      (reduced [::sign-error (fail-diag :invalid-steward-signer)])
                      (let [norm-id (normalize-steward-id (or (safe-get s :signer-id)
                                                              (safe-get s :pubkey)
                                                              (safe-get s :principal-id)))
                            pproof (safe-get s :principal-proof)
                            salg (normalize-sig-alg (safe-get s :signer-alg))
                            priv (safe-get s :privkey)]
                        (cond
                          (nil? norm-id)
                          (reduced [::sign-error (fail-diag :invalid-steward-signer)])

                          (map? pproof)
                          (assoc acc norm-id pproof)

                          (contains? pqc-envelope-sig-algs salg)
                          (let [pr (principal/sign-principal-proof
                                    {:signer-alg salg
                                     :signer-pk (safe-get s :signer-pk)
                                     :signer-sk (safe-get s :signer-sk)
                                     :context :pointer}
                                    canon-bytes
                                    dsa-provider)]
                            (if-not (:ok? pr)
                              (reduced [::sign-error pr])
                              (assoc acc norm-id (:proof pr))))

                          (some? priv)
                          (let [sig-b (crypto/sign-canonical priv tuple)]
                            (assoc acc norm-id (str/lower-case (if (string? sig-b) sig-b (basalt/bytes->hex sig-b)))))

                          :else
                          (reduced [::sign-error (fail-diag :invalid-steward-signer {:signer-id norm-id})])))))
                  (into {} existing)
                  stewards)]
         (if (and (vector? res) (= ::sign-error (first res)))
           (second res)
           {:ok? true
            :bundle (assoc bundle :steward-signatures res)})))
     (catch #?(:clj Exception :cljs :default) _
       (fail-diag :invalid-steward-signer)))))

(defn verify-epoch-keybox-bundle
  "Fail-closed origin and quorum verifier for `:subnet/epoch-key-bundle` manifests (Axiom M1).
   Enforces exact canonical manifest field schema (zero unsigned/unknown bundle fields),
   monotonic `:min-key-epoch` / `:expected-prev-cid`, authorized Circle steward quorum (`k-of-n`
   multisig or explicit non-private `:owner-pubkey`), advisory-twin exclusion, and PQC policy
   (`:require-pqc?` / `:require-pqc-identity?`)."
  [bundle opts]
  (try
    (cond
      (not (and (map? bundle) (= :subnet/epoch-key-bundle (safe-get bundle :bitecho/type))))
      (fail-diag :keybox-unauthenticated {:detail :invalid-bundle-type})

      (and (some? opts) (not (map? opts)))
      (fail-diag :keybox-unauthenticated {:detail :invalid-verify-opts})

      (not (every? allowed-keybox-bundle-keys (keys bundle)))
      (fail-diag :keybox-unauthenticated {:detail :unexpected-bundle-fields})

      :else
      (let [subnet-id (safe-get opts :subnet-id)
            trusted-stewards (safe-get opts :trusted-stewards)
            threshold (safe-get opts :threshold)
            owner-pubkey (safe-get opts :owner-pubkey)
            allow-single-owner? (safe-get opts :allow-single-owner?)
            permissioned? (safe-get opts :permissioned?)
            advisory-twin-pubkeys (safe-get opts :advisory-twin-pubkeys)
            min-key-epoch (safe-get opts :min-key-epoch)
            expected-prev-cid (safe-get opts :expected-prev-cid)
            require-pqc? (safe-get opts :require-pqc?)
            require-pqc-identity? (safe-get opts :require-pqc-identity?)
            dsa-provider (safe-get opts :dsa-provider)
            raw-sub (safe-get bundle :subnet-id)
            norm-sub (normalize-subnet-id raw-sub)
            expected-sub (when subnet-id (normalize-subnet-id subnet-id))
            raw-ep (safe-get bundle :key-epoch)
            raw-min (safe-get bundle :min-key-epoch)
            raw-rev-before (safe-get bundle :revoked-before-epoch)
            raw-issued (safe-get bundle :issued-epoch)
            raw-reason (safe-get bundle :reason)
            raw-mode (safe-get bundle :stewards-mode)
            has-prev? (contains? bundle :prev-bundle-cid)
            raw-prev (safe-get bundle :prev-bundle-cid)
            ep-k (when (safe-int64? raw-ep) (long raw-ep))
            min-ep (when (safe-int64? raw-min) (long raw-min))
            floor-ep (when (safe-int64? min-key-epoch) (long min-key-epoch))
            member-boxes (safe-get bundle :member-keyboxes)
            canonical-fields?
            (and (string? raw-sub) (= raw-sub norm-sub)
                 (some? ep-k) (some? min-ep) (pos? ep-k) (pos? min-ep) (<= min-ep ep-k)
                 (safe-int64? raw-rev-before) (>= (long raw-rev-before) 0)
                 (safe-int64? raw-issued) (>= (long raw-issued) 0)
                 (keyword? raw-reason)
                 (keyword? raw-mode) (contains? #{:governance-multisig :owner-key} raw-mode)
                 (or (not has-prev?)
                     (and (string? raw-prev)
                          (= 64 (count raw-prev))
                          (boolean (re-matches #"[0-9a-f]{64}" raw-prev))))
                 (map? member-boxes) (seq member-boxes)
                 (every? (fn [[k v]]
                           (and (string? k)
                                (= 64 (count k))
                                (boolean (re-matches #"[0-9a-f]{64}" k))
                                (map? v)))
                         member-boxes))
            stewards-mode raw-mode
            req-pqc? (boolean (or require-pqc? require-pqc-identity?))
            dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))
            twin-coll (if (coll? advisory-twin-pubkeys) advisory-twin-pubkeys [])
            steward-coll (if (coll? trusted-stewards) trusted-stewards [])
            twin-set (into #{} (keep normalize-steward-id) twin-coll)
            norm-stewards (vec (distinct (keep normalize-steward-id steward-coll)))
            norm-owner (when owner-pubkey (normalize-steward-id owner-pubkey))
            single-owner-req? (and (some? norm-owner)
                                   (= :owner-key stewards-mode)
                                   (empty? norm-stewards))
            private-sub? (boolean (or permissioned?
                                      (when norm-sub (config/private-by-default-subnet? norm-sub))))
            auth-set (cond
                       (seq norm-stewards) (set norm-stewards)
                       (and single-owner-req? (or (not private-sub?) allow-single-owner?)) #{norm-owner}
                       :else #{})
            valid-threshold? (or (nil? threshold) (safe-int64? threshold))
            eff-threshold (if (seq norm-stewards)
                            (safe-long threshold (max 1 (inc (quot (count auth-set) 2))))
                            1)
            sigs (safe-get bundle :steward-signatures)]
        (cond
          (not canonical-fields?)
          (fail-diag :keybox-unauthenticated {:detail :non-canonical-keybox-manifest})

          (not valid-threshold?)
          (fail-diag :keybox-unauthenticated {:detail :invalid-threshold})

          (and expected-sub (not= norm-sub expected-sub))
          (fail-diag :keybox-subnet-mismatch {:subnet-id norm-sub :expected-subnet-id expected-sub})

          (and floor-ep (< ep-k floor-ep))
          (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch floor-ep})

          (and (some? expected-prev-cid)
               (not= (str/lower-case (str expected-prev-cid))
                     (or raw-prev "")))
          (fail-diag :keybox-prev-cid-mismatch {:expected expected-prev-cid :actual raw-prev})

          (or (empty? auth-set) (<= eff-threshold 0) (> eff-threshold (count auth-set)))
          (fail-diag :keybox-unauthenticated {:detail :missing-steward-quorum :subnet-id norm-sub})

          (or (not (map? sigs)) (empty? sigs))
          (fail-diag :keybox-unauthenticated {:detail :missing-steward-signatures :subnet-id norm-sub})

          :else
          (let [tuple (canonical-keybox-manifest-tuple bundle)
                canon-bytes (crypto/canonical-signing-bytes tuple)
                check-res
                (reduce
                 (fn [acc [raw-signer sig]]
                   (let [nid (normalize-steward-id raw-signer)]
                     (if (or (nil? nid)
                             (not (contains? auth-set nid))
                             (contains? twin-set nid)
                             (contains? (:valid acc) nid))
                       acc
                       (let [echp? (str/starts-with? nid "echp1")
                             allow-v0? (and (not req-pqc?) (not echp?))]
                         (cond
                           (map? sig)
                           (let [v (principal/verify-principal-proof
                                    nid canon-bytes sig dsa-prov {:context :pointer :allow-v0? allow-v0?})]
                             (cond
                               (and (true? (:ok? v))
                                    (or allow-v0? (principal/pqc-signer-alg? (:signer-alg v))))
                               (update acc :valid conj nid)

                               (and (or req-pqc? echp?)
                                    (= :ed25519 (normalize-sig-alg (safe-get sig :signer-alg))))
                               (assoc acc :saw-classical-rejected? true)

                               :else acc))

                           (and (string? sig) (valid-even-hex? sig) (= 128 (count (str/trim sig))))
                           (if-not allow-v0?
                             (assoc acc :saw-classical-rejected? true)
                             (let [ed-res (principal/strip-ed25519-spki nid)
                                   sig-b (try (basalt/hex->bytes (str/trim sig))
                                              (catch #?(:clj Exception :cljs :default) _ nil))]
                               (if (and (:ok? ed-res) (bytes? sig-b)
                                        (crypto/verify-canonical (:bytes ed-res) tuple sig-b))
                                 (update acc :valid conj nid)
                                 acc)))

                           :else acc)))))
                 {:valid #{} :saw-classical-rejected? false}
                 sigs)
                valid-signers (:valid check-res)
                bcid (keybox-bundle-cid bundle)]
            (cond
              (and (zero? (count valid-signers)) (:saw-classical-rejected? check-res))
              (fail-diag :pqc-sig-required {:subnet-id norm-sub :key-epoch ep-k})

              (< (count valid-signers) eff-threshold)
              (fail-diag :keybox-unauthenticated {:subnet-id norm-sub
                                                  :key-epoch ep-k
                                                  :valid-count (count valid-signers)
                                                  :required eff-threshold})

              (nil? bcid)
              (fail-diag :keybox-unauthenticated {:detail :cid-encode-failed})

              :else
              {:ok? true
               :bundle-cid bcid
               :subnet-id norm-sub
               :key-epoch ep-k
               :min-key-epoch min-ep
               :valid-stewards (vec (sort valid-signers))
               :threshold eff-threshold})))))
    (catch #?(:clj Exception :cljs :default) _
      (fail-diag :keybox-unauthenticated {:detail :verify-exception}))))

(defn seal-epoch-keybox-bundle
  "Pure BIP B §6.2 hybrid X25519 + ML-KEM-768 epoch keybox bundle sealer (`T-ENC-4`).
   Wraps `epoch-master-key` (32 bytes) for every member in `members` (`{:member-id :x25519-pub :mlkem768-ek}`),
   stripping optional SPKI headers, and signs with `:stewards` when supplied (Axiom M1)."
  ([opts]
   (seal-epoch-keybox-bundle opts (pqc/default-mlkem768-provider)))
  ([opts kem-provider]
   (try
     (if-not (map? opts)
       (fail-diag :keybox-seal-failed)
       (let [subnet-id (safe-get opts :subnet-id)
             key-epoch (safe-get opts :key-epoch)
             min-key-epoch (safe-get opts :min-key-epoch)
             reason (safe-get opts :reason)
             epoch-master-key (safe-get opts :epoch-master-key)
             members (safe-get opts :members)
             stewards (safe-get opts :stewards)
             stewards-mode (safe-get opts :stewards-mode)
             revoked-before-epoch (safe-get opts :revoked-before-epoch)
             prev-bundle-cid (safe-get opts :prev-bundle-cid)
             issued-epoch (safe-get opts :issued-epoch)
             dsa-provider (safe-get opts :dsa-provider)
             norm-sub (normalize-subnet-id subnet-id)
             ep-k (when (safe-int64? key-epoch) (long key-epoch))
             min-ep (when (or (nil? min-key-epoch) (safe-int64? min-key-epoch))
                      (if (nil? min-key-epoch) ep-k (long min-key-epoch)))
             r-kw (safe-kw (or reason :scheduled))
             mode-kw (safe-kw (or stewards-mode :governance-multisig))
             rev-valid? (or (nil? revoked-before-epoch) (safe-int64? revoked-before-epoch))
             issued-valid? (or (nil? issued-epoch) (safe-int64? issued-epoch))
             rev-before (if (nil? revoked-before-epoch)
                          (if (= :revocation r-kw) (or min-ep 0) 0)
                          (safe-long revoked-before-epoch -1))
             issued-n (safe-long issued-epoch 0)
             norm-prev (when (some? prev-bundle-cid) (normalize-hex-id prev-bundle-cid))
             prev-valid? (or (nil? prev-bundle-cid)
                             (and (string? norm-prev)
                                  (= 64 (count norm-prev))
                                  (boolean (re-matches #"[0-9a-f]{64}" norm-prev))))]
         (cond
           (nil? norm-sub) (fail-diag :invalid-subnet-id)
           (or (nil? ep-k) (<= ep-k 0)) (fail-diag :invalid-key-epoch)
           (or (nil? min-ep) (<= min-ep 0) (> min-ep ep-k)) (fail-diag :invalid-min-key-epoch)
           (or (not (keyword? r-kw)) (not (contains? #{:governance-multisig :owner-key} mode-kw))
               (not rev-valid?) (< rev-before 0)
               (not issued-valid?) (< issued-n 0)
               (not prev-valid?))
           (fail-diag :keybox-seal-failed {:detail :invalid-manifest-fields})
           (not (and (bytes? epoch-master-key) (= 32 (fressian/count-bytes epoch-master-key))))
           (fail-diag :invalid-epoch-master-key)
           (or (not (coll? members)) (empty? members)) (fail-diag :empty-keybox-members)
           :else
           (let [wrapped
                 (reduce
                  (fn [acc m]
                    (if-not (map? m)
                      (reduced (fail-diag :invalid-kem-keys))
                      (let [norm-m (normalize-hex-id (safe-get m :member-id))
                            x-res (strip-x25519-pub-spki (safe-get m :x25519-pub))
                            kem-res (strip-mlkem768-ek-spki (safe-get m :mlkem768-ek))]
                        (if-not (and norm-m (:ok? x-res) (:ok? kem-res))
                          (reduced (or (when-not (:ok? x-res) x-res)
                                       (when-not (:ok? kem-res) kem-res)
                                       (fail-diag :invalid-kem-keys {:member-id norm-m})))
                          (let [eph (sealed/generate-x25519-keypair)
                                x-ss (sealed/x25519-shared-secret (:private eph) (:bytes x-res))
                                enc (pqc/mlkem768-encapsulate kem-provider (:bytes kem-res))
                                ctx (keybox-context-id norm-sub ep-k norm-m)
                                comb (when (:ok? enc)
                                       (pqc/combine-hybrid-shared-secret x-ss (:shared-secret enc) ctx sealed/hkdf-sha256))]
                            (if-not (and (:ok? enc) (:ok? comb))
                              (reduced (fail-diag :keybox-seal-failed {:member-id norm-m}))
                              (let [wrap-salt (crypto/random-bytes 16)
                                    prk (sealed/hkdf-extract wrap-salt (:shared-secret comb))
                                    kn (sealed/hkdf-expand prk (fressian/utf8->bytes "bitecho-keybox-wrap-v1") 44)
                                    w-key (slice-bytes kn 0 32)
                                    w-nonce (slice-bytes kn 32 44)
                                    aad (keybox-aad-bytes norm-sub ep-k norm-m)
                                    ct (sealed/chacha-poly-seal w-key w-nonce epoch-master-key aad)
                                    idx (blinded-keybox-member-index norm-sub ep-k norm-m)]
                                (assoc acc idx {:eph-x25519-pub-hex (str/lower-case (basalt/bytes->hex (:public eph)))
                                                :mlkem768-ct-hex (str/lower-case (basalt/bytes->hex (:ciphertext enc)))
                                                :wrap-salt-hex (str/lower-case (basalt/bytes->hex wrap-salt))
                                                :wrapped-key-hex (str/lower-case (basalt/bytes->hex ct))}))))))))
                  {}
                  members)]
             (if (false? (:ok? wrapped))
               wrapped
               (let [base (cond-> {:bitecho/type :subnet/epoch-key-bundle
                                   :subnet-id norm-sub
                                   :key-epoch ep-k
                                   :min-key-epoch min-ep
                                   :reason r-kw
                                   :revoked-before-epoch rev-before
                                   :issued-epoch issued-n
                                   :stewards-mode mode-kw
                                   :member-keyboxes wrapped}
                            (some? norm-prev) (assoc :prev-bundle-cid norm-prev))]
                 (if (seq stewards)
                   (sign-epoch-keybox-bundle base stewards {:dsa-provider dsa-provider})
                   {:ok? true
                    :bundle base})))))))
     (catch #?(:clj Exception :cljs :default) _
       (fail-diag :keybox-seal-failed)))))

(defn open-epoch-keybox-bundle
  "Pure BIP B §6.2 hybrid X25519 + ML-KEM-768 epoch keybox opener (`T-ENC-4`).
   FAILS CLOSED BEFORE decapsulation unless `verify-epoch-keybox-bundle` succeeds against
   authorized stewards (`:trusted-stewards` / `:owner-pubkey` in `opts`). Legacy opt-in
   `:allow-unauthenticated-legacy?` MUST NEVER be enabled on production paths."
  ([bundle member-keys]
   (open-epoch-keybox-bundle bundle member-keys {} (pqc/default-mlkem768-provider)))
  ([bundle member-keys opts-or-kem]
   (if (map? opts-or-kem)
     (open-epoch-keybox-bundle bundle member-keys opts-or-kem (or (safe-get opts-or-kem :kem-provider) (pqc/default-mlkem768-provider)))
     (open-epoch-keybox-bundle bundle member-keys {} opts-or-kem)))
  ([bundle member-keys opts kem-provider]
   (try
     (cond
       (not (map? bundle))
       (fail-diag :keybox-unauthenticated {:detail :invalid-bundle-type})

       (not (map? member-keys))
       (fail-diag :keybox-open-failed {:detail :invalid-member-keys})

       (and (some? opts) (not (map? opts)))
       (fail-diag :keybox-unauthenticated {:detail :invalid-verify-opts})

       :else
       (let [auth-res (if (true? (safe-get opts :allow-unauthenticated-legacy?))
                        {:ok? true}
                        (verify-epoch-keybox-bundle bundle opts))]
         (if-not (:ok? auth-res)
           auth-res
           (let [norm-sub (normalize-subnet-id (safe-get bundle :subnet-id))
                 raw-ep (safe-get bundle :key-epoch)
                 raw-min (safe-get bundle :min-key-epoch)
                 ep-k (when (safe-int64? raw-ep) (long raw-ep))
                 min-ep (if (nil? raw-min) ep-k (when (safe-int64? raw-min) (long raw-min)))
                 norm-m (normalize-hex-id (safe-get member-keys :member-id))
                 x25519-priv (safe-get member-keys :x25519-priv)
                 mlkem768-dk (safe-get member-keys :mlkem768-dk)]
             (if-not (and norm-sub ep-k (pos? ep-k) min-ep (pos? min-ep))
               (fail-diag :keybox-open-failed {:detail :malformed-keybox-manifest})
               (let [idx (when norm-m (blinded-keybox-member-index norm-sub ep-k norm-m))
                     boxes (safe-get bundle :member-keyboxes)
                     entry (when (and idx (map? boxes)) (safe-get boxes idx))]
                 (if-not (map? entry)
                   (fail-diag :keybox-member-not-found {:subnet-id norm-sub :key-epoch ep-k})
                   (let [eph-hex (safe-get entry :eph-x25519-pub-hex)
                         kem-hex (safe-get entry :mlkem768-ct-hex)
                         salt-hex (safe-get entry :wrap-salt-hex)
                         wrap-hex (safe-get entry :wrapped-key-hex)]
                     (if-not (and (valid-even-hex? eph-hex)
                                  (valid-even-hex? kem-hex)
                                  (valid-even-hex? salt-hex)
                                  (valid-even-hex? wrap-hex))
                       (fail-diag :keybox-open-failed {:detail :malformed-entry-hex})
                       (let [eph-pub (basalt/hex->bytes (str/trim eph-hex))
                             kem-ct (basalt/hex->bytes (str/trim kem-hex))
                             wrap-salt (basalt/hex->bytes (str/trim salt-hex))
                             ct (basalt/hex->bytes (str/trim wrap-hex))
                             x-ss (sealed/x25519-shared-secret x25519-priv eph-pub)
                             dec-res (pqc/mlkem768-decapsulate kem-provider mlkem768-dk kem-ct)
                             ctx (keybox-context-id norm-sub ep-k norm-m)
                             comb (when (:ok? dec-res)
                                    (pqc/combine-hybrid-shared-secret x-ss (:shared-secret dec-res) ctx sealed/hkdf-sha256))]
                         (if-not (and (:ok? dec-res) (:ok? comb))
                           (fail-diag :keybox-open-failed {:detail :kem-or-combiner-failed})
                           (let [prk (sealed/hkdf-extract wrap-salt (:shared-secret comb))
                                 kn (sealed/hkdf-expand prk (fressian/utf8->bytes "bitecho-keybox-wrap-v1") 44)
                                 w-key (slice-bytes kn 0 32)
                                 w-nonce (slice-bytes kn 32 44)
                                 aad (keybox-aad-bytes norm-sub ep-k norm-m)
                                 mk (sealed/chacha-poly-open w-key w-nonce ct aad)]
                             (if (and (bytes? mk) (= 32 (fressian/count-bytes mk)))
                               {:ok? true
                                :epoch-master-key mk
                                :key-epoch ep-k
                                :min-key-epoch min-ep
                                :reason (or (safe-kw (safe-get bundle :reason)) :scheduled)
                                :bundle-cid (or (:bundle-cid auth-res) (keybox-bundle-cid bundle))
                                :subnet-id norm-sub}
                               (fail-diag :keybox-open-failed {:detail :aead-unwrap-failed}))))))))))))))
     (catch #?(:clj Exception :cljs :default) _
       (fail-diag :keybox-open-failed {:detail :decode-exception})))))

;; =============================================================================
;; 5. Bounded Replay Deduplication (BIP B §5.2 / T-ENC-6)
;; =============================================================================

(defn init-replay-dedup-state
  "Initializes bounded replay deduplication state for encrypted broadcasts."
  ([] (init-replay-dedup-state 1024))
  ([max-entries]
   {:seen #{}
    :order []
    :max-entries (max 1 (safe-long max-entries 1024))
    :diagnostics {:broadcast-duplicates-dropped 0}}))

(defn dedup-encrypted-broadcast
  "Deduplicates `[norm-sender seq sha256(ct)]` idempotently, emitting counted `:broadcast-duplicates-dropped`."
  [dedup-state envelope]
  (try
    (let [st (if (map? dedup-state) dedup-state (init-replay-dedup-state))]
      (if-not (map? envelope)
        {:duplicate? false
         :state st
         :diagnose {:effect :diagnose :reason :malformed-encrypted-broadcast}}
        (let [norm-sender (normalize-hex-id (safe-get envelope :sender))
              seq-n (safe-long (safe-get envelope :seq) 0)
              raw-ct (safe-get envelope :ciphertext-hex)
              ct-str (when (and (valid-even-hex? raw-ct)
                                (<= (count (str/trim (str raw-ct))) max-ciphertext-hex-chars))
                       (str/trim (str raw-ct)))
              ct-bytes (when ct-str
                         (try (basalt/hex->bytes ct-str) (catch #?(:clj Exception :cljs :default) _ nil)))
              ct-hash (if (bytes? ct-bytes)
                        (str/lower-case (basalt/bytes->hex (crypto/sha256 ct-bytes)))
                        (str raw-ct))
              k [norm-sender seq-n ct-hash]
              seen (or (safe-get st :seen) #{})]
          (if (contains? seen k)
            {:duplicate? true
             :state (update-in st [:diagnostics :broadcast-duplicates-dropped] (fnil inc 0))
             :diagnose {:effect :diagnose
                        :reason :broadcast-duplicates-dropped
                        :sender norm-sender
                        :seq seq-n}}
            (let [max-n (max 1 (safe-long (safe-get st :max-entries) 1024))
                  order0 (or (safe-get st :order) [])
                  order1 (conj (vec order0) k)
                  drop-n (max 0 (- (count order1) max-n))
                  evicted (when (pos? drop-n) (subvec order1 0 drop-n))
                  order2 (if (pos? drop-n) (subvec order1 drop-n) order1)
                  seen2 (if (pos? drop-n)
                          (conj (reduce disj seen evicted) k)
                          (conj seen k))]
              {:duplicate? false
               :state (assoc st :seen seen2 :order order2)
               :diagnose nil})))))
    (catch #?(:clj Exception :cljs :default) _
      {:duplicate? false
       :state dedup-state
       :diagnose {:effect :diagnose :reason :malformed-encrypted-broadcast}})))

;; =============================================================================
;; 6. Client Keyring Lifecycle, Grace-Epoch Purge & Bounded Fetch Guard (BIP B §5.2/§6.3)
;; =============================================================================

(defn init-keybox-keyring-state
  "Initializes pure Sans-IO per-subnet epoch keybox state + bounded fetch rate limiter."
  ([] (init-keybox-keyring-state nil))
  ([opts]
   (let [o (if (map? opts) opts {})
         grace-epochs (max 0 (safe-long (safe-get o :grace-epochs) 2))
         max-tracked (max 1 (safe-long (safe-get o :max-tracked-fetches) 256))
         win-ms (max 1 (safe-long (safe-get o :fetch-window-ms) 60000))
         max-per (max 1 (safe-long (safe-get o :max-fetches-per-epoch) 3))
         max-global (max 1 (safe-long (safe-get o :max-global-fetches) 32))]
     {:subnets {}
      :grace-epochs grace-epochs
      :fetch-attempts {}
      :fetch-order []
      :global-fetch-timestamps []
      :max-tracked-fetches max-tracked
      :fetch-window-ms win-ms
      :max-fetches-per-epoch max-per
      :max-global-fetches max-global
      :diagnostics {:keybox-purged-on-revocation 0
                    :keybox-fetch-rate-limited 0}})))

(defn apply-verified-keybox-bundle
  "Authenticates, decapsulates, and installs an epoch keybox into `keyring` fail-closed.
   - Enforces monotonic `:min-key-epoch` & optional `:expected-prev-cid` continuity.
   - On `:revocation` (or `min-key-epoch` bump), IMMEDIATELY purges ALL prior decrypt keys `< min-key-epoch`
     (including `:scheduled` grace-epoch keys, Lumen seq 859 #4) with counted `:keybox-purged-on-revocation`."
  [keyring bundle member-keys opts]
  (try
    (let [kr (if (map? keyring) keyring (init-keybox-keyring-state))]
      (cond
        (not (map? bundle))
        (assoc (fail-diag :keybox-unauthenticated {:detail :invalid-bundle-type}) :state kr)

        (and (some? opts) (not (map? opts)))
        (assoc (fail-diag :keybox-unauthenticated {:detail :invalid-verify-opts}) :state kr)

        :else
        (let [norm-sub (normalize-subnet-id (safe-get bundle :subnet-id))
              sub-st (or (when norm-sub (safe-get (safe-get kr :subnets) norm-sub))
                         {:min-key-epoch 1 :current-key-epoch 0 :last-bundle-cid nil :keys {}})
              cur-min (max 1 (safe-long (safe-get sub-st :min-key-epoch) 1))
              cur-ep (max 0 (safe-long (safe-get sub-st :current-key-epoch) 0))
              last-cid (safe-get sub-st :last-bundle-cid)
              base-opts (dissoc (or opts {}) :allow-unauthenticated-legacy?)
              eff-opts (cond-> (assoc base-opts :min-key-epoch cur-min)
                         (and (nil? (safe-get base-opts :expected-prev-cid)) (some? last-cid))
                         (assoc :expected-prev-cid last-cid))
              open-res (open-epoch-keybox-bundle bundle member-keys eff-opts)]
          (if-not (:ok? open-res)
            (assoc open-res :state kr)
            (let [ep-k (long (:key-epoch open-res))
                  b-min (long (:min-key-epoch open-res))
                  reason (:reason open-res)
                  next-min (max cur-min (if (= :revocation reason) (max ep-k b-min) b-min))
                  grace-n (max 0 (safe-long (safe-get kr :grace-epochs) 2))]
              (if (< ep-k next-min)
                (assoc (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch next-min})
                       :state kr)
                (let [prev-keys (or (safe-get sub-st :keys) {})
                      with-new (assoc prev-keys ep-k {:epoch-master-key (:epoch-master-key open-res)
                                                      :reason reason
                                                      :bundle-cid (:bundle-cid open-res)})
                      ;; Immediate purge on revocation OR when min-key-epoch advances (< next-min)
                      keep-fn (if (= :revocation reason)
                                (fn [k] (and (safe-int64? k) (>= (long k) ep-k)))
                                (let [min-keep (max next-min (- (max cur-ep ep-k) grace-n))]
                                  (fn [k] (and (safe-int64? k) (>= (long k) min-keep)))))
                      kept-keys (into {} (filter (fn [[k _]] (keep-fn k))) with-new)
                      purged-count (max 0 (- (count (keys prev-keys)) (count (filter #(contains? kept-keys %) (keys prev-keys)))))
                      new-sub {:min-key-epoch next-min
                               :current-key-epoch (max cur-ep ep-k)
                               :last-bundle-cid (:bundle-cid open-res)
                               :keys kept-keys}
                      next-kr (cond-> (assoc-in kr [:subnets norm-sub] new-sub)
                                (pos? purged-count)
                                (update-in [:diagnostics :keybox-purged-on-revocation] (fnil + 0) purged-count))]
                  {:ok? true
                   :state next-kr
                   :subnet-id norm-sub
                   :key-epoch ep-k
                   :min-key-epoch next-min
                   :purged-count purged-count
                   :effects (when (pos? purged-count)
                              [{:effect :diagnose
                                :reason :keybox-purged-on-revocation
                                :subnet-id norm-sub
                                :purged-count purged-count
                                :min-key-epoch next-min}])})))))))
    (catch #?(:clj Exception :cljs :default) _
      (assoc (fail-diag :keybox-unauthenticated {:detail :apply-exception}) :state keyring))))

(defn- norm-archival-pubkey
  [pk]
  (when-let [s (normalize-hex-id pk)]
    (cond
      (= 88 (count s)) (when (and (str/starts-with? s ed25519-spki-prefix-hex)
                                  (re-matches #"[0-9a-f]{88}" s))
                         s)
      (= 64 (count s)) (when (re-matches #"[0-9a-f]{64}" s)
                         (str ed25519-spki-prefix-hex s))
      (= (* 2 pqc/mldsa65-spki-pk-bytes) (count s))
      (when (and (str/starts-with? s principal/mldsa65-spki-prefix-hex)
                 (re-matches #"[0-9a-f]+" s))
        s)
      (= (* 2 pqc/mldsa65-pk-bytes) (count s))
      (when (re-matches #"[0-9a-f]+" s)
        (str principal/mldsa65-spki-prefix-hex s))
      :else nil)))

(defn- pqc-archival-pubkey?
  [pk]
  (boolean (when-let [n (norm-archival-pubkey pk)]
             (= (* 2 pqc/mldsa65-spki-pk-bytes) (count n)))))

(defn- verify-archival-tuple-sig
  [pk tuple sig require-pqc? dsa-provider]
  (let [norm-pk (norm-archival-pubkey pk)
        sig-b (principal/coerce-sig-bytes sig)]
    (cond
      (or (nil? norm-pk) (nil? sig-b)) false
      (pqc-archival-pubkey? norm-pk)
      (let [stripped (principal/strip-mldsa65-spki norm-pk)]
        (boolean
         (and (:ok? stripped)
              (= pqc/mldsa65-sig-bytes (fressian/count-bytes sig-b))
              (:ok? (pqc/mldsa65-verify (or dsa-provider (pqc/default-mldsa65-provider))
                                        (:bytes stripped)
                                        (crypto/canonical-signing-bytes tuple)
                                        sig-b)))))
      (true? require-pqc?) false
      :else (try (crypto/verify-canonical norm-pk tuple sig-b)
                 (catch #?(:clj Exception :cljs :default) _ false)))))

(defn- reader-authorized-by-subnet-policy?
  [subnet-policy norm-reader]
  (when (and (map? subnet-policy) norm-reader)
    (let [gate (safe-get subnet-policy :subnet/gate)
          path-acl (safe-get subnet-policy :subnet/path-acl)
          direct-set (concat (safe-get gate :gate/trust-anchors)
                             (safe-get gate :allowlist)
                             (safe-get subnet-policy :archival/readers))
          acl-signers (mapcat (fn [rule]
                                (let [p (safe-get rule :principal)]
                                  (concat (safe-get p :signers)
                                          (when-let [pk (safe-get p :pubkey)] [pk]))))
                              (or path-acl []))
          authorized (set (keep norm-archival-pubkey (concat direct-set acl-signers)))]
      (contains? authorized norm-reader))))

(defn- canonical-ptr-map-archival
  [pointer]
  (let [auth (normalize-hex-id (safe-get pointer :pointer/authority))
        sub (str (safe-get pointer :pointer/subnet))
        path (str (safe-get pointer :pointer/path))
        seq-num (safe-long (safe-get pointer :pointer/seq) 0)
        target (when-let [t (safe-get pointer :pointer/target)] (normalize-hex-id t))
        proof (or (safe-get pointer :pointer/proof) {:proof/type :self})
        raw-mode (safe-get pointer :pointer/mode)
        delta? (or (= raw-mode :delta) (= (str raw-mode) "delta"))]
    (cond-> {:pointer/authority auth
             :pointer/subnet sub
             :pointer/path path
             :pointer/seq seq-num
             :pointer/target target
             :pointer/proof proof}
      delta? (assoc :pointer/mode :delta
                    :pointer/prev-cid (normalize-hex-id (safe-get pointer :pointer/prev-cid))
                    :pointer/anchor-cid (normalize-hex-id (safe-get pointer :pointer/anchor-cid))
                    :pointer/chain-depth (safe-long (safe-get pointer :pointer/chain-depth) 0))
      (some? (safe-get pointer :pointer/leader-term))
      (assoc :pointer/leader-term (long (safe-get pointer :pointer/leader-term)))
      (some? (safe-get pointer :pointer/expires))
      (assoc :pointer/expires (long (safe-get pointer :pointer/expires)))
      (some? (safe-get pointer :pointer/issued-epoch))
      (assoc :pointer/issued-epoch (long (safe-get pointer :pointer/issued-epoch)))
      (some? (safe-get pointer :pointer/expires-epoch))
      (assoc :pointer/expires-epoch (long (safe-get pointer :pointer/expires-epoch))))))

(defn- sha256-prefixed-cid
  [prefix-byte payload-bytes]
  (let [pref #?(:clj (byte-array [prefix-byte])
                :cljs (js/Uint8Array. #js [prefix-byte]))
        combined (fressian/concat-bytes pref payload-bytes)]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 combined)))))

(defn- verify-archival-merkle-inclusion
  [mp expected-root expected-subnet expected-snap-cid]
  (let [ptr (safe-get mp :pointer)]
    (if-not (and (map? mp)
                 (= "bitecho-merkle-proof-v1" (safe-get mp :proof/version))
                 (map? ptr)
                 (= (normalize-subnet-id (safe-get mp :subnet-id)) expected-subnet)
                 (= (normalize-subnet-id (safe-get ptr :pointer/subnet)) expected-subnet)
                 (= (normalize-hex-id (safe-get ptr :pointer/target)) expected-snap-cid)
                 (string? (safe-get mp :root))
                 (= (normalize-hex-id (safe-get mp :root)) (normalize-hex-id expected-root))
                 (sequential? (safe-get mp :steps)))
      false
      (let [canon (canonical-ptr-map-archival ptr)
            psig (normalize-hex-id (safe-get ptr :pointer/sig))
            ptag (if (= :delta (:pointer/mode canon)) "bitecho-pointer-v2" "bitecho-pointer-v1")
            auth (norm-archival-pubkey (safe-get ptr :pointer/authority))
            sig-ok? (and auth psig (verify-archival-tuple-sig auth [ptag canon] psig false nil))
            leaf-hash (when sig-ok?
                        (sha256-prefixed-cid 0 (fressian/encode-canonical ["bitecho-merkle-leaf-v1" canon psig])))]
        (when (and sig-ok? (= leaf-hash (normalize-hex-id (safe-get mp :leaf-hash))))
          (let [fold (reduce (fn [cur step]
                               (if-not cur
                                 nil
                                 (let [h (normalize-hex-id (safe-get step :hash))
                                       pos (safe-get step :position)]
                                   (when (and h (contains? #{:left :right} pos))
                                     (let [[l r] (if (= pos :left) [h cur] [cur h])]
                                       (sha256-prefixed-cid 1 (fressian/encode-canonical ["bitecho-merkle-branch-v1" l r])))))))
                             leaf-hash
                             (safe-get mp :steps))]
            (= fold (normalize-hex-id expected-root))))))))

(defn- count-valid-archival-sigs
  [sigs allowed-pks tuple require-pqc? dsa-provider]
  (let [allowed (set (keep norm-archival-pubkey allowed-pks))]
    (count
     (reduce
      (fn [seen entry]
        (let [pk (norm-archival-pubkey (or (safe-get entry :pubkey) (when (vector? entry) (first entry))))
              sig (or (safe-get entry :sig) (when (vector? entry) (second entry)))]
          (if (and pk (contains? allowed pk) (not (contains? seen pk))
                   (verify-archival-tuple-sig pk tuple sig require-pqc? dsa-provider))
            (conj seen pk)
            seen)))
      #{}
      (cond
        (map? sigs) (mapv (fn [[k v]] {:pubkey k :sig v}) sigs)
        (sequential? sigs) sigs
        :else [])))))

(defn- archival-desc-core
  [desc]
  (dissoc desc
          :network-uri :network-genesis-cid :subnet-id
          :rotation-kind :committee-epoch :prev-descriptor-cid :candidate-pool-cid
          :signatures :descriptor-cid))

(defn- archival-desc-tuple
  [desc]
  ["bitecho-witness-committee-v1"
   (str (:network-uri desc))
   (normalize-hex-id (:network-genesis-cid desc))
   (str (:subnet-id desc))
   (:rotation-kind desc)
   (long (or (:committee-epoch desc) 0))
   (when-let [p (:prev-descriptor-cid desc)] (normalize-hex-id p))
   (normalize-hex-id (:candidate-pool-cid desc))
   (archival-desc-core desc)])

(defn- verify-archival-witness-chain-proof
  [norm-sub ep-k opts]
  (let [proof (safe-get opts :archival-proof)
        snap-cid (normalize-hex-id (safe-get opts :snapshot-cid))
        w-chain (safe-get opts :witness-chain)
        qc (safe-get opts :chain-state-qc)
        anchors (safe-get opts :trusted-root-anchors)
        rot (or (safe-get opts :rotation-anchor) (safe-get proof :rotation-anchor))
        wb (safe-get proof :witness-batch)
        qp (safe-get proof :quorum-proof)
        mp (safe-get proof :merkle-proof)
        req-pqc? (boolean (safe-get opts :require-pqc-identity?))
        dsa-prov (safe-get opts :dsa-provider)
        net-uri (str (or (safe-get anchors :network-uri) "devnet.bitecho.org"))
        raw-val (safe-get anchors :genesis-validator-committee)
        val-pks (vec (keep norm-archival-pubkey (if (map? raw-val) (safe-get raw-val :members) raw-val)))
        qc-ep (when (and (map? qc) (= :validator (safe-get qc :source)) (integer? (safe-get qc :epoch)))
                (long (safe-get qc :epoch)))
        req-qc (when (seq val-pks) (max 1 (long (Math/ceil (/ (* 2.0 (count val-pks)) 3.0)))))
        qc-valid? (and qc-ep (seq val-pks)
                       (>= (count-valid-archival-sigs
                            (safe-get qc :signatures) val-pks
                            ["bitecho-chain-state-qc-v1" net-uri qc-ep]
                            req-pqc? dsa-prov)
                           req-qc))]
    (if-not (and (map? proof) (string? snap-cid) (= 64 (count snap-cid))
                 (sequential? w-chain) (seq w-chain)
                 qc-valid?
                 (map? rot) (map? wb) (map? qp) (map? mp))
      false
      ;; Verify unbroken descriptor chain + locate matching historical committee C_hist
      (let [chain-ok
            (loop [rem (vec w-chain)
                   prev nil
                   verified []]
              (if (empty? rem)
                verified
                (let [d (first rem)
                      prev-cid (when prev (normalize-hex-id (safe-get prev :descriptor-cid)))
                      c-cid (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/encode-canonical (dissoc d :descriptor-cid)))))
                      d-min (long (or (safe-get d :min-key-epoch) 0))
                      prev-min (if prev (long (or (safe-get prev :min-key-epoch) 0)) 1)
                      v-from (long (or (safe-get d :valid-from-epoch) -1))
                      v-until (long (or (safe-get d :valid-until-epoch) -1))
                      d-ep (long (or (safe-get d :committee-epoch) -1))
                      q-th (long (or (safe-get d :quorum-threshold) 0))
                      dtuple (archival-desc-tuple d)
                      out-ok? (when prev
                                (>= (count-valid-archival-sigs
                                     (safe-get d :signatures) (map :pubkey (safe-get prev :committee))
                                     dtuple req-pqc? dsa-prov)
                                    (long (safe-get prev :quorum-threshold))))
                      val-ok? (>= (count-valid-archival-sigs
                                   (safe-get d :signatures) val-pks
                                   dtuple req-pqc? dsa-prov)
                                  req-qc)]
                  (when (and (map? d)
                             (= "bitecho.witness-committee-descriptor/v1" (safe-get d :schema))
                             (= (normalize-subnet-id (safe-get d :subnet-id)) norm-sub)
                             (>= d-ep 1)
                             (<= 0 v-from v-until)
                             (<= (- v-until v-from) 128)
                             (>= d-min prev-min)
                             (pos? q-th)
                             (= c-cid (normalize-hex-id (safe-get d :descriptor-cid)))
                             (or (nil? prev)
                                 (and (> d-ep (long (safe-get prev :committee-epoch)))
                                      (= (normalize-hex-id (safe-get d :prev-descriptor-cid)) prev-cid)))
                             (or out-ok? val-ok?))
                    (recur (rest rem) d (conj verified d))))))
            w-ep (when (integer? (safe-get wb :witness-epoch)) (long (safe-get wb :witness-epoch)))
            m-root (normalize-hex-id (safe-get wb :merkle-root))
            rot-dcid (normalize-hex-id (safe-get rot :descriptor-cid))
            c-hist (when (and chain-ok w-ep m-root rot-dcid)
                     (first (filter (fn [d]
                                      (and (= rot-dcid (normalize-hex-id (safe-get d :descriptor-cid)))
                                           (<= (long (safe-get d :valid-from-epoch)) w-ep (long (safe-get d :valid-until-epoch)))))
                                    chain-ok)))]
        (when (and c-hist
                   (<= w-ep (+ qc-ep 2))
                   (= (safe-get rot :min-key-epoch) (safe-get c-hist :min-key-epoch))
                   (= (safe-get rot :valid-from-epoch) (safe-get c-hist :valid-from-epoch))
                   (= (safe-get rot :valid-until-epoch) (safe-get c-hist :valid-until-epoch))
                   (>= ep-k (long (safe-get c-hist :min-key-epoch)))
                   (<= (count (or (safe-get qp :signatures) [])) (+ (long (safe-get c-hist :quorum-threshold)) 2))
                   (>= (count-valid-archival-sigs
                        (safe-get qp :signatures)
                        (map :pubkey (safe-get c-hist :committee))
                        ["bitecho-subnet-merkle-witness-v1" norm-sub w-ep m-root]
                        req-pqc? dsa-prov)
                       (long (safe-get c-hist :quorum-threshold)))
                   (verify-archival-merkle-inclusion mp m-root norm-sub snap-cid))
          true)))))

(def ^:const max-entitlement-epoch-span
  "Maximum inclusive epoch span permitted on archival `:reader-entitlement` grants (`Axiom L2`)."
  512)

(defn resolve-decrypt-epoch-key
  "Resolves the 32-byte `epoch-master-key` for `(subnet-id, key-epoch)` from `keyring`.
   - 3-arity (`:allow-historical-epochs? false` default): strict live lookup in `[:subnets norm-sub :keys]`;
     rejects malformed inputs and revoked epochs `< min-key-epoch` (`:encrypted-broadcast-epoch-revoked`).
   - 4-arity (opt-in `BIP-050 Wave 1b`): when `:allow-historical-epochs? true`, verifies signed
     `:reader-entitlement` (`0 < from-ep <= to-ep`, span `<= max-entitlement-epoch-span` (`512`) or tighter
     `:max-entitlement-epoch-span`, optional `:expires-at-epoch >= chain-state-qc :epoch`) + `:subnet-policy` ACL
     (`:forbidden-archival-keybox` if unauthorized; paid `vault-spend-dac` alone is never sufficient), always
     executes non-backdating `verify-archival-witness-chain-proof` (`:unwitnessed-historical-snapshot`), and reads
     strictly from isolated `[:archival-keyboxes norm-sub ep-k]`.
   - Trust boundary (`Axiom L1`): `:archival-keyboxes`, `:subnet-policy`, `:trusted-root-anchors`, and
     `:max-entitlement-epoch-span` MUST be local shell/governance-authenticated inputs, never client-supplied."
  ([keyring subnet-id key-epoch]
   (try
     (let [norm-sub (normalize-subnet-id subnet-id)]
       (cond
         (nil? norm-sub) (fail-diag :invalid-subnet-id)
         (not (and (safe-int64? key-epoch) (pos? (long key-epoch))))
         (fail-diag :malformed-encrypted-broadcast)

         :else
         (let [ep-k (long key-epoch)
               sub-st (when (map? keyring) (safe-get (safe-get keyring :subnets) norm-sub))
               min-ep (max 1 (safe-long (safe-get sub-st :min-key-epoch) 1))
               keys-map (safe-get sub-st :keys)
               entry (when (map? keys-map) (safe-get keys-map ep-k))]
           (cond
             (< ep-k min-ep)
             (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch min-ep})

             (not (and (map? entry) (bytes? (safe-get entry :epoch-master-key))))
             (fail-diag :encrypted-broadcast-decrypt-failed {:detail :missing-epoch-key :subnet-id norm-sub :key-epoch ep-k})

             :else
             {:ok? true :epoch-master-key (safe-get entry :epoch-master-key) :min-key-epoch min-ep}))))
     (catch #?(:clj Exception :cljs :default) _
       (fail-diag :malformed-encrypted-broadcast))))
  ([keyring subnet-id key-epoch opts]
   (if-not (true? (safe-get opts :allow-historical-epochs?))
     (resolve-decrypt-epoch-key keyring subnet-id key-epoch)
     (try
       (let [norm-sub (normalize-subnet-id subnet-id)]
         (cond
           (nil? norm-sub) (fail-diag :invalid-subnet-id)
           (not (and (safe-int64? key-epoch) (pos? (long key-epoch))))
           (fail-diag :malformed-encrypted-broadcast)

           :else
           (let [ep-k (long key-epoch)
                 ent (safe-get opts :reader-entitlement)
                 sub-pol (safe-get opts :subnet-policy)
                 req-pqc? (boolean (safe-get opts :require-pqc-identity?))
                 dsa-prov (safe-get opts :dsa-provider)
                 ent-sub (normalize-subnet-id (safe-get ent :subnet-id))
                 reader-pk (norm-archival-pubkey (safe-get ent :reader-pubkey))
                 ep-range (safe-get ent :epoch-range)
                 from-ep (when (and (vector? ep-range) (= 2 (count ep-range)) (safe-int64? (first ep-range)))
                           (long (first ep-range)))
                 to-ep (when (and (vector? ep-range) (= 2 (count ep-range)) (safe-int64? (second ep-range)))
                         (long (second ep-range)))
                 req-span (safe-get opts :max-entitlement-epoch-span)
                 eff-max-span (if (safe-int64? req-span)
                                (max 1 (min max-entitlement-epoch-span (long req-span)))
                                max-entitlement-epoch-span)
                 has-exp? (and (map? ent) (contains? ent :expires-at-epoch))
                 exp-ep (when has-exp? (safe-get ent :expires-at-epoch))
                 qc-ep (safe-get (safe-get opts :chain-state-qc) :epoch)
                 exp-ok? (if-not has-exp?
                           true
                           (and (safe-int64? exp-ep)
                                (pos? (long exp-ep))
                                (safe-int64? qc-ep)
                                (<= (long qc-ep) (long exp-ep))))
                 nonce (safe-get ent :nonce)
                 ent-sig (safe-get ent :sig)
                 ent-tuple (when (and ent-sub reader-pk from-ep to-ep
                                      (or (not has-exp?) (safe-int64? exp-ep))
                                      (string? nonce) (not (str/blank? nonce)))
                             (cond-> ["bitecho-archival-decrypt-v1" ent-sub reader-pk from-ep to-ep nonce]
                               has-exp? (conj (long exp-ep))))
                 ent-ok? (and ent-tuple
                              (= ent-sub norm-sub)
                              (pos? from-ep)
                              (<= from-ep to-ep)
                              (<= (inc (- to-ep from-ep)) eff-max-span)
                              (<= from-ep ep-k to-ep)
                              exp-ok?
                              (verify-archival-tuple-sig reader-pk ent-tuple ent-sig req-pqc? dsa-prov)
                              (reader-authorized-by-subnet-policy? sub-pol reader-pk))]
             (if-not ent-ok?
               (fail-diag :forbidden-archival-keybox {:subnet-id norm-sub :key-epoch ep-k})
               (let [witness-ok? (true? (verify-archival-witness-chain-proof norm-sub ep-k opts))]
                 (if-not witness-ok?
                   (fail-diag :unwitnessed-historical-snapshot {:subnet-id norm-sub :key-epoch ep-k})
                   (let [arch-map (or (safe-get opts :archival-keyboxes)
                                      (safe-get keyring :archival-keyboxes))
                         arch-sub (when (map? arch-map) (safe-get arch-map norm-sub))
                         entry (when (map? arch-sub) (safe-get arch-sub ep-k))
                         mk (when (map? entry) (safe-get entry :epoch-master-key))]
                     (if (and (bytes? mk) (= 32 (fressian/count-bytes mk)))
                       {:ok? true
                        :epoch-master-key mk
                        :archival? true
                        :key-epoch ep-k}
                       (fail-diag :encrypted-broadcast-decrypt-failed
                                  {:detail (if (true? (safe-get opts :ephemeral-node?))
                                             :ephemeral-archival-disabled
                                             :missing-archival-epoch-key)
                                   :subnet-id norm-sub
                                   :key-epoch ep-k})))))))))
       (catch #?(:clj Exception :cljs :default) _
         (fail-diag :malformed-encrypted-broadcast))))))

(defn admit-keybox-fetch
  "Bounded future-key-epoch `bundle.edn` fetch gate (`Lumen seq 859` #2, `T-ENC-2`).
   Rejects unverified outer envelopes (`outer-verified? false`) BEFORE touching rate state,
   clamps rate/capacity opts `>= 1`, and enforces BOTH per-`[norm-subnet-id key-epoch]` cap
   and global sliding-window budget (`:max-global-fetches`) so epoch-rotation cannot amplify fetches."
  ([keyring subnet-id key-epoch outer-verified? now-ms]
   (admit-keybox-fetch keyring subnet-id key-epoch outer-verified? now-ms nil))
  ([keyring subnet-id key-epoch outer-verified? now-ms opts]
   (try
     (let [kr (if (map? keyring) keyring (init-keybox-keyring-state))]
       (cond
         (not (true? outer-verified?))
         (assoc (fail-diag :broadcast-sig-invalid {:subnet-id (normalize-subnet-id subnet-id)})
                :admitted? false
                :state kr)

         (and (some? opts) (not (map? opts)))
         (assoc (fail-diag :malformed-encrypted-broadcast) :admitted? false :state kr)

         (not (or (nil? now-ms) (and (safe-int64? now-ms) (>= (long now-ms) 0))))
         (assoc (fail-diag :malformed-encrypted-broadcast) :admitted? false :state kr)

         :else
         (let [norm-sub (normalize-subnet-id subnet-id)
               ep-k (when (safe-int64? key-epoch) (long key-epoch))
               sub-st (when norm-sub (safe-get (safe-get kr :subnets) norm-sub))
               min-ep (max 1 (safe-long (safe-get sub-st :min-key-epoch) 1))]
           (cond
             (or (nil? norm-sub) (nil? ep-k) (<= ep-k 0))
             (assoc (fail-diag :malformed-encrypted-broadcast) :admitted? false :state kr)

             (< ep-k min-ep)
             (assoc (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch min-ep})
                    :admitted? false
                    :state kr)

             :else
             (let [t (safe-long now-ms 0)
                   win-ms (max 1 (safe-long (or (safe-get opts :fetch-window-ms)
                                                (safe-get kr :fetch-window-ms))
                                            60000))
                   max-per (max 1 (safe-long (or (safe-get opts :max-fetches-per-epoch)
                                                 (safe-get kr :max-fetches-per-epoch))
                                             3))
                   max-tracked (max 1 (safe-long (or (safe-get opts :max-tracked-fetches)
                                                     (safe-get kr :max-tracked-fetches))
                                                 256))
                   max-global (max 1 (safe-long (or (safe-get opts :max-global-fetches)
                                                    (safe-get kr :max-global-fetches))
                                                32))
                   k [norm-sub ep-k]
                   attempts-map (or (safe-get kr :fetch-attempts) {})
                   recent (filterv #(and (safe-int64? %) (> (long %) (- t win-ms)))
                                   (or (safe-get attempts-map k) []))
                   global-recent (filterv #(and (safe-int64? %) (> (long %) (- t win-ms)))
                                          (or (safe-get kr :global-fetch-timestamps) []))
                   per-exceeded? (>= (count recent) max-per)
                   global-exceeded? (>= (count global-recent) max-global)]
               (if (or per-exceeded? global-exceeded?)
                 (let [diag {:effect :diagnose
                             :reason :keybox-fetch-rate-limited
                             :subnet-id norm-sub
                             :key-epoch ep-k
                             :scope (if global-exceeded? :global :per-epoch)
                             :now-ms t}
                       st' (update-in kr [:diagnostics :keybox-fetch-rate-limited] (fnil inc 0))]
                   {:ok? false
                    :admitted? false
                    :error :keybox-fetch-rate-limited
                    :diagnose diag
                    :state st'})
                 (let [updated-recent (conj recent t)
                       updated-global (conj global-recent t)
                       old-order (or (safe-get kr :fetch-order) [])
                       order1 (if (contains? attempts-map k)
                                (conj (filterv #(not= % k) old-order) k)
                                (conj (vec old-order) k))
                       drop-n (max 0 (- (count order1) max-tracked))
                       evicted (when (pos? drop-n) (subvec order1 0 drop-n))
                       order2 (if (pos? drop-n) (subvec order1 drop-n) order1)
                       base-attempts (assoc attempts-map k updated-recent)
                       attempts2 (if (seq evicted) (apply dissoc base-attempts evicted) base-attempts)]
                   {:ok? true
                    :admitted? true
                    :state (assoc kr
                                  :fetch-attempts attempts2
                                  :fetch-order order2
                                  :global-fetch-timestamps updated-global)})))))))
     (catch #?(:clj Exception :cljs :default) _
       (assoc (fail-diag :malformed-encrypted-broadcast) :admitted? false :state keyring)))))
