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

(defn- normalize-subnet-id [s]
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
  (if-not (map? kem-keys)
    (fail-diag :invalid-kem-keys)
    (let [kseq (:kem/seq kem-keys)
          kalg (:kem/alg kem-keys)
          xres (strip-x25519-pub-spki (:x25519-pub kem-keys))
          kres (strip-mlkem768-ek-spki (:mlkem768-ek kem-keys))]
      (cond
        (not (and (integer? kseq) (pos? (long kseq))))
        (fail-diag :invalid-kem-keys {:field :kem/seq :kem/seq kseq})

        (not= hybrid-kem-keys-alg kalg)
        (fail-diag :pqc-suite-required {:field :kem/alg :kem/alg kalg})

        (not (:ok? xres)) xres
        (not (:ok? kres)) kres

        :else
        {:ok? true
         :kem-keys {:kem/seq (long kseq)
                    :kem/alg hybrid-kem-keys-alg
                    :x25519-pub (:hex xres)
                    :x25519-pub-bytes (:bytes xres)
                    :mlkem768-ek (:hex kres)
                    :mlkem768-ek-bytes (:bytes kres)}}))))

(defn validate-kem-keys-transition
  "Validates a member static `:kem-keys` update against optional `prev-kem-seq`, enforcing monotonic `:kem/seq`."
  [prev-kem-seq next-kem-keys]
  (let [v (validate-kem-keys next-kem-keys)]
    (if-not (:ok? v)
      v
      (let [new-seq (get-in v [:kem-keys :kem/seq])]
        (if (and (integer? prev-kem-seq) (<= new-seq (long prev-kem-seq)))
          (fail-diag :stale-kem-seq {:prev-seq (long prev-kem-seq) :new-seq new-seq})
          v)))))

(defn validate-confidentiality-policy
  "Pure BIP B §2.1 policy validator (`T-ENC-3`).
   - Private/Circle subnets (`config/private-by-default-subnet?` or `:permissioned? true`) cannot declare
     `:public-cleartext` without explicit `:confidentiality/governance-override? true`.
   - `:encrypted-members` requires a supported BIP-047 hybrid PQC suite (`supported-hybrid-suites`)
     and positive `:confidentiality/min-key-epoch` -> `:pqc-suite-required`."
  ([subnet-id policy]
   (validate-confidentiality-policy subnet-id policy nil))
  ([subnet-id policy {:keys [permissioned?]}]
   (let [norm-sub (normalize-subnet-id subnet-id)
         private-sub? (boolean (or permissioned? (and norm-sub (config/private-by-default-subnet? norm-sub))))
         mode (or (:confidentiality/mode policy)
                  (if private-sub?
                    :encrypted-members
                    :public-cleartext))
         cipher (:confidentiality/cipher policy)
         min-ep (long (or (:confidentiality/min-key-epoch policy) 1))]
     (cond
       (nil? norm-sub)
       (fail-diag :invalid-subnet-id {:subnet-id subnet-id})

       (and (= :public-cleartext mode)
            private-sub?
            (not (:confidentiality/governance-override? policy)))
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
       (fail-diag :invalid-confidentiality-mode {:subnet-id norm-sub :mode mode})))))

(defn check-broadcast-confidentiality
  "Pure BIP B §2.1 / §6.3 ingress gate (`T-ENC-3`, `T-ENC-4`):
   - Rejects cleartext `:p2p-broadcast` when `:confidentiality/mode :encrypted-members` and
     `:confidentiality/reject-cleartext? true` -> `:cleartext-rejected-on-encrypted-subnet`.
   - Rejects `:p2p-encrypted-broadcast` with `key-epoch < min-key-epoch` -> `:encrypted-broadcast-epoch-revoked`."
  [policy envelope]
  (let [mode (:confidentiality/mode policy)
        reject-clear? (boolean (:confidentiality/reject-cleartext? policy))
        min-ep (long (or (:confidentiality/min-key-epoch policy) 1))
        btype (keyword (or (:bitecho/type envelope) (:type envelope)))]
    (cond
      (and (= :encrypted-members mode)
           reject-clear?
           (= :p2p-broadcast btype))
      (fail-diag :cleartext-rejected-on-encrypted-subnet
                 {:subnet-id (:subnet-id envelope)})

      (and (= :encrypted-members mode)
           (= :p2p-encrypted-broadcast btype)
           (< (long (or (:key-epoch envelope) 0)) min-ep))
      (fail-diag :encrypted-broadcast-epoch-revoked
                 {:subnet-id (:subnet-id envelope)
                  :key-epoch (:key-epoch envelope)
                  :min-key-epoch min-ep})

      :else
      {:ok? true})))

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
  (let [n (long framed-len)]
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
  (let [salt (crypto/sha256 (fressian/utf8->bytes norm-subnet-id))
        info (fressian/utf8->bytes (str "bitecho-bcast-sender-v1|" norm-sender "|" (long key-epoch)))]
    (sealed/hkdf-sha256 epoch-master-key salt info 32)))

(defn derive-message-key-and-nonce
  "Step 2 HKDF-SHA256: derives single-use 32-byte AEAD key + 12-byte nonce from `sender-epoch-key` and `msg-salt`."
  [sender-epoch-key msg-salt norm-suite-id sender-seq]
  (let [prk (sealed/hkdf-extract msg-salt sender-epoch-key)
        info (fressian/utf8->bytes (str "bitecho-bcast-msg-v1|" norm-suite-id "|" (long sender-seq)))
        kn (sealed/hkdf-expand prk info 44)]
    {:msg-key (slice-bytes kn 0 32)
     :msg-nonce (slice-bytes kn 32 44)}))

(defn canonical-aad-bytes
  "Canonical Fressian AEAD Associated Data binding subnet, key-epoch, sender, seq, salt, and suite."
  [norm-subnet-id key-epoch norm-sender sender-seq msg-salt-hex norm-suite-id]
  (fressian/encode-canonical
   ["bitecho-bcast-enc-aad-v1"
    norm-subnet-id
    (long key-epoch)
    norm-sender
    (long sender-seq)
    msg-salt-hex
    norm-suite-id]))

(defn canonical-sig-tuple
  "Canonical Encrypt-Then-Sign signing tuple binding outer metadata and `sha256(ciphertext-bytes)`."
  [{:keys [subnet-id key-epoch suite-id sender seq msg-salt-hex ciphertext-hex burn-amount epoch dac]}]
  (let [ct-str (when (valid-even-hex? ciphertext-hex) (str/trim (str ciphertext-hex)))
        ct-bytes (when ct-str
                   (try (basalt/hex->bytes ct-str) (catch #?(:clj Exception :cljs :default) _ nil)))
        ct-hash (when (bytes? ct-bytes) (str/lower-case (basalt/bytes->hex (crypto/sha256 ct-bytes))))
        dac-id (when (map? dac) (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id") ""))]
    ["bitecho-bcast-enc-sig-v1"
     (normalize-subnet-id subnet-id)
     (long (or key-epoch 0))
     (str suite-id)
     (normalize-hex-id sender)
     (long (or seq 0))
     (normalize-hex-id msg-salt-hex)
     (or ct-hash "")
     (long (or burn-amount 0))
     (long (or epoch 0))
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
  ([envelope {:keys [require-pqc? require-pqc-identity? pinned-mldsa65-pk dsa-provider]}]
   (try
     (if-not (map? envelope)
       (fail-diag :malformed-encrypted-broadcast)
       (let [req-pqc? (boolean (or require-pqc? require-pqc-identity?))
             raw-sender (normalize-hex-id (:sender envelope))
             echp-sender? (boolean (and raw-sender (str/starts-with? raw-sender "echp1")))
             pproof (:principal-proof envelope)
             raw-alg (normalize-sig-alg (:sig-alg envelope))
             eff-alg (or raw-alg
                         (when (map? pproof) (normalize-sig-alg (:signer-alg pproof)))
                         (if echp-sender? :mldsa65 :ed25519))
             dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))]
         (cond
           (nil? raw-sender)
           (fail-diag :malformed-encrypted-broadcast)

           (not (contains? supported-envelope-sig-algs eff-alg))
           (fail-diag :pqc-unsupported-sig-alg {:sig-alg (:sig-alg envelope)})

           (and (or req-pqc? echp-sender?) (not (contains? pqc-envelope-sig-algs eff-alg)))
           (fail-diag :pqc-sig-required {:sig-alg eff-alg :sender raw-sender})

           (not (valid-even-hex? (:ciphertext-hex envelope)))
           (fail-diag :malformed-encrypted-broadcast)

           :else
           (let [tuple (canonical-sig-tuple envelope)
                 canon-bytes (crypto/canonical-signing-bytes tuple)
                 allow-v0? (and (not req-pqc?) (not echp-sender?))]
             (cond
               (map? pproof)
               (let [proof-alg (normalize-sig-alg (:signer-alg pproof))]
                 (cond
                   (and (some? raw-alg) (not= raw-alg proof-alg))
                   (fail-diag :broadcast-sig-invalid {:detail :sig-alg-mismatch :sig-alg raw-alg :proof-alg proof-alg})

                   (and pinned-mldsa65-pk (= :mldsa65 proof-alg)
                        (let [pin-s (principal/strip-mldsa65-spki pinned-mldsa65-pk)
                              pk-s (principal/strip-mldsa65-spki (:signer-pk pproof))]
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
                     sig-hex (normalize-hex-id (:signature envelope))
                     sig-bytes (when (valid-even-hex? sig-hex) (basalt/hex->bytes sig-hex))
                     ed-ok? (and (:ok? ed-res) (bytes? sig-bytes)
                                 (crypto/verify-canonical (:bytes ed-res) tuple sig-bytes))
                     raw-dsa-pk (normalize-hex-id (:mldsa65-pk envelope))
                     dsa-strip (when raw-dsa-pk (principal/strip-mldsa65-spki raw-dsa-pk))
                     pin-strip (when pinned-mldsa65-pk (principal/strip-mldsa65-spki pinned-mldsa65-pk))
                     pin-mismatch? (and pinned-mldsa65-pk
                                        (or (not (:ok? pin-strip))
                                            (not (:ok? dsa-strip))
                                            (not (bytes-equal? (:bytes pin-strip) (:bytes dsa-strip)))))
                     pk-sig-hex (normalize-hex-id (:mldsa65-pk-sig envelope))
                     dsa-sig-hex (normalize-hex-id (:mldsa65-sig envelope))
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
                     sig-hex (normalize-hex-id (:signature envelope))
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
  [{:keys [subnet-id key-epoch suite-id sender privkey seq text epoch burn-amount meta dac
           epoch-master-key msg-salt sig-alg mldsa65-pk mldsa65-sk mldsa65-pk-sig
           principal-signer require-pqc? dsa-provider]}]
  (let [norm-sub (normalize-subnet-id subnet-id)
        norm-sender (normalize-hex-id sender)
        norm-suite (or suite-id mti-cipher-suite)
        ep-k (long (or key-epoch 0))
        seq-n (long (or seq 0))
        chain-ep (long (or epoch 0))
        burn-n (long (or burn-amount 0))
        echp-sender? (boolean (and norm-sender (str/starts-with? norm-sender "echp1")))
        eff-alg (or (normalize-sig-alg sig-alg)
                    (normalize-sig-alg (:signer-alg principal-signer))
                    (if echp-sender? :mldsa65 :ed25519))
        dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))]
    (cond
      (nil? norm-sub) (fail-diag :invalid-subnet-id)
      (nil? norm-sender) (fail-diag :invalid-sender)
      (<= ep-k 0) (fail-diag :invalid-key-epoch)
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
                        (some? meta) (assoc :meta meta))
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
                         {:ok? true :proof (:principal-proof principal-signer)}
                         (principal/sign-principal-proof
                          (assoc principal-signer :signer-alg eff-alg :context :tx)
                          canon-bytes dsa-prov))]
                (if-not (and (:ok? pr) (map? (:proof pr)))
                  (if (false? (:ok? pr)) pr (fail-diag :pqc-dsa-invalid-key))
                  {:ok? true
                   :envelope (assoc base-env
                                    :principal-proof (:proof pr)
                                    :signature (or (when (bytes? (:sig (:proof pr)))
                                                     (str/lower-case (basalt/bytes->hex (:sig (:proof pr)))))
                                                   (when (string? (:sig (:proof pr)))
                                                     (str/lower-case (:sig (:proof pr))))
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

(defn open-subnet-broadcast
  "Pure BIP B §5.2 fail-closed verifier & decryptor (`T-ENC-1`, `T-ENC-2`, `T-ENC-4`).
   STRICT ORDER:
   1. Validate outer shape, integer fields, ciphertext hex cap (`<= max-ciphertext-hex-chars`),
      hybrid suite, `key-epoch >= min-key-epoch`, outer `:sig-alg` / `--require-pqc`, and outer `:signature`
      BEFORE invoking `:key-resolver` or AEAD decryption.
   2. Derive per-message key/nonce, AEAD-open with canonical AAD, unpad, exact canonical decode,
      and assert inner `subnet-id`, `sender`, and `seq` match outer envelope.
   Never throws on malformed input (Axiom M2)."
  [envelope {:keys [epoch-master-key key-resolver min-key-epoch] :as opts}]
  (try
    (let [norm-sub (when (map? envelope) (normalize-subnet-id (:subnet-id envelope)))
          norm-sender (when (map? envelope) (normalize-hex-id (:sender envelope)))
          norm-suite (when (map? envelope) (:suite-id envelope))
          raw-ep (when (map? envelope) (:key-epoch envelope))
          raw-seq (when (map? envelope) (:seq envelope))
          min-ep (if (integer? min-key-epoch) (long min-key-epoch) 1)
          salt-hex (when (map? envelope) (normalize-hex-id (:msg-salt-hex envelope)))
          ct-hex (when (map? envelope) (normalize-hex-id (:ciphertext-hex envelope)))]
      (cond
        (or (not (map? envelope))
            (not= :p2p-encrypted-broadcast (keyword (or (:bitecho/type envelope) (:type envelope))))
            (nil? norm-sub) (nil? norm-sender) (nil? salt-hex) (nil? ct-hex)
            (not (integer? raw-ep)) (not (integer? raw-seq))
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
                                              (bytes-equal? raw (fressian/encode-canonical inner)))]
                              (if-not (and exact?
                                           (= :p2p-encrypted-broadcast-inner (:bitecho/type inner))
                                           (= norm-sub (:subnet-id inner))
                                           (= norm-sender (:sender inner))
                                           (= seq-n (long (or (:seq inner) -1))))
                                (fail-diag :encrypted-broadcast-decrypt-failed {:detail :inner-outer-mismatch})
                                {:ok? true :inner inner}))))))))))))))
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
     (fressian/utf8->bytes (str norm-subnet-id "|" (long key-epoch) "|" norm-member-id))))))

(defn- keybox-context-id
  "Pinned BIP B r2 `context_id` for `pqc/combine-hybrid-shared-secret`."
  [norm-subnet-id key-epoch norm-member-id]
  (str "bitecho-keybox-v1|" norm-subnet-id "|" (long key-epoch) "|" norm-member-id))

(defn- keybox-aad-bytes
  [norm-subnet-id key-epoch norm-member-id]
  (fressian/encode-canonical
   ["bitecho-subnet-keybox-v1" norm-subnet-id (long key-epoch) norm-member-id]))

(defn canonical-keybox-manifest-tuple
  "Domain-separated canonical signing tuple for `:subnet/epoch-key-bundle` manifests (Axiom M1).
   Binds subnet, epochs, reason, revocation monotonicity, prev-bundle CID, steward mode, and
   `sha256(encode-canonical(:member-keyboxes))`."
  [bundle]
  (let [member-boxes (or (:member-keyboxes bundle) {})
        boxes-cid (str/lower-case
                   (basalt/bytes->hex
                    (crypto/sha256 (fressian/encode-canonical member-boxes))))]
    ["bitecho-subnet-keybox-manifest-v1"
     (normalize-subnet-id (:subnet-id bundle))
     (long (or (:key-epoch bundle) 0))
     (long (or (:min-key-epoch bundle) 0))
     (keyword (or (:reason bundle) :scheduled))
     (long (or (:revoked-before-epoch bundle) 0))
     (str/lower-case (str (or (:prev-bundle-cid bundle) "")))
     (long (or (:issued-epoch bundle) 0))
     (keyword (or (:stewards-mode bundle) :governance-multisig))
     boxes-cid]))

(defn keybox-bundle-cid
  "Computes the deterministic 64-char SHA-256 CID of an epoch keybox manifest excluding `:steward-signatures`."
  [bundle]
  (str/lower-case
   (basalt/bytes->hex
    (crypto/sha256 (fressian/encode-canonical (dissoc bundle :steward-signatures))))))

(defn sign-epoch-keybox-bundle
  "Co-signs a `:subnet/epoch-key-bundle` manifest with `stewards` (preserving existing `:steward-signatures`).
   Each steward signer map is either:
   - Classical Ed25519: `{:signer-id <64|88-hex> :privkey <sk-bytes|hex>}`
   - PQC / Principal proof (`:mldsa65`, `:hybrid-ed25519-mldsa65`, `:multisig-mldsa65`):
     `{:signer-id <echp1...> :signer-alg <kw> :signer-pk <pk> :signer-sk <sk>}` (optional `:principal-proof` pass-through)."
  ([bundle stewards]
   (sign-epoch-keybox-bundle bundle stewards nil))
  ([bundle stewards opts]
   (let [tuple (canonical-keybox-manifest-tuple bundle)
         canon-bytes (crypto/canonical-signing-bytes tuple)
         dsa-provider (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
         existing (or (:steward-signatures bundle) {})
         res (reduce
              (fn [acc s]
                (let [norm-id (normalize-steward-id (or (:signer-id s) (:pubkey s) (:principal-id s)))]
                  (cond
                    (nil? norm-id)
                    (reduced [::sign-error (fail-diag :invalid-steward-signer)])

                    (map? (:principal-proof s))
                    (assoc acc norm-id (:principal-proof s))

                    (contains? pqc-envelope-sig-algs (normalize-sig-alg (:signer-alg s)))
                    (let [pr (principal/sign-principal-proof
                              {:signer-alg (normalize-sig-alg (:signer-alg s))
                               :signer-pk (:signer-pk s)
                               :signer-sk (:signer-sk s)
                               :context :pointer}
                              canon-bytes
                              dsa-provider)]
                      (if-not (:ok? pr)
                        (reduced [::sign-error pr])
                        (assoc acc norm-id (:proof pr))))

                    (some? (:privkey s))
                    (let [sig-b (crypto/sign-canonical (:privkey s) tuple)]
                      (assoc acc norm-id (str/lower-case (if (string? sig-b) sig-b (basalt/bytes->hex sig-b)))))

                    :else
                    (reduced [::sign-error (fail-diag :invalid-steward-signer {:signer-id norm-id})]))))
              (into {} existing)
              stewards)]
     (if (and (vector? res) (= ::sign-error (first res)))
       (second res)
       {:ok? true
        :bundle (assoc bundle :steward-signatures res)}))))

(defn verify-epoch-keybox-bundle
  "Fail-closed origin and quorum verifier for `:subnet/epoch-key-bundle` manifests (Axiom M1).
   Verifies manifest fields, monotonic `:min-key-epoch` / `:expected-prev-cid`, authorized Circle
   steward quorum (`k-of-n` multisig or explicit non-private `:owner-pubkey`), advisory-twin
   exclusion, and PQC policy (`:require-pqc?` / `:require-pqc-identity?`)."
  [bundle {:keys [subnet-id trusted-stewards threshold owner-pubkey allow-single-owner?
                  advisory-twin-pubkeys min-key-epoch expected-prev-cid
                  require-pqc? require-pqc-identity? dsa-provider]}]
  (try
    (if-not (and (map? bundle) (= :subnet/epoch-key-bundle (:bitecho/type bundle)))
      (fail-diag :keybox-unauthenticated {:detail :invalid-bundle-type})
      (let [norm-sub (normalize-subnet-id (:subnet-id bundle))
            expected-sub (when subnet-id (normalize-subnet-id subnet-id))
            ep-k (when (integer? (:key-epoch bundle)) (long (:key-epoch bundle)))
            min-ep (when (integer? (:min-key-epoch bundle)) (long (:min-key-epoch bundle)))
            floor-ep (when (integer? min-key-epoch) (long min-key-epoch))
            member-boxes (:member-keyboxes bundle)
            stewards-mode (keyword (or (:stewards-mode bundle) :governance-multisig))
            req-pqc? (boolean (or require-pqc? require-pqc-identity?))
            dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))
            twin-set (into #{} (keep normalize-steward-id) (or advisory-twin-pubkeys #{}))
            norm-stewards (vec (distinct (keep normalize-steward-id (or trusted-stewards []))))
            norm-owner (when owner-pubkey (normalize-steward-id owner-pubkey))
            single-owner-req? (and (some? norm-owner)
                                   (= :owner-key stewards-mode)
                                   (empty? norm-stewards))
            private-sub? (when norm-sub (config/private-by-default-subnet? norm-sub))
            auth-set (cond
                       (seq norm-stewards) (set norm-stewards)
                       (and single-owner-req? (or (not private-sub?) allow-single-owner?)) #{norm-owner}
                       :else #{})
            eff-threshold (if (seq norm-stewards)
                            (long (or threshold (max 1 (inc (quot (count auth-set) 2)))))
                            1)
            sigs (:steward-signatures bundle)]
        (cond
          (or (nil? norm-sub) (nil? ep-k) (nil? min-ep) (<= ep-k 0) (<= min-ep 0) (> min-ep ep-k)
              (not (map? member-boxes)) (empty? member-boxes))
          (fail-diag :keybox-unauthenticated {:detail :malformed-keybox-manifest})

          (and expected-sub (not= norm-sub expected-sub))
          (fail-diag :keybox-subnet-mismatch {:subnet-id norm-sub :expected-subnet-id expected-sub})

          (and floor-ep (< ep-k floor-ep))
          (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch floor-ep})

          (and (some? expected-prev-cid)
               (not= (str/lower-case (str expected-prev-cid))
                     (str/lower-case (str (or (:prev-bundle-cid bundle) "")))))
          (fail-diag :keybox-prev-cid-mismatch {:expected expected-prev-cid :actual (:prev-bundle-cid bundle)})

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
                                    (= :ed25519 (normalize-sig-alg (:signer-alg sig))))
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
                valid-signers (:valid check-res)]
            (cond
              (and (zero? (count valid-signers)) (:saw-classical-rejected? check-res))
              (fail-diag :pqc-sig-required {:subnet-id norm-sub :key-epoch ep-k})

              (< (count valid-signers) eff-threshold)
              (fail-diag :keybox-unauthenticated {:subnet-id norm-sub
                                                  :key-epoch ep-k
                                                  :valid-count (count valid-signers)
                                                  :required eff-threshold})

              :else
              {:ok? true
               :bundle-cid (keybox-bundle-cid bundle)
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
  ([{:keys [subnet-id key-epoch min-key-epoch reason epoch-master-key members
            stewards stewards-mode revoked-before-epoch prev-bundle-cid issued-epoch dsa-provider]} kem-provider]
   (let [norm-sub (normalize-subnet-id subnet-id)
         ep-k (long (or key-epoch 0))
         min-ep (long (or min-key-epoch ep-k))
         r-kw (keyword (or reason :scheduled))
         rev-before (long (or revoked-before-epoch (if (= :revocation r-kw) min-ep 0)))]
     (cond
       (nil? norm-sub) (fail-diag :invalid-subnet-id)
       (<= ep-k 0) (fail-diag :invalid-key-epoch)
       (not (and (bytes? epoch-master-key) (= 32 (fressian/count-bytes epoch-master-key))))
       (fail-diag :invalid-epoch-master-key)
       (empty? members) (fail-diag :empty-keybox-members)
       :else
       (let [wrapped
             (reduce
              (fn [acc {:keys [member-id x25519-pub mlkem768-ek]}]
                (let [norm-m (normalize-hex-id member-id)
                      x-res (strip-x25519-pub-spki x25519-pub)
                      kem-res (strip-mlkem768-ek-spki mlkem768-ek)]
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
                                          :wrapped-key-hex (str/lower-case (basalt/bytes->hex ct))})))))))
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
                               :issued-epoch (long (or issued-epoch 0))
                               :stewards-mode (keyword (or stewards-mode :governance-multisig))
                               :member-keyboxes wrapped}
                        (some? prev-bundle-cid) (assoc :prev-bundle-cid (str/lower-case (str prev-bundle-cid))))]
             (if (seq stewards)
               (sign-epoch-keybox-bundle base stewards {:dsa-provider dsa-provider})
               {:ok? true
                :bundle base}))))))))

(defn open-epoch-keybox-bundle
  "Pure BIP B §6.2 hybrid X25519 + ML-KEM-768 epoch keybox opener (`T-ENC-4`).
   FAILS CLOSED BEFORE decapsulation unless `verify-epoch-keybox-bundle` succeeds against
   authorized stewards (`:trusted-stewards` / `:owner-pubkey` in `opts`), unless caller
   explicitly opts into `:allow-unauthenticated-legacy? true`."
  ([bundle member-keys]
   (open-epoch-keybox-bundle bundle member-keys {} (pqc/default-mlkem768-provider)))
  ([bundle member-keys opts-or-kem]
   (if (map? opts-or-kem)
     (open-epoch-keybox-bundle bundle member-keys opts-or-kem (or (:kem-provider opts-or-kem) (pqc/default-mlkem768-provider)))
     (open-epoch-keybox-bundle bundle member-keys {} opts-or-kem)))
  ([bundle {:keys [member-id x25519-priv mlkem768-dk]} opts kem-provider]
   (let [auth-res (if (true? (:allow-unauthenticated-legacy? opts))
                    {:ok? true}
                    (verify-epoch-keybox-bundle bundle opts))]
     (if-not (:ok? auth-res)
       auth-res
       (let [norm-sub (normalize-subnet-id (:subnet-id bundle))
             ep-k (long (or (:key-epoch bundle) 0))
             norm-m (normalize-hex-id member-id)
             idx (when (and norm-sub (pos? ep-k) norm-m)
                   (blinded-keybox-member-index norm-sub ep-k norm-m))
             entry (when idx (get-in bundle [:member-keyboxes idx]))]
         (if-not (map? entry)
           (fail-diag :keybox-member-not-found {:subnet-id norm-sub :key-epoch ep-k})
           (try
             (let [eph-pub (basalt/hex->bytes (:eph-x25519-pub-hex entry))
                   kem-ct (basalt/hex->bytes (:mlkem768-ct-hex entry))
                   wrap-salt (basalt/hex->bytes (:wrap-salt-hex entry))
                   ct (basalt/hex->bytes (:wrapped-key-hex entry))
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
                      :min-key-epoch (long (or (:min-key-epoch bundle) ep-k))
                      :reason (keyword (or (:reason bundle) :scheduled))
                      :bundle-cid (or (:bundle-cid auth-res) (keybox-bundle-cid bundle))
                      :subnet-id norm-sub}
                     (fail-diag :keybox-open-failed {:detail :aead-unwrap-failed})))))
             (catch #?(:clj Exception :cljs :default) _
               (fail-diag :keybox-open-failed {:detail :decode-exception})))))))))

;; =============================================================================
;; 5. Bounded Replay Deduplication (BIP B §5.2 / T-ENC-6)
;; =============================================================================

(defn init-replay-dedup-state
  "Initializes bounded replay deduplication state for encrypted broadcasts."
  ([] (init-replay-dedup-state 1024))
  ([max-entries]
   {:seen #{}
    :order []
    :max-entries (long (max 1 (long max-entries)))
    :diagnostics {:broadcast-duplicates-dropped 0}}))

(defn dedup-encrypted-broadcast
  "Deduplicates `[norm-sender seq sha256(ct)]` idempotently, emitting counted `:broadcast-duplicates-dropped`."
  [dedup-state envelope]
  (let [norm-sender (normalize-hex-id (:sender envelope))
        seq-n (long (or (:seq envelope) 0))
        ct-bytes (try (basalt/hex->bytes (str (:ciphertext-hex envelope))) (catch #?(:clj Exception :cljs :default) _ nil))
        ct-hash (if (bytes? ct-bytes)
                  (str/lower-case (basalt/bytes->hex (crypto/sha256 ct-bytes)))
                  (str (:ciphertext-hex envelope)))
        k [norm-sender seq-n ct-hash]]
    (if (contains? (:seen dedup-state) k)
      {:duplicate? true
       :state (update-in dedup-state [:diagnostics :broadcast-duplicates-dropped] (fnil inc 0))
       :diagnose {:effect :diagnose
                  :reason :broadcast-duplicates-dropped
                  :sender norm-sender
                  :seq seq-n}}
      (let [max-n (long (or (:max-entries dedup-state) 1024))
            order1 (conj (vec (:order dedup-state)) k)
            drop-n (max 0 (- (count order1) max-n))
            evicted (when (pos? drop-n) (subvec order1 0 drop-n))
            order2 (if (pos? drop-n) (subvec order1 drop-n) order1)
            seen2 (if (pos? drop-n)
                    (conj (reduce disj (:seen dedup-state) evicted) k)
                    (conj (:seen dedup-state) k))]
        {:duplicate? false
         :state (assoc dedup-state :seen seen2 :order order2)
         :diagnose nil}))))

;; =============================================================================
;; 6. Client Keyring Lifecycle, Grace-Epoch Purge & Bounded Fetch Guard (BIP B §5.2/§6.3)
;; =============================================================================

(defn init-keybox-keyring-state
  "Initializes pure Sans-IO per-subnet epoch keybox state + bounded fetch rate limiter."
  ([] (init-keybox-keyring-state nil))
  ([{:keys [grace-epochs max-tracked-fetches fetch-window-ms max-fetches-per-epoch]
     :or {grace-epochs 2 max-tracked-fetches 256 fetch-window-ms 60000 max-fetches-per-epoch 3}}]
   {:subnets {}
    :grace-epochs (long (max 0 (long grace-epochs)))
    :fetch-attempts {}
    :fetch-order []
    :max-tracked-fetches (long (max 1 (long max-tracked-fetches)))
    :fetch-window-ms (long (max 1 (long fetch-window-ms)))
    :max-fetches-per-epoch (long (max 1 (long max-fetches-per-epoch)))
    :diagnostics {:keybox-purged-on-revocation 0
                  :keybox-fetch-rate-limited 0}}))

(defn apply-verified-keybox-bundle
  "Authenticates, decapsulates, and installs an epoch keybox into `keyring` fail-closed.
   - Enforces monotonic `:min-key-epoch` & optional `:expected-prev-cid` continuity.
   - On `:revocation` (or `min-key-epoch` bump), IMMEDIATELY purges ALL prior decrypt keys `< min-key-epoch`
     (including `:scheduled` grace-epoch keys, Lumen seq 859 #4) with counted `:keybox-purged-on-revocation`."
  [keyring bundle member-keys opts]
  (let [norm-sub (normalize-subnet-id (:subnet-id bundle))
        sub-st (get-in keyring [:subnets norm-sub] {:min-key-epoch 1 :current-key-epoch 0 :last-bundle-cid nil :keys {}})
        cur-min (long (:min-key-epoch sub-st 1))
        cur-ep (long (:current-key-epoch sub-st 0))
        eff-opts (cond-> (assoc (or opts {}) :min-key-epoch cur-min)
                   (and (nil? (:expected-prev-cid opts)) (some? (:last-bundle-cid sub-st)))
                   (assoc :expected-prev-cid (:last-bundle-cid sub-st)))
        open-res (open-epoch-keybox-bundle bundle member-keys eff-opts)]
    (if-not (:ok? open-res)
      (assoc open-res :state keyring)
      (let [ep-k (long (:key-epoch open-res))
            b-min (long (:min-key-epoch open-res))
            reason (:reason open-res)
            next-min (max cur-min (if (= :revocation reason) (max ep-k b-min) b-min))
            grace-n (long (:grace-epochs keyring 2))]
        (if (< ep-k next-min)
          (assoc (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch next-min})
                 :state keyring)
          (let [prev-keys (:keys sub-st {})
                with-new (assoc prev-keys ep-k {:epoch-master-key (:epoch-master-key open-res)
                                                :reason reason
                                                :bundle-cid (:bundle-cid open-res)})
                ;; Immediate purge on revocation OR when min-key-epoch advances (< next-min)
                keep-fn (if (= :revocation reason)
                          (fn [k] (>= (long k) ep-k))
                          (let [min-keep (max next-min (- (max cur-ep ep-k) grace-n))]
                            (fn [k] (>= (long k) min-keep))))
                kept-keys (into {} (filter (fn [[k _]] (keep-fn k))) with-new)
                purged-count (max 0 (- (count (keys prev-keys)) (count (filter #(contains? kept-keys %) (keys prev-keys)))))
                new-sub {:min-key-epoch next-min
                         :current-key-epoch (max cur-ep ep-k)
                         :last-bundle-cid (:bundle-cid open-res)
                         :keys kept-keys}
                next-kr (cond-> (assoc-in keyring [:subnets norm-sub] new-sub)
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
                          :min-key-epoch next-min}])}))))))

(defn resolve-decrypt-epoch-key
  "Resolves the 32-byte `epoch-master-key` for `(subnet-id, key-epoch)` from `keyring`.
   Rejects revoked epochs `< min-key-epoch` fail-closed even if queried directly."
  [keyring subnet-id key-epoch]
  (let [norm-sub (normalize-subnet-id subnet-id)
        ep-k (long (or key-epoch 0))
        sub-st (get-in keyring [:subnets norm-sub])
        min-ep (long (or (:min-key-epoch sub-st) 1))
        entry (get-in sub-st [:keys ep-k])]
    (cond
      (nil? norm-sub) (fail-diag :invalid-subnet-id)
      (< ep-k min-ep) (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch min-ep})
      (not (and (map? entry) (bytes? (:epoch-master-key entry))))
      (fail-diag :encrypted-broadcast-decrypt-failed {:detail :missing-epoch-key :subnet-id norm-sub :key-epoch ep-k})
      :else
      {:ok? true :epoch-master-key (:epoch-master-key entry) :min-key-epoch min-ep})))

(defn admit-keybox-fetch
  "Bounded future-key-epoch `bundle.edn` fetch gate (`Lumen seq 859` #2, `T-ENC-2`).
   Rejects unverified outer envelopes (`outer-verified? false`) BEFORE touching rate state,
   and caps fetch attempts per `[norm-subnet-id key-epoch]` with O(1) bounded LRU eviction."
  ([keyring subnet-id key-epoch outer-verified? now-ms]
   (admit-keybox-fetch keyring subnet-id key-epoch outer-verified? now-ms nil))
  ([keyring subnet-id key-epoch outer-verified? now-ms opts]
   (if-not (true? outer-verified?)
     (assoc (fail-diag :broadcast-sig-invalid {:subnet-id (normalize-subnet-id subnet-id)})
            :admitted? false
            :state keyring)
     (let [norm-sub (normalize-subnet-id subnet-id)
           ep-k (when (integer? key-epoch) (long key-epoch))
           min-ep (long (or (get-in keyring [:subnets norm-sub :min-key-epoch]) 1))]
       (cond
         (or (nil? norm-sub) (nil? ep-k) (<= ep-k 0))
         (assoc (fail-diag :malformed-encrypted-broadcast) :admitted? false :state keyring)

         (< ep-k min-ep)
         (assoc (fail-diag :encrypted-broadcast-epoch-revoked {:subnet-id norm-sub :key-epoch ep-k :min-key-epoch min-ep})
                :admitted? false
                :state keyring)

         :else
         (let [t (long (or now-ms 0))
               win-ms (long (or (:fetch-window-ms opts) (:fetch-window-ms keyring) 60000))
               max-per (long (or (:max-fetches-per-epoch opts) (:max-fetches-per-epoch keyring) 3))
               max-tracked (long (or (:max-tracked-fetches opts) (:max-tracked-fetches keyring) 256))
               k [norm-sub ep-k]
               recent (filterv #(> (long %) (- t win-ms)) (get-in keyring [:fetch-attempts k] []))]
           (if (>= (count recent) max-per)
             (let [diag {:effect :diagnose
                         :reason :keybox-fetch-rate-limited
                         :subnet-id norm-sub
                         :key-epoch ep-k
                         :now-ms t}
                   st' (update-in keyring [:diagnostics :keybox-fetch-rate-limited] (fnil inc 0))]
               {:ok? false
                :admitted? false
                :error :keybox-fetch-rate-limited
                :diagnose diag
                :state st'})
             (let [updated-recent (conj recent t)
                   old-order (:fetch-order keyring [])
                   order1 (if (contains? (:fetch-attempts keyring {}) k)
                            (conj (filterv #(not= % k) old-order) k)
                            (conj old-order k))
                   drop-n (max 0 (- (count order1) max-tracked))
                   evicted (when (pos? drop-n) (subvec order1 0 drop-n))
                   order2 (if (pos? drop-n) (subvec order1 drop-n) order1)
                   attempts2 (cond-> (assoc (:fetch-attempts keyring {}) k updated-recent)
                               (seq evicted) (#(apply dissoc % evicted)))]
               {:ok? true
                :admitted? true
                :state (assoc keyring :fetch-attempts attempts2 :fetch-order order2)}))))))))
