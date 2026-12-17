(ns bitecho.crypto.subnet-broadcast
  "Pure Sans-IO BIP B Phase 0 — Encrypted Subnet Broadcasts, Bucket Padding,
   Encrypt-Then-Sign Envelopes, Confidentiality Policy Anti-Downgrade, and
   Hybrid X25519 + ML-KEM-768 Epoch Keyboxes (Lumen BIP B Draft 1 `c46981b5...`
   + BIP B r2 `e447b86c...`, Rules 1, 2, 5).

   Strictly additive pure `.cljc` portable across JVM and ClojureScript (Node/Browser).
   Zero enforcement flip, zero side effects."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

(def ^:private bytes? fressian/bytes?)

;; =============================================================================
;; 1. Constants & Policy Validation (BIP B §2, T-ENC-3)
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

(def max-padded-plaintext-bytes
  "Hard 192 KiB ceiling on framed+padded inner plaintext so full outer envelope stays <= 256 KiB SCTP MTU."
  196608)

(def max-ciphertext-hex-chars
  "Hard ceiling on `:ciphertext-hex` length (2 * (192 KiB + 16 B AEAD tag)) checked BEFORE hex decode (Axiom M2)."
  (* 2 (+ max-padded-plaintext-bytes 16)))

(def ^:private small-bucket-threshold 4096)
(def ^:private small-bucket-step 256)
(def ^:private large-bucket-step 1024)

(defn- normalize-subnet-id [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- normalize-hex-id [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(defn- fail-diag
  ([err] (fail-diag err {}))
  ([err detail]
   {:ok? false
    :error err
    :diagnose (merge {:effect :diagnose :reason err} detail)}))

(defn validate-confidentiality-policy
  "Pure BIP B §2.1 policy validator (`T-ENC-3`).
   - Private/Circle subnets (`config/private-by-default-subnet?`) cannot declare `:public-cleartext`
     without an explicit `:confidentiality/governance-override? true` -> `:private-subnet-requires-encryption`.
   - `:encrypted-members` requires a supported BIP-047 hybrid PQC suite (`supported-hybrid-suites`)
     and positive `:confidentiality/min-key-epoch` -> `:pqc-suite-required`."
  [subnet-id policy]
  (let [norm-sub (normalize-subnet-id subnet-id)
        mode (or (:confidentiality/mode policy)
                 (if (config/private-by-default-subnet? norm-sub)
                   :encrypted-members
                   :public-cleartext))
        cipher (:confidentiality/cipher policy)
        min-ep (long (or (:confidentiality/min-key-epoch policy) 1))]
    (cond
      (nil? norm-sub)
      (fail-diag :invalid-subnet-id {:subnet-id subnet-id})

      (and (= :public-cleartext mode)
           (config/private-by-default-subnet? norm-sub)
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
      (fail-diag :invalid-confidentiality-mode {:subnet-id norm-sub :mode mode}))))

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
  (let [ct-bytes (try (basalt/hex->bytes (str ciphertext-hex)) (catch #?(:clj Exception :cljs :default) _ nil))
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

(defn verify-encrypted-broadcast-signature
  "Verifies the outer Encrypt-Then-Sign signature over `canonical-sig-tuple` fail-closed."
  [envelope]
  (try
    (let [sender (normalize-hex-id (:sender envelope))
          sig-hex (normalize-hex-id (:signature envelope))
          pub-bytes (when sender (basalt/hex->bytes sender))
          sig-bytes (when sig-hex (basalt/hex->bytes sig-hex))]
      (boolean
       (and (bytes? pub-bytes)
            (bytes? sig-bytes)
            (crypto/verify-canonical pub-bytes (canonical-sig-tuple envelope) sig-bytes))))
    (catch #?(:clj Exception :cljs :default) _ false)))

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
   Accepts optional `:msg-salt` (16 bytes) for deterministic cross-runtime golden vectors;
   otherwise generates 16 fresh CSPRNG bytes."
  [{:keys [subnet-id key-epoch suite-id sender privkey seq text epoch burn-amount meta dac
           epoch-master-key msg-salt]}]
  (let [norm-sub (normalize-subnet-id subnet-id)
        norm-sender (normalize-hex-id sender)
        norm-suite (or suite-id mti-cipher-suite)
        ep-k (long (or key-epoch 0))
        seq-n (long (or seq 0))
        chain-ep (long (or epoch 0))
        burn-n (long (or burn-amount 0))]
    (cond
      (nil? norm-sub) (fail-diag :invalid-subnet-id)
      (nil? norm-sender) (fail-diag :invalid-sender)
      (<= ep-k 0) (fail-diag :invalid-key-epoch)
      (not (contains? supported-hybrid-suites norm-suite)) (fail-diag :pqc-suite-required {:suite-id norm-suite})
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
                                  :epoch chain-ep}
                           (map? dac) (assoc :dac dac))
                sig-hex (sign-encrypted-broadcast-envelope privkey base-env)]
            {:ok? true
             :envelope (assoc base-env :signature sig-hex)}))))))

(defn open-subnet-broadcast
  "Pure BIP B §5.2 fail-closed verifier & decryptor (`T-ENC-1`, `T-ENC-2`, `T-ENC-4`).
   STRICT ORDER:
   1. Validate outer shape, integer fields, ciphertext hex cap (`<= max-ciphertext-hex-chars`),
      hybrid suite, `key-epoch >= min-key-epoch`, and outer `:signature`
      BEFORE invoking `:key-resolver` or AEAD decryption.
   2. Derive per-message key/nonce, AEAD-open with canonical AAD, unpad, exact canonical decode,
      and assert inner `subnet-id`, `sender`, and `seq` match outer envelope.
   Never throws on malformed input (Axiom M2)."
  [envelope {:keys [epoch-master-key key-resolver min-key-epoch]}]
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
            (not= 32 (count salt-hex)))
        (fail-diag :malformed-encrypted-broadcast)

        (> (count ct-hex) max-ciphertext-hex-chars)
        (fail-diag :encrypted-broadcast-too-large {:ct-hex-chars (count ct-hex) :max max-ciphertext-hex-chars})

        (not (contains? supported-hybrid-suites norm-suite))
        (fail-diag :pqc-suite-required {:suite-id norm-suite})

        (< (long raw-ep) min-ep)
        (fail-diag :encrypted-broadcast-epoch-revoked {:key-epoch (long raw-ep) :min-key-epoch min-ep})

        (not (verify-encrypted-broadcast-signature envelope))
        (fail-diag :broadcast-sig-invalid {:subnet-id norm-sub :sender norm-sender :seq (long raw-seq)})

        :else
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
                            {:ok? true :inner inner}))))))))))))
    (catch #?(:clj Exception :cljs :default) _
      (fail-diag :malformed-encrypted-broadcast))))

;; =============================================================================
;; 4. Hybrid X25519 + ML-KEM-768 Epoch Keyboxes (BIP B §6.2 & r2, T-ENC-4)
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

(defn seal-epoch-keybox-bundle
  "Pure BIP B §6.2 hybrid X25519 + ML-KEM-768 epoch keybox bundle sealer (`T-ENC-4`).
   Wraps `epoch-master-key` (32 bytes) for every member in `members` (`{:member-id :x25519-pub :mlkem768-ek}`)."
  ([opts]
   (seal-epoch-keybox-bundle opts (pqc/default-mlkem768-provider)))
  ([{:keys [subnet-id key-epoch min-key-epoch reason epoch-master-key members]} kem-provider]
   (let [norm-sub (normalize-subnet-id subnet-id)
         ep-k (long (or key-epoch 0))
         min-ep (long (or min-key-epoch ep-k))]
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
                      eph (sealed/generate-x25519-keypair)
                      x-ss (sealed/x25519-shared-secret (:private eph) x25519-pub)
                      enc (pqc/mlkem768-encapsulate kem-provider mlkem768-ek)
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
                                      :wrapped-key-hex (str/lower-case (basalt/bytes->hex ct))})))))
              {}
              members)]
         (if (false? (:ok? wrapped))
           wrapped
           {:ok? true
            :bundle {:bitecho/type :subnet/epoch-key-bundle
                     :subnet-id norm-sub
                     :key-epoch ep-k
                     :min-key-epoch min-ep
                     :reason (or reason :scheduled)
                     :member-keyboxes wrapped}}))))))

(defn open-epoch-keybox-bundle
  "Pure BIP B §6.2 hybrid X25519 + ML-KEM-768 epoch keybox opener (`T-ENC-4`).
   Decapsulates and returns `{:ok? true :epoch-master-key <32-byte> :key-epoch E}` or fails closed."
  ([bundle member-keys]
   (open-epoch-keybox-bundle bundle member-keys (pqc/default-mlkem768-provider)))
  ([bundle {:keys [member-id x25519-priv mlkem768-dk]} kem-provider]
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
                 {:ok? true :epoch-master-key mk :key-epoch ep-k :subnet-id norm-sub}
                 (fail-diag :keybox-open-failed {:detail :aead-unwrap-failed})))))
         (catch #?(:clj Exception :cljs :default) _
           (fail-diag :keybox-open-failed {:detail :decode-exception})))))))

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
