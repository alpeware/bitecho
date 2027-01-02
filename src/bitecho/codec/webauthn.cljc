(ns bitecho.codec.webauthn
  "Layer-3 Stateless WebAuthn / CTAP2 / FIDO MDS v3 / RFC 8949 CBOR Codec (`BIP-082-W2b`):
   - Pure `.cljc` RFC 8949 CBOR encoder & recursive index-threading decoder (`encode`, `decode`,
     `decode-first`, `decode-item`, `decode-sequence`).
   - FIDO Metadata Service (MDS v3) AAGUID lookup, Standing Constraint 6 `UNVERIFIED` strength
     evaluation, and unverified MDS JWT parsing.
   - WebAuthn `authenticatorData` / `attestationObject` decoders, discoverable-credential & PRF
     option builders, Ed25519 & Window-3 FIPS 204 ML-DSA-65 (`0x03`) PRF seed derivation,
     non-extractable WebCrypto specs, and cold-certifies-hot DAC delegation (`grant/create-dac`).
   - 0 mutable cells, 0 wall-clock/RNG calls, 0 DOM/network I/O, 0 upward requires."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Disclosures, Standing Constraint 6 & Policy Constants
;; =============================================================================

(def ^:const unverified-label
  "Standard unverified security label per Standing Constraint 6."
  "UNVERIFIED")

(def ^:const unverified-warning
  "Standard unverified warning notice per Standing Constraint 6."
  "UNVERIFIED (x5c attestation chain and FIDO MDS JWT signature verification pending)")

(def ^:const trust-boundary-disclosure
  "Explicit trust boundary disclosure regarding memory seed recovery."
  "Trust boundary: when using user.id/PRF seed recovery, the 32-byte seed is reconstructed in browser memory during signing; the local device and JavaScript bundle (verified via SRI) must be trusted.")

(def ^:const origin-scoping-disclosure
  "Origin scoping disclosure for WebAuthn RP ID boundaries."
  "Credentials are scoped per WebAuthn RP ID / origin; self-hosted origins must re-register or import via backup seed.")

(def ^:const non-extractable-warning
  "Non-extractable WebCrypto key warning."
  "Non-extractable WebCrypto key: no backups possible. If browser storage is cleared, this identity cannot be recovered.")

(def ^:const yubico-enrollment-policy
  "Yubico central enrollment status per decentralized architecture decision."
  {:yubico-enrollment :parked
   :reason "Centralizing step in tension with Bitecho decentralized ethos"})

(def ^:const mldsa65-prf-domain-tag
  "Domain separation tag for deriving a FIPS 204 ML-DSA-65 seat from WebAuthn PRF output."
  "bitecho-mldsa65-prf-v1")

;; =============================================================================
;; 2. Unified Byte / Hex Helpers
;; =============================================================================

(defn ->byte-array
  "Converts input (`byte[]`, `Uint8Array`, sequential of ints, or hex/UTF-8 string) to a platform byte array."
  [x]
  (cond
    (string? x)
    (let [cleaned (str/trim x)]
      (if (and (even? (count cleaned)) (re-matches #"^[0-9a-fA-F]+$" cleaned))
        (fressian/hex->bytes cleaned)
        (platform/encode-utf8 cleaned)))
    (platform/bytes-buf? x) x
    :else
    (when-let [bs (fressian/to-byte-seq x)]
      (fressian/to-byte-array bs))))

(defn- bytes-or-seq->hex
  [ba]
  (fressian/bytes->hex (if (fressian/bytes? ba) ba (fressian/to-byte-array ba))))

(defn- deterministic-32-bytes
  "Pure deterministic 32-byte fallback when pure unit option-shape callers omit `:seed-bytes` / `:challenge`."
  [tag opts]
  (crypto/sha256
   (fressian/utf8->bytes
    (str (name tag) ":" (:rp-id opts "bitecho.org") ":" (:username opts (:user-name opts "anchor"))))))

;; =============================================================================
;; 3. Pure RFC 8949 CBOR Codec (`encode`, `decode`, `decode-first`, `decode-sequence`)
;; =============================================================================

(defn- cbor-u64 [b1 b2 b3 b4 b5 b6 b7 b8]
  (+ (* (fressian/u32 b1 b2 b3 b4) 4294967296)
     (fressian/u32 b5 b6 b7 b8)))

(defn- encode-header-arg [major arg]
  (let [tag (bit-shift-left (int major) 5)]
    (cond
      (< arg 24) [(bit-or tag (int arg))]
      (<= arg 0xff) [(bit-or tag 24) (bit-and (int arg) 0xff)]
      (<= arg 0xffff) [(bit-or tag 25)
                       (bit-and (unsigned-bit-shift-right (int arg) 8) 0xff)
                       (bit-and (int arg) 0xff)]
      (<= arg 0xffffffff) [(bit-or tag 26)
                           (bit-and (unsigned-bit-shift-right arg 24) 0xff)
                           (bit-and (unsigned-bit-shift-right arg 16) 0xff)
                           (bit-and (unsigned-bit-shift-right arg 8) 0xff)
                           (bit-and arg 0xff)]
      :else
      (let [hi (long (/ arg 4294967296))
            lo (long (mod arg 4294967296))]
        [(bit-or tag 27)
         (bit-and (unsigned-bit-shift-right hi 24) 0xff)
         (bit-and (unsigned-bit-shift-right hi 16) 0xff)
         (bit-and (unsigned-bit-shift-right hi 8) 0xff)
         (bit-and hi 0xff)
         (bit-and (unsigned-bit-shift-right lo 24) 0xff)
         (bit-and (unsigned-bit-shift-right lo 16) 0xff)
         (bit-and (unsigned-bit-shift-right lo 8) 0xff)
         (bit-and lo 0xff)]))))

(defn- encode-value-bytes [val]
  (cond
    (nil? val) [0xf6]
    (true? val) [0xf5]
    (false? val) [0xf4]
    (integer? val) (if (neg? val) (encode-header-arg 1 (- -1 val)) (encode-header-arg 0 val))
    (string? val)
    (let [bs (fressian/to-byte-seq (fressian/utf8->bytes val))]
      (into (encode-header-arg 3 (count bs)) bs))
    (or (keyword? val) (symbol? val))
    (let [bs (fressian/to-byte-seq (fressian/utf8->bytes (name val)))]
      (into (encode-header-arg 3 (count bs)) bs))
    (platform/bytes-buf? val)
    (let [bs (fressian/to-byte-seq val)]
      (into (encode-header-arg 2 (count bs)) bs))
    (map? val)
    (reduce (fn [acc [k v]] (into acc (concat (encode-value-bytes k) (encode-value-bytes v))))
            (encode-header-arg 5 (count val)) val)
    (sequential? val)
    (reduce (fn [acc x] (into acc (encode-value-bytes x)))
            (encode-header-arg 4 (count val)) val)
    :else
    (throw (ex-info (str "Unsupported type for CBOR encoding: " (type val)) {:val val}))))

(defn encode
  "Encodes a Clojure value into CBOR bytes (`byte[]` on JVM, `Uint8Array` on CLJS)."
  [val]
  (fressian/to-byte-array (encode-value-bytes val)))

(defn- decode-header [bytes-seq offset]
  (let [cnt (count bytes-seq)]
    (when (>= offset cnt)
      (throw (ex-info "CBOR input truncated at header" {:offset offset :count cnt})))
    (let [b (bit-and (int (nth bytes-seq offset)) 0xff)
          major (unsigned-bit-shift-right b 5)
          info (bit-and b 0x1f)]
      (cond
        (< info 24) [major info (inc offset)]
        (= info 24)
        (if (< (inc offset) cnt)
          [major (bit-and (int (nth bytes-seq (inc offset))) 0xff) (+ offset 2)]
          (throw (ex-info "CBOR input truncated at 1-byte int" {:offset offset})))
        (= info 25)
        (if (< (+ offset 2) cnt)
          [major (fressian/u16 (nth bytes-seq (inc offset)) (nth bytes-seq (+ offset 2))) (+ offset 3)]
          (throw (ex-info "CBOR input truncated at 2-byte int" {:offset offset})))
        (= info 26)
        (if (< (+ offset 4) cnt)
          [major (fressian/u32 (nth bytes-seq (+ offset 1)) (nth bytes-seq (+ offset 2))
                               (nth bytes-seq (+ offset 3)) (nth bytes-seq (+ offset 4))) (+ offset 5)]
          (throw (ex-info "CBOR input truncated at 4-byte int" {:offset offset})))
        (= info 27)
        (if (< (+ offset 8) cnt)
          [major (cbor-u64 (nth bytes-seq (+ offset 1)) (nth bytes-seq (+ offset 2))
                           (nth bytes-seq (+ offset 3)) (nth bytes-seq (+ offset 4))
                           (nth bytes-seq (+ offset 5)) (nth bytes-seq (+ offset 6))
                           (nth bytes-seq (+ offset 7)) (nth bytes-seq (+ offset 8))) (+ offset 9)]
          (throw (ex-info "CBOR input truncated at 8-byte int" {:offset offset})))
        :else (throw (ex-info (str "Unsupported CBOR additional info: " info) {:info info :offset offset}))))))

(defn decode-item
  "Decodes a single CBOR data item from `bytes-seq` starting at `offset`, returning `[item next-offset]`."
  [bytes-seq offset]
  (let [[major arg next-offset] (decode-header bytes-seq offset)]
    (case major
      0 [arg next-offset]
      1 [(- -1 arg) next-offset]
      2 (if (<= (+ next-offset arg) (count bytes-seq))
          [(fressian/to-byte-array (subvec bytes-seq next-offset (+ next-offset arg))) (+ next-offset arg)]
          (throw (ex-info "CBOR byte string truncated" {:needed arg :remaining (- (count bytes-seq) next-offset)})))
      3 (if (<= (+ next-offset arg) (count bytes-seq))
          [(platform/decode-utf8 (fressian/to-byte-array (subvec bytes-seq next-offset (+ next-offset arg)))) (+ next-offset arg)]
          (throw (ex-info "CBOR text string truncated" {:needed arg :remaining (- (count bytes-seq) next-offset)})))
      4 (loop [i 0 cur next-offset acc []]
          (if (< i arg)
            (let [[item nxt] (decode-item bytes-seq cur)]
              (recur (inc i) nxt (conj acc item)))
            [acc cur]))
      5 (loop [i 0 cur next-offset acc (array-map)]
          (if (< i arg)
            (let [[k nxt-k] (decode-item bytes-seq cur)
                  [v nxt-v] (decode-item bytes-seq nxt-k)]
              (recur (inc i) nxt-v (assoc acc k v)))
            [acc cur]))
      6 (let [[val nxt] (decode-item bytes-seq next-offset)]
          [{:cbor/tag arg :value val} nxt])
      7 (case arg
          20 [false next-offset]
          21 [true next-offset]
          (22 23) [nil next-offset]
          (throw (ex-info (str "Unknown CBOR simple value: " arg) {:arg arg :offset offset}))))))

(defn decode-first
  "Decodes the first CBOR data item from `bytes-or-seq` starting at `offset` (default 0)."
  ([bytes-or-seq] (decode-first bytes-or-seq 0))
  ([bytes-or-seq offset]
   (platform/safe-try #(when-let [b-seq (fressian/to-byte-seq bytes-or-seq)]
                         (when (< offset (count b-seq))
                           (decode-item b-seq offset))))))

(defn decode
  "Decodes the first CBOR item from `bytes-or-seq`, returning the decoded value or `nil`."
  [bytes-or-seq]
  (platform/safe-try #(first (decode-first bytes-or-seq 0))))

(defn decode-sequence
  "Decodes a sequence of concatenated CBOR data items from `bytes-or-seq` starting at `offset`."
  ([bytes-or-seq] (decode-sequence bytes-or-seq 0))
  ([bytes-or-seq offset]
   (platform/safe-try
    #(when-let [b-seq (fressian/to-byte-seq bytes-or-seq)]
       (loop [cur offset acc []]
         (if (< cur (count b-seq))
           (let [[item nxt] (decode-item b-seq cur)]
             (if (and nxt (> nxt cur))
               (recur nxt (conj acc item))
               acc))
           acc))))))

;; =============================================================================
;; 4. FIDO MDS v3 Authenticator Lookup & Standing Constraint 6 Evaluation
;; =============================================================================

(def ^:private certified-authenticators
  {"2fc0579f-8113-47ea-b116-bb5a8db9202a"
   {:aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
    :description "YubiKey 5 Series (NFC / USB, Hardware Secure Element)"
    :vendor "Yubico" :authenticator-type :cross-platform-hardware
    :key-protection [:hardware :secure-element]
    :user-verification-details [:pin :touch :presence]
    :attestation-types [:basic-full :packed] :certification-level "FIDO2 L1 / L2"}
   "cb69481e-8ff7-4039-93ec-0a2729a1e67d"
   {:aaguid "cb69481e-8ff7-4039-93ec-0a2729a1e67d"
    :description "YubiKey 5 FIPS Series"
    :vendor "Yubico" :authenticator-type :cross-platform-hardware
    :key-protection [:hardware :secure-element]
    :user-verification-details [:pin :touch :presence]
    :attestation-types [:basic-full :packed] :certification-level "FIDO2 L2 / FIPS 140-2 L3"}
   "ee882879-721c-4916-acfe-341a9c4021e1"
   {:aaguid "ee882879-721c-4916-acfe-341a9c4021e1"
    :description "YubiKey Security Key NFC"
    :vendor "Yubico" :authenticator-type :cross-platform-hardware
    :key-protection [:hardware :secure-element] :user-verification-details [:touch :presence]}
   "9f727d30-6595-4809-baee-08879813b2c9"
   {:aaguid "9f727d30-6595-4809-baee-08879813b2c9"
    :description "Windows Hello (TPM Hardware-Backed)"
    :vendor "Microsoft" :authenticator-type :platform-hardware
    :key-protection [:hardware :tpm] :user-verification-details [:pin :biometric]}
   "08987058-cadc-4b81-b6e1-30de50dcbe96"
   {:aaguid "08987058-cadc-4b81-b6e1-30de50dcbe96"
    :description "Windows Hello (Software-Backed)"
    :vendor "Microsoft" :authenticator-type :platform-software
    :key-protection [:software] :user-verification-details [:pin :biometric]}
   "adce0002-35bc-c60a-648b-0b25f1f05503"
   {:aaguid "adce0002-35bc-c60a-648b-0b25f1f05503"
    :description "Apple Touch ID / Face ID (Secure Enclave)"
    :vendor "Apple" :authenticator-type :platform-hardware
    :key-protection [:hardware :secure-element] :user-verification-details [:biometric]}
   "00000000-0000-0000-0000-000000000000"
   {:aaguid "00000000-0000-0000-0000-000000000000"
    :description "Self-Attested / Generic FIDO2 Authenticator"
    :vendor "Unknown" :authenticator-type :unknown :key-protection [:unknown]}})

(defn normalize-aaguid
  "Normalizes an AAGUID (string, byte sequence, or byte array) into lowercase hyphenated UUID format."
  [aaguid]
  (cond
    (string? aaguid)
    (let [clean (-> aaguid (str/replace "-" "") str/lower-case)]
      (if (= (count clean) 32)
        (str (subs clean 0 8) "-" (subs clean 8 12) "-" (subs clean 12 16) "-"
             (subs clean 16 20) "-" (subs clean 20 32))
        (str/lower-case aaguid)))
    (or (sequential? aaguid) (platform/bytes-buf? aaguid))
    (normalize-aaguid (platform/bytes->hex aaguid))
    :else nil))

(defn lookup-aaguid
  "Looks up authenticator metadata by AAGUID in built-in certified metadata statements."
  [aaguid]
  (when-let [norm (normalize-aaguid aaguid)]
    (or (get certified-authenticators norm)
        {:aaguid norm :description "Unknown Authenticator"
         :vendor "Unknown" :authenticator-type :unknown :key-protection [:unknown]})))

(defn evaluate-authenticator-strength
  "Evaluates authenticator security properties based on auth-data and AAGUID metadata (Standing Constraint 6)."
  [auth-data-or-aaguid]
  (let [aaguid (if (map? auth-data-or-aaguid)
                 (or (:aaguid auth-data-or-aaguid) (:authenticator/aaguid auth-data-or-aaguid))
                 auth-data-or-aaguid)
        meta (lookup-aaguid aaguid)
        flags (when (map? auth-data-or-aaguid)
                {:up? (boolean (or (:up? auth-data-or-aaguid) (:authenticator/user-present auth-data-or-aaguid)))
                 :uv? (boolean (or (:uv? auth-data-or-aaguid) (:authenticator/user-verified auth-data-or-aaguid)))
                 :be? (boolean (or (:be? auth-data-or-aaguid) (:authenticator/backup-eligibility auth-data-or-aaguid)))
                 :bs? (boolean (or (:bs? auth-data-or-aaguid) (:authenticator/backup-state auth-data-or-aaguid)))})
        kp-set (set (:key-protection meta))
        hardware? (contains? kp-set :hardware)
        secure-elem? (contains? kp-set :secure-element)
        uv-ok? (or (nil? flags) (:uv? flags))]
    {:strength (cond (and hardware? secure-elem?) :hardware-secure-element hardware? :hardware-backed :else :basic)
     :score (cond (and hardware? secure-elem? uv-ok?) 95 (and hardware? uv-ok?) 85 hardware? 75 :else 50)
     :verification-status unverified-label
     :label unverified-label
     :warning unverified-warning
     :flags flags
     :metadata meta
     :yubico-enrollment :parked}))

(defn parse-mds-jwt-unverified
  "Parses a FIDO MDS v3 JWT payload blob without signature verification (Standing Constraint 6)."
  [jwt-str]
  (when (string? jwt-str)
    (let [parts (str/split jwt-str #"\.")
          b64u-str (fn [s]
                     (let [clean (-> s (str/replace "-" "+") (str/replace "_" "/"))
                           pad (mod (count clean) 4)]
                       (platform/decode-utf8
                        (platform/base64-decode
                         (if (pos? pad) (str clean (apply str (repeat (- 4 pad) "="))) clean)))))]
      (when (>= (count parts) 2)
        {:header (platform/json-parse-kw (b64u-str (first parts)))
         :payload (platform/json-parse-kw (b64u-str (second parts)))
         :signature (nth parts 2 nil)
         :verification-status unverified-label
         :label unverified-label
         :warning unverified-warning}))))

;; =============================================================================
;; 5. WebAuthn `authenticatorData` & `attestationObject` Parsing
;; =============================================================================

(defn parse-auth-data
  "Parses binary `authenticatorData` (W3C WebAuthn §6.1)."
  [data-bytes]
  (platform/safe-try
   #(when-let [bs (fressian/to-byte-seq data-bytes)]
      (when (>= (count bs) 37)
        (let [rp-id-hash (subvec bs 0 32)
              fb (nth bs 32)
              flags {:up? (pos? (bit-and fb 0x01)) :uv? (pos? (bit-and fb 0x04))
                     :be? (pos? (bit-and fb 0x08)) :bs? (pos? (bit-and fb 0x10))
                     :at? (pos? (bit-and fb 0x40)) :ed? (pos? (bit-and fb 0x80))}
              base {:rp-id-hash-bytes (fressian/to-byte-array rp-id-hash)
                    :rp-id-hash-hex (bytes-or-seq->hex rp-id-hash)
                    :flags flags
                    :sign-count (fressian/u32 (nth bs 33) (nth bs 34) (nth bs 35) (nth bs 36))}]
          (if-not (:at? flags)
            base
            (let [aaguid-bytes (subvec bs 37 53)
                  aaguid-uuid (normalize-aaguid (bytes-or-seq->hex aaguid-bytes))
                  cred-id-len (fressian/u16 (nth bs 53) (nth bs 54))
                  cred-id-end (+ 55 cred-id-len)]
              (when (<= cred-id-end (count bs))
                (let [cred-id (subvec bs 55 cred-id-end)
                      [cose-key after-cose] (if (< cred-id-end (count bs))
                                              (decode-first bs cred-id-end)
                                              [nil cred-id-end])
                      [extensions _] (if (and (:ed? flags) (< after-cose (count bs)))
                                       (decode-first bs after-cose)
                                       [nil after-cose])]
                  (assoc base
                         :aaguid aaguid-uuid
                         :aaguid-bytes (fressian/to-byte-array aaguid-bytes)
                         :cred-id-len cred-id-len
                         :credential-id (fressian/to-byte-array cred-id)
                         :credential-id-hex (bytes-or-seq->hex cred-id)
                         :cose-key cose-key
                         :extensions extensions
                         :strength-hint (evaluate-authenticator-strength (assoc flags :aaguid aaguid-uuid))))))))))))

(defn parse-attestation-object
  "Decodes a WebAuthn `attestationObject` CBOR structure (`fmt`, `attStmt`, `authData`)."
  [cbor-bytes]
  (platform/safe-try
   #(when-let [decoded (decode cbor-bytes)]
      (when (map? decoded)
        (let [parsed-auth (parse-auth-data (get decoded "authData" (get decoded :authData)))]
          {:fmt (get decoded "fmt" (get decoded :fmt))
           :att-stmt (get decoded "attStmt" (get decoded :attStmt))
           :auth-data parsed-auth
           :aaguid (:aaguid parsed-auth)
           :credential-id (:credential-id parsed-auth)
           :cose-key (:cose-key parsed-auth)
           :strength-hint (:strength-hint parsed-auth)
           :yubico-enrollment :parked})))))

;; =============================================================================
;; 6. Pure WebAuthn Option Builders (Zero RNG; shell passes explicit entropy)
;; =============================================================================

(defn build-registration-options
  "Builds WebAuthn `PublicKeyCredentialCreationOptions` for discoverable credential registration."
  ([] (build-registration-options {}))
  ([opts]
   (let [seed (or (:seed-bytes opts) (deterministic-32-bytes :reg-seed opts))
         challenge (or (:challenge opts) (deterministic-32-bytes :reg-challenge opts))]
     {:challenge challenge
      :rp {:name (or (:rp-name opts) "Bitecho") :id (or (:rp-id opts) "bitecho.org")}
      :user {:id seed
             :name (or (:username opts) (:user-name opts) "anchor")
             :displayName (or (:display-name opts) "Human Anchor")}
      :pubKeyCredParams [{:type "public-key" :alg -7}
                         {:type "public-key" :alg -8}
                         {:type "public-key" :alg -257}]
      :authenticatorSelection {:residentKey "required"
                               :requireResidentKey true
                               :userVerification "required"
                               :authenticatorAttachment :cross-platform}
      :extensions {:credProtect {:credentialProtectionPolicy "userVerificationRequired"}
                   :prf {:eval {:first seed}}}
      :timeout (or (:timeout opts) 300000)
      :attestation "direct"
      :metadata {:origin-scoping origin-scoping-disclosure
                 :trust-boundary trust-boundary-disclosure
                 :yubico-enrollment :parked}})))

(defn build-assertion-options
  "Builds WebAuthn `PublicKeyCredentialRequestOptions` for discoverable credential recovery."
  ([] (build-assertion-options {}))
  ([opts]
   {:challenge (or (:challenge opts) (deterministic-32-bytes :assert-challenge opts))
    :rpId (or (:rp-id opts) "bitecho.org")
    :allowCredentials []
    :userVerification "required"
    :extensions (when-let [seed (:seed-bytes opts)] {:prf {:eval {:first seed}}})
    :timeout (or (:timeout opts) 300000)
    :metadata {:origin-scoping origin-scoping-disclosure
               :trust-boundary trust-boundary-disclosure}}))

(defn mldsa65-prf-salt-bytes
  "Deterministic 32-byte WebAuthn PRF `eval.first` salt for Window 3 ML-DSA-65 seat derivation."
  []
  (crypto/sha256 (fressian/utf8->bytes mldsa65-prf-domain-tag)))

(defn build-prf-mldsa65-assertion-options
  "Builds WebAuthn `PublicKeyCredentialRequestOptions` for Window 3 PRF ML-DSA-65 seat derivation."
  ([] (build-prf-mldsa65-assertion-options {}))
  ([opts]
   {:challenge (or (:challenge opts) (deterministic-32-bytes :prf-mldsa65-challenge opts))
    :rpId (or (:rp-id opts) "bitecho.org")
    :allowCredentials []
    :userVerification "required"
    :extensions {:prf {:eval {:first (mldsa65-prf-salt-bytes)}}}
    :timeout (or (:timeout opts) 300000)
    :metadata {:origin-scoping origin-scoping-disclosure
               :trust-boundary trust-boundary-disclosure
               :prf-domain-tag mldsa65-prf-domain-tag}}))

(defn generate-non-extractable-keypair-spec
  "Returns the specification and security warning metadata for native non-extractable WebCrypto keys."
  ([] (generate-non-extractable-keypair-spec {}))
  ([opts]
   {:key-mode :webcrypto-non-extractable
    :algorithm {:name (or (:algorithm opts) "Ed25519")}
    :extractable? false
    :key-usages ["sign" "verify"]
    :backup-available? false
    :warning non-extractable-warning}))

;; =============================================================================
;; 7. Assertion Diagnostics, Seed Recovery & PRF ML-DSA-65 Derivation
;; =============================================================================

(defn- js-type-label [x]
  (cond
    (nil? x) "nil"
    (map? x) "map"
    (string? x) "string"
    (sequential? x) "seq"
    (platform/bytes-buf? x) "Uint8Array"
    (platform/array-buffer? x) "ArrayBuffer"
    (platform/array-buffer-view? x) "ArrayBufferView"
    (platform/js-obj? x) (or (platform/js-ctor-name x) "Object")
    :else (str (type x))))

(defn- extract-user-handle
  [assertion-or-response resp-override]
  (or (when (map? assertion-or-response)
        (or (some #(get assertion-or-response %) [:user-handle :userHandle "userHandle" "user_handle" :user-id "user_id"])
            (some #(get-in assertion-or-response %)
                  [[:response :user-handle] [:response :userHandle] [:response "userHandle"] [:response "user_handle"]
                   ["response" "userHandle"] ["response" "user_handle"] ["response" :user-handle]])))
      (when (platform/js-obj? assertion-or-response)
        (or (platform/js-prop assertion-or-response "userHandle")
            (platform/js-prop assertion-or-response "user_handle")
            (when-let [r (or resp-override (platform/js-prop assertion-or-response "response"))]
              (or (platform/js-prop r "userHandle") (platform/js-prop r "user_handle")))))))

(defn- extract-prf-from-js-obj
  [obj]
  (when (platform/js-obj? obj)
    (let [cer (or (platform/js-call-0 obj "getClientExtensionResults")
                  (platform/js-prop obj "clientExtensionResults")
                  (platform/js-prop obj "client_extension_results")
                  (platform/js-prop obj "extensions"))
          prf (or (when cer (platform/js-prop cer "prf")) (platform/js-prop obj "prf"))
          results (or (when prf (platform/js-prop prf "results")) (platform/js-prop obj "results"))]
      (or (when results (platform/js-prop results "first"))
          (when prf (platform/js-prop prf "first"))
          (platform/js-prop obj "prfOutput")
          (platform/js-prop obj "prf_output")
          (platform/js-prop obj "prf-output")))))

(defn- extract-prf-output
  [assertion-or-response]
  (or (when (map? assertion-or-response)
        (or (some #(get assertion-or-response %) [:prf-output :prfOutput "prfOutput" "prf_output"])
            (some #(get-in assertion-or-response %)
                  [[:extensions :prf :results :first] [:client-extension-results :prf :results :first]
                   [:clientExtensionResults :prf :results :first] ["clientExtensionResults" "prf" "results" "first"]
                   ["extensions" "prf" "results" "first"] [:prf :results :first]])))
      (extract-prf-from-js-obj assertion-or-response)))

(defn inspect-assertion-diagnostics
  "Pure privacy-safe diagnostic inspector for WebAuthn assertions (P-WEB-1, Rule 5)."
  [assertion-or-response]
  (let [resp (cond
               (map? assertion-or-response) (or (:response assertion-or-response) (get assertion-or-response "response"))
               (platform/js-obj? assertion-or-response) (platform/js-prop assertion-or-response "response")
               :else nil)
        cred-id (cond
                  (map? assertion-or-response)
                  (or (:id assertion-or-response) (get assertion-or-response "id")
                      (:raw-id assertion-or-response) (get assertion-or-response "rawId"))
                  (platform/js-obj? assertion-or-response)
                  (or (platform/js-prop assertion-or-response "id") (platform/js-prop assertion-or-response "rawId"))
                  :else nil)
        cred-id-len (cond
                      (string? cred-id) (count cred-id)
                      (some? (fressian/to-byte-seq cred-id)) (count (fressian/to-byte-seq cred-id))
                      :else 0)
        user-handle (extract-user-handle assertion-or-response resp)
        uh-bytes (when (some? user-handle) (fressian/to-byte-seq user-handle))
        prf-out (extract-prf-output assertion-or-response)
        prf-bytes (when (some? prf-out) (fressian/to-byte-seq prf-out))]
    {:assertion-received (some? assertion-or-response)
     :assertion-type (js-type-label assertion-or-response)
     :credential-id-present (some? cred-id)
     :credential-id-length cred-id-len
     :response-present (some? resp)
     :response-type (js-type-label resp)
     :user-handle-present (some? user-handle)
     :user-handle-type (js-type-label user-handle)
     :user-handle-byte-length (if uh-bytes (count uh-bytes) 0)
     :prf-present (some? prf-out)
     :prf-byte-length (if prf-bytes (count prf-bytes) 0)}))

(defn- seed-bytes->identity
  [raw-seed recovery-source]
  (when-let [bs (fressian/to-byte-seq raw-seed)]
    (let [seed-32 (cond
                    (= (count bs) 32) bs
                    (> (count bs) 32) (subvec bs 0 32)
                    :else (fressian/to-byte-seq (crypto/sha256 (fressian/to-byte-array bs))))
          seed-arr (fressian/to-byte-array seed-32)
          kp (crypto/pure-ed25519-keypair seed-arr)
          pub-hex (bytes-or-seq->hex (fressian/to-byte-seq (:public kp)))]
      {:seed seed-arr
       :recovery-source recovery-source
       :keypair kp
       :public-key (:public kp)
       :private-key (:private kp)
       :public-hex pub-hex
       :address (crypto/pubkey->bech32m pub-hex "ech")
       :origin-scoping origin-scoping-disclosure
       :trust-boundary trust-boundary-disclosure})))

(defn recover-seed-from-assertion
  "Recovers the 32-byte seed from WebAuthn assertion (`userHandle` default, PRF fallback)."
  [assertion-or-response]
  (platform/safe-try
   #(let [user-handle (extract-user-handle assertion-or-response nil)
          prf-out (extract-prf-output assertion-or-response)]
      (seed-bytes->identity (or user-handle prf-out) (if (some? user-handle) :user-handle :prf)))))

(defn derive-identity-from-prf
  "Deterministically derives an Ed25519 identity keypair directly from WebAuthn PRF output."
  [prf-or-assertion]
  (platform/safe-try
   #(let [prf-raw (cond
                    (map? prf-or-assertion)
                    (or (extract-prf-output prf-or-assertion)
                        (get prf-or-assertion :first)
                        (get-in prf-or-assertion [:results :first]))
                    (platform/js-obj? prf-or-assertion)
                    (or (extract-prf-from-js-obj prf-or-assertion) prf-or-assertion)
                    :else prf-or-assertion)]
      (seed-bytes->identity prf-raw :prf))))

(defn derive-mldsa65-from-prf
  "Deterministically derives a Window 3 FIPS 204 ML-DSA-65 (`0x03`, `echp1...`) seat strictly from PRF output."
  [prf-or-assertion]
  (let [prf-raw (when (or (map? prf-or-assertion) (platform/js-obj? prf-or-assertion))
                  (extract-prf-output prf-or-assertion))
        prf-bs (when (some? prf-raw) (fressian/to-byte-seq prf-raw))]
    (if (or (nil? prf-bs) (< (count prf-bs) 32))
      {:ok? false
       :error :prf-output-missing
       :diagnose {:fx/type :fx/diagnose :reason :prf-output-missing}}
      (let [tag-bs (fressian/to-byte-seq (fressian/utf8->bytes mldsa65-prf-domain-tag))
            seed-32 (crypto/sha256 (fressian/to-byte-array (into (vec tag-bs) prf-bs)))
            kp-res (pqc/mldsa65-keygen-deterministic seed-32)]
        (if-not (:ok? kp-res)
          kp-res
          (let [pk (:public-key kp-res)
                pid-res (principal/derive-principal-id :mldsa65 pk)]
            (if-not (:ok? pid-res)
              pid-res
              {:ok? true
               :principal-id (:principal-id pid-res)
               :signer-alg :mldsa65
               :public-key pk
               :private-key (:private-key kp-res)
               :pk-hex (fressian/bytes->hex pk)
               :pk-sha256 (crypto/sha256-hex pk)
               :recovery-source :webauthn-prf
               :origin-scoping origin-scoping-disclosure
               :trust-boundary trust-boundary-disclosure})))))))

;; =============================================================================
;; 8. Cold-Certifies-Hot DAC, Backup Key & Pure Recovery Normalization
;; =============================================================================

(defn- to-valid-spki-hex [pub]
  (cond
    (string? pub)
    (let [clean (str/lower-case (str/trim pub))]
      (cond
        (= (count clean) 88) clean
        (= (count clean) 64) (str principal/ed25519-spki-prefix-hex clean)
        :else nil))
    (or (platform/bytes-buf? pub) (sequential? pub))
    (let [bs (fressian/to-byte-seq pub)]
      (cond
        (= (count bs) 44) (bytes-or-seq->hex bs)
        (= (count bs) 32) (str principal/ed25519-spki-prefix-hex (bytes-or-seq->hex bs))
        :else nil))
    :else nil))

(defn- to-pkcs8-der [priv]
  (let [bs (fressian/to-byte-seq priv)]
    (cond
      (= (count bs) 48) (fressian/to-byte-array bs)
      (= (count bs) 32) (fressian/to-byte-array
                         (concat [0x30 0x2e 0x02 0x01 0x00 0x30 0x05 0x06 0x03 0x2b 0x65 0x70 0x04 0x22 0x04 0x20] bs))
      :else (fressian/to-byte-array bs))))

(defn cold-certify-hot-key
  "Issues a Delegation Attestation Certificate (DAC) from an anchor cold key to a hot operational key."
  [cold-privkey hot-pubkey & [opts]]
  (let [pkcs8-priv (to-pkcs8-der cold-privkey)
        seed (take-last 32 (fressian/to-byte-seq pkcs8-priv))
        cold-kp (crypto/pure-ed25519-keypair (fressian/to-byte-array seed))
        anchor-pub-hex (or (when-let [p (:anchor-pubkey opts)] (to-valid-spki-hex p))
                           (to-valid-spki-hex (:public cold-kp)))]
    (grant/create-dac pkcs8-priv
                      {:anchor-pubkey anchor-pub-hex
                       :agent-pubkey (to-valid-spki-hex hot-pubkey)
                       :issued-epoch (or (:issued-epoch opts) 0)
                       :expires-epoch (or (:expires-epoch opts) 1000)
                       :max-spend-per-epoch (or (:max-spend-per-epoch opts) 10000)
                       :scopes (or (:scopes opts) ["gossip" "offer" "settle-intent" "transfer"])})))

(defn register-backup-key
  "Registers a second hardware backup key configuration (deterministic fallback if `:backup-seed` omitted)."
  [primary-state backup-opts]
  (let [backup-seed (or (:backup-seed backup-opts)
                        (get backup-opts "backup_seed")
                        (get backup-opts "backup-seed")
                        (deterministic-32-bytes :backup-seed (or backup-opts {})))
        backup-seed-arr (if (platform/bytes-buf? backup-seed)
                          backup-seed
                          (fressian/to-byte-array (fressian/to-byte-seq backup-seed)))
        backup-kp (crypto/pure-ed25519-keypair backup-seed-arr)
        backup-pub-hex (bytes-or-seq->hex (fressian/to-byte-seq (:public backup-kp)))]
    (assoc primary-state :backup-key
           {:public-hex backup-pub-hex
            :public-key (:public backup-kp)
            :backup-seed backup-seed-arr
            :address (crypto/pubkey->bech32m backup-pub-hex "ech")
            :registered-at (or (:current-epoch primary-state) 0)
            :description (or (:description backup-opts) "Secondary Hardware YubiKey Backup")
            :yubico-enrollment :parked})))

(defn normalize-spki-pubkey-hex
  "Normalizes an Ed25519 public key into canonical lowercase 88-char SPKI hex."
  [pub]
  (to-valid-spki-hex pub))

(defn normalize-recovered-identity
  "Normalizes a recovered hardware identity map so `:public-hex` is canonical 88-char SPKI hex."
  [recovered]
  (let [ident (if (and (map? recovered) (map? (:identity recovered))) (:identity recovered) recovered)]
    (when (map? ident)
      (let [raw-pub (or (:public-hex ident) (get ident "public-hex") (get ident "publicHex")
                        (:public-key ident) (get-in ident [:keypair :public]))
            spki-hex (to-valid-spki-hex raw-pub)]
        (when (and (string? spki-hex) (= 88 (count spki-hex)))
          (let [spki-bytes (->byte-array spki-hex)
                addr (or (when (and (string? (:address ident)) (str/starts-with? (:address ident) "ech1"))
                           (:address ident))
                         (crypto/pubkey->bech32m spki-hex "ech"))
                priv (or (:private-key ident) (get-in ident [:keypair :private]))]
            (cond-> (assoc ident
                           :public-hex spki-hex
                           :raw-public-hex (subs spki-hex 24)
                           :public-key spki-bytes
                           :address addr)
              priv (assoc :private-key (to-pkcs8-der priv))
              (:keypair ident)
              (assoc :keypair {:public spki-bytes
                               :private (when priv (to-pkcs8-der priv))
                               :public-key spki-bytes
                               :private-key (when priv (to-pkcs8-der priv))}))))))))

(defn resolve-yubikey-recovery
  "Pure single-recovery-path helper (`BIP-010` / `P-WEB-1`)."
  ([seed-or-opts] (resolve-yubikey-recovery seed-or-opts nil))
  ([seed-or-opts current-node-state]
   (let [direct-rec (or (recover-seed-from-assertion seed-or-opts)
                        (derive-identity-from-prf seed-or-opts))
         existing-ident (when (map? seed-or-opts)
                          (or (when (map? (:identity seed-or-opts)) (:identity seed-or-opts))
                              (when (map? (get seed-or-opts "identity")) (get seed-or-opts "identity"))
                              (when (or (:public-hex seed-or-opts)
                                        (get seed-or-opts "public-hex")
                                        (get seed-or-opts "publicHex"))
                                seed-or-opts)))
         cand (or (when direct-rec (normalize-recovered-identity direct-rec))
                  (when existing-ident (normalize-recovered-identity existing-ident)))]
     (if-not cand
       {:ok? false :ok false :error "recovery-failed"}
       (let [spki-hex (:public-hex cand)
             existing-node-pub (when (map? current-node-state)
                                 (or (to-valid-spki-hex (get-in current-node-state [:light-state :pubkey]))
                                     (to-valid-spki-hex (get-in current-node-state [:keypair :public-key]))))
             existing-node-priv (when (map? current-node-state)
                                  (get-in current-node-state [:keypair :private-key]))
             eff-priv (or (:private-key cand)
                          (when (and existing-node-priv
                                     (or (nil? existing-node-pub) (= existing-node-pub spki-hex)))
                            existing-node-priv))
             eff-ident (cond-> cand eff-priv (assoc :private-key eff-priv))
             next-node-state (when (map? current-node-state)
                               (cond-> (-> current-node-state
                                           (assoc-in [:light-state :pubkey] spki-hex)
                                           (assoc-in [:keypair :public-key] (:public-key eff-ident)))
                                 eff-priv (assoc-in [:keypair :private-key] eff-priv)))]
         {:ok? true :ok true :public-hex spki-hex :raw-public-hex (:raw-public-hex eff-ident)
          :address (:address eff-ident) :identity eff-ident :node-state next-node-state})))))

(defn recover-from-backup-key
  "Recovers identity state using a verified backup key seed."
  [backup-seed]
  (recover-seed-from-assertion {:user-handle backup-seed}))

(defn evaluate-created-credential
  "Pure post-`navigator.credentials.create` evaluator extracting attestation and derived identity."
  [cred reg-opts]
  (let [resp (platform/js-prop cred "response")
        att-buf (or (when resp (platform/js-prop resp "attestationObject"))
                    (platform/js-prop cred "attestationObject"))
        att-bytes (when att-buf (platform/array-buffer->bytes att-buf))]
    {:credential cred
     :registration-options reg-opts
     :attestation (when att-bytes (parse-attestation-object att-bytes))
     :identity (recover-seed-from-assertion {:user-handle (get-in reg-opts [:user :id])})}))

(defn evaluate-assertion-credential
  "Pure post-`navigator.credentials.get` evaluator producing recovered identity or staged Rule-5 diagnostics."
  [assertion]
  (let [diag (inspect-assertion-diagnostics assertion)
        rec-res (try {:rec (recover-seed-from-assertion assertion)}
                     (catch #?(:clj Throwable :cljs :default) e
                       {:rec nil :exception (schema/err-msg e)}))]
    (if-let [rec (:rec rec-res)]
      (let [pk-len (if (string? (:public-hex rec)) (count (:public-hex rec)) 0)
            pk-fmt (case pk-len 88 "88-char-spki-hex" 64 "64-char-raw-hex" (str "other-" pk-len))]
        (assoc rec :diagnostics (assoc diag :stage1-ok true :recovered-key-length pk-len :recovered-key-format pk-fmt)))
      (let [reason (cond
                     (:exception rec-res) (str "recover-exception: " (:exception rec-res))
                     (not (:assertion-received diag)) "assertion-was-nil"
                     (and (not (:user-handle-present diag)) (not (:prf-present diag))) "no-user-handle-and-no-prf-in-assertion"
                     (and (:user-handle-present diag) (zero? (:user-handle-byte-length diag)))
                     (str "user-handle-unreadable-or-empty-bytes (type=" (:user-handle-type diag) ")")
                     :else "recover-seed-from-assertion-returned-nil")]
        {:ok false :error "recovery-failed" :failure-stage "get-discoverable-credential" :failure-reason reason
         :diagnostics (assoc diag :stage1-ok false :recovered-key-length 0 :recovered-key-format "none"
                             :failure-stage "get-discoverable-credential" :failure-reason reason)}))))

(defn evaluate-yubikey-recovery-input
  "Pure stage-2 YubiKey recovery evaluator shared by `browser_main/recover-from-yubikey`."
  [seed-or-opts opts-map]
  (let [raw-bytes? (or (platform/bytes-buf? seed-or-opts)
                       (platform/array-buffer? seed-or-opts)
                       (platform/array-buffer-view? seed-or-opts))
        existing-ident (when (map? opts-map)
                         (or (when (map? (:identity opts-map)) (:identity opts-map))
                             (when (:public-hex opts-map) opts-map)))
        prf-out (or (extract-prf-from-js-obj seed-or-opts)
                    (when (map? opts-map)
                      (or (schema/kget opts-map :prf-output :prfOutput :prf_output)
                          (some #(get-in opts-map %)
                                [[:results :first] [:prf :results :first] [:extensions :prf :results :first]
                                 [:clientExtensionResults :prf :results :first] [:client-extension-results :prf :results :first]]))))
        user-handle (or (when raw-bytes? seed-or-opts)
                        (extract-user-handle seed-or-opts nil)
                        (when existing-ident (schema/kget existing-ident :user-handle :seed))
                        (when (map? opts-map)
                          (or (schema/kget opts-map :user-handle :userHandle :user_handle :seed-bytes :seedBytes :seed_bytes)
                              (schema/kget (:response opts-map) :userHandle :user-handle :user_handle)))
                        (when (or (string? seed-or-opts) (sequential? seed-or-opts)) seed-or-opts))
        stage1-failed? (and (map? opts-map) (false? (:ok opts-map)))
        input-shape (cond
                      (nil? seed-or-opts) "nil"
                      stage1-failed? "stage1-failed-result"
                      raw-bytes? "raw-bytes"
                      (some? user-handle) "assertion-or-user-handle"
                      (some? prf-out) "prf-output"
                      (and existing-ident (:public-hex existing-ident)) "redacted-identity-double-recovery"
                      (map? opts-map) (str "map-keys:" (str/join "," (sort (map name (keys opts-map)))))
                      :else "other")
        raw-recovered (cond
                        stage1-failed? nil
                        (some? user-handle) (recover-seed-from-assertion
                                             (if (map? opts-map) (assoc opts-map :user-handle user-handle) {:user-handle user-handle}))
                        (some? prf-out) (derive-identity-from-prf prf-out)
                        (and existing-ident (:public-hex existing-ident)) existing-ident)
        recovered (when raw-recovered (normalize-recovered-identity raw-recovered))
        rec-len (if (string? (:public-hex recovered)) (count (:public-hex recovered)) 0)
        merged-diag (merge (or (when (map? opts-map) (:diagnostics opts-map))
                               (inspect-assertion-diagnostics seed-or-opts))
                           {:second-call-ran true
                            :second-call-input-shape input-shape
                            :recovered-key-length rec-len
                            :recovered-key-format (case rec-len 88 "88-char-spki-hex" 64 "64-char-raw-hex" "none")})]
    (if-not recovered
      (let [stage (or (when stage1-failed? (:failure-stage opts-map))
                      (if raw-recovered "normalize-recovered-identity" "recover-from-yubikey"))
            reason (or (when stage1-failed? (:failure-reason opts-map))
                       (cond
                         (nil? seed-or-opts) "nil-input-to-recover-from-yubikey"
                         (and (nil? user-handle) (nil? prf-out) (nil? existing-ident))
                         (str "no-user-handle-prf-or-public-hex-in-input (" input-shape ")")
                         (nil? raw-recovered) (str "seed-derivation-returned-nil (" input-shape ")")
                         :else (str "normalize-recovered-identity-returned-nil (raw-public-hex-len="
                                    (count (str (:public-hex raw-recovered))) ")")))]
        {:ok? false :error-payload {:ok false :error "recovery-failed" :failure-stage stage :failure-reason reason
                                    :diagnostics (assoc merged-diag :failure-stage stage :failure-reason reason)}})
      {:ok? true :recovered recovered :diagnostics merged-diag})))
