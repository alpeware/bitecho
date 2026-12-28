(ns bitecho.crypto.pqc
  "BIP-047 Phase 1A/1B: Pure Sans-IO Post-Quantum Cryptography (PQC) protocol seam,
   crypto-suite registry, hybrid X25519 + ML-KEM-768 HKDF-SHA256 combiner,
   additive envelope `:suite-id` plumbing, and cross-runtime FIPS 203 ML-KEM-768 providers
   (JDK 25+ native JCA, BouncyCastle JDK 21 fallback, and @noble/post-quantum CLJS bridge)
   (Rules 1, 2, 5)."
  (:require [bitecho.fressian :as fressian]
            [clojure.string :as str]
            #?(:cljs [bitecho.crypto.noble-mlkem768])
            #?(:cljs [bitecho.crypto.noble-mldsa65]))
  #?(:clj (:import [java.security KeyFactory KeyPairGenerator PrivateKey PublicKey SecureRandom Signature]
                   [java.security.spec PKCS8EncodedKeySpec X509EncodedKeySpec]
                   [java.util Arrays]
                   [org.bouncycastle.crypto.generators MLDSAKeyPairGenerator MLKEMKeyPairGenerator]
                   [org.bouncycastle.crypto.kems MLKEMExtractor MLKEMGenerator]
                   [org.bouncycastle.crypto.params MLDSAKeyGenerationParameters MLDSAParameters MLDSAPrivateKeyParameters MLDSAPublicKeyParameters MLKEMKeyGenerationParameters MLKEMParameters MLKEMPrivateKeyParameters MLKEMPublicKeyParameters ParametersWithRandom]
                   [org.bouncycastle.crypto.signers MLDSASigner]
                   [org.bouncycastle.util.test FixedSecureRandom])))

;; =============================================================================
;; 1. FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65) Size Constants
;; =============================================================================

(def ^{:doc "FIPS 203 ML-KEM-768 raw encapsulation key length in bytes."}
  mlkem768-ek-bytes 1184)

(def ^{:doc "FIPS 203 ML-KEM-768 raw decapsulation key length in bytes."}
  mlkem768-dk-bytes 2400)

(def ^{:doc "X.509 SPKI-encoded ML-KEM-768 public key length in bytes (22-byte header + 1184-byte raw key)."}
  mlkem768-spki-ek-bytes 1206)

(def ^{:doc "FIPS 203 ML-KEM-768 ciphertext length in bytes."}
  mlkem768-ct-bytes 1088)

(def ^{:doc "FIPS 203 ML-KEM-768 shared secret length in bytes."}
  mlkem768-ss-bytes 32)

(def ^{:doc "Classical X25519 shared secret length in bytes."}
  x25519-ss-bytes 32)

(def ^{:doc "FIPS 204 ML-DSA-65 public key length in bytes (Phase 2)."}
  mldsa65-pk-bytes 1952)

(def ^{:doc "X.509 SPKI-encoded ML-DSA-65 public key length in bytes (22-byte header + 1952-byte raw key)."}
  mldsa65-spki-pk-bytes 1974)

(def ^{:doc "FIPS 204 ML-DSA-65 raw secret key length in bytes (Phase 2)."}
  mldsa65-sk-bytes 4032)

(def ^{:doc "FIPS 204 ML-DSA-65 signature length in bytes (Phase 2)."}
  mldsa65-sig-bytes 3309)

(def ^{:doc "Classical Ed25519 raw public key length in bytes."}
  ed25519-pk-bytes 32)

(def ^{:doc "Classical Ed25519 signature length in bytes."}
  ed25519-sig-bytes 64)

(def ^{:doc "HKDF-SHA256 domain separation info string for BIP-047 Phase 1A/1B hybrid combiner."}
  hybrid-v2-hkdf-info "bitecho-hybrid-x25519-mlkem768-v2")

(def ^{:doc "12-byte X.509 SPKI ASN.1 DER hex prefix for Ed25519 public keys."}
  ed25519-spki-prefix-hex "302a300506032b6570032100")

(def ^{:doc "16-byte PKCS#8 ASN.1 DER hex prefix for Ed25519 private seeds."}
  ed25519-pkcs8-prefix-hex "302e020100300506032b657004220420")

(def ^{:doc "22-byte X.509 SPKI ASN.1 DER hex prefix for FIPS 204 ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18)."}
  mldsa65-spki-prefix-hex "308207b2300b0609608648016503040312038207a100")

(def ^{:doc "22-byte X.509 SPKI ASN.1 DER hex prefix for FIPS 203 ML-KEM-768 (OID 2.16.840.1.101.3.4.4.2)."}
  mlkem768-spki-prefix-hex "308204b2300b0609608648016503040402038204a100")

(def ^{:doc "12-byte X.509 SPKI ASN.1 DER hex prefix for X25519 public keys."}
  x25519-spki-prefix-hex "302a300506032b656e032100")

(def ^{:doc "16-byte PKCS#8 ASN.1 DER hex prefix for X25519 private keys."}
  x25519-pkcs8-prefix-hex "302e020100300506032b656e04220420")

(def ^{:doc "27-byte X.509 SPKI ASN.1 DER hex prefix for uncompressed EC P-256 public keys."}
  ec2-p256-spki-prefix-hex "3059301306072a8648ce3d020106082a8648ce3d03010703420004")

#?(:clj
   (def ^:private mlkem768-spki-header
     "Standard 22-byte X.509 SubjectPublicKeyInfo ASN.1 DER prefix for OID 2.16.840.1.101.3.4.4.2 (id-alg-ml-kem-768)."
     (fressian/hex->bytes mlkem768-spki-prefix-hex)))

#?(:clj
   (def ^:private mldsa65-spki-header
     "Standard 22-byte X.509 SubjectPublicKeyInfo ASN.1 DER prefix for OID 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65)."
     (fressian/hex->bytes mldsa65-spki-prefix-hex)))

;; =============================================================================
;; 2. Cross-Runtime PQC Protocols (BIP-047 §3)
;; =============================================================================

(defprotocol IPqcKem
  "Thin cross-runtime ML-KEM-768 (FIPS 203) Key Encapsulation Mechanism abstraction."
  (mlkem768-keygen [this]
    "Generates an ML-KEM-768 keypair returning `{:ok? true :public-key <bytes> :private-key <key>}` or fail-closed error map.")
  (mlkem768-encapsulate [this ek-bytes]
    "Encapsulates a 32-byte shared secret to `ek-bytes` (1184 B raw or 1206 B SPKI). Returns `{:ok? true :ciphertext <1088B> :shared-secret <32B>}` or fail-closed error map with `:diagnose`.")
  (mlkem768-decapsulate [this dk-key ct-bytes]
    "Decapsulates `ct-bytes` (1088 B) using `dk-key`. Returns `{:ok? true :shared-secret <32B>}` or fail-closed error map with `:diagnose`."))

(defprotocol IPqcDsa
  "Thin cross-runtime ML-DSA-65 (FIPS 204) Digital Signature abstraction (Phase 2)."
  (mldsa65-keygen [this]
    "Generates an ML-DSA-65 keypair.")
  (mldsa65-sign [this sk msg-bytes]
    "Signs `msg-bytes` with ML-DSA-65 secret key.")
  (mldsa65-verify [this pk msg-bytes sig-bytes]
    "Verifies an ML-DSA-65 signature."))

;; =============================================================================
;; 3. Sealed & Signature Crypto-Suite Registries (Fail-Closed, Rule 5)
;; =============================================================================

(def sealed-suite-registry
  "Canonical registry of 1:1 sealed-channel crypto suites (classical v1 + hybrid PQC v2)."
  {"suite-v1-aes256gcm"
   {:id "suite-v1-aes256gcm"
    :kex :x25519
    :aead :aes-256-gcm
    :pqc? false
    :version 1}

   "suite-v1-chacha20poly1305"
   {:id "suite-v1-chacha20poly1305"
    :kex :x25519
    :aead :chacha20-poly1305
    :pqc? false
    :version 1}

   "suite-v2-x25519-mlkem768-aes256gcm"
   {:id "suite-v2-x25519-mlkem768-aes256gcm"
    :kex :x25519-mlkem768
    :kem :ml-kem-768
    :aead :aes-256-gcm
    :pqc? true
    :version 2}

   "suite-v2-x25519-mlkem768-chacha20poly1305"
   {:id "suite-v2-x25519-mlkem768-chacha20poly1305"
    :kex :x25519-mlkem768
    :kem :ml-kem-768
    :aead :chacha20-poly1305
    :pqc? true
    :version 2}})

(def signature-suite-registry
  "Canonical registry of identity & envelope signature suites (BIP-047 Phase 1A/1B–2)."
  {:ed25519
   {:id :ed25519
    :pqc? false
    :pk-bytes 32
    :sig-bytes 64
    :active? true
    :phase 1}

   :hybrid-ed25519-mldsa65
   {:id :hybrid-ed25519-mldsa65
    :pqc? true
    :pk-bytes (+ 32 mldsa65-pk-bytes)
    :sig-bytes (+ 64 mldsa65-sig-bytes)
    :active? false
    :phase 2}})

(def default-signature-suite
  "Default signature suite for N+1 backward compatibility."
  :ed25519)

(defn- normalize-sealed-suite-id
  [suite-id]
  (cond
    (string? suite-id) (let [s (str/trim suite-id)] (when-not (str/blank? s) s))
    (keyword? suite-id) (name suite-id)
    :else nil))

(defn- normalize-sig-suite-id
  [suite-id]
  (cond
    (keyword? suite-id) suite-id
    (string? suite-id) (let [s (str/trim suite-id)] (when-not (str/blank? s) (keyword s)))
    :else nil))

(defn resolve-sealed-suite
  "Resolves `suite-id` against `sealed-suite-registry`.
   Fails closed on unknown/nil/blank suite IDs with a counted `:diagnose` effect (Rule 5)."
  [suite-id]
  (let [norm (normalize-sealed-suite-id suite-id)
        entry (when norm (get sealed-suite-registry norm))]
    (if entry
      {:ok? true :suite entry}
      {:ok? false
       :error :unknown-crypto-suite
       :suite-id suite-id
       :diagnose {:fx/type :fx/diagnose
                  :reason :unknown-crypto-suite
                  :suite-id suite-id}})))

(defn resolve-signature-suite
  "Resolves `suite-id` against `signature-suite-registry`.
   Fails closed on unknown/nil/blank suite IDs with a counted `:diagnose` effect (Rule 5)."
  [suite-id]
  (let [norm (normalize-sig-suite-id suite-id)
        entry (when norm (get signature-suite-registry norm))]
    (if entry
      {:ok? true :suite entry}
      {:ok? false
       :error :unknown-signature-suite
       :suite-id suite-id
       :diagnose {:fx/type :fx/diagnose
                  :reason :unknown-signature-suite
                  :suite-id suite-id}})))

;; =============================================================================
;; 4. Additive Envelope `:suite-id` Plumbing (N+1 Default & Fail-Closed Unknown)
;; =============================================================================

(defn tag-envelope-suite
  "Validates `suite-id` against `signature-suite-registry` and attaches `:suite-id` to `envelope`.
   Fails closed with `:diagnose` if `suite-id` is unknown or `envelope` is not a map."
  [envelope suite-id]
  (if-not (map? envelope)
    {:ok? false
     :error :invalid-envelope
     :diagnose {:fx/type :fx/diagnose :reason :invalid-envelope}}
    (let [res (resolve-signature-suite suite-id)]
      (if-not (:ok? res)
        res
        {:ok? true
         :suite-id (get-in res [:suite :id])
         :envelope (assoc envelope :suite-id (get-in res [:suite :id]))}))))

(defn validate-envelope-suite
  "Validates `:suite-id` on an incoming `envelope`.
   Omitted `:suite-id` defaults to `:ed25519` (`:defaulted? true`) for N+1 interop.
   Any unknown `:suite-id` fails closed with `:unknown-signature-suite` + `:diagnose`."
  [envelope]
  (if-not (map? envelope)
    {:ok? false
     :error :invalid-envelope
     :diagnose {:fx/type :fx/diagnose :reason :invalid-envelope}}
    (if-not (contains? envelope :suite-id)
      {:ok? true
       :suite-id default-signature-suite
       :suite (get signature-suite-registry default-signature-suite)
       :defaulted? true}
      (let [res (resolve-signature-suite (:suite-id envelope))]
        (if-not (:ok? res)
          res
          {:ok? true
           :suite-id (get-in res [:suite :id])
           :suite (:suite res)
           :defaulted? false})))))

;; =============================================================================
;; 5. Pure Hybrid X25519 + ML-KEM-768 Combiner (BIP-047 §4 Phase 1A/1B)
;; =============================================================================

(defn- all-zero-bytes?
  [bs]
  #?(:clj (let [^bytes arr bs
                n (alength arr)]
            (loop [i 0]
              (if (< i n)
                (if (zero? (aget arr i))
                  (recur (inc i))
                  false)
                true)))
     :cljs (let [n (.-length bs)]
             (loop [i 0]
               (if (< i n)
                 (if (zero? (aget bs i))
                   (recur (inc i))
                   false)
                 true)))))

(defn- concat-bytes
  [a b]
  #?(:clj (let [^bytes ba a
                ^bytes bb b
                na (alength ba)
                nb (alength bb)
                out (byte-array (+ na nb))]
            (System/arraycopy ba 0 out 0 na)
            (System/arraycopy bb 0 out na nb)
            out)
     :cljs (let [na (.-length a)
                 nb (.-length b)
                 out (js/Uint8Array. (+ na nb))]
             (.set out a 0)
             (.set out b na)
             out)))

(defn combine-hybrid-shared-secret
  "BIP-047 §4.1.2 hybrid secret combiner:
   `ikm = x25519_ss (32 B) || mlkem768_ss (32 B)`
   `shared_secret = HKDF-SHA256(ikm, salt=session-id, info=\"bitecho-hybrid-x25519-mlkem768-v2\", len=32)`
   Rejects nil, wrong-length, or all-zero secrets fail-closed with `:diagnose`."
  [x25519-ss mlkem768-ss session-id hkdf-sha256-fn]
  (cond
    (not (fn? hkdf-sha256-fn))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :missing-hkdf-fn
     :diagnose {:fx/type :fx/diagnose :reason :pqc-combiner-invalid-input :detail :missing-hkdf-fn}}

    (or (not (fressian/bytes? x25519-ss))
        (not= x25519-ss-bytes (fressian/count-bytes x25519-ss))
        (all-zero-bytes? x25519-ss))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :invalid-x25519-ss
     :diagnose {:fx/type :fx/diagnose :reason :pqc-combiner-invalid-input :detail :invalid-x25519-ss}}

    (or (not (fressian/bytes? mlkem768-ss))
        (not= mlkem768-ss-bytes (fressian/count-bytes mlkem768-ss))
        (all-zero-bytes? mlkem768-ss))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :invalid-mlkem768-ss
     :diagnose {:fx/type :fx/diagnose :reason :pqc-combiner-invalid-input :detail :invalid-mlkem768-ss}}

    (or (nil? session-id) (str/blank? (str session-id)))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :invalid-session-id
     :diagnose {:fx/type :fx/diagnose :reason :pqc-combiner-invalid-input :detail :invalid-session-id}}

    :else
    (let [ikm (concat-bytes x25519-ss mlkem768-ss)
          salt (fressian/utf8->bytes (str session-id))
          info (fressian/utf8->bytes hybrid-v2-hkdf-info)
          ss (hkdf-sha256-fn ikm salt info 32)]
      {:ok? true
       :shared-secret ss
       :info hybrid-v2-hkdf-info})))

;; =============================================================================
;; 6. Native JDK 25+ FIPS 203 ML-KEM-768 Provider (Compile-Safe on JDK 21 & CLJS)
;; =============================================================================

(defn jdk-mlkem768-available?
  "Returns true iff the active runtime exposes native JCA FIPS 203 ML-KEM-768."
  []
  #?(:clj (try
            (some? (KeyPairGenerator/getInstance "ML-KEM-768"))
            (catch Throwable _ false))
     :cljs false))

#?(:clj
   (defn spki->raw-mlkem768-ek
     "Extracts the raw 1,184-byte FIPS 203 ML-KEM-768 encapsulation key from either
      a raw 1,184-byte key or a 1,206-byte X.509 SPKI-wrapped key. Returns nil if invalid."
     [^bytes ek-bytes]
     (when (fressian/bytes? ek-bytes)
       (let [n (alength ek-bytes)
             ^bytes hdr mlkem768-spki-header
             hdr-len (alength hdr)]
         (cond
           (= n mlkem768-ek-bytes) ek-bytes
           (and (= n mlkem768-spki-ek-bytes)
                (Arrays/equals (Arrays/copyOfRange ek-bytes 0 hdr-len) hdr))
           (Arrays/copyOfRange ek-bytes hdr-len n)
           :else nil)))))

#?(:clj
   (defn- decode-mlkem768-public-key
     ^PublicKey [^bytes ek-bytes]
     (let [n (alength ek-bytes)
           spki-bytes (cond
                        (= n mlkem768-spki-ek-bytes) ek-bytes
                        (= n mlkem768-ek-bytes) (concat-bytes mlkem768-spki-header ek-bytes)
                        :else nil)]
       (when spki-bytes
         (let [kf (KeyFactory/getInstance "ML-KEM-768")]
           (.generatePublic kf (X509EncodedKeySpec. spki-bytes)))))))

#?(:clj
   (defn- decode-mlkem768-private-key
     ^PrivateKey [dk-key]
     (cond
       (instance? PrivateKey dk-key) dk-key
       (fressian/bytes? dk-key)
       (let [kf (KeyFactory/getInstance "ML-KEM-768")]
         (.generatePrivate kf (PKCS8EncodedKeySpec. ^bytes dk-key)))
       :else nil)))

#?(:clj
   (defn- invoke-jca-kem-encapsulate
     [^PublicKey pub-key]
     (let [kem-cls (Class/forName "javax.crypto.KEM")
           get-inst (.getMethod kem-cls "getInstance" (into-array Class [String]))
           kem (.invoke get-inst nil (object-array ["ML-KEM"]))
           new-enc (.getMethod kem-cls "newEncapsulator" (into-array Class [PublicKey]))
           enc (.invoke new-enc kem (object-array [pub-key]))
           enc-cls (.getClass enc)
           encap-m (.getMethod enc-cls "encapsulate" (into-array Class []))
           encap (.invoke encap-m enc (object-array []))
           encap-cls (.getClass encap)
           ct ^bytes (.invoke (.getMethod encap-cls "encapsulation" (into-array Class [])) encap (object-array []))
           key-obj (.invoke (.getMethod encap-cls "key" (into-array Class [])) encap (object-array []))
           ss ^bytes (.invoke (.getMethod (.getClass key-obj) "getEncoded" (into-array Class [])) key-obj (object-array []))]
       {:ciphertext ct :shared-secret ss})))

#?(:clj
   (defn- invoke-jca-kem-decapsulate
     [^PrivateKey priv-key ^bytes ct-bytes]
     (let [kem-cls (Class/forName "javax.crypto.KEM")
           get-inst (.getMethod kem-cls "getInstance" (into-array Class [String]))
           kem (.invoke get-inst nil (object-array ["ML-KEM"]))
           new-dec (.getMethod kem-cls "newDecapsulator" (into-array Class [PrivateKey]))
           dec-obj (.invoke new-dec kem (object-array [priv-key]))
           dec-cls (.getClass dec-obj)
           decap-m (.getMethod dec-cls "decapsulate" (into-array Class [(Class/forName "[B")]))
           key-obj (.invoke decap-m dec-obj (object-array [ct-bytes]))
           ss ^bytes (.invoke (.getMethod (.getClass key-obj) "getEncoded" (into-array Class [])) key-obj (object-array []))]
       {:shared-secret ss})))

(defn make-jdk-mlkem768-provider
  "Returns an `IPqcKem` provider backed by native JDK 25+ FIPS 203 ML-KEM-768 JCA.
   Fails closed with counted `:diagnose` on unavailable runtimes or malformed keys/ciphertexts."
  []
  #?(:clj
     (reify IPqcKem
       (mlkem768-keygen [_]
         (if-not (jdk-mlkem768-available?)
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}
           (try
             (let [kpg (KeyPairGenerator/getInstance "ML-KEM-768")
                   kp (.generateKeyPair kpg)
                   pub (.getPublic kp)
                   priv (.getPrivate kp)
                   raw-ek (spki->raw-mlkem768-ek (.getEncoded pub))]
               (if raw-ek
                 {:ok? true
                  :public-key raw-ek
                  :private-key (.getEncoded priv)}
                 {:ok? false
                  :error :pqc-kem-keygen-failed
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-keygen-failed}}))
             (catch Throwable t
               {:ok? false
                :error :pqc-kem-keygen-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-keygen-failed}}))))

       (mlkem768-encapsulate [_ ek-bytes]
         (cond
           (not (jdk-mlkem768-available?))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ek-bytes))
               (not (contains? #{mlkem768-ek-bytes mlkem768-spki-ek-bytes}
                               (fressian/count-bytes ek-bytes))))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-key
                       :actual-bytes (when (fressian/bytes? ek-bytes)
                                       (fressian/count-bytes ek-bytes))}}

           :else
           (try
             (let [pub-key (decode-mlkem768-public-key ek-bytes)]
               (if-not pub-key
                 {:ok? false
                  :error :pqc-kem-invalid-key
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}
                 (let [{:keys [ciphertext shared-secret]} (invoke-jca-kem-encapsulate pub-key)]
                   {:ok? true
                    :ciphertext ciphertext
                    :shared-secret shared-secret})))
             (catch Throwable t
               {:ok? false
                :error :pqc-kem-invalid-key
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}))))

       (mlkem768-decapsulate [_ dk-key ct-bytes]
         (cond
           (not (jdk-mlkem768-available?))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ct-bytes))
               (not= mlkem768-ct-bytes (fressian/count-bytes ct-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-ciphertext
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-ciphertext
                       :actual-bytes (when (fressian/bytes? ct-bytes)
                                       (fressian/count-bytes ct-bytes))}}

           (not (or (instance? PrivateKey dk-key) (fressian/bytes? dk-key)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}

           :else
           (try
             (let [priv-obj (decode-mlkem768-private-key dk-key)
                   {:keys [shared-secret]} (invoke-jca-kem-decapsulate priv-obj ct-bytes)]
               {:ok? true
                :shared-secret shared-secret})
             (catch Throwable t
               {:ok? false
                :error :pqc-kem-decaps-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-decaps-failed}})))))
     :cljs
     (reify IPqcKem
       (mlkem768-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-encapsulate [_ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-decapsulate [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

;; =============================================================================
;; 7. Cross-Runtime BIP-047 Phase 1B Providers (BouncyCastle JDK 21 & @noble/post-quantum CLJS)
;; =============================================================================

(defn bc-mlkem768-available?
  "Returns true iff BouncyCastle FIPS 203 ML-KEM-768 is available on the JVM classpath."
  []
  #?(:clj (try
            (some? MLKEMParameters/ml_kem_768)
            (catch Throwable _ false))
     :cljs false))

(defn make-bc-mlkem768-provider
  "Returns an `IPqcKem` provider backed by BouncyCastle (`bcprov-jdk18on >= 1.79`) FIPS 203 ML-KEM-768.
   Serves as the JDK 21 fallback on JVM runtimes lacking native JDK 25+ `javax.crypto.KEM`."
  []
  #?(:clj
     (reify IPqcKem
       (mlkem768-keygen [_]
         (try
           (let [kpg (doto (MLKEMKeyPairGenerator.)
                       (.init (MLKEMKeyGenerationParameters. (SecureRandom.) MLKEMParameters/ml_kem_768)))
                 kp (.generateKeyPair kpg)
                 pub ^MLKEMPublicKeyParameters (.getPublic kp)
                 priv ^MLKEMPrivateKeyParameters (.getPrivate kp)]
             {:ok? true
              :public-key (.getEncoded pub)
              :private-key (.getEncoded priv)})
           (catch Throwable t
             {:ok? false
              :error :pqc-kem-keygen-failed
              :message (.getMessage t)
              :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-keygen-failed}})))

       (mlkem768-encapsulate [_ ek-bytes]
         (let [raw-ek (when (fressian/bytes? ek-bytes) (spki->raw-mlkem768-ek ek-bytes))]
           (if-not raw-ek
             {:ok? false
              :error :pqc-kem-invalid-key
              :diagnose {:fx/type :fx/diagnose
                         :reason :pqc-kem-invalid-key
                         :actual-bytes (when (fressian/bytes? ek-bytes)
                                         (fressian/count-bytes ek-bytes))}}
             (try
               (let [pub (MLKEMPublicKeyParameters. MLKEMParameters/ml_kem_768 raw-ek)
                     gen (MLKEMGenerator. (SecureRandom.))
                     enc (.generateEncapsulated gen pub)]
                 {:ok? true
                  :ciphertext (.getEncapsulation enc)
                  :shared-secret (.getSecret enc)})
               (catch Throwable t
                 {:ok? false
                  :error :pqc-kem-invalid-key
                  :message (.getMessage t)
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}})))))

       (mlkem768-decapsulate [_ dk-bytes ct-bytes]
         (cond
           (or (not (fressian/bytes? ct-bytes))
               (not= mlkem768-ct-bytes (fressian/count-bytes ct-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-ciphertext
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-ciphertext
                       :actual-bytes (when (fressian/bytes? ct-bytes)
                                       (fressian/count-bytes ct-bytes))}}

           (or (not (fressian/bytes? dk-bytes))
               (not= mlkem768-dk-bytes (fressian/count-bytes dk-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-key
                       :actual-bytes (when (fressian/bytes? dk-bytes)
                                       (fressian/count-bytes dk-bytes))}}

           :else
           (try
             (let [priv (MLKEMPrivateKeyParameters. MLKEMParameters/ml_kem_768 ^bytes dk-bytes)
                   ext (MLKEMExtractor. priv)
                   ss (.extractSecret ext ^bytes ct-bytes)]
               {:ok? true
                :shared-secret ss})
             (catch Throwable t
               {:ok? false
                :error :pqc-kem-decaps-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-decaps-failed}})))))
     :cljs
     (reify IPqcKem
       (mlkem768-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-encapsulate [_ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-decapsulate [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

#?(:cljs
   (defn- get-noble-mlkem768-api []
     (when (and (exists? js/globalThis) (some? (.-__BITECHO_NOBLE_MLKEM768__ js/globalThis)))
       (.-__BITECHO_NOBLE_MLKEM768__ js/globalThis))))

(defn make-noble-mlkem768-provider
  "Returns an `IPqcKem` provider backed by Cure53-audited @noble/post-quantum ML-KEM-768
   for Node.js and Browser CLJS runtimes."
  []
  #?(:cljs
     (reify IPqcKem
       (mlkem768-keygen [_]
         (if-let [api (get-noble-mlkem768-api)]
           (try
             (let [kp (.keygen api)]
               {:ok? true
                :public-key (.-publicKey kp)
                :private-key (.-secretKey kp)})
             (catch :default e
               {:ok? false
                :error :pqc-kem-keygen-failed
                :message (str e)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-keygen-failed}}))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))

       (mlkem768-encapsulate [_ ek-bytes]
         (cond
           (not (get-noble-mlkem768-api))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ek-bytes))
               (not= mlkem768-ek-bytes (fressian/count-bytes ek-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-key
                       :actual-bytes (when (fressian/bytes? ek-bytes)
                                       (fressian/count-bytes ek-bytes))}}

           :else
           (try
             (let [api (get-noble-mlkem768-api)
                   enc (.encapsulate api ek-bytes)]
               {:ok? true
                :ciphertext (.-cipherText enc)
                :shared-secret (.-sharedSecret enc)})
             (catch :default e
               {:ok? false
                :error :pqc-kem-invalid-key
                :message (str e)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}))))

       (mlkem768-decapsulate [_ dk-bytes ct-bytes]
         (cond
           (not (get-noble-mlkem768-api))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ct-bytes))
               (not= mlkem768-ct-bytes (fressian/count-bytes ct-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-ciphertext
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-ciphertext
                       :actual-bytes (when (fressian/bytes? ct-bytes)
                                       (fressian/count-bytes ct-bytes))}}

           (or (not (fressian/bytes? dk-bytes))
               (not= mlkem768-dk-bytes (fressian/count-bytes dk-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:fx/type :fx/diagnose
                       :reason :pqc-kem-invalid-key
                       :actual-bytes (when (fressian/bytes? dk-bytes)
                                       (fressian/count-bytes dk-bytes))}}

           :else
           (try
             (let [api (get-noble-mlkem768-api)
                   ss (.decapsulate api ct-bytes dk-bytes)]
               {:ok? true
                :shared-secret ss})
             (catch :default e
               {:ok? false
                :error :pqc-kem-decaps-failed
                :message (str e)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-decaps-failed}})))))
     :clj
     (reify IPqcKem
       (mlkem768-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-encapsulate [_ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-decapsulate [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

(defn default-mlkem768-provider
  "Returns the active runtime's default `IPqcKem` provider:
   - JVM (`:clj`): native JDK 25+ JCA when available (with automatic BouncyCastle dispatch
     for raw 2,400-byte deterministic decapsulation keys), else BouncyCastle JDK 21 fallback.
   - CLJS (`:cljs`): vendored `@noble/post-quantum` ML-KEM-768."
  []
  #?(:clj (if (jdk-mlkem768-available?)
            (let [jdk (make-jdk-mlkem768-provider)
                  bc (make-bc-mlkem768-provider)]
              (reify IPqcKem
                (mlkem768-keygen [_] (mlkem768-keygen jdk))
                (mlkem768-encapsulate [_ ek-bytes] (mlkem768-encapsulate jdk ek-bytes))
                (mlkem768-decapsulate [_ dk-key ct-bytes]
                  (if (and (fressian/bytes? dk-key)
                           (= mlkem768-dk-bytes (fressian/count-bytes dk-key)))
                    (mlkem768-decapsulate bc dk-key ct-bytes)
                    (mlkem768-decapsulate jdk dk-key ct-bytes)))))
            (make-bc-mlkem768-provider))
     :cljs (make-noble-mlkem768-provider)))

(defn mlkem768-keygen-deterministic
  "Deterministic FIPS 203 ML-KEM.KeyGen_internal(d || z) for NIST KAT verification.
   `seed-64` must be a 64-byte buffer (`d` 32B || `z` 32B)."
  [seed-64]
  (if (or (not (fressian/bytes? seed-64))
          (not= 64 (fressian/count-bytes seed-64)))
    {:ok? false
     :error :pqc-kem-invalid-seed
     :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-seed}}
    #?(:clj (try
              (let [kpg (doto (MLKEMKeyPairGenerator.)
                          (.init (MLKEMKeyGenerationParameters. (FixedSecureRandom. ^bytes seed-64)
                                                                MLKEMParameters/ml_kem_768)))
                    kp (.generateKeyPair kpg)
                    pub ^MLKEMPublicKeyParameters (.getPublic kp)
                    priv ^MLKEMPrivateKeyParameters (.getPrivate kp)]
                {:ok? true
                 :public-key (.getEncoded pub)
                 :private-key (.getEncoded priv)})
              (catch Throwable t
                {:ok? false
                 :error :pqc-kem-keygen-failed
                 :message (.getMessage t)
                 :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-keygen-failed}}))
       :cljs (if-let [api (get-noble-mlkem768-api)]
               (try
                 (let [kp (.keygen api seed-64)]
                   {:ok? true
                    :public-key (.-publicKey kp)
                    :private-key (.-secretKey kp)})
                 (catch :default e
                   {:ok? false
                    :error :pqc-kem-keygen-failed
                    :message (str e)
                    :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-keygen-failed}}))
               {:ok? false
                :error :pqc-provider-unavailable
                :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

(defn mlkem768-encapsulate-deterministic
  "Deterministic FIPS 203 ML-KEM.Encaps_internal(ek, m) for NIST KAT verification.
   `ek-bytes` must be 1,184 bytes and `msg-32` must be 32 bytes."
  [ek-bytes msg-32]
  (cond
    (or (not (fressian/bytes? ek-bytes))
        (not= mlkem768-ek-bytes (fressian/count-bytes ek-bytes)))
    {:ok? false
     :error :pqc-kem-invalid-key
     :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}

    (or (not (fressian/bytes? msg-32))
        (not= 32 (fressian/count-bytes msg-32)))
    {:ok? false
     :error :pqc-kem-invalid-seed
     :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-seed}}

    :else
    #?(:clj (try
              (let [pub (MLKEMPublicKeyParameters. MLKEMParameters/ml_kem_768 ^bytes ek-bytes)
                    gen (MLKEMGenerator. (FixedSecureRandom. ^bytes msg-32))
                    enc (.generateEncapsulated gen pub)]
                {:ok? true
                 :ciphertext (.getEncapsulation enc)
                 :shared-secret (.getSecret enc)})
              (catch Throwable t
                {:ok? false
                 :error :pqc-kem-invalid-key
                 :message (.getMessage t)
                 :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}))
       :cljs (if-let [api (get-noble-mlkem768-api)]
               (try
                 (let [enc (.encapsulate api ek-bytes msg-32)]
                   {:ok? true
                    :ciphertext (.-cipherText enc)
                    :shared-secret (.-sharedSecret enc)})
                 (catch :default e
                   {:ok? false
                    :error :pqc-kem-invalid-key
                    :message (str e)
                    :diagnose {:fx/type :fx/diagnose :reason :pqc-kem-invalid-key}}))
               {:ok? false
                :error :pqc-provider-unavailable
                :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

;; =============================================================================
;; 8. Cross-Runtime BIP-047 Phase 2A FIPS 204 ML-DSA-65 Providers
;; =============================================================================

(defn jdk-mldsa65-available?
  "Returns true iff the active runtime exposes native JCA FIPS 204 ML-DSA-65."
  []
  #?(:clj (try
            (and (some? (KeyPairGenerator/getInstance "ML-DSA-65"))
                 (some? (Signature/getInstance "ML-DSA-65")))
            (catch Throwable _ false))
     :cljs false))

(defn bc-mldsa65-available?
  "Returns true iff BouncyCastle FIPS 204 ML-DSA-65 is available on the JVM classpath."
  []
  #?(:clj (try
            (some? MLDSAParameters/ml_dsa_65)
            (catch Throwable _ false))
     :cljs false))

#?(:clj
   (defn spki->raw-mldsa65-pk
     "Extracts the raw 1,952-byte FIPS 204 ML-DSA-65 public key from either
      a raw 1,952-byte key or a 1,974-byte X.509 SPKI-wrapped key. Returns nil if invalid."
     [^bytes pk-bytes]
     (when (fressian/bytes? pk-bytes)
       (let [n (alength pk-bytes)
             ^bytes hdr mldsa65-spki-header
             hdr-len (alength hdr)]
         (cond
           (= n mldsa65-pk-bytes) pk-bytes
           (and (= n mldsa65-spki-pk-bytes)
                (Arrays/equals (Arrays/copyOfRange pk-bytes 0 hdr-len) hdr))
           (Arrays/copyOfRange pk-bytes hdr-len n)
           :else nil)))))

#?(:clj
   (defn- decode-mldsa65-public-key
     ^PublicKey [^bytes pk-bytes]
     (let [n (alength pk-bytes)
           spki-bytes (cond
                        (= n mldsa65-spki-pk-bytes) pk-bytes
                        (= n mldsa65-pk-bytes) (concat-bytes mldsa65-spki-header pk-bytes)
                        :else nil)]
       (when spki-bytes
         (let [kf (KeyFactory/getInstance "ML-DSA-65")]
           (.generatePublic kf (X509EncodedKeySpec. spki-bytes)))))))

#?(:clj
   (defn- decode-mldsa65-private-key
     ^PrivateKey [sk-key]
     (cond
       (instance? PrivateKey sk-key) sk-key
       (fressian/bytes? sk-key)
       (let [kf (KeyFactory/getInstance "ML-DSA-65")]
         (.generatePrivate kf (PKCS8EncodedKeySpec. ^bytes sk-key)))
       :else nil)))

(defn make-jdk-mldsa65-provider
  "Returns an `IPqcDsa` provider backed by native JDK 25+ FIPS 204 ML-DSA-65 JCA."
  []
  #?(:clj
     (reify IPqcDsa
       (mldsa65-keygen [_]
         (if-not (jdk-mldsa65-available?)
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}
           (try
             (let [kpg (KeyPairGenerator/getInstance "ML-DSA-65")
                   kp (.generateKeyPair kpg)
                   raw-pk (spki->raw-mldsa65-pk (.getEncoded (.getPublic kp)))]
               (if raw-pk
                 {:ok? true
                  :public-key raw-pk
                  :private-key (.getEncoded (.getPrivate kp))}
                 {:ok? false
                  :error :pqc-dsa-keygen-failed
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-keygen-failed}}))
             (catch Throwable t
               {:ok? false
                :error :pqc-dsa-keygen-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-keygen-failed}}))))

       (mldsa65-sign [_ sk-key msg-bytes]
         (cond
           (not (jdk-mldsa65-available?))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (not (fressian/bytes? msg-bytes))
           {:ok? false
            :error :pqc-dsa-invalid-message
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

           (not (or (instance? PrivateKey sk-key) (fressian/bytes? sk-key)))
           {:ok? false
            :error :pqc-dsa-invalid-key
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

           :else
           (try
             (let [priv-obj (decode-mldsa65-private-key sk-key)
                   signer (doto (Signature/getInstance "ML-DSA-65")
                            (.initSign priv-obj)
                            (.update ^bytes msg-bytes))]
               {:ok? true
                :signature (.sign signer)})
             (catch Throwable t
               {:ok? false
                :error :pqc-dsa-sign-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-sign-failed}}))))

       (mldsa65-verify [_ pk-bytes msg-bytes sig-bytes]
         (cond
           (not (jdk-mldsa65-available?))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? pk-bytes))
               (not (contains? #{mldsa65-pk-bytes mldsa65-spki-pk-bytes}
                               (fressian/count-bytes pk-bytes))))
           {:ok? false
            :error :pqc-dsa-invalid-key
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

           (not (fressian/bytes? msg-bytes))
           {:ok? false
            :error :pqc-dsa-invalid-message
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

           (or (not (fressian/bytes? sig-bytes))
               (not= mldsa65-sig-bytes (fressian/count-bytes sig-bytes)))
           {:ok? false
            :error :pqc-dsa-invalid-sig
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-sig}}

           :else
           (try
             (let [pub-obj (decode-mldsa65-public-key pk-bytes)
                   verifier (doto (Signature/getInstance "ML-DSA-65")
                              (.initVerify pub-obj)
                              (.update ^bytes msg-bytes))]
               (if (.verify verifier ^bytes sig-bytes)
                 {:ok? true}
                 {:ok? false
                  :error :pqc-dsa-verify-failed
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-verify-failed}}))
             (catch Throwable t
               {:ok? false
                :error :pqc-dsa-verify-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-verify-failed}})))))
     :cljs
     (reify IPqcDsa
       (mldsa65-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mldsa65-sign [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mldsa65-verify [_ _ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

(defn make-bc-mldsa65-provider
  "Returns an `IPqcDsa` provider backed by BouncyCastle (`bcprov-jdk18on >= 1.79`) FIPS 204 ML-DSA-65.
   Serves as the JDK 21 fallback on JVM runtimes lacking native JDK 25+ ML-DSA-65."
  []
  #?(:clj
     (reify IPqcDsa
       (mldsa65-keygen [_]
         (try
           (let [kpg (doto (MLDSAKeyPairGenerator.)
                       (.init (MLDSAKeyGenerationParameters. (SecureRandom.) MLDSAParameters/ml_dsa_65)))
                 kp (.generateKeyPair kpg)
                 pub ^MLDSAPublicKeyParameters (.getPublic kp)
                 priv ^MLDSAPrivateKeyParameters (.getPrivate kp)]
             {:ok? true
              :public-key (.getEncoded pub)
              :private-key (.getEncoded priv)})
           (catch Throwable t
             {:ok? false
              :error :pqc-dsa-keygen-failed
              :message (.getMessage t)
              :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-keygen-failed}})))

       (mldsa65-sign [_ sk-bytes msg-bytes]
         (cond
           (not (fressian/bytes? msg-bytes))
           {:ok? false
            :error :pqc-dsa-invalid-message
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

           (or (not (fressian/bytes? sk-bytes))
               (not= mldsa65-sk-bytes (fressian/count-bytes sk-bytes)))
           {:ok? false
            :error :pqc-dsa-invalid-key
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

           :else
           (try
             (let [priv (MLDSAPrivateKeyParameters. MLDSAParameters/ml_dsa_65 ^bytes sk-bytes)
                   signer (doto (MLDSASigner.)
                            (.init true (ParametersWithRandom. priv (SecureRandom.)))
                            (.update ^bytes msg-bytes 0 (alength ^bytes msg-bytes)))]
               {:ok? true
                :signature (.generateSignature signer)})
             (catch Throwable t
               {:ok? false
                :error :pqc-dsa-sign-failed
                :message (.getMessage t)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-sign-failed}}))))

       (mldsa65-verify [_ pk-bytes msg-bytes sig-bytes]
         (let [raw-pk (when (fressian/bytes? pk-bytes) (spki->raw-mldsa65-pk pk-bytes))]
           (cond
             (not raw-pk)
             {:ok? false
              :error :pqc-dsa-invalid-key
              :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

             (not (fressian/bytes? msg-bytes))
             {:ok? false
              :error :pqc-dsa-invalid-message
              :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

             (or (not (fressian/bytes? sig-bytes))
                 (not= mldsa65-sig-bytes (fressian/count-bytes sig-bytes)))
             {:ok? false
              :error :pqc-dsa-invalid-sig
              :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-sig}}

             :else
             (try
               (let [pub (MLDSAPublicKeyParameters. MLDSAParameters/ml_dsa_65 raw-pk)
                     verifier (doto (MLDSASigner.)
                                (.init false pub)
                                (.update ^bytes msg-bytes 0 (alength ^bytes msg-bytes)))]
                 (if (.verifySignature verifier ^bytes sig-bytes)
                   {:ok? true}
                   {:ok? false
                    :error :pqc-dsa-verify-failed
                    :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-verify-failed}}))
               (catch Throwable t
                 {:ok? false
                  :error :pqc-dsa-verify-failed
                  :message (.getMessage t)
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-verify-failed}}))))))
     :cljs
     (reify IPqcDsa
       (mldsa65-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mldsa65-sign [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mldsa65-verify [_ _ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

#?(:cljs
   (defn- get-noble-mldsa65-api []
     (when (and (exists? js/globalThis) (some? (.-__BITECHO_NOBLE_MLDSA65__ js/globalThis)))
       (.-__BITECHO_NOBLE_MLDSA65__ js/globalThis))))

(defn make-noble-mldsa65-provider
  "Returns an `IPqcDsa` provider backed by Cure53-audited @noble/post-quantum ML-DSA-65
   for Node.js and Browser CLJS runtimes."
  []
  #?(:cljs
     (reify IPqcDsa
       (mldsa65-keygen [_]
         (if-let [api (get-noble-mldsa65-api)]
           (try
             (let [kp (.keygen api)]
               {:ok? true
                :public-key (.-publicKey kp)
                :private-key (.-secretKey kp)})
             (catch :default e
               {:ok? false
                :error :pqc-dsa-keygen-failed
                :message (str e)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-keygen-failed}}))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))

       (mldsa65-sign [_ sk-bytes msg-bytes]
         (cond
           (not (get-noble-mldsa65-api))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (not (fressian/bytes? msg-bytes))
           {:ok? false
            :error :pqc-dsa-invalid-message
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

           (or (not (fressian/bytes? sk-bytes))
               (not= mldsa65-sk-bytes (fressian/count-bytes sk-bytes)))
           {:ok? false
            :error :pqc-dsa-invalid-key
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

           :else
           (try
             (let [api (get-noble-mldsa65-api)]
               {:ok? true
                :signature (.sign api msg-bytes sk-bytes)})
             (catch :default e
               {:ok? false
                :error :pqc-dsa-sign-failed
                :message (str e)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-sign-failed}}))))

       (mldsa65-verify [_ pk-bytes msg-bytes sig-bytes]
         (cond
           (not (get-noble-mldsa65-api))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? pk-bytes))
               (not= mldsa65-pk-bytes (fressian/count-bytes pk-bytes)))
           {:ok? false
            :error :pqc-dsa-invalid-key
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

           (not (fressian/bytes? msg-bytes))
           {:ok? false
            :error :pqc-dsa-invalid-message
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

           (or (not (fressian/bytes? sig-bytes))
               (not= mldsa65-sig-bytes (fressian/count-bytes sig-bytes)))
           {:ok? false
            :error :pqc-dsa-invalid-sig
            :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-sig}}

           :else
           (try
             (let [api (get-noble-mldsa65-api)]
               (if (.verify api sig-bytes msg-bytes pk-bytes)
                 {:ok? true}
                 {:ok? false
                  :error :pqc-dsa-verify-failed
                  :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-verify-failed}}))
             (catch :default e
               {:ok? false
                :error :pqc-dsa-verify-failed
                :message (str e)
                :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-verify-failed}})))))
     :clj
     (reify IPqcDsa
       (mldsa65-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mldsa65-sign [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}})
       (mldsa65-verify [_ _ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

#?(:clj
   (def ^:private delayed-jdk-mldsa65-available?
     (delay (jdk-mldsa65-available?))))

#?(:clj
   (def ^:private delayed-default-mldsa65-provider
     (delay
       (let [bc (make-bc-mldsa65-provider)]
         (if @delayed-jdk-mldsa65-available?
           (let [jdk (make-jdk-mldsa65-provider)]
             (reify IPqcDsa
               (mldsa65-keygen [_] (mldsa65-keygen jdk))
               (mldsa65-sign [_ sk-key msg-bytes]
                 (if (and (fressian/bytes? sk-key)
                          (= mldsa65-sk-bytes (fressian/count-bytes sk-key)))
                   (mldsa65-sign bc sk-key msg-bytes)
                   (mldsa65-sign jdk sk-key msg-bytes)))
               (mldsa65-verify [_ pk-bytes msg-bytes sig-bytes]
                 ;; Use BC raw parameter verify directly (avoids per-call KeyFactory ASN.1 wrapping on JDK 25)
                 (mldsa65-verify bc pk-bytes msg-bytes sig-bytes))))
           bc)))))

(defn default-mldsa65-provider
  "Returns the active runtime's default `IPqcDsa` provider:
   - JVM (`:clj`): native JDK 25+ JCA keygen + raw BouncyCastle verify/sign fallback (0 per-call JCA KeyFactory overhead).
   - CLJS (`:cljs`): vendored `@noble/post-quantum` ML-DSA-65."
  []
  #?(:clj @delayed-default-mldsa65-provider
     :cljs (make-noble-mldsa65-provider)))

(defn mldsa65-keygen-deterministic
  "Deterministic FIPS 204 ML-DSA.KeyGen_internal(seed-32) for NIST KATs & deterministic identity derivation."
  [seed-32]
  (if (or (not (fressian/bytes? seed-32))
          (not= 32 (fressian/count-bytes seed-32)))
    {:ok? false
     :error :pqc-dsa-invalid-seed
     :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-seed}}
    #?(:clj (try
              (let [kpg (doto (MLDSAKeyPairGenerator.)
                          (.init (MLDSAKeyGenerationParameters. (FixedSecureRandom. ^bytes seed-32)
                                                                MLDSAParameters/ml_dsa_65)))
                    kp (.generateKeyPair kpg)
                    pub ^MLDSAPublicKeyParameters (.getPublic kp)
                    priv ^MLDSAPrivateKeyParameters (.getPrivate kp)]
                {:ok? true
                 :public-key (.getEncoded pub)
                 :private-key (.getEncoded priv)})
              (catch Throwable t
                {:ok? false
                 :error :pqc-dsa-keygen-failed
                 :message (.getMessage t)
                 :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-keygen-failed}}))
       :cljs (if-let [api (get-noble-mldsa65-api)]
               (try
                 (let [kp (.keygen api seed-32)]
                   {:ok? true
                    :public-key (.-publicKey kp)
                    :private-key (.-secretKey kp)})
                 (catch :default e
                   {:ok? false
                    :error :pqc-dsa-keygen-failed
                    :message (str e)
                    :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-keygen-failed}}))
               {:ok? false
                :error :pqc-provider-unavailable
                :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

(defn mldsa65-sign-deterministic
  "Deterministic FIPS 204 ML-DSA.Sign (zero extra entropy) for NIST KAT verification."
  [sk-bytes msg-bytes]
  (cond
    (not (fressian/bytes? msg-bytes))
    {:ok? false
     :error :pqc-dsa-invalid-message
     :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

    (or (not (fressian/bytes? sk-bytes))
        (not= mldsa65-sk-bytes (fressian/count-bytes sk-bytes)))
    {:ok? false
     :error :pqc-dsa-invalid-key
     :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

    :else
    #?(:clj (try
              (let [priv (MLDSAPrivateKeyParameters. MLDSAParameters/ml_dsa_65 ^bytes sk-bytes)
                    signer (doto (MLDSASigner.)
                             (.init true priv)
                             (.update ^bytes msg-bytes 0 (alength ^bytes msg-bytes)))]
                {:ok? true
                 :signature (.generateSignature signer)})
              (catch Throwable t
                {:ok? false
                 :error :pqc-dsa-sign-failed
                 :message (.getMessage t)
                 :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-sign-failed}}))
       :cljs (if-let [api (get-noble-mldsa65-api)]
               (try
                 {:ok? true
                  :signature (.sign api msg-bytes sk-bytes #js {:extraEntropy false})}
                 (catch :default e
                   {:ok? false
                    :error :pqc-dsa-sign-failed
                    :message (str e)
                    :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-sign-failed}}))
               {:ok? false
                :error :pqc-provider-unavailable
                :diagnose {:fx/type :fx/diagnose :reason :pqc-provider-unavailable}}))))

;; =============================================================================
;; 9. Hybrid Ed25519 + ML-DSA-65 Signatures, Fixed-Width Account IDs & BIP-043 Widening
;; =============================================================================

(defn mldsa65-pk-binding-bytes
  "Canonical domain-separated bytes for binding an ML-DSA-65 public key to an Ed25519
   authority/owner public key (`bitecho-mldsa65-pk-bind-v2|<norm-ed25519-hex>|<norm-mldsa65-hex>`).
   Prevents classical MITM inline key-substitution during N+1 unpinned migration."
  [norm-ed25519-hex norm-mldsa65-hex]
  (fressian/utf8->bytes (str "bitecho-mldsa65-pk-bind-v2|"
                             (str/lower-case (str/trim (str norm-ed25519-hex)))
                             "|"
                             (str/lower-case (str/trim (str norm-mldsa65-hex))))))

(defn- strip-ed25519-raw32
  [ed-pk]
  (when (fressian/bytes? ed-pk)
    (let [n (fressian/count-bytes ed-pk)]
      (cond
        (= n ed25519-pk-bytes) ed-pk
        (= n 44) (let [hdr (fressian/hex->bytes "302a300506032b6570032100")
                       ok? (every? true? (for [i (range 12)]
                                           (= #?(:clj (aget ^bytes ed-pk i) :cljs (aget ^js ed-pk i))
                                              #?(:clj (aget ^bytes hdr i) :cljs (aget ^js hdr i)))))]
                   (when ok?
                     #?(:clj (let [out (byte-array 32)]
                               (System/arraycopy ed-pk 12 out 0 32)
                               out)
                        :cljs (.subarray ed-pk 12 44))))
        :else nil))))

(defn- strip-mldsa65-raw1952
  [dsa-pk]
  (when (fressian/bytes? dsa-pk)
    (let [n (fressian/count-bytes dsa-pk)]
      (cond
        (= n mldsa65-pk-bytes) dsa-pk
        (= n mldsa65-spki-pk-bytes)
        (let [hdr (fressian/hex->bytes mldsa65-spki-prefix-hex)
              ok? (every? true? (for [i (range 22)]
                                  (= #?(:clj (aget ^bytes dsa-pk i) :cljs (aget ^js dsa-pk i))
                                     #?(:clj (aget ^bytes hdr i) :cljs (aget ^js hdr i)))))]
          (when ok?
            #?(:clj (let [out (byte-array mldsa65-pk-bytes)]
                      (System/arraycopy dsa-pk 22 out 0 mldsa65-pk-bytes)
                      out)
               :cljs (.subarray dsa-pk 22 mldsa65-spki-pk-bytes))))
        :else nil))))

(defn compute-account-id
  "Computes a canonical fixed-width 64-hex account/authority digest unified onto Wave 1
   `\"bitecho-pid-v1|\"` domain separation (with SPKI stripping to canonical raw bytes):
   - `:hybrid-ed25519-mldsa65`: `SHA-256(\"bitecho-pid-v1|\" || 0x02 || raw-ed25519-32B || raw-mldsa65-1952B)`
   - `:mldsa65`: `SHA-256(\"bitecho-pid-v1|\" || 0x03 || raw-mldsa65-1952B)`
   - `:ed25519` (or raw Ed25519 bytes/hex): canonical lowercase hex (v0 N+1 compat)."
  [pk-or-map sha256-fn]
  (cond
    (and (map? pk-or-map) (= :hybrid-ed25519-mldsa65 (:sig-alg pk-or-map)))
    (let [ed-raw (strip-ed25519-raw32 (:ed25519-pk pk-or-map))
          dsa-raw (strip-mldsa65-raw1952 (:mldsa65-pk pk-or-map))]
      (when (and ed-raw dsa-raw)
        (let [domain (fressian/utf8->bytes "bitecho-pid-v1|")
              tag #?(:clj (byte-array [(unchecked-byte 0x02)])
                     :cljs (js/Uint8Array. #js [0x02]))
              buf (concat-bytes (concat-bytes (concat-bytes domain tag) ed-raw) dsa-raw)]
          (fressian/bytes->hex (sha256-fn buf)))))

    (and (map? pk-or-map) (= :mldsa65 (:sig-alg pk-or-map)))
    (when-let [dsa-raw (strip-mldsa65-raw1952 (:mldsa65-pk pk-or-map))]
      (let [domain (fressian/utf8->bytes "bitecho-pid-v1|")
            tag #?(:clj (byte-array [(unchecked-byte 0x03)])
                   :cljs (js/Uint8Array. #js [0x03]))
            buf (concat-bytes (concat-bytes domain tag) dsa-raw)]
        (fressian/bytes->hex (sha256-fn buf))))

    (and (map? pk-or-map) (fressian/bytes? (:ed25519-pk pk-or-map)))
    (fressian/bytes->hex (:ed25519-pk pk-or-map))

    (fressian/bytes? pk-or-map)
    (fressian/bytes->hex pk-or-map)

    (string? pk-or-map)
    (str/lower-case (str/trim pk-or-map))

    :else nil))

(defn hybrid-sign
  "Signs `msg-bytes` with BOTH Ed25519 and ML-DSA-65 (`:hybrid-ed25519-mldsa65`).
   Returns `{:ok? true :sig-alg :hybrid-ed25519-mldsa65 :ed25519-sig <64B> :mldsa65-sig <3309B>}`
   or fails closed with counted `:diagnose`."
  ([hybrid-sk msg-bytes ed25519-sign-fn]
   (hybrid-sign hybrid-sk msg-bytes ed25519-sign-fn (default-mldsa65-provider)))
  ([hybrid-sk msg-bytes ed25519-sign-fn dsa-provider]
   (if-not (and (map? hybrid-sk)
                (= :hybrid-ed25519-mldsa65 (:sig-alg hybrid-sk))
                (:ed25519-sk hybrid-sk)
                (:mldsa65-sk hybrid-sk)
                (fressian/bytes? msg-bytes))
     {:ok? false
      :error :pqc-dsa-invalid-key
      :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}
     (let [ed-sig (try (ed25519-sign-fn (:ed25519-sk hybrid-sk) msg-bytes)
                       (catch #?(:clj Throwable :cljs :default) _ nil))
           dsa-res (mldsa65-sign dsa-provider (:mldsa65-sk hybrid-sk) msg-bytes)]
       (cond
         (or (not (fressian/bytes? ed-sig))
             (not= ed25519-sig-bytes (fressian/count-bytes ed-sig)))
         {:ok? false
          :error :pqc-ed25519-sign-failed
          :diagnose {:fx/type :fx/diagnose :reason :pqc-ed25519-sign-failed}}

         (not (:ok? dsa-res))
         dsa-res

         :else
         {:ok? true
          :sig-alg :hybrid-ed25519-mldsa65
          :ed25519-sig ed-sig
          :mldsa65-sig (:signature dsa-res)})))))

(defn hybrid-verify
  "Verifies a `:hybrid-ed25519-mldsa65` signature map against `hybrid-pk` and `msg-bytes`.
   BOTH Ed25519 AND ML-DSA-65 must verify; tampering either fails closed with counted `:diagnose`."
  ([hybrid-pk msg-bytes sig-map ed25519-verify-fn]
   (hybrid-verify hybrid-pk msg-bytes sig-map ed25519-verify-fn (default-mldsa65-provider)))
  ([hybrid-pk msg-bytes sig-map ed25519-verify-fn dsa-provider]
   (cond
     (not (and (map? hybrid-pk)
               (= :hybrid-ed25519-mldsa65 (:sig-alg hybrid-pk))
               (:ed25519-pk hybrid-pk)
               (:mldsa65-pk hybrid-pk)))
     {:ok? false
      :error :pqc-dsa-invalid-key
      :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-key}}

     (not (and (map? sig-map)
               (= :hybrid-ed25519-mldsa65 (:sig-alg sig-map))
               (fressian/bytes? (:ed25519-sig sig-map))
               (fressian/bytes? (:mldsa65-sig sig-map))))
     {:ok? false
      :error :pqc-dsa-invalid-sig
      :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-sig}}

     (not (fressian/bytes? msg-bytes))
     {:ok? false
      :error :pqc-dsa-invalid-message
      :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-message}}

     :else
     (let [ed-ok? (try (boolean (ed25519-verify-fn (:ed25519-pk hybrid-pk) msg-bytes (:ed25519-sig sig-map)))
                       (catch #?(:clj Throwable :cljs :default) _ false))
           dsa-res (mldsa65-verify dsa-provider (:mldsa65-pk hybrid-pk) msg-bytes (:mldsa65-sig sig-map))]
       (cond
         (not ed-ok?)
         {:ok? false
          :error :pqc-ed25519-verify-failed
          :diagnose {:fx/type :fx/diagnose :reason :pqc-ed25519-verify-failed}}

         (not (:ok? dsa-res))
         dsa-res

         :else
         {:ok? true
          :sig-alg :hybrid-ed25519-mldsa65})))))

(defn verify-manifest-sig-entry
  "BIP-043 `repo-manifest` `:sigs` widening helper (BIP-047 §4 Phase 2):
   - Legacy v1: raw Ed25519 hex string -> verifies Ed25519, returns `{:ok? true :sig-alg :ed25519}`.
   - Hybrid v2: `{:sig-alg :hybrid-ed25519-mldsa65 :ed25519-sig <hex|bytes> :mldsa65-sig <hex|bytes>}`
     -> verifies BOTH Ed25519 and ML-DSA-65, returns `{:ok? true :sig-alg :hybrid-ed25519-mldsa65}`.
   - Unknown `:sig-alg` or invalid signatures fail closed with counted `:diagnose`."
  ([pubkey-map msg-bytes sig-entry ed25519-verify-fn]
   (verify-manifest-sig-entry pubkey-map msg-bytes sig-entry ed25519-verify-fn (default-mldsa65-provider)))
  ([pubkey-map msg-bytes sig-entry ed25519-verify-fn dsa-provider]
   (let [as-bytes (fn [v]
                    (cond
                      (fressian/bytes? v) v
                      (and (string? v) (not (str/blank? v)))
                      (try (fressian/hex->bytes v) (catch #?(:clj Throwable :cljs :default) _ nil))
                      :else nil))]
     (cond
       (or (string? sig-entry) (fressian/bytes? sig-entry))
       (let [sig-b (as-bytes sig-entry)
             ed-pk (:ed25519-pk pubkey-map)]
         (if (and sig-b ed-pk (try (boolean (ed25519-verify-fn ed-pk msg-bytes sig-b))
                                   (catch #?(:clj Throwable :cljs :default) _ false)))
           {:ok? true :sig-alg :ed25519}
           {:ok? false
            :error :pqc-ed25519-verify-failed
            :diagnose {:fx/type :fx/diagnose :reason :pqc-ed25519-verify-failed}}))

       (map? sig-entry)
       (let [alg (:sig-alg sig-entry)]
         (cond
           (= :hybrid-ed25519-mldsa65 alg)
           (hybrid-verify (assoc pubkey-map :sig-alg :hybrid-ed25519-mldsa65)
                          msg-bytes
                          {:sig-alg :hybrid-ed25519-mldsa65
                           :ed25519-sig (as-bytes (:ed25519-sig sig-entry))
                           :mldsa65-sig (as-bytes (:mldsa65-sig sig-entry))}
                          ed25519-verify-fn
                          dsa-provider)

           (= :ed25519 alg)
           (verify-manifest-sig-entry pubkey-map msg-bytes (:ed25519-sig sig-entry) ed25519-verify-fn dsa-provider)

           :else
           {:ok? false
            :error :pqc-unsupported-sig-alg
            :sig-alg alg
            :diagnose {:fx/type :fx/diagnose :reason :pqc-unsupported-sig-alg :sig-alg alg}}))

       :else
       {:ok? false
        :error :pqc-dsa-invalid-sig
        :diagnose {:fx/type :fx/diagnose :reason :pqc-dsa-invalid-sig}}))))

;; =============================================================================
;; 10. Phase 2 MTU, BFT QC & BIP-030 Defense Ceiling Budget (Nexus seq 900)
;; =============================================================================

(defn phase2-mtu-budget
  "Pure Phase 2 wire-size budget calculator for hybrid Ed25519 + ML-DSA-65 BFT votes/QCs
   and signed pointers (BIP-047 §4 Phase 2)."
  [{:keys [quorum-sigs payload-bytes include-pubkeys?]
    :or {quorum-sigs 1 payload-bytes 0 include-pubkeys? false}}]
  (let [q (max 0 (long quorum-sigs))
        p (max 0 (long payload-bytes))
        hyb-sig (+ ed25519-sig-bytes mldsa65-sig-bytes)
        hyb-pk (+ ed25519-pk-bytes mldsa65-pk-bytes)
        qc-sigs (* q hyb-sig)
        pk-bytes (if include-pubkeys? (* q hyb-pk) 0)]
    {:hybrid-sig-bytes hyb-sig
     :hybrid-pk-bytes hyb-pk
     :quorum-sigs q
     :qc-sigs-bytes qc-sigs
     :pubkeys-bytes pk-bytes
     :payload-bytes p
     :total-bytes (+ qc-sigs pk-bytes p)}))

(def ^{:doc "Default SCTP WebRTC DataChannel max-message-size in bytes (matching browser.cljc & clj-datachannel 256 KiB)."}
  default-sctp-max-message-size 262144)

(defn check-phase2-frame-budget
  "Checks a `phase2-mtu-budget` map against `defense/core.cljc` frame caps
   (`:max-frame-bytes-unanchored` 16 KiB / `:max-frame-bytes-authenticated` 64 KiB)
   and optional SCTP `:max-message-size` (defaults to `default-sctp-max-message-size` 256 KiB).
   Fails closed with counted `:diagnose`."
  [budget {:keys [max-frame-bytes-unanchored max-frame-bytes-authenticated max-message-size transport-class]
           :or {max-frame-bytes-unanchored 16384
                max-frame-bytes-authenticated 65536
                max-message-size default-sctp-max-message-size
                transport-class :authenticated}}]
  (let [total (long (:total-bytes budget 0))
        class-cap (if (= :unanchored transport-class)
                    (long max-frame-bytes-unanchored)
                    (long max-frame-bytes-authenticated))
        eff-cap (min class-cap (long max-message-size))]
    (if (<= total eff-cap)
      {:ok? true
       :total-bytes total
       :effective-cap-bytes eff-cap
       :headroom-bytes (- eff-cap total)
       :transport-class transport-class}
      {:ok? false
       :error :pqc-frame-exceeds-budget
       :total-bytes total
       :effective-cap-bytes eff-cap
       :overflow-bytes (- total eff-cap)
       :transport-class transport-class
       :diagnose {:fx/type :fx/diagnose
                  :reason :pqc-frame-exceeds-budget
                  :total-bytes total
                  :effective-cap-bytes eff-cap
                  :transport-class transport-class}})))
