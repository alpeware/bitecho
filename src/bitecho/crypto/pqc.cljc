(ns bitecho.crypto.pqc
  "BIP-047 Phase 1A/1B: Pure Sans-IO Post-Quantum Cryptography (PQC) protocol seam,
   crypto-suite registry, hybrid X25519 + ML-KEM-768 HKDF-SHA256 combiner,
   additive envelope `:suite-id` plumbing, and cross-runtime FIPS 203 ML-KEM-768 providers
   (JDK 25+ native JCA, BouncyCastle JDK 21 fallback, and @noble/post-quantum CLJS bridge)
   (Rules 1, 2, 5)."
  (:require [bitecho.fressian :as fressian]
            [clojure.string :as str]
            #?(:cljs [bitecho.crypto.noble-mlkem768]))
  #?(:clj (:import [java.security KeyFactory KeyPairGenerator PrivateKey PublicKey SecureRandom]
                   [java.security.spec PKCS8EncodedKeySpec X509EncodedKeySpec]
                   [java.util Arrays]
                   [org.bouncycastle.crypto.generators MLKEMKeyPairGenerator]
                   [org.bouncycastle.crypto.kems MLKEMExtractor MLKEMGenerator]
                   [org.bouncycastle.crypto.params MLKEMKeyGenerationParameters MLKEMParameters MLKEMPrivateKeyParameters MLKEMPublicKeyParameters]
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

(def ^{:doc "FIPS 204 ML-DSA-65 signature length in bytes (Phase 2)."}
  mldsa65-sig-bytes 3309)

(def ^{:doc "HKDF-SHA256 domain separation info string for BIP-047 Phase 1A/1B hybrid combiner."}
  hybrid-v2-hkdf-info "bitecho-hybrid-x25519-mlkem768-v2")

#?(:clj
   (def ^:private mlkem768-spki-header
     "Standard 22-byte X.509 SubjectPublicKeyInfo ASN.1 DER prefix for OID 2.16.840.1.101.3.4.4.2 (id-alg-ml-kem-768)."
     (fressian/hex->bytes "308204b2300b0609608648016503040402038204a100")))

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
       :diagnose {:effect :diagnose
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
       :diagnose {:effect :diagnose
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
     :diagnose {:effect :diagnose :reason :invalid-envelope}}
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
     :diagnose {:effect :diagnose :reason :invalid-envelope}}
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
     :diagnose {:effect :diagnose :reason :pqc-combiner-invalid-input :detail :missing-hkdf-fn}}

    (or (not (fressian/bytes? x25519-ss))
        (not= x25519-ss-bytes (fressian/count-bytes x25519-ss))
        (all-zero-bytes? x25519-ss))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :invalid-x25519-ss
     :diagnose {:effect :diagnose :reason :pqc-combiner-invalid-input :detail :invalid-x25519-ss}}

    (or (not (fressian/bytes? mlkem768-ss))
        (not= mlkem768-ss-bytes (fressian/count-bytes mlkem768-ss))
        (all-zero-bytes? mlkem768-ss))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :invalid-mlkem768-ss
     :diagnose {:effect :diagnose :reason :pqc-combiner-invalid-input :detail :invalid-mlkem768-ss}}

    (or (nil? session-id) (str/blank? (str session-id)))
    {:ok? false
     :error :pqc-combiner-invalid-input
     :detail :invalid-session-id
     :diagnose {:effect :diagnose :reason :pqc-combiner-invalid-input :detail :invalid-session-id}}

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
            :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}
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
                  :diagnose {:effect :diagnose :reason :pqc-kem-keygen-failed}}))
             (catch Throwable t
               {:ok? false
                :error :pqc-kem-keygen-failed
                :message (.getMessage t)
                :diagnose {:effect :diagnose :reason :pqc-kem-keygen-failed}}))))

       (mlkem768-encapsulate [_ ek-bytes]
         (cond
           (not (jdk-mlkem768-available?))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ek-bytes))
               (not (contains? #{mlkem768-ek-bytes mlkem768-spki-ek-bytes}
                               (fressian/count-bytes ek-bytes))))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:effect :diagnose
                       :reason :pqc-kem-invalid-key
                       :actual-bytes (when (fressian/bytes? ek-bytes)
                                       (fressian/count-bytes ek-bytes))}}

           :else
           (try
             (let [pub-key (decode-mlkem768-public-key ek-bytes)]
               (if-not pub-key
                 {:ok? false
                  :error :pqc-kem-invalid-key
                  :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}
                 (let [{:keys [ciphertext shared-secret]} (invoke-jca-kem-encapsulate pub-key)]
                   {:ok? true
                    :ciphertext ciphertext
                    :shared-secret shared-secret})))
             (catch Throwable t
               {:ok? false
                :error :pqc-kem-invalid-key
                :message (.getMessage t)
                :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}))))

       (mlkem768-decapsulate [_ dk-key ct-bytes]
         (cond
           (not (jdk-mlkem768-available?))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ct-bytes))
               (not= mlkem768-ct-bytes (fressian/count-bytes ct-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-ciphertext
            :diagnose {:effect :diagnose
                       :reason :pqc-kem-invalid-ciphertext
                       :actual-bytes (when (fressian/bytes? ct-bytes)
                                       (fressian/count-bytes ct-bytes))}}

           (not (or (instance? PrivateKey dk-key) (fressian/bytes? dk-key)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}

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
                :diagnose {:effect :diagnose :reason :pqc-kem-decaps-failed}})))))
     :cljs
     (reify IPqcKem
       (mlkem768-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-encapsulate [_ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-decapsulate [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}))))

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
              :diagnose {:effect :diagnose :reason :pqc-kem-keygen-failed}})))

       (mlkem768-encapsulate [_ ek-bytes]
         (let [raw-ek (when (fressian/bytes? ek-bytes) (spki->raw-mlkem768-ek ek-bytes))]
           (if-not raw-ek
             {:ok? false
              :error :pqc-kem-invalid-key
              :diagnose {:effect :diagnose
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
                  :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}})))))

       (mlkem768-decapsulate [_ dk-bytes ct-bytes]
         (cond
           (or (not (fressian/bytes? ct-bytes))
               (not= mlkem768-ct-bytes (fressian/count-bytes ct-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-ciphertext
            :diagnose {:effect :diagnose
                       :reason :pqc-kem-invalid-ciphertext
                       :actual-bytes (when (fressian/bytes? ct-bytes)
                                       (fressian/count-bytes ct-bytes))}}

           (or (not (fressian/bytes? dk-bytes))
               (not= mlkem768-dk-bytes (fressian/count-bytes dk-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:effect :diagnose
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
                :diagnose {:effect :diagnose :reason :pqc-kem-decaps-failed}})))))
     :cljs
     (reify IPqcKem
       (mlkem768-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-encapsulate [_ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-decapsulate [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}))))

#?(:cljs
   (defn- get-noble-mlkem768-api []
     (when (and (exists? js/globalThis) (some? (.-__BITECHO_NOBLE_MLKEM768__ js/globalThis)))
       (.-__BITECHO_NOBLE_MLKEM768__ js/globalThis))))

(defn noble-mlkem768-available?
  "Returns true iff the vendored @noble/post-quantum ML-KEM-768 bundle is loaded in CLJS."
  []
  #?(:clj false
     :cljs (boolean (get-noble-mlkem768-api))))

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
                :diagnose {:effect :diagnose :reason :pqc-kem-keygen-failed}}))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}))

       (mlkem768-encapsulate [_ ek-bytes]
         (cond
           (not (get-noble-mlkem768-api))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ek-bytes))
               (not= mlkem768-ek-bytes (fressian/count-bytes ek-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:effect :diagnose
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
                :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}))))

       (mlkem768-decapsulate [_ dk-bytes ct-bytes]
         (cond
           (not (get-noble-mlkem768-api))
           {:ok? false
            :error :pqc-provider-unavailable
            :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}

           (or (not (fressian/bytes? ct-bytes))
               (not= mlkem768-ct-bytes (fressian/count-bytes ct-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-ciphertext
            :diagnose {:effect :diagnose
                       :reason :pqc-kem-invalid-ciphertext
                       :actual-bytes (when (fressian/bytes? ct-bytes)
                                       (fressian/count-bytes ct-bytes))}}

           (or (not (fressian/bytes? dk-bytes))
               (not= mlkem768-dk-bytes (fressian/count-bytes dk-bytes)))
           {:ok? false
            :error :pqc-kem-invalid-key
            :diagnose {:effect :diagnose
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
                :diagnose {:effect :diagnose :reason :pqc-kem-decaps-failed}})))))
     :clj
     (reify IPqcKem
       (mlkem768-keygen [_]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-encapsulate [_ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}})
       (mlkem768-decapsulate [_ _ _]
         {:ok? false
          :error :pqc-provider-unavailable
          :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}))))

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
     :diagnose {:effect :diagnose :reason :pqc-kem-invalid-seed}}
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
                 :diagnose {:effect :diagnose :reason :pqc-kem-keygen-failed}}))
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
                    :diagnose {:effect :diagnose :reason :pqc-kem-keygen-failed}}))
               {:ok? false
                :error :pqc-provider-unavailable
                :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}))))

(defn mlkem768-encapsulate-deterministic
  "Deterministic FIPS 203 ML-KEM.Encaps_internal(ek, m) for NIST KAT verification.
   `ek-bytes` must be 1,184 bytes and `msg-32` must be 32 bytes."
  [ek-bytes msg-32]
  (cond
    (or (not (fressian/bytes? ek-bytes))
        (not= mlkem768-ek-bytes (fressian/count-bytes ek-bytes)))
    {:ok? false
     :error :pqc-kem-invalid-key
     :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}

    (or (not (fressian/bytes? msg-32))
        (not= 32 (fressian/count-bytes msg-32)))
    {:ok? false
     :error :pqc-kem-invalid-seed
     :diagnose {:effect :diagnose :reason :pqc-kem-invalid-seed}}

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
                 :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}))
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
                    :diagnose {:effect :diagnose :reason :pqc-kem-invalid-key}}))
               {:ok? false
                :error :pqc-provider-unavailable
                :diagnose {:effect :diagnose :reason :pqc-provider-unavailable}}))))
