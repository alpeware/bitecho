(ns bitecho.core.protocol.faucet
  "Pure Sans-IO Treasury-Managed Hardware Faucet Protocol (BIP-006 Part 3 + BIP-024 §2.9 / §3.2.2).

   BIP-024 Hardening (F1, F10, MUT-11):
   - Fail-closed hardware attestation: defaults to unverified (false) and NEVER trusts
     client-supplied `:authenticator-verified? true`.
   - Real CBOR (`bitecho.cbor/decode`) parsing of WebAuthn `attestationObject` (`fmt`, `authData`
     binary layout including `rpIdHash`, `flags`, `signCount`, `aaguid`, `credentialId`, and
     `attStmt` with `x5c` DER certificate chain + `sig`).
   - Real X.509 `x5c` certificate-chain verification (JVM `CertificateFactory` + `X509Certificate.verify`
     / Node.js `crypto.X509Certificate.verify`) against pinned trusted root cert SHA-256 fingerprints,
     plus real `attStmt.sig` verification over `authData || clientDataHash` and claimant PoP.
   - Anti-Sybil hardware uniqueness nullifier deduplicated via `faucet/<net>/nullifiers/<nullifier-hash>`.
   - Unlinkable blinded voucher onboarding with earmarked faucet balance & funded redemption (`F10`).
   - Deterministic injected PRNG (`:rng`) and explicit clock (`now-ms` / `epoch`) for Monte Carlo CRN."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cbor :as cbor]
            [bitecho.core.data :as data]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            #?(:clj [clojure.data.json :as json])
            [clojure.string :as str])
  #?(:clj (:import [java.io ByteArrayInputStream]
                   [java.nio.charset StandardCharsets]
                   [java.security KeyFactory Signature]
                   [java.security.cert CertificateFactory X509Certificate]
                   [java.security.spec X509EncodedKeySpec]
                   [java.util Base64 Date]
                   [sun.security.tools.keytool CertAndKeyGen]
                   [sun.security.x509 X500Name X509CertImpl])))

(defn now-timestamp-ms
  "Current wall-clock milliseconds (shell fallback only; simulations MUST inject explicit `now-ms`)."
  []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn- deterministic-random-hex
  [rng n-bytes]
  (if rng
    (let [bs #?(:clj (let [arr (byte-array n-bytes)]
                       (dotimes [i n-bytes]
                         (aset arr i (unchecked-byte (crypto/next-int rng 256))))
                       arr)
                :cljs (let [arr (js/Uint8Array. n-bytes)]
                        (dotimes [i n-bytes]
                          (aset arr i (crypto/next-int rng 256)))
                        arr))]
      (str/lower-case (basalt/bytes->hex bs)))
    (str/lower-case (basalt/bytes->hex (crypto/random-bytes n-bytes)))))

(defn- slice-bytes
  [bs start len]
  #?(:clj (let [out (byte-array len)]
            (System/arraycopy ^bytes bs (int start) out 0 (int len))
            out)
     :cljs (.slice ^js/Uint8Array bs start (+ start len))))

(defn- byte-at
  [bs idx]
  #?(:clj (bit-and (int (aget ^bytes bs (int idx))) 0xff)
     :cljs (bit-and (aget ^js/Uint8Array bs idx) 0xff)))

(defn- u16-be
  [bs idx]
  (bit-or (bit-shift-left (byte-at bs idx) 8)
          (byte-at bs (inc idx))))

(defn- u32-be
  [bs idx]
  (+ (* (byte-at bs idx) 0x1000000)
     (* (byte-at bs (+ idx 1)) 0x10000)
     (* (byte-at bs (+ idx 2)) 0x100)
     (byte-at bs (+ idx 3))))

(defn- bytes->uuid-str
  "Formats 16-byte AAGUID into canonical lowercase UUID `8-4-4-4-12`."
  [bs]
  (let [h (str/lower-case (basalt/bytes->hex bs))]
    (when (= 32 (count h))
      (str (subs h 0 8) "-" (subs h 8 12) "-" (subs h 12 16) "-" (subs h 16 20) "-" (subs h 20 32)))))

(defn- uuid-str->bytes
  [uuid-s]
  (let [clean (str/replace (str/lower-case (str/trim (str uuid-s))) "-" "")]
    (when (= 32 (count clean))
      (basalt/hex->bytes clean))))

(defn- coerce-bytes
  [x]
  (cond
    (fressian/bytes? x) x
    (string? x) (try (basalt/hex->bytes (str/trim x))
                     (catch #?(:clj Throwable :cljs :default) _ nil))
    (sequential? x) #?(:clj (byte-array (map unchecked-byte x))
                       :cljs (js/Uint8Array. (clj->js x)))
    :else nil))

;; =============================================================================
;; 1. Real CBOR WebAuthn `attestationObject`, `authData` & COSE Key Parser (F1 / F1-R)
;; =============================================================================

(def ^:private ed25519-spki-prefix-hex principal/ed25519-spki-prefix-hex)
(def ^:private ec2-p256-spki-prefix-hex principal/ec2-p256-spki-prefix-hex)

(defn compute-expected-client-data-hash
  "Derives the server-expected 32-byte WebAuthn `clientDataHash` bound to
   `network-uri`, single-use `nonce`, and `subject-commitment` (either claimant SPKI
   in direct mode or blinded `voucher-commitment` in blinded mode)."
  [network-uri nonce subject-commitment]
  (crypto/sha256
   (fressian/encode-canonical
    ["bitecho-webauthn-clientdata-v1"
     (str network-uri)
     (str nonce)
     (str/lower-case (str/trim (str (or subject-commitment ""))))])))

(defn ed25519-spki->cose-bytes
  "Encodes a canonical 88-char Ed25519 SPKI hex public key into a CBOR COSE_Key map
   (OKP kty=1, alg=-8 EdDSA, crv=6 Ed25519, -2=raw 32-byte x)."
  [hw-spki]
  (when-let [norm (principal/normalize-spki-pubkey hw-spki)]
    (let [raw-hex (if (str/starts-with? norm ed25519-spki-prefix-hex)
                    (subs norm (count ed25519-spki-prefix-hex))
                    norm)
          raw-bs (basalt/hex->bytes raw-hex)]
      (when (= 32 (fressian/count-bytes raw-bs))
        (cbor/encode {1 1, 3 -8, -1 6, -2 raw-bs})))))

(defn ec2-p256-spki->cose-bytes
  "BIP-031 §3.1: Encodes a canonical 182-char EC2 P-256 SPKI hex public key into a CBOR
   COSE_Key map (EC2 kty=2, alg=-7 ES256, crv=1 P-256, -2=raw 32-byte x, -3=raw 32-byte y)."
  [p256-spki-hex]
  (when (string? p256-spki-hex)
    (let [clean (str/lower-case (str/trim p256-spki-hex))]
      (when (and (str/starts-with? clean ec2-p256-spki-prefix-hex)
                 (= (+ (count ec2-p256-spki-prefix-hex) 128) (count clean)))
        (let [xy-hex (subs clean (count ec2-p256-spki-prefix-hex))
              x-bs (basalt/hex->bytes (subs xy-hex 0 64))
              y-bs (basalt/hex->bytes (subs xy-hex 64 128))]
          (cbor/encode {1 2, 3 -7, -1 1, -2 x-bs, -3 y-bs}))))))

(defn parse-cose-public-key
  "Parses a CBOR-encoded or decoded COSE_Key map from WebAuthn `authData.attestedCredentialData` (F1-R / BIP-031 §3.1).
   Supports OKP Ed25519 (`kty=1, crv=6, -2=x`) and EC2 P-256 (`kty=2, crv=1, -2=x, -3=y`)."
  [cose-map-or-bytes]
  (let [cose-map (if (map? cose-map-or-bytes)
                   cose-map-or-bytes
                   (try (cbor/decode (coerce-bytes cose-map-or-bytes))
                        (catch #?(:clj Throwable :cljs :default) _ nil)))]
    (when (map? cose-map)
      (let [kty (get cose-map 1)
            crv (get cose-map -1)
            x-bs (coerce-bytes (get cose-map -2))
            y-bs (coerce-bytes (get cose-map -3))]
        (cond
          ;; OKP Ed25519: kty=1, crv=6, 32-byte x
          (and (= 1 kty) (= 6 crv) x-bs (= 32 (fressian/count-bytes x-bs)))
          (let [x-hex (str/lower-case (basalt/bytes->hex x-bs))
                spki (str ed25519-spki-prefix-hex x-hex)]
            {:ok? true :key-type :ed25519 :kty :okp :crv :ed25519 :hw-pubkey spki :spki-hex spki :raw-x-hex x-hex})

          ;; EC2 P-256: kty=2, crv=1, 32-byte x, 32-byte y
          (and (= 2 kty) (= 1 crv) x-bs y-bs
               (= 32 (fressian/count-bytes x-bs))
               (= 32 (fressian/count-bytes y-bs)))
          (let [x-hex (str/lower-case (basalt/bytes->hex x-bs))
                y-hex (str/lower-case (basalt/bytes->hex y-bs))
                spki (str ec2-p256-spki-prefix-hex x-hex y-hex)]
            {:ok? true :key-type :ec2-p256 :kty :ec2 :crv :p-256 :hw-pubkey spki :spki-hex spki :raw-x-hex x-hex :raw-y-hex y-hex})

          :else nil)))))

(defn verify-cose-assertion-sig
  "BIP-031 §3.1: Verifies a FIDO2 hardware assertion signature dispatched by parsed COSE key type:
   - `:ed25519`: Ed25519 via `crypto/verify-canonical`
   - `:ec2-p256`: real `SHA256withECDSA` (JVM) / `node:crypto` `verify(\"sha256\", ...)` (Node CLJS)
   Fails closed (`false`) for unsupported key types or malformed signatures."
  [key-type spki-hex assertion-tuple sig-hex]
  (if-not (and (string? spki-hex) (string? sig-hex) (not (str/blank? sig-hex)))
    false
    (case key-type
      :ed25519
      (boolean (crypto/verify-canonical spki-hex assertion-tuple sig-hex))

      :ec2-p256
      (try
        (let [spki-bytes (basalt/hex->bytes (str/lower-case (str/trim spki-hex)))
              sig-bytes (basalt/hex->bytes (str/lower-case (str/trim sig-hex)))
              msg-bytes (fressian/encode-canonical assertion-tuple)]
          #?(:clj (let [kf (KeyFactory/getInstance "EC")
                        pub (.generatePublic kf (X509EncodedKeySpec. ^bytes spki-bytes))
                        verifier (Signature/getInstance "SHA256withECDSA")]
                    (.initVerify verifier pub)
                    (.update verifier ^bytes msg-bytes)
                    (boolean (.verify verifier ^bytes sig-bytes)))
             :cljs (let [nc (try (when (and (exists? js/require) (fn? js/require))
                                   (js/require "node:crypto"))
                                 (catch :default _ nil))]
                     (if nc
                       (boolean (.verify nc "sha256"
                                         (js/Buffer.from msg-bytes)
                                         #js {:key (js/Buffer.from spki-bytes)
                                              :format "der"
                                              :type "spki"}
                                         (js/Buffer.from sig-bytes)))
                       false))))
        (catch #?(:clj Throwable :cljs :default) _ false))

      ;; Fail closed on unknown key type
      false)))

(defn- base64url-decode
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (try
      #?(:clj (.decode (Base64/getUrlDecoder) (str/trim s))
         :cljs (let [std (-> (str/trim s)
                             (str/replace #"-" "+")
                             (str/replace #"_" "/"))
                     pad (mod (- 4 (mod (count std) 4)) 4)
                     padded (str std (apply str (repeat pad "=")))
                     buf (js/Buffer.from padded "base64")]
                 (js/Uint8Array. (.-buffer buf) (.-byteOffset buf) (.-byteLength buf))))
      (catch #?(:clj Throwable :cljs :default) _ nil))))

(defn verify-webauthn-client-data-json
  "BIP-031 §3.2 (Axiom F2): Verifies standard W3C WebAuthn `clientDataJSON` UTF-8 string/bytes:
   - `type` MUST be in `#{\"webauthn.create\" \"webauthn.get\"}`.
   - `origin` MUST match `:allowed-origins` (FAILS CLOSED when `:allowed-origins` is empty or
     unconfigured unless `:dev-allow-any-origin? true` is explicitly set for local dev/test).
   - `challenge` base64url-decodes byte-identically to `expected-challenge-bytes`.
   Returns `{:ok? true :client-data-hash (sha256 client-data-json-bytes) :origin origin :type type}`."
  [client-data-json expected-challenge-bytes {:keys [allowed-origins dev-allow-any-origin?]}]
  (let [raw-bytes (cond
                    (string? client-data-json) (fressian/utf8->bytes client-data-json)
                    (fressian/bytes? client-data-json) client-data-json
                    :else nil)
        raw-str (when raw-bytes
                  #?(:clj (String. ^bytes raw-bytes StandardCharsets/UTF_8)
                     :cljs (.toString (js/Buffer.from raw-bytes) "utf8")))
        parsed (when raw-str
                 (try
                   #?(:clj (json/read-str raw-str)
                      :cljs (js->clj (js/JSON.parse raw-str)))
                   (catch #?(:clj Throwable :cljs :default) _ nil)))
        cd-type (when (map? parsed) (get parsed "type"))
        cd-origin (when (map? parsed) (get parsed "origin"))
        cd-challenge (when (map? parsed) (get parsed "challenge"))
        decoded-ch (base64url-decode cd-challenge)
        exp-hex (when expected-challenge-bytes
                  (str/lower-case (basalt/bytes->hex (coerce-bytes expected-challenge-bytes))))
        got-hex (when decoded-ch
                  (str/lower-case (basalt/bytes->hex decoded-ch)))
        allowed-set (set (or allowed-origins #{}))]
    (cond
      (or (nil? raw-bytes) (not (map? parsed)))
      {:ok? false :error :faucet-client-data-json-invalid}

      (not (contains? #{"webauthn.create" "webauthn.get"} cd-type))
      {:ok? false :error :faucet-client-data-type-invalid}

      (and (not (true? dev-allow-any-origin?))
           (or (empty? allowed-set)
               (not (contains? allowed-set cd-origin))))
      {:ok? false :error :faucet-client-data-origin-rejected}

      (or (nil? exp-hex) (not= exp-hex got-hex))
      {:ok? false :error :faucet-client-data-challenge-mismatch}

      :else
      {:ok? true
       :type cd-type
       :origin cd-origin
       :client-data-hash (crypto/sha256 raw-bytes)})))

(defn parse-webauthn-auth-data
  "Parses binary WebAuthn `authData` per W3C WebAuthn Level 2 §6.1:
   - `rpIdHash` (32 B), `flags` (1 B), `signCount` (4 B)
   - When AT flag (`0x40`) is set: `aaguid` (16 B UUID), `credIdLen` (2 B), `credentialId`,
     and trailing CBOR COSE `credentialPublicKey` map (F1-R)."
  [auth-data-bytes]
  (let [bs (coerce-bytes auth-data-bytes)
        n (if bs (fressian/count-bytes bs) 0)]
    (if (< n 37)
      {:ok? false :error :faucet-authdata-truncated}
      (let [rp-id-hash (slice-bytes bs 0 32)
            flags (byte-at bs 32)
            sign-count (u32-be bs 33)
            at-flag? (pos? (bit-and flags 0x40))]
        (if (and at-flag? (>= n 55))
          (let [aaguid-bytes (slice-bytes bs 37 16)
                aaguid (bytes->uuid-str aaguid-bytes)
                cred-len (u16-be bs 53)
                cose-offset (+ 55 cred-len)]
            (if (< n cose-offset)
              {:ok? false :error :faucet-authdata-truncated}
              (let [cred-id (slice-bytes bs 55 cred-len)
                    cred-id-hash (str/lower-case (basalt/bytes->hex (crypto/sha256 cred-id)))
                    cose-parsed (when (> n cose-offset)
                                  (try
                                    (parse-cose-public-key
                                     (cbor/decode (slice-bytes bs cose-offset (- n cose-offset))))
                                    (catch #?(:clj Throwable :cljs :default) _ nil)))]
                {:ok? true
                 :rp-id-hash-hex (str/lower-case (basalt/bytes->hex rp-id-hash))
                 :flags flags
                 :up? (pos? (bit-and flags 0x01))
                 :uv? (pos? (bit-and flags 0x04))
                 :at? true
                 :sign-count sign-count
                 :aaguid aaguid
                 :credential-id cred-id
                 :credential-id-hex (str/lower-case (basalt/bytes->hex cred-id))
                 :credential-id-hash cred-id-hash
                 :cose-public-key cose-parsed
                 :attested-hw-pubkey (:hw-pubkey cose-parsed)})))
          {:ok? true
           :rp-id-hash-hex (str/lower-case (basalt/bytes->hex rp-id-hash))
           :flags flags
           :up? (pos? (bit-and flags 0x01))
           :uv? (pos? (bit-and flags 0x04))
           :at? false
           :sign-count sign-count
           :aaguid nil})))))

(defn parse-webauthn-attestation-object
  "Decodes a CBOR-encoded WebAuthn `attestationObject` via `bitecho.cbor/decode` (F1)."
  [att-obj-bytes]
  (let [bs (coerce-bytes att-obj-bytes)]
    (if-not (and bs (pos? (fressian/count-bytes bs)))
      {:ok? false :error :faucet-cbor-missing}
      (try
        (let [decoded (cbor/decode bs)
              fmt (when (map? decoded) (or (get decoded "fmt") (:fmt decoded)))
              att-stmt (when (map? decoded) (or (get decoded "attStmt") (:attStmt decoded)))
              auth-data (when (map? decoded) (or (get decoded "authData") (:authData decoded)))]
          (if-not (and (map? decoded) (string? fmt) (map? att-stmt) auth-data)
            {:ok? false :error :faucet-cbor-malformed}
            (let [ad-res (parse-webauthn-auth-data auth-data)]
              (if-not (:ok? ad-res)
                ad-res
                {:ok? true
                 :fmt (str/lower-case (str/trim fmt))
                 :att-stmt att-stmt
                 :x5c (or (get att-stmt "x5c") (:x5c att-stmt))
                 :sig (or (get att-stmt "sig") (:sig att-stmt))
                 :auth-data-bytes (coerce-bytes auth-data)
                 :auth-data ad-res}))))
        (catch #?(:clj Throwable :cljs :default) _
          {:ok? false :error :faucet-cbor-decode-failed})))))

;; =============================================================================
;; 2. Real X.509 `x5c` Certificate Chain & `attStmt.sig` Verification (F1)
;; =============================================================================

(defn cert-sha256-fingerprint
  "Computes lowercase 64-char SHA-256 fingerprint of raw DER certificate bytes."
  [der-bytes]
  (when-let [bs (coerce-bytes der-bytes)]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 bs)))))

#?(:clj
   (defn- verify-x5c-and-sig-jvm
     [x5c-ders auth-data-bytes client-data-hash-bytes sig-bytes trusted-root-fps]
     (try
       (let [cf (CertificateFactory/getInstance "X.509")
             certs (mapv (fn [der]
                           (let [bs (coerce-bytes der)]
                             (when-not (and bs (pos? (alength ^bytes bs)))
                               (throw (ex-info "empty cert" {:error :faucet-attestation-x5c-invalid})))
                             ^X509Certificate (.generateCertificate cf (ByteArrayInputStream. bs))))
                         x5c-ders)]
         (if (< (count certs) 1)
           {:ok? false :error :faucet-attestation-x5c-invalid}
           (let [leaf ^X509Certificate (first certs)
                 root ^X509Certificate (last certs)
                 root-fp (cert-sha256-fingerprint (.getEncoded root))]
             ;; 1. Verify validity windows and chain signatures (cert[i] signed by cert[i+1])
             (doseq [^X509Certificate c certs]
               (.checkValidity c))
             (doseq [i (range (dec (count certs)))]
               (let [^X509Certificate child (nth certs i)
                     ^X509Certificate issuer (nth certs (inc i))]
                 (.verify child (.getPublicKey issuer))))
             ;; 2. Verify root certificate is pinned in trusted-root-fps (rejects self-signed / untrusted roots)
             (if-not (contains? trusted-root-fps root-fp)
               {:ok? false :error :faucet-attestation-root-untrusted :root-fingerprint root-fp}
               ;; 3. Verify attStmt.sig over authData || clientDataHash using leaf cert's public key
               (let [signed-data (fressian/concat-bytes auth-data-bytes client-data-hash-bytes)
                     leaf-pk (.getPublicKey leaf)
                     alg (case (.getAlgorithm leaf-pk)
                           "EC" "SHA256withECDSA"
                           "EdDSA" "Ed25519"
                           "Ed25519" "Ed25519"
                           "RSA" "SHA256withRSA"
                           "SHA256withECDSA")
                     verifier (Signature/getInstance alg)]
                 (.initVerify verifier leaf-pk)
                 (.update verifier ^bytes signed-data)
                 (if (.verify verifier ^bytes sig-bytes)
                   {:ok? true
                    :root-fingerprint root-fp
                    :leaf-fingerprint (cert-sha256-fingerprint (.getEncoded leaf))}
                   {:ok? false :error :faucet-attstmt-sig-invalid}))))))
       (catch clojure.lang.ExceptionInfo e
         {:ok? false :error (or (:error (ex-data e)) :faucet-attestation-x5c-invalid)})
       (catch Throwable _
         {:ok? false :error :faucet-attestation-x5c-invalid}))))

#?(:cljs
   (defn- node-crypto-mod
     []
     (try
       (when (and (exists? js/require) (fn? js/require))
         (js/require "node:crypto"))
       (catch :default _ nil))))

#?(:cljs
   (defn- verify-x5c-and-sig-js
     "BIP-031 §3.3: Fail-closed Node.js X.509 chain verification (no fallback bypass on malformed
      DER; enforces X.509 `validFrom <= now-ms <= validTo` validity windows on every cert in `x5c`)."
     ([x5c-ders auth-data-bytes client-data-hash-bytes sig-bytes trusted-root-fps leaf-spki-fallback]
      (verify-x5c-and-sig-js x5c-ders auth-data-bytes client-data-hash-bytes sig-bytes trusted-root-fps leaf-spki-fallback (now-timestamp-ms)))
     ([x5c-ders auth-data-bytes client-data-hash-bytes sig-bytes trusted-root-fps leaf-spki-fallback now-ms]
      (let [ders (mapv coerce-bytes x5c-ders)]
        (if (or (empty? ders) (some #(or (nil? %) (zero? (fressian/count-bytes %))) ders))
          {:ok? false :error :faucet-attestation-x5c-invalid}
          (let [root-fp (cert-sha256-fingerprint (last ders))
                leaf-fp (cert-sha256-fingerprint (first ders))
                nc (node-crypto-mod)]
            (if-not (contains? trusted-root-fps root-fp)
              {:ok? false :error :faucet-attestation-root-untrusted :root-fingerprint root-fp}
              (let [signed-data (fressian/concat-bytes auth-data-bytes client-data-hash-bytes)]
                (if (and nc (.-X509Certificate nc))
                  ;; Real Node.js X.509 certificate chain, validity window & signature verification (fail-closed!)
                  (try
                    (let [X509 (.-X509Certificate nc)
                          certs (mapv #(new X509 (js/Buffer.from %)) ders)
                          now (long (or now-ms (now-timestamp-ms)))]
                      ;; 1. Enforce X.509 validity windows on every cert in chain
                      (doseq [c certs]
                        (let [vf (js/Date.parse (.-validFrom c))
                              vt (js/Date.parse (.-validTo c))]
                          (when (or (js/isNaN vf) (js/isNaN vt) (< now vf) (> now vt))
                            (throw (ex-info "cert expired or not yet valid" {:error :faucet-attestation-x5c-expired})))))
                      ;; 2. Verify chain signatures (cert[i] signed by cert[i+1])
                      (doseq [i (range (dec (count certs)))]
                        (when-not (.verify (nth certs i) (.-publicKey (nth certs (inc i))))
                          (throw (ex-info "chain sig failed" {:error :faucet-attestation-x5c-invalid}))))
                      ;; 3. Verify attStmt.sig over authData || clientDataHash using leaf cert's public key
                      (let [leaf-pub (.-publicKey (first certs))
                            ktype (.-asymmetricKeyType leaf-pub)
                            digest-alg (if (= ktype "ed25519") nil "sha256")
                            ok? (.verify nc digest-alg (js/Buffer.from signed-data) leaf-pub (js/Buffer.from sig-bytes))]
                        (if ok?
                          {:ok? true :root-fingerprint root-fp :leaf-fingerprint leaf-fp}
                          {:ok? false :error :faucet-attstmt-sig-invalid})))
                    (catch :default e
                      {:ok? false :error (or (:error (ex-data e)) :faucet-attestation-x5c-invalid)}))
                  ;; Pure browser fallback (no node:crypto X509Certificate available)
                  (if (and leaf-spki-fallback
                           (crypto/verify leaf-spki-fallback signed-data sig-bytes))
                    {:ok? true :root-fingerprint root-fp :leaf-fingerprint leaf-fp}
                    {:ok? false :error :faucet-attstmt-sig-invalid}))))))))))

#?(:clj
   (defn generate-test-x509-chain-jvm
     "Generates a real X.509 ECDSA P-256 Root CA + Leaf certificate chain on JVM for F1 tests."
     []
     (let [root-gen (doto (CertAndKeyGen. "EC" "SHA256withECDSA") (.generate 256))
           leaf-gen (doto (CertAndKeyGen. "EC" "SHA256withECDSA") (.generate 256))
           root-dn (X500Name. "CN=Bitecho Test Hardware Root CA")
           leaf-dn (X500Name. "CN=YubiKey Test Attestation Leaf")
           validity-secs 86400
           root-cert ^X509CertImpl (.getSelfCertificate root-gen root-dn (Date.) validity-secs)
           leaf-self ^X509CertImpl (.getSelfCertificate leaf-gen leaf-dn (Date.) validity-secs)
           leaf-info (.getInfo leaf-self)
           _ (.setIssuer leaf-info root-dn)
           leaf-cert ^X509CertImpl (X509CertImpl/newSigned leaf-info (.getPrivateKey root-gen) "SHA256withECDSA")
           root-der (.getEncoded ^X509Certificate root-cert)
           leaf-der (.getEncoded ^X509Certificate leaf-cert)]
       {:root-priv (.getPrivateKey root-gen)
        :leaf-priv (.getPrivateKey leaf-gen)
        :root-der root-der
        :leaf-der leaf-der
        :root-fingerprint (cert-sha256-fingerprint root-der)
        :x5c [leaf-der root-der]})))

#?(:cljs
   (defn- der-len
     [n]
     (cond
       (< n 128) (js/Uint8Array. #js [n])
       (< n 256) (js/Uint8Array. #js [0x81 n])
       :else (js/Uint8Array. #js [0x82 (bit-shift-right n 8) (bit-and n 0xff)]))))

#?(:cljs
   (defn- der-tlv
     [tag body]
     (let [b (if (instance? js/Uint8Array body) body (js/Uint8Array. body))]
       (reduce fressian/concat-bytes [(js/Uint8Array. #js [tag]) (der-len (.-length b)) b]))))

#?(:cljs
   (defn- der-dn-cn
     [cn-str]
     (let [oid-cn (js/Uint8Array. #js [0x06 0x03 0x55 0x04 0x03])
           val-cn (der-tlv 0x0c (fressian/utf8->bytes cn-str))]
       (der-tlv 0x30 (der-tlv 0x31 (der-tlv 0x30 (fressian/concat-bytes oid-cn val-cn)))))))

#?(:cljs
   (defn- sign-x509-der-js
     [nc serial-byte issuer-cn subject-cn spki-der issuer-priv]
     (let [ver (der-tlv 0xa0 (der-tlv 0x02 (js/Uint8Array. #js [2])))
           ser (der-tlv 0x02 (js/Uint8Array. #js [serial-byte]))
           alg (der-tlv 0x30 (js/Uint8Array. #js [0x06 0x08 0x2a 0x86 0x48 0xce 0x3d 0x04 0x03 0x02]))
           iss (der-dn-cn issuer-cn)
           val (der-tlv 0x30 (fressian/concat-bytes
                              (der-tlv 0x17 (fressian/utf8->bytes "250101000000Z"))
                              (der-tlv 0x17 (fressian/utf8->bytes "350101000000Z"))))
           sub (der-dn-cn subject-cn)
           tbs (der-tlv 0x30 (reduce fressian/concat-bytes [ver ser alg iss val sub spki-der]))
           sig-buf (.sign nc "sha256" (js/Buffer.from tbs) issuer-priv)
           sig-u8 (js/Uint8Array. (.-buffer sig-buf) (.-byteOffset sig-buf) (.-byteLength sig-buf))
           bit-sig (der-tlv 0x03 (fressian/concat-bytes (js/Uint8Array. #js [0]) sig-u8))]
       (der-tlv 0x30 (reduce fressian/concat-bytes [tbs alg bit-sig])))))

#?(:cljs
   (defn generate-test-x509-chain-js
     "BIP-031 §3.3: Generates a real X.509v3 ECDSA P-256 Root CA + Leaf DER certificate chain
      on Node.js so `verify-x5c-and-sig-js` exercises genuine `crypto.X509Certificate` chain &
      validity-window verification with zero fallback bypass."
     []
     (when-let [nc (node-crypto-mod)]
       (let [root-kp (.generateKeyPairSync nc "ec" #js {:namedCurve "prime256v1"})
             leaf-kp (.generateKeyPairSync nc "ec" #js {:namedCurve "prime256v1"})
             root-spki-buf (.export (.-publicKey root-kp) #js {:type "spki" :format "der"})
             leaf-spki-buf (.export (.-publicKey leaf-kp) #js {:type "spki" :format "der"})
             root-spki (js/Uint8Array. (.-buffer root-spki-buf) (.-byteOffset root-spki-buf) (.-byteLength root-spki-buf))
             leaf-spki (js/Uint8Array. (.-buffer leaf-spki-buf) (.-byteOffset leaf-spki-buf) (.-byteLength leaf-spki-buf))
             root-der (sign-x509-der-js nc 1 "Bitecho Test Root CA" "Bitecho Test Root CA" root-spki (.-privateKey root-kp))
             leaf-der (sign-x509-der-js nc 2 "Bitecho Test Root CA" "YubiKey Test Leaf" leaf-spki (.-privateKey root-kp))]
         {:root-priv (.-privateKey root-kp)
          :leaf-priv (.-privateKey leaf-kp)
          :root-der root-der
          :leaf-der leaf-der
          :root-fingerprint (cert-sha256-fingerprint root-der)
          :x5c [leaf-der root-der]}))))

(defn- build-auth-data-bytes
  ([rp-id aaguid-str cred-id-bytes]
   (build-auth-data-bytes rp-id aaguid-str cred-id-bytes nil))
  ([rp-id aaguid-str cred-id-bytes cose-key-bytes]
   (let [rp-hash (crypto/sha256 (fressian/utf8->bytes (str rp-id)))
         flags-and-sc #?(:clj (byte-array [(unchecked-byte 0x45) 0 0 0 1])
                         :cljs (js/Uint8Array. #js [0x45 0 0 0 1]))
         aaguid-bs (or (uuid-str->bytes aaguid-str)
                       #?(:clj (byte-array 16) :cljs (js/Uint8Array. 16)))
         clen (fressian/count-bytes cred-id-bytes)
         clen-bs #?(:clj (byte-array [(unchecked-byte (bit-shift-right clen 8))
                                      (unchecked-byte (bit-and clen 0xff))])
                    :cljs (js/Uint8Array. #js [(bit-shift-right clen 8) (bit-and clen 0xff)]))
         parts (cond-> [rp-hash flags-and-sc aaguid-bs clen-bs cred-id-bytes]
                 cose-key-bytes (conj cose-key-bytes))]
     (reduce fressian/concat-bytes parts))))

(def default-max-challenge-ttl-ms
  "BIP-031 §3.2: Hard maximum TTL for single-use faucet WebAuthn challenges (5 minutes)."
  300000)

(def default-max-pending-challenges
  "BIP-031 §3.2 (Axiom F1 / Vector seq 127 / BIP-028 parity): Maximum in-memory pending
   WebAuthn challenges before oldest-expiring deterministic eviction."
  4096)

(def bip058-faucet-min-claim-ech
  "BIP-058 §5: Minimum resized Bootstrap faucet claim amount (10,000 ECH)."
  10000)

(def bip058-faucet-default-claim-ech
  "BIP-058 §5 / §8: Default resized Bootstrap faucet claim amount (25,000 ECH)."
  25000)

(def bip058-faucet-max-claim-ech
  "BIP-058 §5: Maximum resized Bootstrap faucet claim amount (50,000 ECH)."
  50000)

(def bip058-faucet-default-daily-cap-ech
  "BIP-058 §5 / §8: Default daily Bootstrap faucet issuance cap (2,500,000 ECH/day = 100 claims/day @ 25k -> 4.6y runway on 4.2B custody)."
  2500000)

(def bip058-faucet-default-epochs-per-day
  "BIP-058 §5 / §8: Default 1-hour epochs per day for deterministic daily issuance bucket rollover (24 epochs/day)."
  24)

(def bip058-faucet-daily-window-ms
  "Canonical 24-hour window in milliseconds (86,400,000 ms) used when `:epoch` is absent."
  86400000)

(def bip058-faucet-bootstrap-custody-ech
  "BIP-058 §1 / §5: Total Bootstrap custody allocation (10% of 42B = 4,200,000,000 ECH)."
  4200000000)

(def default-max-daily-bucket-history
  "Maximum retained daily issuance buckets in faucet state so bucket history maps never grow unbounded."
  32)

(defn resolve-faucet-day-bucket
  "Wave 10C (BIP-EPOCH-AUTH Site #6): Pure Sans-IO deterministic daily issuance bucket
   resolver. Uses `(quot (max 0 (long eff-epoch)) epd)` with ZERO wall-clock dependency
   whenever `eff-epoch` is an integer; when `eff-epoch` is absent (`nil`), falls back to
   `(quot now-ms 86400000)` and emits a counted Rule 5 `:faucet-day-bucket-wallclock-fallback`
   `:diagnose` effect."
  [eff-epoch now-ms epochs-per-day]
  (let [epd (max 1 (long (or epochs-per-day bip058-faucet-default-epochs-per-day)))]
    (if (integer? eff-epoch)
      {:bucket (quot (max 0 (long eff-epoch)) epd)
       :wallclock-fallback? false
       :effects []}
      {:bucket (quot (max 0 (long (or now-ms 0))) bip058-faucet-daily-window-ms)
       :wallclock-fallback? true
       :effects [{:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :faucet-day-bucket-wallclock-fallback}]})))

(defn compute-faucet-day-bucket
  "Pure Sans-IO deterministic daily issuance bucket index (BIP-058 §5).
   Uses `(quot (long eff-epoch) epochs-per-day)` when `eff-epoch` is an integer,
   or `(quot (long now-ms) 86400000)` when `eff-epoch` is absent (`nil`).
   ZERO wall-clock calls inside pure core."
  [eff-epoch now-ms epochs-per-day]
  (:bucket (resolve-faucet-day-bucket eff-epoch now-ms epochs-per-day)))

(defn- record-bounded-bucket
  "Increments `bucket-key` by `amount` in `bucket-map` and deterministically prunes
   the oldest bucket keys whenever `(count updated) > max-buckets`."
  [bucket-map bucket-key amount max-buckets]
  (let [limit (max 1 (long (or max-buckets default-max-daily-bucket-history)))
        updated (update (or bucket-map {}) bucket-key (fnil + 0) (long amount))]
    (if (<= (count updated) limit)
      updated
      (let [keep-keys (set (take-last limit (sort (keys updated))))]
        (into {} (filter (fn [[k _]] (contains? keep-keys k))) updated)))))

(defn validate-bip058-faucet-policy
  "Pure Sans-IO fail-closed validator for BIP-058 §5 resized Bootstrap faucet policy bounds:
   - Claim size (`:drip-amount-ech`, and optional `:spend-dac-max-cap-ech`) in `[10000..50000]` ECH.
   - Daily issuance cap (`:daily-drip-cap-ech`, and optional `:daily-spend-dac-cap-ech`)
     in `[claim-size..4200000000]` ECH.
   - `:epochs-per-day` strictly positive integer.
   Emits a `:diagnose` effect on any out-of-bounds policy."
  [policy]
  (let [fail! (fn [detail]
                {:ok? false
                 :error :faucet-bip058-policy-out-of-bounds
                 :reason detail
                 :effects [{:fx/type :fx/diagnose
                            :type :diagnose
                            :reason :faucet-bip058-policy-out-of-bounds
                            :detail detail}]})]
    (if-not (map? policy)
      (fail! "policy-must-be-map")
      (let [drip (if (contains? policy :drip-amount-ech)
                   (:drip-amount-ech policy)
                   bip058-faucet-default-claim-ech)
            sd-cap (if (contains? policy :spend-dac-max-cap-ech)
                     (:spend-dac-max-cap-ech policy)
                     drip)
            daily-drip (if (contains? policy :daily-drip-cap-ech)
                         (:daily-drip-cap-ech policy)
                         bip058-faucet-default-daily-cap-ech)
            daily-sd (if (contains? policy :daily-spend-dac-cap-ech)
                       (:daily-spend-dac-cap-ech policy)
                       daily-drip)
            epd (if (contains? policy :epochs-per-day)
                  (:epochs-per-day policy)
                  bip058-faucet-default-epochs-per-day)]
        (cond
          (not (and (integer? drip)
                    (<= bip058-faucet-min-claim-ech (long drip) bip058-faucet-max-claim-ech)))
          (fail! "drip-amount-out-of-bip058-bounds")

          (not (and (integer? sd-cap)
                    (<= bip058-faucet-min-claim-ech (long sd-cap) bip058-faucet-max-claim-ech)))
          (fail! "spend-dac-max-cap-out-of-bip058-bounds")

          (not (and (integer? daily-drip)
                    (>= (long daily-drip) (long drip))
                    (<= (long daily-drip) bip058-faucet-bootstrap-custody-ech)))
          (fail! "daily-drip-cap-out-of-bip058-bounds")

          (not (and (integer? daily-sd)
                    (>= (long daily-sd) (long sd-cap))
                    (<= (long daily-sd) bip058-faucet-bootstrap-custody-ech)))
          (fail! "daily-spend-dac-cap-out-of-bip058-bounds")

          (not (and (integer? epd) (pos? (long epd))))
          (fail! "epochs-per-day-must-be-positive-integer")

          :else
          {:ok? true
           :policy {:drip-amount-ech (long drip)
                    :spend-dac-max-cap-ech (long sd-cap)
                    :daily-drip-cap-ech (long daily-drip)
                    :daily-spend-dac-cap-ech (long daily-sd)
                    :epochs-per-day (long epd)}
           :effects []})))))

(defn init-faucet-state
  "Initializes pure Sans-IO Faucet protocol state (including earmarked blinded-voucher balance, F10,
   and BIP-058 §5 resized Bootstrap defaults + deterministic daily issuance cap accounting)."
  ([] (init-faucet-state {}))
  ([opts]
   {:network-uri               (or (:network-uri opts) "devnet.bitecho.org")
    :network-genesis-cid       (or (:network-genesis-cid opts) "")
    :treasury-privkey          (:treasury-privkey opts)
    :treasury-pubkey           (:treasury-pubkey opts)
    :drip-amount-ech           (long (or (:drip-amount-ech opts) bip058-faucet-default-claim-ech))
    :faucet-balance            (long (or (:faucet-balance opts) 100000000))
    :earmarked-voucher-balance (long (or (:earmarked-voucher-balance opts) 0))
    :ledger                    (or (:ledger opts) {})
    :epoch-drip-cap-ech        (long (or (:epoch-drip-cap-ech opts) 100000000))
    :epoch-dripped             (or (:epoch-dripped opts) {})
    :daily-drip-cap-ech        (long (or (:daily-drip-cap-ech opts) bip058-faucet-default-daily-cap-ech))
    :daily-dripped             (or (:daily-dripped opts) {})
    :epochs-per-day            (max 1 (long (or (:epochs-per-day opts) bip058-faucet-default-epochs-per-day)))
    :max-daily-bucket-history  (max 1 (long (or (:max-daily-bucket-history opts) default-max-daily-bucket-history)))
    :total-issued-ech          (long (or (:total-issued-ech opts) 0))
    :enforce-bip058-bounds?    (boolean (:enforce-bip058-bounds? opts))
    :challenge-ttl-ms          (min default-max-challenge-ttl-ms (long (or (:challenge-ttl-ms opts) 60000)))
    :max-pending-challenges    (max 1 (long (or (:max-pending-challenges opts) default-max-pending-challenges)))
    :allowed-ops               (if (contains? opts :allowed-ops)
                                 (:allowed-ops opts)
                                 spend-dac/default-faucet-allowed-ops)
    :allowed-origins           (set (or (:allowed-origins opts) #{}))
    :dev-allow-any-origin?     (boolean (:dev-allow-any-origin? opts))
    :attestation-roots         (or (:attestation-roots opts) spend-dac/default-faucet-attestation-roots)
    :trusted-root-fingerprints (set (or (:trusted-root-fingerprints opts) #{}))
    :claim-seq                 (long (or (:claim-seq opts) 0))
    :challenges                {}
    :claimed-credentials       (set (or (:claimed-credentials opts) #{}))
    :claimed-hw-nullifiers     (set (or (:claimed-hw-nullifiers opts) #{}))
    :redeemed-vouchers         (set (or (:redeemed-vouchers opts) #{}))
    :receipts                  (or (:receipts opts) {})
    :blobs                     (or (:blobs opts) {})
    :pointers                  (or (:pointers opts) {})
    :diagnostics               (or (:diagnostics opts) {})
    ;; BIP-038 §3.5 (Lock 3): Holder-bound Spend-DAC HTTP faucet endpoint (DISABLED by default)
    :spend-dac-endpoint-enabled? (boolean (:spend-dac-endpoint-enabled? opts))
    :faucet-vault-id             (:faucet-vault-id opts)
    :spend-dac-max-cap-ech       (long (or (:spend-dac-max-cap-ech opts) bip058-faucet-default-claim-ech))
    :spend-dac-max-per-epoch-bps (long (or (:spend-dac-max-per-epoch-bps opts) 500))
    :spend-dac-max-ttl-epochs    (long (or (:spend-dac-max-ttl-epochs opts) 720))
    :epoch-spend-dac-cap-ech     (long (or (:epoch-spend-dac-cap-ech opts) 100000000))
    :epoch-spend-dac-issued      (or (:epoch-spend-dac-issued opts) {})
    :daily-spend-dac-cap-ech     (long (or (:daily-spend-dac-cap-ech opts) bip058-faucet-default-daily-cap-ech))
    :daily-spend-dac-issued      (or (:daily-spend-dac-issued opts) {})
    :invites                     (or (:invites opts) {})
    :issued-spend-dacs           (or (:issued-spend-dacs opts) {})
    :spend-dac-seq               (long (or (:spend-dac-seq opts) 0))}))

(defn issue-faucet-challenge
  "Issues a bounded single-use WebAuthn challenge (TTL clamped `<= 300s`, table bounded by
   `:max-pending-challenges` with expired-first purge + oldest-expiring deterministic eviction
   and counted `:faucet-challenge-table-evicted` diagnostic, BIP-031 §3.2 / Axiom F1)."
  ([state req]
   (issue-faucet-challenge state req (now-timestamp-ms)))
  ([state req now-ms]
   (let [now (long now-ms)
         ttl (min default-max-challenge-ttl-ms (max 1000 (long (or (:challenge-ttl-ms state) 60000))))
         max-ch (max 1 (long (or (:max-pending-challenges state) default-max-pending-challenges)))
         net-uri (or (:network-uri req) (:network-uri state) "devnet.bitecho.org")
         rng (or (:rng req) (:rng state))
         nonce (or (:nonce req) (deterministic-random-hex rng 16))
         subj (when-let [s (:subject-commitment req)]
                (str/lower-case (str/trim (str s))))
         challenge (cond-> {:nonce       nonce
                            :network-uri net-uri
                            :created-at  now
                            :expires-at  (+ now ttl)}
                     subj (assoc :subject-commitment subj))
         ;; 1. Purge expired entries first
         existing (or (:challenges state) {})
         live-ch (into {} (remove (fn [[_ ch]] (> now (long (:expires-at ch 0)))) existing))
         expired-cnt (- (count existing) (count live-ch))
         ;; 2. If still at capacity (excluding overwriting same nonce), evict oldest-expiring
         need-evict? (and (not (contains? live-ch nonce))
                          (>= (count live-ch) max-ch))
         [pruned-ch evicted-key]
         (if need-evict?
           (let [victim-k (ffirst (sort-by (fn [[k ch]] [(long (:expires-at ch 0)) (str k)]) live-ch))]
             [(dissoc live-ch victim-k) victim-k])
           [live-ch nil])
         evicted-total (+ expired-cnt (if evicted-key 1 0))
         st1 (cond-> (assoc state :challenges (assoc pruned-ch nonce challenge))
               (pos? evicted-total)
               (update-in [:diagnostics :faucet-challenge-table-evicted] (fnil + 0) evicted-total))
         effects (if (pos? evicted-total)
                   [{:fx/type :fx/diagnose
                     :type :diagnose
                     :reason :faucet-challenge-table-evicted
                     :expired-purged expired-cnt
                     :oldest-evicted (if evicted-key 1 0)
                     :active-count (count (:challenges st1))
                     :max-pending-challenges max-ch}]
                   [])]
     {:state     st1
      :challenge challenge
      :effects   effects})))

(defn apply-faucet-pointer-config
  "BIP-031 / Simon seq 968: Pure helper applying a periodic pointer-addressed faucet calibration
   config (`config/faucet/params.edn`) without requiring a service redeploy."
  [state pointer-cfg]
  (if-not (map? pointer-cfg)
    state
    (cond-> state
      (and (number? (:drip-amount-ech pointer-cfg)) (pos? (:drip-amount-ech pointer-cfg)))
      (assoc :drip-amount-ech (long (:drip-amount-ech pointer-cfg)))

      (and (number? (:epoch-drip-cap-ech pointer-cfg)) (pos? (:epoch-drip-cap-ech pointer-cfg)))
      (assoc :epoch-drip-cap-ech (long (:epoch-drip-cap-ech pointer-cfg)))

      (and (number? (:daily-drip-cap-ech pointer-cfg)) (pos? (:daily-drip-cap-ech pointer-cfg)))
      (assoc :daily-drip-cap-ech (long (:daily-drip-cap-ech pointer-cfg)))

      (and (number? (:spend-dac-max-cap-ech pointer-cfg)) (pos? (:spend-dac-max-cap-ech pointer-cfg)))
      (assoc :spend-dac-max-cap-ech (long (:spend-dac-max-cap-ech pointer-cfg)))

      (and (number? (:daily-spend-dac-cap-ech pointer-cfg)) (pos? (:daily-spend-dac-cap-ech pointer-cfg)))
      (assoc :daily-spend-dac-cap-ech (long (:daily-spend-dac-cap-ech pointer-cfg)))

      (and (integer? (:epochs-per-day pointer-cfg)) (pos? (:epochs-per-day pointer-cfg)))
      (assoc :epochs-per-day (long (:epochs-per-day pointer-cfg)))

      (and (integer? (:max-daily-bucket-history pointer-cfg)) (pos? (:max-daily-bucket-history pointer-cfg)))
      (assoc :max-daily-bucket-history (long (:max-daily-bucket-history pointer-cfg)))

      (contains? pointer-cfg :enforce-bip058-bounds?)
      (assoc :enforce-bip058-bounds? (boolean (:enforce-bip058-bounds? pointer-cfg)))

      (and (number? (:challenge-ttl-ms pointer-cfg)) (pos? (:challenge-ttl-ms pointer-cfg)))
      (assoc :challenge-ttl-ms (min default-max-challenge-ttl-ms (long (:challenge-ttl-ms pointer-cfg))))

      (and (number? (:max-pending-challenges pointer-cfg)) (pos? (:max-pending-challenges pointer-cfg)))
      (assoc :max-pending-challenges (max 1 (long (:max-pending-challenges pointer-cfg))))

      (contains? pointer-cfg :allowed-ops)
      (assoc :allowed-ops (when (some? (:allowed-ops pointer-cfg))
                            (set (map keyword (:allowed-ops pointer-cfg)))))

      (coll? (:allowed-origins pointer-cfg))
      (assoc :allowed-origins (set (:allowed-origins pointer-cfg))))))

(defn export-faucet-nullifiers
  "BIP-031 §3.4: Exports claimed hardware nullifiers and credential hashes for durable shell persistence."
  [state]
  {:schema "bitecho.faucet.nullifiers/v1"
   :network-uri (:network-uri state)
   :claimed-hw-nullifiers (vec (sort (:claimed-hw-nullifiers state)))
   :claimed-credentials (vec (sort (:claimed-credentials state)))
   :redeemed-vouchers (vec (sort (:redeemed-vouchers state)))})

(defn hydrate-faucet-nullifiers
  "BIP-031 §3.4: Rehydrates persisted hardware nullifiers/credentials/vouchers on startup so
   restarts NEVER lose replay protection."
  [state persisted]
  (if-not (map? persisted)
    state
    (-> state
        (update :claimed-hw-nullifiers into (or (:claimed-hw-nullifiers persisted) []))
        (update :claimed-credentials into (or (:claimed-credentials persisted) []))
        (update :redeemed-vouchers into (or (:redeemed-vouchers persisted) [])))))

(defn- valid-claimant-pubkey?
  [pk]
  (boolean (principal/normalize-spki-pubkey pk)))

(defn hardware-uniqueness-nullifier
  "Derives a hardware-scoped uniqueness commitment from attested AAGUID + hardware attestation
   public key + network URI, preventing 1-YubiKey unlimited `credentialId` farming."
  [net-uri aaguid hw-pubkey]
  (let [spki (or (principal/normalize-spki-pubkey hw-pubkey) (str hw-pubkey))]
    (str/lower-case
     (basalt/bytes->hex
      (crypto/sha256
       (fressian/encode-canonical ["bitecho-hw-nullifier-v1"
                                   (str net-uri)
                                   (str/lower-case (str/trim (str aaguid)))
                                   spki]))))))

(defn build-test-hardware-attestation
  "Constructs a real CBOR-encoded WebAuthn `attestationObject` with real X.509 DER `x5c` chain
   (ECDSA P-256 on JVM; Ed25519/DER on CLJS), `authData` embedding a genuine CBOR COSE
   `credentialPublicKey`, `attStmt.sig` over `authData || expectedClientDataHash`, FIDO2
   assertion, and optional claimant PoP (omitted in blinded voucher mode) (F1 / F1-R / F10)."
  [{:keys [hw-privkey hw-pubkey claimant-privkey claimant-pubkey voucher-commitment nonce network-uri aaguid fmt cred-id cred-hash] :as _opts}]
  (let [hw-spki (principal/normalize-spki-pubkey hw-pubkey)
        cl-spki (when claimant-pubkey (principal/normalize-spki-pubkey claimant-pubkey))
        eff-fmt (or fmt "packed")
        eff-aaguid (or aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a")
        cred-id-bs (or (coerce-bytes cred-id)
                       (fressian/utf8->bytes (str (or cred-hash "test-cred-id"))))
        derived-cred-hash (str/lower-case (basalt/bytes->hex (crypto/sha256 cred-id-bs)))
        cose-key-bs (ed25519-spki->cose-bytes hw-spki)
        auth-data-bs (build-auth-data-bytes (str (or network-uri "devnet.bitecho.org")) eff-aaguid cred-id-bs cose-key-bs)
        subject-comm (if (and (string? voucher-commitment) (not (str/blank? voucher-commitment)))
                       (str/lower-case (str/trim voucher-commitment))
                       (or cl-spki ""))
        client-data-hash (compute-expected-client-data-hash (str network-uri) (str nonce) subject-comm)
        signed-data (fressian/concat-bytes auth-data-bs client-data-hash)
        #?@(:clj [chain (or (:x509-chain _opts) (generate-test-x509-chain-jvm))
                  att-sig (let [s (Signature/getInstance "SHA256withECDSA")]
                            (.initSign s ^java.security.PrivateKey (:leaf-priv chain))
                            (.update s ^bytes signed-data)
                            (.sign s))
                  x5c-ders (:x5c chain)
                  root-fp (:root-fingerprint chain)]
            :cljs [nc (node-crypto-mod)
                   chain (when (and nc (.-X509Certificate nc))
                           (or (:x509-chain _opts) (generate-test-x509-chain-js)))
                   root-der (if chain (:root-der chain) (fressian/utf8->bytes (str "bitecho-cljs-root-ca-" eff-aaguid)))
                   leaf-der (if chain (:leaf-der chain) (basalt/hex->bytes hw-spki))
                   att-sig (if chain
                             (let [sb (.sign nc "sha256" (js/Buffer.from signed-data) (:leaf-priv chain))]
                               (js/Uint8Array. (.-buffer sb) (.-byteOffset sb) (.-byteLength sb)))
                             (crypto/sign hw-privkey signed-data))
                   x5c-ders [leaf-der root-der]
                   root-fp (cert-sha256-fingerprint root-der)])
        att-obj-bytes (cbor/encode {"fmt" eff-fmt
                                    "authData" auth-data-bs
                                    "attStmt" {"alg" -7
                                               "sig" att-sig
                                               "x5c" x5c-ders}})
        assertion-tuple ["bitecho-faucet-assertion-v1" (str network-uri) (str nonce) derived-cred-hash]
        assertion-sig (str/lower-case (basalt/bytes->hex (crypto/sign-canonical hw-privkey assertion-tuple)))
        pop-sig (when (and claimant-privkey cl-spki)
                  (let [pop-tuple ["bitecho-faucet-claimant-pop-v1" (str network-uri) (str nonce) cl-spki]]
                    (str/lower-case (basalt/bytes->hex (crypto/sign-canonical claimant-privkey pop-tuple)))))]
    {:trusted-root-fingerprint root-fp
     :credential-id-hash derived-cred-hash
     :attestation (cond-> {:attestation-object-hex (str/lower-case (basalt/bytes->hex att-obj-bytes))
                           :client-data-hash-hex (str/lower-case (basalt/bytes->hex client-data-hash))
                           :hw-pubkey hw-spki
                           :assertion-sig assertion-sig}
                    pop-sig (assoc :claimant-pop-sig pop-sig))}))

(defn verify-claimant-pop
  "Verifies direct-claim claimant Proof-of-Possession over `pop-tuple`:
   - Accepts ML-DSA-65 (`0x03`) / `0x04` `:multisig-mldsa65` `:principal-proof` map (`:context :tx`).
   - Accepts classical Ed25519 hex signature ONLY when `:require-pqc-identity?` is false."
  [claimant-id pop-tuple sig-or-proof opts]
  (let [allow-v0? (not (boolean (or (:require-pqc-identity? opts)
                                    (get-in opts [:config :require-pqc-identity?]))))]
    (cond
      (and (map? sig-or-proof) (string? claimant-id))
      (let [ver (principal/verify-principal-proof
                 claimant-id
                 (crypto/canonical-signing-bytes pop-tuple)
                 sig-or-proof
                 (pqc/default-mldsa65-provider)
                 {:context :tx :allow-v0? allow-v0?})]
        (and (true? (:ok? ver))
             (or allow-v0?
                 (principal/pqc-signer-alg? (:signer-alg ver)))))

      (and allow-v0?
           (string? sig-or-proof)
           (not (str/blank? sig-or-proof))
           (string? claimant-id)
           (not (str/starts-with? (str/lower-case claimant-id) "echp1")))
      (boolean (crypto/verify-canonical claimant-id pop-tuple sig-or-proof))

      :else false)))

(defn verify-hardware-attestation
  "Fail-closed server-side WebAuthn/FIDO2 hardware attestation verifier (BIP-024 §2.9, F1 / F1-R).
   NEVER trusts any client-supplied boolean or unattested key; verifies:
   1. Real CBOR decoding of `attestationObject` (`fmt`, `authData`, `attStmt.x5c`, `attStmt.sig`).
   2. Extracts COSE `credentialPublicKey` directly from `authData` and rejects missing or
      mismatched client-supplied `:hw-pubkey` (closes COSE key-substitution, F1-R).
   3. Derives `cred-hash` strictly from `sha256(authData.credentialId)` and rejects any
      mismatched client-supplied `cred-hash` (F1-R).
   4. Enforces `clientDataHash == expected-client-data-hash` derived from server challenge +
      claimant/voucher commitment, verifying `attStmt.sig` over `authData || expected-cdh` (F1-R).
   5. Real X.509 `x5c` certificate-chain verification against pinned `trusted-root-fingerprints`.
   6. FIDO2 hardware assertion signature (verified with attested COSE key) + Claimant PoP
      (in direct mode; omitted in blinded voucher mode where `voucher-commitment` is bound)."
  [attestation-roots trusted-root-fps {:keys [attestation network-uri nonce claimant-pubkey voucher-commitment cred-hash
                                              claimant-pop-proof principal-proof require-pqc-identity?]}]
  (let [roots-cfg (or attestation-roots spend-dac/default-faucet-attestation-roots)
        reject-none? (not (false? (:reject-fmt-none? roots-cfg)))
        pinned-fps (set (or trusted-root-fps (:trusted-root-fingerprints roots-cfg) #{}))
        att-obj-raw (when (map? attestation)
                      (or (:attestation-object attestation) (:attestation-object-hex attestation)))
        parsed (when att-obj-raw (parse-webauthn-attestation-object att-obj-raw))]
    (cond
      (not (map? attestation))
      {:ok? false :error :faucet-attestation-required :reason "missing-hardware-attestation"}

      (nil? att-obj-raw)
      {:ok? false :error :faucet-cbor-missing :reason "missing-cbor-attestation-object"}

      (not (:ok? parsed))
      {:ok? false :error (:error parsed) :reason (name (:error parsed))}

      :else
      (let [fmt (:fmt parsed)
            auth-data (:auth-data parsed)
            aaguid (:aaguid auth-data)
            attested-hw-pk (:attested-hw-pubkey auth-data)
            attested-cred-hash (:credential-id-hash auth-data)
            x5c (:x5c parsed)
            att-sig (coerce-bytes (:sig parsed))
            auth-data-bs (:auth-data-bytes parsed)
            blinded? (and (string? voucher-commitment) (not (str/blank? voucher-commitment)))
            cl-spki (when claimant-pubkey (principal/normalize-spki-pubkey claimant-pubkey))
            subject-comm (if blinded?
                           (str/lower-case (str/trim voucher-commitment))
                           (or cl-spki ""))
            expected-cdh (compute-expected-client-data-hash network-uri nonce subject-comm)
            expected-cdh-hex (str/lower-case (basalt/bytes->hex expected-cdh))
            supplied-cdh-hex (when (string? (:client-data-hash-hex attestation))
                               (str/lower-case (str/trim (:client-data-hash-hex attestation))))
            supplied-hw-pk (when-let [raw-hw (:hw-pubkey attestation)]
                             (or (principal/normalize-spki-pubkey raw-hw)
                                 (str/lower-case (str/trim (str raw-hw)))))
            supplied-cred-hash (when (and (string? cred-hash) (not (str/blank? cred-hash)))
                                 (str/lower-case (str/trim cred-hash)))
            assertion-sig (:assertion-sig attestation)
            pop-sig (:claimant-pop-sig attestation)
            matching-root (when (and aaguid fmt)
                            (some (fn [[_ root-entry]]
                                    (when (and (:hardware-backed? root-entry)
                                               (contains? (:allowed-aaguids root-entry) aaguid)
                                               (contains? (:allowed-fmts root-entry) fmt))
                                      root-entry))
                                  (:roots roots-cfg)))
            assertion-tuple ["bitecho-faucet-assertion-v1"
                             (str network-uri)
                             (str nonce)
                             (str attested-cred-hash)]
            pop-tuple (when cl-spki
                        ["bitecho-faucet-claimant-pop-v1" (str network-uri) (str nonce) cl-spki])]
        (cond
          (and reject-none? (or (nil? fmt) (= "none" fmt)))
          {:ok? false :error :faucet-attestation-fmt-rejected :reason "attestation-fmt-none-forbidden"}

          (or (not (sequential? x5c)) (empty? x5c) (nil? att-sig))
          {:ok? false :error :faucet-attestation-x5c-invalid :reason "missing-x5c-or-attstmt-sig"}

          (nil? matching-root)
          {:ok? false :error :faucet-attestation-root-untrusted :reason "untrusted-aaguid-or-fmt"}

          (nil? attested-hw-pk)
          {:ok? false :error :faucet-attestation-cose-key-missing :reason "missing-cose-credential-public-key"}

          (and supplied-hw-pk (not= supplied-hw-pk attested-hw-pk))
          {:ok? false :error :faucet-attestation-key-mismatch :reason "attested-cose-key-mismatch"}

          (or (nil? attested-cred-hash)
              (and supplied-cred-hash (not= supplied-cred-hash attested-cred-hash)))
          {:ok? false :error :faucet-credential-hash-mismatch :reason "credential-id-hash-mismatch"}

          (and supplied-cdh-hex (not= supplied-cdh-hex expected-cdh-hex))
          {:ok? false :error :faucet-client-data-hash-mismatch :reason "client-data-hash-mismatch"}

          :else
          (let [x5c-res #?(:clj (verify-x5c-and-sig-jvm x5c auth-data-bs expected-cdh att-sig pinned-fps)
                           :cljs (verify-x5c-and-sig-js x5c auth-data-bs expected-cdh att-sig pinned-fps attested-hw-pk))]
            (cond
              (not (:ok? x5c-res))
              {:ok? false :error (:error x5c-res) :reason (name (:error x5c-res))}

              (or (not (string? assertion-sig))
                  (not (verify-cose-assertion-sig
                        (or (get-in auth-data [:cose-public-key :key-type]) :ed25519)
                        attested-hw-pk
                        assertion-tuple
                        assertion-sig)))
              {:ok? false :error :faucet-assertion-invalid :reason "invalid-fido2-assertion-signature"}

              (and (not blinded?)
                   (let [claimant-id (or (when (and (string? claimant-pubkey)
                                                    (str/starts-with? (str/lower-case (str/trim claimant-pubkey)) "echp1"))
                                           (str/lower-case (str/trim claimant-pubkey)))
                                         cl-spki)
                         pop-proof (or claimant-pop-proof principal-proof
                                       (:claimant-pop-proof attestation) (:principal-proof attestation)
                                       pop-sig)]
                     (not (verify-claimant-pop claimant-id pop-tuple pop-proof {:require-pqc-identity? require-pqc-identity?}))))
              {:ok? false :error :faucet-claimant-pop-invalid :reason "invalid-claimant-pop-signature"}

              :else
              {:ok? true
               :root-id (:root-id matching-root)
               :root-fingerprint (:root-fingerprint x5c-res)
               :aaguid aaguid
               :hw-pubkey attested-hw-pk
               :credential-id-hash attested-cred-hash
               :hardware-nullifier (hardware-uniqueness-nullifier network-uri aaguid attested-hw-pk)})))))))

(declare issue-blinded-voucher)

(defn reduce-faucet-claim
  "Pure fail-closed reducer for a faucet claim request (BIP-006 + BIP-024 §2.9, F1 / F1-R / F10).
   Supports both:
   - Blinded voucher mode (`:voucher-commitment` present): verifies hardware attestation bound to
     `:voucher-commitment`, earmarks balance, returns `:blinded-voucher`, and publishes ONLY the
     unlinkable `:nullifier-blob` / `:nullifier-pointer` at `faucet/<net>/nullifiers/<hw-nullifier>`
     (ZERO `:claimant`, ZERO `:credential-id-hash` published).
   - Direct claim mode (`:claimant-pubkey` present): verifies hardware attestation + claimant PoP,
     and STILL publishes ONLY the unlinkable `:nullifier-blob` at `faucet/<net>/nullifiers/<hw-nullifier>`
     (never co-publishing `:claimant` + `:credential-id-hash` + `:hardware-nullifier` together)."
  ([state claim-req]
   (reduce-faucet-claim state claim-req (now-timestamp-ms)))
  ([state claim-req now-ms]
   (let [nonce (:nonce claim-req)
         challenge (get-in state [:challenges nonce])
         claim-net-uri (or (:network-uri claim-req) (:network-uri state))
         supplied-cred-hash (when (and (string? (:credential-id-hash claim-req))
                                       (not (str/blank? (:credential-id-hash claim-req))))
                              (str/lower-case (str/trim (:credential-id-hash claim-req))))
         voucher-comm (when (and (string? (:voucher-commitment claim-req))
                                 (not (str/blank? (:voucher-commitment claim-req))))
                        (str/lower-case (str/trim (:voucher-commitment claim-req))))
         blinded? (some? voucher-comm)
         claimant-pk (when-not blinded?
                       (principal/normalize-spki-pubkey (:claimant-pubkey claim-req)))
         raw-epoch (:epoch claim-req)
         epoch (long (or raw-epoch 0))
         drip-amount (long (or (:drip-amount-ech state) bip058-faucet-default-claim-ech))
         epoch-cap (long (or (:epoch-drip-cap-ech state) 100000000))
         epoch-used (long (get-in state [:epoch-dripped epoch] 0))
         bucket-res (resolve-faucet-day-bucket raw-epoch now-ms (:epochs-per-day state))
         day-bucket (:bucket bucket-res)
         bucket-fallback? (:wallclock-fallback? bucket-res)
         bucket-effects (:effects bucket-res)
         daily-cap (long (or (:daily-drip-cap-ech state) bip058-faucet-default-daily-cap-ech))
         daily-used (long (get-in state [:daily-dripped day-bucket] 0))
         max-hist (max 1 (long (or (:max-daily-bucket-history state) default-max-daily-bucket-history)))
         fail! (fn [st err reason]
                 {:ok? false
                  :error err
                  :reason reason
                  :state (update-in st [:diagnostics err] (fnil inc 0))
                  :effects [{:fx/type :fx/diagnose :type :diagnose :reason err :detail reason}]})]
     (cond
       (or (nil? challenge)
           (and claim-net-uri
                (:network-uri challenge)
                (not= claim-net-uri (:network-uri challenge))))
       (fail! state :faucet-claim-rejected "invalid-challenge")

       (> (long now-ms) (long (:expires-at challenge)))
       (fail! (update state :challenges dissoc nonce) :faucet-challenge-expired "challenge-expired")

       (and (not blinded?) (not (valid-claimant-pubkey? claimant-pk)))
       (fail! (update state :challenges dissoc nonce) :faucet-claim-rejected "invalid-claim-parameters")

       (and (:enforce-bip058-bounds? state)
            (or (< drip-amount bip058-faucet-min-claim-ech)
                (> drip-amount bip058-faucet-max-claim-ech)))
       (fail! (update state :challenges dissoc nonce) :faucet-bip058-claim-out-of-bounds "drip-amount-out-of-bip058-bounds")

       (and supplied-cred-hash
            (or (contains? (:claimed-credentials state) supplied-cred-hash)
                (contains? (:receipts state) supplied-cred-hash)))
       (fail! (update state :challenges dissoc nonce) :faucet-credential-already-claimed "credential-already-claimed")

       (> (+ epoch-used drip-amount) epoch-cap)
       (fail! (update state :challenges dissoc nonce) :faucet-epoch-cap-exceeded "epoch-drip-cap-exceeded")

       (> (+ daily-used drip-amount) daily-cap)
       (fail! (update state :challenges dissoc nonce) :faucet-daily-cap-exceeded "daily-drip-cap-exceeded")

       :else
       (let [net-uri (or claim-net-uri (:network-uri challenge) (:network-uri state) "devnet.bitecho.org")
             att-res (verify-hardware-attestation
                      (:attestation-roots state)
                      (:trusted-root-fingerprints state)
                      {:attestation (:attestation claim-req)
                       :network-uri net-uri
                       :nonce nonce
                       :claimant-pubkey claimant-pk
                       :voucher-commitment voucher-comm
                       :cred-hash supplied-cred-hash
                       :claimant-pop-proof (:claimant-pop-proof claim-req)
                       :principal-proof (:principal-proof claim-req)
                       :require-pqc-identity? (boolean (or (:require-pqc-identity? state)
                                                           (get-in state [:config :require-pqc-identity?])))})]
         (cond
           (not (:ok? att-res))
           (fail! (update state :challenges dissoc nonce) (:error att-res) (:reason att-res))

           (or (contains? (:claimed-credentials state) (:credential-id-hash att-res))
               (contains? (:receipts state) (:credential-id-hash att-res)))
           (fail! (update state :challenges dissoc nonce) :faucet-credential-already-claimed "credential-already-claimed")

           (contains? (:claimed-hw-nullifiers state) (:hardware-nullifier att-res))
           (fail! (update state :challenges dissoc nonce) :faucet-hardware-already-claimed "hardware-nullifier-already-claimed")

           :else
           (let [cred-hash (:credential-id-hash att-res)
                 hw-nullifier (:hardware-nullifier att-res)
                 nullifier-path (str "faucet/" net-uri "/nullifiers/" hw-nullifier)
                 next-seq (inc (long (or (:claim-seq state) 0)))
                 treasury-pk (principal/normalize-spki-pubkey (:treasury-pubkey state))
                 treasury-sk (:treasury-privkey state)
                 ;; Unlinkable nullifier record: NEVER contains :claimant or :credential-id-hash (F10)
                 nullifier-record {:bitecho/type       :faucet/hardware-nullifier
                                   :hardware-nullifier hw-nullifier
                                   :claimed-at         (long now-ms)
                                   :epoch              epoch
                                   :network-uri        net-uri
                                   :nullifier-path     nullifier-path}
                 nullifier-blob (data/make-blob (fressian/utf8->bytes (pr-str nullifier-record)) "application/edn")
                 nullifier-cid (:blob/cid nullifier-blob)
                 nullifier-ptr-res (when (and treasury-sk treasury-pk)
                                     (rc/sign-record-pointer
                                      treasury-sk
                                      {:pointer/authority   treasury-pk
                                       :pointer/subnet      net-uri
                                       :pointer/path        nullifier-path
                                       :pointer/seq         1
                                       :pointer/leader-term 1
                                       :pointer/target      nullifier-cid
                                       :pointer/proof       {:proof/type :self}}))]
             (if (and nullifier-ptr-res (not (:ok? nullifier-ptr-res)))
               (fail! state (:error nullifier-ptr-res) (name (:error nullifier-ptr-res)))
               (let [nullifier-ptr (:pointer nullifier-ptr-res)]
                 (if blinded?
                   ;; Blinded voucher flow (F10): earmark balance, issue blinded voucher, publish ONLY nullifier
                   (let [v-res (issue-blinded-voucher state voucher-comm drip-amount epoch)]
                     (if-not (:ok? v-res)
                       (fail! (update state :challenges dissoc nonce) (:error v-res) (name (:error v-res)))
                       (let [st' (-> (:state v-res)
                                     (assoc :claim-seq next-seq)
                                     (update :challenges dissoc nonce)
                                     (update :claimed-credentials (fnil conj #{}) cred-hash)
                                     (update :claimed-hw-nullifiers (fnil conj #{}) hw-nullifier)
                                     (update-in [:epoch-dripped epoch] (fnil + 0) drip-amount)
                                     (update :daily-dripped record-bounded-bucket day-bucket drip-amount max-hist)
                                     (update :total-issued-ech (fnil + 0) drip-amount)
                                     (assoc-in [:blobs nullifier-cid] nullifier-blob)
                                     (cond-> nullifier-ptr
                                       (assoc-in [:pointers [net-uri nullifier-path]] nullifier-ptr))
                                     (cond-> bucket-fallback?
                                       (update :diagnostics update :faucet-day-bucket-wallclock-fallback (fnil inc 0))))]
                         (cond-> {:ok?                true
                                  :mode               :blinded-voucher
                                  :blinded-voucher    (:voucher v-res)
                                  :nullifier-path     nullifier-path
                                  :nullifier-cid      nullifier-cid
                                  :nullifier-record   nullifier-record
                                  :nullifier-blob     nullifier-blob
                                  :hardware-nullifier hw-nullifier
                                  :effects            bucket-effects
                                  :state              st'}
                           nullifier-ptr (assoc :nullifier-pointer nullifier-ptr)))))
                   ;; Direct claim flow: receipt omits :hardware-nullifier; nullifier-blob omits :claimant & :credential-id-hash
                   (let [receipt-path (str "faucet/" net-uri "/claims/" cred-hash)
                         transfer-intent {:from        treasury-pk
                                          :to          claimant-pk
                                          :amount      drip-amount
                                          :seq         next-seq
                                          :memo        receipt-path
                                          :network-uri net-uri}
                         receipt {:claimed-at         (long now-ms)
                                  :claimant           claimant-pk
                                  :credential-id-hash cred-hash
                                  :amount             drip-amount
                                  :seq                next-seq
                                  :epoch              epoch
                                  :network-uri        net-uri
                                  :receipt-path       receipt-path}
                         receipt-blob (data/make-blob (fressian/utf8->bytes (pr-str receipt)) "application/edn")
                         receipt-cid (:blob/cid receipt-blob)
                         receipt-ptr-res (when (and treasury-sk treasury-pk)
                                           (rc/sign-record-pointer
                                            treasury-sk
                                            {:pointer/authority   treasury-pk
                                             :pointer/subnet      net-uri
                                             :pointer/path        receipt-path
                                             :pointer/seq         1
                                             :pointer/leader-term 1
                                             :pointer/target      receipt-cid
                                             :pointer/proof       {:proof/type :self}}))]
                     (if (and receipt-ptr-res (not (:ok? receipt-ptr-res)))
                       (fail! state (:error receipt-ptr-res) (name (:error receipt-ptr-res)))
                       (let [receipt-ptr (:pointer receipt-ptr-res)
                             signed-transfer (when (and treasury-sk treasury-pk)
                                               (let [unsigned {:sender      treasury-pk
                                                               :receiver    claimant-pk
                                                               :amount      drip-amount
                                                               :seq         next-seq
                                                               :deps        []
                                                               :network-uri net-uri}
                                                     tf (account/create-transfer treasury-sk unsigned)]
                                                 (into {} tf)))]
                         (cond-> {:ok?                true
                                  :mode               :direct
                                  :transfer-intent    transfer-intent
                                  :receipt-path       receipt-path
                                  :nullifier-path     nullifier-path
                                  :nullifier-cid      nullifier-cid
                                  :nullifier-record   nullifier-record
                                  :nullifier-blob     nullifier-blob
                                  :hardware-nullifier hw-nullifier
                                  :receipt-cid        receipt-cid
                                  :receipt            receipt
                                  :receipt-blob       receipt-blob
                                  :effects            bucket-effects
                                  :state              (-> state
                                                          (assoc :claim-seq next-seq)
                                                          (update :challenges dissoc nonce)
                                                          (update :claimed-credentials (fnil conj #{}) cred-hash)
                                                          (update :claimed-hw-nullifiers (fnil conj #{}) hw-nullifier)
                                                          (update-in [:epoch-dripped epoch] (fnil + 0) drip-amount)
                                                          (update :daily-dripped record-bounded-bucket day-bucket drip-amount max-hist)
                                                          (update :total-issued-ech (fnil + 0) drip-amount)
                                                          (assoc-in [:receipts cred-hash] receipt)
                                                          (assoc-in [:blobs receipt-cid] receipt-blob)
                                                          (assoc-in [:blobs nullifier-cid] nullifier-blob)
                                                          (cond-> receipt-ptr
                                                            (assoc-in [:pointers [net-uri receipt-path]] receipt-ptr))
                                                          (cond-> nullifier-ptr
                                                            (assoc-in [:pointers [net-uri nullifier-path]] nullifier-ptr))
                                                          (cond-> bucket-fallback?
                                                            (update :diagnostics update :faucet-day-bucket-wallclock-fallback (fnil inc 0))))}
                           receipt-ptr (assoc :receipt-pointer receipt-ptr)
                           nullifier-ptr (assoc :nullifier-pointer nullifier-ptr)
                           signed-transfer (assoc :signed-transfer signed-transfer)))))))))))))))

;; =============================================================================
;; 3. Unlinkable Blinded Voucher Funding & Redemption (BIP-024 §2.9 item 4, F10)
;; =============================================================================

(defn blind-voucher-commitment
  "Computes an unlinkable blinded commitment `sha256([\"bitecho-blind-voucher-v1\" blinding-secret claimant-spki])`."
  [blinding-secret claimant-pubkey]
  (let [cl-spki (principal/normalize-spki-pubkey claimant-pubkey)]
    (str/lower-case
     (basalt/bytes->hex
      (crypto/sha256
       (fressian/encode-canonical ["bitecho-blind-voucher-v1" (str blinding-secret) cl-spki]))))))

(defn issue-blinded-voucher
  "Issues a faucet-signed unlinkable voucher over `commitment` without seeing or publishing
   the claimant's pubkey alongside hardware attestation metadata.
   4-arity `[state commitment amount epoch]` also earmarks/locks `amount` from `:faucet-balance`
   into `:earmarked-voucher-balance` (`F10`), returning `{:ok? true :voucher ... :state ...}`."
  ([state commitment amount epoch]
   (let [amt (long amount)
         bal (long (or (:faucet-balance state) 0))]
     (if (or (<= amt 0) (> amt bal))
       {:ok? false
        :error :insufficient-faucet-balance
        :state (update-in state [:diagnostics :insufficient-faucet-balance] (fnil inc 0))
        :effects [{:fx/type :fx/diagnose :reason :insufficient-faucet-balance}]}
       (let [voucher (issue-blinded-voucher
                      (:treasury-privkey state)
                      (:treasury-pubkey state)
                      (:network-uri state)
                      (:network-genesis-cid state)
                      commitment
                      amt
                      epoch)]
         {:ok? true
          :voucher voucher
          :state (-> state
                     (update :faucet-balance - amt)
                     (update :earmarked-voucher-balance (fnil + 0) amt))
          :effects []}))))
  ([treasury-privkey treasury-pubkey network-uri network-genesis-cid commitment amount epoch]
   (let [t-spki (principal/normalize-spki-pubkey treasury-pubkey)
         base {:bitecho/type :faucet/blinded-voucher
               :issuer-pubkey t-spki
               :network-uri (str network-uri)
               :network-genesis-cid (str/lower-case (str network-genesis-cid))
               :commitment (str/lower-case (str commitment))
               :amount (long amount)
               :issued-epoch (long epoch)}
         tuple ["bitecho-faucet-voucher-v1"
                (:network-uri base)
                (:network-genesis-cid base)
                (:commitment base)
                (:amount base)
                (:issued-epoch base)]
         sig (str/lower-case (basalt/bytes->hex (crypto/sign-canonical treasury-privkey tuple)))]
     (assoc base :issuer-sig sig))))

(defn redeem-blinded-voucher
  "Redeems an unblinded voucher on-chain to fund sovereign `<net>/id/<pubkey-cid>` from
   `:earmarked-voucher-balance` (crediting `[:ledger claimant-spki :balance]`) without ever
   linking `:claimant` to `:credential-id-hash`, `:aaguid`, or `:hardware-nullifier` (`F10`)."
  [state voucher blinding-secret claimant-pubkey current-epoch]
  (let [cl-spki (principal/normalize-spki-pubkey claimant-pubkey)
        issuer (principal/normalize-spki-pubkey (:issuer-pubkey voucher))
        expected-issuer (principal/normalize-spki-pubkey (:treasury-pubkey state))
        commitment (:commitment voucher)
        amt (long (or (:amount voucher) 0))
        earmarked (long (or (:earmarked-voucher-balance state) 0))
        expected-comm (when cl-spki (blind-voucher-commitment blinding-secret cl-spki))
        tuple ["bitecho-faucet-voucher-v1"
               (str (:network-uri voucher))
               (str/lower-case (str (:network-genesis-cid voucher)))
               (str/lower-case (str commitment))
               amt
               (long (or (:issued-epoch voucher) 0))]]
    (cond
      (or (not (map? voucher)) (not= :faucet/blinded-voucher (:bitecho/type voucher)))
      {:ok? false :error :invalid-voucher :state (update-in state [:diagnostics :invalid-voucher] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :invalid-voucher}]}

      (contains? (:redeemed-vouchers state) commitment)
      {:ok? false :error :voucher-already-redeemed :state (update-in state [:diagnostics :voucher-already-redeemed] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :voucher-already-redeemed}]}

      (or (nil? cl-spki) (not= expected-comm (str/lower-case (str commitment))))
      {:ok? false :error :voucher-commitment-mismatch :state (update-in state [:diagnostics :voucher-commitment-mismatch] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :voucher-commitment-mismatch}]}

      (or (nil? issuer)
          (and expected-issuer (not= issuer expected-issuer))
          (let [allow-v0? (not (boolean (or (:require-pqc-identity? state)
                                            (get-in state [:config :require-pqc-identity?]))))
                proof (:issuer-principal-proof voucher)]
            (not (cond
                   (map? proof)
                   (let [ver (principal/verify-principal-proof
                              issuer
                              (crypto/canonical-signing-bytes tuple)
                              proof
                              (pqc/default-mldsa65-provider)
                              {:context :tx :allow-v0? allow-v0?})]
                     (and (true? (:ok? ver))
                          (or allow-v0?
                              (principal/pqc-signer-alg? (:signer-alg ver)))))

                   (and allow-v0?
                        (string? (:issuer-sig voucher))
                        (not (str/starts-with? issuer "echp1")))
                   (crypto/verify-canonical issuer tuple (:issuer-sig voucher))

                   :else false))))
      {:ok? false :error :invalid-voucher-signature :state (update-in state [:diagnostics :invalid-voucher-signature] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :invalid-voucher-signature}]}

      (and (pos? earmarked) (> amt earmarked))
      {:ok? false :error :insufficient-earmarked-voucher-balance
       :state (update-in state [:diagnostics :insufficient-earmarked-voucher-balance] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :insufficient-earmarked-voucher-balance}]}

      :else
      (let [receipt {:redeemed-at-epoch (long current-epoch)
                     :claimant cl-spki
                     :commitment commitment
                     :amount amt
                     :network-uri (:network-uri voucher)}
            st' (-> state
                    (update :redeemed-vouchers (fnil conj #{}) commitment)
                    (cond-> (>= earmarked amt)
                      (update :earmarked-voucher-balance - amt))
                    (update-in [:ledger cl-spki :balance] (fnil + 0) amt))]
        {:ok? true
         :voucher-receipt receipt
         :state st'
         :effects []}))))

;; =============================================================================
;; 4. BIP-038 §3.5 (Lock 3): Holder-Bound Spend-DAC Faucet Endpoint (Sans-IO)
;; =============================================================================

(defn hash-faucet-invite
  "Computes the canonical domain-separated SHA-256 hex digest of an off-chain faucet
   invite code. Plaintext invite codes are NEVER stored in faucet state."
  [invite-code]
  (when (and (string? invite-code) (not (str/blank? invite-code)))
    (str/lower-case
     (basalt/bytes->hex
      (crypto/sha256
       (fressian/encode-canonical ["bitecho-faucet-invite-v1" (str/trim invite-code)]))))))

(defn register-faucet-invite
  "Registers an off-chain single-use faucet invite strictly by its SHA-256 hash.
   Plaintext `:invite-code` is hashed and discarded immediately (never persisted)."
  [state {:keys [invite-code invite-hash expires-epoch max-cap-ech max-per-epoch-bps]}]
  (let [h (or (when (and (string? invite-hash) (= 64 (count (str/trim invite-hash))))
                (str/lower-case (str/trim invite-hash)))
              (hash-faucet-invite invite-code))]
    (cond
      (nil? h)
      {:ok? false
       :error :invalid-invite-code
       :state (update-in state [:diagnostics :invalid-invite-code] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :invalid-invite-code :detail "missing-or-blank-invite"}]}

      (contains? (:invites state) h)
      {:ok? false
       :error :invite-already-registered
       :state (update-in state [:diagnostics :invite-already-registered] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :invite-already-registered :detail "duplicate-invite-hash-forbidden"}]}

      (and (some? expires-epoch) (not (integer? expires-epoch)))
      {:ok? false
       :error :invalid-invite-expiry
       :state (update-in state [:diagnostics :invalid-invite-expiry] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :invalid-invite-expiry :detail "non-integer-expires-epoch"}]}

      :else
      (let [rec (cond-> {:invite-hash h
                         :revoked? false
                         :claimed? false}
                  (some? expires-epoch) (assoc :expires-epoch (long expires-epoch))
                  (some? max-cap-ech) (assoc :max-cap-ech (long max-cap-ech))
                  (some? max-per-epoch-bps) (assoc :max-per-epoch-bps (long max-per-epoch-bps)))]
        {:ok? true
         :invite-hash h
         :state (assoc-in state [:invites h] rec)
         :effects []}))))

(defn build-faucet-invite-config-entry
  "Pure Sans-IO helper for operators minting single-use faucet invites (GAP-FAUCET-CONFIG-RUNBOOK).
   Hashes `:invite-code` via `register-faucet-invite` and returns `{:ok? true :invite-hash h :entry rec :edn-pair [h rec] :effects []}`.
   Plaintext `:invite-code` is NEVER included in `:entry` or `:edn-pair`."
  [opts]
  (let [res (register-faucet-invite {:invites {} :diagnostics {}} opts)]
    (if-not (:ok? res)
      {:ok? false
       :error (:error res)
       :effects (:effects res)}
      (let [h (:invite-hash res)
            rec (get-in (:state res) [:invites h])]
        {:ok? true
         :invite-hash h
         :entry rec
         :edn-pair [h rec]
         :effects []}))))

(defn default-standalone-faucet-config
  "Returns the canonical safe-by-default `:faucet` configuration map for standalone
   Spend-DAC faucet deployments (post-02ee159), optionally merged with `overrides`."
  ([] (default-standalone-faucet-config {}))
  ([overrides]
   (merge
    {:enabled? true
     :spend-dac-endpoint-enabled? true
     :validator-urls ["https://node1.bitecho.org"
                      "https://node2.bitecho.org"
                      "https://node3.bitecho.org"]
     :epoch-sync-interval-ms 15000
     :spend-dac-max-cap-ech 1000000
     :spend-dac-max-per-epoch-bps 500
     :spend-dac-max-ttl-epochs 720
     :epoch-spend-dac-cap-ech 100000000
     :invites {}}
    (or overrides {}))))

(defn revoke-faucet-invite
  "Off-chain pre-claim invite revocation (BIP-038 §1 / §3.5). Accepts either the
   plaintext invite code (hashed immediately) or its 64-hex `:invite-hash`."
  [state invite-code-or-hash]
  (let [trimmed (when (string? invite-code-or-hash) (str/trim invite-code-or-hash))
        candidate-hash (when trimmed
                         (if (and (= 64 (count trimmed))
                                  (contains? (:invites state) (str/lower-case trimmed)))
                           (str/lower-case trimmed)
                           (hash-faucet-invite trimmed)))]
    (if (and candidate-hash (contains? (:invites state) candidate-hash))
      {:ok? true
       :invite-hash candidate-hash
       :state (assoc-in state [:invites candidate-hash :revoked?] true)
       :effects []}
      {:ok? false
       :error :unknown-invite
       :state (update-in state [:diagnostics :unknown-invite] (fnil inc 0))
       :effects [{:fx/type :fx/diagnose :reason :unknown-invite :detail "invite-not-found"}]})))

(def default-faucet-url
  "Canonical public Bitecho faucet base URL for Spend-DAC onboarding claims."
  "https://faucet.ingress.bitecho.org")

(defn normalize-faucet-base-url
  "Purely trims and validates an HTTP(S) faucet base URL (defaults to `default-faucet-url`
   when blank/nil; returns `nil` on non-http(s) schemes so callers fail closed)."
  [raw-url]
  (let [s (if (or (nil? raw-url) (str/blank? (str raw-url)))
            default-faucet-url
            (str/trim (str raw-url)))
        cleaned (str/replace s #"/+$" "")]
    (when (or (str/starts-with? cleaned "https://")
              (str/starts-with? cleaned "http://"))
      cleaned)))

(defn extract-challenge-nonce
  "Purely extracts the single-use challenge nonce string from a parsed `/faucet/v1/challenge`
   JSON/EDN response map, returning `nil` if missing or blank."
  [parsed]
  (when (map? parsed)
    (let [raw (or (get-in parsed ["challenge" "nonce"])
                  (get-in parsed [:challenge :nonce])
                  (get parsed "nonce")
                  (:nonce parsed))]
      (when (and (string? raw) (not (str/blank? raw)))
        (str/trim raw)))))

(defn holder-spend-dac-pop-tuple
  "Canonical Fressian signing tuple proving caller control of `holder-pubkey` for a
   single-use faucet challenge `nonce` (BIP-038 §3.5)."
  [network-uri nonce holder-pubkey]
  ["bitecho-faucet-spend-dac-pop-v1"
   (str network-uri)
   (str nonce)
   (or (principal/normalize-spki-pubkey holder-pubkey) (str holder-pubkey))])

(defn sign-holder-spend-dac-pop
  "Signs the canonical holder proof-of-possession tuple with `holder-privkey`."
  [holder-privkey network-uri nonce holder-pubkey]
  (str/lower-case
   (basalt/bytes->hex
    (crypto/sign-canonical
     holder-privkey
     (holder-spend-dac-pop-tuple network-uri nonce holder-pubkey)))))

(defn build-spend-dac-claim-request
  "Pure Sans-IO builder for `POST /faucet/v1/spend-dac` JSON payloads (BIP-038 §3.5).
   Signs the canonical v2 Fressian holder PoP tuple and fails closed with a counted
   `:diagnose` effect on any missing/invalid input."
  [{:keys [holder-privkey holder-pubkey network-uri nonce invite-code]}]
  (let [fail! (fn [err detail]
                {:ok? false
                 :error err
                 :reason detail
                 :effects [{:fx/type :fx/diagnose
                            :type :diagnose
                            :reason err
                            :detail detail}]})
        net-uri (if (and (string? network-uri) (not (str/blank? network-uri)))
                  (str/trim network-uri)
                  "devnet.bitecho.org")
        norm-pk (principal/normalize-spki-pubkey holder-pubkey)
        clean-nonce (when (and (string? nonce) (not (str/blank? nonce)))
                      (str/trim nonce))
        clean-invite (when (and (string? invite-code) (not (str/blank? invite-code)))
                       (str/trim invite-code))]
    (cond
      (nil? holder-privkey)
      (fail! :missing-holder-privkey "missing-holder-privkey")

      (not (valid-claimant-pubkey? norm-pk))
      (fail! :invalid-holder-pubkey "invalid-holder-pubkey")

      (nil? clean-nonce)
      (fail! :missing-faucet-nonce "missing-or-blank-challenge-nonce")

      (nil? clean-invite)
      (fail! :missing-invite-code "missing-or-blank-invite-code")

      :else
      (let [pop-sig (sign-holder-spend-dac-pop holder-privkey net-uri clean-nonce norm-pk)]
        {:ok? true
         :network-uri net-uri
         :holder-pubkey norm-pk
         :holder-pop-sig pop-sig
         :body {"nonce" clean-nonce
                "network_uri" net-uri
                "holder_pubkey" norm-pk
                "holder_pop_sig" pop-sig
                "invite_code" clean-invite}}))))

(defn reduce-faucet-spend-dac-issue
  "Pure Sans-IO fail-closed reducer for `POST /faucet/v1/spend-dac` (BIP-038 §3.5, Lock 3).
   - Disabled by default unless `:spend-dac-endpoint-enabled?` is true.
   - Signing key (`:treasury-privkey`) stays strictly inside faucet state (never leaked).
   - Issues ONLY holder-bound Spend-DACs (`:vault-spend-dac-issue` consensus payload +
     signed off-chain `bitecho-spend-dac-v1` voucher) — zero consensus bearer-claim changes.
   - Requires valid single-use challenge, Ed25519 holder PoP, and either a valid off-chain
     invite code or valid hardware WebAuthn attestation."
  ([state req]
   (reduce-faucet-spend-dac-issue state req (now-timestamp-ms)))
  ([state req now-ms]
   (let [fail! (fn [st err reason]
                 {:ok? false
                  :error err
                  :reason reason
                  :state (update-in st [:diagnostics err] (fnil inc 0))
                  :effects [{:fx/type :fx/diagnose :type :diagnose :reason err :detail reason}]})
         nonce (:nonce req)
         challenge (get-in state [:challenges nonce])
         net-uri (or (:network-uri req) (:network-uri state) "devnet.bitecho.org")
         gen-cid (or (:network-genesis-cid state) "")
         vault-id (:faucet-vault-id state)
         treasury-pk (principal/normalize-spki-pubkey (:treasury-pubkey state))
         treasury-sk (:treasury-privkey state)
         holder-pk (principal/normalize-spki-pubkey (:holder-pubkey req))
         pop-sig (:holder-pop-sig req)
         raw-ep (:epoch req)
         cur-ep (long (or raw-ep 0))
         invite-code (:invite-code req)
         attestation (:attestation req)
         supplied-cred-hash (when (and (string? (:credential-id-hash req))
                                       (not (str/blank? (:credential-id-hash req))))
                              (str/lower-case (str/trim (:credential-id-hash req))))]
     (cond
       (not (true? (:spend-dac-endpoint-enabled? state)))
       (fail! state :faucet-spend-dac-disabled "faucet-spend-dac-endpoint-disabled-by-default")

       (or (not (string? vault-id)) (str/blank? vault-id) (nil? treasury-pk) (nil? treasury-sk))
       (fail! state :faucet-not-configured "missing-faucet-vault-or-signing-key")

       (or (nil? challenge)
           (and (:network-uri challenge)
                (not= net-uri (:network-uri challenge))))
       (fail! state :faucet-claim-rejected "invalid-challenge")

       (> (long now-ms) (long (:expires-at challenge)))
       (fail! (update state :challenges dissoc nonce) :faucet-challenge-expired "challenge-expired")

       (not (valid-claimant-pubkey? holder-pk))
       (fail! (update state :challenges dissoc nonce) :invalid-holder-pubkey "invalid-holder-pubkey")

       (or (not (string? pop-sig))
           (str/blank? pop-sig)
           (not (crypto/verify-canonical
                 holder-pk
                 (holder-spend-dac-pop-tuple net-uri nonce holder-pk)
                 pop-sig)))
       (fail! (update state :challenges dissoc nonce) :invalid-holder-pop "invalid-holder-pop-signature")

       :else
       (let [st-consumed (update state :challenges dissoc nonce)
             auth-res
             (cond
               (and (string? invite-code) (not (str/blank? invite-code)))
               (let [ih (hash-faucet-invite invite-code)
                     inv (get-in st-consumed [:invites ih])]
                 (cond
                   (nil? inv)
                   {:ok? false :error :invalid-invite-code :reason "unknown-invite-code"}

                   (:revoked? inv)
                   {:ok? false :error :invite-revoked :reason "invite-revoked"}

                   (:claimed? inv)
                   {:ok? false :error :invite-already-claimed :reason "invite-already-claimed"}

                   (and (some? (:expires-epoch inv)) (> cur-ep (long (:expires-epoch inv))))
                   {:ok? false :error :invite-expired :reason "invite-expired"}

                   :else
                   {:ok? true
                    :auth-mode :invite
                    :invite-hash ih
                    :invite inv}))

               (map? attestation)
               (let [att (verify-hardware-attestation
                          (:attestation-roots st-consumed)
                          (:trusted-root-fingerprints st-consumed)
                          {:attestation attestation
                           :network-uri net-uri
                           :nonce nonce
                           :claimant-pubkey holder-pk
                           :cred-hash supplied-cred-hash})]
                 (cond
                   (not (:ok? att))
                   {:ok? false :error (:error att) :reason (:reason att)}

                   (or (contains? (:claimed-credentials st-consumed) (:credential-id-hash att))
                       (contains? (:receipts st-consumed) (:credential-id-hash att)))
                   {:ok? false :error :faucet-credential-already-claimed :reason "credential-already-claimed"}

                   (contains? (:claimed-hw-nullifiers st-consumed) (:hardware-nullifier att))
                   {:ok? false :error :faucet-hardware-already-claimed :reason "hardware-nullifier-already-claimed"}

                   :else
                   {:ok? true
                    :auth-mode :hardware-attestation
                    :credential-id-hash (:credential-id-hash att)
                    :hardware-nullifier (:hardware-nullifier att)}))

               :else
               {:ok? false :error :missing-faucet-authorization :reason "invite-or-hardware-attestation-required"})]
         (if-not (:ok? auth-res)
           (fail! st-consumed (:error auth-res) (:reason auth-res))
           (let [policy-max-cap (long (or (:spend-dac-max-cap-ech st-consumed) bip058-faucet-default-claim-ech))
                 eff-max-cap (if-let [ic (get-in auth-res [:invite :max-cap-ech])]
                               (min policy-max-cap (long ic))
                               policy-max-cap)
                 policy-max-bps (long (or (:spend-dac-max-per-epoch-bps st-consumed) 500))
                 eff-max-bps (if-let [ib (get-in auth-res [:invite :max-per-epoch-bps])]
                               (min policy-max-bps (long ib))
                               policy-max-bps)
                 max-ttl (long (or (:spend-dac-max-ttl-epochs st-consumed) 720))
                 req-cap (:cap req)
                 req-bps (:max-per-epoch-bps req)
                 req-ttl (:ttl-epochs req)
                 cap-valid-type? (or (nil? req-cap) (integer? req-cap))
                 bps-valid-type? (or (nil? req-bps) (integer? req-bps))
                 ttl-valid-type? (or (nil? req-ttl) (integer? req-ttl))
                 cap (when cap-valid-type? (if (some? req-cap) (long req-cap) eff-max-cap))
                 bps (when bps-valid-type? (if (some? req-bps) (long req-bps) eff-max-bps))
                 ttl (when ttl-valid-type? (if (some? req-ttl) (long req-ttl) max-ttl))
                 epoch-cap (long (or (:epoch-spend-dac-cap-ech st-consumed) 100000000))
                 epoch-used (long (get-in st-consumed [:epoch-spend-dac-issued cur-ep] 0))
                 bucket-res (resolve-faucet-day-bucket raw-ep now-ms (:epochs-per-day st-consumed))
                 day-bucket (:bucket bucket-res)
                 bucket-fallback? (:wallclock-fallback? bucket-res)
                 bucket-effects (:effects bucket-res)
                 daily-cap (long (or (:daily-spend-dac-cap-ech st-consumed) bip058-faucet-default-daily-cap-ech))
                 daily-used (long (get-in st-consumed [:daily-spend-dac-issued day-bucket] 0))
                 max-hist (max 1 (long (or (:max-daily-bucket-history st-consumed) default-max-daily-bucket-history)))]
             (cond
               (or (not cap-valid-type?) (<= cap 0))
               (fail! st-consumed :invalid-spend-dac-cap "cap-out-of-policy-bounds")

               (and (:enforce-bip058-bounds? st-consumed)
                    (or (< cap bip058-faucet-min-claim-ech)
                        (> cap bip058-faucet-max-claim-ech)))
               (fail! st-consumed :faucet-bip058-claim-out-of-bounds "spend-dac-cap-out-of-bip058-bounds")

               (> cap eff-max-cap)
               (fail! st-consumed :invalid-spend-dac-cap "cap-out-of-policy-bounds")

               (or (not bps-valid-type?) (<= bps 0) (> bps eff-max-bps) (> bps 10000))
               (fail! st-consumed :invalid-max-per-epoch-bps "max-per-epoch-bps-out-of-policy-bounds")

               (or (not ttl-valid-type?) (<= ttl 0) (> ttl max-ttl))
               (fail! st-consumed :invalid-ttl-epochs "ttl-epochs-out-of-policy-bounds")

               (> (+ epoch-used cap) epoch-cap)
               (fail! st-consumed :faucet-epoch-cap-exceeded "epoch-spend-dac-cap-exceeded")

               (> (+ daily-used cap) daily-cap)
               (fail! st-consumed :faucet-daily-cap-exceeded "daily-spend-dac-cap-exceeded")

               :else
               (let [next-seq (inc (long (or (:spend-dac-seq st-consumed) 0)))
                     exp-ep (+ cur-ep ttl)
                     dac-id (str "vdac-faucet-"
                                 (subs (str/lower-case
                                        (basalt/bytes->hex
                                         (crypto/sha256
                                          (fressian/encode-canonical
                                           ["bitecho-faucet-vdac-id-v1" net-uri vault-id holder-pk next-seq]))))
                                       0 16))
                     tuple (account/dac-issue-signing-tuple
                            {:network-uri net-uri
                             :network-genesis-cid gen-cid
                             :dac-id dac-id
                             :vault-id vault-id
                             :holder-pubkey holder-pk
                             :max-per-epoch-bps bps
                             :issued-epoch cur-ep
                             :expires-epoch exp-ep})
                     sig-hex (str/lower-case (basalt/bytes->hex (crypto/sign-canonical treasury-sk tuple)))
                     vault-payload {:type :vault-spend-dac-issue
                                    :dac-id dac-id
                                    :vault-id vault-id
                                    :holder-pubkey holder-pk
                                    :max-per-epoch-bps bps
                                    :issued-epoch cur-ep
                                    :expires-epoch exp-ep
                                    :signer-pubkey treasury-pk
                                    :signature sig-hex
                                    :receipt-id (str "vdac-issue:" vault-id ":" dac-id)}
                     eff-allowed-ops (or (:allowed-ops st-consumed) spend-dac/default-faucet-allowed-ops)
                     signed-dac (spend-dac/issue-spend-dac
                                 treasury-pk
                                 treasury-sk
                                 {:dac-id dac-id
                                  :holder holder-pk
                                  :cap cap
                                  :issued-epoch cur-ep
                                  :expiry-epoch exp-ep
                                  :allowed-ops eff-allowed-ops})
                     hw-nullifier (:hardware-nullifier auth-res)
                     cred-hash (:credential-id-hash auth-res)
                     nullifier-path (when hw-nullifier (str "faucet/" net-uri "/nullifiers/" hw-nullifier))
                     nullifier-record (when hw-nullifier
                                        {:bitecho/type :faucet/hardware-nullifier
                                         :hardware-nullifier hw-nullifier
                                         :claimed-at (long now-ms)
                                         :epoch cur-ep
                                         :network-uri net-uri
                                         :nullifier-path nullifier-path})
                     nullifier-blob (when nullifier-record
                                      (data/make-blob (fressian/utf8->bytes (pr-str nullifier-record)) "application/edn"))
                     nullifier-cid (when nullifier-blob (:blob/cid nullifier-blob))
                     nullifier-ptr-res (when nullifier-cid
                                         (rc/sign-record-pointer
                                          treasury-sk
                                          {:pointer/authority treasury-pk
                                           :pointer/subnet net-uri
                                           :pointer/path nullifier-path
                                           :pointer/seq 1
                                           :pointer/leader-term 1
                                           :pointer/target nullifier-cid
                                           :pointer/proof {:proof/type :self}}))]
                 (if (and nullifier-ptr-res (not (:ok? nullifier-ptr-res)))
                   (fail! state (:error nullifier-ptr-res) (name (:error nullifier-ptr-res)))
                   (let [nullifier-ptr (:pointer nullifier-ptr-res)
                         issued-meta {:dac-id dac-id
                                      :vault-id vault-id
                                      :issuer treasury-pk
                                      :holder holder-pk
                                      :cap cap
                                      :max-per-epoch-bps bps
                                      :issued-epoch cur-ep
                                      :expires-epoch exp-ep
                                      :auth-mode (:auth-mode auth-res)
                                      :issued-at (long now-ms)}
                         st' (cond-> (-> st-consumed
                                         (assoc :spend-dac-seq next-seq)
                                         (update-in [:epoch-spend-dac-issued cur-ep] (fnil + 0) cap)
                                         (update :daily-spend-dac-issued record-bounded-bucket day-bucket cap max-hist)
                                         (update :total-issued-ech (fnil + 0) cap)
                                         (assoc-in [:issued-spend-dacs dac-id] issued-meta))
                               (= :invite (:auth-mode auth-res))
                               (assoc-in [:invites (:invite-hash auth-res) :claimed?] true)

                               cred-hash
                               (update :claimed-credentials (fnil conj #{}) cred-hash)

                               hw-nullifier
                               (update :claimed-hw-nullifiers (fnil conj #{}) hw-nullifier)

                               nullifier-blob
                               (assoc-in [:blobs nullifier-cid] nullifier-blob)

                               nullifier-ptr
                               (assoc-in [:pointers [net-uri nullifier-path]] nullifier-ptr)

                               bucket-fallback?
                               (update :diagnostics update :faucet-day-bucket-wallclock-fallback (fnil inc 0)))]
                     (cond-> {:ok? true
                              :dac-id dac-id
                              :vault-id vault-id
                              :issuer treasury-pk
                              :holder holder-pk
                              :cap cap
                              :max-per-epoch-bps bps
                              :issued-epoch cur-ep
                              :expires-epoch exp-ep
                              :auth-mode (:auth-mode auth-res)
                              :vault-spend-dac-issue-payload vault-payload
                              :signed-spend-dac signed-dac
                              :effects (into [{:fx/type :fx/exec :op :submit-vault-spend-dac-issue
                                               :payload vault-payload}]
                                             bucket-effects)
                              :state st'}
                       hw-nullifier (assoc :hardware-nullifier hw-nullifier
                                           :nullifier-path nullifier-path
                                           :nullifier-cid nullifier-cid
                                           :nullifier-record nullifier-record
                                           :nullifier-blob nullifier-blob)
                       nullifier-ptr (assoc :nullifier-pointer nullifier-ptr)))))))))))))

;; =============================================================================
;; 7. Standalone Faucet Upstream Epoch Sync & Validator Spend-DAC Forwarding
;; =============================================================================

(defn select-upstream-finalized-epoch
  "Pure Sans-IO monotonic quorum-median selector for standalone faucet upstream `/statusz`
   snapshots (BIP-038 Gap 1). Never regresses below `current-epoch`; emits counted `:diagnose`
   `:faucet-upstream-epoch-sync-failed` when no valid positive `finalized_epoch` readings exist."
  [current-epoch snapshots]
  (let [cur (long (or current-epoch 0))
        valid-eps (->> snapshots
                       (keep (fn [s]
                               (when (map? s)
                                 (let [ok-val (if (contains? s :ok)
                                                (:ok s)
                                                (get s "ok" true))
                                       raw-ep (or (:finalized_epoch s)
                                                  (:finalized-epoch s)
                                                  (get s "finalized_epoch")
                                                  (get s "finalized-epoch"))]
                                   (when (and (not (false? ok-val))
                                              (integer? raw-ep)
                                              (pos? (long raw-ep)))
                                     (long raw-ep))))))
                       sort
                       vec)]
    (if (empty? valid-eps)
      {:ok? false
       :finalized-epoch cur
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :faucet-upstream-epoch-sync-failed
                  :current-epoch cur}}
      (let [median-ep (nth valid-eps (quot (count valid-eps) 2))
            next-ep (max cur (long median-ep))]
        {:ok? true
         :finalized-epoch next-ep
         :sample-count (count valid-eps)
         :diagnose nil}))))

(defn build-validator-spend-dac-forward
  "Pure Sans-IO builder that extracts `:submit-vault-spend-dac-issue` effects from a
   `reduce-faucet-spend-dac-issue` result, signs a canonical Fressian agent envelope
   matching `bitecho.core.protocol.relay/verify-envelope-signature` (`relay.cljc:398-405`),
   and constructs `/relay/v1/send` forward requests for configured upstream validator
   endpoints (BIP-038 Gap 2, H1). Emits counted `:diagnose` on missing payload, signer,
   or unconfigured endpoints."
  ([sd-res validator-urls]
   (build-validator-spend-dac-forward sd-res validator-urls nil))
  ([sd-res validator-urls signer]
   (let [payload (or (some #(when (= :submit-vault-spend-dac-issue (:op %)) (:payload %))
                           (:effects sd-res))
                     (:vault-spend-dac-issue-payload sd-res))
         urls (->> validator-urls
                   (keep (fn [u]
                           (when (and (string? u) (not (str/blank? u)))
                             (str/replace (str/trim u) #"/+$" ""))))
                   distinct
                   vec)
         signer-pk (when (and (map? signer) (string? (:pubkey signer)) (not (str/blank? (:pubkey signer))))
                     (str/lower-case (str/trim (:pubkey signer))))
         signer-sk (when (map? signer) (:privkey signer))]
     (cond
       (nil? payload)
       {:ok? false
        :requests []
        :diagnose {:fx/type :fx/diagnose
                   :type :diagnose
                   :reason :faucet-validator-forward-missing-payload}}

       (empty? urls)
       {:ok? false
        :requests []
        :diagnose {:fx/type :fx/diagnose
                   :type :diagnose
                   :reason :faucet-validator-forward-unconfigured
                   :dac-id (:dac-id sd-res)}}

       (or (nil? signer-pk) (nil? signer-sk))
       {:ok? false
        :requests []
        :diagnose {:fx/type :fx/diagnose
                   :type :diagnose
                   :reason :faucet-validator-forward-missing-signer
                   :dac-id (:dac-id sd-res)}}

       :else
       (let [pqc-signer (or (:mldsa65-signer signer)
                            (when (fressian/bytes? signer-sk)
                              (let [dkp (pqc/mldsa65-keygen-deterministic
                                         (crypto/sha256 (fressian/concat-bytes
                                                         (fressian/utf8->bytes "bitecho-bip047-mldsa65-seed-v2:")
                                                         signer-sk)))]
                                (when (:ok? dkp)
                                  {:signer-alg :mldsa65
                                   :signer-pk (:public-key dkp)
                                   :signer-sk (:private-key dkp)
                                   :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dkp)))}))))
             wres (env2/maybe-wrap-outbound-envelope-v2 payload pqc-signer {:envelope-v2-emit? true})]
         (if-not (and (:ok? wres) (map? (:envelope wres)))
           {:ok? false
            :requests []
            :diagnose {:fx/type :fx/diagnose
                       :type :diagnose
                       :reason :faucet-validator-forward-sign-failed
                       :detail (:reason wres)
                       :dac-id (:dac-id sd-res)}}
           (let [envelope (:envelope wres)
                 wire-bytes (env2/canonical-envelope-v2-bytes envelope)
                 envelope-hex (basalt/bytes->hex wire-bytes)]
             {:ok? true
              :requests (mapv (fn [base]
                                {:url (str base "/relay/v1/send")
                                 :base-url base
                                 :payload payload
                                 :envelope envelope
                                 :wire-bytes wire-bytes
                                 :envelope-hex envelope-hex})
                              urls)
              :diagnose nil})))))))
