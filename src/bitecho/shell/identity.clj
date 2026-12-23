(ns bitecho.shell.identity
  "Node identity management, DTLS certificates, and persistent credentials.
   Maintains deterministic ICE credentials, DTLS certificates for WebRTC DataChannel,
   and Ed25519 node signing keypairs."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [datachannel.dtls :as dtls])
  (:import [java.io ByteArrayInputStream File FileOutputStream]
           [java.nio.channels FileChannel]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files StandardCopyOption StandardOpenOption]
           [java.nio.file.attribute PosixFilePermission PosixFilePermissions]
           [java.security KeyFactory MessageDigest PrivateKey SecureRandom]
           [java.security.cert CertificateFactory X509Certificate]
           [java.security.spec PKCS8EncodedKeySpec]
           [java.util Base64]))

;; ---------------------------------------------------------------------------
;; Fingerprints & Hashes
;; ---------------------------------------------------------------------------

(def ^:private mime-encoder
  (Base64/getMimeEncoder 64 (.getBytes "\n" StandardCharsets/US_ASCII)))

(def ^:private fingerprint-pattern
  #"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$")

(defn- sha256-hex
  "Returns the lowercase hex-encoded SHA-256 digest of input byte array."
  [^bytes bs]
  (let [md (MessageDigest/getInstance "SHA-256")
        digest (.digest md bs)]
    (apply str (map #(format "%02x" (bit-and % 0xFF)) digest))))

(defn normalize-fingerprint
  "Normalizes a SHA-256 DTLS fingerprint string to 32 uppercase colon-separated hex pairs.
   Strips optional case-insensitive 'SHA-256:' prefix and surrounding whitespace.
   Throws ex-info if input is nil, blank, or does not match the 32-byte hex pattern."
  [fp]
  (when (or (nil? fp) (str/blank? (str fp)))
    (throw (ex-info "Invalid fingerprint: cannot be nil or blank" {:fingerprint fp})))
  (let [trimmed (str/trim (str fp))
        stripped (if (str/starts-with? (str/lower-case trimmed) "sha-256:")
                   (str/trim (subs trimmed 8))
                   trimmed)
        upper (str/upper-case stripped)]
    (if (re-matches fingerprint-pattern upper)
      upper
      (throw (ex-info "Invalid fingerprint format" {:fingerprint fp :normalized upper})))))

(defn verify-peer-fingerprint?
  "Verifies actual DTLS peer fingerprint against expected fingerprint.
   Strictly fail-closed: returns false if either is nil, blank, or invalid."
  [expected actual]
  (if (or (nil? expected) (nil? actual)
          (str/blank? (str expected)) (str/blank? (str actual)))
    false
    (try
      (= (normalize-fingerprint expected) (normalize-fingerprint actual))
      (catch Exception _
        false))))

(defn generate-random-ice-creds
  "Generates cryptographically random ICE credentials via SecureRandom.
   Returns {:ufrag <8-hex-chars> :pwd <24-hex-chars>}.
   Accepts optional node-id and fingerprint for interface parity."
  ([]
   (generate-random-ice-creds nil nil))
  ([_node-id]
   (generate-random-ice-creds nil nil))
  ([_node-id _fingerprint]
   (let [sr (SecureRandom.)
         ufrag-bytes (byte-array 4)
         pwd-bytes (byte-array 12)
         _ (.nextBytes sr ufrag-bytes)
         _ (.nextBytes sr pwd-bytes)]
     {:ufrag (basalt/bytes->hex ufrag-bytes)
      :pwd (basalt/bytes->hex pwd-bytes)})))

(defn deterministic-ice-creds
  "Derives deterministic ICE ufrag (8 chars) and pwd (24 chars) credentials
   from node-id and optional peer/cert fingerprint.
   NOTE: For deterministic unit/simulator test fixtures only.
   Production identities use generate-random-ice-creds."
  ([node-id]
   (deterministic-ice-creds node-id nil))
  ([node-id fingerprint]
   (let [name-str (name (or node-id :node))
         seed-str (if (and (string? fingerprint) (not (str/blank? fingerprint)))
                    (str name-str "-" (normalize-fingerprint fingerprint))
                    name-str)
         ufrag (subs (sha256-hex (.getBytes (str "ufrag-" seed-str) StandardCharsets/UTF_8)) 0 8)
         pwd (subs (sha256-hex (.getBytes (str "pwd-" seed-str) StandardCharsets/UTF_8)) 0 24)]
     {:ufrag ufrag :pwd pwd})))

;; ---------------------------------------------------------------------------
;; PEM Serialization
;; ---------------------------------------------------------------------------

(defn encode-cert-pem
  "Serializes an X509Certificate to standard PEM format string."
  [^X509Certificate cert]
  (str "-----BEGIN CERTIFICATE-----\n"
       (.encodeToString mime-encoder (.getEncoded cert))
       "\n-----END CERTIFICATE-----\n"))

(defn encode-private-key-pem
  "Serializes a PKCS#8 PrivateKey to standard PEM format string."
  [^PrivateKey k]
  (str "-----BEGIN PRIVATE KEY-----\n"
       (.encodeToString mime-encoder (.getEncoded k))
       "\n-----END PRIVATE KEY-----\n"))

(defn parse-cert-pem
  "Parses an X.509 certificate from a PEM string.
   Returns the first X509Certificate found, or nil if none."
  [pem-str]
  (when (and pem-str (not (str/blank? pem-str)))
    (let [cf (CertificateFactory/getInstance "X.509")
          in (ByteArrayInputStream. (.getBytes ^String pem-str StandardCharsets/US_ASCII))]
      (first (vec (.generateCertificates cf in))))))

(defn parse-private-key-pem
  "Parses a PKCS#8 PrivateKey from a PEM string (EC with fallback to RSA)."
  [pem-str]
  (when (and pem-str (not (str/blank? pem-str)))
    (let [cleaned (-> pem-str
                      (str/replace #"-----BEGIN [A-Z ]+-----" "")
                      (str/replace #"-----END [A-Z ]+-----" "")
                      (str/replace #"\s+" ""))
          decoder (Base64/getDecoder)
          key-bytes (.decode decoder ^String cleaned)
          spec (PKCS8EncodedKeySpec. key-bytes)]
      (try
        (let [kf (KeyFactory/getInstance "EC")]
          (.generatePrivate kf spec))
        (catch Exception _
          (let [kf (KeyFactory/getInstance "RSA")]
            (.generatePrivate kf spec)))))))

;; ---------------------------------------------------------------------------
;; Identity Storage & Key Generation
;; ---------------------------------------------------------------------------

(defn generate-ed25519-keypair-map
  "Generates an Ed25519 keypair and returns map with hex-encoded :pubkey-hex and :privkey-hex.
   :pubkey-hex is 88 hex chars (44-byte X.509 SPKI DER) and :privkey-hex is 96 hex chars (48-byte PKCS#8 DER)."
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-hex (basalt/bytes->hex (:private kp))}))

(defn write-keypair-file!
  "Writes an Ed25519 keypair map atomically to output-file with 0600 (rw-------) permissions."
  [output-file kp-map]
  (let [out (io/file output-file)
        parent (.getParentFile out)
        _ (when parent (.mkdirs parent))
        tmp (File/createTempFile "keypair" ".tmp" (or parent (io/file ".")))]
    (spit tmp (pr-str kp-map))
    (try
      (Files/setPosixFilePermissions (.toPath tmp) (PosixFilePermissions/fromString "rw-------"))
      (catch UnsupportedOperationException _ nil))
    (try
      (Files/move (.toPath tmp) (.toPath out)
                  (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE
                                                        StandardCopyOption/REPLACE_EXISTING]))
      (catch Exception _
        (Files/move (.toPath tmp) (.toPath out)
                    (into-array java.nio.file.CopyOption [StandardCopyOption/REPLACE_EXISTING]))))
    true))

(defn- write-atomic-identity!
  "Writes node identity map to disk atomically using temporary file and atomic rename."
  [identity-dir identity-file identity-map]
  (let [tmp-file (File/createTempFile "identity" ".tmp" identity-dir)]
    (spit tmp-file (pr-str identity-map))
    (try
      (Files/setPosixFilePermissions (.toPath tmp-file) (PosixFilePermissions/fromString "rw-------"))
      (catch UnsupportedOperationException _ nil))
    (try
      (Files/move (.toPath tmp-file) (.toPath identity-file)
                  (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE
                                                        StandardCopyOption/REPLACE_EXISTING]))
      (catch Exception _
        (Files/move (.toPath tmp-file) (.toPath identity-file)
                    (into-array java.nio.file.CopyOption [StandardCopyOption/REPLACE_EXISTING]))))))

(defn- read-persisted-identity
  "Reads and validates an existing node-identity.edn file.
   Automatically rotates legacy deterministic ICE passwords to random SecureRandom credentials."
  [node-id identity-file]
  (let [edn-data (edn/read-string (slurp identity-file))]
    (when-not (and (map? edn-data)
                   (:pubkey-hex edn-data)
                   (:privkey-hex edn-data)
                   (:cert-pem edn-data)
                   (:key-pem edn-data)
                   (:fingerprint edn-data)
                   (:ice-creds edn-data))
      (throw (ex-info "Corrupt node-identity.edn file: missing required fields"
                      {:file (.getAbsolutePath identity-file)})))
    (let [cert (parse-cert-pem (:cert-pem edn-data))
          key (parse-private-key-pem (:key-pem edn-data))
          pub-bytes (basalt/hex->bytes (:pubkey-hex edn-data))
          priv-bytes (basalt/hex->bytes (:privkey-hex edn-data))
          fp (:fingerprint edn-data)
          persisted-ice (:ice-creds edn-data)
          legacy-ice (deterministic-ice-creds node-id fp)
          ice-creds (if (or (= (:pwd persisted-ice) (:pwd legacy-ice))
                            (not= 24 (count (or (:pwd persisted-ice) ""))))
                      (let [new-ice (generate-random-ice-creds node-id fp)
                            parent (.getParentFile (io/file identity-file))]
                        (write-atomic-identity! parent identity-file
                                                (cond-> (assoc edn-data :ice-creds new-ice)
                                                  (:ice-ufrag edn-data) (assoc :ice-ufrag (:ufrag new-ice))
                                                  (:ice-pwd edn-data) (assoc :ice-pwd (:pwd new-ice))))
                        new-ice)
                      persisted-ice)]
      (when (or (nil? cert) (nil? key))
        (throw (ex-info "Corrupt node-identity.edn file: invalid certificate or key"
                        {:file (.getAbsolutePath identity-file)})))
      {:node-id node-id
       :pubkey-hex (:pubkey-hex edn-data)
       :privkey-hex (:privkey-hex edn-data)
       :keypair {:public pub-bytes :private priv-bytes}
       :fingerprint fp
       :ice-creds ice-creds
       :cert-data {:cert cert :key key :fingerprint fp}})))

(defn load-or-create-node-identity!
  "Loads or creates node identity containing Ed25519 keypair, DTLS certificate/key,
   deterministic ICE credentials, and SHA-256 fingerprint.
   :pubkey-hex is 88 hex chars (44-byte X.509 SPKI DER) and :privkey-hex is 96 hex chars (48-byte PKCS#8 DER).
   Persists to <state-dir>/identity/node-identity.edn."
  [state-dir node-id]
  (let [identity-dir (io/file state-dir "identity")
        _ (.mkdirs identity-dir)
        identity-file (io/file identity-dir "node-identity.edn")]
    (if (.exists identity-file)
      (try
        (read-persisted-identity node-id identity-file)
        (catch clojure.lang.ExceptionInfo e (throw e))
        (catch Exception e
          (throw (ex-info "Corrupt node-identity.edn file"
                          {:file (.getAbsolutePath identity-file)}
                          e))))
      (let [cert-data (dtls/generate-cert)
            cert (:cert cert-data)
            key (:key cert-data)
            fp (normalize-fingerprint (:fingerprint cert-data))
            cert-pem (encode-cert-pem cert)
            key-pem (encode-private-key-pem key)
            ice-creds (generate-random-ice-creds node-id fp)
            kp (crypto/generate-keypair)
            pub-hex (basalt/bytes->hex (:public kp))
            priv-hex (basalt/bytes->hex (:private kp))
            data-to-save {:pubkey-hex pub-hex
                          :privkey-hex priv-hex
                          :cert-pem cert-pem
                          :key-pem key-pem
                          :fingerprint fp
                          :ice-creds ice-creds}]
        (write-atomic-identity! identity-dir identity-file data-to-save)
        {:node-id node-id
         :pubkey-hex pub-hex
         :privkey-hex priv-hex
         :keypair kp
         :fingerprint fp
         :ice-creds ice-creds
         :cert-data {:cert cert :key key :fingerprint fp}}))))

;; ---------------------------------------------------------------------------
;; Row 11 Phase 1: Encrypted Keystore (`keystore.enc.edn`, 0600) & Migration
;; ---------------------------------------------------------------------------

(defn- check-passphrase-file-perms
  [^File f]
  (try
    (let [perms (Files/getPosixFilePermissions (.toPath f) (into-array java.nio.file.LinkOption []))
          insecure? (some #(contains? perms %)
                          [PosixFilePermission/GROUP_READ
                           PosixFilePermission/GROUP_WRITE
                           PosixFilePermission/GROUP_EXECUTE
                           PosixFilePermission/OTHERS_READ
                           PosixFilePermission/OTHERS_WRITE
                           PosixFilePermission/OTHERS_EXECUTE])]
      (when insecure?
        {:effect :diagnose
         :reason :keystore-passphrase-file-insecure-perms
         :path (.getAbsolutePath f)}))
    (catch UnsupportedOperationException _ nil)
    (catch Exception _ nil)))

(defn resolve-keystore-passphrase!
  "Resolves keystore passphrase from `:passphrase`, `:passphrase-file` (`--keystore-passphrase-file`),
   or `BITECHO_KEYSTORE_PASSPHRASE` env var. Never echoes passphrase in logs/diagnostics.
   Returns `{:passphrase <str-or-nil> :diagnostics [...]}`."
  [{:keys [passphrase passphrase-file keystore-passphrase-file]}]
  (let [eff-pw-file (or passphrase-file keystore-passphrase-file)]
    (cond
      (and (string? passphrase) (not (str/blank? passphrase)))
      {:passphrase passphrase :diagnostics []}

      (and (string? eff-pw-file) (not (str/blank? eff-pw-file)))
      (let [f (io/file eff-pw-file)]
        (if-not (.exists f)
          {:passphrase nil
           :diagnostics [{:effect :diagnose
                          :reason :keystore-passphrase-file-not-found
                          :path (.getAbsolutePath f)}]}
          (let [perm-diag (check-passphrase-file-perms f)
                pw (str/trim (slurp f))]
            {:passphrase (when-not (str/blank? pw) pw)
             :diagnostics (cond-> [] perm-diag (conj perm-diag))})))

      :else
      (let [env-pw (System/getenv "BITECHO_KEYSTORE_PASSPHRASE")]
        {:passphrase (when (and (string? env-pw) (not (str/blank? env-pw))) env-pw)
         :diagnostics []}))))

(defn- write-atomic-0600-edn!
  [^File parent-dir ^File target-file edn-map]
  (.mkdirs parent-dir)
  (let [tmp-file (File/createTempFile "keystore-" ".tmp" parent-dir)
        payload (.getBytes (pr-str edn-map) StandardCharsets/UTF_8)]
    (with-open [fos (FileOutputStream. tmp-file)]
      (.write fos payload)
      (.flush fos)
      (.sync (.getFD fos)))
    (try
      (Files/setPosixFilePermissions (.toPath tmp-file) (PosixFilePermissions/fromString "rw-------"))
      (catch UnsupportedOperationException _ nil))
    (try
      (Files/move (.toPath tmp-file) (.toPath target-file)
                  (into-array java.nio.file.CopyOption [StandardCopyOption/ATOMIC_MOVE
                                                        StandardCopyOption/REPLACE_EXISTING]))
      (catch Exception _
        (Files/move (.toPath tmp-file) (.toPath target-file)
                    (into-array java.nio.file.CopyOption [StandardCopyOption/REPLACE_EXISTING]))))))

(defn- make-live-pqc-atoms
  "Creates a single-authority live PQC/KEM state root with cursor lenses for
   `:live-mldsa65-atom` and `:live-kem-keys-atom` (Wave 22A: 10 -> 1 atom)."
  ([] (make-live-pqc-atoms nil nil))
  ([mldsa-val kem-val]
   (let [root (atom {:mldsa65 mldsa-val :kem-keys kem-val})]
     {:live-mldsa65-atom (server-shared/make-atom-cursor root [:mldsa65])
      :live-kem-keys-atom (server-shared/make-atom-cursor root [:kem-keys])})))

(defn load-key-provider-identity!
  "Row 11 Phase 1 uniform identity loader for JVM Light & Full Nodes.
   - If `<state-dir>/identity/keystore.enc.edn` exists: unlocks via `kp/open-keystore-edn`
     (tier `:encrypted-keystore-0600`). Wrong/missing passphrase fails closed with
     `{:ok? false :error :keystore-unlock-failed :diagnostics [...]}` (never generates a new key!).
   - Else if legacy `<state-dir>/identity/node-identity.edn` exists:
     - If passphrase supplied: migrates atomically to `keystore.enc.edn` (`0600`), verifies round-trip open,
       and emits `:keystore-migrated-to-encrypted` `:diagnose` (tier `:encrypted-keystore-0600`).
     - Else: loads legacy key through `kp/make-memory-key-provider` with tier `:legacy-file-0600`
       and emits loud `:legacy-plaintext-keystore-in-use` `:diagnose`.
   - Else (new state-dir): generates Ed25519 identity, writing `keystore.enc.edn` if passphrase supplied
     or `node-identity.edn` with loud advisory otherwise."
  ([state-dir node-id]
   (load-key-provider-identity! state-dir node-id {}))
  ([state-dir node-id opts]
   (let [identity-dir (io/file state-dir "identity")
         _ (.mkdirs identity-dir)
         enc-file (io/file identity-dir "keystore.enc.edn")
         legacy-file (io/file identity-dir "node-identity.edn")
         {:keys [passphrase diagnostics]} (resolve-keystore-passphrase! opts)
         kdf-iters (long (or (:kdf-iterations opts) kp/min-kdf-iterations))]
     (cond
       ;; Case 1: Encrypted keystore exists -> MUST unlock (fail-closed)
       (.exists enc-file)
       (if (str/blank? (str passphrase))
         {:ok? false
          :error :keystore-unlock-failed
          :diagnostics (conj (vec diagnostics)
                             {:effect :diagnose
                              :reason :keystore-unlock-failed
                              :detail :missing-passphrase})}
         (let [ks-map (try (edn/read-string (slurp enc-file)) (catch Exception _ nil))
               opened (kp/open-keystore-edn ks-map passphrase)]
           (if-not (:ok? opened)
             {:ok? false
              :error :keystore-unlock-failed
              :diagnostics (conj (vec diagnostics)
                                 {:effect :diagnose
                                  :reason :keystore-unlock-failed
                                  :detail (:error opened)})}
             (let [seed (:seed-bytes opened)
                   provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                   kp-map (crypto/pure-ed25519-keypair seed)
                   spki-hex (basalt/bytes->hex (:public kp-map))
                   pkcs8-hex (basalt/bytes->hex (:private kp-map))
                   meta-m (:metadata opened)
                   restored-cert (when (and (string? (:cert-pem meta-m)) (string? (:key-pem meta-m)))
                                   (let [c (parse-cert-pem (:cert-pem meta-m))
                                         k (parse-private-key-pem (:key-pem meta-m))]
                                     (when (and c k)
                                       {:cert c
                                        :key k
                                        :fingerprint (normalize-fingerprint (:fingerprint meta-m))})))
                   cert-data (or restored-cert (dtls/generate-cert))
                   fp (or (:fingerprint meta-m) (normalize-fingerprint (:fingerprint cert-data)))
                   ice-creds (or (:ice-creds meta-m) (generate-random-ice-creds node-id fp))
                   mldsa-res (kp/open-keystore-mldsa65 opened)
                   kem-res (kp/open-keystore-kem-keys opened)]
               (cond
                 (not (:ok? mldsa-res))
                 {:ok? false
                  :error :keystore-unlock-failed
                  :diagnostics (conj (vec diagnostics)
                                     {:effect :diagnose
                                      :reason :keystore-unlock-failed
                                      :detail (:error mldsa-res)})}

                 (not (:ok? kem-res))
                 {:ok? false
                  :error :keystore-unlock-failed
                  :diagnostics (conj (vec diagnostics)
                                     {:effect :diagnose
                                      :reason :keystore-unlock-failed
                                      :detail (:error kem-res)})}

                 :else
                 (let [arch-kboxes (kp/load-archival-keyboxes opened)]
                   (cond-> (merge {:ok? true
                                   :node-id node-id
                                   :key-provider provider
                                   :keystore-security-tier :encrypted-keystore-0600
                                   :raw-pubkey-hex (kp/public-key provider)
                                   :pubkey-hex spki-hex
                                   :privkey-hex pkcs8-hex
                                   :keypair kp-map
                                   :fingerprint fp
                                   :ice-creds ice-creds
                                   :cert-data cert-data
                                   :diagnostics (vec diagnostics)}
                                  (make-live-pqc-atoms
                                   (when (:present? mldsa-res)
                                     {:principal-id (:principal-id mldsa-res)
                                      :sig-alg (:sig-alg mldsa-res)
                                      :mldsa65-pk-hex (:pk-hex mldsa-res)
                                      :mldsa65-privkey-bytes (:private-key mldsa-res)})
                                   (when (:present? kem-res)
                                     {:kem-keys (:kem-keys kem-res)
                                      :kem-member-keys (:member-keys kem-res)})))
                     (:present? mldsa-res)
                     (assoc :principal-id (:principal-id mldsa-res)
                            :sig-alg (:sig-alg mldsa-res)
                            :mldsa65-pk-hex (:pk-hex mldsa-res)
                            :mldsa65-privkey-bytes (:private-key mldsa-res))

                     (:present? kem-res)
                     (assoc :kem-keys (:kem-keys kem-res)
                            :kem-member-keys (:member-keys kem-res))

                     (seq arch-kboxes)
                     (assoc :archival-keyboxes arch-kboxes))))))))

       ;; Case 2: Legacy node-identity.edn exists -> migrate if passphrase supplied, else loud advisory
       (.exists legacy-file)
       (let [legacy (load-or-create-node-identity! state-dir node-id)
             seed (kp/extract-ed25519-seed (get-in legacy [:keypair :private]))]
         (if-not (str/blank? (str passphrase))
           (let [cert-data (:cert-data legacy)
                 meta-m (cond-> {:fingerprint (:fingerprint legacy)
                                 :ice-creds (:ice-creds legacy)}
                          (and (:cert cert-data) (:key cert-data))
                          (assoc :cert-pem (encode-cert-pem (:cert cert-data))
                                 :key-pem (encode-private-key-pem (:key cert-data))))
                 sealed-ks (kp/seal-keystore-edn {:pubkey (:pubkey-hex legacy)
                                                  :seed-bytes seed
                                                  :passphrase passphrase
                                                  :iterations kdf-iters
                                                  :created-ms (System/currentTimeMillis)
                                                  :metadata meta-m})
                 _ (write-atomic-0600-edn! identity-dir enc-file sealed-ks)
                 verify-open (kp/open-keystore-edn (edn/read-string (slurp enc-file)) passphrase)]
             (if-not (:ok? verify-open)
               {:ok? false
                :error :keystore-unlock-failed
                :diagnostics (conj (vec diagnostics)
                                   {:effect :diagnose
                                    :reason :keystore-migration-verify-failed
                                    :detail (:error verify-open)})}
               (let [provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)]
                 (merge legacy
                        (make-live-pqc-atoms)
                        {:ok? true
                         :key-provider provider
                         :keystore-security-tier :encrypted-keystore-0600
                         :raw-pubkey-hex (kp/public-key provider)
                         :diagnostics (conj (vec diagnostics)
                                            {:effect :diagnose
                                             :reason :keystore-migrated-to-encrypted
                                             :path (.getAbsolutePath enc-file)})}))))
           (let [provider (kp/make-memory-key-provider seed :legacy-file-0600)]
             (merge legacy
                    (make-live-pqc-atoms)
                    {:ok? true
                     :key-provider provider
                     :keystore-security-tier :legacy-file-0600
                     :raw-pubkey-hex (kp/public-key provider)
                     :diagnostics (conj (vec diagnostics)
                                        {:effect :diagnose
                                         :reason :legacy-plaintext-keystore-in-use
                                         :hint "Provide --keystore-passphrase-file or BITECHO_KEYSTORE_PASSPHRASE to migrate to keystore.enc.edn (0600)."})}))))

       ;; Case 3: Fresh state-dir
       :else
       (if-not (str/blank? (str passphrase))
         (let [fresh-pqc (kp/generate-fresh-mldsa65-metadata)
               fresh-kem (when (:ok? fresh-pqc) (kp/generate-fresh-kem-keys-metadata))]
           (cond
             (not (:ok? fresh-pqc))
             {:ok? false
              :error (or (:error fresh-pqc) :mldsa65-keygen-failed)
              :diagnostics (conj (vec diagnostics)
                                 (or (:diagnose fresh-pqc)
                                     {:effect :diagnose :reason :mldsa65-keygen-failed}))}

             (not (:ok? fresh-kem))
             {:ok? false
              :error (or (:error fresh-kem) :kem-keygen-failed)
              :diagnostics (conj (vec diagnostics)
                                 (or (:diagnose fresh-kem)
                                     {:effect :diagnose :reason :kem-keygen-failed}))}

             :else
             (let [seed (crypto/random-bytes 32)
                   provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                   kp-map (crypto/pure-ed25519-keypair seed)
                   cert-data (dtls/generate-cert)
                   fp (normalize-fingerprint (:fingerprint cert-data))
                   ice-creds (generate-random-ice-creds node-id fp)
                   meta-m (merge {:cert-pem (encode-cert-pem (:cert cert-data))
                                  :key-pem (encode-private-key-pem (:key cert-data))
                                  :fingerprint fp
                                  :ice-creds ice-creds}
                                 (:metadata-patch fresh-pqc)
                                 (:metadata-patch fresh-kem))
                   sealed-ks (kp/seal-keystore-edn {:pubkey (kp/public-key provider)
                                                    :seed-bytes seed
                                                    :passphrase passphrase
                                                    :iterations kdf-iters
                                                    :created-ms (System/currentTimeMillis)
                                                    :metadata meta-m})
                   _ (write-atomic-0600-edn! identity-dir enc-file sealed-ks)
                   pqc-live {:principal-id (:principal-id fresh-pqc)
                             :sig-alg (:sig-alg fresh-pqc)
                             :mldsa65-pk-hex (:pk-hex fresh-pqc)
                             :mldsa65-privkey-bytes (:private-key fresh-pqc)}]
               (merge {:ok? true
                       :node-id node-id
                       :key-provider provider
                       :keystore-security-tier :encrypted-keystore-0600
                       :raw-pubkey-hex (kp/public-key provider)
                       :pubkey-hex (basalt/bytes->hex (:public kp-map))
                       :privkey-hex (basalt/bytes->hex (:private kp-map))
                       :keypair kp-map
                       :fingerprint fp
                       :ice-creds ice-creds
                       :cert-data cert-data
                       :principal-id (:principal-id fresh-pqc)
                       :sig-alg (:sig-alg fresh-pqc)
                       :mldsa65-pk-hex (:pk-hex fresh-pqc)
                       :mldsa65-privkey-bytes (:private-key fresh-pqc)
                       :kem-keys (:kem-keys fresh-kem)
                       :kem-member-keys (:member-keys fresh-kem)
                       :diagnostics (vec diagnostics)}
                      (make-live-pqc-atoms
                       pqc-live
                       (when (:ok? fresh-kem)
                         {:kem-keys (:kem-keys fresh-kem)
                          :kem-member-keys (:member-keys fresh-kem)}))))))
         (let [legacy (load-or-create-node-identity! state-dir node-id)
               seed (kp/extract-ed25519-seed (get-in legacy [:keypair :private]))
               provider (kp/make-memory-key-provider seed :legacy-file-0600)]
           (merge legacy
                  (make-live-pqc-atoms)
                  {:ok? true
                   :key-provider provider
                   :keystore-security-tier :legacy-file-0600
                   :raw-pubkey-hex (kp/public-key provider)
                   :diagnostics (conj (vec diagnostics)
                                      {:effect :diagnose
                                       :reason :legacy-plaintext-keystore-in-use
                                       :hint "Provide --keystore-passphrase-file or BITECHO_KEYSTORE_PASSPHRASE to use encrypted keystore.enc.edn (0600)."})})))))))

(defn- fsync-dir-best-effort!
  [^File dir]
  (when (and dir (.exists dir))
    (try
      (with-open [ch (FileChannel/open (.toPath dir)
                                       (into-array StandardOpenOption [StandardOpenOption/READ]))]
        (.force ch true))
      (catch Exception _ nil))))

(defn store-archival-keybox-to-keystore!
  "BIP-050 Wave 2 (`W2.5`): Stores an authorized archival epoch master key inside
   `<state-dir>/identity/keystore.enc.edn` (`0600` + `fsync` + parent dir `fsync`) STRICTLY
   BEFORE invoking `on-receipt-saved!` for `state.fressian` (Keybox-First write invariant)."
  [state-dir passphrase {:keys [subnet-id key-epoch epoch-master-key bundle-cid settled-epoch
                                on-keystore-saved! on-receipt-saved! now-ms]}]
  (let [identity-dir (io/file state-dir "identity")
        enc-file (io/file identity-dir "keystore.enc.edn")
        plan (tarchive/plan-keybox-first-write {:subnet-id subnet-id
                                                :key-epoch key-epoch
                                                :charges 1})]
    (cond
      (not (.exists enc-file))
      {:ok? false :error :encrypted-keystore-required}

      (str/blank? (str passphrase))
      {:ok? false :error :keystore-passphrase-required}

      :else
      (let [cur-ks (edn/read-string (slurp enc-file))
            store-res (kp/store-archival-keybox
                       cur-ks passphrase
                       {:subnet-id subnet-id
                        :key-epoch key-epoch
                        :epoch-master-key epoch-master-key
                        :bundle-cid bundle-cid
                        :now-ms now-ms})]
        (if-not (:ok? store-res)
          store-res
          (do
            (write-atomic-0600-edn! identity-dir enc-file (:keystore store-res))
            (fsync-dir-best-effort! identity-dir)
            (when (fn? on-keystore-saved!) (on-keystore-saved!))
            (let [receipt {:bundle-cid (when (string? bundle-cid)
                                         (str/lower-case (str/trim bundle-cid)))
                           :settled-epoch (long (or settled-epoch 0))
                           :key-epoch (:key-epoch store-res)
                           :subnet-id (:subnet-id store-res)}]
              (when (fn? on-receipt-saved!) (on-receipt-saved! receipt))
              {:ok? true
               :write-order (:write-order plan)
               :subnet-id (:subnet-id store-res)
               :key-epoch (:key-epoch store-res)
               :archival-keyboxes (:archival-keyboxes store-res)
               :receipt receipt})))))))
