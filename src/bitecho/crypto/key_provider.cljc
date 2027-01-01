(ns bitecho.crypto.key-provider
  "Row 11 Phase 1 — Pluggable Pure Sans-IO `IKeyProvider` / `Signer` Protocol & Encrypted Keystore
   (`bitecho.keystore/v1`) shared across Browser, Node.js Light, JVM Light, and Full Node (Rules 2, 4, 5)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [clojure.string :as str])
  #?(:clj (:import [javax.crypto SecretKeyFactory]
                   [javax.crypto.spec PBEKeySpec])))

#?(:cljs
   (def ^:private node-crypto
     (when (exists? js/require)
       (try (js/require "node:crypto") (catch :default _ nil)))))

(def security-tiers
  "Ordered security tier keywords surfaced in startup logs and `security_flags.keystore_security_tier`.
   Note (Gate G-B2b): `:legacy-file-0600` plaintext fallback has been retired fail-closed."
  #{:webauthn-prf-non-extractable
    :webcrypto-non-extractable
    :encrypted-keystore-0600
    :webauthn-locked
    :ephemeral-readonly-orphaned
    :ephemeral-memory})

(def retired-plaintext-keystore-hint
  "Canonical operator remediation guidance when plaintext keystore fallback is refused (Gate G-B2b)."
  "Plaintext node-identity.edn (:legacy-file-0600) fallback is retired. Supply --keystore-passphrase-file <path> or BITECHO_KEYSTORE_PASSPHRASE to migrate/use encrypted keystore.enc.edn (0600), or pass --ephemeral-keystore for an in-memory throwaway probe.")

(defn resolve-keystore-load-mode
  "Pure Sans-IO keystore load-mode policy (Gate G-B2b, Rules 2 & 5).
   Refuses `:legacy-file-0600` plaintext fallback fail-closed across all shells while preserving
   encrypted unlock, passphrase-authenticated legacy migration, and `--ephemeral-keystore` probes."
  [{:keys [has-encrypted? has-legacy-plaintext? passphrase ephemeral-keystore?]}]
  (let [has-pw? (not (str/blank? (str passphrase)))
        ok (fn [mode tier] {:ok? true :mode mode :tier tier :diagnostics []})
        fail (fn [err detail hint]
               {:ok? false :error err :detail detail :hint hint
                :diagnostics [{:fx/type :fx/diagnose :reason err :detail detail :hint hint}]})]
    (cond
      (true? ephemeral-keystore?) (ok :ephemeral-memory :ephemeral-memory)
      (true? has-encrypted?) (if has-pw?
                               (ok :unlock-encrypted :encrypted-keystore-0600)
                               (fail :keystore-unlock-failed :missing-passphrase
                                     "Encrypted keystore.enc.edn requires --keystore-passphrase-file <path> or BITECHO_KEYSTORE_PASSPHRASE (or pass --ephemeral-keystore for an in-memory probe)."))
      has-pw? (ok (if has-legacy-plaintext? :migrate-legacy-to-encrypted :create-encrypted)
                  :encrypted-keystore-0600)
      :else (fail :plaintext-keystore-retired
                  (if has-legacy-plaintext? :legacy-file-0600-refused :passphrase-or-ephemeral-required)
                  retired-plaintext-keystore-hint))))

(defn keystore-ex->wire-error
  "Converts a fail-closed keystore `ex-info` (`:plaintext-keystore-retired` or `:keystore-unlock-failed`)
   into a canonical JSON wire error map, or returns `nil` for unrelated exceptions."
  [e]
  (let [ed (ex-data e)
        err-kw (:error ed)]
    (when (contains? #{:plaintext-keystore-retired :keystore-unlock-failed} err-kw)
      (cond-> {"ok" false
               "error" (name err-kw)
               "message" (or (ex-message e) (name err-kw))}
        (:detail ed) (assoc "detail" (if (keyword? (:detail ed)) (name (:detail ed)) (str (:detail ed))))
        (:hint ed) (assoc "hint" (:hint ed))))))

(defn load-identity-safe
  "Invokes `(load-fn state-dir opts)` catching fail-closed keystore errors into
   `{:ok? false :error-map <wire-map>}` while rethrowing unrelated exceptions."
  [load-fn state-dir opts]
  (try
    {:ok? true :identity (load-fn state-dir opts)}
    (catch #?(:clj Exception :cljs :default) e
      (if-let [err-map (keystore-ex->wire-error e)]
        {:ok? false :error-map err-map}
        (throw e)))))

(defn- reject-retired-tier!
  [tier]
  (when (= tier :legacy-file-0600)
    (throw (ex-info (str "Plaintext keystore tier retired: " retired-plaintext-keystore-hint)
                    {:error :plaintext-keystore-retired
                     :detail :legacy-file-0600-refused
                     :hint retired-plaintext-keystore-hint}))))

(def keystore-schema-version
  "Canonical encrypted keystore EDN schema version."
  "bitecho.keystore/v1")

(def min-kdf-iterations
  "Recommended minimum PBKDF2-HMAC-SHA256 iteration floor."
  200000)

;; =============================================================================
;; Pubkey & Seed Normalization (64-char Raw Ed25519 vs 88-char SPKI-DER Parity)
;; =============================================================================

(def normalize-pubkey-hex "Re-export of `schema/normalize-pubkey-hex`." schema/normalize-pubkey-hex)

(defn pubkey-hex->spki-hex
  "Converts a 64-char raw Ed25519 hex pubkey (or already 88-char SPKI hex) into 88-char SPKI DER hex."
  [pk]
  (when-let [raw (normalize-pubkey-hex pk)]
    (if (= 64 (count raw))
      (str principal/ed25519-spki-prefix-hex raw)
      raw)))

(defn extract-ed25519-seed
  "Extracts a 32-byte raw Ed25519 seed from a 32-byte seed, 48-byte PKCS#8 DER byte array,
   or 64/96-char hex string."
  [priv-or-seed]
  (let [bs (cond
             (nil? priv-or-seed) nil
             (string? priv-or-seed) (fressian/hex->bytes (str/trim priv-or-seed))
             (fressian/bytes? priv-or-seed) priv-or-seed
             :else nil)]
    (when bs
      (let [n (fressian/count-bytes bs)]
        (cond
          (= n 32) bs
          (= n 48)
          #?(:clj (let [out (byte-array 32)]
                    (System/arraycopy bs 16 out 0 32)
                    out)
             :cljs (let [out (js/Uint8Array. 32)]
                     (.set out (.subarray bs 16 48) 0)
                     out))
          :else nil)))))

(defn- seed->raw-pubkey-bytes
  [seed32]
  (let [kp (crypto/pure-ed25519-keypair seed32)
        pub-der (:public kp)]
    #?(:clj (let [out (byte-array 32)]
              (System/arraycopy pub-der 12 out 0 32)
              out)
       :cljs (let [out (js/Uint8Array. 32)]
               (.set out (.subarray pub-der 12 44) 0)
               out))))

(defn- seed->pkcs8-bytes
  [seed32]
  (fressian/concat-bytes (fressian/hex->bytes pqc/ed25519-pkcs8-prefix-hex) seed32))

;; =============================================================================
;; IKeyProvider Protocol
;; =============================================================================

(defprotocol IKeyProvider
  "Uniform pluggable identity, signing, ECDH, and domain-key derivation boundary
   shared across Browser, Node.js Light, JVM Light, and Full Node (Row 11 Phase 1).
   Private key material MUST NEVER be required by callers or serialized in state."
  (public-key [this]
    "Returns canonical lowercase 64-char hex Ed25519 public key string (or nil if locked/uninitialized).")
  (public-key-bytes [this]
    "Returns 32-byte Ed25519 public key (byte-array on CLJ, Uint8Array on CLJS).")
  (sign [this message-bytes]
    "Signs `message-bytes` with Ed25519. Returns 64-byte signature (or {:ok? false :error :hardware-unlock-required}
     when locked; Browser async WebCrypto adapter exposes `sign-async` returning a Promise resolving to the same contract).")
  (x25519-agree [this peer-x25519-pubkey-bytes]
    "Performs X25519 ECDH key agreement against `peer-x25519-pubkey-bytes`. Returns 32-byte shared secret.")
  (derive-domain-key [this domain-context]
    "Derives a deterministic 32-byte domain-separated symmetric key for `domain-context`
     (e.g. \"bitecho-e2ee-backup-v1\"). Never exposes raw Ed25519 private key bytes.")
  (security-tier [this]
    "Returns one of `security-tiers` keywords for startup echo and `bitecho.status/v1`."))

(defprotocol IAsyncKeyProvider
  "Optional async signing boundary for non-extractable Browser WebCrypto / WebAuthn PRF
   `CryptoKey` providers (BIP-022 Stage C §3.1, F6b). On CLJS returns a `js/Promise` resolving
   to a 64-byte `Uint8Array` signature (or `{:ok? false :error ...}` when locked); on CLJ
   returns the synchronous result directly."
  (sign-async [this message-bytes]
    "Asynchronously signs `message-bytes` with Ed25519 without exposing private key material."))

;; =============================================================================
;; PBKDF2-HMAC-SHA256 & Keystore Seal / Open (`bitecho.keystore/v1`)
;; =============================================================================

#?(:cljs
   (defn- pure-cljs-pbkdf2-sha256-32
     [passphrase-bytes salt-bytes iterations]
     (let [block1 (js/Uint8Array. #js [0 0 0 1])
           salt-block (fressian/concat-bytes salt-bytes block1)
           u1 (sealed/pure-hmac-sha256 passphrase-bytes salt-block)
           acc (js/Uint8Array. u1)]
       (loop [i 1
              prev u1]
         (if (< i iterations)
           (let [u-next (sealed/pure-hmac-sha256 passphrase-bytes prev)]
             (dotimes [j 32]
               (aset acc j (bit-xor (aget acc j) (aget u-next j))))
             (recur (inc i) u-next))
           acc)))))

(defn derive-passphrase-kek
  "Pure KDF deriving a 32-byte Key-Encryption-Key (KEK) from `passphrase` and `salt-bytes`
   using PBKDF2-HMAC-SHA256 (`iterations >= 200000`, configurable for fast test vectors)."
  ([passphrase salt-bytes]
   (derive-passphrase-kek passphrase salt-bytes {}))
  ([passphrase salt-bytes {:keys [iterations] :or {iterations min-kdf-iterations}}]
   (let [pw-str (str (or passphrase ""))
         iters (max 1 (long (or iterations min-kdf-iterations)))
         salt (if (string? salt-bytes) (fressian/hex->bytes salt-bytes) salt-bytes)]
     #?(:clj
        (let [skf (SecretKeyFactory/getInstance "PBKDF2WithHmacSHA256")
              spec (PBEKeySpec. (.toCharArray pw-str) ^bytes salt (int iters) 256)]
          (.getEncoded (.generateSecret skf spec)))
        :cljs
        (if node-crypto
          (let [pbkdf2-fn (or (aget node-crypto "pbkdf2Sync") (.-pbkdf2Sync node-crypto))
                buf (.call pbkdf2-fn node-crypto
                           (js/Buffer.from pw-str "utf8")
                           (js/Buffer.from salt)
                           iters
                           32
                           "sha256")]
            (crypto/compact-u8 buf))
          (pure-cljs-pbkdf2-sha256-32 (fressian/utf8->bytes pw-str) salt iters))))))

(defn seal-keystore-edn
  "Purely encrypts identity secret material (`{:ed25519-seed <hex> :pubkey <hex> :created-ms <long> :metadata <map>}`)
   using XSalsa20-Poly1305 under KEK derived from `passphrase` + `salt-bytes` + `nonce-bytes`.
   Returns pure EDN map `{:schema \"bitecho.keystore/v1\" :pubkey <hex> :kdf {...} :cipher \"xsalsa20-poly1305\"
   :nonce-hex <48-hex> :ciphertext-hex <hex>}`. Zero plaintext private-key bytes appear anywhere in the map."
  [{:keys [pubkey seed-bytes passphrase salt-bytes nonce-bytes iterations created-ms metadata]}]
  (let [seed (extract-ed25519-seed seed-bytes)
        _ (when-not seed
            (throw (ex-info "Invalid Ed25519 seed bytes for seal-keystore-edn" {})))
        derived-pub (str/lower-case (fressian/bytes->hex (seed->raw-pubkey-bytes seed)))
        norm-pub (or (normalize-pubkey-hex pubkey) derived-pub)
        salt (or salt-bytes (crypto/random-bytes 16))
        nonce (or nonce-bytes (crypto/random-bytes 24))
        iters (long (or iterations min-kdf-iterations))
        kek (derive-passphrase-kek passphrase salt {:iterations iters})
        inner-payload (cond-> {:ed25519-seed (str/lower-case (fressian/bytes->hex seed))
                               :pubkey norm-pub
                               :created-ms (schema/long0 created-ms)}
                        (map? metadata) (assoc :metadata metadata))
        pt-bytes (fressian/encode-canonical inner-payload)
        boxed (crypto/secretbox kek nonce pt-bytes)]
    {:schema keystore-schema-version
     :pubkey norm-pub
     :kdf {:alg "pbkdf2-hmac-sha256"
           :iterations iters
           :salt-hex (str/lower-case (fressian/bytes->hex salt))}
     :cipher "xsalsa20-poly1305"
     :nonce-hex (str/lower-case (fressian/bytes->hex nonce))
     :ciphertext-hex (str/lower-case (fressian/bytes->hex boxed))}))

(defn- decode-and-verify-keystore-pt
  [pt expected-pub]
  (try
    (let [decoded (:value (fressian/decode-wire-bounded pt))
          seed (extract-ed25519-seed (:ed25519-seed decoded))]
      (if-not seed
        {:ok? false :error :invalid-passphrase-or-corrupt}
        (let [derived-pub (str/lower-case (fressian/bytes->hex (seed->raw-pubkey-bytes seed)))]
          (if (not= derived-pub expected-pub)
            {:ok? false :error :pubkey-mismatch}
            (cond-> {:ok? true
                     :pubkey derived-pub
                     :seed-bytes seed
                     :created-ms (:created-ms decoded)
                     :security-tier :encrypted-keystore-0600}
              (map? (:metadata decoded)) (assoc :metadata (:metadata decoded)))))))
    (catch #?(:clj Exception :cljs :default) _
      {:ok? false :error :invalid-passphrase-or-corrupt})))

(defn open-keystore-edn
  "Purely decrypts and verifies a `bitecho.keystore/v1` EDN map with `passphrase`.
   Verifies decrypted seed reproduces `:pubkey`.
   Supports Poly1305-authenticated fallback for legacy CLJS-written >32B keystores
   (BUG-CRYPTO-SALSA20-JS-SHIFT32), emitting `:legacy-salsa20-ctr? true` and a counted
   `:diagnose` map when used.
   Returns `{:ok? true :pubkey <hex> :seed-bytes <bytes> :metadata <map-or-nil> :security-tier :encrypted-keystore-0600}`
   or `{:ok? false :error <:invalid-keystore-format | :invalid-passphrase-or-corrupt | :pubkey-mismatch>}`."
  [keystore-map passphrase]
  (if-not (and (map? keystore-map)
               (= keystore-schema-version (:schema keystore-map))
               (= "xsalsa20-poly1305" (:cipher keystore-map))
               (string? (:pubkey keystore-map))
               (map? (:kdf keystore-map))
               (string? (get-in keystore-map [:kdf :salt-hex]))
               (pos? (schema/long0 (get-in keystore-map [:kdf :iterations])))
               (string? (:nonce-hex keystore-map))
               (string? (:ciphertext-hex keystore-map)))
    {:ok? false :error :invalid-keystore-format}
    (try
      (let [salt (fressian/hex->bytes (get-in keystore-map [:kdf :salt-hex]))
            iters (long (get-in keystore-map [:kdf :iterations]))
            nonce (fressian/hex->bytes (:nonce-hex keystore-map))
            ct (fressian/hex->bytes (:ciphertext-hex keystore-map))
            kek (derive-passphrase-kek passphrase salt {:iterations iters})
            pt (crypto/secretbox-open kek nonce ct)]
        (if-not pt
          {:ok? false :error :invalid-passphrase-or-corrupt}
          (let [expected-pub (normalize-pubkey-hex (:pubkey keystore-map))
                std-res (decode-and-verify-keystore-pt pt expected-pub)]
            (if (:ok? std-res)
              std-res
              (if (> (fressian/count-bytes pt) 32)
                (if-let [legacy-pt (crypto/secretbox-open-legacy-js-ctr kek nonce ct)]
                  (let [legacy-res (decode-and-verify-keystore-pt legacy-pt expected-pub)]
                    (if (:ok? legacy-res)
                      (assoc legacy-res
                             :legacy-salsa20-ctr? true
                             :diagnose {:fx/type :fx/diagnose
                                        :reason :keystore-legacy-salsa20-ctr-opened})
                      std-res))
                  std-res)
                std-res)))))
      (catch #?(:clj Exception :cljs :default) _
        {:ok? false :error :invalid-passphrase-or-corrupt}))))

(defn derive-cold-boot-mldsa65-signer
  "Pure helper deriving a deterministic ephemeral ML-DSA-65 transport signer for unrotated
   cold-boot unlocked identities (no rotated `echp1` `:principal-id`), matching browser
   `hydrate-browser-live-mldsa65!`. Returns `nil` when locked or rotated without ML-DSA-65 SK."
  [ident pqc-opts]
  (let [exp-pid (or (:principal-id pqc-opts) (:principal-id ident))
        rotated? (and (string? exp-pid) (not (str/blank? exp-pid))
                      (str/starts-with? (str/lower-case (str/trim exp-pid)) "echp1"))
        prov (:key-provider ident)
        raw-sk (or (:privkey-bytes ident) (get-in ident [:keypair :private-key]) (get-in ident [:keypair :private]))]
    (when (and (not rotated?) (not (:disable-derived-mldsa65? ident)) (or prov raw-sk))
      (when-let [seed (or (when prov
                            (try (derive-domain-key prov "bitecho-bip047-mldsa65-seed-v2")
                                 (catch #?(:clj Throwable :cljs :default) _ nil)))
                          (when (fressian/bytes? raw-sk)
                            (crypto/sha256 (fressian/concat-bytes (fressian/utf8->bytes "bitecho-bip047-mldsa65-seed-v2:") raw-sk))))]
        (let [dkp (try (pqc/mldsa65-keygen-deterministic seed) (catch #?(:clj Throwable :cljs :default) _ nil))]
          (when (:ok? dkp)
            {:signer-alg :mldsa65
             :signer-pk (:public-key dkp)
             :signer-sk (:private-key dkp)
             :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dkp)))}))))))

(defn open-keystore-mldsa65
  "Purely reconstructs and verifies an independent ML-DSA-65 keypair stored in
   `(:metadata opened-ks)` (`:mldsa65-seed-hex`, `:principal-id`, `:sig-alg`).
   Returns `{:ok? true :present? false}` if no ML-DSA-65 key is stored yet,
   `{:ok? true :present? true :principal-id ... :sig-alg \"mldsa65\" :public-key ... :private-key ... :pk-hex ... :kdesc ...}`
   on match, or `{:ok? false :error <:mldsa65-keygen-failed | :mldsa65-principal-mismatch | :invalid-mldsa65-seed>}`."
  ([opened-ks]
   (open-keystore-mldsa65 opened-ks nil))
  ([opened-ks _dsa-provider]
   (let [meta-m (:metadata opened-ks)
         seed-hex (:mldsa65-seed-hex meta-m)]
     (if (str/blank? (str seed-hex))
       {:ok? true :present? false}
       (let [seed-bytes (try (fressian/hex->bytes (str seed-hex))
                             (catch #?(:clj Exception :cljs :default) _ nil))]
         (if (or (nil? seed-bytes) (not= 32 (fressian/count-bytes seed-bytes)))
           {:ok? false :error :invalid-mldsa65-seed}
           (let [dsa-kp (pqc/mldsa65-keygen-deterministic seed-bytes)]
             (if-not (:ok? dsa-kp)
               {:ok? false :error :mldsa65-keygen-failed}
               (let [derived (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))
                     pid (:principal-id derived)
                     expected-pid (:principal-id meta-m)]
                 (if (and (string? expected-pid) (not= expected-pid pid))
                   {:ok? false :error :mldsa65-principal-mismatch :expected expected-pid :actual pid}
                   {:ok? true
                    :present? true
                    :principal-id pid
                    :sig-alg "mldsa65"
                    :public-key (:public-key dsa-kp)
                    :private-key (:private-key dsa-kp)
                    :pk-hex (str/lower-case (fressian/bytes->hex (:public-key dsa-kp)))
                    :kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa-kp)}}))))))))))

(defn generate-fresh-mldsa65-metadata
  "Pure Sans-IO helper (`FOLLOWUP-PQC-IDENTITY-AT-BIRTH`) that generates an independent
   32-byte ML-DSA-65 seed (NEVER derived from the Ed25519 seed), derives its `echp1...`
   Principal ID, and returns `{:ok? true :principal-id :sig-alg :pk-hex :public-key
   :private-key :seed-hex :metadata-patch}` for embedding into a newly created encrypted
   `keystore.enc.edn` at birth. Fails closed with counted `:diagnose` on keygen failure."
  ([]
   (generate-fresh-mldsa65-metadata {}))
  ([{:keys [mldsa65-seed-bytes]}]
   (let [dsa-seed (or mldsa65-seed-bytes (crypto/random-bytes 32))]
     (if (not= 32 (fressian/count-bytes dsa-seed))
       {:ok? false
        :error :invalid-mldsa65-seed
        :diagnose {:fx/type :fx/diagnose :reason :invalid-mldsa65-seed}}
       (let [dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)]
         (if-not (:ok? dsa-kp)
           {:ok? false
            :error :mldsa65-keygen-failed
            :diagnose {:fx/type :fx/diagnose :reason :mldsa65-keygen-failed}}
           (let [derived (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))]
             (if-not (:ok? derived)
               {:ok? false
                :error :principal-derivation-failed
                :diagnose {:fx/type :fx/diagnose :reason :principal-derivation-failed}}
               (let [pid (:principal-id derived)
                     pk-hex (str/lower-case (fressian/bytes->hex (:public-key dsa-kp)))
                     seed-hex (str/lower-case (fressian/bytes->hex dsa-seed))]
                 {:ok? true
                  :principal-id pid
                  :sig-alg "mldsa65"
                  :pk-hex pk-hex
                  :public-key (:public-key dsa-kp)
                  :private-key (:private-key dsa-kp)
                  :seed-hex seed-hex
                  :metadata-patch {:mldsa65-seed-hex seed-hex
                                   :principal-id pid
                                   :sig-alg "mldsa65"}})))))))))

(defn provision-keystore-mldsa65
  "Pure Sans-IO idempotent ML-DSA-65 provisioning for `bitecho.keystore/v1` (Step 3 Ceremony Step 2b).
   - Opens `keystore-map` with `passphrase` (fail-closed on wrong passphrase or corrupt format).
   - If `:mldsa65-seed-hex` is already present and valid in `:metadata`: returns an idempotent no-op
     (`:modified? false :already-provisioned? true`) with the existing `principal-id` & `mldsa65-pubkey-hex`.
   - If `:mldsa65-seed-hex` is present but corrupt/mismatched: fails closed (`:ok? false`) without overwriting.
   - If absent: generates an independent 32-byte ML-DSA-65 seed (or uses `mldsa65-seed-bytes`, NEVER derived
     from the Ed25519 seed), merges `:mldsa65-seed-hex`, `:principal-id`, and `:sig-alg` into existing
     `:metadata` (preserving DTLS cert/key/fingerprint and ICE creds), re-seals, and round-trip verifies."
  ([opts]
   (provision-keystore-mldsa65 opts (pqc/default-mldsa65-provider)))
  ([{:keys [keystore-map passphrase mldsa65-seed-bytes now-ms]} _dsa-provider]
   (let [opened (open-keystore-edn keystore-map passphrase)]
     (if-not (:ok? opened)
       (let [err (or (:error opened) :invalid-passphrase-or-corrupt)]
         {:ok? false
          :error err
          :diagnose {:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail (name err)}})
       (let [existing (open-keystore-mldsa65 opened _dsa-provider)]
         (cond
           (not (:ok? existing))
           (let [err (or (:error existing) :invalid-mldsa65-seed)]
             {:ok? false
              :error err
              :diagnose {:fx/type :fx/diagnose :reason :mldsa65-keystore-corrupt :detail (name err)}})

           (:present? existing)
           {:ok? true
            :already-provisioned? true
            :modified? false
            :keystore-map keystore-map
            :ed25519-pubkey-hex (:pubkey opened)
            :principal-id (:principal-id existing)
            :sig-alg "mldsa65"
            :mldsa65-pubkey-hex (:pk-hex existing)
            :kdesc (:kdesc existing)}

           :else
           (let [dsa-seed (or mldsa65-seed-bytes (crypto/random-bytes 32))
                 dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)]
             (if-not (:ok? dsa-kp)
               {:ok? false
                :error :mldsa65-keygen-failed
                :diagnose {:fx/type :fx/diagnose :reason :mldsa65-keygen-failed}}
               (let [derived (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))
                     pid (:principal-id derived)
                     pk-hex (str/lower-case (fressian/bytes->hex (:public-key dsa-kp)))
                     seed-hex (str/lower-case (fressian/bytes->hex dsa-seed))
                     new-meta (merge (or (:metadata opened) {})
                                     {:mldsa65-seed-hex seed-hex
                                      :principal-id pid
                                      :sig-alg "mldsa65"})
                     new-ks (seal-keystore-edn {:pubkey (:pubkey opened)
                                                :seed-bytes (:seed-bytes opened)
                                                :passphrase passphrase
                                                :created-ms (long (or (:created-ms opened) now-ms 0))
                                                :metadata new-meta})
                     verify-open (open-keystore-edn new-ks passphrase)
                     verify-dsa (when (:ok? verify-open)
                                  (open-keystore-mldsa65 verify-open _dsa-provider))]
                 (if-not (and (:ok? verify-open)
                              (:ok? verify-dsa)
                              (:present? verify-dsa)
                              (= pid (:principal-id verify-dsa)))
                   {:ok? false
                    :error :keystore-roundtrip-verification-failed
                    :diagnose {:fx/type :fx/diagnose :reason :keystore-roundtrip-verification-failed}}
                   {:ok? true
                    :already-provisioned? false
                    :modified? true
                    :keystore-map new-ks
                    :ed25519-pubkey-hex (:pubkey opened)
                    :principal-id pid
                    :sig-alg "mldsa65"
                    :mldsa65-pubkey-hex pk-hex
                    :kdesc {:alg :mldsa65 :principal-id pid :pk-bytes (:public-key dsa-kp)}}))))))))))

(defn build-v0-to-mldsa65-rotation-bundle
  "Pure Sans-IO helper generating an independent ML-DSA-65 keypair from `mldsa65-seed-bytes`
   (or a pre-derived `:mldsa65-keypair` from WebAuthn PRF, or fresh 32-byte random entropy,
   NEVER derived from the retired Ed25519 seed), deriving its canonical `echp1...` principal ID,
   dual-signing a §2.4 `principal/sign-rotation-record` linking the v0 Ed25519 identity to the
   new ML-DSA-65 principal ID (supporting BOTH raw `:ed25519-privkey-bytes` AND async
   `IAsyncKeyProvider` `:prev-sig-bytes`), and verifying the record fail-closed."
  ([opts]
   (build-v0-to-mldsa65-rotation-bundle opts (pqc/default-mldsa65-provider)))
  ([{:keys [ed25519-pubkey-hex ed25519-privkey-bytes prev-sig-bytes
            mldsa65-seed-bytes mldsa65-keypair epoch]} dsa-provider]
   (let [ed-spki-hex (pubkey-hex->spki-hex ed25519-pubkey-hex)
         has-raw-sk? (some? (extract-ed25519-seed ed25519-privkey-bytes))
         has-pre-sig? (and (some? prev-sig-bytes)
                           (fressian/bytes? prev-sig-bytes)
                           (= 64 (fressian/count-bytes prev-sig-bytes)))]
     (cond
       (or (nil? ed-spki-hex) (not= 88 (count ed-spki-hex)))
       {:ok? false
        :error :identity-not-unlocked
        :message "Identity public key is missing or invalid; unlock your identity first."
        :diagnose {:fx/type :fx/diagnose :reason :identity-not-unlocked}}

       (not (or has-raw-sk? has-pre-sig?))
       {:ok? false
        :error :identity-not-unlocked
        :message "Identity is locked (missing Ed25519 signer); unlock your identity before rotating to ML-DSA-65."
        :diagnose {:fx/type :fx/diagnose :reason :identity-not-unlocked}}

       :else
       (let [use-kp? (and (map? mldsa65-keypair)
                          (fressian/bytes? (:public-key mldsa65-keypair))
                          (fressian/bytes? (:private-key mldsa65-keypair)))
             dsa-seed (when-not use-kp?
                        (or mldsa65-seed-bytes (crypto/random-bytes 32)))
             dsa-kp (if use-kp?
                      {:ok? true
                       :public-key (:public-key mldsa65-keypair)
                       :private-key (:private-key mldsa65-keypair)}
                      (pqc/mldsa65-keygen-deterministic dsa-seed))]
         (if-not (:ok? dsa-kp)
           {:ok? false
            :error :mldsa65-keygen-failed
            :diagnose {:fx/type :fx/diagnose :reason :mldsa65-keygen-failed}}
           (let [derived (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))
                 new-pid (:principal-id derived)
                 ed-pub-bytes (fressian/hex->bytes ed-spki-hex)
                 prev-signer (if has-pre-sig?
                               {:signer-pk ed-pub-bytes
                                :precomputed-sig prev-sig-bytes}
                               {:signer-pk ed-pub-bytes
                                :signer-sk ed25519-privkey-bytes})
                 eff-epoch (schema/long0 epoch)
                 rot (principal/sign-rotation-record
                      {:prev-principal-id ed-spki-hex
                       :prev-signer prev-signer
                       :new-principal-id new-pid
                       :new-signer {:signer-alg :mldsa65
                                    :signer-pk (:public-key dsa-kp)
                                    :signer-sk (:private-key dsa-kp)}
                       :epoch eff-epoch}
                      dsa-provider)]
             (if-not (:ok? rot)
               rot
               (let [ver (principal/verify-rotation-record (:record rot) dsa-provider)]
                 (if-not (:ok? ver)
                   ver
                   (let [seed-hex (when dsa-seed (str/lower-case (fressian/bytes->hex dsa-seed)))
                         pk-hex (str/lower-case (fressian/bytes->hex (:public-key dsa-kp)))]
                     (cond-> {:ok? true
                              :prev-principal-id (get-in rot [:record :prev-principal-id])
                              :principal-id new-pid
                              :sig-alg "mldsa65"
                              :epoch eff-epoch
                              :mldsa65-pk-hex pk-hex
                              :public-key (:public-key dsa-kp)
                              :private-key (:private-key dsa-kp)
                              :record (:record rot)}
                       seed-hex
                       (assoc :mldsa65-seed-hex seed-hex
                              :metadata-patch {:mldsa65-seed-hex seed-hex
                                               :mldsa65-pk-hex pk-hex
                                               :principal-id new-pid
                                               :sig-alg "mldsa65"})))))))))))))

(defn validate-browser-mldsa65-rotation-preconditions
  "Pure Sans-IO fail-closed precondition guard for Browser YubiKey PRF ML-DSA-65 upgrades
   (FEAT-BROWSER-YUBIKEY-MLDSA65-UPGRADE, Rules 2 & 5).
   Rejects locked identities (`:identity-not-unlocked`), non-YubiKey / ephemeral WebCrypto
   sessions (`:yubikey-prf-required`), and unsynced epochs (`:epoch-not-synced`) with
   structured human-readable messages and counted `:diagnose` effects — never throwing raw
   `null.length` exceptions."
  [{:keys [ed25519-pubkey-hex ed25519-privkey-bytes async-signer?
           keystore-tier yubikey-unlocked? epoch]}]
  (let [spki-hex (pubkey-hex->spki-hex ed25519-pubkey-hex)
        has-raw-sk? (some? (extract-ed25519-seed ed25519-privkey-bytes))
        unlocked? (or has-raw-sk? (true? async-signer?))
        yubikey-backed? (or (= :webauthn-prf-non-extractable keystore-tier)
                            (true? yubikey-unlocked?))]
    (cond
      (or (nil? spki-hex) (not= 88 (count spki-hex)))
      {:ok? false
       :error :identity-not-unlocked
       :message "Unlock your YubiKey identity first (click Recover YubiKey)."
       :diagnose {:fx/type :fx/diagnose :reason :identity-not-unlocked}}

      (or (not unlocked?)
          (= :webauthn-locked keystore-tier)
          (= :ephemeral-readonly-orphaned keystore-tier))
      {:ok? false
       :error :identity-not-unlocked
       :message "Identity is locked. Click Recover YubiKey to unlock before upgrading to ML-DSA-65."
       :diagnose {:fx/type :fx/diagnose :reason :identity-not-unlocked}}

      (not yubikey-backed?)
      {:ok? false
       :error :yubikey-prf-required
       :message "YubiKey hardware identity is required for ML-DSA-65 upgrade (ephemeral/WebCrypto-only sessions cannot upgrade without YubiKey PRF)."
       :diagnose {:fx/type :fx/diagnose
                  :reason :yubikey-prf-required
                  :tier keystore-tier}}

      (or (not (integer? epoch)) (not (pos? (long epoch))))
      {:ok? false
       :error :epoch-not-synced
       :message "Light node epoch is not synced yet (epoch <= 0). Connect to the network and wait for epoch sync before upgrading."
       :diagnose {:fx/type :fx/diagnose
                  :reason :epoch-not-synced
                  :epoch epoch}}

      :else
      {:ok? true
       :prev-principal-id spki-hex
       :epoch (long epoch)
       :signing-mode (if has-raw-sk? :raw-ed25519 :async-key-provider)})))

(defn build-prf-mldsa65-rotation-bundle
  "Pure Sans-IO helper for deterministic WebAuthn PRF-backed v0 -> ML-DSA-65 rotation bundle
   construction. Validates browser YubiKey preconditions fail-closed, accepts either raw
   `:ed25519-privkey-bytes` or async `IAsyncKeyProvider` `:prev-sig-bytes`, and dual-signs +
   verifies the §2.4 rotation record using the deterministic PRF-derived ML-DSA-65 keypair
   (or explicit `:mldsa65-seed-bytes`)."
  ([opts]
   (build-prf-mldsa65-rotation-bundle opts (pqc/default-mldsa65-provider)))
  ([{:keys [ed25519-pubkey-hex ed25519-privkey-bytes prev-sig-bytes
            prf-derived mldsa65-seed-bytes keystore-tier yubikey-unlocked? epoch]} dsa-provider]
   (let [has-pre-sig? (and (some? prev-sig-bytes)
                           (fressian/bytes? prev-sig-bytes)
                           (= 64 (fressian/count-bytes prev-sig-bytes)))
         pre (validate-browser-mldsa65-rotation-preconditions
              {:ed25519-pubkey-hex ed25519-pubkey-hex
               :ed25519-privkey-bytes ed25519-privkey-bytes
               :async-signer? has-pre-sig?
               :keystore-tier keystore-tier
               :yubikey-unlocked? yubikey-unlocked?
               :epoch epoch})]
     (if-not (:ok? pre)
       pre
       (let [has-prf-kp? (and (map? prf-derived)
                              (true? (:ok? prf-derived))
                              (fressian/bytes? (:public-key prf-derived))
                              (fressian/bytes? (:private-key prf-derived)))
             has-seed? (and (some? mldsa65-seed-bytes)
                            (fressian/bytes? mldsa65-seed-bytes)
                            (= 32 (fressian/count-bytes mldsa65-seed-bytes)))]
         (if-not (or has-prf-kp? has-seed?)
           {:ok? false
            :error :prf-output-missing
            :message "YubiKey PRF output missing or invalid; ensure your YubiKey supports WebAuthn PRF."
            :diagnose {:fx/type :fx/diagnose :reason :prf-output-missing}}
           (let [bundle (build-v0-to-mldsa65-rotation-bundle
                         (cond-> {:ed25519-pubkey-hex (:prev-principal-id pre)
                                  :ed25519-privkey-bytes ed25519-privkey-bytes
                                  :prev-sig-bytes prev-sig-bytes
                                  :epoch (:epoch pre)}
                           has-prf-kp? (assoc :mldsa65-keypair {:public-key (:public-key prf-derived)
                                                                :private-key (:private-key prf-derived)})
                           (and (not has-prf-kp?) has-seed?) (assoc :mldsa65-seed-bytes mldsa65-seed-bytes))
                         dsa-provider)]
             (if-not (:ok? bundle)
               bundle
               (if (and has-prf-kp?
                        (string? (:principal-id prf-derived))
                        (not= (:principal-id prf-derived) (:principal-id bundle)))
                 {:ok? false
                  :error :mldsa65-principal-mismatch
                  :message "Derived ML-DSA-65 principal ID mismatch."
                  :diagnose {:fx/type :fx/diagnose :reason :mldsa65-principal-mismatch}}
                 bundle)))))))))

(defn rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
  "Pure Sans-IO helper (Axiom `seq 1997` M1 + L3) that deterministically rebuilds
   and verifies a §2.4 v0 -> ML-DSA-65 rotation bundle from an already-rotated
   `opened-ks` without generating a new seed or mutating the keystore.
   Fails closed if `:mldsa65-seed-hex` is absent, corrupt, or mismatches `:principal-id`."
  ([opened-ks opts]
   (rebuild-v0-to-mldsa65-rotation-bundle-from-keystore opened-ks opts (pqc/default-mldsa65-provider)))
  ([opened-ks {:keys [ed25519-pubkey-hex ed25519-privkey-bytes epoch]} dsa-provider]
   (let [existing (open-keystore-mldsa65 opened-ks dsa-provider)]
     (cond
       (not (:ok? existing))
       existing

       (not (:present? existing))
       {:ok? false :error :mldsa65-not-present}

       :else
       (let [seed-bytes (try (fressian/hex->bytes (str (get-in opened-ks [:metadata :mldsa65-seed-hex])))
                             (catch #?(:clj Exception :cljs :default) _ nil))]
         (if (or (nil? seed-bytes) (not= 32 (fressian/count-bytes seed-bytes)))
           {:ok? false :error :invalid-mldsa65-seed}
           (build-v0-to-mldsa65-rotation-bundle
            {:ed25519-pubkey-hex ed25519-pubkey-hex
             :ed25519-privkey-bytes ed25519-privkey-bytes
             :mldsa65-seed-bytes seed-bytes
             :epoch epoch}
            dsa-provider)))))))

;; =============================================================================
;; Pure In-Memory & Locked Providers
;; =============================================================================

(defn make-memory-key-provider
  "Pure `.cljc` `IKeyProvider` backed by an in-memory 32-byte Ed25519 seed (or 48-byte PKCS#8 DER).
   Used by decrypted `keystore.enc.edn`, legacy `node-identity.edn` adapter, and generative tests.
   `tier` defaults to `:ephemeral-memory`."
  ([seed-bytes]
   (make-memory-key-provider seed-bytes :ephemeral-memory))
  ([seed-bytes tier]
   (reject-retired-tier! tier)
   (let [seed (extract-ed25519-seed seed-bytes)
         _ (when-not seed
             (throw (ex-info "make-memory-key-provider requires 32-byte Ed25519 seed or 48-byte PKCS#8 DER" {})))
         eff-tier (if (contains? security-tiers tier) tier :ephemeral-memory)
         pub-raw (seed->raw-pubkey-bytes seed)
         pub-hex (str/lower-case (fressian/bytes->hex pub-raw))
         pkcs8 (seed->pkcs8-bytes seed)
         x-kp (sealed/x25519-keypair-from-seed seed)]
     (reify
       IKeyProvider
       (public-key [_] pub-hex)
       (public-key-bytes [_] pub-raw)
       (sign [_ message-bytes]
         (crypto/sign pkcs8 message-bytes))
       (x25519-agree [_ peer-x25519-pubkey-bytes]
         (sealed/x25519-shared-secret (:private x-kp) peer-x25519-pubkey-bytes))
       (derive-domain-key [_ domain-context]
         (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-key-provider-v1")
                             seed
                             (fressian/utf8->bytes (str (or domain-context "default")))
                             32))
       (security-tier [_] eff-tier)
       IAsyncKeyProvider
       (sign-async [_ message-bytes]
         #?(:clj (crypto/sign pkcs8 message-bytes)
            :cljs (js/Promise.resolve (crypto/sign pkcs8 message-bytes))))))))

(defn make-locked-key-provider
  "Pure `.cljc` `IKeyProvider` representing a locked hardware/WebAuthn identity: exposes
   `public-key` and `:webauthn-locked` tier, and fails closed with canonical `:hardware-unlock-required`
   on `sign`, `x25519-agree`, and `derive-domain-key`."
  [pubkey-hex]
  (let [norm-pub (normalize-pubkey-hex pubkey-hex)
        pub-raw (when (and (string? norm-pub) (= 64 (count norm-pub)))
                  (fressian/hex->bytes norm-pub))]
    (reify
      IKeyProvider
      (public-key [_] norm-pub)
      (public-key-bytes [_] pub-raw)
      (sign [_ _message-bytes]
        {:ok? false :error :hardware-unlock-required})
      (x25519-agree [_ _peer-x25519-pubkey-bytes]
        {:ok? false :error :hardware-unlock-required})
      (derive-domain-key [_ _domain-context]
        {:ok? false :error :hardware-unlock-required})
      (security-tier [_] :webauthn-locked)
      IAsyncKeyProvider
      (sign-async [_ _message-bytes]
        #?(:clj {:ok? false :error :hardware-unlock-required}
           :cljs (js/Promise.resolve {:ok? false :error :hardware-unlock-required}))))))

;; =============================================================================
;; BIP-047 Phase 2A: Algorithm-Tagged Hybrid Identity Protocol & Provider
;; =============================================================================

(defprotocol IHybridKeyProvider
  "Algorithm-tagged hybrid post-quantum identity boundary (BIP-047 §4 Phase 2).
   Coexists with `IKeyProvider` for N+1 backward compatibility."
  (sig-alg [this]
    "Returns signature algorithm tag keyword (`:ed25519` or `:hybrid-ed25519-mldsa65`).")
  (hybrid-public-key [this]
    "Returns algorithm-tagged public key map `{:sig-alg :hybrid-ed25519-mldsa65 :ed25519-pk <32B> :mldsa65-pk <1952B>}`.")
  (account-id [this]
    "Returns fixed-width 64-hex account/authority identifier (`SHA-256` fingerprint for hybrid keys).")
  (sign-hybrid [this message-bytes]
    "Signs `message-bytes` with BOTH Ed25519 and ML-DSA-65, returning
     `{:ok? true :sig-alg :hybrid-ed25519-mldsa65 :ed25519-sig <64B> :mldsa65-sig <3309B>}`."))

(defn make-hybrid-software-key-provider
  "Pure `.cljc` hybrid `IKeyProvider` + `IHybridKeyProvider` backed by a 32-byte Ed25519 seed
   and an optional 32-byte ML-DSA-65 seed (deterministically derived via domain-separated HKDF
   from `ed25519-seed` when omitted so existing 32-byte keystores upgrade seamlessly)."
  ([seed-bytes]
   (make-hybrid-software-key-provider seed-bytes nil :ephemeral-memory))
  ([seed-bytes mldsa65-seed-bytes]
   (make-hybrid-software-key-provider seed-bytes mldsa65-seed-bytes :ephemeral-memory))
  ([seed-bytes mldsa65-seed-bytes tier]
   (reject-retired-tier! tier)
   (let [seed (extract-ed25519-seed seed-bytes)
         _ (when-not seed
             (throw (ex-info "make-hybrid-software-key-provider requires 32-byte Ed25519 seed or 48-byte PKCS#8 DER" {})))
         eff-tier (if (contains? security-tiers tier) tier :ephemeral-memory)
         pub-raw (seed->raw-pubkey-bytes seed)
         pub-hex (str/lower-case (fressian/bytes->hex pub-raw))
         pkcs8 (seed->pkcs8-bytes seed)
         x-kp (sealed/x25519-keypair-from-seed seed)
         dsa-seed (or mldsa65-seed-bytes
                      (sealed/hkdf-sha256 seed
                                          nil
                                          (fressian/utf8->bytes "bitecho-bip047-mldsa65-seed-v2")
                                          32))
         dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)
         _ (when-not (:ok? dsa-kp)
             (throw (ex-info "make-hybrid-software-key-provider ML-DSA-65 keygen failed" dsa-kp)))
         hyb-pk {:sig-alg :hybrid-ed25519-mldsa65
                 :ed25519-pk pub-raw
                 :mldsa65-pk (:public-key dsa-kp)}
         hyb-sk {:sig-alg :hybrid-ed25519-mldsa65
                 :ed25519-sk pkcs8
                 :mldsa65-sk (:private-key dsa-kp)}
         acct (pqc/compute-account-id hyb-pk crypto/sha256)]
     (reify
       IKeyProvider
       (public-key [_] pub-hex)
       (public-key-bytes [_] pub-raw)
       (sign [_ message-bytes]
         (crypto/sign pkcs8 message-bytes))
       (x25519-agree [_ peer-x25519-pubkey-bytes]
         (sealed/x25519-shared-secret (:private x-kp) peer-x25519-pubkey-bytes))
       (derive-domain-key [_ domain-context]
         (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-key-provider-v1")
                             seed
                             (fressian/utf8->bytes (str (or domain-context "default")))
                             32))
       (security-tier [_] eff-tier)
       IAsyncKeyProvider
       (sign-async [_ message-bytes]
         #?(:clj (crypto/sign pkcs8 message-bytes)
            :cljs (js/Promise.resolve (crypto/sign pkcs8 message-bytes))))
       IHybridKeyProvider
       (sig-alg [_] :hybrid-ed25519-mldsa65)
       (hybrid-public-key [_] hyb-pk)
       (account-id [_] acct)
       (sign-hybrid [_ message-bytes]
         (pqc/hybrid-sign hyb-sk message-bytes crypto/sign))))))

;; =============================================================================
;; BIP B Phase 1b: Static Hybrid KEM Keys (`X25519 + ML-KEM-768`) Keystore Lifecycle
;; =============================================================================

(defn generate-fresh-kem-keys-metadata
  "Pure Sans-IO helper (`BIP B §3`) that generates independent 32-byte X25519 + 64-byte ML-KEM-768
   seeds (NEVER derived from Ed25519 or ML-DSA-65 seeds), validates the normalized public `:kem-keys`
   map (`sb/normalize-kem-keys-input`), and returns `{:ok? true :kem-keys :member-keys :metadata-patch}`."
  ([]
   (generate-fresh-kem-keys-metadata {}))
  ([{:keys [x25519-seed-bytes mlkem768-seed-bytes kem-seq]}]
   (let [kseq (if (nil? kem-seq) 1 kem-seq)
         x-seed (or x25519-seed-bytes (crypto/random-bytes 32))
         m-seed (or mlkem768-seed-bytes (crypto/random-bytes 64))]
     (cond
       (not (and (integer? kseq) (pos? (long kseq))))
       {:ok? false
        :error :invalid-kem-seq
        :diagnose {:fx/type :fx/diagnose :reason :invalid-kem-seq}}

       (not= 32 (fressian/count-bytes x-seed))
       {:ok? false
        :error :invalid-x25519-seed
        :diagnose {:fx/type :fx/diagnose :reason :invalid-x25519-seed}}

       (not= 64 (fressian/count-bytes m-seed))
       {:ok? false
        :error :invalid-mlkem768-seed
        :diagnose {:fx/type :fx/diagnose :reason :invalid-mlkem768-seed}}

       :else
       (let [x-kp (sealed/x25519-keypair-from-seed x-seed)
             m-kp (pqc/mlkem768-keygen-deterministic m-seed)]
         (if-not (and (map? x-kp) (:public x-kp) (:private x-kp)
                      (true? (:ok? m-kp)) (:public-key m-kp) (:private-key m-kp))
           {:ok? false
            :error :kem-keygen-failed
            :diagnose {:fx/type :fx/diagnose :reason :kem-keygen-failed}}
           (let [raw-kem {:kem/seq (long kseq)
                          :kem/alg sb/hybrid-kem-keys-alg
                          :x25519-pub (:public x-kp)
                          :mlkem768-ek (:public-key m-kp)}
                 vk (sb/normalize-kem-keys-input raw-kem)]
             (if-not (:ok? vk)
               vk
               (let [kem-pub (:kem-keys vk)
                     pub-digest (str/lower-case
                                 (fressian/bytes->hex
                                  (crypto/sha256 (fressian/encode-canonical kem-pub))))
                     x-hex (str/lower-case (fressian/bytes->hex x-seed))
                     m-hex (str/lower-case (fressian/bytes->hex m-seed))]
                 {:ok? true
                  :kem-keys kem-pub
                  :x25519-keypair x-kp
                  :mlkem768-keypair m-kp
                  :member-keys {:kem/seq (long kseq)
                                :x25519-pub (:public x-kp)
                                :x25519-priv (:private x-kp)
                                :mlkem768-ek (:public-key m-kp)
                                :mlkem768-dk (:private-key m-kp)}
                  :metadata-patch {:kem-seq (long kseq)
                                   :kem-alg sb/hybrid-kem-keys-alg
                                   :x25519-seed-hex x-hex
                                   :mlkem768-seed-hex m-hex
                                   :kem-keys-pub-sha256 pub-digest}})))))))))

(defn open-keystore-kem-keys
  "Reconstructs and verifies static hybrid `:kem-keys` and `:member-keys` from `(:metadata opened-ks)`.
   Returns `{:ok? true :present? false}` if no KEM keys are stored yet (backwards-compatible),
   `{:ok? true :present? true :kem-keys :member-keys ...}` on match, or fail-closed `{:ok? false :error ...}`."
  ([opened-ks]
   (open-keystore-kem-keys opened-ks nil))
  ([opened-ks kem-provider]
   (let [meta-m (:metadata opened-ks)
         x-hex (:x25519-seed-hex meta-m)
         m-hex (:mlkem768-seed-hex meta-m)
         stored-seq (:kem-seq meta-m)
         stored-digest (:kem-keys-pub-sha256 meta-m)
         any-present? (or (not (str/blank? (str (or x-hex ""))))
                          (not (str/blank? (str (or m-hex ""))))
                          (some? stored-seq)
                          (not (str/blank? (str (or stored-digest "")))))]
     (if-not any-present?
       {:ok? true :present? false}
       (let [x-bytes (try (fressian/hex->bytes (str x-hex)) (catch #?(:clj Exception :cljs :default) _ nil))
             m-bytes (try (fressian/hex->bytes (str m-hex)) (catch #?(:clj Exception :cljs :default) _ nil))]
         (cond
           (or (str/blank? (str (or x-hex "")))
               (str/blank? (str (or m-hex "")))
               (nil? x-bytes) (not= 32 (fressian/count-bytes x-bytes))
               (nil? m-bytes) (not= 64 (fressian/count-bytes m-bytes)))
           {:ok? false :error :invalid-kem-seeds}

           (and (some? stored-seq) (not (and (integer? stored-seq) (pos? (long stored-seq)))))
           {:ok? false :error :invalid-kem-seq}

           :else
           (let [kseq (long (or stored-seq 1))
                 rebuilt (generate-fresh-kem-keys-metadata
                          {:x25519-seed-bytes x-bytes
                           :mlkem768-seed-bytes m-bytes
                           :kem-seq kseq
                           :kem-provider kem-provider})]
             (if-not (:ok? rebuilt)
               rebuilt
               (let [actual-digest (get-in rebuilt [:metadata-patch :kem-keys-pub-sha256])]
                 (if (and (string? stored-digest)
                          (not= (str/lower-case stored-digest) actual-digest))
                   {:ok? false
                    :error :kem-keys-digest-mismatch
                    :expected stored-digest
                    :actual actual-digest}
                   {:ok? true
                    :present? true
                    :kem-keys (:kem-keys rebuilt)
                    :member-keys (:member-keys rebuilt)
                    :x25519-keypair (:x25519-keypair rebuilt)
                    :mlkem768-keypair (:mlkem768-keypair rebuilt)}))))))))))

(defn provision-keystore-kem-keys
  "Pure idempotent static hybrid KEM provisioning / monotonic rotation helper over `keystore.enc.edn`.
   Unlocks `keystore-map` with `passphrase`, preserves all existing Ed25519/ML-DSA-65/TLS metadata,
   and skips re-sealing if already provisioned unless `:rotate? true` is passed."
  ([opts]
   (provision-keystore-kem-keys opts (pqc/default-mlkem768-provider)))
  ([{:keys [keystore-map passphrase iterations x25519-seed-bytes mlkem768-seed-bytes kem-seq rotate? now-ms]} kem-provider]
   (let [opened (open-keystore-edn keystore-map passphrase)]
     (if-not (:ok? opened)
       {:ok? false
        :error :keystore-unlock-failed
        :diagnose {:fx/type :fx/diagnose
                   :reason :keystore-unlock-failed
                   :detail (:error opened)}}
       (let [existing (open-keystore-kem-keys opened kem-provider)]
         (if-not (:ok? existing)
           {:ok? false
            :error (:error existing)
            :diagnose {:fx/type :fx/diagnose
                       :reason (:error existing)}}
           (if (and (some? kem-seq) (or (not (integer? kem-seq)) (not (pos? (long kem-seq)))))
             {:ok? false
              :error :invalid-kem-seq}
             (if (and (:present? existing) (not rotate?))
               {:ok? true
                :modified? false
                :already-provisioned? true
                :ed25519-pubkey-hex (:pubkey opened)
                :kem-keys (:kem-keys existing)
                :member-keys (:member-keys existing)
                :keystore-map keystore-map}
               (let [cur-seq (when (:present? existing)
                               (long (get-in existing [:kem-keys :kem/seq] 0)))]
                 (if (and (:present? existing)
                          (some? kem-seq)
                          (<= (long kem-seq) cur-seq))
                   {:ok? false
                    :error :invalid-kem-seq}
                   (let [next-seq (if (some? kem-seq)
                                    (long kem-seq)
                                    (if (:present? existing)
                                      (inc cur-seq)
                                      1))
                         fresh (generate-fresh-kem-keys-metadata
                                {:x25519-seed-bytes x25519-seed-bytes
                                 :mlkem768-seed-bytes mlkem768-seed-bytes
                                 :kem-seq next-seq
                                 :kem-provider kem-provider})]
                     (if-not (:ok? fresh)
                       {:ok? false
                        :error (:error fresh)
                        :diagnose (or (:diagnose fresh) {:fx/type :fx/diagnose :reason (:error fresh)})}
                       (let [iters (long (or iterations
                                             (get-in keystore-map [:kdf :iterations])
                                             min-kdf-iterations))
                             eff-meta (merge (or (:metadata opened) {}) (:metadata-patch fresh))
                             new-ks (seal-keystore-edn
                                     {:pubkey (:pubkey opened)
                                      :seed-bytes (:seed-bytes opened)
                                      :passphrase passphrase
                                      :iterations iters
                                      :created-ms (or (:created-ms opened) now-ms 0)
                                      :metadata eff-meta})
                             verify-open (open-keystore-edn new-ks passphrase)
                             verify-kem (when (:ok? verify-open)
                                          (open-keystore-kem-keys verify-open kem-provider))]
                         (if-not (and (:ok? verify-open)
                                      (:ok? verify-kem)
                                      (:present? verify-kem)
                                      (= (:kem-keys fresh) (:kem-keys verify-kem)))
                           {:ok? false
                            :error :keystore-kem-verify-failed
                            :diagnose {:fx/type :fx/diagnose :reason :keystore-kem-verify-failed}}
                           {:ok? true
                            :modified? true
                            :already-provisioned? false
                            :ed25519-pubkey-hex (:pubkey opened)
                            :kem-keys (:kem-keys fresh)
                            :member-keys (:member-keys fresh)
                            :keystore-map new-ks}))))))))))))))

(defn derive-deterministic-kem-keys-from-provider
  "FOLLOWUP-BROWSER-KEM-PROVISIONING-AND-UNLOCK (Pure Sans-IO):
   Deterministically derives static hybrid X25519 + ML-KEM-768 keys from an unlocked
   `IKeyProvider` via `(derive-domain-key key-provider \"bitecho-kem-seed-v1\")` so
   browser seats (including YubiKey WebAuthn PRF and non-extractable WebCrypto) can
   provision, rotate, and re-hydrate in-memory `:member-keys` on unlock with ZERO
   private KEM material ever persisted to IndexedDB/localStorage.
   - Fails closed with counted `:diagnose` when `key-provider` is nil/locked
     (`:hardware-unlock-required`), domain seed is < 32 bytes (`:kem-seed-missing`),
     or `:kem-seq` is non-positive / non-monotonic (`:invalid-kem-seq`).
   - When `existing-kem-keys` is present and `(not rotate?)`, deterministically
     re-hydrates `:member-keys` for the existing `:kem/seq` (`:modified? false`,
     `:already-provisioned? true`) and verifies the derived public keys match."
  [{:keys [key-provider member-id kem-seq existing-kem-keys rotate? kem-provider]}]
  (let [norm-existing (when (map? existing-kem-keys)
                        (let [n (sb/normalize-kem-keys-input existing-kem-keys)]
                          (when (:ok? n) (:kem-keys n))))
        cur-seq (when norm-existing (long (:kem/seq norm-existing)))
        rot? (boolean rotate?)]
    (cond
      (nil? key-provider)
      {:ok? false
       :error :hardware-unlock-required
       :diagnose {:fx/type :fx/diagnose :reason :hardware-unlock-required}}

      (and (some? kem-seq) (or (not (integer? kem-seq)) (not (pos? (long kem-seq)))))
      {:ok? false
       :error :invalid-kem-seq
       :diagnose {:fx/type :fx/diagnose :reason :invalid-kem-seq}}

      (and norm-existing rot? (some? kem-seq) (<= (long kem-seq) cur-seq))
      {:ok? false
       :error :invalid-kem-seq
       :diagnose {:fx/type :fx/diagnose :reason :invalid-kem-seq :current-seq cur-seq :requested-seq (long kem-seq)}}

      :else
      (let [domain-key (derive-domain-key key-provider "bitecho-kem-seed-v1")]
        (cond
          (and (map? domain-key) (false? (:ok? domain-key)))
          (let [err (or (:error domain-key) :hardware-unlock-required)]
            {:ok? false
             :error err
             :diagnose {:fx/type :fx/diagnose :reason err}})

          (or (nil? domain-key)
              (not (fressian/bytes? domain-key))
              (< (fressian/count-bytes domain-key) 32))
          {:ok? false
           :error :kem-seed-missing
           :diagnose {:fx/type :fx/diagnose :reason :kem-seed-missing}}

          :else
          (let [idempotent? (boolean (and norm-existing (not rot?)))
                target-seq (cond
                             idempotent? cur-seq
                             (some? kem-seq) (long kem-seq)
                             norm-existing (inc cur-seq)
                             :else 1)
                x-seed (crypto/sha256
                        (fressian/concat-bytes
                         (fressian/utf8->bytes (str "bitecho-kem-x25519-v1:" target-seq ":"))
                         domain-key))
                m-d (crypto/sha256
                     (fressian/concat-bytes
                      (fressian/utf8->bytes (str "bitecho-kem-mlkem768-d-v1:" target-seq ":"))
                      domain-key))
                m-z (crypto/sha256
                     (fressian/concat-bytes
                      (fressian/utf8->bytes (str "bitecho-kem-mlkem768-z-v1:" target-seq ":"))
                      domain-key))
                m-seed (fressian/concat-bytes m-d m-z)
                fresh (generate-fresh-kem-keys-metadata
                       {:x25519-seed-bytes x-seed
                        :mlkem768-seed-bytes m-seed
                        :kem-seq target-seq
                        :kem-provider kem-provider})]
            (if-not (:ok? fresh)
              {:ok? false
               :error (:error fresh)
               :diagnose (or (:diagnose fresh) {:fx/type :fx/diagnose :reason (:error fresh)})}
              (if (and idempotent? (not= (:kem-keys fresh) norm-existing))
                {:ok? false
                 :error :kem-keys-mismatch
                 :diagnose {:fx/type :fx/diagnose :reason :kem-keys-mismatch :kem-seq target-seq}}
                (let [eff-member-id (let [raw-id (or member-id
                                                     (when-let [pk (public-key key-provider)]
                                                       (pubkey-hex->spki-hex pk)))]
                                      (when (schema/non-blank-str? raw-id)
                                        (str/lower-case (str/trim raw-id))))
                      mkeys (cond-> (:member-keys fresh)
                              eff-member-id (assoc :member-id eff-member-id))]
                  {:ok? true
                   :modified? (not idempotent?)
                   :already-provisioned? idempotent?
                   :rotated? (boolean (and rot? (some? cur-seq)))
                   :kem-keys (:kem-keys fresh)
                   :member-keys mkeys})))))))))

;; =============================================================================
;; BIP-050 Wave 1b: Isolated [:archival-keyboxes] in Encrypted keystore.enc.edn
;; =============================================================================

(defn- normalize-archival-subnet-id [s]
  (when (schema/non-blank-str? s)
    (str/lower-case (str/trim s))))

(defn load-archival-keyboxes
  "Extracts verified archival epoch master keys from an already-opened `keystore.enc.edn` map.
   Returns `{norm-subnet {epoch-long {:epoch-master-key <32B> :bundle-cid <cid-or-nil>}}}`."
  [opened-ks]
  (let [raw (get-in opened-ks [:metadata :archival-keyboxes])]
    (if-not (map? raw)
      {}
      (reduce-kv
       (fn [acc sub ep-map]
         (let [norm-sub (normalize-archival-subnet-id sub)]
           (if-not (and norm-sub (map? ep-map))
             acc
             (let [entries (reduce-kv
                            (fn [m ep v]
                              (let [ep-n (when (integer? ep) (long ep))
                                    hex-k (cond
                                            (string? v) v
                                            (map? v) (:epoch-master-key-hex v)
                                            :else nil)
                                    raw-bytes (cond
                                                (and (map? v) (fressian/bytes? (:epoch-master-key v)))
                                                (:epoch-master-key v)

                                                (and (string? hex-k) (= 64 (count (str/trim hex-k)))
                                                     (re-matches #"[0-9a-fA-F]{64}" (str/trim hex-k)))
                                                (fressian/hex->bytes (str/lower-case (str/trim hex-k)))

                                                :else nil)]
                                (if (and ep-n (pos? ep-n) (fressian/bytes? raw-bytes) (= 32 (fressian/count-bytes raw-bytes)))
                                  (assoc m ep-n (cond-> {:epoch-master-key raw-bytes}
                                                  (string? (:bundle-cid v)) (assoc :bundle-cid (:bundle-cid v))))
                                  m)))
                            {}
                            ep-map)]
               (if (seq entries)
                 (assoc acc norm-sub entries)
                 acc)))))
       {}
       raw))))

(defn store-archival-keybox
  "Pure Sans-IO helper persisting an authorized archival epoch keybox into encrypted
   `keystore.enc.edn` (`[:metadata :archival-keyboxes norm-sub ep-k]`), preserving all
   identity/ML-DSA-65/KEM keys inside the keystore and verifying round-trip decryption.
   NEVER writes archival keys into `state.fressian` or IndexedDB."
  [keystore-map passphrase {:keys [subnet-id key-epoch epoch-master-key bundle-cid now-ms iterations]}]
  (let [norm-sub (normalize-archival-subnet-id subnet-id)
        ep-n (when (integer? key-epoch) (long key-epoch))]
    (cond
      (or (nil? norm-sub) (nil? ep-n) (not (pos? ep-n))
          (not (fressian/bytes? epoch-master-key))
          (not= 32 (fressian/count-bytes epoch-master-key)))
      {:ok? false
       :error :invalid-archival-keybox
       :diagnose {:fx/type :fx/diagnose :reason :invalid-archival-keybox}}

      :else
      (let [opened (open-keystore-edn keystore-map passphrase)]
        (if-not (:ok? opened)
          {:ok? false
           :error (or (:error opened) :invalid-passphrase-or-corrupt)
           :diagnose {:fx/type :fx/diagnose :reason :keystore-unlock-failed}}
          (let [prev-meta (or (:metadata opened) {})
                mk-hex (str/lower-case (fressian/bytes->hex epoch-master-key))
                entry (cond-> {:epoch-master-key-hex mk-hex}
                        (string? bundle-cid) (assoc :bundle-cid (str/lower-case (str/trim bundle-cid))))
                next-meta (assoc-in prev-meta [:archival-keyboxes norm-sub ep-n] entry)
                iters (long (or iterations
                                (get-in keystore-map [:kdf :iterations])
                                min-kdf-iterations))
                new-ks (seal-keystore-edn
                        {:pubkey (:pubkey opened)
                         :seed-bytes (:seed-bytes opened)
                         :passphrase passphrase
                         :iterations iters
                         :created-ms (or (:created-ms opened) now-ms 0)
                         :metadata next-meta})
                verify-open (open-keystore-edn new-ks passphrase)
                loaded (when (:ok? verify-open) (load-archival-keyboxes verify-open))]
            (if-not (and (:ok? verify-open)
                         (= mk-hex (some-> (get-in loaded [norm-sub ep-n :epoch-master-key])
                                           fressian/bytes->hex
                                           str/lower-case)))
              {:ok? false
               :error :keystore-archival-verify-failed
               :diagnose {:fx/type :fx/diagnose :reason :keystore-archival-verify-failed}}
              {:ok? true
               :subnet-id norm-sub
               :key-epoch ep-n
               :keystore new-ks
               :archival-keyboxes loaded})))))))

;; =============================================================================
;; Pure Keystore Unlock, Ephemeral PQC/KEM & DTLS/ICE Helpers (BIP-081 W2)
;; =============================================================================

(defn unlock-encrypted-keystore-map
  "Pure fail-closed unlock & PQC/KEM hydration of a parsed `keystore.enc.edn` map.
   Returns `{:ok? true :key-provider ... :keystore-security-tier :encrypted-keystore-0600 ...}`
   or `{:ok? false :error ... :detail ... :diagnostics [...]}`."
  [ks-map passphrase]
  (let [fail (fn [err det] {:ok? false :error err :detail det
                            :diagnostics [{:fx/type :fx/diagnose :reason err :detail det}]})]
    (if (str/blank? (str passphrase))
      (fail :keystore-unlock-failed :missing-passphrase)
      (let [opened (open-keystore-edn ks-map passphrase)]
        (if-not (:ok? opened)
          (fail :keystore-unlock-failed (or (:error opened) :invalid-passphrase-or-corrupt))
          (let [mldsa-res (open-keystore-mldsa65 opened)
                kem-res (when (:ok? mldsa-res) (open-keystore-kem-keys opened))]
            (cond
              (not (:ok? mldsa-res)) (fail :mldsa65-keystore-corrupt (or (:error mldsa-res) :invalid-mldsa65))
              (not (:ok? kem-res)) (fail :keystore-unlock-failed (or (:error kem-res) :invalid-kem-seeds))
              :else
              (let [seed (:seed-bytes opened)
                    provider (make-memory-key-provider seed :encrypted-keystore-0600)
                    kp-map (crypto/pure-ed25519-keypair seed)
                    arch-kboxes (load-archival-keyboxes opened)]
                (cond-> {:ok? true :opened opened :seed-bytes seed :key-provider provider
                         :keystore-security-tier :encrypted-keystore-0600
                         :raw-pubkey-hex (public-key provider)
                         :pubkey-hex (str/lower-case (fressian/bytes->hex (:public kp-map)))
                         :privkey-hex (str/lower-case (fressian/bytes->hex (:private kp-map)))
                         :pubkey-bytes (:public kp-map) :privkey-bytes (:private kp-map)
                         :keypair kp-map :metadata (:metadata opened)
                         :mldsa65-res mldsa-res :kem-res kem-res
                         :sig-alg (if (:present? mldsa-res) "mldsa65" "ed25519")}
                  (:present? mldsa-res)
                  (assoc :principal-id (:principal-id mldsa-res)
                         :mldsa65-pk-hex (:pk-hex mldsa-res)
                         :mldsa65-privkey-bytes (:private-key mldsa-res)
                         :mldsa65-keypair (select-keys mldsa-res [:public-key :private-key :pk-hex :principal-id :kdesc]))
                  (:present? kem-res)
                  (assoc :kem-keys (:kem-keys kem-res) :kem-member-keys (:member-keys kem-res))
                  (seq arch-kboxes)
                  (assoc :archival-keyboxes arch-kboxes))))))))))

(defn generate-ephemeral-pqc-and-kem
  "Pure Sans-IO helper (`L-GB-1`) generating fresh in-memory ML-DSA-65 + hybrid KEM keys
   on `:ephemeral-memory` or fresh encrypted keystore birth (zero disk writes). Fails closed on error."
  ([] (generate-ephemeral-pqc-and-kem {}))
  ([opts]
   (let [p (generate-fresh-mldsa65-metadata (select-keys opts [:mldsa65-seed-bytes]))
         k (when (:ok? p)
             (generate-fresh-kem-keys-metadata (select-keys opts [:x25519-seed-bytes :mlkem768-seed-bytes :kem-seq])))
         fail (fn [r d]
                {:ok? false :error (or (:error r) d)
                 :diagnostics [(or (:diagnose r) {:fx/type :fx/diagnose :reason d})]})]
     (cond
       (not (:ok? p)) (fail p :mldsa65-keygen-failed)
       (not (:ok? k)) (fail k :kem-keygen-failed)
       :else
       {:ok? true
        :metadata-patch (merge (:metadata-patch p) (:metadata-patch k))
        :pqc-live {:principal-id (:principal-id p) :sig-alg (:sig-alg p)
                   :mldsa65-pk-hex (:pk-hex p) :mldsa65-privkey-bytes (:private-key p)}
        :mldsa65-keypair {:public-key (:public-key p) :private-key (:private-key p)
                          :pk-hex (:pk-hex p) :principal-id (:principal-id p)
                          :kdesc {:alg :mldsa65 :pk-bytes (:public-key p)}}
        :kem-live {:kem-keys (:kem-keys k) :kem-member-keys (:member-keys k)}}))))

(defn valid-ice-creds?
  "True iff `ice` is a map with non-blank `:ufrag` and `:pwd` strings."
  [ice]
  (boolean (and (map? ice) (schema/non-blank-str? (:ufrag ice)) (schema/non-blank-str? (:pwd ice)))))

(defn resolve-persisted-ice-creds
  "Extracts valid ICE credentials from a combined identity/metadata map, or nil."
  [m]
  (let [c (or (:ice-creds m) (when (and (:ice-ufrag m) (:ice-pwd m)) {:ufrag (:ice-ufrag m) :pwd (:ice-pwd m)}))]
    (when (valid-ice-creds? c) c)))

(defn resolve-dtls-and-ice
  "Resolves DTLS cert/key/fingerprint and ICE credentials from `persisted-map`,
   generating fresh values via injected `generate-cert!` / `generate-ice-creds!` when missing."
  [persisted-map {:keys [normalize-fingerprint generate-cert! generate-ice-creds!]}]
  (let [src (if (every? #(string? (get persisted-map %)) [:cert-pem :key-pem :fingerprint])
              persisted-map (generate-cert!))
        fp (normalize-fingerprint (:fingerprint src))]
    {:cert-pem (:cert-pem src) :key-pem (:key-pem src) :fingerprint fp
     :ice-creds (or (resolve-persisted-ice-creds persisted-map) (generate-ice-creds! fp))
     :cert-data {:cert (:cert-pem src) :key (:key-pem src) :fingerprint fp}}))

