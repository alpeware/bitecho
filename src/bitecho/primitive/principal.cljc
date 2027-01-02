(ns bitecho.primitive.principal
  "Wave 1 / Part 1: Pure Sans-IO Principal-ID Decoupling authority (`.cljc`).
   Decouples fixed-width 32-byte Principal IDs (`echp1...`, 63-char Bech32m) from
   signing key material (`:ed25519`, `:hybrid-ed25519-mldsa65`, `:mldsa65`, `:multisig-mldsa65`),
   consolidating identity parsing, SPKI stripping, self-certifying proof verification,
   and rotation-continuity records."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Constants & Domain Separation
;; =============================================================================

(def ^{:doc "Domain-separation prefix for all v1 Principal IDs."}
  pid-domain-prefix "bitecho-pid-v1|")

(def ^{:doc "Domain-separation prefix for §2.4 identity rotation-continuity records."}
  rotation-domain-prefix "bitecho-pid-rotate-v1|")

(def ^{:doc "12-byte X.509 SPKI ASN.1 DER prefix for Ed25519."}
  ed25519-spki-prefix-hex pqc/ed25519-spki-prefix-hex)

(def ^{:doc "Algorithm tag bytes for v1 Principal ID derivation."}
  alg-tags
  {:ed25519 0x01
   :hybrid-ed25519-mldsa65 0x02
   :mldsa65 0x03
   :multisig-mldsa65 0x04})

(def ^{:doc "Post-quantum signer algorithms satisfying `:require-pqc-identity? true` (excludes classical-only `:ed25519`)."}
  pqc-signer-algs
  #{:mldsa65 :multisig-mldsa65 :hybrid-ed25519-mldsa65})

(defn pqc-signer-alg?
  "Returns true iff `alg` is a post-quantum signer algorithm (rejecting classical `:ed25519`)."
  [alg]
  (contains? pqc-signer-algs alg))

(def ^{:doc "Maximum members permitted in a `0x04` `:multisig-mldsa65` descriptor."}
  max-multisig-members 64)

(def ^{:doc "Permitted proof signing/verification contexts for cross-context replay prevention."}
  valid-proof-contexts
  #{:tx :pointer :dac :vote :rotate :grant :rpc :record :gossip :session :consensus :cas})

(def ^{:doc "Domain-separation prefix for context-bound proofs."}
  context-domain-prefix "bitecho-ctx-v1|")

(def ^:private ed25519-spki-prefix-bytes (fressian/hex->bytes ed25519-spki-prefix-hex))
(def ^:private mldsa65-spki-prefix-bytes (fressian/hex->bytes pqc/mldsa65-spki-prefix-hex))
(def ^:private pid-domain-bytes (fressian/utf8->bytes pid-domain-prefix))

;; =============================================================================
;; 2. Portable Byte Utilities (Zero External IO)
;; =============================================================================

(defn- bytes-prefix=?
  [bs prefix]
  (let [plen (fressian/count-bytes prefix)]
    (and (>= (fressian/count-bytes bs) plen)
         (loop [i 0]
           (cond
             (>= i plen) true
             (not= (fressian/byte-at bs i) (fressian/byte-at prefix i)) false
             :else (recur (inc i)))))))

(defn- constant-time-str=
  [a b]
  (and (string? a)
       (string? b)
       (= (count a) (count b))
       (zero? (reduce bit-or 0 (map #(bit-xor (int %1) (int %2)) a b)))))

(defn coerce-sig-bytes
  "Coerces a signature value to raw bytes (`byte[]`/`Uint8Array`), accepting either
   raw `fressian/bytes?` or a non-empty even-length `[0-9a-fA-F]+` hex string.
   Returns `nil` for any malformed, empty, odd-length, non-hex, or unsupported value."
  [sig]
  (cond
    (fressian/bytes? sig)
    sig

    (and (string? sig)
         (pos? (count sig))
         (even? (count sig))
         (re-matches #"[0-9a-fA-F]+" sig))
    (fressian/hex->bytes (str/lower-case sig))

    :else
    nil))

;; =============================================================================
;; 3. SPKI Stripping (`Ed25519` 44 B -> 32 B, `ML-DSA-65` 1,974 B -> 1,952 B)
;; =============================================================================

(defn strip-ed25519-spki
  "Extracts raw 32-byte Ed25519 public key from raw 32 B, SPKI 44 B, or hex string."
  [pk]
  (let [bs (cond
             (fressian/bytes? pk) pk
             (and (string? pk)
                  (let [s (str/trim pk)]
                    (and (contains? #{64 88} (count s))
                         (re-matches #"[0-9a-fA-F]+" s))))
             (fressian/hex->bytes (str/lower-case (str/trim pk)))
             :else nil)]
    (if-not bs
      (schema/fail-diag :invalid-ed25519-key {:type (type pk)})
      (let [n (fressian/count-bytes bs)]
        (cond
          (= n pqc/ed25519-pk-bytes)
          {:ok? true :bytes bs}

          (and (= n 44) (bytes-prefix=? bs ed25519-spki-prefix-bytes))
          {:ok? true :bytes (fressian/slice-bytes bs 12 44)}

          :else
          (schema/fail-diag :invalid-ed25519-spki {:length n}))))))

(defn strip-mldsa65-spki
  "Extracts raw 1,952-byte FIPS 204 ML-DSA-65 public key from raw 1,952 B,
   SPKI 1,974 B (OID 2.16.840.1.101.3.4.3.18), or hex string."
  [pk]
  (let [bs (cond
             (fressian/bytes? pk) pk
             (and (string? pk)
                  (let [s (str/trim pk)]
                    (and (contains? #{(* 2 pqc/mldsa65-pk-bytes)
                                      (* 2 pqc/mldsa65-spki-pk-bytes)} (count s))
                         (re-matches #"[0-9a-fA-F]+" s))))
             (fressian/hex->bytes (str/lower-case (str/trim pk)))
             :else nil)]
    (if-not bs
      (schema/fail-diag :invalid-mldsa65-key {:type (type pk)})
      (let [n (fressian/count-bytes bs)]
        (cond
          (= n pqc/mldsa65-pk-bytes)
          {:ok? true :bytes bs}

          (and (= n pqc/mldsa65-spki-pk-bytes) (bytes-prefix=? bs mldsa65-spki-prefix-bytes))
          {:ok? true :bytes (fressian/slice-bytes bs 22 pqc/mldsa65-spki-pk-bytes)}

          :else
          (schema/fail-diag :invalid-mldsa65-spki {:length n}))))))

;; =============================================================================
;; 4. Canonical `0x04` Multisig Framing & Principal-ID Derivation
;; =============================================================================

(defn- member->32b
  [m]
  (cond
    (string? m)
    (let [r (crypto/bech32m->principal m)]
      (if (:ok? r) r (schema/fail-diag :invalid-multisig-member {:member m :cause (:error r)})))

    (and (fressian/bytes? m) (= crypto/principal-byte-len (fressian/count-bytes m)))
    {:ok? true :bytes m}

    :else
    (schema/fail-diag :invalid-multisig-member {:type (type m)})))

(defn encode-multisig-canonical-bytes
  "Encodes a `0x04` `:multisig-mldsa65` descriptor into deterministic canonical bytes (Axiom M1):
   `version_u8 (0x01) || threshold_u16_be || member_count_u16_be || sorted_unique_32B_member_pids...`."
  [{:keys [version threshold members]}]
  (cond
    (not= 1 version)
    (schema/fail-diag :invalid-multisig-version {:version version})

    (or (not (integer? threshold)) (< threshold 1))
    (schema/fail-diag :invalid-multisig-threshold {:threshold threshold})

    (or (not (sequential? members)) (empty? members) (> (count members) max-multisig-members))
    (schema/fail-diag :invalid-multisig-members {:count (when (sequential? members) (count members))})

    (> threshold (count members))
    (schema/fail-diag :invalid-multisig-threshold {:threshold threshold :member-count (count members)})

    :else
    (let [decoded (mapv member->32b members)
          first-err (first (remove :ok? decoded))]
      (if first-err
        first-err
        (let [raw-list (mapv :bytes decoded)
              sorted-list (vec (sort fressian/byte-array-compare raw-list))
              unique-hexes (set (map fressian/bytes->hex sorted-list))]
          (if (not= (count unique-hexes) (count sorted-list))
            (schema/fail-diag :duplicate-multisig-member {:member-count (count sorted-list)
                                                          :unique-count (count unique-hexes)})
            (let [n (count sorted-list)
                  hdr (fressian/to-byte-array [0x01
                                               (bit-and (unsigned-bit-shift-right threshold 8) 0xFF)
                                               (bit-and threshold 0xFF)
                                               (bit-and (unsigned-bit-shift-right n 8) 0xFF)
                                               (bit-and n 0xFF)])]
              {:ok? true
               :bytes (apply fressian/concat-bytes (cons hdr sorted-list))
               :sorted-member-pids (mapv #(:principal-id (crypto/principal->bech32m %)) sorted-list)})))))))

(defn derive-principal-id
  "Derives a canonical v1 Principal ID (`echp1...`, 63 chars) from `alg` and `pk-or-desc`:
   `SHA-256(\"bitecho-pid-v1|\" || alg_tag_u8 || canonical_pk_bytes)`."
  ([alg pk-or-desc]
   (derive-principal-id alg pk-or-desc crypto/sha256))
  ([alg pk-or-desc sha256-fn]
   (let [tag (get alg-tags alg)]
     (if-not tag
       (schema/fail-diag :unsupported-principal-alg {:alg alg})
       (let [canon (case alg
                     :ed25519
                     (strip-ed25519-spki pk-or-desc)

                     :mldsa65
                     (strip-mldsa65-spki pk-or-desc)

                     :hybrid-ed25519-mldsa65
                     (if-not (map? pk-or-desc)
                       (schema/fail-diag :invalid-hybrid-key)
                       (let [ed (strip-ed25519-spki (:ed25519-pk pk-or-desc))
                             dsa (strip-mldsa65-spki (:mldsa65-pk pk-or-desc))]
                         (cond
                           (not (:ok? ed)) ed
                           (not (:ok? dsa)) dsa
                           :else {:ok? true :bytes (apply fressian/concat-bytes [(:bytes ed) (:bytes dsa)])})))

                     :multisig-mldsa65
                     (if-not (map? pk-or-desc)
                       (schema/fail-diag :invalid-multisig-descriptor)
                       (encode-multisig-canonical-bytes pk-or-desc)))]
         (if-not (:ok? canon)
           canon
           (let [digest (sha256-fn (apply fressian/concat-bytes [pid-domain-bytes (fressian/to-byte-array [tag]) (:bytes canon)]))
                 enc (crypto/principal->bech32m digest)]
             (if-not (:ok? enc)
               enc
               (assoc enc :alg alg :alg-tag tag)))))))))

;; =============================================================================
;; 5. Unified N+1 Identity Normalizer (Replaces 12 Duplicated SPKI Normalizers)
;; =============================================================================

(defn normalize-id
  "Normalizes an identity string across the N+1 migration window:
   - v1 `echp1...` is always validated and returned as `{:ok? true :version :v1 :principal-id \"echp1...\" ...}`.
   - v0 `88-hex` Ed25519 SPKI or `ech1...` is rejected fail-closed by default (`:allow-v0? false`),
     and accepted ONLY when callers explicitly opt in with `{:allow-v0? true}`.
   - Bare `64-hex` is NEVER treated as a v1 Principal ID."
  ([id-str]
   (normalize-id id-str {:allow-v0? false}))
  ([id-str {:keys [allow-v0?] :or {allow-v0? false}}]
   (if-not (and (string? id-str) (not (str/blank? id-str)))
     (schema/fail-diag :invalid-principal-format {:input (type id-str)})
     (let [s (str/trim id-str)
           sl (str/lower-case s)]
       (cond
         ;; v1 Principal ID (`echp1...`)
         (str/starts-with? sl "echp1")
         (let [r (crypto/bech32m->principal s)]
           (if (:ok? r)
             (assoc r :version :v1)
             r))

         ;; v0 legacy Bech32m (`ech1...`)
         (str/starts-with? sl "ech1")
         (if-not allow-v0?
           (schema/fail-diag :legacy-v0-identity-rejected {:format :bech32m-v0})
           (let [dec (crypto/bech32m->pubkey sl)]
             (if (and dec (= "ech" (:hrp dec)) (= 64 (count (:hex dec))))
               {:ok? true
                :version :v0
                :principal-id (:spki-hex dec)
                :spki-hex (:spki-hex dec)
                :bech32m sl
                :bytes (:bytes dec)}
               (schema/fail-diag :invalid-v0-bech32m {:input s}))))

         ;; v0 legacy 88-hex Ed25519 SPKI
         (and (= 88 (count sl))
              (str/starts-with? sl ed25519-spki-prefix-hex)
              (re-matches #"[0-9a-f]{88}" sl))
         (if-not allow-v0?
           (schema/fail-diag :legacy-v0-identity-rejected {:format :spki-88-hex})
           {:ok? true
            :version :v0
            :principal-id sl
            :spki-hex sl
            :bech32m (crypto/pubkey->bech32m sl)
            :bytes (fressian/hex->bytes (subs sl 24))})

         :else
         (schema/fail-diag :invalid-principal-id {:length (count sl)}))))))

;; =============================================================================
;; 6. Self-Certifying Proof Signing & Verification (Context Domain-Separated)
;; =============================================================================

(defn build-mldsa65-multisig-descriptor
  "Constructs a `0x04` `:multisig-mldsa65` descriptor and derives its Principal ID directly
   from raw/SPKI ML-DSA-65 public keys (Twin Catch #2: guarantees every member is `0x03`)."
  ([threshold mldsa65-pubkeys]
   (build-mldsa65-multisig-descriptor threshold mldsa65-pubkeys crypto/sha256))
  ([threshold mldsa65-pubkeys sha256-fn]
   (if-not (and (sequential? mldsa65-pubkeys) (seq mldsa65-pubkeys))
     (schema/fail-diag :invalid-multisig-members {:count 0})
     (let [derived-members (mapv #(derive-principal-id :mldsa65 % sha256-fn) mldsa65-pubkeys)
           first-err (first (remove :ok? derived-members))]
       (if first-err
         first-err
         (let [desc {:version 1
                     :threshold threshold
                     :members (mapv :principal-id derived-members)}
               ms-res (derive-principal-id :multisig-mldsa65 desc sha256-fn)]
           (if-not (:ok? ms-res)
             ms-res
             (assoc ms-res :descriptor desc))))))))

(defn wrap-context-bytes
  "Applies optional domain separation `\"bitecho-ctx-v1|\" || context || \"|\" || msg-bytes`
   for `context` in `valid-proof-contexts` (`:tx`, `:pointer`, `:dac`, `:vote`, `:rotate`, `:grant`)."
  ([context msg-bytes]
   (wrap-context-bytes context msg-bytes {}))
  ([context msg-bytes {:keys [require-context?] :or {require-context? false}}]
   (cond
     (nil? context)
     (if require-context?
       (schema/fail-diag :missing-proof-context {:allowed valid-proof-contexts})
       {:ok? true :bytes msg-bytes})

     (not (contains? valid-proof-contexts context))
     (schema/fail-diag :invalid-proof-context {:context context :allowed valid-proof-contexts})

     :else
     {:ok? true
      :bytes (apply fressian/concat-bytes [(fressian/utf8->bytes (str context-domain-prefix (name context) "|"))
                                           msg-bytes])})))

(defn signing-bytes
  "Canonical P2 domain-separated Fressian encoding of `[domain-tag value]` (2-arity)
   or `[domain-tag net-uri value]` (3-arity).
   Fails closed with `:invalid-signing-domain` whenever `domain-tag` (or `net-uri`) is nil/blank."
  ([domain-tag value]
   (if (or (not (string? domain-tag)) (str/blank? domain-tag))
     (schema/fail-diag :invalid-signing-domain {:domain-tag domain-tag})
     {:ok? true
      :bytes (crypto/canonical-signing-bytes [domain-tag value])}))
  ([domain-tag net-uri value]
   (if (or (not (string? domain-tag)) (str/blank? domain-tag)
           (not (string? net-uri)) (str/blank? net-uri))
     (schema/fail-diag :invalid-signing-domain {:domain-tag domain-tag :net-uri net-uri})
     {:ok? true
      :bytes (crypto/canonical-signing-bytes [domain-tag net-uri value])})))

(defn sign-principal-proof
  "Produces a self-certifying proof map `{:principal-id :signer-alg :signer-pk :sig}`
   for `:ed25519`, `:hybrid-ed25519-mldsa65`, or `:mldsa65`.
   Optional `:context` (`:tx`, `:pointer`, `:dac`, `:vote`, `:rotate`) domain-separates signed bytes."
  ([signer msg-bytes]
   (sign-principal-proof signer msg-bytes (pqc/default-mldsa65-provider)))
  ([{:keys [signer-alg signer-pk signer-sk context]} msg-bytes dsa-provider]
   (let [ctx-res (wrap-context-bytes context msg-bytes)
         pid-res (when (:ok? ctx-res) (derive-principal-id signer-alg signer-pk))]
     (cond
       (not (:ok? ctx-res)) ctx-res
       (not (:ok? pid-res)) pid-res
       :else
       (let [pid (:principal-id pid-res)
             eff-msg (:bytes ctx-res)]
         (case signer-alg
           :ed25519
           (let [sig (crypto/sign signer-sk eff-msg)]
             {:ok? true
              :proof (cond-> {:principal-id pid
                              :signer-alg :ed25519
                              :signer-pk signer-pk
                              :sig sig}
                       context (assoc :context context))})

           :mldsa65
           (let [sres (pqc/mldsa65-sign dsa-provider signer-sk eff-msg)]
             (if-not (:ok? sres)
               sres
               {:ok? true
                :proof (cond-> {:principal-id pid
                                :signer-alg :mldsa65
                                :signer-pk signer-pk
                                :sig (:signature sres)}
                         context (assoc :context context))}))

           :hybrid-ed25519-mldsa65
           (let [sres (pqc/hybrid-sign (assoc signer-sk :sig-alg :hybrid-ed25519-mldsa65)
                                       eff-msg
                                       crypto/sign
                                       dsa-provider)]
             (if-not (:ok? sres)
               sres
               {:ok? true
                :proof (cond-> {:principal-id pid
                                :signer-alg :hybrid-ed25519-mldsa65
                                :signer-pk signer-pk
                                :sig (select-keys sres [:sig-alg :ed25519-sig :mldsa65-sig])}
                         context (assoc :context context))}))

           (schema/fail-diag :unsupported-principal-alg {:alg signer-alg})))))))

(defn verify-principal-proof
  "Verifies a self-certifying proof against `expected-principal-id` and `msg-bytes`:
   1. Applies optional `:context` domain separation (`:tx`, `:pointer`, `:dac`, `:vote`, `:rotate`).
   2. Checks `derive-principal-id(signer-alg, signer-pk) == expected-principal-id` (fail-closed).
   3. Verifies cryptographic signature(s) for `:ed25519`, `:hybrid-ed25519-mldsa65`, `:mldsa65`,
      or `:multisig-mldsa65` (`>= threshold` distinct valid `:mldsa65`-only `0x03` member proofs,
      rejecting classical, hybrid, v0, and nested `0x04` members with `:non-pqc-multisig-member`)."
  ([expected-principal-id msg-bytes proof]
   (verify-principal-proof expected-principal-id msg-bytes proof (pqc/default-mldsa65-provider) {}))
  ([expected-principal-id msg-bytes proof dsa-provider]
   (verify-principal-proof expected-principal-id msg-bytes proof dsa-provider {}))
  ([expected-principal-id msg-bytes proof dsa-provider
    {:keys [context allow-v0? revocation-ids advisory-twins] :or {allow-v0? false}}]
   (let [ctx-res (wrap-context-bytes context msg-bytes)
         norm-exp (when (:ok? ctx-res) (normalize-id expected-principal-id {:allow-v0? allow-v0?}))
         rev-set (when (seq revocation-ids) (into #{} (keep #(some-> % str str/trim str/lower-case)) revocation-ids))
         twin-set (when (seq advisory-twins) (into #{} (keep #(some-> % str str/trim str/lower-case)) advisory-twins))]
     (cond
       (not (:ok? ctx-res))
       ctx-res

       (not (:ok? norm-exp))
       norm-exp

       (and twin-set (contains? twin-set (:principal-id norm-exp)))
       (schema/fail-diag :advisory-twin-signing-forbidden {:principal-id (:principal-id norm-exp)})

       (and rev-set (contains? rev-set (:principal-id norm-exp)))
       (schema/fail-diag :revoked-principal-signer {:principal-id (:principal-id norm-exp)})

       (not (map? proof))
       (schema/fail-diag :invalid-principal-proof)

       :else
       (let [eff-msg (:bytes ctx-res)]
         (cond
           ;; Legacy v0 Ed25519 verification path (for rotation records & explicit N+1 compat)
           (= :v0 (:version norm-exp))
           (let [spki-bytes (fressian/hex->bytes (:spki-hex norm-exp))
                 pk-check (strip-ed25519-spki (:signer-pk proof))
                 sig-bytes (coerce-sig-bytes (:sig proof))]
             (cond
               (not= :ed25519 (:signer-alg proof))
               (schema/fail-diag :principal-id-binding-mismatch {:expected-version :v0 :alg (:signer-alg proof)})

               (and (:signer-pk proof)
                    (or (not (:ok? pk-check))
                        (not= (fressian/bytes->hex (:bytes pk-check))
                              (fressian/bytes->hex (:bytes norm-exp)))))
               (schema/fail-diag :principal-id-binding-mismatch {:expected expected-principal-id})

               (not sig-bytes)
               (schema/fail-diag :invalid-signature-bytes)

               (not (crypto/verify spki-bytes eff-msg sig-bytes))
               (schema/fail-diag :ed25519-signature-invalid {:principal-id expected-principal-id})

               :else
               {:ok? true :principal-id (:principal-id norm-exp) :version :v0 :signer-alg :ed25519}))

           ;; v1 Multisig (`0x04`) verification path — strictly `:mldsa65` (`0x03`) members only!
           (= :multisig-mldsa65 (:signer-alg proof))
           (let [desc (:multisig-descriptor proof)
                 derived (derive-principal-id :multisig-mldsa65 desc)]
             (cond
               (not (:ok? derived))
               derived

               (not (constant-time-str= (:principal-id derived) (:principal-id norm-exp)))
               (schema/fail-diag :principal-id-binding-mismatch {:expected (:principal-id norm-exp)
                                                                 :derived (:principal-id derived)})

               (not (sequential? (:member-proofs proof)))
               (schema/fail-diag :missing-multisig-proofs)

               :else
               (let [canon (encode-multisig-canonical-bytes desc)
                     allowed-members (set (:sorted-member-pids canon))
                     threshold (:threshold desc)]
                 (loop [rem-proofs (:member-proofs proof)
                        verified-members #{}]
                   (if (empty? rem-proofs)
                     (if (>= (count verified-members) threshold)
                       {:ok? true
                        :principal-id (:principal-id norm-exp)
                        :version :v1
                        :signer-alg :multisig-mldsa65
                        :verified-count (count verified-members)}
                       (schema/fail-diag :insufficient-multisig-quorum {:required threshold
                                                                        :verified (count verified-members)}))
                     (let [mp (first rem-proofs)
                           mp-id (when (and (map? mp) (string? (:principal-id mp)))
                                   (str/lower-case (str/trim (:principal-id mp))))]
                       (cond
                         (or (not (map? mp))
                             (not= :mldsa65 (:signer-alg mp))
                             (nil? mp-id))
                         (schema/fail-diag :non-pqc-multisig-member {:member mp-id
                                                                     :signer-alg (when (map? mp) (:signer-alg mp))})

                         (and twin-set (contains? twin-set mp-id))
                         (schema/fail-diag :advisory-twin-signing-forbidden {:member mp-id})

                         (and rev-set (contains? rev-set mp-id))
                         (schema/fail-diag :revoked-principal-signer {:member mp-id})

                         (not (contains? allowed-members mp-id))
                         (schema/fail-diag :unauthorized-multisig-signer {:member mp-id})

                         (contains? verified-members mp-id)
                         (schema/fail-diag :duplicate-multisig-signer {:member mp-id})

                         :else
                         (let [vres (verify-principal-proof mp-id msg-bytes mp dsa-provider
                                                            {:context context
                                                             :allow-v0? false
                                                             :revocation-ids revocation-ids
                                                             :advisory-twins advisory-twins})]
                           (if-not (:ok? vres)
                             vres
                             (recur (rest rem-proofs) (conj verified-members mp-id)))))))))))

           ;; v1 Single-signer (`0x01`, `0x02`, `0x03`) verification path
           :else
           (let [alg (:signer-alg proof)
                 derived (derive-principal-id alg (:signer-pk proof))]
             (cond
               (not (:ok? derived))
               derived

               (not (constant-time-str= (:principal-id derived) (:principal-id norm-exp)))
               (schema/fail-diag :principal-id-binding-mismatch {:expected (:principal-id norm-exp)
                                                                 :derived (:principal-id derived)})

               :else
               (case alg
                 :ed25519
                 (let [raw-ed (:bytes (strip-ed25519-spki (:signer-pk proof)))
                       spki-ed (apply fressian/concat-bytes [ed25519-spki-prefix-bytes raw-ed])
                       sig-bytes (coerce-sig-bytes (:sig proof))]
                   (if (and sig-bytes
                            (crypto/verify spki-ed eff-msg sig-bytes))
                     {:ok? true :principal-id (:principal-id norm-exp) :version :v1 :signer-alg :ed25519}
                     (schema/fail-diag :ed25519-signature-invalid {:principal-id (:principal-id norm-exp)})))

                 :mldsa65
                 (let [raw-dsa (:bytes (strip-mldsa65-spki (:signer-pk proof)))
                       sig-bytes (coerce-sig-bytes (:sig proof))
                       vres (if sig-bytes
                              (pqc/mldsa65-verify dsa-provider raw-dsa eff-msg sig-bytes)
                              (schema/fail-diag :pqc-dsa-invalid-sig {:principal-id (:principal-id norm-exp)}))]
                   (if (:ok? vres)
                     {:ok? true :principal-id (:principal-id norm-exp) :version :v1 :signer-alg :mldsa65}
                     vres))

                 :hybrid-ed25519-mldsa65
                 (let [raw-ed (:bytes (strip-ed25519-spki (:ed25519-pk (:signer-pk proof))))
                       spki-ed (apply fressian/concat-bytes [ed25519-spki-prefix-bytes raw-ed])
                       raw-dsa (:bytes (strip-mldsa65-spki (:mldsa65-pk (:signer-pk proof))))
                       raw-sig (:sig proof)
                       sig-map (when (map? raw-sig)
                                 (cond-> raw-sig
                                   (contains? raw-sig :ed25519-sig)
                                   (assoc :ed25519-sig (coerce-sig-bytes (:ed25519-sig raw-sig)))
                                   (contains? raw-sig :mldsa65-sig)
                                   (assoc :mldsa65-sig (coerce-sig-bytes (:mldsa65-sig raw-sig)))))
                       vres (pqc/hybrid-verify {:sig-alg :hybrid-ed25519-mldsa65
                                                :ed25519-pk spki-ed
                                                :mldsa65-pk raw-dsa}
                                               eff-msg
                                               sig-map
                                               crypto/verify
                                               dsa-provider)]
                   (if (:ok? vres)
                     {:ok? true :principal-id (:principal-id norm-exp) :version :v1 :signer-alg :hybrid-ed25519-mldsa65}
                     vres))

                 (schema/fail-diag :unsupported-principal-alg {:alg alg}))))))))))

;; =============================================================================
;; 7. §2.4 Rotation-Continuity Records (`:prev-principal-id` + Dual PoP, Axiom M2)
;; =============================================================================

(defn rotation-signing-bytes
  "Canonical domain-separated bytes signed by BOTH `:prev-proof` and `:new-proof`:
   `\"bitecho-pid-rotate-v1|\" || prev_id || \"|\" || new_id || \"|\" || epoch`."
  [prev-id new-id epoch]
  (fressian/utf8->bytes (str rotation-domain-prefix prev-id "|" new-id "|" (long epoch))))

(defn sign-rotation-record
  "Constructs and dual-signs a §2.4 identity rotation-continuity record linking
   `:prev-principal-id` (v0 Ed25519 or v1 `echp1...`) to `:new-principal-id` (`echp1...`)."
  ([opts]
   (sign-rotation-record opts (pqc/default-mldsa65-provider)))
  ([{:keys [prev-principal-id prev-signer new-principal-id new-signer epoch]} dsa-provider]
   (let [norm-prev (normalize-id prev-principal-id {:allow-v0? true})
         norm-new (normalize-id new-principal-id {:allow-v0? false})]
     (cond
       (not (:ok? norm-prev)) norm-prev
       (not (:ok? norm-new)) norm-new
       (or (not (integer? epoch)) (neg? epoch)) (schema/fail-diag :invalid-rotation-epoch {:epoch epoch})
       (= (:principal-id norm-prev) (:principal-id norm-new)) (schema/fail-diag :self-rotation-forbidden)
       :else
       (let [msg (rotation-signing-bytes (:principal-id norm-prev) (:principal-id norm-new) epoch)
             prev-p (if (= :v0 (:version norm-prev))
                      (let [pre-sig (:precomputed-sig prev-signer)
                            sk (:signer-sk prev-signer)]
                        (cond
                          (and (some? pre-sig) (fressian/bytes? pre-sig))
                          {:ok? true
                           :proof {:principal-id (:principal-id norm-prev)
                                   :signer-alg :ed25519
                                   :signer-pk (:signer-pk prev-signer)
                                   :sig pre-sig}}

                          (some? sk)
                          {:ok? true
                           :proof {:principal-id (:principal-id norm-prev)
                                   :signer-alg :ed25519
                                   :signer-pk (:signer-pk prev-signer)
                                   :sig (crypto/sign sk msg)}}

                          :else
                          (schema/fail-diag :missing-prev-signer)))
                      (sign-principal-proof prev-signer msg dsa-provider))
             new-p (sign-principal-proof new-signer msg dsa-provider)]
         (cond
           (not (:ok? prev-p)) prev-p
           (not (:ok? new-p)) new-p
           :else
           {:ok? true
            :record {:version 1
                     :prev-principal-id (:principal-id norm-prev)
                     :new-principal-id (:principal-id norm-new)
                     :epoch (long epoch)
                     :prev-proof (:proof prev-p)
                     :new-proof (:proof new-p)}}))))))

(defn verify-rotation-record
  "Verifies a §2.4 identity rotation-continuity record fail-closed:
   validates both IDs, rejects self-rotation, and verifies BOTH `:prev-proof` and `:new-proof`
   against `rotation-signing-bytes`."
  ([record]
   (verify-rotation-record record (pqc/default-mldsa65-provider)))
  ([{:keys [version prev-principal-id new-principal-id epoch prev-proof new-proof]} dsa-provider]
   (cond
     (not= 1 version) (schema/fail-diag :invalid-rotation-version {:version version})
     (or (not (integer? epoch)) (neg? epoch)) (schema/fail-diag :invalid-rotation-epoch {:epoch epoch})
     :else
     (let [norm-prev (normalize-id prev-principal-id {:allow-v0? true})
           norm-new (normalize-id new-principal-id {:allow-v0? false})]
       (cond
         (not (:ok? norm-prev)) norm-prev
         (not (:ok? norm-new)) norm-new
         (= (:principal-id norm-prev) (:principal-id norm-new)) (schema/fail-diag :self-rotation-forbidden)
         :else
         (let [msg (rotation-signing-bytes (:principal-id norm-prev) (:principal-id norm-new) epoch)
               v-prev (verify-principal-proof (:principal-id norm-prev) msg prev-proof dsa-provider {:allow-v0? true})
               v-new (verify-principal-proof (:principal-id norm-new) msg new-proof dsa-provider {:allow-v0? false})]
           (cond
             (not (:ok? v-prev)) (schema/fail-diag :rotation-prev-proof-invalid {:cause (:error v-prev)})
             (not (:ok? v-new)) (schema/fail-diag :rotation-new-proof-invalid {:cause (:error v-new)})
             :else
             {:ok? true
              :prev-principal-id (:principal-id norm-prev)
              :new-principal-id (:principal-id norm-new)
              :epoch (long epoch)})))))))

;; =============================================================================
;; 8. Single-Authoritative-Account Rotation Registry (Twin Catch #5)
;; =============================================================================

(defn init-rotation-registry
  "Initializes an empty pure Sans-IO rotation registry mapping rotated v0/prior IDs
   to their sole authoritative v1 Principal ID."
  []
  {:prev->new {}
   :new->prev {}})

(defn apply-rotation-binding
  "Verifies a §2.4 rotation record and binds `:prev-principal-id -> :new-principal-id`
   in `registry`. Fails closed with `:dual-identity-conflict` if either ID is already bound."
  ([registry record]
   (apply-rotation-binding registry record (pqc/default-mldsa65-provider)))
  ([registry record dsa-provider]
   (let [ver (verify-rotation-record record dsa-provider)]
     (if-not (:ok? ver)
       ver
       (let [prev-id (:prev-principal-id ver)
             new-id (:new-principal-id ver)
             epoch (:epoch ver)]
         (cond
           (contains? (:prev->new registry) prev-id)
           (schema/fail-diag :dual-identity-conflict {:prev-principal-id prev-id :cause :already-rotated})

           (contains? (:new->prev registry) new-id)
           (schema/fail-diag :dual-identity-conflict {:new-principal-id new-id :cause :target-already-bound})

           :else
           {:ok? true
            :prev-principal-id prev-id
            :new-principal-id new-id
            :epoch epoch
            :registry (-> registry
                          (assoc-in [:prev->new prev-id] {:v1-id new-id :epoch epoch})
                          (assoc-in [:new->prev new-id] {:prev-id prev-id :epoch epoch}))}))))))

(defn normalize-principal
  "Canonical S2 P2 principal normalizer across v1 `echp1...`, v0 `ech1...`, `88-hex` SPKI Ed25519,
   bare `64-hex` raw Ed25519 (promoted to `88-hex` SPKI when `:allow-v0? true`), and raw 32/44 bytes.
   Never falls back to unvalidated input strings (fail-closed `:invalid-principal-id`)."
  ([id]
   (normalize-principal id {:allow-v0? true}))
  ([id {:keys [allow-v0?] :or {allow-v0? true}}]
   (let [s (cond
             (string? id) (str/lower-case (str/trim id))
             (fressian/bytes? id) (fressian/bytes->hex id)
             :else nil)]
     (cond
       (or (nil? s) (str/blank? s))
       (schema/fail-diag :invalid-principal-id {:input (type id)})

       (and (= 64 (count s)) (re-matches #"[0-9a-f]{64}" s))
       (if-not allow-v0?
         (schema/fail-diag :legacy-v0-identity-rejected {:format :raw-64-hex})
         (let [spki (str ed25519-spki-prefix-hex s)
               res (normalize-id spki {:allow-v0? true})]
           (if (:ok? res)
             (assoc res :raw64-hex s :format :raw-64-hex)
             res)))

       :else
       (let [res (normalize-id s {:allow-v0? allow-v0?})]
         (if (and (:ok? res) (= :v0 (:version res)) (:spki-hex res))
           (assoc res :raw64-hex (subs (:spki-hex res) 24))
           res))))))

(defn canonical-principal-id
  "Returns canonical principal identifier string (`echp1...` for v1, lowercase `88-hex` SPKI for v0
   when `:allow-v0? true`), or `nil` when invalid."
  ([id]
   (canonical-principal-id id {:allow-v0? true}))
  ([id opts]
   (let [res (normalize-principal id opts)]
     (when (:ok? res) (:principal-id res)))))

(defn canonical-raw32-hex
  "Compat adapter returning lowercase 64-char raw Ed25519 hex for v0 identities, else `nil`."
  [id]
  (let [res (normalize-principal id {:allow-v0? true})]
    (when (and (:ok? res) (= :v0 (:version res)))
      (:raw64-hex res))))

(defn resolve-authoritative-id
  "Resolves any rotated v0/prior ID to its sole authoritative v1 Principal ID (read-only alias).
   Detects cycles and FAILS CLOSED (`nil`) if cycles exist or depth exceeds 16 hops."
  [registry id-str]
  (let [norm (normalize-principal id-str {:allow-v0? true})
        start-id (when (:ok? norm) (:principal-id norm))]
    (if-not start-id
      (when (and (string? id-str) (get-in registry [:prev->new id-str]))
        ;; Legacy non-key string ID directly registered in test fixture map
        (loop [cur id-str
               visited #{}
               hops 0]
          (cond
            (>= hops 16) nil
            (contains? visited cur) nil
            :else (if-let [next-id (get-in registry [:prev->new cur :v1-id])]
                    (recur next-id (conj visited cur) (inc hops))
                    cur))))
      (loop [cur start-id
             visited #{}
             hops 0]
        (cond
          (>= hops 16) nil
          (contains? visited cur) nil
          :else (if-let [next-id (get-in registry [:prev->new cur :v1-id])]
                  (recur next-id (conj visited cur) (inc hops))
                  cur))))))

(defn- mldsa65-raw-or-spki-alias
  [id]
  (when (string? id)
    (let [s (str/lower-case (str/trim id))
          n (count s)]
      (cond
        (and (= n (* 2 pqc/mldsa65-spki-pk-bytes)) (str/starts-with? s pqc/mldsa65-spki-prefix-hex))
        {:raw-hex (subs s (count pqc/mldsa65-spki-prefix-hex)) :spki-hex s}
        (= n (* 2 pqc/mldsa65-pk-bytes))
        {:raw-hex s :spki-hex (str pqc/mldsa65-spki-prefix-hex s)}
        :else nil))))

(defn identity-alias-set
  "Returns the set of canonical alias identifiers for `id` across:
   - normalized v0 (`88-hex` SPKI from `ech1`/`ECH1`/`64-hex`/`88-hex`) and lowercase v1 (`echp1`)
   - forward (`:prev->new`) and reverse (`:new->prev`) rotation-registry bindings (depth <= 16)
   - deterministic `:ed25519`-derived `echp1...` Principal ID whenever any alias in the closure is an Ed25519 SPKI key
     (and its rotation resolution target).
   Returns `nil` when `id` is blank or fails `normalize-principal {:allow-v0? true}`."
  ([id]
   (identity-alias-set id nil))
  ([id registry]
   (let [res (normalize-principal id {:allow-v0? true})]
     (if-not (:ok? res)
       (when-let [{:keys [raw-hex spki-hex]} (mldsa65-raw-or-spki-alias id)]
         (when (re-matches #"[0-9a-f]+" raw-hex)
           (if (seq (:prev->new registry))
             (into #{raw-hex spki-hex}
                   (identity-alias-set (:principal-id (derive-principal-id :mldsa65 (fressian/hex->bytes raw-hex))) registry))
             #{raw-hex spki-hex})))
       (let [pid (:principal-id res)
             fwd (if (seq (:prev->new registry))
                   (or (resolve-authoritative-id registry pid) pid)
                   pid)
             rev-chain (loop [cur fwd
                              visited #{}
                              hops 0
                              acc (hash-set pid fwd)]
                         (if (or (>= hops 16) (contains? visited cur))
                           acc
                           (if-let [prev-id (get-in registry [:new->prev cur :prev-id])]
                             (recur prev-id (conj visited cur) (inc hops) (conj acc prev-id))
                             acc)))]
         (reduce
          (fn [s x]
            (let [nx (normalize-id x {:allow-v0? true})]
              (if (and (:ok? nx) (= :v0 (:version nx)))
                (let [d (derive-principal-id :ed25519 (:principal-id nx))]
                  (if (:ok? d)
                    (let [dp (:principal-id d)
                          d-res (if (seq (:prev->new registry))
                                  (or (resolve-authoritative-id registry dp) dp)
                                  dp)]
                      (-> s (conj dp) (conj d-res)))
                    s))
                s)))
          rev-chain
          rev-chain))))))

(defn check-authoritative-write
  "Enforces the single-authoritative-account write invariant: rejects any malformed ID OR write
   targeting a retired/rotated ID (including bare `64-hex` Ed25519, `88-hex`, `ech1`, or derived `echp1`)
   with counted `:diagnose` `{:reason :dual-identity-conflict}`."
  [registry id-str]
  (let [norm (normalize-principal id-str {:allow-v0? true})]
    (if-not (:ok? norm)
      (schema/fail-diag :invalid-principal-id {:input id-str})
      (let [canon-id (:principal-id norm)
            aliases (or (identity-alias-set canon-id nil) #{canon-id})
            retired-hit (some (fn [cand]
                                (when-let [b (get-in registry [:prev->new cand])]
                                  {:retired cand :binding b}))
                              aliases)]
        (if retired-hit
          (schema/fail-diag :dual-identity-conflict {:retired-id (:retired retired-hit)
                                                     :authoritative-id (get-in retired-hit [:binding :v1-id])
                                                     :epoch (get-in retired-hit [:binding :epoch])})
          {:ok? true :authoritative-id canon-id})))))

(defn identity-aliases-disjoint?
  "Returns true iff alias sets `a-set` and `b-set` are both non-empty and share no common identifier."
  [a-set b-set]
  (boolean (and (seq a-set) (seq b-set) (not-any? a-set b-set))))

(defn principal-equal?
  "Returns true iff `a` and `b` denote the same logical principal (across `64-hex`, `88-hex`, `ech1`,
   derived `0x01 echp1`, and optional `rotation-registry`)."
  ([a b] (principal-equal? a b nil))
  ([a b registry]
   (let [sa (identity-alias-set a registry)
         sb (identity-alias-set b registry)]
     (boolean (and (seq sa) (seq sb) (some sa sb))))))

;; =============================================================================
;; 7. Canonical P2 `principal-spec`, `prove`, `verify`, `verify-threshold`
;; =============================================================================

(defn coerce-principal-spec
  "Normalizes and fail-closes a P2 `principal-spec` (`pubkey`, `:threshold`, `:leader`,
   `:self-path-owner`, `:any-of`)."
  [spec]
  (cond
    (string? spec)
    (let [c (canonical-principal-id spec {:allow-v0? true})]
      (if c
        {:ok? true :spec {:kind :pubkey :id c}}
        (schema/fail-diag :invalid-principal-spec {:spec spec})))

    (not (map? spec))
    (schema/fail-diag :invalid-principal-spec {:spec spec})

    (= :pubkey (:kind spec))
    (if-let [c (canonical-principal-id (or (:id spec) (:pubkey spec)) {:allow-v0? true})]
      {:ok? true :spec {:kind :pubkey :id c}}
      (schema/fail-diag :invalid-principal-spec {:spec spec}))

    (= :threshold (:kind spec))
    (let [th (:threshold spec)
          members (:members spec)]
      (if (and (integer? th) (pos? (long th))
               (sequential? members) (seq members) (<= (count members) max-multisig-members)
               (<= (long th) (count members))
               (every? #(some? (canonical-principal-id % {:allow-v0? true})) members))
        {:ok? true :spec {:kind :threshold
                          :threshold (long th)
                          :members (mapv #(canonical-principal-id % {:allow-v0? true}) members)}}
        (schema/fail-diag :invalid-principal-spec {:spec spec})))

    (= :leader (:kind spec))
    (if (and (string? (:subnet spec)) (not (str/blank? (:subnet spec))))
      {:ok? true :spec (assoc spec :min-term (long (or (:min-term spec) 0)))}
      (schema/fail-diag :invalid-principal-spec {:spec spec}))

    (= :self-path-owner (:kind spec))
    {:ok? true :spec {:kind :self-path-owner}}

    (= :any-of (:kind spec))
    (let [subs (:specs spec)]
      (if (and (sequential? subs) (seq subs) (<= (count subs) max-multisig-members))
        (let [coerced (mapv coerce-principal-spec subs)]
          (if (every? :ok? coerced)
            {:ok? true :spec {:kind :any-of :specs (mapv :spec coerced)}}
            (first (remove :ok? coerced))))
        (schema/fail-diag :invalid-principal-spec {:spec spec})))

    :else
    (schema/fail-diag :invalid-principal-spec {:kind (:kind spec)})))

(defn encode-signing-payload
  "Coerces `payload` to canonical signing bytes: raw bytes pass through, UTF-8 strings encode as UTF-8,
   and structured Clojure values (maps/vectors) encode via canonical Fressian."
  [payload]
  (cond
    (nil? payload) nil
    (fressian/bytes? payload) payload
    (string? payload) (fressian/utf8->bytes payload)
    :else (crypto/canonical-signing-bytes payload)))

(defn prove
  "Canonical P2 proof producer supporting `:signer-alg` maps (including `:context`) and Ed25519 keys.
   Accepts raw bytes, UTF-8 strings, or canonical-Fressian payloads (maps/vectors)."
  ([signer payload]
   (prove signer payload {}))
  ([signer payload {:keys [context dsa-provider]}]
   (let [payload-bytes (encode-signing-payload payload)]
     (if-not payload-bytes
       (schema/fail-diag :invalid-signing-payload)
       (if (map? signer)
         (sign-principal-proof (cond-> signer context (assoc :context context))
                               payload-bytes
                               (or dsa-provider (pqc/default-mldsa65-provider)))
         (let [ctx-res (wrap-context-bytes context payload-bytes)]
           (if-not (:ok? ctx-res)
             ctx-res
             (let [sig-bs (crypto/sign signer (:bytes ctx-res))]
               {:ok? true
                :sig (fressian/bytes->hex sig-bs)
                :sig-bytes sig-bs}))))))))

(defn prove-wire
  "Canonical P2 domain-separated wire proof producer (`prove` over `signing-bytes`)."
  [signer domain-tag payload]
  (prove signer (:bytes (signing-bytes domain-tag payload))))

(defn- alias-hits-set?
  [id target-set registry]
  (when (and (seq target-set) id)
    (let [als (or (identity-alias-set id registry)
                  (when-let [c (canonical-principal-id id {:allow-v0? true})] #{c}))]
      (boolean (some target-set als)))))

(defn- normalize-alias-target-set
  [xs registry]
  (when (seq xs)
    (into #{}
          (mapcat (fn [x]
                    (or (identity-alias-set x registry)
                        (when-let [c (canonical-principal-id x {:allow-v0? true})] #{c})
                        (when (string? x) #{(str/lower-case (str/trim x))}))))
          xs)))

(defn verify
  "Canonical P2 single-signer or structured proof verifier enforcing context, PQC policy, CRL, and twin rejection."
  ([expected-id payload proof]
   (verify expected-id payload proof {}))
  ([expected-id payload proof
    {:keys [context allow-v0? pqc-only? revocation-ids advisory-twins rotation-registry dsa-provider skip-context-wrap?]
     :or {allow-v0? true pqc-only? false}}]
   (let [expected-id (if (fressian/bytes? expected-id) (fressian/bytes->hex expected-id) expected-id)
         payload-bytes (encode-signing-payload payload)
         rev-set (normalize-alias-target-set revocation-ids rotation-registry)
         twin-set (normalize-alias-target-set advisory-twins rotation-registry)
         eff-allow-v0? (and allow-v0? (not pqc-only?))
         dsa-prov (or dsa-provider (pqc/default-mldsa65-provider))
         expected-aliases (identity-alias-set expected-id rotation-registry)
         resolved-id (or (when (seq (:prev->new rotation-registry))
                           (resolve-authoritative-id rotation-registry expected-id))
                         (canonical-principal-id expected-id {:allow-v0? true}))
         exp-canon (canonical-principal-id (or resolved-id expected-id) {:allow-v0? eff-allow-v0?})]
     (cond
       (nil? payload-bytes)
       (schema/fail-diag :invalid-signing-payload {:principal-id expected-id})

       (empty? expected-aliases)
       (schema/fail-diag :invalid-principal-id {:principal-id expected-id})

       (alias-hits-set? expected-id twin-set rotation-registry)
       (schema/fail-diag :advisory-twin-signing-forbidden {:principal-id expected-id})

       (alias-hits-set? expected-id rev-set rotation-registry)
       (schema/fail-diag :revoked-principal-signer {:principal-id expected-id})

       (map? proof)
       (let [has-proof-pid? (some? (:principal-id proof))
             proof-pid (when has-proof-pid?
                         (canonical-principal-id (:principal-id proof) {:allow-v0? eff-allow-v0?}))
             proof-pid-mismatch? (and has-proof-pid?
                                      (or (nil? proof-pid)
                                          (not (contains? expected-aliases proof-pid))))
             target-id (cond
                         proof-pid-mismatch? nil
                         proof-pid proof-pid
                         (and (false? eff-allow-v0?)
                              (some-> exp-canon (str/starts-with? "echp1") not)) nil
                         :else exp-canon)]
         (cond
           proof-pid-mismatch?
           (schema/fail-diag :principal-id-binding-mismatch {:expected expected-id
                                                             :actual (:principal-id proof)})

           (nil? target-id)
           (schema/fail-diag :legacy-v0-identity-rejected {:principal-id expected-id})

           :else
           (let [ver (verify-principal-proof
                      target-id
                      payload-bytes
                      proof
                      dsa-prov
                      {:context context
                       :allow-v0? eff-allow-v0?
                       :revocation-ids rev-set
                       :advisory-twins twin-set})]
             (if (and (:ok? ver) pqc-only? (not (pqc-signer-alg? (:signer-alg ver))))
               (schema/fail-diag :pqc-signer-required {:signer-alg (:signer-alg ver)})
               ver))))

       (and (not (map? proof)) (or (mldsa65-raw-or-spki-alias expected-id) eff-allow-v0?))
       (let [ctx-res (if skip-context-wrap? {:ok? true :bytes payload-bytes} (wrap-context-bytes context payload-bytes))
             sig-bytes (coerce-sig-bytes proof)]
         (if-let [{:keys [raw-hex spki-hex]} (mldsa65-raw-or-spki-alias expected-id)]
           (let [raw-pk (when (re-matches #"[0-9a-f]+" raw-hex) (fressian/hex->bytes raw-hex))
                 vres (if (and (:ok? ctx-res) raw-pk sig-bytes (= pqc/mldsa65-sig-bytes (fressian/count-bytes sig-bytes)))
                        (pqc/mldsa65-verify dsa-prov raw-pk (:bytes ctx-res) sig-bytes)
                        (schema/fail-diag :pqc-dsa-invalid-sig {:principal-id spki-hex}))]
             (if (:ok? vres) {:ok? true :principal-id spki-hex :version :v1 :signer-alg :mldsa65} vres))
           (let [v0-cands (filter #(and (string? %) (= 88 (count %)) (not (str/starts-with? % "echp1"))) expected-aliases)]
             (if-let [matched-v0 (when (and (:ok? ctx-res) sig-bytes (seq v0-cands))
                                   (some #(when (crypto/verify (fressian/hex->bytes %) (:bytes ctx-res) sig-bytes) %) v0-cands))]
               {:ok? true :principal-id matched-v0 :version :v0 :signer-alg :ed25519}
               (schema/fail-diag :ed25519-signature-invalid {:principal-id (or exp-canon expected-id)})))))

       :else
       (schema/fail-diag :invalid-principal-proof {:principal-id expected-id})))))

(defn verify-wire
  "BIP-081 W8: Canonical Fressian `signing-bytes` (`[domain-tag payload-map]`) wire verifier.
   Verifies `proof` against `expected-id` using strictly canonical `signing-bytes` (no legacy
   pipe-delimited fallback), returning `{:ok? true :wire-format :canonical ...}` or fail-closed
   `:fx/diagnose`."
  ([expected-id domain-tag payload-map proof]
   (verify-wire expected-id domain-tag payload-map proof {}))
  ([expected-id domain-tag payload-map proof opts]
   (let [sb (when (and (string? domain-tag) (not (str/blank? domain-tag)) (some? payload-map))
              (signing-bytes domain-tag payload-map))]
     (if-not (:ok? sb)
       (or sb (schema/fail-diag :signature-invalid {:principal-id expected-id}))
       (let [v-canon (verify expected-id (:bytes sb) proof opts)]
         (if (:ok? v-canon)
           (assoc v-canon :wire-format :canonical)
           v-canon))))))

(defn verify-equivocation
  "Canonical P2 equivocation proof verifier (`Slice P2-B`):
   Verifies that `signer` (or any alias in `rotation-registry`) signed two distinct
   messages (`msg1 != msg2` at canonical byte level) with `sig1` and `sig2`.
   Supports Ed25519, ML-DSA-65, Hybrid, `rotation-registry`, and `:require-pqc-identity?`."
  ([signer msg1 sig1 msg2 sig2]
   (verify-equivocation signer msg1 sig1 msg2 sig2 {}))
  ([signer msg1 sig1 msg2 sig2 {:keys [require-pqc-identity? pqc-only? allow-v0?] :as opts}]
   (if (or (nil? msg1) (nil? msg2))
     (schema/fail-diag :equivocation-invalid-messages)
     (let [b1 (if (fressian/bytes? msg1) msg1 (crypto/canonical-signing-bytes msg1))
           b2 (if (fressian/bytes? msg2) msg2 (crypto/canonical-signing-bytes msg2))]
       (if (= (fressian/bytes->hex b1) (fressian/bytes->hex b2))
         (schema/fail-diag :equivocation-identical-messages)
         (let [eff-pqc? (boolean (or pqc-only? require-pqc-identity?))
               eff-v0? (if (some? allow-v0?) (and (boolean allow-v0?) (not eff-pqc?)) (not eff-pqc?))
               v-opts (assoc opts :pqc-only? eff-pqc? :allow-v0? eff-v0?)
               v1 (verify signer b1 sig1 v-opts)
               v2 (when (:ok? v1) (verify signer b2 sig2 v-opts))]
           (cond
             (not (:ok? v1)) v1
             (not (:ok? v2)) v2
             :else {:ok? true
                    :principal-id (:principal-id v1)
                    :signer-alg (:signer-alg v1)
                    :effects []})))))))

(defn- multisig-proof-map?
  [pf]
  (and (map? pf)
       (or (= :multisig-mldsa65 (:signer-alg pf))
           (contains? pf :multisig-descriptor)
           (contains? pf :member-proofs))))

(defn verify-threshold
  "Single canonical P2 k-of-n threshold signature verifier.
   - Deduplicates BOTH allowed members and presented signers across `64-hex`, `88-hex`, `ech1`,
     derived `0x01 echp1`, and `rotation-registry` aliases (1 physical identity = at most 1 vote).
   - Rejects CRL-revoked (`revoked-ids`) and `:advisory-twin-pubkeys` identities everywhere (including `0x04` inner proofs).
   - Enforces `pqc-only?`, optional `allowed-signer-algs` set, and optional `forbid-multisig-proof?` natively."
  ([allowed-members payload-bytes sigs-or-proofs threshold]
   (verify-threshold allowed-members payload-bytes sigs-or-proofs threshold {}))
  ([allowed-members payload-bytes sigs-or-proofs threshold
    {:keys [context allow-v0? pqc-only? revocation-ids advisory-twins rotation-registry dsa-provider
            skip-context-wrap? allowed-signer-algs forbid-multisig-proof? verify-entry-fn]
     :or {allow-v0? true pqc-only? false} :as opts}]
   (let [th (long (or threshold 1))
         rev-set (normalize-alias-target-set revocation-ids rotation-registry)
         twin-set (normalize-alias-target-set advisory-twins rotation-registry)
         alias->allowed (reduce (fn [m pk]
                                  (if-let [als (identity-alias-set pk rotation-registry)]
                                    (let [eqk (first (sort als))
                                          cid (or (canonical-principal-id pk {:allow-v0? true})
                                                  (:spki-hex (mldsa65-raw-or-spki-alias pk)))]
                                      (reduce #(assoc %1 %2 {:eqk eqk :canon-id cid}) m als))
                                    m))
                                {}
                                (or allowed-members []))
         entries (cond
                   (map? sigs-or-proofs)
                   (map (fn [[k v]] {:signer k :sig-or-proof v}) sigs-or-proofs)

                   (sequential? sigs-or-proofs)
                   (keep (fn [e]
                           (cond
                             (map? e)
                             {:signer (or (:owner-pubkey e) (:signer e) (:signer-pubkey e) (:principal-id e) (:pubkey e) (:signer-pk e))
                              :sig-or-proof (or (:sig-or-proof e)
                                                (:principal-proof e)
                                                (when-not (contains? e :signer-alg)
                                                  (or (:sig e) (:signature e)))
                                                e)}

                             (sequential? e)
                             {:signer (first e) :sig-or-proof (second e)}

                             :else nil))
                         sigs-or-proofs)

                   :else [])]
     (cond
       (< th 1)
       (schema/fail-diag :invalid-threshold {:threshold th})

       (empty? alias->allowed)
       (schema/fail-diag :empty-allowed-members)

       :else
       (let [msg-bytes (when (some? payload-bytes) (encode-signing-payload payload-bytes))
             verified-eqs
             (reduce
              (fn [acc {:keys [signer sig-or-proof]}]
                (let [signer-als (or (identity-alias-set signer rotation-registry)
                                     (when-let [c (canonical-principal-id signer {:allow-v0? true})] #{c}))
                      matched (when (seq signer-als) (some alias->allowed signer-als))]
                  (cond
                    (not matched) acc
                    (contains? acc (:eqk matched)) acc
                    (alias-hits-set? signer twin-set rotation-registry) acc
                    (alias-hits-set? signer rev-set rotation-registry) acc
                    (and forbid-multisig-proof? (multisig-proof-map? sig-or-proof)) acc
                    :else
                    (let [allowed-id (:canon-id matched)
                          canon-id (or (canonical-principal-id signer {:allow-v0? true})
                                       (:spki-hex (mldsa65-raw-or-spki-alias signer)))
                          verify-id (if (and (string? sig-or-proof)
                                             (not pqc-only?)
                                             allow-v0?
                                             (not (mldsa65-raw-or-spki-alias signer))
                                             (string? allowed-id)
                                             (not (str/starts-with? allowed-id "echp1")))
                                      allowed-id
                                      canon-id)
                          ver (if (fn? verify-entry-fn)
                                (verify-entry-fn (or verify-id canon-id signer) sig-or-proof msg-bytes opts)
                                (verify verify-id
                                        msg-bytes
                                        sig-or-proof
                                        {:context context
                                         :allow-v0? allow-v0?
                                         :pqc-only? pqc-only?
                                         :revocation-ids revocation-ids
                                         :advisory-twins advisory-twins
                                         :rotation-registry rotation-registry
                                         :dsa-provider dsa-provider
                                         :skip-context-wrap? skip-context-wrap?}))
                          ok? (and (true? (:ok? ver))
                                   (or (not forbid-multisig-proof?)
                                       (not= :multisig-mldsa65 (:signer-alg ver)))
                                   (or (nil? allowed-signer-algs)
                                       (contains? allowed-signer-algs (:signer-alg ver))))]
                      (if ok?
                        (let [sid (or verify-id canon-id signer)]
                          (assoc acc (:eqk matched) {:signer sid :sig (or (:entry ver) sig-or-proof)}))
                        acc)))))
              {}
              entries)
             cnt (count verified-eqs)
             verified-signers (mapv :signer (vals verified-eqs))
             verified-entries (into {} (map (fn [{:keys [signer sig]}] [signer {:signer signer :sig sig}])) (vals verified-eqs))]
         (if (>= cnt th)
           {:ok? true
            :verified-count cnt
            :verified-signers verified-signers
            :verified-entries verified-entries
            :threshold th}
           {:ok? false
            :error :insufficient-quorum
            :verified-count cnt
            :verified-signers verified-signers
            :verified-entries verified-entries
            :threshold th
            :effects [{:fx/type :fx/diagnose
                       :code :insufficient-quorum
                       :reason :insufficient-quorum
                       :severity :error
                       :verified cnt
                       :required th}]}))))))

;; =============================================================================
;; 8. SPKI Normalization & Validator-Set Descriptor Verification
;;    (Extracted from `bitecho.core.circle` in BIP-060 Wave 1B)
;; =============================================================================

(defn normalize-spki-pubkey
  "Canonicalizes an Ed25519 public key (64-char raw hex or 88-char SPKI DER hex,
   in any case, or raw bytes) to lowercase 88-char SPKI DER hex. Returns nil if invalid."
  [pk]
  (let [raw-s (cond
                (string? pk) (str/lower-case (str/trim pk))
                (fressian/bytes? pk) (fressian/bytes->hex pk)
                :else nil)]
    (when (string? raw-s)
      (cond
        (str/starts-with? raw-s "echp1")
        (when (:ok? (crypto/bech32m->principal raw-s)) raw-s)

        (and (= 88 (count raw-s))
             (str/starts-with? raw-s ed25519-spki-prefix-hex)
             (re-matches #"[0-9a-f]{88}" raw-s))
        raw-s

        (and (= 64 (count raw-s))
             (re-matches #"[0-9a-f]{64}" raw-s))
        (str ed25519-spki-prefix-hex raw-s)

        :else nil))))

(defn dedup-spki-pubkeys
  "Canonicalizes and deduplicates a collection of Ed25519 pubkeys into a deterministically
   sorted vector of 88-char SPKI DER hex strings, eliminating 64-vs-88 duplicate-signer bypass."
  [pubkeys]
  (->> pubkeys
       (keep normalize-spki-pubkey)
       distinct
       sort
       vec))

(defn descriptor-cid
  "Computes the 64-char SHA-256 CID of a canonical Fressian-encoded descriptor."
  [descriptor]
  (fressian/bytes->hex (crypto/sha256 (fressian/encode-canonical descriptor))))

(defn validator-set-signing-tuple
  "Returns the domain-separated canonical signing tuple for `:root/validator-set-descriptor` v2."
  [desc]
  ["bitecho-validator-set-v2"
   (str (:network-uri desc))
   (str/lower-case (str (:network-genesis-cid desc)))
   (dissoc desc :root-signatures)])

(defn verify-equivocation-proof?
  "Verifies a fast-ejection equivocation proof: two distinct conflicting signed votes/proposals
   by the same validator pubkey in the same epoch. Delegates signature verification to canonical
   `verify-equivocation` (`Slice P2-B`)."
  ([proof] (verify-equivocation-proof? proof {}))
  ([proof opts]
   (let [pk (normalize-spki-pubkey (:validator-pubkey proof))
         ep (:epoch proof)
         m1 (:message-1 proof)
         s1 (:sig-1 proof)
         m2 (:message-2 proof)
         s2 (:sig-2 proof)]
     (boolean
      (and pk
           (integer? ep)
           (some? m1) (some? m2)
           (or (string? s1) (map? s1))
           (or (string? s2) (map? s2))
           (:ok? (verify-equivocation pk m1 s1 m2 s2 opts)))))))

(def min-validator-activation-lead-epochs
  "Minimum activation lead time in epochs for normal scheduled validator-set rotations
   to preserve Streamlet 3-chain finality (BIP-026 §1.2 P2.2, B4)."
  3)

(defn desc-diag-fail
  "Returns a canonical `{:ok? false :error reason :effects [...]}` failure map."
  ([reason] (desc-diag-fail reason {}))
  ([reason detail]
   {:ok? false
    :error reason
    :effects [(assoc detail :fx/type :fx/diagnose :code reason :reason reason :severity :error)]}))

(defn desc-valid-cid-64?
  "Returns true iff `s` is a 64-char hex CID string."
  [s]
  (and (string? s) (boolean (re-matches #"[0-9a-f]{64}" (str/lower-case (str/trim s))))))

(defn quorum-threshold-count
  "Returns the verified threshold signer count for `pks`, `tuple`, `sigs`, `twins`, `ctx`."
  [pks tuple sigs twins ctx]
  (let [pqc? (boolean (:require-pqc-identity? ctx))]
    (long (or (:verified-count
               (verify-threshold
                pks tuple sigs 1
                {:context :dac :skip-context-wrap? true :allow-v0? (not pqc?) :pqc-only? pqc?
                 :advisory-twins twins :rotation-registry (:rotation-registry ctx)}))
              0))))

(def ^:private valid-cache-incentives #{:free-self-hosted :upfront-fee-ech})
(def ^:private bip024-storage-mandatory-types #{:directory/entity-descriptor :root/validator-set-descriptor})

(defn- valid-retention-policy? [policy]
  (boolean
   (and (map? policy)
        (every? #(and (integer? (get policy %)) (pos? (get policy %)))
                [:max-entries :max-bytes :rotate-every-entries :ttl-epochs])
        (<= (:rotate-every-entries policy) (:max-entries policy)))))

(defn- valid-owner-pubkeys? [owners]
  (boolean (and (coll? owners) (seq owners) (every? #(and (string? %) (boolean (seq %))) owners))))

(defn- valid-storage-accounting? [acct]
  (boolean
   (and (map? acct) (integer? (:bytes-at-rest acct)) (not (neg? (:bytes-at-rest acct)))
        (contains? valid-cache-incentives (:cache-incentive acct))
        (string? (:payer-pubkey acct)) (boolean (seq (:payer-pubkey acct)))
        (number? (:fee-ech acct))
        (if (= :upfront-fee-ech (:cache-incentive acct)) (pos? (:fee-ech acct)) (zero? (:fee-ech acct))))))

(defn- valid-owner-multisig? [ms]
  (boolean
   (and (map? ms) (valid-owner-pubkeys? (:pubkeys ms))
        (integer? (:threshold ms)) (<= 1 (long (:threshold ms)) (count (:pubkeys ms))))))

(defn validate-pointer-discipline
  "Validates state discipline (`:owner-pubkeys` / `:owner-multisig`, `:retention-policy`, `:storage-accounting`)."
  [descriptor]
  (let [has-valid-owner? (or (valid-owner-pubkeys? (:owner-pubkeys descriptor))
                             (valid-owner-multisig? (:owner-multisig descriptor)))
        storage-mandatory? (contains? bip024-storage-mandatory-types (:bitecho/type descriptor))]
    (cond
      (not has-valid-owner?)
      {:ok? false :code :missing-state-owner :detail {:owner-pubkeys (:owner-pubkeys descriptor)
                                                      :owner-multisig (:owner-multisig descriptor)}}
      (not (valid-retention-policy? (:retention-policy descriptor)))
      {:ok? false :code :missing-retention-policy :detail {:retention-policy (:retention-policy descriptor)}}
      (and storage-mandatory? (not (valid-storage-accounting? (:storage-accounting descriptor))))
      {:ok? false :code :missing-storage-accounting :detail {:storage-accounting (:storage-accounting descriptor)}}
      (and (contains? descriptor :storage-accounting)
           (some? (:storage-accounting descriptor))
           (not (valid-storage-accounting? (:storage-accounting descriptor))))
      {:ok? false :code :invalid-storage-accounting :detail {:storage-accounting (:storage-accounting descriptor)}}
      :else
      {:ok? true})))

(defn verify-validator-set-descriptor
  "Verifies a `:root/validator-set-descriptor` v2:
   - Network URI & genesis CID match
   - BIP-016 discipline (`:retention-policy` + `:storage-accounting`)
   - Root Association multisig quorum (excluding advisory twins)
   - Activation lead time (`(- epoch-effective epoch-finalized) >= (max 3 configured-lead-epochs)`,
     `epoch-effective >= not-before-epoch`) OR fast equivocation ejection
     (`epoch-effective >= epoch-finalized + 1`, remaining >= 4) (BIP-026 §1.2 P2.2, B4)."
  [desc ctx]
  (let [root-ms (:root-owner-multisig ctx)
        root-pks (dedup-spki-pubkeys (:pubkeys root-ms))
        root-th (long (or (:threshold root-ms) 1))
        twin-set (or (:advisory-twin-pubkeys ctx) #{})
        configured-lead (long (or (:lead-epochs ctx) 6))
        effective-lead (max min-validator-activation-lead-epochs configured-lead)
        comm-pks (dedup-spki-pubkeys (map :pubkey (:committee desc)))
        ep-fin (long (or (:epoch-finalized desc) 0))
        ep-nb (long (or (:not-before-epoch desc) 0))
        ep-eff (long (or (:epoch-effective desc) 0))
        equiv-ok? (and (some? (:equivocation-proof desc))
                       (verify-equivocation-proof? (:equivocation-proof desc)))
        min-eff (if equiv-ok?
                  (inc ep-fin)
                  (max ep-nb (+ ep-fin effective-lead)))
        tuple (validator-set-signing-tuple desc)
        valid-sigs (quorum-threshold-count root-pks tuple (:root-signatures desc) twin-set ctx)
        disc (validate-pointer-discipline (assoc desc :owner-multisig root-ms))]
    (cond
      (not= :root/validator-set-descriptor (:bitecho/type desc))
      (desc-diag-fail :invalid-validator-descriptor-type)

      (not (desc-valid-cid-64? (:consent-round-cid desc)))
      (desc-diag-fail :missing-or-invalid-consent-round-cid)

      (and (:network-uri ctx) (not= (str (:network-uri ctx)) (str (:network-uri desc))))
      (desc-diag-fail :network-uri-mismatch)

      (and (:network-genesis-cid ctx)
           (not= (str/lower-case (str (:network-genesis-cid ctx)))
                 (str/lower-case (str (:network-genesis-cid desc)))))
      (desc-diag-fail :network-genesis-cid-mismatch)

      (not (:ok? disc))
      (desc-diag-fail (:code disc) (:detail disc))

      (or (empty? comm-pks) (and equiv-ok? (< (count comm-pks) 4)))
      (desc-diag-fail :insufficient-validator-committee-size {:size (count comm-pks)})

      (and (not equiv-ok?) (< (- ep-eff ep-fin) effective-lead))
      (desc-diag-fail :validator-rotation-lead-too-short
                      {:epoch-effective ep-eff
                       :epoch-finalized ep-fin
                       :lead-epochs effective-lead
                       :min-lead min-validator-activation-lead-epochs})

      (< ep-eff min-eff)
      (desc-diag-fail :validator-activation-lead-violated {:epoch-effective ep-eff :min-effective min-eff})

      (< valid-sigs root-th)
      (desc-diag-fail :insufficient-root-signatures {:valid valid-sigs :required root-th})

      :else
      {:ok? true
       :cid (descriptor-cid desc)
       :committee comm-pks
       :epoch-effective ep-eff
       :quorum-threshold (long (:quorum-threshold desc))})))

(defn principal-in-set?
  "Returns true iff `pk` matches any principal in `id-set` directly or via `rotation-registry`."
  [pk id-set rotation-registry]
  (boolean
   (when (and pk (seq id-set))
     (let [als (when (map? rotation-registry)
                 (identity-alias-set pk rotation-registry))]
       (or (contains? id-set pk)
           (and (seq als) (some id-set als))
           (some #(principal-equal? pk % rotation-registry) id-set))))))

;; =============================================================================
;; Witness Key Normalization, Quorum Batch Proofs & Trust-Root Manifest Verifiers (BIP-082-W4a)
;; =============================================================================

(def canonical-witness-slash-sink
  "Canonical non-spending slash destination SPKI pubkey for forfeited witness bonds."
  "302a300506032b6570032100000000000000000000000000000000000000000000000000000000736c617368")

(def default-witness-election-params
  "Canonical operational parameters for permissionless rotatable witness election (`BIP-050 §2`)."
  {:schema "bitecho.witness-election-params/v1"
   :desired-k 5
   :min-k 3
   :min-witness-bond-ech 10000
   :max-committee-validity-epochs 128
   :witness-anchor-interval-epochs 64
   :equivocation-ban-epochs 512
   :min-activation-lead-epochs 3
   :max-future-drift-epochs 2
   :wave1b-election-activation-epoch nil
   :slash-sink canonical-witness-slash-sink})

(defn normalize-witness-pubkey
  "Normalizes an Ed25519 (raw 32 B / SPKI 44 B) or ML-DSA-65 (raw 1952 B / SPKI 1974 B)
   public key to lowercase SPKI hex. Returns `nil` for invalid encodings."
  [pk]
  (when-let [s (schema/normalize-hex pk)]
    (let [len (count s)
          hex? (boolean (re-matches #"^[0-9a-f]+$" s))]
      (cond
        (and hex? (= 88 len) (str/starts-with? s ed25519-spki-prefix-hex)) s
        (and hex? (= 64 len)) (str ed25519-spki-prefix-hex s)
        (and hex? (= (* 2 pqc/mldsa65-spki-pk-bytes) len) (str/starts-with? s pqc/mldsa65-spki-prefix-hex)) s
        (and hex? (= (* 2 pqc/mldsa65-pk-bytes) len)) (str pqc/mldsa65-spki-prefix-hex s)
        :else nil))))

(defn pqc-witness-pubkey?
  "Returns true iff `pk` normalizes to a FIPS 204 ML-DSA-65 public key."
  [pk]
  (boolean (when-let [norm (normalize-witness-pubkey pk)]
             (= (* 2 pqc/mldsa65-spki-pk-bytes) (count norm)))))

(defn- witness-fail
  ([code detail] (witness-fail code :witness-election detail))
  ([code phase detail]
   {:ok? false :error code
    :effects [(merge {:fx/type :fx/diagnose :code code :phase phase :last-error code :dropped 1} detail)]}))

(defn sign-canonical-witness
  "Signs canonical Fressian bytes of `tuple` with either `:ed25519` or `:mldsa65` keypair."
  ([kp tuple] (sign-canonical-witness kp tuple nil))
  ([kp tuple dsa-provider]
   (let [alg (or (:alg kp) (when (pqc-witness-pubkey? (schema/kget kp :pub-hex :public)) :mldsa65) :ed25519)
         msg-bytes (fressian/encode-canonical tuple)]
     (if (= :mldsa65 alg)
       (let [res (pqc/mldsa65-sign (or dsa-provider (pqc/default-mldsa65-provider)) (:private kp) msg-bytes)]
         (if (:ok? res)
           (str/lower-case (fressian/bytes->hex (:signature res)))
           (throw (ex-info "ML-DSA-65 witness signing failed" res))))
       (:sig (prove (:private kp) msg-bytes))))))

(defn witness-th-opts "Builds `verify-threshold` options for witness quorum verification." [{:keys [require-pqc-identity? dsa-provider rotation-registry]}]
  (let [pqc? (boolean require-pqc-identity?)]
    {:pqc-only? pqc? :allow-v0? (not pqc?) :dsa-provider dsa-provider :rotation-registry rotation-registry}))

(defn verify-canonical-witness
  "Verifies signature over `tuple` canonical Fressian bytes against `pubkey`."
  ([pubkey tuple sig] (verify-canonical-witness pubkey tuple sig {}))
  ([pubkey tuple sig opts]
   (let [norm-pk (normalize-witness-pubkey pubkey)
         msg-bytes (fressian/encode-canonical tuple)
         eff-sig (if (and (map? sig) (:sig sig) (not (contains? sig :signer-alg))) (:sig sig) sig)]
     (boolean (and norm-pk (fressian/bytes? msg-bytes)
                   (:ok? (verify norm-pk msg-bytes eff-sig (witness-th-opts opts))))))))

(defn canonical-candidate-summary "Projects a witness candidate into its canonical pool summary map." [cand]
  {:pubkey (normalize-witness-pubkey (:pubkey cand))
   :operator-id (str (:operator-id cand))
   :controller-prefix (str (:controller-prefix cand))
   :escrow-cid (str (get-in cand [:bond-proof :escrow-cid]))
   :commercial-affiliation (:commercial-affiliation cand)})

(defn compute-candidate-pool-cid "Computes canonical SHA-256 CID for a sorted witness candidate pool." [eligible-pool]
  (str/lower-case
   (crypto/sha256-hex
    (fressian/encode-canonical (->> (or eligible-pool []) (map canonical-candidate-summary) (sort-by :pubkey) vec)))))

(defn extract-qc-digest "Extracts normalized 64-hex QC block digest from a finalized QC map." [final-qc]
  (when (and (map? final-qc) (= :validator (:source final-qc)) (integer? (:epoch final-qc)) (true? (:verified? final-qc)))
    (schema/normalize-hex (or (:qc-hash final-qc) (:state-root final-qc)
                              (crypto/sha256-hex (fressian/encode-canonical final-qc))))))

(defn compute-election-seed "Computes deterministic sortition seed from QC digest, subnet, and generation." [network-uri subnet-id final-qc-epoch qc-hash genesis-cid]
  (str/lower-case
   (crypto/sha256-hex
    (fressian/encode-canonical
     ["bitecho-witness-election-v1" (str network-uri) (str subnet-id)
      (long final-qc-epoch) (schema/normalize-hex qc-hash) (schema/normalize-hex genesis-cid)]))))

(defn compute-witness-ticket "Computes deterministic SHA-256 sortition ticket for a witness candidate." [seed pubkey operator-id controller-prefix]
  (str/lower-case
   (crypto/sha256-hex
    (fressian/encode-canonical
     ["bitecho-witness-ticket-v1" (schema/normalize-hex seed)
      (or (normalize-witness-pubkey pubkey) (schema/normalize-hex pubkey))
      (str operator-id) (str controller-prefix)]))))

(defn derive-elected-witness-committee "Elects an operator-disjoint witness committee via deterministic ticket sortition." [eligible-pool {:keys [network-uri subnet-id final-qc genesis-cid desired-k min-k] :or {desired-k 5 min-k 3}}]
  (let [qc-hash (extract-qc-digest final-qc)]
    (cond
      (nil? qc-hash) (witness-fail :witness-election-qc-missing :election {:subnet-id subnet-id})
      (or (not (schema/non-blank-string? network-uri))
          (not (schema/non-blank-string? subnet-id))
          (not (schema/valid-cid64? genesis-cid)))
      (witness-fail :witness-election-qc-missing :election {:reason :missing-network-context})
      :else
      (let [seed (compute-election-seed network-uri subnet-id (long (:epoch final-qc)) qc-hash genesis-cid)
            pool-cid (compute-candidate-pool-cid eligible-pool)
            scored (->> (or eligible-pool [])
                        (map #(let [s (canonical-candidate-summary %)]
                                (assoc s :ticket (compute-witness-ticket seed (:pubkey s) (:operator-id s) (:controller-prefix s)))))
                        (sort-by (juxt :ticket :pubkey)))
            unique-by-op (:picked (reduce (fn [acc item]
                                            (let [ok [(:operator-id item) (:controller-prefix item)]]
                                              (if (contains? (:seen acc) ok)
                                                acc
                                                (-> acc (update :seen conj ok) (update :picked conj (dissoc item :ticket))))))
                                          {:seen #{} :picked []} scored))
            min-req (max 3 (long min-k))
            avail (count unique-by-op)]
        (if (< avail min-req)
          (witness-fail :witness-insufficient-eligible-candidates :election {:available avail :required min-req})
          (let [k (max min-req (min (long desired-k) avail))]
            {:ok? true
             :committee (vec (take k unique-by-op))
             :quorum-threshold (max 2 (long (platform/ceil (/ (* 2.0 (double k)) 3.0))))
             :election-seed seed :qc-hash qc-hash :candidate-pool-cid pool-cid :effects []}))))))

(defn committee-descriptor-core "Strips signatures and CID fields to produce canonical committee descriptor core." [desc]
  (dissoc (if (map? desc) desc {})
          :network-uri :network-genesis-cid :subnet-id :rotation-kind
          :committee-epoch :prev-descriptor-cid :candidate-pool-cid :signatures :descriptor-cid))

(defn committee-descriptor-signing-tuple "Canonical signing tuple for a witness committee descriptor." [desc]
  ["bitecho-witness-committee-v1"
   (str (:network-uri desc))
   (schema/normalize-hex (:network-genesis-cid desc))
   (str (:subnet-id desc))
   (:rotation-kind desc)
   (schema/long0 (:committee-epoch desc))
   (when-let [p (:prev-descriptor-cid desc)] (schema/normalize-hex p))
   (schema/normalize-hex (:candidate-pool-cid desc))
   (committee-descriptor-core desc)])

(defn compute-descriptor-cid "Computes canonical SHA-256 CID of a witness committee descriptor." [desc]
  (str/lower-case (crypto/sha256-hex (fressian/encode-canonical (dissoc desc :descriptor-cid)))))

(defn sign-witness-committee-descriptor "Signs a witness committee descriptor across `signers`." ([desc signers] (sign-witness-committee-descriptor desc signers nil))
  ([desc signers dsa-provider]
   (let [tuple (committee-descriptor-signing-tuple desc)
         sigs (mapv (fn [kp] {:pubkey (normalize-witness-pubkey (schema/kget kp :pub-hex :public))
                              :sig (sign-canonical-witness kp tuple dsa-provider)}) signers)
         with-sigs (assoc desc :signatures sigs)]
     (assoc with-sigs :descriptor-cid (compute-descriptor-cid with-sigs)))))

(defn verify-equivocation-proof "Verifies a cryptographic witness double-sign equivocation proof." ([proof] (verify-equivocation-proof proof {}))
  ([proof {:keys [committee require-pqc-identity? dsa-provider]}]
   (if-not (map? proof)
     (witness-fail :invalid-equivocation-proof :equivocation {})
     (let [bad-pk (normalize-witness-pubkey (:pubkey proof))
           m1 (:msg1 proof) m2 (:msg2 proof) s1 (:sig1 proof) s2 (:sig2 proof)
           comm-entry (first (filter #(= bad-pk (normalize-witness-pubkey (:pubkey %))) committee))
           in-comm? (or (empty? committee) (some? comm-entry))
           batch-eq? (and (vector? m1) (vector? m2) (= 4 (count m1) (count m2))
                          (= "bitecho-subnet-merkle-witness-v1" (first m1) (first m2))
                          (= (second m1) (second m2)) (= (nth m1 2) (nth m2 2)) (not= (nth m1 3) (nth m2 3)))
           desc-eq? (and (vector? m1) (vector? m2) (= 9 (count m1) (count m2))
                         (= "bitecho-witness-committee-v1" (first m1) (first m2))
                         (= (nth m1 1) (nth m2 1)) (= (nth m1 2) (nth m2 2)) (= (nth m1 3) (nth m2 3))
                         (= (nth m1 5) (nth m2 5)) (= (nth m1 6) (nth m2 6))
                         (not= (compute-descriptor-cid (nth m1 8)) (compute-descriptor-cid (nth m2 8))))]
       (if (and bad-pk in-comm? (or batch-eq? desc-eq?)
                (:ok? (verify-equivocation bad-pk m1 s1 m2 s2 {:require-pqc-identity? require-pqc-identity? :dsa-provider dsa-provider})))
         {:ok? true :bad-pubkey bad-pk :operator-id (:operator-id comm-entry)
          :controller-prefix (:controller-prefix comm-entry) :escrow-cid (:escrow-cid comm-entry)}
         (witness-fail :invalid-equivocation-proof :equivocation {:pubkey bad-pk}))))))

(defn verify-witness-committee-descriptor "Verifies sortition, operator diversity, and handoff quorum of a committee descriptor." [desc prev-desc {:keys [eligible-pool final-qc validator-committee governance-signers
                                                                                                                                                          genesis-cid network-uri policy configured-lead
                                                                                                                                                          existing-disqualified require-pqc-identity? dsa-provider]
                                                                                                                                                   :or {configured-lead 3}}]
  (if-not (and (map? desc) (= "bitecho.witness-committee-descriptor/v1" (:schema desc))
               (= :witness/committee-descriptor (:bitecho/type desc)))
    (witness-fail :untrusted-witness-committee :descriptor {:reason :malformed-descriptor})
    (let [eff-pol (merge default-witness-election-params (or policy {}))
          q-thresh (schema/long0 (:quorum-threshold desc))
          sigs (:signatures desc)
          sig-budget (+ q-thresh 2)]
      (if (or (<= q-thresh 0) (not (sequential? sigs)) (> (count sigs) sig-budget))
        (witness-fail :witness-signature-budget-exceeded :descriptor {:sig-count (when (sequential? sigs) (count sigs)) :budget sig-budget})
        (let [rkind (:rotation-kind desc)
              net-uri (or network-uri (:network-uri desc))
              gen-cid (or genesis-cid (:network-genesis-cid desc))
              sub-id (:subnet-id desc)
              c-ep (long (or (:committee-epoch desc) -1))
              ep-fin (long (or (:epoch-finalized desc) -1))
              ep-nb (schema/long0 (:not-before-epoch desc))
              ep-eff (long (or (:epoch-effective desc) -1))
              v-from (long (or (:valid-from-epoch desc) -1))
              v-until (long (or (:valid-until-epoch desc) -1))
              min-ke (schema/long0 (:min-key-epoch desc))
              max-val-span (long (:max-committee-validity-epochs eff-pol))
              eff-lead (max 3 (long configured-lead))
              prev-cid (when prev-desc (compute-descriptor-cid prev-desc))
              computed-cid (compute-descriptor-cid desc)
              exp-min-ke (if prev-desc (schema/long0 (:min-key-epoch prev-desc)) 1)
              outgoing-pks (when prev-desc (mapv :pubkey (:committee prev-desc)))
              outgoing-thresh (when prev-desc (long (:quorum-threshold prev-desc)))
              val-pks (vec (keep normalize-witness-pubkey validator-committee))
              val-thresh (when (seq val-pks) (max 1 (long (platform/ceil (* (/ 2.0 3.0) (count val-pks))))))
              gov-pks (vec (keep normalize-witness-pubkey governance-signers))
              gov-thresh (when (seq gov-pks) (max 1 (long (platform/ceil (* (/ 2.0 3.0) (count gov-pks))))))
              tuple (committee-descriptor-signing-tuple desc)
              th-opts (witness-th-opts {:require-pqc-identity? require-pqc-identity? :dsa-provider dsa-provider})
              out-res (when prev-desc (verify-threshold outgoing-pks tuple sigs outgoing-thresh th-opts))
              val-res (when val-thresh (verify-threshold val-pks tuple sigs val-thresh th-opts))
              gov-res (when gov-thresh (verify-threshold gov-pks tuple sigs gov-thresh th-opts))
              auth-ok? (or (:ok? out-res) (:ok? val-res) (:ok? gov-res))]
          (cond
            (not (contains? #{:scheduled-election :equivocation-ejection} rkind))
            (witness-fail :untrusted-witness-committee :descriptor {:rotation-kind rkind})

            (or (not= (str net-uri) (str (:network-uri desc)))
                (not= (schema/normalize-hex gen-cid) (schema/normalize-hex (:network-genesis-cid desc)))
                (not (schema/non-blank-string? sub-id)))
            (witness-fail :untrusted-witness-committee :descriptor {:subnet-id sub-id})

            (and (some? (:descriptor-cid desc)) (not= (schema/normalize-hex (:descriptor-cid desc)) computed-cid))
            (witness-fail :untrusted-witness-committee :descriptor {:reason :descriptor-cid-mismatch})

            (or (< c-ep 1)
                (and prev-desc (or (<= c-ep (long (:committee-epoch prev-desc)))
                                   (not= (schema/normalize-hex (:prev-descriptor-cid desc)) prev-cid)
                                   (not= (str (:subnet-id prev-desc)) (str sub-id))))
                (and (nil? prev-desc) (some? (:prev-descriptor-cid desc)))
                (< min-ke exp-min-ke))
            (witness-fail :untrusted-witness-committee :descriptor {:committee-epoch c-ep :min-key-epoch min-ke})

            (or (not= v-from ep-eff) (< v-until v-from) (> (- v-until v-from) max-val-span))
            (witness-fail :untrusted-witness-committee :descriptor {:valid-from v-from :valid-until v-until})

            (and (= :scheduled-election rkind) (or (< (- ep-eff ep-fin) eff-lead) (< ep-eff ep-nb)))
            (witness-fail :witness-rotation-lead-too-short :descriptor {:epoch-effective ep-eff :epoch-finalized ep-fin :not-before ep-nb})

            (and (= :equivocation-ejection rkind) (< ep-eff (inc ep-fin)))
            (witness-fail :witness-rotation-lead-too-short :descriptor {:epoch-effective ep-eff :epoch-finalized ep-fin})

            (not auth-ok?)
            (witness-fail :untrusted-witness-committee :descriptor {:reason :insufficient-handover-sigs})

            (= :equivocation-ejection rkind)
            (if-not prev-desc
              (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-requires-prev-descriptor})
              (let [eq-res (verify-equivocation-proof (:equivocation-proof desc)
                                                      {:committee (:committee prev-desc) :require-pqc-identity? require-pqc-identity? :dsa-provider dsa-provider})
                    bad-pk (:bad-pubkey eq-res)
                    expected-surv (vec (remove #(= bad-pk (normalize-witness-pubkey (:pubkey %))) (:committee prev-desc)))
                    k' (count expected-surv)]
                (cond
                  (not (:ok? eq-res)) eq-res
                  (or (< k' 3) (< (count (:committee desc)) 3))
                  (witness-fail :witness-committee-too-small :descriptor {:surviving-size (min k' (count (:committee desc)))})
                  (not= (mapv canonical-candidate-summary (:committee desc)) (mapv canonical-candidate-summary expected-surv))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-committee-mismatch})
                  (not= q-thresh (max 2 (long (platform/ceil (/ (* 2.0 (double k')) 3.0)))))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-threshold-mismatch})
                  (or (not= [bad-pk] (mapv normalize-witness-pubkey (:ejected-members desc)))
                      (not= (schema/normalize-hex (:election-seed desc)) (schema/normalize-hex (:election-seed prev-desc))))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :ejection-seed-or-members-mismatch})
                  :else
                  (let [ban-entry {:pubkey bad-pk :operator-id (:operator-id eq-res) :controller-prefix (:controller-prefix eq-res)
                                   :escrow-cid (:escrow-cid eq-res) :forfeited-at-epoch ep-fin
                                   :disqualified-until-epoch (+ ep-fin (long (:equivocation-ban-epochs eff-pol)))}]
                    {:ok? true :descriptor (assoc desc :descriptor-cid computed-cid) :quorum-threshold q-thresh
                     :committee expected-surv :disqualified-candidates (conj (vec existing-disqualified) ban-entry)
                     :slashed-record ban-entry :valid-signers (set (:verified-signers out-res)) :effects []}))))

            :else
            (cond
              (or (some? (:equivocation-proof desc)) (seq (:ejected-members desc)))
              (witness-fail :untrusted-witness-committee :descriptor {:reason :scheduled-election-has-ejection-fields})

              (some? eligible-pool)
              (let [derived-pool-cid (compute-candidate-pool-cid eligible-pool)
                    el-res (derive-elected-witness-committee
                            eligible-pool {:network-uri net-uri :subnet-id sub-id
                                           :final-qc (or final-qc {:source :validator :verified? true :epoch ep-fin :qc-hash (:qc-hash desc)})
                                           :genesis-cid gen-cid :desired-k (long (:desired-k eff-pol)) :min-k (long (:min-k eff-pol))})]
                (cond
                  (not= (schema/normalize-hex (:candidate-pool-cid desc)) derived-pool-cid)
                  (witness-fail :witness-pool-cid-mismatch :descriptor {:expected derived-pool-cid :actual (:candidate-pool-cid desc)})
                  (not (:ok? el-res)) el-res
                  (or (not= (mapv canonical-candidate-summary (:committee desc)) (mapv canonical-candidate-summary (:committee el-res)))
                      (not= q-thresh (:quorum-threshold el-res))
                      (not= (schema/normalize-hex (:election-seed desc)) (:election-seed el-res)))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :committee-derivation-mismatch})
                  :else
                  {:ok? true :descriptor (assoc desc :descriptor-cid computed-cid) :quorum-threshold q-thresh
                   :committee (:committee desc) :disqualified-candidates (vec existing-disqualified)
                   :valid-signers (into (set (:verified-signers out-res)) (:verified-signers val-res)) :effects []}))

              :else
              (let [k (count (:committee desc))
                    exp-q (max 2 (long (platform/ceil (/ (* 2.0 (double k)) 3.0))))]
                (if (or (< k 3) (not= q-thresh exp-q)
                        (not (schema/valid-cid64? (:candidate-pool-cid desc)))
                        (not (schema/valid-cid64? (:qc-hash desc)))
                        (not (schema/valid-cid64? (:election-seed desc))))
                  (witness-fail :untrusted-witness-committee :descriptor {:reason :invalid-committee-anchors})
                  {:ok? true :descriptor (assoc desc :descriptor-cid computed-cid) :quorum-threshold q-thresh
                   :committee (:committee desc) :disqualified-candidates (vec existing-disqualified)
                   :valid-signers (into (set (:verified-signers out-res)) (:verified-signers val-res)) :effects []})))))))))

(defn verify-committee-descriptor-chain "Verifies a contiguous chain of witness committee descriptors from genesis." [descriptors ctx]
  (if (empty? descriptors)
    (witness-fail :untrusted-witness-committee :descriptor-chain {:reason :empty-chain})
    (loop [rem (vec descriptors) prev nil disq (vec (:existing-disqualified ctx)) verified []]
      (if (empty? rem)
        {:ok? true :chain verified :active-descriptor (peek verified) :disqualified-candidates disq :effects []}
        (let [r (verify-witness-committee-descriptor (first rem) prev (assoc ctx :existing-disqualified disq))]
          (if-not (:ok? r) r (recur (rest rem) (:descriptor r) (:disqualified-candidates r) (conj verified (:descriptor r)))))))))

(defn witness-bucket-id "Computes integer witness cadence bucket ID for `witness-epoch`." ([witness-epoch] (witness-bucket-id witness-epoch 64))
  ([witness-epoch interval-epochs] (quot (long witness-epoch) (max 1 (long interval-epochs)))))

(defn check-witness-cadence "Enforces one canonical witness batch per cadence bucket without equivocation." ([seen-buckets subnet-id witness-epoch merkle-root]
                                                                                                             (check-witness-cadence seen-buckets subnet-id witness-epoch merkle-root 64))
  ([seen-buckets subnet-id witness-epoch merkle-root interval-epochs]
   (let [bucket [subnet-id (witness-bucket-id witness-epoch interval-epochs)]
         mroot (schema/normalize-hex merkle-root)
         existing (get seen-buckets bucket)]
     (cond
       (nil? existing) {:ok? true :buckets (assoc (or seen-buckets {}) bucket {:witness-epoch witness-epoch :merkle-root mroot})}
       (and (= (long (:witness-epoch existing)) (long witness-epoch)) (= (:merkle-root existing) mroot))
       {:ok? true :buckets seen-buckets}
       :else (witness-fail :witness-cadence-exceeded :cadence
                           {:subnet-id subnet-id :bucket bucket :existing-epoch (:witness-epoch existing) :incoming-epoch witness-epoch})))))

(defn verify-witness-batch-quorum "Verifies witness committee threshold quorum over a batch Merkle root." ([subnet-id witness-epoch merkle-root sigs desc]
                                                                                                           (verify-witness-batch-quorum subnet-id witness-epoch merkle-root sigs desc {}))
  ([subnet-id witness-epoch merkle-root sigs desc opts]
   (if-not (and (map? desc) (integer? witness-epoch) (schema/non-blank-string? merkle-root))
     (witness-fail :untrusted-witness-committee :batch-verify {:subnet-id subnet-id})
     (let [q-thresh (schema/long0 (:quorum-threshold desc) 4)
           budget (+ q-thresh 2)]
       (if (or (not (sequential? sigs)) (> (count sigs) budget))
         (witness-fail :witness-signature-budget-exceeded :batch-verify {:sig-count (when (sequential? sigs) (count sigs)) :budget budget})
         (let [w-ep (long witness-epoch)
               v-from (schema/long0 (:valid-from-epoch desc))
               v-until (long (or (:valid-until-epoch desc) -1))]
           (if (or (< w-ep v-from) (> w-ep v-until))
             (witness-fail :mode-b-stale-checkpoint :batch-verify {:witness-epoch w-ep :valid-from v-from :valid-until v-until})
             (let [tuple ["bitecho-subnet-merkle-witness-v1" (str subnet-id) w-ep (schema/normalize-hex merkle-root)]
                   res (verify-threshold (mapv :pubkey (:committee desc)) tuple sigs q-thresh (witness-th-opts opts))
                   valid-n (schema/long0 (:verified-count res))]
               (if (< valid-n q-thresh)
                 (witness-fail :untrusted-witness-committee :batch-verify {:valid-witness-sigs valid-n :required q-thresh})
                 {:ok? true :valid-witness-sigs valid-n :quorum-threshold q-thresh :signers (set (:verified-signers res)) :effects []})))))))))

(def lkg-recovery-marker-spec
  "Contract for single-use operator rollback reset marker `<state-dir>/lkg-recovery.marker`."
  {:marker-filename "lkg-recovery.marker" :mode "0600" :fsync-file? true :fsync-parent-dir? true :consume-once? true})

(defn- diagnose-fail [code detail]
  {:ok? false :error code :effects [(merge {:fx/type :fx/diagnose :code code :last-error code} detail)]})

(defn- valid-genesis-committee? [gc]
  (let [members (when (map? gc) (:members gc))
        threshold (when (map? gc) (:threshold gc))]
    (and (map? gc) (schema/non-blank-str? (:committee-id gc))
         (sequential? members) (>= (count members) 1)
         (integer? threshold) (<= 1 (long threshold) (count members))
         (every? schema/valid-principal? members)
         (= (count members) (count (distinct (map str/lower-case members)))))))

(defn- valid-witness-members? [members commercial-operators]
  (let [comm-set (into #{} (map str) (or commercial-operators #{}))]
    (and (vector? members) (>= (count members) 3)
         (every? (fn [m]
                   (and (map? m) (schema/non-blank-str? (:witness/operator-id m))
                        (= :non-commercial-independent (:operator-kind m))
                        (= :none (:commercial-affiliation m))
                        (every? #(contains? (:disjoint-from-commercial-operators m) %) [:indexer :relay :carrier])
                        (not (contains? comm-set (:witness/operator-id m)))
                        (schema/valid-principal? (:pubkey m))))
                 members)
         (let [op-ids (mapv :witness/operator-id members)
               pks (mapv #(str/lower-case (:pubkey %)) members)]
           (and (= (count op-ids) (count (distinct op-ids)))
                (= (count pks) (count (distinct pks))))))))

(defn trusted-root-manifest-digest "Computes canonical SHA-256 digest of a trusted-root manifest." [manifest]
  (str/lower-case (crypto/sha256-hex (fressian/encode-canonical (dissoc (if (map? manifest) manifest {}) :manifest/sha256)))))

(defn verify-trusted-root-manifest "Verifies digest, operator independence, and sunset bounds of a trusted-root manifest." ([manifest] (verify-trusted-root-manifest manifest nil))
  ([manifest {:keys [expected-digest active-generation commercial-operators]}]
   (let [gen-ctx (or active-generation (:release-generation manifest))]
     (cond
       (or (not (map? manifest)) (not (and (integer? (:release-generation manifest)) (pos? (long (:release-generation manifest))))))
       (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})
       :else
       (let [computed (trusted-root-manifest-digest manifest)
             exp-str (when (schema/non-blank-str? expected-digest) (schema/lower-trim expected-digest))
             emb-str (when (schema/non-blank-str? (:manifest/sha256 manifest)) (schema/lower-trim (:manifest/sha256 manifest)))
             sunset (:witness-sunset manifest)
             sunset-ok? (and (map? sunset) (= :whichever-first (:policy sunset))
                             (integer? (:max-days sunset)) (<= 1 (long (:max-days sunset)) 90)
                             (integer? (:max-epochs sunset)) (<= 1 (long (:max-epochs sunset)) 100000))
             wc (:trusted-witness-committee manifest)
             threshold (schema/long0 (:threshold wc))]
         (cond
           (or (not emb-str) (not= emb-str computed) (and exp-str (not= exp-str computed)))
           (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx :expected-digest (or exp-str emb-str) :computed-digest computed})
           (or (not sunset-ok?) (not (valid-genesis-committee? (:genesis-validator-committee manifest))))
           (diagnose-fail :trusted-root-manifest-unavailable {:phase :boot :generation gen-ctx})
           (or (< threshold 2) (> threshold (count (:members wc)))
               (not (true? (:operator-independence-certified? wc)))
               (not (valid-witness-members? (:members wc) commercial-operators)))
           (diagnose-fail :untrusted-witness-committee {:phase :boot :generation gen-ctx :threshold threshold})
           :else
           {:ok? true :digest computed :release-generation (long (:release-generation manifest)) :manifest manifest :effects []}))))))

(defn verify-pupd1-trust-root-update "Verifies monotonic release-generation and digest of a P-UPD-1 trust-root update." [active-manifest incoming-manifest {:keys [expected-digest active-generation commercial-operators
                                                                                                                                                                   elapsed-days-since-pin elapsed-epochs-since-pin]}]
  (let [sunset (or (:witness-sunset active-manifest) {:max-days 90 :max-epochs 100000})
        max-days (schema/long0 (:max-days sunset) 90)
        max-epochs (schema/long0 (:max-epochs sunset) 100000)
        cur-gen (long (or active-generation (:release-generation active-manifest) 1))]
    (cond
      (or (and (integer? elapsed-days-since-pin) (>= (long elapsed-days-since-pin) max-days))
          (and (integer? elapsed-epochs-since-pin) (>= (long elapsed-epochs-since-pin) max-epochs)))
      (diagnose-fail :mode-b-witness-pin-sunset-expired {:phase :pupd1 :active-generation cur-gen :elapsed-days elapsed-days-since-pin :elapsed-epochs elapsed-epochs-since-pin})
      (not (map? incoming-manifest))
      (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :active-generation cur-gen :incoming-generation nil})
      :else
      (let [v (verify-trusted-root-manifest incoming-manifest {:expected-digest expected-digest :active-generation cur-gen :commercial-operators commercial-operators})]
        (cond
          (not (:ok? v))
          (if (= :untrusted-witness-committee (:error v))
            v
            (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :active-generation cur-gen :incoming-generation (:release-generation incoming-manifest)}))
          (< (long (:release-generation incoming-manifest)) cur-gen)
          (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :active-generation cur-gen :incoming-generation (long (:release-generation incoming-manifest))})
          :else
          {:ok? true :digest (:digest v) :release-generation (long (:release-generation incoming-manifest)) :manifest incoming-manifest :effects []})))))

(defn check-floor-release-generation "Checks persisted Mode-B floor generation against active release and LKG marker hygiene." [persisted-floors active-generation {:keys [lkg-recovery? chain-state-qc max-checkpoint-staleness-epochs marker-mode marker-fsynced?]
                                                                                                                                                                    :or {lkg-recovery? false max-checkpoint-staleness-epochs 8}}]
  (let [active-gen (long active-generation)
        persisted-gen (when (map? persisted-floors) (:release-generation persisted-floors))]
    (cond
      (not (and (map? persisted-floors) (integer? persisted-gen)))
      {:ok? true :action :missing-floors :reseed-required? true :consume-marker? false
       :floors {:release-generation active-gen :floor-epoch 0 :pointer-floor 0 :known-head-floors {}}
       :effects [{:fx/type :fx/diagnose :code :mode-b-floors-missing-rebootstrap :generation active-gen :last-error :floors-missing}]}

      (<= (long persisted-gen) active-gen)
      {:ok? true :action :preserved :reseed-required? false :consume-marker? false
       :floors (assoc persisted-floors :release-generation active-gen)
       :effects (if (true? lkg-recovery?)
                  [{:fx/type :fx/diagnose :code :lkg-recovery-ignored-not-rollback :generation active-gen :persisted-generation (long persisted-gen) :last-error :not-a-rollback}]
                  [])}

      (not (true? lkg-recovery?))
      (diagnose-fail :mode-b-floor-release-generation-mismatch {:generation active-gen :persisted-generation (long persisted-gen) :last-error :release-generation-mismatch})

      (or (not= "0600" marker-mode) (not (true? marker-fsynced?)))
      (diagnose-fail :lkg-recovery-marker-unhygienic {:generation active-gen :persisted-generation (long persisted-gen) :marker-mode marker-mode :marker-fsynced? marker-fsynced? :last-error :marker-unhygienic})

      (not (and (map? chain-state-qc) (true? (:verified? chain-state-qc))
                (integer? (:finalized-epoch chain-state-qc)) (not (neg? (long (:finalized-epoch chain-state-qc))))))
      (diagnose-fail :mode-b-lkg-recovery-qc-missing {:generation active-gen :persisted-generation (long persisted-gen) :last-error :qc-missing})

      :else
      (let [p-gen (long persisted-gen)
            new-floor (max 0 (- (long (:finalized-epoch chain-state-qc)) (max 0 (long (or max-checkpoint-staleness-epochs 8)))))]
        {:ok? true :action :lkg-reset :reseed-required? true :consume-marker? true :marker-spec lkg-recovery-marker-spec
         :floors {:release-generation active-gen :floor-epoch new-floor :pointer-floor new-floor :known-head-floors {} :recovered-from-gen p-gen}
         :effects [{:fx/type :fx/diagnose :code :mode-b-lkg-floor-reset :generation active-gen :persisted-generation p-gen :recovered-floor-epoch new-floor}]}))))

(def ^:private wire-marker-prefix (str "__BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__:"))
(def ^:private wire-marker-suffix (str ":__END_BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__"))
(def ^:private wire-marker-regex (re-pattern (str wire-marker-prefix "([0-9a-fA-F]+)" wire-marker-suffix)))

(defn encode-bundle-trusted-root-marker "Encodes a trusted-root manifest into an embeddable bundle marker string." [manifest]
  (str wire-marker-prefix (str/lower-case (fressian/bytes->hex (fressian/utf8->bytes (pr-str manifest)))) wire-marker-suffix))

(defn extract-bundle-trusted-root-manifest "Extracts and verifies a unique trusted-root manifest marker from bundle text." [payload]
  (let [txt (cond (string? payload) payload
                  (fressian/bytes? payload) (platform/safe-try #(fressian/bytes->utf8 payload))
                  :else nil)]
    (if-not (string? txt)
      (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :unreadable-bundle-payload})
      (let [matches (vec (re-seq wire-marker-regex txt))
            distinct-hexes (vec (distinct (map #(str/lower-case (second %)) matches)))]
        (cond
          (empty? matches) (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :missing-trusted-root-carrier})
          (> (count distinct-hexes) 1)
          (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :ambiguous-trusted-root-carrier :match-count (count matches) :distinct-count (count distinct-hexes)})
          :else
          (let [hx (first distinct-hexes)
                m (platform/safe-try #(when (and (string? hx) (pos? (count hx)) (even? (count hx)) (re-matches #"^[0-9a-fA-F]+$" hx))
                                        (let [p (fressian/read-edn-bounded (fressian/bytes->utf8 (fressian/hex->bytes (str/lower-case hx))))]
                                          (when (map? p) p))))]
            (if m {:ok? true :manifest m :effects []}
                (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :cause :corrupt-trusted-root-carrier}))))))))

(defn plan-pupd1-pre-swap-trust-root-check "Verifies embedded bundle trust-root continuity before atomic P-UPD-1 swap." ([active-manifest incoming-manifest-or-carrier]
                                                                                                                         (plan-pupd1-pre-swap-trust-root-check active-manifest incoming-manifest-or-carrier nil))
  ([active-manifest incoming-manifest-or-carrier opts]
   (let [extracted (cond
                     (map? incoming-manifest-or-carrier) {:ok? true :manifest incoming-manifest-or-carrier}
                     (or (string? incoming-manifest-or-carrier) (fressian/bytes? incoming-manifest-or-carrier))
                     (extract-bundle-trusted-root-manifest incoming-manifest-or-carrier)
                     :else (diagnose-fail :pupd1-trust-root-mismatch {:phase :pupd1 :active-generation (:release-generation active-manifest) :cause :missing-incoming-manifest}))]
     (if-not (:ok? extracted)
       (-> extracted (assoc :preserve-active? true :preserve-lkg? true)
           (update-in [:effects 0] merge {:phase :pupd1 :preserve-active? true :preserve-lkg? true}))
       (let [res (verify-pupd1-trust-root-update active-manifest (:manifest extracted) opts)]
         (if (:ok? res)
           (assoc res :preserve-lkg? true)
           (-> res (assoc :preserve-active? true :preserve-lkg? true)
               (update-in [:effects 0] merge {:phase :pupd1 :preserve-active? true :preserve-lkg? true}))))))))

(defn verify-app-release-bound-trust-root "Verifies browser app-release trust-root digest and monotonic generation binding." [active-manifest app-release incoming-manifest
                                                                                                                              {:keys [expected-release-cid computed-release-cid commercial-operators
                                                                                                                                      elapsed-days-since-pin elapsed-epochs-since-pin mode require-bound?]
                                                                                                                               :or {mode :pupd1}}]
  (let [decl-cid (some-> (schema/kget app-release :release-cid "release_cid" "release-cid") str str/trim str/lower-case)
        comp-cid (some-> computed-release-cid str str/trim str/lower-case)
        exp-cid (some-> expected-release-cid str str/trim str/lower-case)
        eff-rel-cid (or comp-cid decl-cid)
        decl-digest (some-> (schema/kget app-release :trusted-root-digest "trusted_root_digest" "trusted-root-digest") str str/trim str/lower-case)
        decl-gen (schema/kget app-release :release-generation "release_generation" "release-generation")
        inc-manifest (or incoming-manifest
                         (schema/kget app-release :trusted-root-manifest "trusted_root_manifest" "trusted-root-manifest"
                                      :trusted-root-anchors "trusted_root_anchors" "trusted-root-anchors")
                         (when (= mode :boot) active-manifest))
        err-code (if (= mode :boot) :trusted-root-manifest-unavailable :pupd1-trust-root-mismatch)]
    (cond
      (and (some? exp-cid) (not= exp-cid eff-rel-cid))
      (diagnose-fail err-code {:phase mode :cause :app-release-cid-mismatch :expected-release-cid exp-cid :actual-release-cid eff-rel-cid})
      (and comp-cid decl-cid (not= comp-cid decl-cid))
      (diagnose-fail err-code {:phase mode :cause :app-release-cid-mismatch :expected-release-cid comp-cid :actual-release-cid decl-cid})
      (and require-bound? (or (str/blank? decl-digest) (not (integer? decl-gen))))
      (diagnose-fail err-code {:phase mode :cause :missing-bound-trust-root-metadata})
      (and (some? decl-gen) (not (and (integer? decl-gen) (pos? (long decl-gen)))))
      (diagnose-fail err-code {:phase mode :cause :invalid-bound-release-generation})
      :else
      (let [base-res (if (= mode :boot)
                       (verify-trusted-root-manifest inc-manifest (cond-> {:commercial-operators commercial-operators}
                                                                    decl-digest (assoc :expected-digest decl-digest)))
                       (plan-pupd1-pre-swap-trust-root-check active-manifest inc-manifest
                                                             {:expected-digest decl-digest :commercial-operators commercial-operators
                                                              :elapsed-days-since-pin elapsed-days-since-pin :elapsed-epochs-since-pin elapsed-epochs-since-pin}))]
        (cond
          (not (:ok? base-res)) base-res
          (and decl-digest (not= decl-digest (:digest base-res)))
          (diagnose-fail err-code {:phase mode :cause :bound-trust-root-digest-mismatch :expected-digest decl-digest :actual-digest (:digest base-res)})
          (and (some? decl-gen) (not= (long decl-gen) (long (:release-generation base-res))))
          (diagnose-fail err-code {:phase mode :cause :bound-release-generation-mismatch :expected-generation (long decl-gen) :actual-generation (long (:release-generation base-res))})
          :else
          (assoc base-res :app-release-cid eff-rel-cid :trusted-root-digest (:digest base-res)))))))
