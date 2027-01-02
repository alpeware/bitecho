(ns bitecho.primitive.blob
  "Layer-2 Frozen Protocol Primitive: Content-Addressed Blob Store, Structural EDN Delta Engine,
   Value-Aware GDSF Cache, BIP-017a Chunk Manifests, and Generation-Tagged Chunk Fetch (`BIP-082-W2a`).
   - Consolidates Blob CAS store (`core.data`), `core.delta`, `cache.core`, `storage.chunk-constants`,
     and `storage.chunk-fetch`.
   - 0 atoms, 0 I/O, 0 wall-clock, 0 upward dependencies."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.pointer :as pointer]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

;; =============================================================================
;; 1. BIP-017a Normative Constants
;; =============================================================================

(def manifest-domain-tag
  "Domain separation tag prefixed to RFC 8785 JCS manifest bytes before SHA-256."
  "bitecho/chunk-manifest/v1")

(def min-chunk-bytes
  "Minimum allowed chunk size in bytes (64 KiB)."
  65536)

(def default-chunk-bytes
  "Default chunk size in bytes (1 MiB)."
  1048576)

(def max-chunk-bytes
  "Hard ceiling for individual chunk size in bytes (4 MiB)."
  4194304)

(def max-rpc-storage-chunk-bytes
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 / BIP-022 hard ceiling for stateless storage RPC chunks (192 KiB).
   Leaves >= 64 KiB headroom below the 256 KiB WebRTC DataChannel SCTP max-message-size for
   Fressian envelope + ML-DSA-65 signature + Spend-DAC voucher."
  196608)

(def max-chunks-per-manifest
  "Hard ceiling on number of chunks in a single manifest."
  8192)

(def default-fetch-concurrency
  "Default concurrent chunk fetch count."
  2)

(def max-fetch-concurrency-940mb
  "Hard concurrency ceiling for 940 MiB RAM-constrained nodes/browsers."
  3)

(def min-grace-epochs
  "Minimum retention grace period in finalized epochs before refcounted GC."
  4)

(def default-infra-chunk-quota-bytes
  "Default infrastructure chunk store quota in bytes (2 GiB)."
  2147483648)

(def default-max-retries-per-chunk
  "Default bounded retry count per chunk before loud failure."
  3)

(def allowed-blob-content-types
  "Strict allowlist of safe Content-Type headers served verbatim on /artifact/v1/blob/<cid>."
  #{"application/octet-stream"
    "application/wasm"
    "application/json"
    "text/plain; charset=utf-8"
    "text/markdown; charset=utf-8"})

;; =============================================================================
;; 2. Pure Cap Ceiling Clamping (Rule 5: Zero Silent Failures)
;; =============================================================================

(defn clamp-cap
  "Pure `(min constant-max requested)` clamp.
   Emits a counted `:diagnose` effect with `:kind :cap-ceiling-clamped` whenever
   `requested` exceeds `constant-max`."
  [cap-name constant-max requested]
  (let [ceil-val (long constant-max)
        req-val (long (or requested ceil-val))
        clamped (min ceil-val req-val)
        clamped? (> req-val ceil-val)]
    {:value clamped
     :clamped? clamped?
     :effects (if clamped?
                [{:fx/type :fx/diagnose
                  :kind :cap-ceiling-clamped
                  :cap cap-name
                  :requested req-val
                  :ceiling ceil-val
                  :reason (str "cap-ceiling-clamped:" (name cap-name) ":" req-val "->" ceil-val)}]
                [])}))

;; =============================================================================
;; 3. RFC 8785 JCS Canonicalization (Pure Portable .cljc — Integers Only)
;; =============================================================================

(defn- json-escape-string
  "Escapes a string per RFC 8785 / RFC 8259 JSON string rules."
  [^String s]
  (let [n (count s)
        acc (transient ["\""])]
    (loop [i 0
           acc acc]
      (if (< i n)
        (let [ch (.charAt s i)
              code #?(:clj (int ch) :cljs (.charCodeAt s i))]
          (recur (inc i)
                 (conj! acc (case code
                              0x22 "\\\""
                              0x5c "\\\\"
                              0x08 "\\b"
                              0x0c "\\f"
                              0x0a "\\n"
                              0x0d "\\r"
                              0x09 "\\t"
                              (if (< code 0x20)
                                #?(:clj (format "\\u%04x" code)
                                   :cljs (let [h (.toString code 16)]
                                           (str "\\u" (subs "0000" (count h)) h)))
                                ch)))))
        (apply str (persistent! (conj! acc "\"")))))))

(defn- jcs-key-str
  [k]
  (cond
    (string? k) k
    (keyword? k) (if (namespace k) (str (namespace k) "/" (name k)) (name k))
    :else (throw (ex-info "JCS object key must be string or keyword" {:key k}))))

(defn- integer-number?
  [x]
  (platform/int-num? x))

(defn jcs-canonicalize
  "Serializes `value` into an RFC 8785 JCS canonical JSON string.
   - Object keys sorted lexicographically (UTF-16 code-unit order).
   - No insignificant whitespace.
   - Integers only (throws fail-closed on non-integer floating-point numbers)."
  [value]
  (cond
    (nil? value) "null"
    (true? value) "true"
    (false? value) "false"
    (string? value) (json-escape-string value)
    (integer-number? value) (str value)
    (number? value)
    (throw (ex-info "RFC 8785 manifest JCS forbids non-integer floating-point numbers"
                    {:value value}))
    (map? value)
    (let [entries (->> value
                       (map (fn [[k v]] [(jcs-key-str k) v]))
                       (sort-by first compare))]
      (str "{"
           (str/join ","
                     (map (fn [[ks v]]
                            (str (json-escape-string ks) ":" (jcs-canonicalize v)))
                          entries))
           "}"))
    (or (vector? value) (sequential? value))
    (str "[" (str/join "," (map jcs-canonicalize value)) "]")
    :else
    (throw (ex-info "Unsupported value type for RFC 8785 JCS canonicalization"
                    {:value value :type (type value)}))))

(defn jcs-canonical-bytes
  "Returns UTF-8 byte array of the RFC 8785 JCS canonical serialization of `value`."
  [value]
  (fressian/utf8->bytes (jcs-canonicalize value)))

(defn manifest-cid
  "Computes `SHA-256(\"bitecho/chunk-manifest/v1\" || jcs-canonical-bytes(manifest))`
   as a 64-character lowercase hex string. Byte-identical across JVM and CLJS."
  [manifest]
  (crypto/sha256-hex (str manifest-domain-tag (jcs-canonicalize manifest))))

;; =============================================================================
;; 4. Manifest v1 Validation & Detached Owner Envelope Verification
;; =============================================================================

(defn- hex-string?
  [s]
  (boolean (and (string? s) (pos? (count s)) (even? (count s)) (re-matches #"^[0-9a-f]+$" s))))

(defn- first-some-key
  [m ks]
  (some #(let [v (get m %)] (when (some? v) v)) ks))

(def ^:private manifest-key-specs
  [["version" :version]
   ["artifact_name" :artifact-name]
   ["content_type" :content-type]
   ["chunk_size" :chunk-size :chunk_size]
   ["total_bytes" :total-bytes :total_bytes]
   ["total_sha256" :total-sha256 :total_sha256]
   ["state_owner" :state-owner :state_owner]])

(defn- map-chunk-entry
  [ch ki kc ks]
  (if (map? ch)
    {ki (schema/kget ch "index" :index)
     kc (schema/kget ch "cid" :cid)
     ks (schema/kget ch "size" :size)}
    ch))

(defn- normalize-manifest-keys
  [m]
  (when (map? m)
    (let [raw-ret (first-some-key m ["retention_policy" :retention-policy :retention_policy])
          ge (when (map? raw-ret) (first-some-key raw-ret ["grace_epochs" :grace-epochs :grace_epochs]))
          raw-chunks (first-some-key m ["chunks" :chunks])]
      (cond-> (reduce (fn [acc [sk & ks]]
                        (let [v (first-some-key m (cons sk ks))]
                          (if (some? v) (assoc acc sk v) acc)))
                      {}
                      manifest-key-specs)
        (map? raw-ret) (assoc "retention_policy" (cond-> {} (some? ge) (assoc "grace_epochs" ge)))
        (sequential? raw-chunks) (assoc "chunks" (mapv #(map-chunk-entry % "index" "cid" "size") raw-chunks))))))

(defn- fail-manifest
  [kind reason & [extra]]
  {:ok? false
   :error kind
   :reason reason
   :effects [(merge {:fx/type :fx/diagnose :kind kind :reason reason} extra)]})

(defn validate-manifest
  "Purely validates a BIP-017a chunk manifest v1 map.
   Fails closed with counted `:diagnose` effects for:
   - `:missing-state-owner`
   - `:missing-retention-policy`
   - `:storage-accounting-mismatch`
   - `:max-bytes-exceeded`
   - `:invalid-manifest`
   Returns `{:ok? true :manifest norm-m :manifest-cid cid :effects []}` on success."
  ([raw-manifest] (validate-manifest raw-manifest {}))
  ([raw-manifest opts]
   (let [m (normalize-manifest-keys raw-manifest)
         max-bytes (schema/kget opts :max-bytes "max_bytes")]
     (cond
       (not (map? m))
       (fail-manifest :invalid-manifest "manifest-must-be-map")

       (not= 1 (get m "version"))
       (fail-manifest :invalid-manifest "unsupported-manifest-version")

       (not (and (string? (get m "state_owner")) (hex-string? (get m "state_owner"))))
       (fail-manifest :missing-state-owner "manifest-missing-valid-state-owner")

       (not (and (map? (get m "retention_policy"))
                 (integer-number? (get-in m ["retention_policy" "grace_epochs"]))
                 (>= (long (get-in m ["retention_policy" "grace_epochs"])) min-grace-epochs)))
       (fail-manifest :missing-retention-policy
                      (str "manifest-grace-epochs-must-be-at-least-" min-grace-epochs))

       (not (and (integer-number? (get m "chunk_size"))
                 (>= (long (get m "chunk_size")) min-chunk-bytes)
                 (<= (long (get m "chunk_size")) max-chunk-bytes)))
       (fail-manifest :invalid-manifest "chunk-size-out-of-bounds")

       (not (and (integer-number? (get m "total_bytes"))
                 (pos? (long (get m "total_bytes")))))
       (fail-manifest :invalid-manifest "total-bytes-must-be-positive-integer")

       (and (some? max-bytes) (> (long (get m "total_bytes")) (long max-bytes)))
       (fail-manifest :max-bytes-exceeded
                      (str "total-bytes-" (get m "total_bytes") "-exceeds-max-" max-bytes)
                      {:total-bytes (long (get m "total_bytes")) :max-bytes (long max-bytes)})

       (not (schema/valid-cid64-lc? (get m "total_sha256")))
       (fail-manifest :invalid-manifest "invalid-total-sha256")

       (not (and (vector? (get m "chunks"))
                 (pos? (count (get m "chunks")))
                 (<= (count (get m "chunks")) max-chunks-per-manifest)))
       (fail-manifest :invalid-manifest "chunks-count-out-of-bounds")

       :else
       (let [chunks (get m "chunks")
             chunk-size (long (get m "chunk_size"))
             total-bytes (long (get m "total_bytes"))
             bad-chunk (first
                        (keep-indexed
                         (fn [expected-idx ch]
                           (cond
                             (not (map? ch)) {:err :invalid-manifest :reason "chunk-entry-not-map"}
                             (not= expected-idx (get ch "index")) {:err :storage-accounting-mismatch :reason "non-contiguous-chunk-index"}
                             (not (schema/valid-cid64-lc? (get ch "cid"))) {:err :invalid-manifest :reason "invalid-chunk-cid"}
                             (not (and (integer-number? (get ch "size"))
                                       (pos? (long (get ch "size")))
                                       (<= (long (get ch "size")) chunk-size)))
                             {:err :storage-accounting-mismatch :reason "chunk-size-invalid"}
                             :else nil))
                         chunks))
             sum-bytes (if bad-chunk
                         -1
                         (reduce (fn [acc ch] (+ acc (long (get ch "size")))) 0 chunks))]
         (cond
           bad-chunk
           (fail-manifest (:err bad-chunk) (:reason bad-chunk))

           (not= sum-bytes total-bytes)
           (fail-manifest :storage-accounting-mismatch
                          (str "chunk-sum-" sum-bytes "-neq-total-bytes-" total-bytes)
                          {:chunk-sum sum-bytes :total-bytes total-bytes})

           :else
           {:ok? true
            :manifest m
            :manifest-cid (manifest-cid m)
            :effects []}))))))

(defn detached-envelope-signing-payload
  "Canonical UTF-8 signing payload for a detached owner envelope."
  [mcid]
  (str manifest-domain-tag ":" mcid))

(defn sign-detached-owner-envelope
  "Creates a detached `{:manifest-cid :owner-pubkey :sig}` Ed25519 owner envelope."
  [mcid owner-pubkey-hex owner-privkey]
  {:manifest-cid mcid
   :owner-pubkey owner-pubkey-hex
   :sig (:sig (principal/prove owner-privkey (detached-envelope-signing-payload mcid)))})

(defn- normalize-envelope
  [env]
  (when (map? env)
    {:manifest-cid (or (:manifest-cid env) (get env "manifest_cid") (get env "manifest-cid"))
     :owner-pubkey (or (:owner-pubkey env) (get env "owner_pubkey") (get env "owner-pubkey"))
     :sig (schema/kget env :sig "sig")}))

(defn verify-detached-owner-envelope
  "Verifies detached `{:manifest-cid :owner-pubkey :sig}` envelope(s) against `manifest`.
   Accepts a single envelope map or a collection of envelope maps.
   Fails closed with counted `:diagnose` effects:
   - `:missing-state-owner` when manifest lacks `state_owner` or envelope lacks `:owner-pubkey`
   - `:owner-signature-ambiguous` when `> 1` verifying owner signatures are present
   - `:owner-signature-invalid` when signature fails verification or signer != `state_owner`."
  [raw-manifest envelope-or-envelopes]
  (let [m (normalize-manifest-keys raw-manifest)
        state-owner (get m "state_owner")]
    (if (not (and (string? state-owner) (hex-string? state-owner)))
      (fail-manifest :missing-state-owner "manifest-missing-state-owner")
      (let [expected-cid (manifest-cid m)
            envelopes (cond
                        (nil? envelope-or-envelopes) []
                        (map? envelope-or-envelopes)
                        (if-let [sigs (schema/kget envelope-or-envelopes :signatures "signatures")]
                          (mapv normalize-envelope sigs)
                          [(normalize-envelope envelope-or-envelopes)])
                        (sequential? envelope-or-envelopes)
                        (mapv normalize-envelope envelope-or-envelopes)
                        :else [])
            payload (detached-envelope-signing-payload expected-cid)]
        (cond
          (empty? envelopes)
          (fail-manifest :owner-signature-invalid "no-detached-owner-envelope")

          (some #(not (and (string? (:owner-pubkey %)) (hex-string? (:owner-pubkey %)))) envelopes)
          (fail-manifest :missing-state-owner "envelope-missing-owner-pubkey")

          :else
          (let [verifying (filterv
                           (fn [{:keys [manifest-cid owner-pubkey sig]}]
                             (and (= manifest-cid expected-cid)
                                  (= owner-pubkey state-owner)
                                  (hex-string? sig)
                                  (:ok? (principal/verify owner-pubkey payload sig))))
                           envelopes)]
            (cond
              (> (count verifying) 1)
              (fail-manifest :owner-signature-ambiguous
                             (str "ambiguous-owner-signatures:" (count verifying))
                             {:verifying-count (count verifying)})

              (= (count verifying) 1)
              {:ok? true
               :manifest-cid expected-cid
               :owner-pubkey state-owner
               :effects []}

              :else
              (fail-manifest :owner-signature-invalid "owner-signature-verification-failed"))))))))

;; =============================================================================
;; 5. Quota Accounting & Refcounted GC Eligibility
;; =============================================================================

(defn evaluate-chunk-quota
  "Evaluates chunk store quota counting both `:committed-bytes` and `:staged-unhashed-bytes`
   toward `:bytes-at-rest`. Returns HTTP 507 with `:chunk-store-quota-exceeded` when exceeded."
  [{:keys [committed-bytes staged-unhashed-bytes incoming-bytes max-quota-bytes]
    :or {committed-bytes 0 staged-unhashed-bytes 0 incoming-bytes 0}}]
  (let [clamp-res (clamp-cap :max-chunk-store-bytes
                             default-infra-chunk-quota-bytes
                             (or max-quota-bytes default-infra-chunk-quota-bytes))
        effective-quota (:value clamp-res)
        bytes-at-rest (+ (long committed-bytes) (long staged-unhashed-bytes))
        projected (+ bytes-at-rest (long incoming-bytes))]
    (if (> projected effective-quota)
      {:ok? false
       :http-status 507
       :error :chunk-store-quota-exceeded
       :bytes-at-rest bytes-at-rest
       :projected-bytes projected
       :quota-bytes effective-quota
       :effects (conj (:effects clamp-res)
                      {:fx/type :fx/diagnose
                       :kind :chunk-store-quota-exceeded
                       :bytes-at-rest bytes-at-rest
                       :projected-bytes projected
                       :quota-bytes effective-quota
                       :reason (str "quota-exceeded:" projected ">" effective-quota)})}
      {:ok? true
       :http-status 200
       :bytes-at-rest bytes-at-rest
       :projected-bytes projected
       :quota-bytes effective-quota
       :effects (:effects clamp-res)})))

(defn refcounted-gc-eligible?
  "Determines whether a chunk with `:refcount` unreferenced at `:unreferenced-since-epoch`
   is eligible for garbage collection at `:current-epoch` given `:grace-epochs` (>= 4)."
  [{:keys [refcount unreferenced-since-epoch current-epoch grace-epochs]}]
  (let [rc (schema/long0 refcount)
        ge (when (integer-number? grace-epochs) (long grace-epochs))]
    (cond
      (or (nil? ge) (< ge min-grace-epochs))
      {:eligible? false
       :reason :missing-retention-policy
       :grace-remaining min-grace-epochs
       :effects [{:fx/type :fx/diagnose
                  :kind :missing-retention-policy
                  :grace-epochs ge
                  :min-grace-epochs min-grace-epochs
                  :reason (str "grace-epochs-below-minimum:" ge "<" min-grace-epochs)}]}

      (pos? rc)
      {:eligible? false
       :reason :still-referenced
       :grace-remaining ge
       :effects []}

      :else
      (let [elapsed (- (schema/long0 current-epoch) (schema/long0 unreferenced-since-epoch))
            remaining (max 0 (- ge elapsed))]
        (if (>= elapsed ge)
          {:eligible? true
           :reason :grace-elapsed
           :grace-remaining 0
           :effects []}
          {:eligible? false
           :reason :grace-period-active
           :grace-remaining remaining
           :effects []})))))

;; =============================================================================
;; 6. Safe Blob HTTP Response Headers (Scoped Strictly to /artifact/v1/blob/<cid>)
;; =============================================================================

(defn normalize-safe-blob-content-type
  "Enforces the safe Content-Type allowlist for /artifact/v1/blob/<cid>.
   Returns `{:content-type ct :sandbox-csp? bool}`.
   `text/html` is permitted ONLY with `Content-Security-Policy: sandbox` (no allow-same-origin).
   Any non-allowlisted MIME type falls back to `application/octet-stream`."
  [raw-ct]
  (let [norm (schema/lower-trim (str raw-ct))]
    (cond
      (contains? allowed-blob-content-types norm)
      {:content-type norm :sandbox-csp? false}

      (or (= norm "text/html") (str/starts-with? norm "text/html;"))
      {:content-type "text/html; charset=utf-8" :sandbox-csp? true}

      (or (= norm "text/plain") (str/starts-with? norm "text/plain;"))
      {:content-type "text/plain; charset=utf-8" :sandbox-csp? false}

      (or (= norm "text/markdown") (str/starts-with? norm "text/markdown;"))
      {:content-type "text/markdown; charset=utf-8" :sandbox-csp? false}

      :else
      {:content-type "application/octet-stream" :sandbox-csp? false})))

(defn safe-blob-response-headers
  "Builds the normative BIP-017a HTTP response headers for `GET/HEAD /artifact/v1/blob/<cid>`.
   NOTE: `Access-Control-Allow-Origin: *` is scoped STRICTLY to `/artifact/v1/blob/<cid>`.
   Includes `Accept-Ranges: bytes` and optional `Content-Range` for `206 Partial Content` (BIP-022 Stage D.1)."
  [{:keys [cid content-type content-length content-range]}]
  (let [{:keys [content-type sandbox-csp?]} (normalize-safe-blob-content-type content-type)]
    (cond-> {"Content-Type" content-type
             "Cache-Control" "public, max-age=31536000, immutable"
             "Access-Control-Allow-Origin" "*"
             "Accept-Ranges" "bytes"
             "X-Content-Type-Options" "nosniff"
             "ETag" (str "\"" cid "\"")
             "X-Bitecho-Blob-Cid" (str cid)}
      (some? content-length) (assoc "Content-Length" (str content-length))
      (schema/non-blank-str? content-range) (assoc "Content-Range" content-range)
      sandbox-csp? (assoc "Content-Security-Policy" "sandbox"))))

;; =============================================================================
;; 8. Pure BIP-044 Chunked Upload Planning & Canonical Manifest Construction
;; =============================================================================

(defn plan-chunk-slices
  "Pure Sans-IO chunk slice planner for BIP-044 / BIP-017a `artifact-put-chunked`:
   - Fails closed on non-positive `total-bytes` or `requested-chunk-size < min-chunk-bytes`.
   - Clamps `requested-chunk-size` to `max-chunk-bytes` via `clamp-cap`, emitting a
     counted `:cap-ceiling-clamped` `:diagnose` effect when exceeded (Rule 5).
   - Enforces `<= max-chunks-per-manifest` (8192).
   - Returns `{:ok? true :chunk-size N :slices [{:index i :offset o :size s} ...] :effects [...]}`."
  ([total-bytes] (plan-chunk-slices total-bytes nil))
  ([total-bytes requested-chunk-size]
   (let [pfail (fn [err rsn & [pre-fx extra]]
                 {:ok? false :error err :reason rsn
                  :effects (conj (vec pre-fx) (merge {:fx/type :fx/diagnose :kind err :reason rsn} extra))})]
     (cond
       (or (not (integer-number? total-bytes)) (not (pos? (long total-bytes))))
       (pfail :invalid-total-bytes "total-bytes-must-be-positive-integer")

       (and (some? requested-chunk-size)
            (or (not (integer-number? requested-chunk-size)) (< (long requested-chunk-size) min-chunk-bytes)))
       (pfail :chunk-size-too-small (str "chunk-size-must-be-at-least-" min-chunk-bytes))

       :else
       (let [tb (long total-bytes)
             {:keys [value effects]} (clamp-cap :chunk-bytes max-chunk-bytes (long (or requested-chunk-size default-chunk-bytes)))
             eff-cs (long value)
             chunk-count (quot (+ tb (dec eff-cs)) eff-cs)]
         (if (> chunk-count max-chunks-per-manifest)
           (pfail :too-many-chunks (str "chunk-count-" chunk-count "-exceeds-max-" max-chunks-per-manifest)
                  effects {:chunk-count chunk-count :ceiling max-chunks-per-manifest})
           {:ok? true :chunk-size eff-cs :total-bytes tb :effects (vec effects)
            :slices (mapv #(let [off (* % eff-cs)] {:index % :offset off :size (min eff-cs (- tb off))})
                          (range chunk-count))}))))))

(defn plan-rpc-chunk-slices
  "Pure Sans-IO Storage-RPC chunk slice planner (FIX-STORAGE-RPC-MULTICHUNK-PUT):
   - Defaults `requested-chunk-size` to `max-rpc-storage-chunk-bytes` (192 KiB).
   - Clamps `requested-chunk-size` to `max-rpc-storage-chunk-bytes` via `clamp-cap`
     so every slice fits strictly within `:blob-put-chunk` MTU (`<= 196,608 B`),
     emitting a counted `:cap-ceiling-clamped` `:diagnose` effect when exceeded (Rule 5).
   - Delegates slice bounds & contiguous range invariants to `plan-chunk-slices`."
  ([total-bytes] (plan-rpc-chunk-slices total-bytes nil))
  ([total-bytes requested-chunk-size]
   (if (and (some? requested-chunk-size)
            (or (not (integer-number? requested-chunk-size))
                (< (long requested-chunk-size) min-chunk-bytes)))
     (plan-chunk-slices total-bytes requested-chunk-size)
     (let [raw-cs (long (or requested-chunk-size max-rpc-storage-chunk-bytes))
           {:keys [value effects]} (clamp-cap :rpc-chunk-bytes max-rpc-storage-chunk-bytes raw-cs)
           plan (plan-chunk-slices total-bytes value)]
       (if (:ok? plan)
         (update plan :effects #(into (vec effects) %))
         (update plan :effects #(into (vec effects) %)))))))

(defn try-parse-chunk-manifest-bytes
  "Pure Sans-IO detector & fail-closed validator for BIP-017a v1 chunk manifest JSON blobs.
   Returns `{:ok? true :manifest <norm-m> :manifest-cid <cid> :effects []}` when `raw-bytes`
   is a canonical BIP-017a chunk manifest; returns `nil` for arbitrary non-manifest blobs
   (EDN, binary, plain text, or unrelated JSON)."
  [raw-bytes]
  (when (some? raw-bytes)
    (let [n (fressian/count-bytes raw-bytes)]
      (when (and (pos? n) (<= n max-chunk-bytes))
        (let [s (platform/safe-try #(fressian/bytes->utf8 raw-bytes))
              trimmed (when (string? s) (str/trim s))]
          (when (and (string? trimmed)
                     (str/starts-with? trimmed "{")
                     (str/ends-with? trimmed "}")
                     (str/includes? trimmed "\"chunks\"")
                     (str/includes? trimmed "\"total_sha256\""))
            (let [parsed (platform/safe-try #(platform/json-parse trimmed))]
              (when (and (map? parsed)
                         (= 1 (get parsed "version"))
                         (contains? parsed "chunks")
                         (contains? parsed "total_sha256")
                         (contains? parsed "chunk_size"))
                (let [val-res (validate-manifest parsed)]
                  (when (:ok? val-res)
                    val-res))))))))))

(defn build-chunk-manifest
  "Pure Sans-IO BIP-017a v1 manifest builder for `artifact-put-chunked`:
   - Constructs the canonical manifest map, validates fail-closed via `validate-manifest`,
     and returns RFC 8785 JCS JSON (`:jcs-json`), content-addressed `:blob-cid`
     (`SHA-256(jcs-bytes)`), and domain-separated `:manifest-cid`."
  [{:keys [artifact-name content-type chunk-size total-bytes total-sha256 state-owner grace-epochs chunks max-bytes]}]
  (let [raw-manifest {"version" 1
                      "artifact_name" (str (or artifact-name "artifact.bin"))
                      "content_type" (or content-type "application/octet-stream")
                      "chunk_size" (long (or chunk-size default-chunk-bytes))
                      "total_bytes" (schema/long0 total-bytes)
                      "total_sha256" (when (string? total-sha256) (schema/lower-trim total-sha256))
                      "state_owner" (when (string? state-owner) (schema/lower-trim state-owner))
                      "retention_policy" {"grace_epochs" (long (or grace-epochs min-grace-epochs))}
                      "chunks" (vec (or chunks []))}
        val-res (validate-manifest raw-manifest (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))]
    (if-not (:ok? val-res)
      val-res
      (let [norm-m (:manifest val-res)
            jcs-json (jcs-canonicalize norm-m)
            blob-cid (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes jcs-json)))]
        {:ok? true
         :manifest norm-m
         :jcs-json jcs-json
         :blob-cid blob-cid
         :manifest-cid (:manifest-cid val-res)
         :effects []}))))

(defn resolve-chunked-pointer-seq
  "Pure Sans-IO monotonic pointer sequence resolver for BIP-044 `artifact-put-chunked`
   (mirrors `bitecho.light-node.core/prepare-artifact-put`):
   - Computes `prev-seq` as `(max local-min-seq local-pointer-seq local-tombstone-seq remote-seq)`.
   - Defaults to `(inc prev-seq)` when `explicit-seq` is nil.
   - Fails closed with `:stale-pointer-seq` + counted `:diagnose` effect when `seq-num <= prev-seq`."
  ([state subnet path explicit-seq]
   (resolve-chunked-pointer-seq state subnet path explicit-seq 0))
  ([state subnet path explicit-seq remote-seq]
   (let [clean-path (str/replace (str/trim (str path)) #"^/+" "")
         local-seq (pointer/state-min-seq state subnet clean-path)
         rem-s (schema/long0 remote-seq)
         prev-seq (max local-seq rem-s)
         seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
     (if (<= seq-num prev-seq)
       {:ok? false
        :error :stale-pointer-seq
        :seq seq-num
        :current-seq prev-seq
        :path clean-path
        :reason (str "stale-pointer-seq:" seq-num "<=" prev-seq)
        :effects [{:fx/type :fx/diagnose
                   :kind :stale-pointer-seq
                   :seq seq-num
                   :current-seq prev-seq
                   :path clean-path}]}
       {:ok? true
        :seq seq-num
        :prev-seq prev-seq
        :path clean-path
        :effects []}))))

;; =============================================================================
;; 9. Canonical CID-64, Manifest Key Registry & `:bitecho/tree-v1` Adapter (P4-B)
;; =============================================================================

(defn cid64?
  "True iff `v` is a string whose trimmed value is a valid 64-char hex SHA-256 CID."
  [v]
  (boolean (schema/normalize-cid64 v)))

(def manifest-cid-keys
  "Canonical ordered list of manifest CID keys across config pointers and deploy artifacts."
  [:light-node-manifest-cid :full-node-manifest-cid
   :jvm-jar-manifest-cid :browser-manifest-cid :chunk-manifest-cid :manifest-cid])

(def role-manifest-cid-keys
  "Canonical map from deploy artifact role keyword to its role-specific manifest CID key."
  {:light-node :light-node-manifest-cid
   :full-node :full-node-manifest-cid
   :jvm-jar :jvm-jar-manifest-cid
   :browser :browser-manifest-cid})

(defn- norm-non-blank-lower
  [s]
  (when (schema/non-blank-str? s)
    (schema/lower-trim s)))

(defn extract-manifest-cids
  "Extracts `{k normalized-val}` for present `manifest-cid-keys` in map `m`."
  [m]
  (if-not (map? m)
    {}
    (into {}
          (keep (fn [k]
                  (when-let [v (get m k)]
                    [k (or (norm-non-blank-lower v) (str v))])))
          manifest-cid-keys)))

(defn resolve-role-manifest-cid
  "Selects the optional role-specific BIP-017a chunk manifest CID from `pointer-map`
   (`:artifacts` before top-level, falling back to `:chunk-manifest-cid` / `:manifest-cid`).
   Returns normalized lowercase 64-hex or `nil` (fail-closed)."
  [pointer-map artifact-role]
  (when (map? pointer-map)
    (let [rk (get role-manifest-cid-keys (keyword (or artifact-role :light-node)) :chunk-manifest-cid)
          arts (:artifacts pointer-map)]
      (schema/normalize-cid64
       (some norm-non-blank-lower
             [(get arts rk) (get pointer-map rk)
              (get arts :chunk-manifest-cid) (:chunk-manifest-cid pointer-map)
              (get arts :manifest-cid) (:manifest-cid pointer-map)])))))

(def tree-v1-schema
  "Canonical schema keyword for unified content-addressed blob tree manifests (`BIP-059 P4-B`)."
  :bitecho/tree-v1)

(defn- project-manifest-fields
  [src init-map from-idx to-idx]
  (reduce (fn [acc spec]
            (let [fk (nth spec from-idx)]
              (if (contains? src fk) (assoc acc (nth spec to-idx) (get src fk)) acc)))
          init-map
          manifest-key-specs))

(defn chunk-manifest-v1->tree-v1
  "Losslessly projects a BIP-017a chunk manifest v1 map into a canonical `:bitecho/tree-v1` map."
  [raw-manifest]
  (when-let [m (normalize-manifest-keys raw-manifest)]
    (let [ret (get m "retention_policy")
          chunks (get m "chunks")]
      (cond-> (project-manifest-fields m {:schema tree-v1-schema} 0 1)
        (map? ret) (assoc :retention-policy {:grace-epochs (get ret "grace_epochs")})
        (sequential? chunks) (assoc :leaves (mapv #(map-chunk-entry % :index :cid :size) chunks))))))

(defn tree-v1->chunk-manifest-v1
  "Losslessly projects a `:bitecho/tree-v1` map back into a canonical BIP-017a v1
   string-keyed chunk manifest map. Returns `nil` for non-`:bitecho/tree-v1` inputs."
  [tree]
  (when (and (map? tree) (= tree-v1-schema (:schema tree)))
    (let [ret (:retention-policy tree)
          leaves (:leaves tree)]
      (cond-> (project-manifest-fields tree {} 1 0)
        (map? ret) (assoc "retention_policy" {"grace_epochs" (:grace-epochs ret)})
        (sequential? leaves) (assoc "chunks" (mapv #(map-chunk-entry % "index" "cid" "size") leaves))))))

(defn validate-tree-v1
  "Purely validates a `:bitecho/tree-v1` map fail-closed, delegating structural and
   accounting invariants to `validate-manifest`."
  ([tree] (validate-tree-v1 tree {}))
  ([tree opts]
   (cond
     (not (map? tree))
     (fail-manifest :invalid-manifest "tree-must-be-map")

     (not= tree-v1-schema (:schema tree))
     (fail-manifest :invalid-manifest "invalid-tree-schema" {:schema (:schema tree)})

     :else
     (let [res (validate-manifest (tree-v1->chunk-manifest-v1 tree) opts)]
       (if (:ok? res)
         (assoc res :tree (chunk-manifest-v1->tree-v1 (:manifest res)))
         res)))))

(defn tree-v1-cid
  "Computes the BIP-017a manifest CID for a `:bitecho/tree-v1` map by delegating
   to `manifest-cid`, preserving 100% of BIP-017a wire bytes and CIDs."
  [tree]
  (when-let [m (tree-v1->chunk-manifest-v1 tree)]
    (manifest-cid m)))

;; =============================================================================
;; Generation-Tagged Chunk Fetch State Machine (`BIP-017a`)
;; =============================================================================

;; =============================================================================
;; 1. Diagnostics Accounting Helper (Rule 5: :dropped == sum(causes))
;; =============================================================================

(defn- record-diagnose
  "Records a counted `:diagnose` event in `state` and returns `[new-state effect]`."
  [state kind reason & [extra]]
  (let [eff (merge {:fx/type :fx/diagnose
                    :kind kind
                    :reason reason
                    :generation (:generation state)}
                   extra)
        next-state (-> state
                       (update-in [:diagnostics :causes kind] (fnil inc 0))
                       (update-in [:diagnostics :dropped] (fnil inc 0))
                       (assoc-in [:diagnostics :last-error] reason))]
    [next-state eff]))

(defn- recompute-byte-accounting
  "Recomputes `:staged-unhashed-bytes`, `:hashed-bytes`, and `:bytes-at-rest`
   directly from `:staged-chunks` and `:hash-cursor`."
  [state]
  (let [cursor (long (:hash-cursor state))
        staged (:staged-chunks state)
        chunks (get-in state [:manifest "chunks"] [])
        hashed (reduce (fn [acc idx]
                         (+ acc (long (get (nth chunks idx) "size" 0))))
                       0
                       (range cursor))
        staged-unhashed (reduce-kv (fn [acc idx entry]
                                     (if (>= (long idx) cursor)
                                       (+ acc (long (:size entry 0)))
                                       acc))
                                   0
                                   staged)]
    (assoc state
           :hashed-bytes hashed
           :staged-unhashed-bytes staged-unhashed
           :bytes-at-rest (+ hashed staged-unhashed))))

;; =============================================================================
;; 2. Initialization
;; =============================================================================

(defn init-fetch-state
  "Initializes a pure single-authority generation-tagged fetch state map from `opts`:
   - `:manifest` (validated via `validate-manifest`)
   - `:mirrors` (non-empty vector of mirror base URLs)
   - `:concurrency` (optional, clamped to `max-fetch-concurrency-940mb`)
   - `:max-retries` (optional, default `default-max-retries-per-chunk`)
   - `:max-bytes` (optional hard total-bytes cap)
   - `:generation` (optional starting generation, default 1)
   Returns `{:ok? true :state state :effects [...]}` or `{:ok? false :error kw :effects [...]}`."
  [{:keys [manifest mirrors concurrency max-retries max-bytes generation]
    :or {concurrency default-fetch-concurrency
         max-retries default-max-retries-per-chunk
         generation 1}}]
  (let [val-res (validate-manifest manifest (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))]
    (if-not (:ok? val-res)
      val-res
      (let [norm-m (:manifest val-res)
            mcid (:manifest-cid val-res)
            chunks (get norm-m "chunks")
            chunk-size (long (get norm-m "chunk_size"))
            conc-clamp (clamp-cap :concurrency max-fetch-concurrency-940mb (max 1 (long concurrency)))
            eff-conc (:value conc-clamp)
            base-state {:generation (long generation)
                        :phase :idle
                        :manifest norm-m
                        :manifest-cid mcid
                        :total-chunks (count chunks)
                        :chunk-size chunk-size
                        :total-bytes (long (get norm-m "total_bytes"))
                        :total-sha256 (get norm-m "total_sha256")
                        :mirrors (vec (distinct (or mirrors [])))
                        :blacklisted-mirrors #{}
                        :concurrency eff-conc
                        :max-retries (max 1 (long max-retries))
                        :ram-budget-bytes (* eff-conc chunk-size)
                        :in-flight {}
                        :cached-chunks #{}
                        :staged-chunks {}
                        :chunk-status (into {} (map (fn [i] [i :pending]) (range (count chunks))))
                        :retries {}
                        :hash-cursor 0
                        :hash-in-flight? false
                        :hashed-bytes 0
                        :staged-unhashed-bytes 0
                        :bytes-at-rest 0
                        :network-fetches 0
                        :mirror-rr-index 0
                        :diagnostics {:last-error nil
                                      :dropped 0
                                      :causes {}}}
            [final-state diag-effects]
            (reduce (fn [[st effs] d]
                      (let [[st2 e2] (record-diagnose st (:kind d) (:reason d)
                                                      (dissoc d :type :kind :reason))]
                        [st2 (conj effs e2)]))
                    [base-state []]
                    (:effects conc-clamp))]
        {:ok? true
         :state final-state
         :effects diag-effects}))))

;; =============================================================================
;; 3. Pure Scheduling & Hash-Cursor Progression Helpers
;; =============================================================================

(defn- healthy-mirrors
  [state]
  (let [bl (:blacklisted-mirrors state)]
    (vec (remove bl (:mirrors state)))))

(defn- pick-mirror
  "Round-robin selects a healthy mirror for the current generation."
  [state]
  (let [hm (healthy-mirrors state)]
    (when (seq hm)
      (let [rr (long (:mirror-rr-index state 0))
            m (nth hm (mod rr (count hm)))]
        [m (assoc state :mirror-rr-index (inc rr))]))))

(defn- in-flight-bytes
  [state]
  (reduce (fn [acc [_ entry]] (+ acc (long (:size entry 0)))) 0 (:in-flight state)))

(defn- schedule-pending-chunks
  "Schedules pending chunks up to `:concurrency` and `:ram-budget-bytes`."
  [state]
  (if (not= :fetching (:phase state))
    [state []]
    (let [chunks (get-in state [:manifest "chunks"])
          pending-indices (->> (range (:total-chunks state))
                               (filter #(= :pending (get-in state [:chunk-status %]))))]
      (loop [st state
             rem-idx pending-indices
             effs []]
        (if (or (empty? rem-idx)
                (>= (count (:in-flight st)) (:concurrency st)))
          [st effs]
          (let [idx (first rem-idx)
                ch (nth chunks idx)
                sz (long (get ch "size"))
                curr-bytes (in-flight-bytes st)]
            (if (and (pos? (count (:in-flight st)))
                     (> (+ curr-bytes sz) (:ram-budget-bytes st)))
              [st effs]
              (if-let [[mirror st-m] (pick-mirror st)]
                (let [attempt (inc (long (get-in st-m [:retries idx] 0)))
                      st-next (-> st-m
                                  (assoc-in [:in-flight idx] {:mirror mirror :attempt attempt :size sz})
                                  (assoc-in [:chunk-status idx] :in-flight)
                                  (update :network-fetches inc))
                      fetch-eff {:type :fetch-chunk
                                 :generation (:generation st-next)
                                 :index idx
                                 :cid (get ch "cid")
                                 :size sz
                                 :mirror mirror
                                 :attempt attempt}]
                  (recur st-next (rest rem-idx) (conj effs fetch-eff)))
                ;; No healthy mirrors left -> loud failure
                (let [[st-fail d-eff] (record-diagnose st :no-healthy-mirrors "all-mirrors-blacklisted-or-empty")
                      st-fail (assoc st-fail :phase :failed)]
                  [st-fail (conj effs d-eff {:type :emit
                                             :event :chunked-artifact-failed
                                             :generation (:generation st-fail)
                                             :manifest-cid (:manifest-cid st-fail)
                                             :reason :no-healthy-mirrors})])))))))))

(defn- maybe-advance-hash-cursor
  "If not currently hashing and the chunk at `:hash-cursor` is staged, emits `:digest-chunk`.
   If all chunks are hashed (`hash-cursor == total-chunks`), emits `:digest-final`."
  [state]
  (cond
    (or (:hash-in-flight? state)
        (not (contains? #{:fetching :verifying} (:phase state))))
    [state []]

    (= (:hash-cursor state) (:total-chunks state))
    [(assoc state :phase :verifying :hash-in-flight? true)
     [{:type :digest-final
       :generation (:generation state)
       :manifest-cid (:manifest-cid state)
       :expected-sha256 (:total-sha256 state)}]]

    (contains? (:staged-chunks state) (:hash-cursor state))
    (let [idx (:hash-cursor state)
          ch (nth (get-in state [:manifest "chunks"]) idx)]
      [(assoc state :hash-in-flight? true)
       [{:type :digest-chunk
         :generation (:generation state)
         :index idx
         :cid (get ch "cid")
         :size (long (get ch "size"))}]])

    :else
    [state []]))

(defn- fail-fetch
  [state kind reason & [extra]]
  (let [[st1 d-eff] (record-diagnose state kind reason extra)
        st2 (assoc st1 :phase :failed :in-flight {} :hash-in-flight? false)]
    [st2 [d-eff {:type :emit
                 :event :chunked-artifact-failed
                 :generation (:generation st2)
                 :manifest-cid (:manifest-cid st2)
                 :reason kind}]]))

;; =============================================================================
;; 4. Pure State Machine Reducer: (transition state event) -> [new-state effects]
;; =============================================================================

(defn- diag-only
  [state kind reason extra]
  (let [[st2 d] (record-diagnose state kind reason extra)]
    [st2 [d]]))

(defn- retry-or-fail-chunk
  [state idx kind reason extra exhaust-msg patch-fn check-mirrors?]
  (let [[st-d d-eff] (record-diagnose state kind reason extra)
        retries (inc (long (get-in st-d [:retries idx] 0)))
        st-q (-> (patch-fn st-d)
                 (assoc-in [:retries idx] retries)
                 (assoc-in [:chunk-status idx] :pending))
        [st' effs] (if (or (>= retries (:max-retries st-q))
                           (and check-mirrors? (empty? (healthy-mirrors st-q))))
                     (fail-fetch st-q :chunk-retries-exhausted exhaust-msg {:index idx})
                     (schedule-pending-chunks st-q))]
    [st' (into [d-eff] effs)]))

(defn transition
  "Pure Sans-IO state transition function `(transition state event) -> [new-state effects]`.
   Ignores stale generations (`ev-gen < current`) with a counted `:ignored-stale-chunk`
   `:diagnose` effect and zero operational state mutation."
  [state event]
  (let [ev-type (:type event)
        cur-gen (long (:generation state))
        ev-gen (long (or (:generation event) cur-gen))]
    (if (< ev-gen cur-gen)
      (diag-only state :ignored-stale-chunk (str "stale-generation:" ev-gen "<" cur-gen)
                 {:event-type ev-type :stale-generation ev-gen})
      (case ev-type
        (:start :resume)
        (let [new-gen (max cur-gen ev-gen)
              cached-set (set (or (:cached-indices event) #{}))
              chunks (get-in state [:manifest "chunks"])
              staged (reduce (fn [acc idx]
                               (if (and (>= idx 0) (< idx (:total-chunks state)))
                                 (let [ch (nth chunks idx)]
                                   (assoc acc idx {:cid (get ch "cid") :size (long (get ch "size")) :verified? true}))
                                 acc))
                             (:staged-chunks state) cached-set)
              status (reduce #(assoc %1 %2 (cond (< %2 (:hash-cursor state)) :hashed
                                                 (contains? staged %2) :staged
                                                 :else :pending))
                             {} (range (:total-chunks state)))
              st1 (-> state
                      (assoc :generation new-gen :phase :fetching :blacklisted-mirrors #{}
                             :in-flight {} :hash-in-flight? false
                             :cached-chunks (into (:cached-chunks state) cached-set)
                             :staged-chunks staged :chunk-status status)
                      recompute-byte-accounting)
              [st2 effs-fetch] (schedule-pending-chunks st1)
              [st3 effs-hash] (maybe-advance-hash-cursor st2)]
          [st3 (into effs-fetch effs-hash)])

        :pause
        [(assoc state :phase :paused :in-flight {} :hash-in-flight? false)
         [{:type :emit :event :chunked-artifact-paused
           :generation (:generation state) :manifest-cid (:manifest-cid state)}]]

        :chunk-fetched
        (let [idx (:index event) mirror (:mirror event)
              actual-cid (:cid event) actual-size (long (or (:size event) -1))
              ch (when (and (integer? idx) (>= idx 0) (< idx (:total-chunks state)))
                   (nth (get-in state [:manifest "chunks"]) idx))
              expected-cid (when ch (get ch "cid"))
              expected-size (when ch (long (get ch "size")))
              bl-patch #(-> % (update :in-flight dissoc idx) (update :blacklisted-mirrors conj mirror))]
          (cond
            (not= :fetching (:phase state))
            (diag-only state :ignored-chunk-wrong-phase (str "chunk-fetched-in-phase:" (name (:phase state))) {:index idx})

            (nil? ch)
            (diag-only state :invalid-chunk-index (str "invalid-chunk-index:" idx) {:index idx})

            (not= actual-size expected-size)
            (retry-or-fail-chunk state idx :chunk-size-mismatch
                                 (str "chunk-" idx "-size-" actual-size "-expected-" expected-size)
                                 {:index idx :mirror mirror :actual-size actual-size :expected-size expected-size}
                                 (str "chunk-" idx "-exhausted-after-size-mismatch") bl-patch true)

            (not= actual-cid expected-cid)
            (retry-or-fail-chunk state idx :chunk-cid-mismatch
                                 (str "chunk-" idx "-cid-mismatch")
                                 {:index idx :mirror mirror :actual-cid actual-cid :expected-cid expected-cid}
                                 (str "chunk-" idx "-exhausted-after-cid-mismatch") bl-patch true)

            :else
            (let [st1 (-> state
                          (update :in-flight dissoc idx)
                          (assoc-in [:staged-chunks idx] {:cid expected-cid :size expected-size :verified? true})
                          (assoc-in [:chunk-status idx] :staged)
                          recompute-byte-accounting)
                  stage-eff {:type :stage-chunk :generation (:generation st1)
                             :index idx :cid expected-cid :size expected-size}
                  [st2 effs-fetch] (schedule-pending-chunks st1)
                  [st3 effs-hash] (maybe-advance-hash-cursor st2)]
              [st3 (into (into [stage-eff] effs-fetch) effs-hash)])))

        :chunk-http-error
        (let [idx (:index event) mirror (:mirror event)
              status (long (or (:status event) 0))
              reason (or (:reason event) (str "http-" status))]
          (case status
            410 (let [[st1 d-gone] (record-diagnose state :chunk-gone (str "chunk-" idx "-http-410-gone")
                                                    {:index idx :mirror mirror :status 410})
                      [st2 d-grace] (record-diagnose st1 :grace-expired (str "chunk-" idx "-grace-expired")
                                                     {:index idx :mirror mirror :status 410})
                      st3 (-> st2
                              (assoc :phase :failed :in-flight {} :hash-in-flight? false)
                              (assoc-in [:chunk-status idx] :failed))]
                  [st3 [d-gone d-grace {:type :emit :event :chunked-artifact-failed
                                        :generation (:generation st3) :manifest-cid (:manifest-cid st3)
                                        :reason :chunk-gone}]])
            507 (fail-fetch state :chunk-store-quota-exceeded (str "chunk-" idx "-http-507-quota-exceeded")
                            {:index idx :mirror mirror :status 507})
            (retry-or-fail-chunk state idx :chunk-fetch-failed
                                 (str "chunk-" idx "-http-" status ":" reason)
                                 {:index idx :mirror mirror :status status}
                                 (str "chunk-" idx "-http-retries-exhausted")
                                 #(update % :in-flight dissoc idx) false)))

        :cache-evicted
        (let [idx (:index event)
              [st-d d-eff] (record-diagnose state :cache-evicted (str "chunk-" idx "-evicted-from-cache") {:index idx})]
          (if (< (long idx) (long (:hash-cursor st-d)))
            [(update st-d :cached-chunks disj idx) [d-eff]]
            (let [st-q (-> st-d
                           (update :cached-chunks disj idx)
                           (update :staged-chunks dissoc idx)
                           (assoc-in [:chunk-status idx] :pending)
                           (assoc :hash-in-flight? (if (= idx (:hash-cursor st-d)) false (:hash-in-flight? st-d)))
                           recompute-byte-accounting)
                  [st-s s-effs] (schedule-pending-chunks st-q)]
              [st-s (into [d-eff] s-effs)])))

        :digest-result
        (let [idx (:index event)]
          (cond
            (not (:ok? event))
            (retry-or-fail-chunk state idx :staged-chunk-corrupt
                                 (str "staged-chunk-" idx "-corrupt:" (or (:reason event) "digest-error"))
                                 {:index idx}
                                 (str "staged-chunk-" idx "-corrupt-retries-exhausted")
                                 #(-> % (update :staged-chunks dissoc idx) (update :cached-chunks disj idx)
                                      (assoc :hash-in-flight? false) recompute-byte-accounting)
                                 false)

            (not= idx (:hash-cursor state))
            (diag-only state :out-of-order-digest-result
                       (str "digest-index-" idx "-neq-cursor-" (:hash-cursor state))
                       {:index idx :hash-cursor (:hash-cursor state)})

            :else
            (maybe-advance-hash-cursor
             (-> state
                 (assoc :hash-cursor (inc (long idx)) :hash-in-flight? false)
                 (assoc-in [:chunk-status idx] :hashed)
                 recompute-byte-accounting))))

        :digest-final
        (let [actual-sha (:sha256 event) expected-sha (:total-sha256 state)]
          (if (= actual-sha expected-sha)
            (let [st-done (assoc state :phase :complete :hash-in-flight? false :in-flight {})]
              [st-done [{:type :emit :event :chunked-artifact-complete
                         :generation (:generation st-done) :manifest-cid (:manifest-cid st-done)
                         :total-sha256 expected-sha :total-bytes (:total-bytes st-done)}]])
            (fail-fetch state :total-sha256-mismatch
                        (str "total-sha256-mismatch:actual=" actual-sha ":expected=" expected-sha)
                        {:actual-sha256 actual-sha :expected-sha256 expected-sha})))

        (diag-only state :unknown-chunk-fetch-event (str "unknown-event:" ev-type) {:event-type ev-type})))))

;; =============================================================================
;; Content-Addressed Blob Store & Combined Pure Data State
;; =============================================================================

(def default-max-hot-bytes
  "Default maximum hot in-memory Blob byte budget (128 MiB general default)."
  (* 128 1024 1024))

(def default-infra-max-hot-bytes
  "Default maximum hot in-memory Blob byte budget for 1 GB e2-micro infra nodes (32 MiB, BIP-018 Track 2)."
  (* 32 1024 1024))

(def default-infra-max-hot-blob-bytes
  "Default maximum single-blob byte size kept hot in RAM on 1 GB e2-micro infra nodes (64 KiB, BIP-018-SOAK-F1).
   Larger immutable disk-persisted chunks (e.g. 512 KiB BIP-017a chunks) are stored cold (`:bytes nil`)
   so the Linux OS page cache serves them with zero V8 ArrayBuffer / RssAnon retention."
  (* 64 1024))

(def default-pinned-app-max-bytes
  "Default maximum hot byte budget for pinned web-app release blobs (16 MiB, BIP-018 Track 2)."
  (* 16 1024 1024))

(def default-max-unpinned-bytes
  "Default maximum logical byte budget for unpinned Blobs (128 MiB)."
  (* 128 1024 1024))

(defn validate-chunk
  "Validates raw chunk `bs` against `[1, 196608]` byte bounds and expected lowercase SHA-256 `cid`."
  [cid bs]
  (let [n (when (schema/byte-buffer-like? bs) (fressian/count-bytes bs))]
    (cond
      (not (schema/valid-cid64? cid))
      {:ok? false :error :invalid-cid}

      (or (nil? n) (< n 1) (> n max-rpc-storage-chunk-bytes))
      {:ok? false :error :chunk-bounds-rejected}

      (not= (str/lower-case cid) (str/lower-case (crypto/sha256-hex bs)))
      {:ok? false :error :cid-mismatch-rejected}

      :else
      {:ok? true :cid (str/lower-case cid) :size-bytes n})))

;; =============================================================================
;; 1. Blob Primitives & Pure Store Reducer
;; =============================================================================

(defn compute-cid
  "Computes lowercase 64-character SHA-256 hex CID for a byte array."
  [bs]
  (fressian/bytes->hex (crypto/sha256 bs)))

(defn make-blob
  "Constructs a canonical Blob map from raw bytes (or UTF-8 string) and media-type."
  ([content]
   (make-blob content "application/octet-stream"))
  ([content media-type]
   (let [bs (if (string? content) (fressian/utf8->bytes content) content)
         cid (compute-cid bs)]
     {:blob/cid cid
      :blob/media-type (str (or media-type "application/octet-stream"))
      :blob/bytes bs})))

(defn verify-blob
  "Verifies that a Blob map has valid structure and matching SHA-256 content CID."
  [blob]
  (and (map? blob)
       (string? (:blob/cid blob))
       (some? (:blob/bytes blob))
       (= (str/lower-case (:blob/cid blob))
          (compute-cid (:blob/bytes blob)))))

(defn init-blob-store
  "Initializes an empty pure Blob store state map."
  ([] (init-blob-store nil))
  ([opts]
   {:entries {}
    :hot-bytes 0
    :committed-bytes 0
    :unpinned-bytes 0
    :pinned-app-bytes 0
    :access-seq 0
    :max-hot-bytes (schema/long0 (:max-hot-bytes opts) default-max-hot-bytes)
    :hot-evict-low-water-ratio (double (or (:hot-evict-low-water-ratio opts) 0.85))
    :scan-resistant-admission? (boolean (schema/kget opts :scan-resistant-admission? :cold-on-first-write?))
    :max-hot-blob-bytes (when-let [m (:max-hot-blob-bytes opts)] (long m))
    :max-unpinned-bytes (schema/long0 (:max-unpinned-bytes opts) default-max-unpinned-bytes)
    :max-pinned-app-bytes (schema/long0 (:max-pinned-app-bytes opts) default-pinned-app-max-bytes)
    :diagnostics {:cid-mismatch 0
                  :cache-misses 0
                  :dangling-pointers 0
                  :evicted-unpinned 0
                  :evicted-hot 0
                  :blob-hot-evicted 0
                  :blob-stored-cold 0
                  :pinned-app-cap-exceeded 0}}))

(defn committed-blob-bytes
  "O(1) total bytes across all tracked unique blobs in `store` (hot + cold).
   Falls back to scanning `:entries` only for legacy deserialized stores lacking `:committed-bytes`."
  [store]
  (if (contains? store :committed-bytes)
    (schema/long0 (:committed-bytes store))
    (reduce (fn [acc [_ entry]]
              (+ acc (long (or (:size entry)
                               (when (:bytes entry) (fressian/count-bytes (:bytes entry)))
                               0))))
            0
            (or (:entries store) store))))

(defn has-blob?
  "Returns true if CID is logically tracked in the Blob store (either hot in RAM or cold/pinned)."
  [store cid]
  (contains? (:entries store) (when cid (str/lower-case (str cid)))))

(defn blob-pinned?
  "Returns true if CID currently has a positive pin reference count."
  [store cid]
  (pos? (long (get-in store [:entries (when cid (str/lower-case (str cid))) :pins] 0))))

(defn- evict-unpinned-lru
  "Evicts unpinned entries in deterministic oldest-access-first order until :unpinned-bytes <= :max-unpinned-bytes."
  [store keep-cid]
  (let [max-u (long (:max-unpinned-bytes store default-max-unpinned-bytes))]
    (loop [st store]
      (if (<= (long (:unpinned-bytes st 0)) max-u)
        st
        (let [candidates (->> (:entries st)
                              (keep (fn [[cid entry]]
                                      (when (and (zero? (long (:pins entry 0)))
                                                 (not= cid keep-cid))
                                        [cid entry])))
                              (sort-by (fn [[cid entry]] [(:last-access entry 0) cid])))]
          (if-let [[victim-cid victim] (first candidates)]
            (let [sz (long (:size victim 0))
                  was-hot? (some? (:bytes victim))]
              (recur (-> st
                         (update :entries dissoc victim-cid)
                         (update :committed-bytes #(max 0 (- (schema/long0 %) sz)))
                         (update :unpinned-bytes #(max 0 (- (schema/long0 %) sz)))
                         (cond-> was-hot?
                           (update :hot-bytes #(max 0 (- (schema/long0 %) sz))))
                         (schema/record-diag :evicted-unpinned))))
            st))))))

(defn evict-hot-lru
  "Demotes hot `:bytes` to `nil` (cold metadata) in oldest-access-first order when `:hot-bytes > :max-hot-bytes`,
   evicting down to `low-water = :hot-evict-low-water-ratio * :max-hot-bytes` (BIP-025 §4.3 hysteresis,
   default `0.85` when configured or exact `max-h` when `low-water-ratio` is 1.0) to eliminate single-entry
   boundary churn. Protects `:app-pinned?` web-app entries while any non-app-pinned hot entry is available.
   Emits counted `:diagnose` `{:reason :blob-hot-evicted}` effects for every evicted blob.
   Returns `[updated-store effects]`."
  ([store]
   (evict-hot-lru store nil))
  ([store keep-cid]
   (let [max-h (long (:max-hot-bytes store default-max-hot-bytes))
         ratio (double (or (:hot-evict-low-water-ratio store) 0.85))
         low-water (max 0 (min max-h (long (* (double max-h) ratio))))]
     (if (<= (long (:hot-bytes store 0)) max-h)
       [store []]
       (loop [st store
              effs []]
         (if (<= (long (:hot-bytes st 0)) low-water)
           [st effs]
           (let [regular-cands (->> (:entries st)
                                    (keep (fn [[cid entry]]
                                            (when (and (some? (:bytes entry))
                                                       (not (:app-pinned? entry))
                                                       (not= cid keep-cid))
                                              [cid entry])))
                                    (sort-by (fn [[cid entry]] [(:last-access entry 0) cid])))
                 candidates (if (seq regular-cands)
                              regular-cands
                              (->> (:entries st)
                                   (keep (fn [[cid entry]]
                                           (when (and (some? (:bytes entry))
                                                      (not= cid keep-cid))
                                             [cid entry])))
                                   (sort-by (fn [[cid entry]] [(:last-access entry 0) cid]))))]
             (if-let [[victim-cid victim] (first candidates)]
               (let [sz (long (:size victim 0))
                     was-app-pinned? (boolean (:app-pinned? victim))
                     diag {:fx/type :fx/diagnose
                           :reason :blob-hot-evicted
                           :cid victim-cid
                           :size sz}]
                 (recur (-> st
                            (assoc-in [:entries victim-cid :bytes] nil)
                            (update :hot-bytes #(max 0 (- (schema/long0 %) sz)))
                            (cond-> was-app-pinned?
                              (update :pinned-app-bytes #(max 0 (- (schema/long0 %) sz))))
                            (schema/record-diag :evicted-hot)
                            (schema/record-diag :blob-hot-evicted))
                        (conj effs diag)))
               [st effs]))))))))

(defn demote-blob-to-cold
  "BIP-021 §2.7: Demotes an unpinned (or superseded) hot blob in `store` to cold metadata,
   releasing off-heap `:bytes` references while retaining CID metadata for disk-backed reload.
   Refuses to demote pinned blobs unless `:force? true` is passed."
  ([store cid]
   (demote-blob-to-cold store cid nil))
  ([store cid opts]
   (let [entry (get-in store [:entries cid])]
     (cond
       (nil? entry)
       {:demoted? false :reason :not-found :store store}

       (nil? (:bytes entry))
       {:demoted? false :reason :already-cold :store store}

       (and (not (:force? opts))
            (or (pos? (long (:pins entry 0))) (true? (:app-pinned? entry))))
       {:demoted? false :reason :pinned :store store}

       :else
       (let [sz (long (:size entry 0))
             was-app-pinned? (boolean (:app-pinned? entry))
             st' (-> store
                     (assoc-in [:entries cid :bytes] nil)
                     (assoc-in [:entries cid :cold?] true)
                     (update :hot-bytes #(max 0 (- (schema/long0 %) sz)))
                     (cond-> was-app-pinned?
                       (update :pinned-app-bytes #(max 0 (- (schema/long0 %) sz))))
                     (schema/record-diag :blob-demoted-cold))]
         {:demoted? true :cid cid :freed-bytes sz :store st'})))))

(defn put-blob
  "Purely inserts or warms a Blob in store after verifying `sha256(:blob/bytes) == :blob/cid`."
  ([store blob] (put-blob store blob 0))
  ([store blob _now-ms]
   (let [raw-cid (:blob/cid blob)
         bs (:blob/bytes blob)
         media-type (str (or (:blob/media-type blob) "application/octet-stream"))
         non-oct #(when (and (schema/non-blank-str? %) (not= % "application/octet-stream")) %)]
     (if (or (not (schema/non-blank-str? raw-cid)) (not (fressian/bytes? bs)))
       {:ok? false :error :malformed-blob :store (schema/record-diag store :cid-mismatch)
        :effects [{:fx/type :fx/diagnose :reason :malformed-blob}]}
       (let [norm-cid (schema/lower-trim raw-cid)
             actual-cid (compute-cid bs)]
         (if (not= norm-cid actual-cid)
           {:ok? false :error :blob-cid-mismatch :store (schema/record-diag store :cid-mismatch)
            :effects [{:fx/type :fx/diagnose :reason :blob-cid-mismatch :expected norm-cid :actual actual-cid}]}
           (let [existing (get-in store [:entries norm-cid])
                 sz (fressian/count-bytes bs)
                 next-seq (inc (long (:access-seq store 0)))
                 resolved-mt (or (non-oct media-type) (non-oct (:media-type existing))
                                 media-type (:media-type existing) "application/octet-stream")
                 touch-ok (fn [] {:ok? true :cid norm-cid :effects []
                                  :store (-> store (assoc :access-seq next-seq)
                                             (assoc-in [:entries norm-cid :last-access] next-seq)
                                             (assoc-in [:entries norm-cid :media-type] resolved-mt))})]
             (if (and existing (some? (:bytes existing)))
               (touch-ok)
               (let [pins (schema/long0 (:pins existing))
                     app-pinned? (boolean (:app-pinned? existing))
                     delta-sz (- sz (schema/long0 (:size existing)))
                     max-entry (:max-hot-blob-bytes store)
                     store-cold? (or (and (some? max-entry) (pos? (long max-entry)) (> sz (long max-entry)) (not app-pinned?))
                                     (and (schema/kget store :scan-resistant-admission? :cold-on-first-write?)
                                          (nil? existing) (not app-pinned?) (zero? pins)))
                     mk-st (fn [b-val]
                             (-> store
                                 (assoc :access-seq next-seq)
                                 (assoc-in [:entries norm-cid] {:cid norm-cid :media-type resolved-mt :bytes b-val
                                                                :size sz :pins pins :app-pinned? app-pinned? :last-access next-seq})
                                 (update :committed-bytes #(max 0 (+ (schema/long0 %) delta-sz)))
                                 (cond-> (zero? pins) (update :unpinned-bytes #(max 0 (+ (schema/long0 %) delta-sz))))))]
                 (if store-cold?
                   (if (and existing (nil? (:bytes existing)) (= sz (schema/long0 (:size existing))))
                     (touch-ok)
                     {:ok? true :cid norm-cid
                      :store (evict-unpinned-lru (schema/record-diag (mk-st nil) :blob-stored-cold) norm-cid)
                      :effects [{:fx/type :fx/diagnose :reason :blob-stored-cold :cid norm-cid :size sz}]})
                   (let [st1 (-> (mk-st bs)
                                 (update :hot-bytes (fnil + 0) sz)
                                 (cond-> app-pinned? (update :pinned-app-bytes (fnil + 0) sz)))
                         [st3 evict-effs] (evict-hot-lru (evict-unpinned-lru st1 norm-cid) norm-cid)]
                     {:ok? true :cid norm-cid :store st3 :effects evict-effs})))))))))))

(defn pin-app-blob
  "Pins a web-app release blob under the isolated `<= max-pinned-app-bytes` (`16 MiB`) cap.
   Fails closed with a counted `:diagnose` `{:reason :pinned-app-cap-exceeded}` if pinning would exceed the cap.
   Returns `{:ok? bool :cid cid :store store :effects [...]}`."
  [store cid]
  (if (or (nil? cid) (str/blank? (str cid)))
    {:ok? false :error :invalid-cid :store store :effects []}
    (let [norm-cid (schema/lower-trim (str cid))
          existing (get-in store [:entries norm-cid])
          sz (schema/long0 (:size existing))
          max-app (schema/long0 (:max-pinned-app-bytes store) default-pinned-app-max-bytes)
          curr-app (schema/long0 (:pinned-app-bytes store))
          already-app? (boolean (:app-pinned? existing))]
      (cond
        already-app?
        {:ok? true :cid norm-cid :store store :effects []}

        (> (+ curr-app sz) max-app)
        (let [diag {:fx/type :fx/diagnose
                    :reason :pinned-app-cap-exceeded
                    :cid norm-cid
                    :size sz
                    :pinned-app-bytes curr-app
                    :max-pinned-app-bytes max-app}
              st' (schema/record-diag store :pinned-app-cap-exceeded)]
          {:ok? false :error :pinned-app-cap-exceeded :cid norm-cid :store st' :effects [diag]})

        :else
        (let [prev-pins (schema/long0 (:pins existing))
              st' (if existing
                    (-> store
                        (assoc-in [:entries norm-cid :app-pinned?] true)
                        (assoc-in [:entries norm-cid :pins] (inc prev-pins))
                        (update :pinned-app-bytes (fnil + 0) sz)
                        (cond-> (zero? prev-pins)
                          (update :unpinned-bytes #(max 0 (- (schema/long0 %) sz)))))
                    (assoc-in store [:entries norm-cid]
                              {:cid norm-cid
                               :media-type "application/octet-stream"
                               :bytes nil
                               :size 0
                               :pins 1
                               :app-pinned? true
                               :last-access (long (:access-seq store 0))}))]
          {:ok? true :cid norm-cid :store st' :effects []})))))

(defn pin-blob
  "Increments the pin reference count for `cid` (creating a cold pinned placeholder if not yet fetched)."
  [store cid]
  (if (or (nil? cid) (str/blank? (str cid)))
    store
    (let [norm-cid (schema/lower-trim (str cid))
          existing (get-in store [:entries norm-cid])]
      (if existing
        (let [prev-pins (long (:pins existing 0))
              sz (long (:size existing 0))]
          (-> store
              (assoc-in [:entries norm-cid :pins] (inc prev-pins))
              (cond-> (zero? prev-pins)
                (update :unpinned-bytes #(max 0 (- (schema/long0 %) sz))))))
        (assoc-in store [:entries norm-cid]
                  {:cid norm-cid
                   :media-type "application/octet-stream"
                   :bytes nil
                   :size 0
                   :pins 1
                   :last-access (long (:access-seq store 0))})))))

(defn unpin-blob
  "Decrements the pin reference count for `cid`. When pins reach 0, its bytes count toward
   `:unpinned-bytes` and become eligible for LRU eviction."
  [store cid]
  (if (or (nil? cid) (str/blank? (str cid)))
    store
    (let [norm-cid (schema/lower-trim (str cid))
          existing (get-in store [:entries norm-cid])]
      (if-not existing
        store
        (let [prev-pins (long (:pins existing 0))
              next-pins (max 0 (dec prev-pins))
              sz (long (:size existing 0))
              became-unpinned? (and (pos? prev-pins) (zero? next-pins))]
          (-> store
              (assoc-in [:entries norm-cid :pins] next-pins)
              (cond-> became-unpinned?
                (update :unpinned-bytes (fnil + 0) sz))
              (evict-unpinned-lru nil)))))))

(defn get-blob
  "Purely looks up `cid` in `store`.
   - On hot RAM hit: updates LRU `:last-access` and returns `{:hit? true :blob {...} :store st' :effects []}`.
   - On cold/missing miss: increments `:cache-misses` and emits a pure counted
     `{:fx/type :fx/cas :op :fetch-blob :cid cid :subnet ... :pinned? boolean}` effect for the shell to fulfill."
  ([store cid]
   (get-blob store cid nil))
  ([store cid opts]
   (let [norm-cid (when cid (schema/lower-trim (str cid)))
         entry (when norm-cid (get-in store [:entries norm-cid]))]
     (if (and entry (some? (:bytes entry)))
       (let [next-seq (inc (long (:access-seq store 0)))
             st' (-> store
                     (assoc :access-seq next-seq)
                     (assoc-in [:entries norm-cid :last-access] next-seq))]
         {:hit? true
          :blob {:blob/cid norm-cid
                 :blob/media-type (:media-type entry)
                 :blob/bytes (:bytes entry)}
          :store st'
          :effects []})
       (let [pinned? (boolean (and entry (pos? (long (:pins entry 0)))))
             eff (cond-> {:fx/type :fx/cas :op :get :tier :cold
                          :cid norm-cid
                          :pinned? pinned?}
                   (:subnet opts) (assoc :subnet (:subnet opts)))
             st' (schema/record-diag store :cache-misses)]
         {:hit? false
          :blob nil
          :store st'
          :effects [eff]})))))

;; =============================================================================

(defn init-data-state
  "Initializes a combined pure Data Plane state (`{:blobs ... :record-table ... :diagnostics ...}`)."
  ([] (init-data-state nil))
  ([opts]
   {:blobs (init-blob-store opts)
    :record-table (pointer/mount-record-table)
    :diagnostics {:rejected-pointers 0
                  :stale-pointers 0}}))

(defn put-data-blob
  "Inserts a Blob into `(:blobs state)`, returning `{:ok? ... :state ... :effects [...]}`."
  ([state blob]
   (put-data-blob state blob 0))
  ([state blob now-ms]
   (let [res (put-blob (:blobs state) blob now-ms)]
     (assoc res :state (assoc state :blobs (:store res))))))

(defn- bump-data-diag
  [state k]
  (assoc state :diagnostics (update (or (:diagnostics state) {}) k schema/inc0)))

(defn apply-pointer
  "Verifies and applies a Pointer to `state` keyed by `[subnet path]` via `pointer/apply-pointer-record`."
  [state pointer ctx]
  (let [full-ctx (when (some? ctx) (cond-> ctx (nil? (:blobs ctx)) (assoc :blobs (:blobs state))))
        rej (fn [p err & [extra]]
              {:ok? false :applied? false :error err :state (bump-data-diag state :rejected-pointers)
               :effects [(merge {:fx/type :fx/diagnose :reason err
                                 :subnet (:pointer/subnet p) :path (:pointer/path p)} extra)]})
        v-res (pointer/verify-pointer pointer full-ctx)]
    (if-not (:ok? v-res)
      (rej pointer (:error v-res))
      (let [valid-ptr (:pointer v-res)
            k [(:pointer/subnet valid-ptr) (:pointer/path valid-ptr)]
            rt0 (pointer/mount-record-table state)
            old-target (:pointer/target (pointer/state-resolve-pointer state (first k) (second k)))
            prev-chain-cids (vec (or (some->> (seq (get-in rt0 [:chains k])) (keep :target))
                                     (when old-target [old-target]) []))
            rec-res (pointer/apply-pointer-record state valid-ptr {:principal-type (:principal-type v-res) :strict-delta? true})]
        (cond
          (:equivocation? rec-res)
          (rej valid-ptr :remote-pointer-equivocation {:existing-cid old-target :incoming-cid (:pointer/target valid-ptr)})

          (schema/kget rec-res :stale? :idempotent?)
          {:ok? true :applied? false :stale? true :state (bump-data-diag state :stale-pointers) :effects []}

          (not (:ok? rec-res))
          (rej valid-ptr (:error rec-res))

          :else
          (let [new-target (:pointer/target valid-ptr)
                blobs1 (if new-target (pin-blob (:blobs state) new-target) (:blobs state))
                blobs' (if (= :delta (:pointer/mode valid-ptr)) blobs1 (reduce unpin-blob blobs1 prev-chain-cids))]
            {:ok? true :applied? true :pointer valid-ptr :state (assoc (:state rec-res) :blobs blobs')
             :effects (vec (:effects rec-res))}))))))

;; =============================================================================
;; Structural EDN Diff/Patch Engine (`BIP-035` `:edn-tree-v1`)
;; =============================================================================

;; =============================================================================
;; 1. Normative Constants (BIP-035 §2.1)
;; =============================================================================

(def ^:const delta-size-ratio-cap
  "Maximum `delta-bytes / full-bytes` ratio allowed before `--mode auto` falls back to `reset!`."
  0.75)

(def ^:const max-chain-bytes-ratio
  "Maximum `(chain-bytes + next-delta-bytes) / base-bytes` ratio before `--mode auto` compacts."
  2.0)

(def ^:const bounded-lcs-threshold
  "Maximum vector length for DP LCS alignment before falling back to positional + tail splice."
  256)

(def supported-delta-kinds
  "Closed set of Phase-1 delta payload codecs."
  #{:edn-tree-v1})

;; =============================================================================
;; 2. Cross-Runtime Total-Order Comparator
;; =============================================================================

(defn- safe-cmp
  "Total-order comparator safe across heterogeneous JVM and CLJS keys/values."
  [a b]
  (if (= a b)
    0
    (fressian/canonical-compare a b)))

;; =============================================================================
;; 3. Structural Tree Diff (`diff-values`)
;; =============================================================================

(declare diff-into)

(defn- lcs-match-pairs
  "Computes longest common subsequence index pairs `[[i j] ...]` for vectors `a` and `b`."
  [a b]
  (let [n (count a)
        m (count b)
        cols (inc m)
        dp (int-array (* (inc n) cols))]
    (loop [i (dec n)]
      (when (>= i 0)
        (let [row-off (* i cols)
              next-row (* (inc i) cols)
              ai (nth a i)]
          (loop [j (dec m)]
            (when (>= j 0)
              (aset dp (+ row-off j)
                    (int (if (= ai (nth b j))
                           (inc (aget dp (+ next-row (inc j))))
                           (let [d1 (aget dp (+ next-row j))
                                 d2 (aget dp (+ row-off (inc j)))]
                             (if (>= d1 d2) d1 d2)))))
              (recur (dec j)))))
        (recur (dec i))))
    (loop [i 0 j 0 pairs (transient [])]
      (if (or (>= i n) (>= j m))
        (persistent! pairs)
        (if (= (nth a i) (nth b j))
          (recur (inc i) (inc j) (conj! pairs [i j]))
          (let [d1 (aget dp (+ (* (inc i) cols) j))
                d2 (aget dp (+ (* i cols) (inc j)))]
            (if (>= d1 d2)
              (recur (inc i) j pairs)
              (recur i (inc j) pairs))))))))

(defn- diff-vectors
  [a b path acc]
  (let [n (count a)
        m (count b)]
    (cond
      (= a b) acc

      (or (> n bounded-lcs-threshold) (> m bounded-lcs-threshold))
      (let [shared (min n m)
            acc1 (loop [i 0 cur acc]
                   (if (< i shared)
                     (recur (inc i) (diff-into (nth a i) (nth b i) (conj path i) cur))
                     cur))]
        (cond
          (> n shared) (conj acc1 [:splice path shared (- n shared) []])
          (> m shared) (conj acc1 [:splice path shared 0 (subvec b shared)])
          :else acc1))

      :else
      (let [matches (conj (lcs-match-pairs a b) [n m])]
        (loop [rem matches
               ia 0
               jb 0
               cur-idx 0
               out acc]
          (if (empty? rem)
            out
            (let [[next-i next-j] (first rem)
                  span-a (- next-i ia)
                  span-b (- next-j jb)
                  shared (min span-a span-b)
                  out1 (loop [t 0 c-out out]
                         (if (< t shared)
                           (recur (inc t)
                                  (diff-into (nth a (+ ia t))
                                             (nth b (+ jb t))
                                             (conj path (+ cur-idx t))
                                             c-out))
                           c-out))
                  del-cnt (- span-a shared)
                  ins-vec (if (< (+ jb shared) next-j)
                            (subvec b (+ jb shared) next-j)
                            [])
                  out2 (if (or (pos? del-cnt) (pos? (count ins-vec)))
                         (conj out1 [:splice path (+ cur-idx shared) del-cnt ins-vec])
                         out1)
                  cur-after-gap (+ cur-idx span-b)]
              (recur (rest rem)
                     (inc next-i)
                     (inc next-j)
                     (inc cur-after-gap)
                     out2))))))))

(defn- diff-into
  [a b path acc]
  (cond
    (= a b) acc

    (and (map? a) (map? b))
    (let [ma (if (sorted? a) (into {} a) a)
          mb (if (sorted? b) (into {} b) b)
          all-keys (vec (sort safe-cmp (into (set (keys ma)) (keys mb))))]
      (reduce (fn [cur k]
                (let [in-a? (contains? ma k)
                      in-b? (contains? mb k)
                      p (conj path k)]
                  (cond
                    (and in-a? (not in-b?)) (conj cur [:dissoc p])
                    (and (not in-a?) in-b?) (conj cur [:assoc p (get mb k)])
                    :else (diff-into (get ma k) (get mb k) p cur))))
              acc
              all-keys))

    (and (set? a) (set? b))
    (let [sa (if (sorted? a) (into #{} a) a)
          sb (if (sorted? b) (into #{} b) b)
          removed (vec (sort safe-cmp (remove #(contains? sb %) sa)))
          added (vec (sort safe-cmp (remove #(contains? sa %) sb)))
          acc1 (reduce (fn [c x] (conj c [:disj path x])) acc removed)]
      (reduce (fn [c x] (conj c [:conj path x])) acc1 added))

    (and (vector? a) (vector? b))
    (diff-vectors a b path acc)

    :else
    (conj acc [:assoc path b])))

(defn diff-values
  "Computes a deterministic sequence of canonical edit operations transforming `a` into `b`."
  [a b]
  (diff-into a b [] []))

;; =============================================================================
;; 4. Structural Tree Patch (`apply-ops`)
;; =============================================================================

(defn- splice-vector
  [v idx del-cnt ins-vec]
  (when-not (and (vector? v)
                 (integer? idx)
                 (integer? del-cnt)
                 (>= idx 0)
                 (>= del-cnt 0)
                 (<= (+ idx del-cnt) (count v))
                 (vector? ins-vec))
    (throw (ex-info "Invalid delta vector splice operation"
                    {:error :delta-patch-invalid
                     :idx idx
                     :del-cnt del-cnt
                     :vec-count (when (vector? v) (count v))})))
  (-> (subvec v 0 idx)
      (into ins-vec)
      (into (subvec v (+ idx del-cnt)))))

(defn- update-at-path
  [node path f]
  (if (empty? path)
    (f node)
    (let [k (first path)
          more (subvec path 1)]
      (cond
        (map? node)
        (let [m (if (sorted? node) (into {} node) node)
              cur (get m k)
              updated (update-at-path cur more f)]
          (assoc m k updated))

        (and (vector? node) (integer? k) (<= 0 k (dec (count node))))
        (let [cur (nth node k)
              updated (update-at-path cur more f)]
          (assoc node k updated))

        :else
        (throw (ex-info "Invalid delta path traversal"
                        {:error :delta-patch-invalid :path path :key k}))))))

(defn- apply-one-op
  [state op]
  (when-not (and (vector? op) (>= (count op) 2))
    (throw (ex-info "Malformed delta op" {:error :delta-patch-invalid :op op})))
  (let [tag (first op)
        raw-path (second op)
        path (if (vector? raw-path) raw-path (vec raw-path))]
    (case tag
      :assoc
      (do
        (when (< (count op) 3)
          (throw (ex-info "Malformed :assoc op" {:error :delta-patch-invalid :op op})))
        (let [val (nth op 2)]
          (if (empty? path)
            val
            (update-at-path state (pop path)
                            (fn [parent]
                              (let [k (peek path)]
                                (cond
                                  (map? parent) (assoc (if (sorted? parent) (into {} parent) parent) k val)
                                  (and (vector? parent) (integer? k) (<= 0 k (count parent))) (assoc parent k val)
                                  :else (throw (ex-info "Invalid :assoc parent" {:error :delta-patch-invalid :path path})))))))))

      :dissoc
      (if (empty? path)
        (throw (ex-info "Cannot :dissoc empty path" {:error :delta-patch-invalid :op op}))
        (update-at-path state (pop path)
                        (fn [parent]
                          (when-not (map? parent)
                            (throw (ex-info "Cannot :dissoc non-map" {:error :delta-patch-invalid :path path})))
                          (dissoc (if (sorted? parent) (into {} parent) parent) (peek path)))))

      :conj
      (do
        (when (< (count op) 3)
          (throw (ex-info "Malformed :conj op" {:error :delta-patch-invalid :op op})))
        (let [v (nth op 2)]
          (update-at-path state path
                          (fn [target]
                            (when-not (set? target)
                              (throw (ex-info "Invalid :conj target (expected set)" {:error :delta-patch-invalid :path path})))
                            (conj (if (sorted? target) (into #{} target) target) v)))))

      :disj
      (do
        (when (< (count op) 3)
          (throw (ex-info "Malformed :disj op" {:error :delta-patch-invalid :op op})))
        (let [v (nth op 2)]
          (update-at-path state path
                          (fn [target]
                            (when-not (set? target)
                              (throw (ex-info "Invalid :disj target (expected set)" {:error :delta-patch-invalid :path path})))
                            (disj (if (sorted? target) (into #{} target) target) v)))))

      :splice
      (do
        (when (< (count op) 5)
          (throw (ex-info "Malformed :splice op" {:error :delta-patch-invalid :op op})))
        (let [idx (long (nth op 2))
              del-cnt (long (nth op 3))
              ins-vec (vec (nth op 4))]
          (update-at-path state path (fn [target] (splice-vector target idx del-cnt ins-vec)))))

      (throw (ex-info "Unknown delta operation tag" {:error :delta-patch-invalid :op op})))))

(defn apply-ops
  "Applies a canonical sequence of delta ops to `state`."
  [state ops]
  (reduce apply-one-op state ops))

;; =============================================================================
;; 5. Canonical Hash, Envelope Framing & Auto-Compaction Policy
;; =============================================================================

(defn canonical-state-sha256
  "Computes lowercase 64-hex SHA-256 over `(fressian/encode-canonical state)`."
  [state]
  (fressian/bytes->hex (crypto/sha256 (fressian/encode-canonical state))))

(defn delta-envelope?
  "Returns true if `x` is a decoded BIP-035 delta envelope map."
  [x]
  (and (map? x) (contains? x :delta/kind)))

(defn build-delta-envelope
  "Constructs a canonical `:edn-tree-v1` delta envelope for storage encryption."
  [{:keys [anchor-cid prev-cid ops post-state post-sha256]}]
  {:delta/kind :edn-tree-v1
   :delta/anchor-cid (str anchor-cid)
   :delta/prev-cid (str prev-cid)
   :delta/ops (vec ops)
   :delta/post-sha256 (or post-sha256 (canonical-state-sha256 post-state))})

(defn apply-delta-envelope
  "Validates a delta envelope and applies `:delta/ops` to `parent-state`,
   verifying `:delta/kind` and `:delta/post-sha256` fail-closed.
   Returns `{:ok? true :state next-state}` or `{:ok? false :error <kw>}`."
  [parent-state env]
  (cond
    (not (map? env))
    {:ok? false :error :delta-patch-invalid}

    (not (contains? supported-delta-kinds (:delta/kind env)))
    {:ok? false :error :unsupported-delta-kind :kind (:delta/kind env)}

    (not (sequential? (:delta/ops env)))
    {:ok? false :error :delta-patch-invalid}

    :else
    (try
      (let [next-state (apply-ops parent-state (:delta/ops env))
            expected-hash (:delta/post-sha256 env)
            actual-hash (canonical-state-sha256 next-state)]
        (if (and (string? expected-hash) (= expected-hash actual-hash))
          {:ok? true :state next-state}
          {:ok? false
           :error :delta-post-hash-mismatch
           :expected expected-hash
           :actual actual-hash}))
      (catch #?(:clj Exception :cljs :default) e
        {:ok? false
         :error (or (:error (ex-data e)) :delta-patch-invalid)
         :detail (schema/err-msg e)}))))

(defn normalize-write-mode
  "Normalizes `--mode` (`reset`|`full` -> `:full`, `swap`|`delta` -> `:delta`, `auto` -> `:auto`)."
  [raw-mode]
  (when (some? raw-mode)
    (let [s (str/lower-case (cond
                              (keyword? raw-mode) (name raw-mode)
                              (string? raw-mode) raw-mode
                              :else (str raw-mode)))]
      (case s
        ("reset" "full") :full
        ("swap" "delta") :delta
        "auto" :auto
        nil))))

(defn select-write-mode
  "Pure writer compaction gate for `:auto` mode (BIP-035 §2.5).
   Compacts to `:full` (`reset!`) when no prior pointer exists, depth reaches `max-delta-depth`,
   `delta-bytes >= 0.75 * full-bytes`, or `chain-bytes + delta-bytes >= 2.0 * base-bytes`."
  [{:keys [requested-mode prev-pointer prev-depth full-bytes delta-bytes chain-bytes base-bytes]}]
  (let [mode (or requested-mode :full)
        cur-depth (long (or prev-depth (:pointer/chain-depth prev-pointer) 0))]
    (case mode
      :full {:ok? true :effective-mode :full :reason :explicit-full}
      :delta
      (cond
        (nil? prev-pointer)
        {:ok? false :error :missing-delta-base}
        (>= cur-depth pointer/max-delta-depth)
        {:ok? false :error :delta-depth-exceeded :chain-depth cur-depth}
        :else
        {:ok? true :effective-mode :delta :reason :explicit-delta})
      :auto
      (let [fb (long (or full-bytes 0))
            db (long (or delta-bytes 0))
            bb (long (or base-bytes fb))
            cb (long (or chain-bytes bb))]
        (cond
          (nil? prev-pointer)
          {:ok? true :effective-mode :full :reason :no-prior-pointer}

          (>= cur-depth pointer/max-delta-depth)
          {:ok? true :effective-mode :full :reason :depth-cap-compaction}

          (and (pos? fb) (>= db (* delta-size-ratio-cap (double fb))))
          {:ok? true :effective-mode :full :reason :size-ratio-compaction}

          (and (pos? bb) (>= (+ cb db) (* max-chain-bytes-ratio (double bb))))
          {:ok? true :effective-mode :full :reason :chain-bytes-compaction}

          :else
          {:ok? true :effective-mode :delta :reason :delta-smaller}))
      {:ok? false :error :invalid-storage-mode :mode mode})))

;; =============================================================================
;; Value-Aware Local Blob Cache (`BIP-025` GDSF)
;; =============================================================================

;; =============================================================================
;; 1. Constants & Defaults
;; =============================================================================

(def cache-index-schema-version
  "Canonical schema tag for `<state-dir>/cache/index.fressian`."
  :bitecho.cache.index/v1)

(def default-max-cache-bytes
  "Default local cache budget on desktop/server light nodes: 2 GiB."
  (* 2 1024 1024 1024))

(def default-browser-max-cache-bytes
  "Upper bound for browser IndexedDB blob cache: 512 MiB."
  (* 512 1024 1024))

(def default-min-free-disk-bytes
  "Default host free-space watermark floor: 512 MiB."
  (* 512 1024 1024))

(def default-min-free-disk-pct
  "Default host free-space watermark percentage: 5% of volume."
  5.0)

(def ^:private one-mib-double 1048576.0)
(def ^:private ln2 (platform/log 2.0))

(defn cid-shard-relpath
  "Returns `[shard-dir cid]` for 256-bucket sharded layout `cache/blobs/<cid[0..2]>/<cid>`."
  [cid]
  (when-let [norm (schema/normalize-cid64 cid)]
    [(subs norm 0 2) norm]))

;; =============================================================================
;; 2. Retention Tiering & Sublinear-Size GDSF Scoring (§3.2, §3.3)
;; =============================================================================

(defn classify-tier
  "Classifies a CID into strict retention tier:
   - `:pinned` (Tier 0): explicitly pinned in Core State `:pinned-cids`
   - `:active-pointer` (Tier 1): referenced by at least one live signed pointer
   - `:historical-unreferenced` (Tier 2): superseded or unreferenced cached blob"
  [cid pinned-cids active-pointer-cids]
  (cond
    (contains? (or pinned-cids #{}) cid) :pinned
    (contains? (or active-pointer-cids #{}) cid) :active-pointer
    :else :historical-unreferenced))

(defn asset-class-weight
  "Returns class weight w_class(b) boosting high-value reusable asset classes:
   - `4.0` for `application/x-gguf`, `application/x-onnx`, `model/*`
   - `2.0` for chunked/release manifests
   - `1.0` default"
  [media-type]
  (let [mt (str/lower-case (str/trim (str (or media-type "application/octet-stream"))))]
    (cond
      (or (= mt "application/x-gguf")
          (= mt "application/x-onnx")
          (str/starts-with? mt "model/"))
      4.0

      (or (= mt "application/x-bitecho-chunked-manifest")
          (= mt "application/x-bitecho-release-manifest")
          (str/includes? mt "manifest"))
      2.0

      :else 1.0)))

(defn reacquisition-cost
  "Computes re-acquisition cost c(b):
   `c(b) = w_class(b) * (1 + chunk-count(b) + size-bytes(b) / 1 MiB) * fetch-cost-factor(b)`."
  [{:keys [size-bytes media-type chunk-count fetch-cost-factor]}]
  (let [w (asset-class-weight media-type)
        sz (double (max 0 (schema/long0 size-bytes)))
        chunks (double (max 1 (long (or chunk-count 1))))
        fcf (max 1.0 (double (or fetch-cost-factor 1.0)))]
    (* w (+ 1.0 chunks (/ sz one-mib-double)) fcf)))

(defn effective-size
  "Computes sublinear size denominator:
   `s_eff(b) = max(1.0, log2(size-bytes(b) / 4096 + 2))`."
  [size-bytes]
  (let [sz (double (max 0 (schema/long0 size-bytes)))
        arg (+ (/ sz 4096.0) 2.0)
        log2-val (/ (platform/log arg) ln2)]
    (max 1.0 log2-val)))

(defn retention-score
  "Computes GDSF-style value score:
   `S(b) = L + (f(b) * c(b)) / s_eff(b)`."
  [clock-l entry]
  (let [l-val (double (or clock-l 0.0))
        freq (double (max 1 (schema/long0 (:freq entry) 1)))
        cost (reacquisition-cost entry)
        s-eff (effective-size (:size-bytes entry))]
    (+ l-val (/ (* freq cost) s-eff))))

;; =============================================================================
;; 3. Pure Cache Index State Management
;; =============================================================================

(defn init-cache-index
  "Initializes an empty pure Sans-IO local cache index state map."
  ([] (init-cache-index {}))
  ([opts]
   {:schema cache-index-schema-version
    :clock-l (double (or (:clock-l opts) 0.0))
    :entries {}
    :total-bytes 0
    :access-seq 0
    :diagnostics {}}))

(defn record-put
  "Purely records or updates a cached blob entry in `cache-index`."
  [cache-index {:keys [cid size-bytes media-type tier freq chunk-count fetch-cost-factor now-ms]}]
  (let [idx (or cache-index (init-cache-index))
        norm (schema/normalize-cid64 cid)]
    (if-not norm
      idx
      (let [existing (get-in idx [:entries norm])
            old-sz (schema/long0 (:size-bytes existing))
            sz (max 0 (long (or size-bytes old-sz 0)))
            next-seq (inc (schema/long0 (:access-seq idx)))
            mt (or media-type (:media-type existing) "application/octet-stream")
            entry {:cid norm
                   :size-bytes sz
                   :media-type mt
                   :tier (or tier (:tier existing) :historical-unreferenced)
                   :freq (max 1 (long (or freq (if existing (inc (schema/long0 (:freq existing) 1)) 1))))
                   :chunk-count (max 1 (long (or chunk-count (:chunk-count existing) 1)))
                   :fetch-cost-factor (max 1.0 (double (or fetch-cost-factor (:fetch-cost-factor existing) 1.0)))
                   :last-access (long (or now-ms next-seq))
                   :inserted-l (double (or (:inserted-l existing) (:clock-l idx) 0.0))}]
        (-> idx
            (assoc :access-seq next-seq)
            (assoc-in [:entries norm] entry)
            (assoc :total-bytes (max 0 (+ (schema/long0 (:total-bytes idx)) (- sz old-sz)))))))))

(defn record-access
  "Purely increments reuse frequency and updates `:last-access` for a cached CID."
  ([cache-index cid] (record-access cache-index cid nil))
  ([cache-index cid now-ms]
   (let [idx (or cache-index (init-cache-index))
         norm (schema/normalize-cid64 cid)]
     (if-let [entry (and norm (get-in idx [:entries norm]))]
       (let [next-seq (inc (schema/long0 (:access-seq idx)))]
         (-> idx
             (assoc :access-seq next-seq)
             (assoc-in [:entries norm]
                       (assoc entry
                              :freq (inc (schema/long0 (:freq entry) 1))
                              :last-access (long (or now-ms next-seq))))))
       idx))))

(defn record-hit
  "BIP-025 F1: Pure alias for `record-access`, incrementing GDSF hit count on cache hydration."
  ([cache-index cid] (record-access cache-index cid nil))
  ([cache-index cid now-ms] (record-access cache-index cid now-ms)))

(defn record-evict
  "Purely removes `cid` from `index` and decrements `:total-bytes`."
  [index cid]
  (let [norm-cid (some-> cid str str/lower-case)
        existing (get-in index [:entries norm-cid])]
    (if-not existing
      index
      (-> index
          (update :entries dissoc norm-cid)
          (update :total-bytes #(max 0 (- (schema/long0 %) (schema/long0 (:size-bytes existing)))))))))

(defn prune-inline-hot-blobs
  "BIP-025 F1: Purely bounds live in-memory `:blobs` in `state` to at most `max-hot-blobs`
   (default 0 when spilled to Tier-2 disk/IDB cache) and removes duplicate `:artifact-blobs`,
   `:storage-blobs`, `:capability-blobs` maps so process RSS stays flat under continuous replication."
  ([state] (prune-inline-hot-blobs state 0))
  ([state max-hot-blobs]
   (if-not (map? state)
     state
     (let [cap (max 0 (schema/long0 max-hot-blobs))
           blobs (or (:blobs state) {})
           trimmed-blobs (if (<= (count blobs) cap)
                           blobs
                           (if (zero? cap)
                             {}
                             (into {} (take-last cap (sort-by key blobs)))))]
       (-> state
           (dissoc :artifact-blobs :storage-blobs :capability-blobs)
           (assoc :blobs trimmed-blobs))))))

(defn conflicting-artifact-targets?
  "Returns true iff `cmd-map` supplies BOTH a non-blank `path` AND a non-blank `cid`,
   which are mutually exclusive for `artifact-get` / `artifact-get-chunked`."
  [cmd-map]
  (when (map? cmd-map)
    (let [raw-path (schema/kget cmd-map "path" :path)
          norm-path (when (and (some? raw-path) (not (str/blank? (str raw-path))))
                      (str/replace (str/trim (str raw-path)) #"^/+" ""))
          raw-cid (schema/kget cmd-map "cid" :cid)
          has-cid? (boolean (and (some? raw-cid) (not (str/blank? (str raw-cid)))))]
      (boolean (and norm-path (not (str/blank? norm-path)) has-cid?)))))

(defn resolve-read-target-cid
  "BIP-025 F7 (Pure Sans-IO): Given `state`, normalized domain verb (`\"storage-get\"` or
   `\"artifact-get\"`), and `cmd-map`, resolves the target CID that needs Tier-2 cache hydration.
   Returns normalized lowercase 64-hex CID if missing from in-memory `:blobs`/`:storage-blobs`/
   `:artifact-blobs`, or `nil` if already hot in memory, conflicting `--cid`+`--path`, or not a blob read."
  [state eff-verb cmd-map]
  (when (and (map? state) (map? cmd-map))
    (let [v (str (or eff-verb (get cmd-map "cmd") (:cmd cmd-map) ""))
          subnet (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                          (:subnet-id cmd-map) (:subnet-id state) "global"))]
      (case v
        "storage-get"
        (let [slot (str (or (get cmd-map "slot_id") (get cmd-map "slot-id")
                            (:slot_id cmd-map) (:slot-id cmd-map)
                            (get cmd-map "slot") (:slot cmd-map) "default"))
              path (str (or (get cmd-map "path") (:path cmd-map)
                            (str "storage/" (:pubkey state) "/" slot)))
              ptr (or (get cmd-map "pointer") (:pointer cmd-map)
                      (pointer/state-resolve-pointer state subnet path))
              target-cid (schema/normalize-cid64 (:pointer/target ptr))]
          (when (and target-cid
                     (nil? (get-in state [:storage-blobs target-cid]))
                     (nil? (get-in state [:blobs target-cid])))
            target-cid))

        "artifact-get"
        (when-not (conflicting-artifact-targets? cmd-map)
          (let [raw-path (str (or (get cmd-map "path") (:path cmd-map) ""))
                path (str/replace (str/trim raw-path) #"^/+" "")
                explicit-cid (schema/normalize-cid64 (schema/kget cmd-map "cid" :cid))
                ptr (when-not (str/blank? path)
                      (pointer/state-resolve-pointer state subnet path))
                target-cid (or explicit-cid (schema/normalize-cid64 (:pointer/target ptr)))]
            (when (and target-cid
                       (nil? (get-in state [:artifact-blobs target-cid]))
                       (nil? (get-in state [:blobs target-cid])))
              target-cid)))

        nil))))

(defn resolve-read-chain-cids
  "BIP-035 + BIP-025 (Pure Sans-IO): Returns ordered vector of missing lowercase 64-hex CIDs
   needed to satisfy a read (`storage-get` / `artifact-get`). For `:delta` storage chains,
   returns `[B_0 ... D_k]` (or the suffix after a warm `:storage-read-cache` hit) filtered to
   CIDs missing from hot memory."
  [state eff-verb cmd-map]
  (if-not (and (map? state) (map? cmd-map))
    []
    (let [v (str (or eff-verb (get cmd-map "cmd") (:cmd cmd-map) ""))
          mode-raw (schema/kget cmd-map "mode" :mode)
          put-delta? (and (= v "storage-put")
                          (contains? #{"swap" "delta" "auto"}
                                     (some-> mode-raw str str/lower-case str/trim)))
          subnet (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                          (:subnet-id cmd-map) (:subnet-id state) "global"))]
      (if (or (= v "storage-get") put-delta?)
        (let [slot (str (or (get cmd-map "slot_id") (get cmd-map "slot-id")
                            (:slot_id cmd-map) (:slot-id cmd-map)
                            (get cmd-map "slot") (:slot cmd-map) "default"))
              path (str (or (get cmd-map "path") (:path cmd-map)
                            (str "storage/" (:pubkey state) "/" slot)))
              ptr (or (get cmd-map "pointer") (:pointer cmd-map)
                      (pointer/state-resolve-pointer state subnet path))
              target-cid (schema/normalize-cid64 (:pointer/target ptr))
              chain-cids (->> (or (:chain-cids (pointer/state-chain-info state subnet path)) [])
                              (keep schema/normalize-cid64)
                              vec)
              cached (get-in state [:storage-read-cache [subnet path]])
              cached-cid (when (and (map? cached) (contains? cached :data))
                           (schema/normalize-cid64 (:cid cached)))
              ordered (cond
                        (empty? chain-cids)
                        (if target-cid [target-cid] [])

                        (and cached-cid (= cached-cid target-cid))
                        []

                        (and cached-cid (some #{cached-cid} chain-cids))
                        (let [after-cache (vec (rest (drop-while #(not= % cached-cid) chain-cids)))]
                          (if (and target-cid (not (some #{target-cid} after-cache)))
                            (conj after-cache target-cid)
                            after-cache))

                        :else
                        (if (and target-cid (not (some #{target-cid} chain-cids)))
                          (conj chain-cids target-cid)
                          chain-cids))]
          (->> ordered
               distinct
               (filter (fn [cid]
                         (and cid
                              (nil? (get-in state [:storage-blobs cid]))
                              (nil? (get-in state [:blobs cid])))))
               vec))
        (if-let [cid (resolve-read-target-cid state eff-verb cmd-map)]
          [cid]
          [])))))

(defn inject-hydrated-blob
  "BIP-025 F7 (Pure Sans-IO): Ephemerally injects a hydrated blob (either a structured blob map
   or raw bytes) under `cid` into `:blobs`, `:storage-blobs`, and `:artifact-blobs` on a transient
   state snapshot passed to a single read command (never persisted back to `state-atom`)."
  [state cid blob-or-bytes]
  (let [norm-cid (schema/normalize-cid64 cid)]
    (if-not (and (map? state) norm-cid (some? blob-or-bytes))
      state
      (let [blob-map (if (and (map? blob-or-bytes) (contains? blob-or-bytes :blob/bytes))
                       blob-or-bytes
                       {:blob/cid norm-cid
                        :blob/bytes blob-or-bytes
                        :blob/media-type "application/octet-stream"})]
        (-> state
            (assoc-in [:blobs norm-cid] blob-map)
            (assoc-in [:storage-blobs norm-cid] blob-map)
            (assoc-in [:artifact-blobs norm-cid] blob-map))))))

(defn reclassify-tiers
  "Purely reclassifies all entries in `cache-index` against current Core State
   `:pinned-cids` and `:active-pointer-cids`."
  [cache-index pinned-cids active-pointer-cids]
  (let [idx (or cache-index (init-cache-index))
        updated-entries (reduce-kv (fn [acc cid entry]
                                     (assoc acc cid
                                            (assoc entry :tier (classify-tier cid pinned-cids active-pointer-cids))))
                                   {}
                                   (:entries idx))]
    (assoc idx :entries updated-entries)))

;; =============================================================================
;; 4. Dual Budget, Host Watermark & Eviction Planner (§3.2)
;; =============================================================================

(defn compute-effective-budget
  "Computes `{:effective-budget-bytes n :cause kw :watermark-bytes w}` combining
   `max-cache-bytes` with the host free-space watermark (`max(min-free-disk-bytes, pct * host-total-bytes)`)."
  [{:keys [max-cache-bytes host-free-bytes host-total-bytes min-free-disk-bytes min-free-disk-pct current-cache-bytes]}]
  (let [cfg-budget (max 0 (long (or max-cache-bytes default-max-cache-bytes)))
        min-abs (max 0 (long (or min-free-disk-bytes default-min-free-disk-bytes)))
        pct (max 0.0 (double (or min-free-disk-pct default-min-free-disk-pct)))
        pct-bytes (if (and (number? host-total-bytes) (pos? (long host-total-bytes)))
                    (long (* (double host-total-bytes) (/ pct 100.0)))
                    0)
        watermark (max min-abs pct-bytes)]
    (if (and (number? host-free-bytes) (< (long host-free-bytes) watermark))
      (let [deficit (- watermark (long host-free-bytes))
            cur-bytes (max 0 (schema/long0 current-cache-bytes))
            disk-budget (max 0 (- cur-bytes deficit))]
        {:effective-budget-bytes (min cfg-budget disk-budget)
         :cause :host-disk-watermark
         :watermark-bytes watermark})
      {:effective-budget-bytes cfg-budget
       :cause :budget-exceeded
       :watermark-bytes watermark})))

(defn plan-evictions
  "Purely plans value-aware evictions to bring `cache-index` within effective budget.
   Strictly enforces tier priority (`:historical-unreferenced` before `:active-pointer`;
   `:pinned` never evicted unless `:allow-emergency-pinned? true`).
   Within each tier, evicts lowest GDSF `retention-score` first with deterministic CID tie-break.
   Emits counted Rule 5 `:diagnose` `{:reason :cache-blob-evicted}` and `:cache-delete` effects.
   Returns `{:cache-index updated-idx :evicted [cids...] :evicted-bytes n :effective-budget-bytes b :effects [...]}`."
  [cache-index {:keys [max-cache-bytes host-free-bytes host-total-bytes
                       min-free-disk-bytes min-free-disk-pct
                       pinned-cids active-pointer-cids allow-emergency-pinned? cause]
                :as opts}]
  (let [idx0 (cond-> (or cache-index (init-cache-index))
               (or (contains? opts :pinned-cids) (contains? opts :active-pointer-cids))
               (reclassify-tiers pinned-cids active-pointer-cids))
        {:keys [effective-budget-bytes] :as binfo}
        (compute-effective-budget {:max-cache-bytes max-cache-bytes
                                   :host-free-bytes host-free-bytes
                                   :host-total-bytes host-total-bytes
                                   :min-free-disk-bytes min-free-disk-bytes
                                   :min-free-disk-pct min-free-disk-pct
                                   :current-cache-bytes (:total-bytes idx0)})
        evict-cause (or cause (:cause binfo))
        total0 (schema/long0 (:total-bytes idx0))]
    (if (<= total0 effective-budget-bytes)
      {:cache-index idx0
       :evicted []
       :evicted-bytes 0
       :effective-budget-bytes effective-budget-bytes
       :effects []}
      (let [clock0 (double (or (:clock-l idx0) 0.0))
            tier-order (if allow-emergency-pinned?
                         [:historical-unreferenced :active-pointer :pinned]
                         [:historical-unreferenced :active-pointer])
            by-tier (group-by :tier (vals (:entries idx0)))
            ordered-candidates
            (mapcat (fn [t]
                      (->> (get by-tier t)
                           (map (fn [e]
                                  (let [sc (retention-score (or (:inserted-l e) 0.0) e)]
                                    {:entry e :score sc :cid (:cid e)})))
                           (sort-by (fn [{:keys [score cid]}] [score cid]))))
                    tier-order)]
        (loop [rem-cands ordered-candidates
               entries (:entries idx0)
               cur-bytes total0
               clock-l clock0
               evicted []
               evicted-bytes 0
               effects []
               diags (or (:diagnostics idx0) {})]
          (if (or (<= cur-bytes effective-budget-bytes) (empty? rem-cands))
            {:cache-index (assoc idx0
                                 :entries entries
                                 :total-bytes cur-bytes
                                 :clock-l clock-l
                                 :diagnostics diags)
             :evicted evicted
             :evicted-bytes evicted-bytes
             :effective-budget-bytes effective-budget-bytes
             :effects effects}
            (let [{:keys [entry score cid]} (first rem-cands)
                  sz (schema/long0 (:size-bytes entry))
                  tier (:tier entry)
                  reason (if (= tier :pinned)
                           :cache-pinned-emergency-evicted
                           :cache-blob-evicted)
                  diag {:fx/type :fx/diagnose
                        :reason reason
                        :cid cid
                        :size-bytes sz
                        :tier tier
                        :score score
                        :cause evict-cause}
                  del-eff {:fx/type :fx/cas :op :delete :tier :hot :cid cid}]
              (recur (rest rem-cands)
                     (dissoc entries cid)
                     (max 0 (- cur-bytes sz))
                     (max clock-l score)
                     (conj evicted cid)
                     (+ evicted-bytes sz)
                     (conj effects diag del-eff)
                     (update diags reason schema/inc0)))))))))

;; =============================================================================
;; 5. Index Reconstruction From Disk (§2.2, A2)
;; =============================================================================

(defn rebuild-index-from-disk
  "Purely reconstructs `cache-index` from a scanned inventory of `cache/blobs/<2>/<cid>`
   entries (`[{:cid :size-bytes :mtime-ms :media-type}]`), skipping corrupt/invalid CIDs.
   Deterministic across JVM and CLJS regardless of directory traversal order.
   Emits counted Rule 5 `:diagnose {:reason :cache-index-rebuilt :entry-count n :corrupt-skipped c}`."
  [disk-entries {:keys [pinned-cids active-pointer-cids]}]
  (let [sorted-valid (->> disk-entries
                          (keep (fn [item]
                                  (let [norm (schema/normalize-cid64 (:cid item))
                                        sz (:size-bytes item)]
                                    (when (and norm (number? sz) (>= (long sz) 0))
                                      {:cid norm
                                       :size-bytes (long sz)
                                       :media-type (or (:media-type item) "application/octet-stream")
                                       :tier (classify-tier norm pinned-cids active-pointer-cids)
                                       :freq 1
                                       :chunk-count 1
                                       :fetch-cost-factor 1.0
                                       :last-access (schema/long0 (:mtime-ms item))
                                       :inserted-l 0.0}))))
                          (sort-by :cid))
        corrupt-skipped (- (count disk-entries) (count sorted-valid))
        entries-map (into {} (map (fn [e] [(:cid e) e])) sorted-valid)
        total-bytes (reduce + 0 (map :size-bytes sorted-valid))
        diag {:fx/type :fx/diagnose
              :reason :cache-index-rebuilt
              :entry-count (count entries-map)
              :corrupt-skipped corrupt-skipped}
        idx (-> (init-cache-index)
                (assoc :entries entries-map
                       :total-bytes total-bytes
                       :diagnostics {:cache-index-rebuilt 1}))]
    {:cache-index idx
     :effects [diag]}))

;; =============================================================================
;; 6. Legacy Migration Disk-Headroom & Tier 2 Spill Planner (§2.4, V2 & A1)
;; =============================================================================

(defn plan-migration-spill
  "Pure pre-flight disk-headroom planner for extract-before-compact legacy migration (V2, A1).
   `unique-blobs` is a map `{cid {:cid :size-bytes :media-type ...}}`.
   - If `host-free-bytes >= total-unique + compacted-core + min-free-disk`: retains 100% of blobs.
   - If tight, spills lowest-GDSF Tier 2 (`:historical-unreferenced`) blobs with
     `:cache-blob-evicted {:cause :migration-disk-pressure}` and `:migration-disk-pressure`.
   - If even Tier 0 + Tier 1 + Core + `min-free-disk` exceeds `host-free-bytes`: fails closed
     with `:migration-insufficient-disk-space` so original `state.fressian` is never mutated."
  [unique-blobs {:keys [pinned-cids active-pointer-cids host-free-bytes
                        compacted-core-bytes min-free-disk-bytes legacy-state-bytes]}]
  (let [core-sz (max 0 (schema/long0 compacted-core-bytes))
        min-free (max 0 (long (or min-free-disk-bytes default-min-free-disk-bytes)))
        classified (mapv (fn [[cid info]]
                           (let [tier (classify-tier cid pinned-cids active-pointer-cids)
                                 sz (max 0 (schema/long0 (:size-bytes info)))]
                             (assoc info :cid cid :size-bytes sz :tier tier)))
                         (sort-by key unique-blobs))
        total-unique-bytes (reduce + 0 (map :size-bytes classified))
        required-all (+ total-unique-bytes core-sz min-free)]
    (if (or (nil? host-free-bytes) (>= (long host-free-bytes) required-all))
      {:ok? true
       :tight-disk? false
       :retained-cids (mapv :cid classified)
       :spilled-cids []
       :required-bytes required-all
       :effects []}
      (let [avail (max 0 (long host-free-bytes))
            protected (filterv #(contains? #{:pinned :active-pointer} (:tier %)) classified)
            tier2 (filterv #(= :historical-unreferenced (:tier %)) classified)
            protected-bytes (reduce + 0 (map :size-bytes protected))
            required-protected (+ protected-bytes core-sz min-free)]
        (if (< avail required-protected)
          {:ok? false
           :error :migration-insufficient-disk-space
           :retained-cids []
           :spilled-cids []
           :required-bytes required-protected
           :available-bytes avail
           :effects [{:fx/type :fx/diagnose
                      :reason :migration-insufficient-disk-space
                      :required-bytes required-protected
                      :available-bytes avail
                      :state-bytes (schema/long0 legacy-state-bytes)}]}
          (let [tier2-ordered (->> tier2
                                   (map (fn [e] (assoc e :score (retention-score 0.0 e))))
                                   (sort-by (fn [e] [(:score e) (:cid e)])))
                max-blob-budget (max 0 (- avail core-sz min-free))]
            (loop [rem-t2 tier2-ordered
                   cur-blob-bytes total-unique-bytes
                   spilled []
                   effs []]
              (if (or (<= cur-blob-bytes max-blob-budget) (empty? rem-t2))
                (let [spilled-set (set spilled)
                      retained-cids (->> classified
                                         (remove #(contains? spilled-set (:cid %)))
                                         (mapv :cid))
                      summary-diag {:fx/type :fx/diagnose
                                    :reason :migration-disk-pressure
                                    :spilled-count (count spilled)
                                    :retained-count (count retained-cids)
                                    :available-bytes avail}]
                  {:ok? true
                   :tight-disk? true
                   :retained-cids retained-cids
                   :spilled-cids spilled
                   :required-bytes (+ cur-blob-bytes core-sz min-free)
                   :effects (conj effs summary-diag)})
                (let [victim (first rem-t2)
                      sz (:size-bytes victim)
                      ev-diag {:fx/type :fx/diagnose
                               :reason :cache-blob-evicted
                               :cid (:cid victim)
                               :size-bytes sz
                               :tier :historical-unreferenced
                               :score (:score victim)
                               :cause :migration-disk-pressure}]
                  (recur (rest rem-t2)
                         (max 0 (- cur-blob-bytes sz))
                         (conj spilled (:cid victim))
                         (conj effs ev-diag)))))))))))

;; =============================================================================
;; 7. Storage Telemetry Projection (§5.3)
;; =============================================================================

(defn cache-storage-summary
  "Purely summarizes `cache-index` for `bitecho.status/v1` and `/statusz` `storage` telemetry."
  [cache-index]
  (let [entries (vals (or (:entries cache-index) {}))
        counts (reduce (fn [acc e]
                         (let [t (or (:tier e) :historical-unreferenced)]
                           (update acc t schema/inc0)))
                       {:pinned 0 :active-pointer 0 :historical-unreferenced 0}
                       entries)]
    {:cache-bytes (schema/long0 (:total-bytes cache-index))
     :cache-entries (count entries)
     :cache-entries-by-tier counts}))
