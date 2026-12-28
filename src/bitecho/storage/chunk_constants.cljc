(ns bitecho.storage.chunk-constants
  "Pure Sans-IO constants, RFC 8785 JCS canonicalization, manifest v1 validation,
   detached owner envelope verification, quota accounting, refcounted GC eligibility,
   and safe blob HTTP response headers for BIP-017a chunked large-artifact storage
   (Rules 1, 2, 5)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            #?(:clj [clojure.data.json :as json])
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
                [{:type :diagnose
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
  (let [sb #?(:clj (StringBuilder. "\"") :cljs (js/Array "\""))
        emit! (fn [v] #?(:clj (.append sb v) :cljs (.push sb v)))
        n (count s)]
    (loop [i 0]
      (if (< i n)
        (let [ch (.charAt s i)
              code #?(:clj (int ch) :cljs (.charCodeAt s i))]
          (emit! (case code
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
                     ch)))
          (recur (inc i)))
        (do
          (emit! "\"")
          #?(:clj (.toString sb) :cljs (.join sb "")))))))

(defn- jcs-key-str
  [k]
  (cond
    (string? k) k
    (keyword? k) (if (namespace k) (str (namespace k) "/" (name k)) (name k))
    :else (throw (ex-info "JCS object key must be string or keyword" {:key k}))))

(defn- integer-number?
  [x]
  #?(:clj (integer? x)
     :cljs (and (number? x) (js/Number.isInteger x) (js/Number.isFinite x))))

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

(defn- hex64?
  [s]
  (boolean (and (string? s) (re-matches #"^[0-9a-f]{64}$" s))))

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
    {ki (or (get ch "index") (:index ch))
     kc (or (get ch "cid") (:cid ch))
     ks (or (get ch "size") (:size ch))}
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
   :effects [(merge {:type :diagnose :kind kind :reason reason} extra)]})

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
         max-bytes (or (:max-bytes opts) (get opts "max_bytes"))]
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

       (not (hex64? (get m "total_sha256")))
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
                             (not (hex64? (get ch "cid"))) {:err :invalid-manifest :reason "invalid-chunk-cid"}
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
  (let [sig-bytes (crypto/sign owner-privkey (detached-envelope-signing-payload mcid))]
    {:manifest-cid mcid
     :owner-pubkey owner-pubkey-hex
     :sig (fressian/bytes->hex sig-bytes)}))

(defn- normalize-envelope
  [env]
  (when (map? env)
    {:manifest-cid (or (:manifest-cid env) (get env "manifest_cid") (get env "manifest-cid"))
     :owner-pubkey (or (:owner-pubkey env) (get env "owner_pubkey") (get env "owner-pubkey"))
     :sig (or (:sig env) (get env "sig"))}))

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
                        (if-let [sigs (or (:signatures envelope-or-envelopes)
                                          (get envelope-or-envelopes "signatures"))]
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
                                  (crypto/verify owner-pubkey payload sig)))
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
                      {:type :diagnose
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
  (let [rc (long (or refcount 0))
        ge (when (integer-number? grace-epochs) (long grace-epochs))]
    (cond
      (or (nil? ge) (< ge min-grace-epochs))
      {:eligible? false
       :reason :missing-retention-policy
       :grace-remaining min-grace-epochs
       :effects [{:type :diagnose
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
      (let [elapsed (- (long (or current-epoch 0)) (long (or unreferenced-since-epoch 0)))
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
  (let [norm (str/lower-case (str/trim (str (or raw-ct ""))))]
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
      (and (string? content-range) (not (str/blank? content-range))) (assoc "Content-Range" content-range)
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
   (cond
     (or (not (integer-number? total-bytes)) (not (pos? (long total-bytes))))
     {:ok? false
      :error :invalid-total-bytes
      :reason "total-bytes-must-be-positive-integer"
      :effects [{:type :diagnose :kind :invalid-total-bytes :reason "total-bytes-must-be-positive-integer"}]}

     (and (some? requested-chunk-size)
          (or (not (integer-number? requested-chunk-size))
              (< (long requested-chunk-size) min-chunk-bytes)))
     {:ok? false
      :error :chunk-size-too-small
      :reason (str "chunk-size-must-be-at-least-" min-chunk-bytes)
      :effects [{:type :diagnose :kind :chunk-size-too-small :reason (str "chunk-size-must-be-at-least-" min-chunk-bytes)}]}

     :else
     (let [tb (long total-bytes)
           raw-cs (long (or requested-chunk-size default-chunk-bytes))
           {:keys [value effects]} (clamp-cap :chunk-bytes max-chunk-bytes raw-cs)
           eff-cs (long value)
           chunk-count (quot (+ tb (dec eff-cs)) eff-cs)]
       (if (> chunk-count max-chunks-per-manifest)
         {:ok? false
          :error :too-many-chunks
          :reason (str "chunk-count-" chunk-count "-exceeds-max-" max-chunks-per-manifest)
          :effects (conj (vec effects)
                         {:type :diagnose
                          :kind :too-many-chunks
                          :chunk-count chunk-count
                          :ceiling max-chunks-per-manifest
                          :reason (str "chunk-count-" chunk-count "-exceeds-max-" max-chunks-per-manifest)})}
         (let [slices (vec
                       (for [i (range chunk-count)]
                         (let [off (* i eff-cs)
                               sz (min eff-cs (- tb off))]
                           {:index i :offset off :size sz})))]
           {:ok? true
            :chunk-size eff-cs
            :total-bytes tb
            :slices slices
            :effects (vec effects)}))))))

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
        (let [s (try (fressian/bytes->utf8 raw-bytes)
                     (catch #?(:clj Exception :cljs :default) _ nil))
              trimmed (when (string? s) (str/trim s))]
          (when (and (string? trimmed)
                     (str/starts-with? trimmed "{")
                     (str/ends-with? trimmed "}")
                     (str/includes? trimmed "\"chunks\"")
                     (str/includes? trimmed "\"total_sha256\""))
            (let [parsed (try
                           #?(:clj (json/read-str trimmed)
                              :cljs (js->clj (js/JSON.parse trimmed)))
                           (catch #?(:clj Exception :cljs :default) _ nil))]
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
                      "total_bytes" (long (or total-bytes 0))
                      "total_sha256" (when (string? total-sha256) (str/lower-case (str/trim total-sha256)))
                      "state_owner" (when (string? state-owner) (str/lower-case (str/trim state-owner)))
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
   (let [clean-path (str/replace (str/trim (str (or path ""))) #"^/+" "")
         local-min (long (or (get-in state [:artifact-min-seqs [subnet clean-path]]) 0))
         local-ptr (long (or (get-in state [:artifact-pointers [subnet clean-path] :pointer/seq]) 0))
         local-tomb (long (or (get-in state [:artifact-tombstones [subnet clean-path] :pointer/seq]) 0))
         rem-s (long (or remote-seq 0))
         prev-seq (max local-min local-ptr local-tomb rem-s)
         seq-num (long (if (some? explicit-seq) explicit-seq (inc prev-seq)))]
     (if (<= seq-num prev-seq)
       {:ok? false
        :error :stale-pointer-seq
        :seq seq-num
        :current-seq prev-seq
        :path clean-path
        :reason (str "stale-pointer-seq:" seq-num "<=" prev-seq)
        :effects [{:type :diagnose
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

(defn normalize-cid64
  "Normalizes a 64-char hex SHA-256 CID string (upper/lower, optional surrounding
   whitespace) to lowercase 64-hex. Returns `nil` for nil, non-strings, wrong length,
   or non-hex input."
  [v]
  (when (string? v)
    (let [s (str/lower-case (str/trim v))]
      (when (re-matches #"[0-9a-f]{64}" s) s))))

(defn cid64?
  "True iff `v` is a string whose trimmed value is a valid 64-char hex SHA-256 CID."
  [v]
  (boolean (normalize-cid64 v)))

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
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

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
      (normalize-cid64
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
