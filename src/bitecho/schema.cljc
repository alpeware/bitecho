(ns bitecho.schema
  "BIP-048 Wave 1 / BIP-082 Wave 3b: Layer-0 pure `.cljc` declarative verb, flag, CLI, MCP,
   and Browser CLI schema registry (`SC-1`, `SC-2`, `SC-4a`, Blueprint §3.2).
   - Depends ONLY on `bitecho.fressian` + Clojure stdlib (0 upward requires).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand, 0 env-get, 0 host interop.
   - Strict fail-closed conformance on `:cli` / `:rpc` / `:mcp` / missing `:ingress`
     (returning `:missing`, `:invalid`, `:excess`, and self-correcting `:valid-flags` hints).
   - Open-world `:excess` preservation on versioned `:wire` envelopes (`N / N-1`).
   - Closed secret-key rejection on `:fx/persist` payloads (`:secret-persist-rejected`)."
  (:require [bitecho.fressian :as fressian]
            [clojure.set :as set]
            [clojure.string :as str]))

(def ^:const ed25519-spki-prefix-hex
  "Canonical 12-byte ASN.1 X.509 Ed25519 SubjectPublicKeyInfo DER prefix in lowercase hex."
  "302a300506032b6570032100")

(defn- schema-safe-try
  ([f] (schema-safe-try f nil))
  ([f d] (try (f) (catch #?(:clj Throwable :cljs :default) _ d))))

(defn- schema-finite?
  [x]
  (boolean (and (number? x) (== x x) (not (== x ##Inf)) (not (== x ##-Inf)))))

(defn- schema-parse-long-10
  [s]
  (when (string? s)
    (let [t (str/trim s)
          clean (if (and (> (count t) 1) (str/starts-with? t "+")) (subs t 1) t)]
      (when (re-matches #"-?[0-9]{1,19}" clean)
        (schema-safe-try #(parse-long clean))))))

(def ^:const ^{:doc "Maximum allowable settlement take in basis points (200 bps = 2.00%)."}
  max-settlement-take-bps 200)

(defn valid-cid64?
  "Returns true iff `x` is a 64-char lowercase/uppercase hex SHA-256 CID string."
  [x]
  (boolean (and (string? x) (re-matches #"^[0-9a-fA-F]{64}$" x))))

(defn valid-cid64-lc?
  "Returns true iff `x` is a strict 64-char lowercase hex SHA-256 CID string."
  [x]
  (boolean (and (string? x) (re-matches #"^[0-9a-f]{64}$" x))))

(def inc0 "Increments an optional integer, defaulting `nil` to `0`." (fnil inc 0))

(defn long0
  "Coerces `x` to `long` with default `0` (or `default-val` when 2-arity is used)."
  ([x] (long (or x 0)))
  ([x default-val] (long (or x default-val))))

(defn non-blank-str?
  "Returns true iff `x` is a non-blank string."
  [x]
  (boolean (and (string? x) (not (str/blank? x)))))

(defn norm-str
  "Returns trimmed `x` when `x` is a non-blank string, else `nil`."
  [x]
  (when (non-blank-str? x)
    (str/trim x)))

(defn lower-trim "Trims and lowercases string `s`." [s] (str/lower-case (str/trim s)))

(defn normalize-hex
  "Trims and lowercases a non-blank hex string (or encodes raw bytes to lowercase hex), returning `nil` otherwise."
  [x]
  (cond
    (string? x) (let [t (str/trim x)]
                  (when-not (str/blank? t)
                    (str/lower-case t)))
    (fressian/bytes? x) (str/lower-case (fressian/bytes->hex x))
    :else nil))

(defn normalize-cid64
  "Normalizes a 64-char hex SHA-256 CID string (upper/lower, optional surrounding whitespace)
   to lowercase 64-hex. Returns `nil` for nil, non-strings, wrong length, or non-hex input."
  [v]
  (when (string? v)
    (let [s (str/lower-case (str/trim v))]
      (when (re-matches #"^[0-9a-f]{64}$" s) s))))

(defn normalize-cid
  "Normalizes `cid` to a trimmed lowercase string when non-nil, else `nil`."
  [cid]
  (when (some? cid)
    (str/lower-case (str/trim (str cid)))))

(defn safe-long-int?
  "Returns true iff `x` is an integer within signed 64-bit `long` (JVM) / IEEE-754 safe integer (CLJS) range."
  [x]
  (boolean
   #?(:clj (and (integer? x) (<= -9223372036854775808 x 9223372036854775807))
      :cljs (and (integer? x) (schema-finite? x) (<= -9007199254740991 x 9007199254740991)))))

(defn parse-long-safe
  "Parses a number or string into a `long` safely. Returns `default-val` (default `nil`) on failure or nil."
  ([v] (parse-long-safe v nil))
  ([v default-val]
   (cond
     (integer? v) (if (safe-long-int? v) (long v) default-val)
     (number? v) (if (schema-finite? v)
                   (let [tr #?(:clj (long v) :cljs (- v (rem v 1)))]
                     (if (safe-long-int? tr) tr default-val))
                   default-val)
     (string? v) (if-let [n (schema-parse-long-10 v)]
                   (if (safe-long-int? n) n default-val)
                   default-val)
     :else default-val)))

(defn safe-map-get
  "CLJS-safe map lookup that never throws `CompareError` when probing a string-keyed
   `sorted-map` (e.g. `:petnames`) with a keyword key or vice versa."
  ([m k] (safe-map-get m k nil))
  ([m k not-found]
   (if (map? m)
     (try
       (get m k not-found)
       (catch #?(:clj Exception :cljs :default) _
         not-found))
     not-found)))

(defn kget
  "CLJS-safe (`sorted-map`-safe) multi-key lookup helper (returns first truthy value across `ks`)."
  [m & ks]
  (when (map? m)
    (some #(safe-map-get m %) ks)))

(defn kget-some
  "CLJS-safe (`sorted-map`-safe) multi-key lookup helper (returns first present non-nil value across `ks`, preserving `false`)."
  [m & ks]
  (when (map? m)
    (reduce (fn [_ k]
              (let [v (try (when (contains? m k) (get m k))
                           (catch #?(:clj ClassCastException :cljs :default) _ nil))]
                (when (some? v)
                  (reduced v))))
            nil
            ks)))

(defn normalize-asset-id
  "Normalizes a `[cid64 keyword]` asset-id tuple by trimming and lowercasing its CID string; returns other values unchanged."
  [asset-id]
  (if (and (vector? asset-id) (= 2 (count asset-id)) (string? (first asset-id)))
    [(str/lower-case (str/trim (first asset-id))) (second asset-id)]
    asset-id))

(defn normalize-pubkey-hex
  "Normalizes an Ed25519 public key (64-char raw hex, 88-char X.509 SPKI DER hex,
   or 32/44-byte array) to canonical lowercase 64-char raw Ed25519 hex."
  [pk]
  (let [hex-str (cond
                  (nil? pk) nil
                  (string? pk) (str/lower-case (str/trim pk))
                  (fressian/bytes? pk) (str/lower-case (fressian/bytes->hex pk))
                  :else (str/lower-case (str/trim (str pk))))]
    (when (non-blank-str? hex-str)
      (if (and (= 88 (count hex-str))
               (str/starts-with? hex-str ed25519-spki-prefix-hex))
        (subs hex-str 24)
        hex-str))))

(defn normalize-pubkey-spki-hex
  "Normalizes a 64-char raw Ed25519 hex key by prepending the X.509 SPKI DER prefix to 88 chars,
   returning lowercase trimmed string or `nil` when blank."
  [pk]
  (when (non-blank-str? pk)
    (let [clean (str/lower-case (str/trim pk))]
      (cond
        (= 88 (count clean)) clean
        (= 64 (count clean)) (str ed25519-spki-prefix-hex clean)
        :else clean))))

(defn normalize-ed25519-pubkey-hex
  "Returns lowercase trimmed 64-char raw or 88-char SPKI Ed25519 pubkey hex string, else `nil`."
  [s]
  (when (non-blank-str? s)
    (let [t (str/lower-case (str/trim s))]
      (when (or (re-matches #"[0-9a-f]{64}" t)
                (and (= 88 (count t))
                     (str/starts-with? t ed25519-spki-prefix-hex)
                     (re-matches #"[0-9a-f]{88}" t)))
        t))))

(def ^:private schema-bech32-vals
  (into {} (map-indexed (fn [i c] [c i]) "qpzry9x8gf2tvdw0s3jn54khce6mua7l")))

(def ^:private schema-bech32-gens [0x3b6a57b2 0x26508e6d 0x1ea119fa 0x3d4233dd 0x2a1462b3])

(defn- schema-valid-bech32m-32b?
  "Pure BIP-0350 Bech32m checksum + 32-byte payload (52 data words + 6 checksum words, 0 pad bits) verifier."
  [sl hrp-prefix hrp-exp]
  (when (and (= (+ (count hrp-prefix) 58) (count sl))
             (str/starts-with? sl hrp-prefix))
    (let [words (mapv schema-bech32-vals (subs sl (count hrp-prefix)))]
      (and (every? some? words)
           (zero? (bit-and (nth words 51) 0x0f))
           (= 0x2bc830a3
              (reduce (fn [chk x]
                        (let [top (unsigned-bit-shift-right chk 25)
                              c0 (bit-xor (bit-shift-left (bit-and chk 0x1ffffff) 5) (bit-and x 0x1f))]
                          (reduce (fn [c i]
                                    (if (pos? (bit-and (bit-shift-right top i) 1))
                                      (bit-xor c (nth schema-bech32-gens i))
                                      c))
                                  c0 (range 5))))
                      1 (into hrp-exp words)))))))

(defn valid-principal?
  "Returns true iff `x` is a checksum-verified `echp1...`/`ech1...` principal or valid 64/88-hex Ed25519 key."
  [x]
  (boolean
   (when (non-blank-str? x)
     (let [sl (lower-trim x)]
       (cond
         (str/starts-with? sl "echp1") (schema-valid-bech32m-32b? sl "echp1" [3 3 3 3 0 5 3 8 16])
         (str/starts-with? sl "ech1") (schema-valid-bech32m-32b? sl "ech1" [3 3 3 0 5 3 8])
         (= 88 (count sl)) (and (str/starts-with? sl ed25519-spki-prefix-hex)
                                (re-matches #"[0-9a-f]{88}" sl))
         (= 64 (count sl)) (re-matches #"[0-9a-f]{64}" sl)
         :else false)))))

(defn valid-pubkey-hex?
  "Returns true iff `s` is a checksum-verified v1 `echp1...` Principal ID,
   an 88-char DER SPKI hex string, or a 64-char raw Ed25519 hex string."
  [s]
  (boolean
   (when (non-blank-str? s)
     (let [sl (lower-trim s)]
       (if (str/starts-with? sl "echp1")
         (schema-valid-bech32m-32b? sl "echp1" [3 3 3 3 0 5 3 8 16])
         (some? (normalize-ed25519-pubkey-hex sl)))))))

(defn normalize-principal-or-spki-hex
  "Returns canonical lowercase v1 `echp1...` Principal ID or 88-char DER SPKI pubkey hex string
   when `valid-pubkey-hex?`, else `nil`."
  [s]
  (when (valid-pubkey-hex? s)
    (let [t (lower-trim s)]
      (cond
        (str/starts-with? t "echp1") t
        (= 64 (count t)) (str ed25519-spki-prefix-hex t)
        :else t))))

(defn valid-petname?
  "Returns true iff `s` is a valid petname (non-pubkey, non-Bech32m, matching `^[a-zA-Z0-9._-]{1,64}$`)."
  [s]
  (boolean
   (when (non-blank-str? s)
     (let [t (str/trim s)
           stripped (if (str/starts-with? t "@") (subs t 1) t)]
       (and (not (str/blank? stripped))
            (not (valid-pubkey-hex? t))
            (not (valid-pubkey-hex? stripped))
            (not (and (str/starts-with? (str/lower-case t) "ech1")
                      (not (and (re-find #"[a-z]" t) (re-find #"[A-Z]" t)))
                      (schema-valid-bech32m-32b? (str/lower-case t) "ech1" [3 3 3 0 5 3 8])))
            (boolean (re-matches #"^[a-zA-Z0-9._-]{1,64}$" stripped)))))))

(defn normalize-petname
  "Trims `s`, strips a single leading `@`, and lowercases when `valid-petname?`, else `nil`."
  [s]
  (when (valid-petname? s)
    (let [t (str/trim s)]
      (str/lower-case (if (str/starts-with? t "@") (subs t 1) t)))))

(defn normalize-relay-base-url
  "Normalizes a relay URL by trimming whitespace and stripping trailing slashes and `/relay/v1(/*)`."
  [relay-url]
  (when (non-blank-str? relay-url)
    (-> relay-url str/trim
        (str/replace #"/+$" "")
        (str/replace #"/relay/v1(/+.*)?$" "")
        (str/replace #"/+$" ""))))

(defn normalize-valid-relay-url
  "Validates that `relay-url` is an `http(s)://` URL with non-empty host and returns `(normalize-relay-base-url relay-url)`."
  [relay-url]
  (when-let [norm (normalize-relay-base-url relay-url)]
    (when (re-matches #"(?i)^https?://[^\s/]+(?:/[^\s]*)?$" norm)
      norm)))

(def ^:private schema-ext->mime
  {".html" "text/html; charset=utf-8" ".htm" "text/html; charset=utf-8"
   ".md" "text/markdown" ".json" "application/json" ".edn" "application/edn"
   ".txt" "text/plain" ".diff" "text/plain" ".patch" "text/plain"
   ".png" "image/png" ".jpg" "image/jpeg" ".jpeg" "image/jpeg"
   ".webp" "image/webp" ".gif" "image/gif"})

(defn infer-artifact-media-type
  "Resolves artifact media type from signed `path` extension or `explicit-mt` (signed path extension wins over mismatched base MIME)."
  [path explicit-mt]
  (let [mt (when (non-blank-str? explicit-mt) (str/trim explicit-mt))
        lc-mt (when mt (str/lower-case (first (str/split mt #";"))))
        lc-path (str/lower-case (str path))
        inferred (some (fn [[ext mime]] (when (str/ends-with? lc-path ext) mime)) schema-ext->mime)
        inferred-base (when inferred (str/lower-case (first (str/split inferred #";"))))]
    (cond
      (and inferred mt (= inferred-base lc-mt)) mt
      inferred inferred
      mt mt
      :else "application/octet-stream")))

(defn non-blank-string?
  "Returns true iff `x` is a non-blank string."
  [x]
  (boolean (and (string? x) (not (str/blank? x)))))

(defn safe-long
  "Coerces `x` to `long` when `safe-long-int?`, else returns `default-val` (coerced to `long` if numeric)."
  [x default-val]
  (if (safe-long-int? x)
    (long x)
    (if (number? default-val) (long default-val) default-val)))

(defn err-msg
  "Extracts a human-readable error message from a JVM Throwable or JS Error/value."
  [e]
  (or (ex-message e) (str e)))

(defn conj-bounded
  "Appends `item` to vector `v`, retaining at most `max-entries` (default 256) most recent items."
  ([v item] (conj-bounded v item 256))
  ([v item max-entries]
   (let [v' (conj (or v []) item)
         n (count v')]
     (if (> n max-entries)
       (subvec v' (- n max-entries))
       v'))))

(defn nat-int-val?
  "Returns true iff `x` is a non-negative integer."
  [x]
  (boolean (and (safe-long-int? x) (not (neg? (long x))))))

(defn pos-int-val?
  "Returns true iff `x` is a positive integer."
  [x]
  (boolean (and (safe-long-int? x) (pos? (long x)))))

(defn byte-buffer-like?
  "Returns true iff `x` is a byte array / ByteBuffer (JVM) or Uint8Array / ArrayBuffer / view (CLJS)."
  [x]
  (boolean (and (some? x) (not (sequential? x)) (some? (fressian/to-byte-seq x)))))

(defn valid-asset-id?
  "Returns true iff `x` is `:none`, `:ECHO`, or `[cid64 keyword]`."
  [x]
  (boolean
   (or (= :none x)
       (= :ECHO x)
       (and (vector? x)
            (= 2 (count x))
            (valid-cid64? (first x))
            (keyword? (second x))))))

(defn valid-path?
  "Returns true iff `x` is a relative Pointer path without leading `/`, `..`, or `//`."
  [x]
  (boolean (and (string? x) (not (re-find #"(^/|\.\.|//)" x)))))

(defn valid-req-tag?
  "Returns true iff `x` is a namespaced keyword (e.g. `:updater/manifest`) or a vector
   tuple whose head is a namespaced keyword (e.g. `[:sync/quorum 42]`)."
  [x]
  (boolean (or (qualified-keyword? x)
               (and (vector? x) (qualified-keyword? (first x))))))

(def scalar-preds
  "Declarative scalar predicate catalog for `bitecho.schema` (`BIP-082` Blueprint §3 Example 1)."
  {:cid64     valid-cid64?
   :principal valid-principal?
   :path      valid-path?
   :req-tag   valid-req-tag?
   :nat-int   nat-int-val?
   :pos-int   pos-int-val?
   :keyword   keyword?
   :query     vector?
   :string    string?
   :boolean   boolean?
   :bytes     byte-buffer-like?
   :map       map?})

(def scalar-types
  "Canonical scalar predicate registry for `bitecho.schema`."
  (into {}
        (map (fn [[k p g]] [k {:pred p :gen g}]))
        [[:principal valid-principal? :gen/principal]
         [:cid64 valid-cid64? :gen/cid64]
         [:genesis-cid valid-cid64? :gen/cid64]
         [:subnet-uri non-blank-string? :gen/subnet-uri]
         [:path valid-path? :gen/string]
         [:req-tag valid-req-tag? :gen/keyword]
         [:query vector? :gen/vector]
         [:nat-int nat-int-val? :gen/nat-int]
         [:pos-int pos-int-val? :gen/pos-int]
         [:asset-id valid-asset-id? :gen/asset-id]
         [:bytes byte-buffer-like? :gen/bytes]
         [:string string? :gen/string]
         [:keyword keyword? :gen/keyword]
         [:boolean boolean? :gen/boolean]
         [:map map? :gen/map]
         [:vector vector? :gen/vector]
         [:payload-data #(or (byte-buffer-like? %) (string? %) (map? %)) :gen/string]
         [:detail-data #(or (string? %) (map? %) (keyword? %)) :gen/string]
         [:seed #(or (string? %) (byte-buffer-like? %) (safe-long-int? %)) :gen/string]
         [:any (constantly true) :gen/any]]))

(def envelope-meta-keys
  "Standard transport/lifecycle envelope keys permitted alongside verb fields."
  #{:ingress :scope :generation :schema-version :legacy-alias?})

(def forbidden-persist-secret-keys
  "Closed set of secret/ephemeral key names forbidden anywhere inside `:fx/persist` payloads (`SC-4a`)."
  #{"privkey" "privkey-bytes" "private-key" "private" "priv"
    "seed" "seed-bytes" "backup-seed" "cold-privkey" "passphrase"
    "keypair" "x25519-priv" "x25519-seed-hex" "mlkem768-dk" "mlkem768-seed-hex"
    "mldsa-privkey" "mldsa65-privkey" "mldsa65-signer" "signer-sk" "mldsa65-sk" "mldsa65-priv" "mldsa65-privkey-bytes" "mldsa65-seed-hex"
    "kem-member-keys" "keybox-keyring" "epoch-master-key"
    "session-keys" "tx-key" "rx-key" "shared-secret" "ephemeral-priv"
    "ephemeral-kem-dk" "pq-secret-key" "ratchet" "handshake-state" "bridge-preimages"})

(def forbidden-secret-key-names
  "BIP-081 W3 (CC-7.1): Single-source closed set of keyword/string secret key names
   forbidden anywhere inside `kernel/step-one` events and scrubbed by `hub.common/strip-secret-keys`."
  #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
    :mldsa65-privkey-bytes :mldsa65_privkey_bytes "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
    :mldsa-privkey :mldsa_privkey "mldsa-privkey" "mldsa_privkey"
    :mldsa65-privkey :mldsa65_privkey "mldsa65-privkey" "mldsa65_privkey"
    :private-key :private_key "private-key" "private_key"
    :privkey "privkey"
    :ephemeral-priv :ephemeral_priv "ephemeral-priv" "ephemeral_priv"
    :seed-bytes :seed_bytes "seed-bytes" "seed_bytes"
    :mldsa65-signer :mldsa65_signer "mldsa65-signer" "mldsa65_signer"
    :signer-sk :signer_sk "signer-sk" "signer_sk"
    :mldsa65-sk :mldsa65_sk "mldsa65-sk" "mldsa65_sk"
    :cold-privkey :cold_privkey "cold-privkey" "cold_privkey"})

(defn- canonical-key-str
  [k]
  (when (or (keyword? k) (string? k) (symbol? k))
    (-> (name k)
        (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
        (str/replace #"[_./\s]+" "-")
        str/lower-case)))

(defn find-forbidden-persist-keys
  "Recursively scans `x` for any key matching `forbidden-persist-secret-keys`.
   Returns a vector of offending canonical key strings (empty when clean)."
  [x]
  (letfn [(walk [v acc]
            (cond
              (map? v)
              (reduce-kv
               (fn [a k val]
                 (let [ck (canonical-key-str k)
                       a' (if (and ck (contains? forbidden-persist-secret-keys ck))
                            (conj a ck)
                            a)]
                   (walk val a')))
               acc
               v)

              (or (vector? v) (set? v) (seq? v))
              (reduce (fn [a item] (walk item a)) acc v)

              :else acc))]
    (vec (distinct (walk x [])))))

(def verb-registry
  "Single-source declarative verb schema registry deriving CLI, Browser, MCP, and test.check contracts."
  {:storage/put
   {:doc "Write <=192 KiB CAS chunk(s) and optionally advance a signed Pointer."
    :strict-cli? true
    :req {:op [:= :storage/put]
          :genesis-cid :genesis-cid}
    :opt {:cid :cid64
          :bytes :bytes
          :subnet-uri :subnet-uri
          :path :string
          :media-type :string
          :mode :keyword
          :leader-term :nat-int
          :seq :nat-int
          :prev-cid :cid64
          :retention-policy :keyword
          :manifest :map
          :pointer :map
          :voucher :map}
    :cli {:verb "put"
          :flags {"--subnet" :subnet-uri
                  "--path" :path
                  "--cid" :cid
                  "--file" :string}}}

   :storage/get
   {:doc "Fetch a verified CAS Blob or Pointer by CID or subnet/path."
    :strict-cli? true
    :req {:op [:= :storage/get]
          :genesis-cid :genesis-cid}
    :opt {:cid :cid64
          :subnet-uri :subnet-uri
          :path :string
          :voucher :map}
    :cli {:verb "get"
          :flags {"--subnet" :subnet-uri
                  "--path" :path
                  "--cid" :cid
                  "--out" :string
                  "--out-file" :string}}}

   :storage/list
   {:doc "List verified Pointers and archival chains in a subnet."
    :strict-cli? true
    :req {:op [:= :storage/list]
          :genesis-cid :genesis-cid}
    :opt {:subnet-uri :subnet-uri
          :prefix :string
          :voucher :map}
    :cli {:verb "list"
          :flags {"--subnet" :subnet-uri}}}

   :stream/open
   {:doc "Open or re-open a generation-fenced duplex stream (:wire or :relay)."
    :strict-cli? true
    :req {:op [:= :stream/open]
          :genesis-cid :genesis-cid
          :stream-id :string
          :transport :keyword}
    :opt {:subnet-uri :subnet-uri
          :voucher :map}
    :cli {:verb "connect"
          :flags {"--session" :stream-id
                  "--transport" :transport}}}

   :stream/send
   {:doc "Send framed bytes over an open 1:1 stream or subnet gossip channel."
    :strict-cli? true
    :req {:op [:= :stream/send]
          :genesis-cid :genesis-cid
          :payload :payload-data}
    :opt {:stream-id :string
          :topic :string
          :subnet-uri :subnet-uri
          :voucher :map}
    :cli {:verb "send"
          :flags {"--session" :stream-id
                  "--subnet" :subnet-uri}}}

   :stream/close
   {:doc "Close a generation-fenced duplex stream."
    :strict-cli? true
    :req {:op [:= :stream/close]
          :genesis-cid :genesis-cid
          :stream-id :string}
    :opt {:subnet-uri :subnet-uri}
    :cli {:verb "close"
          :flags {"--session" :stream-id}}}

   :cap/invoke
   {:doc "Invoke a local or remote capability service with optional voucher payment."
    :strict-cli? true
    :req {:op [:= :cap/invoke]
          :genesis-cid :genesis-cid
          :cap-id :keyword
          :args :map}
    :opt {:target :principal
          :stream-id :string
          :voucher :map}
    :cli {:verb "query"
          :flags {"--cap-id" :cap-id
                  "--target" :target}}}

   :node/status
   {:doc "Read-only diagnostic and liveness snapshot."
    :strict-cli? true
    :req {:op [:= :node/status]
          :genesis-cid :genesis-cid}
    :opt {:verbose :boolean}
    :cli {:verb "status"
          :flags {"--verbose" :verbose}}}

   :persist/save
   {:doc "Persist closed-schema `:durable` state root (rejects any secret/ephemeral keys fail-closed)."
    :strict-cli? true
    :req {:op [:= :persist/save]
          :genesis-cid :genesis-cid
          :payload :map}
    :opt {:seq :nat-int}}

   :crypto/sign
   {:doc "Submit a pure data signing intent into `[:ephemeral :crypto-pending]` and emit `:fx/crypto` for shell `IKeyProvider`."
    :strict-cli? true
    :req {:op [:= :crypto/sign]
          :genesis-cid :genesis-cid
          :req-id :string
          :crypto-op :keyword}
    :opt {:envelope :map
          :event :map
          :payload :payload-data
          :alg :keyword
          :on-done :map
          :opts :map}}

   :crypto/done
   {:doc "Typed async completion event from `IKeyProvider` / PQC shell boundary."
    :strict-cli? true
    :req {:op [:= :crypto/done]
          :genesis-cid :genesis-cid
          :req-id :string}
    :opt {:result :map
          :signed-envelope :map
          :signature :payload-data}}

   :crypto/failed
   {:doc "Typed async failure event from `IKeyProvider` / PQC shell boundary."
    :strict-cli? true
    :req {:op [:= :crypto/failed]
          :genesis-cid :genesis-cid
          :req-id :string}
    :opt {:error :keyword
          :reason :keyword
          :detail :detail-data}}

   :bridge/escrow-lock
   {:doc "Lock maker bridge escrow backing permissionless `:bridge/quote` offers (BIP-051 Wave 2)."
    :strict-cli? true
    :req {:op [:= :bridge/escrow-lock]
          :genesis-cid :genesis-cid
          :maker :principal
          :asset-id :asset-id
          :amount :pos-int}
    :opt {:authenticated-principal :principal}}

   :bridge/escrow-unlock
   {:doc "Unlock unused maker bridge escrow back to maker balance (BIP-051 Wave 2)."
    :strict-cli? true
    :req {:op [:= :bridge/escrow-unlock]
          :genesis-cid :genesis-cid
          :maker :principal
          :asset-id :asset-id
          :amount :pos-int}
    :opt {:authenticated-principal :principal}}

   :bridge/swap
   {:doc "Execute atomic same-ledger cross-asset swap consuming a signed `:bridge/quote` (BIP-051 Wave 2)."
    :strict-cli? true
    :req {:op [:= :bridge/swap]
          :genesis-cid :genesis-cid
          :quote :map
          :taker :principal
          :in-amt :pos-int
          :network-uri :subnet-uri
          :subnet-id :subnet-uri
          :current-epoch :nat-int}
    :opt {:min-out-amt :pos-int
          :operator :principal
          :subnet-treasury :principal
          :split-policy :map
          :max-quote-ttl-epochs :pos-int
          :authenticated-principal :principal}}

   :bridge/htlc-lock
   {:doc "Lock an epoch-timelocked cross-domain HTLC leg (BIP-051 Wave 2, gated on S-BIP051-R2x)."
    :strict-cli? true
    :req {:op [:= :bridge/htlc-lock]
          :genesis-cid :genesis-cid
          :htlc-id :string
          :sender :principal
          :receiver :principal
          :asset-id :asset-id
          :amount :pos-int
          :hashlock :cid64
          :timelock-epoch :pos-int
          :current-epoch :nat-int}
    :opt {:pair-role :keyword
          :max-active-per-principal :pos-int
          :authenticated-principal :principal}}

   :bridge/htlc-claim
   {:doc "Claim a locked cross-domain HTLC strictly before `:timelock-epoch` with 32-byte preimage."
    :strict-cli? true
    :req {:op [:= :bridge/htlc-claim]
          :genesis-cid :genesis-cid
          :htlc-id :string
          :caller :principal
          :preimage :bytes
          :current-epoch :nat-int}
    :opt {:authenticated-principal :principal}}

   :bridge/htlc-refund
   {:doc "Refund a locked cross-domain HTLC strictly at/after `:timelock-epoch`."
    :strict-cli? true
    :req {:op [:= :bridge/htlc-refund]
          :genesis-cid :genesis-cid
          :htlc-id :string
          :current-epoch :nat-int}
    :opt {:authenticated-principal :principal}}

   :hub.storage/exec
   {:doc "BIP-059-S6-1 mounted pure Storage/Artifact/Capability/Readthrough Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.storage/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :prep :map
          :outcome :map
          :fetched :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.storage/seed-policies
   {:doc "BIP-059-S6-1 / Axiom 2885 L2: seed verified durable subnet policies into `[:durable :subnet-policies]`."
    :strict-cli? true
    :req {:op [:= :hub.storage/seed-policies]
          :genesis-cid :genesis-cid}
    :opt {:policies :map
          :source-state :map}}

   :hub.economy/exec
   {:doc "BIP-059-S6-5b mounted pure Economy, Transfer, Escrow, Vault, Spend-DAC, DAC & Voucher Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.economy/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :msg :map
          :opts :map
          :privkey-bytes :bytes}}

   :hub.msg/exec
   {:doc "BIP-059-S6-2 mounted pure Messaging, E2EE Broadcast & P2P Signaling Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.msg/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :msg :map
          :opts :map
          :effect :map
          :outcome :map
          :privkey-bytes :bytes
          :session-id :string
          :subnet-id :subnet-uri
          :relay-info :map
          :error :string}}

   :hub.sync/exec
   {:doc "BIP-059-S6-3 mounted pure Sync/Chain-State/Faucet/Governance/Bounty Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.sync/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :prep :map
          :outcome :map
          :snapshot :map
          :opts :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.identity/exec
   {:doc "BIP-059-S6-5c mounted pure Identity/Petnames/Directory/Rolodex/Backup/Export/Import Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.identity/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :res :map
          :outcome :map
          :opts :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.ops/exec
   {:doc "BIP-059-S6-5d mounted pure Ops/Status/Wait/Protocols/Puzzle/Datalog/Telemetry/VCS/Peer-RPC Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.ops/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :opts :map
          :frame :map
          :outcome :map
          :write-intent :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.airgap/exec
   {:doc "BIP-059-S6-5f mounted pure Air-Gap Transport & Subnet-Anchor Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.airgap/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :opts :map
          :privkey-bytes :bytes
          :subnet-uri :subnet-uri
          :subnet-id :subnet-uri
          :now-ms :nat-int}}

   :hub.session/exec
   {:doc "BIP-059-S6-5e mounted pure Sealed Sessions, Rendezvous, P2P Offer/Answer, Outbox & Wire Session Hub transition."
    :strict-cli? true
    :req {:op [:= :hub.session/exec]
          :genesis-cid :genesis-cid
          :action :keyword}
    :opt {:cmd :map
          :msg :map
          :intent :map
          :outcome :map
          :opts :map
          :privkey-bytes :bytes
          :session-id :string
          :now-ms :nat-int
          :rto-ms :nat-int}}

   :chain/event
   {:doc "Slice P1-A: Dispatch a chain state-machine event into `[:durable :chain]` via `sm/handle-event` (rejects untrusted `:cli`/`:mcp` ingress fail-closed)."
    :strict-cli? true
    :req {:op [:= :chain/event]
          :genesis-cid :genesis-cid
          :event :map}
    :opt {}}

   :chain/tick
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching `:tick` into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/tick]
          :genesis-cid :genesis-cid}
    :opt {:event :map
          :rng :seed}}

   :chain/propose
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching `:receive-propose` into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/propose]
          :genesis-cid :genesis-cid}
    :opt {:event :map
          :block :map
          :sender :string}}

   :chain/vote
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching `:receive-vote` into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/vote]
          :genesis-cid :genesis-cid}
    :opt {:event :map
          :vote :map
          :sender :string}}

   :chain/tx
   {:doc "Slice P1-A: Typed alias for `:chain/event` dispatching a chain transaction/receipt event into `sm/handle-event`."
    :strict-cli? true
    :req {:op [:= :chain/tx]
          :genesis-cid :genesis-cid
          :event :map}
    :opt {}}

   :light/command
   {:doc "BIP-059-S6-5a unified light-node command dispatch through kernel/step (strictly acyclic; rejects untrusted :wire/:rpc/:mcp ingress)."
    :strict-cli? true
    :req {:op [:= :light/command]
          :genesis-cid :genesis-cid
          :cmd-map :map}
    :opt {:light-state :map
          :privkey-bytes :bytes
          :subnet-id :subnet-uri
          :opts :map
          :now-ms :nat-int}}

   :conn/dial
   {:doc "BIP-061 W1: Initiate a generation-fenced connection dial for `:peer-id`."
    :strict-cli? true
    :req {:op [:= :conn/dial]
          :genesis-cid :genesis-cid
          :peer-id :string}
    :opt {:transport :keyword
          :target :string
          :reason :keyword}}

   :conn/reconnect
   {:doc "BIP-061 W1: Bump generation and reconnect `:peer-id`, closing any prior active generation."
    :strict-cli? true
    :req {:op [:= :conn/reconnect]
          :genesis-cid :genesis-cid
          :peer-id :string}
    :opt {:transport :keyword
          :target :string
          :reason :keyword}}

   :conn/open
   {:doc "BIP-061 W1: Mark generation-fenced connection `:peer-id` as `:open`."
    :strict-cli? true
    :req {:op [:= :conn/open]
          :genesis-cid :genesis-cid
          :peer-id :string}
    :opt {:transport :keyword
          :target :string
          :meta :map}}

   :conn/fail
   {:doc "BIP-061 W1: Record generation-fenced connection dial/transport failure for `:peer-id`."
    :strict-cli? true
    :req {:op [:= :conn/fail]
          :genesis-cid :genesis-cid
          :peer-id :string}
    :opt {:error :string
          :code :keyword}}

   :conn/close
   {:doc "BIP-061 W1: Close generation-fenced connection `:peer-id`."
    :strict-cli? true
    :req {:op [:= :conn/close]
          :genesis-cid :genesis-cid
          :peer-id :string}
    :opt {:reason :keyword}}

   :conn/shutdown
   {:doc "BIP-061 W1: Shut down one or all kernel-managed connections, bumping generations to fence late callbacks."
    :strict-cli? true
    :req {:op [:= :conn/shutdown]
          :genesis-cid :genesis-cid}
    :opt {:peer-id :string
          :reason :keyword}}

   :relay/tick
   {:doc "BIP-081 W6 (CC-3a): Pure kernel relay-client poll tick; gates HTTP via WebRTC-first and signs PoP via deferred :fx/crypto."
    :strict-cli? true
    :req {:op [:= :relay/tick]
          :genesis-cid :genesis-cid}
    :opt {:relay-urls :vector
          :pubkey :string
          :now-ms :nat-int
          :nonce :string
          :poll-epoch :nat-int
          :subnets :vector
          :conn-phase :keyword
          :open-mesh-peers :nat-int
          :instance-role :keyword
          :force-boot-catchup? :boolean}}

   :relay/poll-ok
   {:doc "BIP-081 W6 (CC-3a): Ingest verified relay poll batch via admit :wire profile, advance durable cursors monotonically, and emit deferred :fx/crypto ack."
    :strict-cli? true
    :req {:op [:= :relay/poll-ok]
          :genesis-cid :genesis-cid}
    :opt {:relay-url :string
          :pubkey :string
          :messages :vector
          :broadcasts :vector
          :last-broadcast-seq :nat-int
          :now-ms :nat-int
          :poll-epoch :nat-int
          :nonce :string
          :peek? :boolean}}

   :relay/ack-ok
   {:doc "BIP-081 W6 (CC-3a): Record completed relay ack cursor monotonically and clear in-flight ack state."
    :strict-cli? true
    :req {:op [:= :relay/ack-ok]
          :genesis-cid :genesis-cid}
    :opt {:ack-seq :nat-int
          :ack-broadcast-seq :nat-int
          :now-ms :nat-int}}

   :relay/failed
   {:doc "BIP-081 W6 (CC-3a): Handle relay poll/ack failure/timeout, rotate active relay index, and emit counted :fx/diagnose."
    :strict-cli? true
    :req {:op [:= :relay/failed]
          :genesis-cid :genesis-cid}
    :opt {:relay-url :string
          :error :string
          :phase :keyword
          :status-code :nat-int
          :retry-after-ms :nat-int
          :now-ms :nat-int}}

   :sync/tick
   {:doc "BIP-081 W6 (CC-3a): WebRTC-first quorum chain-state query tick with counted HTTP relay fallback."
    :strict-cli? true
    :req {:op [:= :sync/tick]
          :genesis-cid :genesis-cid}
    :opt {:open-peers :vector
          :relay-url :string
          :relay-only? :boolean
          :pubkey :string
          :nonce :string
          :now-ms :nat-int
          :timeout-ms :nat-int}}

   :sync/quorum-ok
   {:doc "BIP-081 W6 (CC-3a): Verify quorum chain-state snapshots via principal/verify-threshold and emit :finalized-epoch-stalled on stall."
    :strict-cli? true
    :req {:op [:= :sync/quorum-ok]
          :genesis-cid :genesis-cid}
    :opt {:snapshots :vector
          :validators :vector
          :threshold :nat-int
          :expected-nonce :string
          :expected-pubkey :string
          :now-ms :nat-int
          :stall-threshold-ms :nat-int
          :transport :keyword}}

   :sync/failed
   {:doc "BIP-081 W6 (CC-3a): Handle quorum sync failure, falling back from WebRTC wire to HTTP relay or emitting :finalized-epoch-stalled."
    :strict-cli? true
    :req {:op [:= :sync/failed]
          :genesis-cid :genesis-cid}
    :opt {:transport :keyword
          :error :string
          :relay-url :string
          :pubkey :string
          :nonce :string
          :now-ms :nat-int
          :stall-threshold-ms :nat-int}}

   :hydration/start
   {:doc "BIP-081 W7 (CC-3b): Start bounded (depth <= 16) read-through hydration with tree-v1 manifest validation, emitting :fx/cas and :fx/send or :fx/http."
    :strict-cli? true
    :req {:op [:= :hydration/start]
          :genesis-cid :genesis-cid
          :req-id :string}
    :opt {:tree :map
          :cid :string
          :depth :nat-int
          :relay-url :string
          :peer :string
          :now-ms :nat-int}}

   :hydration/chunk-ok
   {:doc "BIP-081 W7 (CC-3b): Ingest verified hydration chunk/delta hop (depth <= 16), persist via :fx/cas :put, and walk next delta CID or emit completion."
    :strict-cli? true
    :req {:op [:= :hydration/chunk-ok]
          :genesis-cid :genesis-cid
          :req-id :string}
    :opt {:cid :string
          :chunk-index :nat-int
          :bytes :bytes
          :next-delta-cid :string
          :depth :nat-int
          :relay-url :string
          :peer :string
          :now-ms :nat-int}}

   :hydration/failed
   {:doc "BIP-081 W7 (CC-3b): Fail active hydration request loudly, clearing ephemeral state and emitting counted :fx/diagnose."
    :strict-cli? true
    :req {:op [:= :hydration/failed]
          :genesis-cid :genesis-cid
          :req-id :string}
    :opt {:error :string
          :cid :string
          :now-ms :nat-int}}

   :conn/redial-tick
   {:doc "BIP-081 W7 (CC-3b): Unified single-authority connection redial tick advancing generation and emitting :fx/stream :open."
    :strict-cli? true
    :req {:op [:= :conn/redial-tick]
          :genesis-cid :genesis-cid}
    :opt {:peer :string
          :validators :vector
          :base-backoff-ms :nat-int
          :max-backoff-ms :nat-int
          :now-ms :nat-int}}

   :conn/redial-ok
   {:doc "BIP-081 W7 (CC-3b): Unified generation-fenced connection redial success resetting backoff and cancelling redial timer."
    :strict-cli? true
    :req {:op [:= :conn/redial-ok]
          :genesis-cid :genesis-cid}
    :opt {:peer :string
          :channel-id :nat-int
          :transport :keyword
          :now-ms :nat-int}}

   :conn/redial-failed
   {:doc "BIP-081 W7 (CC-3b): Unified generation-fenced connection redial failure computing bounded exponential backoff and scheduling :fx/timer :set."
    :strict-cli? true
    :req {:op [:= :conn/redial-failed]
          :genesis-cid :genesis-cid}
    :opt {:error :string
          :peer :string
          :base-backoff-ms :nat-int
          :max-backoff-ms :nat-int
          :now-ms :nat-int}}})

(def ^:private cli-verb-schema-ops
  {"get" :storage/get "storage-get" :storage/get "artifact-get" :storage/get
   "put" :storage/put "storage-put" :storage/put "artifact-put" :storage/put
   "send" :stream/send "broadcast" :stream/send "send-message" :stream/send
   "query" :cap/invoke "status" :node/status})

(def ^:private cli-verb-legacy-alias-set
  #{"artifact-put" "artifact-get" "broadcast" "send-message" "status" "put" "get" "send" "query"})

(def ^:private cli-verb-unsupported-legacy-set
  #{"datalog-query" "repl" "rpc" "rpc-policy" "rpc-respond" "unsubscribe-subnets"})

(def ^:private cli-verb-signing-set
  #{"register-home-set" "offer" "accept" "p2p-offer" "p2p-answer"
    "broadcast" "rendezvous-offer" "rendezvous-accept" "send" "close"
    "rpc" "repl" "rpc-respond"
    "transfer" "settle-intent" "lock-intent" "release-intent" "refund-intent"
    "htlc-lock" "htlc-claim" "htlc-refund"
    "query-chain-state" "submit-vouchers" "dac-attach" "dac-revoke"
    "vault-create" "spend-dac-issue" "spend-dac-spend" "spend-dac-revoke"
    "directory-register" "anchor-subnet" "epoch-tick"
    "export-poll" "export-offer" "export-reveal" "export-p2p-offer"
    "export-p2p-answer" "export-send" "ack" "export-ack" "faucet-claim"
    "storage-put" "artifact-put" "artifact-revoke" "capability-publish"
    "bip-submit" "bip-consent" "bip-object" "bounty-create" "bounty-settle"})

(def ^:private cli-verb-hub-routes
  (merge
   (into {}
         (for [[hub-ns vs]
               {"hub.storage" ["storage-put" "storage-get" "storage-list" "artifact-put" "artifact-get"
                               "artifact-list" "artifact-revoke" "capability-publish" "capability-resolve"
                               "capability-list"]
                "hub.msg" ["broadcast" "p2p-channel-state"]
                "hub.sync" ["bip-submit" "bip-consent" "bip-object" "bip-status" "bounties"
                            "bounty-create" "bounty-settle" "sync-account" "query-chain-state" "faucet-claim"]
                "hub.economy" ["transfer" "settle-intent" "lock-intent" "release-intent" "refund-intent"
                               "escrows" "submit-vouchers" "vault-status" "vault-create"
                               "htlc-lock" "htlc-claim" "htlc-refund"
                               "spend-dac-issue" "spend-dac-list" "spend-dac-spend" "spend-dac-revoke"
                               "dac-attach" "dac-revoke"]
                "hub.identity" ["identity" "petname-set" "petname-list" "petname-remove" "petname-resolve"
                                "directory-verify" "directory-register" "directory-lookup"
                                "subscribe-subnets" "unsubscribe-subnets"
                                "rolodex-put" "rolodex-status" "rolodex-restore"
                                "backup-status" "export-state" "import-state"]
                "hub.ops" ["status" "wait" "protocols" "puzzle-hash" "puzzle-eval" "datalog-query"
                           "telemetry-reconstruct" "vcs" "statusz" "discover" "service"
                           "unsupported-cli-flag" "help"]
                "hub.session" ["register-home-set" "offer" "accept" "p2p-offer" "p2p-answer"
                               "rendezvous-policy" "rendezvous-offer" "rendezvous-accept"
                               "send" "inbox" "close" "retransmit-outbox"]
                "hub.airgap" ["export-poll" "import-poll" "import" "export-offer" "export-reveal"
                              "export-p2p-offer" "export-p2p-answer" "export-send" "ack" "export-ack"
                              "anchor-subnet" "epoch-tick" "verify-subnet-anchor"]}
               v vs]
           [v (keyword hub-ns (str "exec-" v))]))
   {"p2p_channel_state" :hub.msg/exec-p2p-channel-state
    "bounty-list" :hub.sync/exec-bounties
    "bounty-publish" :hub.sync/exec-bounty-create
    "account" :hub.sync/exec-sync-account
    "rpc" :hub.ops/exec-peer-rpc-send
    "repl" :hub.ops/exec-peer-rpc-send
    "rpc-responses" :hub.ops/exec-peer-rpc-responses
    "rpc-policy" :hub.ops/exec-peer-rpc-policy
    "rpc-respond" :hub.ops/exec-peer-rpc-respond
    "import-envelope" :hub.airgap/exec-import}))

(def cli-verb-catalog
  "BIP-060 Wave 4A single-source declarative catalog of all Bitecho CLI verbs across
   all 12 desugar groups, canonical verbs, and schema aliases.
   Derives `legacy-cli-aliases`, `cli-verb->schema-op`, `supported-cli-verbs`,
   `command-specs`, all 12 `cli/*-desugar-table` projections, and `browser-cli-verb-inventory`."
  (into {}
        (for [[grp pairs]
              {:canonical ["connect" "connect" "get" "get" "list" "list" "lock" "lock"
                           "put" "put" "query" "query" "spend" "spend"]
               :legacy ["accept" "connect" "account" "get" "ack" "inbox" "anchor-subnet" "put"
                        "artifact-get" "get" "artifact-list" "list" "artifact-put" "put" "artifact-revoke" "put"
                        "bip-consent" "put" "bip-object" "put" "bip-status" "get" "bip-submit" "put"
                        "bounties" "list" "bounty-create" "lock" "bounty-list" "list" "bounty-publish" "lock"
                        "bounty-settle" "spend" "broadcast" "send" "capability-list" "list" "capability-publish" "put"
                        "capability-resolve" "get" "close" "connect" "dac-attach" "ctl" "dac-revoke" "ctl"
                        "datalog-query" "query" "directory-lookup" "get" "directory-register" "put" "directory-verify" "query"
                        "discover" "query" "epoch-tick" "ctl" "escrows" "list" "export-ack" "inbox"
                        "export-offer" "connect" "export-poll" "inbox" "export-send" "send" "help" "ctl"
                        "identity" "get" "import" "inbox" "import-poll" "inbox" "inbox" "inbox"
                        "lock-intent" "lock" "offer" "connect" "p2p-answer" "connect" "p2p-channel-state" "connect"
                        "p2p-offer" "connect" "petname-list" "list" "petname-remove" "put" "petname-resolve" "get"
                        "petname-set" "put" "protocols" "query" "puzzle-eval" "query" "puzzle-hash" "query"
                        "query-chain-state" "query" "refund-intent" "spend" "register-home-set" "connect" "release-intent" "spend"
                        "rendezvous-accept" "connect" "rendezvous-offer" "connect" "rendezvous-policy" "connect" "repl" "send"
                        "retransmit-outbox" "send" "rpc" "send" "rpc-policy" "ctl" "rpc-respond" "send"
                        "send" "send" "settle-intent" "spend" "spend-dac-issue" "put" "spend-dac-list" "list"
                        "spend-dac-revoke" "ctl" "spend-dac-spend" "spend" "status" "get" "storage-get" "get"
                        "storage-list" "list" "storage-put" "put" "submit-vouchers" "spend" "subscribe-subnets" "connect"
                        "sync-account" "get" "transfer" "transfer" "unsubscribe-subnets" "connect"
                        "vault-create" "lock" "vault-status" "get" "verify-subnet-anchor" "query" "wait" "wait"]
               :runner ["serve" "serve" "mcp" "serve" "ctl" "ctl" "wait-event" "wait"
                        "export-p2p-offer" "connect" "export-p2p-answer" "connect"
                        "export-reveal" "connect" "import-envelope" "inbox"]
               :memento ["rolodex-status" "get" "rolodex-put" "put" "rolodex-rotate" "ctl"
                         "rolodex-restore" "put" "memento-head" "get" "memento-put" "put" "memento-walk" "get"]
               :chunked ["artifact-put-chunked" "put" "artifact-get-chunked" "get" "artifact-manifest-verify" "get"]
               :web-release ["web-release-publish" "put" "web-release-rollback" "put" "web-release-verify" "get"]
               :backup ["backup-put" "put" "backup-restore" "get" "backup-status" "get"
                        "export-state" "get" "import-state" "put" "identity-migrate" "ctl"
                        "rotate-principal" "ctl" "provision-kem-keys" "ctl" "rotate-kem-keys" "ctl"]
               :faucet ["faucet-claim" "ctl"]
               :statusz ["statusz" "get"]
               :telemetry ["telemetry-reconstruct" "get"]
               :vcs ["vcs" "get"]
               :peer-rpc ["rpc-responses" "get" "plugin" "ctl"]
               :htlc ["htlc-lock" "lock" "htlc-claim" "spend" "htlc-refund" "spend"]
               :schema-alias ["send-message" "send"
                              "p2p_channel_state" "connect"
                              "service" "query"
                              "unsupported-cli-flag" "ctl"]}
              [v canon] (partition 2 pairs)
              :let [dom-cmd (if (= v "wait-event") "wait" v)
                    op (get cli-verb-schema-ops v)]]
          [v (cond-> {:canonical canon
                      :domain-cmd dom-cmd
                      :group grp
                      :supported? (and (= grp :legacy) (not (contains? cli-verb-unsupported-legacy-set v)))
                      :signing? (contains? cli-verb-signing-set v)
                      :hub-route (get cli-verb-hub-routes v)}
               op (assoc :schema-op op)
               (contains? cli-verb-legacy-alias-set v) (assoc :legacy-alias? true))])))

(defn resolve-cli-verb
  "Resolves a CLI verb string via `verb-registry` or `cli-verb-catalog` aliases.
   Returns `{:op <kw> :legacy-alias? <bool>}` or `nil` if unknown."
  [verb-str]
  (when (non-blank-string? verb-str)
    (let [norm (str/lower-case (str/trim verb-str))
          canonical-by-cli (into {}
                                 (keep (fn [[op spec]]
                                         (when-let [cv (get-in spec [:cli :verb])]
                                           [cv op]))
                                       verb-registry))]
      (if-let [op (get canonical-by-cli norm)]
        {:op op :legacy-alias? false}
        (when-let [e (get cli-verb-catalog norm)]
          (when (and (:legacy-alias? e) (:schema-op e))
            {:op (:schema-op e) :legacy-alias? true}))))))

(defn derive-cli-flag-inventory
  "Derives `{cli-verb-str -> #{flag-str ...}}` mechanically from `verb-registry`."
  []
  (into {}
        (keep (fn [[_op spec]]
                (when-let [cli (:cli spec)]
                  [(:verb cli) (set (keys (:flags cli)))]))
              verb-registry)))

(defn- matches-spec?
  [spec-def val]
  (cond
    (and (vector? spec-def) (= := (first spec-def)))
    (= (second spec-def) val)

    (keyword? spec-def)
    (if-let [pred (get-in scalar-types [spec-def :pred])]
      (boolean (pred val))
      false)

    :else false))

(defn- check-spec-fields
  [m req opt]
  [(vec (sort (remove #(contains? m %) (keys req))))
   (vec (for [[k sdef] (merge opt req)
              :when (contains? m k)
              :when (not (matches-spec? sdef (get m k)))]
          {:key k :expected sdef}))])

(defn conform
  "Validates `raw-event` against `verb-registry`.
   Returns `{:ok? bool :value map :missing [...] :invalid [...] :excess {...} :valid-flags [...]}`."
  [raw-event]
  (if-not (map? raw-event)
    {:ok? false :value nil :missing [:op] :invalid [] :excess {} :valid-flags []}
    (if-let [spec (get verb-registry (:op raw-event))]
      (let [req (:req spec)
            opt (or (:opt spec) {})
            allowed-keys (into (set (concat (keys req) (keys opt))) envelope-meta-keys)
            [missing invalid] (check-spec-fields raw-event req opt)
            ok? (and (empty? missing) (empty? invalid))]
        {:ok? ok?
         :value (if ok? (select-keys raw-event allowed-keys) raw-event)
         :missing missing
         :invalid invalid
         :excess (into {} (remove #(contains? allowed-keys (key %)) raw-event))
         :valid-flags (vec (sort (keys (get-in spec [:cli :flags]))))})
      {:ok? false :value raw-event :unknown-op? true :missing [] :invalid [] :excess {} :valid-flags []})))

;; =============================================================================
;; Canonical Orthogonal `:fx/*` Algebra & Typed Topic Registry (BIP-081 W4 / CC-2)
;; =============================================================================

(def topic-registry
  "BIP-081 W4 (CC-2 / §4.6): Typed topic & channel registry for `:fx/emit` (`:event`, `:reply`, `:sink`)."
  (into {}
        (map (fn [[k doc]] [k {:doc doc}]))
        [[:stdout "CLI/daemon stdout, app, and lifecycle events."]
         [:reply "Synchronous or correlated command/RPC replies."]
         [:defense "Observability, audit, and defense telemetry sink."]
         [:http "HTTP transport/response egress channel."]
         [:publish-intent "Intent publication & broadcast fanout topic."]
         [:rpc/reply "Correlated P7 RPC reply topic."]
         [:rpc/error "Correlated P7 RPC error topic."]
         [:rpc/timeout "Correlated P7 RPC timeout topic."]
         [:streamlet/vote "Streamlet consensus vote & finality topic."]]))

(def effect-registry
  "Single-source canonical orthogonal `:fx/*` algebra (`BIP-081` W4 CC-2):
   9 host-mechanic families + `:fx/diagnose` (`<= 5` ops/family, `<= 30` ops total; `:fx/exec` deleted)."
  (into {}
        (map (fn [[k doc & kvs]]
               [k {:doc doc :req {:fx/type [:= k]} :opt (apply hash-map :op :keyword kvs)}]))
        [[:fx/send "Send P6 Envelope or P7 Call over shell-selected transport (`:envelope`)."
          :to :any :peer :any :envelope :any :envelopes :any :payload :any]
         [:fx/stream "Session lifecycle only (`:listen`, `:open`, `:close`); sends use `:fx/send`."
          :stream-id :any :peer :any :node :any :mode :keyword]
         [:fx/http "Non-protocol HTTP only (`:request`, `:respond`); `:pool #{:control :bulk}`."
          :url :any :method :keyword :pool :keyword :status :nat-int :body :any]
         [:fx/cas "Content-addressed storage (`:get`, `:put`, `:delete`, `:stat`); `:tier #{:hot :cold :pinned}`."
          :cid :string :bytes :any :tier :keyword]
         [:fx/persist "Persist closed-schema durable state/WAL/snapshot/lock (`:barrier`, `:async`, `:prune`, `:lock`, `:unlock`)."
          :payload :any :record :any :state :any :seq :nat-int]
         [:fx/crypto "Delegated cryptographic operations (`:sign`, `:agree`, `:prf`) via `IKeyProvider`."
          :req-id :any :payload :any :alg :keyword]
         [:fx/timer "Schedule or cancel a deterministic shell timer (`:set`, `:cancel`)."
          :id :any :timer-id :any :delay-ms :nat-int :deadline-ms :nat-int]
         [:fx/host "OS and process lifecycle only (`:spawn`, `:kill`, `:stage-bundle`, `:activate-bundle`, `:snapshot-fs`)."
          :cid :string :version :any :reason :keyword :action :keyword]
         [:fx/emit "Egress only (`:event`, `:reply`, `:sink`); `:topic` and `:channel` must be registered."
          :topic :keyword :channel :keyword :event :any :payload :any]
         [:fx/diagnose "Counted Rule-5 diagnostic effect (never silently dropped)."
          :code :any :reason :any :severity :keyword :detail :any :scope :vector :raw :any]]))

;; =============================================================================
;; BIP-082 End-Architecture Declarative Catalogs & Folded `:fx/*` Helpers
;; =============================================================================

(def entity-catalog
  "Self-describing on-network EDN Entity schemas (`Pointer -> Fressian EDN Blob`,
   automatically projected into `clj-datalog` whenever a Pointer hydrates)."
  {:circle/v1    {:id :entity/id :attrs {:circle/quorum :pos-int, :circle/members [:set :principal]} :refs #{:circle/parent}}
   :bounty/v1    {:id :entity/id :attrs {:bounty/amount :pos-int, :bounty/status :keyword, :bounty/bip :string}}
   :release/v1   {:id :version   :attrs {:source-tree-cid :cid64, :bundle-cid :cid64, :target :keyword}}
   :service/v1   {:id :service/id :attrs {:service/price-ech :nat-int, :service/source-cid :cid64}}
   :petname/v1   {:id :petname/alias :attrs {:petname/principal :principal, :petname/notes :string}}
   :telemetry/v1 {:id :entity/id :attrs {:telemetry/node :principal, :telemetry/epoch :nat-int, :telemetry/rss-mb :nat-int}}})

(def event-catalog
  "Declarative inbound event catalog driving kernel event validation, CLI argv/`--help`,
   MCP JSON-Schema tools & safety gate, RPC validation, and `test.check` generators."
  {:pointer/put
   {:doc     "Publish a signed Pointer (subnet, path, seq) -> target Blob CID (or nil tombstone)."
    :ingress #{:cli :mcp :rpc :wire :internal}
    :safety  :mutating
    :req     {:subnet :string, :path :path, :seq :pos-int}
    :opt     {:target-cid :cid64, :term :nat-int, :retention :keyword, :proof :map}
    :cli     {:verb "put" :flags {"--subnet" :subnet "--path" :path "--cid" :target-cid "--seq" :seq}}}

   :pointer/resolved
   {:doc     "Notification that a watched Pointer advanced to a new target CID."
    :ingress #{:wire :internal}
    :safety  :internal
    :req     {:subnet :string, :path :path, :seq :pos-int, :pointer :map}
    :opt     {:target-cid :cid64}}

   :epoch/advanced
   {:doc     "Notification that finalized consensus epoch advanced."
    :ingress #{:wire :internal}
    :safety  :internal
    :req     {:epoch :nat-int}
    :opt     {:subnet :string}}

   :query/datalog
   {:doc     "Run a bounded Datalog query against hydrated Pointer->Entity datoms (replaces bespoke *-list verbs)."
    :ingress #{:cli :mcp :rpc :internal}
    :safety  :read-only
    :req     {:query :query}
    :opt     {:subnet :string, :limit :pos-int}
    :cli     {:verb "query" :flags {"--where" :query "--subnet" :subnet "--limit" :limit}}}

   :devops/sci-eval
   {:doc     "Evaluate a read-only metered SCI diagnostic expression against node state."
    :ingress #{:cli :mcp :rpc}
    :safety  :privileged-devops
    :grant   {:grant/kind :devops :op :devops/sci-eval}
    :req     {:code :string}
    :opt     {:max-steps :pos-int}
    :cli     {:verb "repl" :flags {"--eval" :code "--max-steps" :max-steps}}}

   :vcs/apply-patch
   {:doc     "Apply a pure unified-diff or :edn-tree-v1 patch against a CAS-backed :vcs/tree."
    :ingress #{:cli :mcp :rpc :internal}
    :safety  :state-mutating
    :req     {:base-tree :map, :patch :map}}

   :cas/loaded
   {:doc     "Shell completion delivering verified Blob bytes from local CAS or peer fetch."
    :ingress #{:shell}
    :req     {:req-id :req-tag, :cid :cid64, :generation :nat-int}
    :opt     {:bytes :bytes, :error :keyword}}

   :crypto/signed
   {:doc     "Shell completion delivering a Principal proof from IKeyProvider."
    :ingress #{:shell}
    :req     {:req-id :req-tag, :generation :nat-int, :proof :map}}

   :timer/fired
   {:doc     "Shell completion delivering a fired deterministic timer notification."
    :ingress #{:shell}
    :req     {:timer-id :req-tag, :generation :nat-int}
    :opt     {:payload :map}}

   :http/done
   {:doc     "Shell completion delivering an HTTP pool response or transport failure."
    :ingress #{:shell}
    :req     {:req-id :req-tag, :generation :nat-int}
    :opt     {:status :nat-int, :body :bytes, :headers :map, :error :keyword}}

   :net/received
   {:doc     "Shell completion delivering inbound wire bytes or decoded Envelope."
    :ingress #{:shell :wire}
    :req     {:req-id :req-tag, :generation :nat-int}
    :opt     {:bytes :bytes, :envelope :map, :error :keyword}}})

(def effect-catalog
  "Exact 8-family `bitecho.shell/IShell` host effect catalog (`<= 5` ops per family; zero domain nouns).
   `:fx/diagnose` is kernel-internal (folded into `[:diagnostics]` by `kernel/step` and never sent to `IShell`)."
  (into {}
        (map (fn [[k ops & reqs]] [k {:ops ops :req (apply hash-map reqs)}]))
        [[:fx/net     #{:send :listen :open :close}]
         [:fx/http    #{:request :respond}             :pool :keyword]
         [:fx/cas     #{:get :put :delete :stat}       :cid :cid64]
         [:fx/persist #{:barrier :async :prune}        :key :keyword]
         [:fx/crypto  #{:sign :agree :prf}             :req-id :req-tag :domain :keyword]
         [:fx/timer   #{:set :cancel}                  :timer-id :req-tag]
         [:fx/emit    #{:event :reply :sink}           :topic :keyword]
         [:fx/host    #{:activate-bundle :spawn :kill}]]))

(defn- missing-keys [event req-spec]
  (vec (remove #(contains? event %) (keys req-spec))))

(defn- invalid-keys [event field-specs]
  (vec (for [[k t] field-specs
             :when (contains? event k)
             :let [pred (get scalar-preds t)]
             :when (and pred (not (pred (get event k))))]
         k)))

(defn- excess-keys [event field-specs]
  (let [allowed (into #{:op :ingress :scope :generation :now-ms :epoch :from :grant :req-id}
                      (keys field-specs))]
    (vec (remove allowed (keys event)))))

(defn conform-event
  "Pure boundary gate (`BIP-082` Blueprint §3 Example 1): validates required keys, types,
   ingress permission, and strict excess keys."
  [event]
  (if-not (map? event)
    {:ok? false :code :unknown-event-op :op nil}
    (let [op      (:op event)
          ingress (:ingress event)
          spec    (get event-catalog op)
          fields  (merge (:req spec) (:opt spec))
          missing (when spec (missing-keys event (:req spec)))
          invalid (when spec (invalid-keys event fields))
          excess  (when spec (excess-keys event fields))]
      (cond
        (nil? spec)
        {:ok? false :code :unknown-event-op :op op}

        (not (contains? (:ingress spec) ingress))
        {:ok? false :code :forbidden-event-ingress :op op :ingress ingress}

        (seq missing)
        {:ok? false :code :missing-required-keys :op op :keys missing}

        (seq invalid)
        {:ok? false :code :invalid-field-types :op op :keys invalid}

        (and (not= :wire ingress) (seq excess))
        {:ok? false :code :unknown-strict-fields :op op :keys excess}

        :else
        {:ok? true :event event :spec spec}))))

(defn- field-properties [field-specs]
  (into {} (map (fn [[k t]] [(name k) {:type (name t)}])) field-specs))

(defn derive-mcp-tools
  "Mechanically derives MCP tool schemas and read-only safety hints from `event-catalog`."
  []
  (vec (for [[_op {:keys [doc req opt safety cli]}] event-catalog
             :when cli]
         {:name         (:verb cli)
          :description  doc
          :readOnlyHint (= :read-only safety)
          :required     (mapv name (keys req))
          :properties   (field-properties (merge req opt))})))

(def effect-families
  "Union of `effect-registry` and `effect-catalog` `:fx/*` families."
  (into (set (keys effect-registry)) (keys effect-catalog)))

(def canonical-effect-families
  "The 7 legacy `IShell` `:fx/*` effect families bridged during Waves 1–5."
  #{:fx/stream
    :fx/cas
    :fx/persist
    :fx/crypto
    :fx/timer
    :fx/emit
    :fx/diagnose})

(defn ishell-effect?
  "Returns true iff `effect` is a map whose `:fx/type` belongs to `canonical-effect-families` or `effect-catalog`."
  [effect]
  (boolean (and (map? effect)
                (or (canonical-effect-families (:fx/type effect))
                    (contains? effect-catalog (:fx/type effect))))))

(defn diagnose?
  "Returns true iff `e` is a canonical `{:fx/type :fx/diagnose ...}` effect."
  [e]
  (boolean (and (map? e) (= :fx/diagnose (:fx/type e)))))

(defn diag-fx
  "Builds a canonical `{:fx/type :fx/diagnose :code code :severity severity ...}` effect map."
  ([code detail] (diag-fx code :error detail))
  ([code severity detail] (merge {:fx/type :fx/diagnose :code code :severity severity} detail)))

(defn typed-diag-fx
  "Builds a canonical `{:fx/type :fx/diagnose :reason reason ...}` effect map."
  ([reason] {:fx/type :fx/diagnose :reason reason})
  ([reason extra] (merge {:fx/type :fx/diagnose :reason reason} extra)))

(defn fail-diag
  "Builds a fail-closed `{:ok? false :error reason :diagnose {:fx/type :fx/diagnose :reason reason ...}}` result map."
  ([reason] (fail-diag reason {}))
  ([reason detail] {:ok? false :error reason :diagnose (typed-diag-fx reason detail)}))

(defn record-diag
  "Single canonical pure diagnostic-counter helper (`BIP-068 Wave 2B`, Rule 5).
   Increments `[:diagnostics k]` by `delta` (default 1) and optionally merges
   `extra-fields` into `:diagnostics`."
  ([state k] (record-diag state k 1 nil))
  ([state k delta] (record-diag state k delta nil))
  ([state k delta extra-fields]
   (assoc state :diagnostics
          (cond-> (or (:diagnostics state) {})
            (some? k) (update k #(+ (long0 %) (long delta)))
            (map? extra-fields) (merge extra-fields)))))

(defn conform-effect
  "Validates a canonical `:fx/*` effect map against `effect-registry` / `effect-catalog`, `topic-registry`, and `SC-4a` secret persistence guards."
  [fx]
  (if-not (map? fx)
    {:ok? false :value nil :missing [:fx/type] :invalid [] :forbidden-keys []}
    (let [ft (:fx/type fx)]
      (cond
        (contains? effect-registry ft)
        (let [spec (get effect-registry ft)
              [missing invalid0] (check-spec-fields fx (:req spec) (or (:opt spec) {}))
              invalid (cond-> invalid0
                        (and (= :fx/emit ft) (keyword? (:topic fx)) (not (contains? topic-registry (:topic fx))))
                        (conj {:field :topic :reason :unregistered-topic :value (:topic fx)})
                        (and (= :fx/emit ft) (keyword? (:channel fx)) (not (contains? topic-registry (:channel fx))))
                        (conj {:field :channel :reason :unregistered-channel :value (:channel fx)}))
              forbidden (if (= :fx/persist ft) (find-forbidden-persist-keys fx) [])]
          (cond-> {:ok? (and (empty? missing) (empty? invalid) (empty? forbidden))
                   :value fx :missing missing :invalid invalid :forbidden-keys forbidden}
            (seq forbidden) (assoc :error :secret-persist-rejected)))

        (contains? effect-catalog ft)
        (let [op-ok? (or (nil? (:op fx)) (keyword? (:op fx)))
              forbidden (if (= :fx/persist ft) (find-forbidden-persist-keys fx) [])]
          (cond-> {:ok? (and op-ok? (empty? forbidden))
                   :value fx :missing []
                   :invalid (if op-ok? [] [{:field :op :expected :keyword}])
                   :forbidden-keys forbidden}
            (seq forbidden) (assoc :error :secret-persist-rejected)))

        :else
        {:ok? false :value fx :unknown-effect? true :missing [] :invalid [] :forbidden-keys []}))))

(defn valid-effect?
  "Returns true iff `fx` conforms to `effect-registry` or `effect-catalog` (including `SC-4a` `:fx/persist` secret checks)."
  [fx]
  (boolean (:ok? (conform-effect fx))))

(defn partition-effects
  "Partitions a sequence of effect maps into `{:valid [...] :invalid [...]}`."
  [effects]
  (reduce
   #(update %1 (if (or (valid-effect? %2) (ishell-effect? %2)) :valid :invalid) conj %2)
   {:valid [] :invalid []}
   (or effects [])))

(defprotocol IShell
  (exec-effects! [shell effects enqueue-events!]
    "Executes declarative effect maps from the canonical `:fx/*` families and
     reports async completions/failures strictly as typed Event maps via
     `(enqueue-events! [event ...])`.")
  (write-barrier-fsync! [shell req enqueue-events!]
    "Executes a synchronous SC-4 durable persistence barrier (`:barrier? true`).")
  (write-async-atomic! [shell req enqueue-events!]
    "Executes a coalesced non-barrier atomic write (`:barrier? false`, snapshots/CAS).")
  (http-request! [shell req enqueue-events!]
    "Executes an HTTP request on a partitioned `:pool` (`:control` vs `:bulk-replication`).")
  (host-control! [shell fx enqueue-events!]
    "Executes a `:fx/host` host-control operation (OS/process lifecycle only).")
  (shell-capabilities [shell]
    "Returns a capability map describing host support (e.g. `:durable-barrier?`, `:http-pools`)."))

(defn normalize-effect
  "Idempotently normalizes a canonical `:fx/*` effect map.
   Non-maps and unrecognized tags never drop silently:
   they become `{:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}`."
  [fx]
  (if-not (map? fx)
    {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw fx}
    (let [tag (:fx/type fx)]
      (cond
        (= :fx/diagnose tag)
        (assoc fx :fx/type :fx/diagnose
               :code (or (:code fx) (:reason fx) (:error fx) :unknown-diagnostic)
               :severity (or (:severity fx) :error))

        (effect-families tag) fx

        :else {:fx/type :fx/diagnose :code :unknown-effect-kind :severity :error :raw-tag tag :raw fx}))))

(defn normalize-effects
  "Normalizes a sequence of canonical effects into a vector of canonical `:fx/*` maps."
  [effects]
  (mapv normalize-effect (or effects [])))

(defn to-ishell-effects
  "Bridges canonical `:fx/*` effects onto `canonical-effect-families`
   so legacy `schema/IShell` implementations execute normalized effects during Waves 1–5."
  [effects]
  (mapv (fn [raw]
          (let [fx (normalize-effect raw)
                op (:op fx)]
            (case (:fx/type fx)
              (:fx/send :fx/net) (assoc fx :fx/type :fx/stream :op (or op :envelope))
              :fx/http (assoc fx :fx/type :fx/emit :op (or op :request))
              :fx/emit (assoc fx :op (or op :event))
              :fx/diagnose (assoc fx :op (or op :diagnose))
              :fx/host (assoc fx :fx/type :fx/emit :op (or op :spawn))
              fx)))
        (or effects [])))

(defn normalize-step-result
  "Validates a native `[state' fx]` reducer result and normalizes its effects.
   Non-tuple results fail closed with a counted `:invalid-reducer-result` diagnostic."
  [fallback-state res]
  (if (and (vector? res) (= 2 (count res)))
    [(first res) (normalize-effects (second res))]
    [fallback-state [{:fx/type :fx/diagnose :code :invalid-reducer-result :severity :error :raw res}]]))

(defn mount
  "Lifts a native `[slice' fx]` slice reducer `(sub-reducer slice event)` onto `path` inside
   a root state map, returning `(fn [root-state event] -> [root-state' canonical-effects])`."
  ([path sub-reducer] (mount path sub-reducer {}))
  ([path sub-reducer {:keys [init-fn]}]
   (let [path-v (vec path)]
     (fn [root-state event]
       (let [cur (get-in root-state path-v)
             s0 (if (and (nil? cur) (fn? init-fn)) (init-fn) cur)
             [s' raw-fx] (normalize-step-result s0 (sub-reducer s0 event))]
         [(assoc-in root-state path-v s')
          (mapv #(if (and (= :fx/diagnose (:fx/type %)) (nil? (:scope %))) (assoc % :scope path-v) %)
                raw-fx)])))))

(defn fold-state-fx
  "Folds any `:fx/diagnose` effects in `effs` into `state` via `record-diag`."
  ([state effs] (fold-state-fx state effs :diagnose))
  ([state effs default-reason]
   (reduce #(if (diagnose? %2) (record-diag %1 (or (:reason %2) (:code %2) default-reason)) %1) state effs)))

(def value-taking-cli-flags
  "Flags whose immediately following token is a string/numeric/payload value rather than another CLI flag."
  #{"--message" "--text" "--data" "--data-hex" "--payload-hex" "--reason" "--query"
    "--path" "--file" "--out" "--out-file" "--in" "--in-file" "--cid" "--state-dir"
    "--subnet" "--subnet-id" "--subscribe-subnets" "--subnets"
    "--to" "--from" "--peer" "--callee" "--receiver" "--recipient"
    "--session" "--session-id" "--cmd-file" "--events-out" "--bootstrap" "--relay-url"
    "--relay-urls" "--proxy" "--nickname" "--name" "--domain" "--prefix" "--endpoint"
    "--passphrase" "--passphrase-file" "--keystore-passphrase-file" "--invite-code"
    "--faucet-url" "--slot" "--slot-id" "--authority" "--owner-pubkey" "--agent-pubkey"
    "--anchor-pubkey" "--principal-id" "--sig-alg" "--dac-id" "--vault-id" "--holder"
    "--holder-pubkey" "--holder-privkey-hex" "--bip-cid" "--entity-uri" "--custody-bucket"
    "--puzzle-hash" "--capability-id" "--capability-type" "--until-event" "--types" "--mode"
    "--transport" "--turn-server" "--turn-username" "--turn-password" "--turn-realm"
    ;; Numeric, port, seq, cap, timeout, burn, and ops valued flags (BIP-048 Wave 2 L2)
    "--port" "--control-port" "--mcp-port" "--mcp-host" "--ingress-tcp-port" "--p2p-udp-port"
    "--timeout-ms" "--timeout" "--wait-open-ms" "--sync-interval-ms" "--max-epoch-skew"
    "--cap" "--cap-id" "--max-amount" "--max-per-epoch-bps" "--limit" "--quorum"
    "--seq" "--min-seq" "--min-broadcast-seq" "--min-balance" "--after-ts" "--after-seq"
    "--after-event-id" "--after" "--since" "--epoch" "--key-epoch" "--kem-seq"
    "--ttl-epochs" "--expiry-epoch" "--expires-epoch"
    "--burn" "--burn-fee" "--burn-floor" "--min-burn" "--amount" "--balance"
    "--price" "--price-max" "--price-echo" "--price-ech" "--settlement-mode" "--recipient-principal" "--service" "--threshold" "--op" "--nonce" "--hex"
    "--allowed-ops" "--scopes" "--stewards" "--members" "--bundle"
    "--escrow-id" "--bounty-id" "--proposal-id" "--vote" "--target" "--home-node"
    "--htlc-id" "--hashlock" "--timelock-epoch" "--preimage" "--preimage-hex" "--asset-id" "--pair-role"
    "--allowlist" "--deliverable-hash" "--format"
    "--stun-servers" "--trusted-dac-anchors" "--trusted-deploy-authorities"
    "--trusted-directory-pubkeys" "--pin-version" "--auto-update-pointer"
    "--auto-update-interval-ms" "--deploy-crl-url" "--revoked-deploy-authorities"
    "--min-config-seq-floor" "--deploy-channel" "--deploy-grace-until-epoch"
    "--max-config-seq-floor-jump" "--cold-root-recovery-cid" "--network-genesis-cid"
    "--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
    "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
    "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"
    "--head-cid" "--reader-pubkey" "--max-snapshots"
    "--tree-cid" "--out-dir" "--max-checkout-bytes"
    "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid"
    "--expr" "--allow" "--tier" "--payload" "--req-id" "--ttl-ms"
    "--media-type" "--mealy-workspace-roots" "--mealy-dev-members"})

(def cli-verb->schema-op
  "Canonical mapping from CLI verbs to `verb-registry` ops (derived from `cli-verb-catalog`)."
  (into {} (keep (fn [[v e]] (when (:schema-op e) [v (:schema-op e)])) cli-verb-catalog)))

(defn single-dash-flag-token?
  "Returns true iff `t` is a single-dash flag token (e.g. `-x`, `-h`, `-x=1`),
   excluding bare `-`, `--`, and negative numbers like `-1`, `-3.14`, or `-1e5`."
  [t]
  (boolean
   (and (string? t)
        (str/starts-with? t "-")
        (not (str/starts-with? t "--"))
        (not= t "-")
        (nil? (re-matches #"^-\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$" t)))))

(defn validate-cli-flags
  "Pure Sans-IO strict CLI flag validator (`BIP-048` §3.1 / Wave 1 Patch 2 + Wave 2 Parity).
   Validates every `--<flag>` and single-dash `-<flag>` token in `tokens` against the union
   of `known-flags-set` and `verb-registry`'s `:cli :flags` for `verb`. Respects `--`
   end-of-options sentinel, allows bare `-` and negative numbers, and skips value arguments
   of value-taking flags (e.g. `--message \"--not-a-flag\"`, `--seq -5`).
   Returns `{:ok? true :verb norm-verb}` or fail-closed `{:ok? false :error :unknown-cli-flag ...}`
   with self-correcting sorted `:valid-flags` hints."
  [verb tokens known-flags-set]
  (let [norm-verb (if (and (string? verb) (not (str/blank? verb)))
                    (str/lower-case (str/trim verb))
                    "")
        op (get cli-verb->schema-op norm-verb)
        spec-flags (when op (set (keys (get-in verb-registry [op :cli :flags]))))
        allowed (into (set (or known-flags-set #{})) (or spec-flags #{}))
        toks (vec (map str (or tokens [])))
        n (count toks)
        unknown (loop [i 0
                       acc []]
                  (if (>= i n)
                    acc
                    (let [t (nth toks i)]
                      (cond
                        (= t "--")
                        acc

                        (or (str/starts-with? t "--")
                            (single-dash-flag-token? t))
                        (let [flag-name (first (str/split t #"=" 2))
                              has-eq? (str/includes? t "=")
                              acc' (if (contains? allowed flag-name)
                                     acc
                                     (conj acc flag-name))
                              next-i (if (and (not has-eq?)
                                              (contains? value-taking-cli-flags flag-name))
                                       (+ i 2)
                                       (inc i))]
                          (recur next-i acc'))

                        :else
                        (recur (inc i) acc)))))
        unknown-distinct (vec (distinct unknown))]
    (if (empty? unknown-distinct)
      {:ok? true :verb norm-verb}
      (let [valid-hints (if (seq spec-flags)
                          (vec (sort (into spec-flags ["--state-dir" "--control-port" "--port" "--subnet" "--subnet-id" "--help"])))
                          (vec (sort allowed)))]
        {:ok? false
         :error :unknown-cli-flag
         :verb norm-verb
         :unknown-flags unknown-distinct
         :valid-flags valid-hints
         :hint (str "Unknown CLI flag(s) for '" norm-verb "': "
                    (str/join ", " unknown-distinct)
                    ". Valid flags: "
                    (str/join ", " valid-hints))
         :diagnose {:fx/type :fx/diagnose
                    :reason :unknown-cli-flag
                    :verb norm-verb
                    :unknown-flags unknown-distinct}}))))

;; =============================================================================
;; Canonical CLI Verb & Flag Inventories (BIP-060 Wave 1A Decoupling)
;; =============================================================================

(def supported-cli-verbs
  "Canonical sorted vector of all 77 supported CLI verbs across Bitecho shells (derived from `cli-verb-catalog`)."
  (vec (sort (keep (fn [[v e]] (when (:supported? e) v)) cli-verb-catalog))))

(def known-command-flags
  "Inventory of all supported CLI flags across Bitecho shells (Rule 6)."
  ["--state-dir" "--seed-genesis-policy" "--control-port" "--bootstrap" "--relay-url" "--relay-urls" "--quorum" "--subnet-id" "--subnet"
   "--reset-network-state" "--keystore-passphrase-file" "--ephemeral-keystore" "--slot"
   "--subscribe-subnets" "--subnets" "--transport" "--proxy" "--timeout-ms" "--max-epoch-skew"
   "--cmd-file" "--events-out" "--types" "--session-id" "--session" "--min-seq" "--min-broadcast-seq"
   "--cursor" "--after-ts" "--min-balance" "--non-destructive"
   "--ingress-tcp-port" "--p2p-udp-port" "--p2p-ring-peers" "--stun-servers" "--trusted-dac-anchors" "--clear-trusted-dac-anchors" "--trusted-deploy-authorities" "--trusted-directory-pubkeys"
   "--turn-server" "--turn-username"
   "--turn-password" "--turn-realm" "--turn-force-relay" "--sync-interval-ms" "--price"
   "--price-max" "--burn" "--to" "--from" "--callee" "--peer" "--receiver" "--recipient"
   "--amount" "--text" "--message" "--payload-hex" "--peek" "--poll" "--sync" "--no-sync" "--no-poll"
   "--autonomous" "--auto-sync" "--auto-register-home-set" "--no-auto-register-home-set" "--relay-only"
   "--wait-open-ms" "--block" "--until-event" "--help" "--mcp" "--mcp-port" "--mcp-host"
   "--invariant-diff-edn" "--jurisdiction-map" "--human-anchor-sunset" "--bip-cid"
   "--path" "--cid" "--file" "--out" "--local-only" "--hex" "--seq" "--authority" "--prefix" "--endpoint" "--candidates"
   "--media-type" "--enable-peer-devops-admin" "--enable-plugin-rpc" "--plugin-allow-describe" "--advertise" "--no-advertise" "--service" "--price-ech" "--settlement-mode" "--recipient-principal" "--enable-datalog-service-gateway" "--datalog-service-price-ech" "--datalog-service-settlement-mode" "--datalog-service-advertise" "--enable-vault-dac-issuance" "--enable-mealy-rpc" "--mealy-workspace-roots" "--mealy-allow-unsandboxed" "--mealy-dev-members" "--req-id"
   "--allow" "--expr" "--tier" "--ttl-ms"
   "--nickname" "--name" "--domain"
   "--pin-version" "--auto-update-pointer" "--auto-update-interval-ms" "--auto-update-force-http" "--trusted-deploy-authorities"
   "--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor" "--enforce-deploy-quorum"
   "--deploy-channel" "--deploy-grace-until-epoch" "--max-config-seq-floor-jump"
   "--cold-root-recovery-cid" "--network-genesis-cid" "--lkg-recovery"
   "--tree-cid" "--out-dir" "--max-checkout-bytes"
   "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid"
   "--head-cid" "--reader-pubkey" "--max-snapshots"
   "--node-role" "--retention-max-entries" "--retention-max-bytes" "--rotate-every"
   "--grace-epochs" "--lkg-cid" "--walk-depth-cap" "--owner-pubkey" "--cache-incentive"
   "--chunk-size" "--concurrency" "--resume-dir" "--max-bytes"
   "--release-cid" "--genesis-anchor-cid" "--lkg-release-cid" "--headers-config-cid"
   "--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
   "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms"
   "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"
   "--principal-id" "--sig-alg" "--require-pqc-identity" "--require-pqc" "--require-pqc-validator-qc"
   "--envelope-v2-read" "--envelope-v2-pin-enforce"
   "--envelope-v2-pin-persist"
   "--pre-auth-cookie-enforce" "--pre-auth-cookie-force" "--cell-shadow-mode"
   "--dac" "--dac-file" "--attach" "--revocation" "--revocation-file" "--dac-id"
   "--spend-dac" "--dacs" "--spend-dacs" "--vault" "--vault-id" "--max-per-epoch-bps"
   "--agent-pubkey" "--revoked-epoch" "--anchor-pubkey"
   "--pointer-file" "--blob-file" "--anchor-file" "--mode"
   "--state-hex" "--sha256" "--in"
   "--faucet-url" "--invite-code"
   "--passphrase-file" "--passphrase" "--kem-seq" "--rotate"
   "--claimant" "--claimant-pubkey" "--required-keys" "--min-traces" "--generalized"
   "--deliverable" "--deliverable-file" "--traces" "--traces-file" "--predicate-source"
   "--scope" "--cross-subnet" "--caller-subnet"
   "--htlc-id" "--hashlock" "--timelock-epoch" "--preimage" "--preimage-hex" "--asset-id" "--pair-role"
   "--keep-alive-eof" "--foreground" "--no-stdio"])

(def ctl-allowed-flags-set
  "Canonical set of all supported CLI flags for strict `ctl` flag validation (`BIP-048` Wave 1 Patch 2)."
  (into (set known-command-flags)
        ["--force" "--after" "--timeout" "--json" "--raw" "--quiet" "--verbose"
         "--cleartext" "--key-epoch" "--stewards" "--threshold" "--members" "--bundle"
         "--epoch" "--cap" "--max-amount" "--scopes" "--holder" "--holder-pubkey"
         "--holder-privkey-hex" "--expiry-epoch" "--expires-epoch" "--ttl-epochs"
         "--allowed-ops" "--nonce" "--burn-fee" "--data" "--data-hex" "--slot-id"
         "--capability-id" "--capability-type" "--price-echo" "--burn-floor"
         "--entity-uri" "--custody-bucket" "--puzzle-hash" "--deliverable-hash"
         "--escrow-id" "--bounty-id" "--proposal-id" "--vote" "--reason" "--query"
         "--target" "--home-node" "--auto-accept" "--allowlist" "--min-burn"
         "--out-file" "--in-file" "--balance" "--op" "--local" "--all" "--limit"
         "--since" "--after-seq" "--after-event-id" "--include-self" "--no-self"
         "--wait" "--no-wait" "--format" "--pretty" "--strict" "--dry-run" "--port" "-h"
         ;; Complete parity with all real domain CLI flags in cli.cljc (BIP-048 Wave 2)
         "--account" "--ack-broadcast-seq" "--ack-seq" "--activate-at-epoch" "--answer"
         "--auditor" "--auditor-bps" "--bip-id" "--bounties" "--broadcast-seq"
         "--builder" "--builder-bps" "--cap-id" "--capabilities" "--capability"
         "--capability-path" "--capability-terms" "--chain-state" "--child-epoch"
         "--child-subnet" "--circle" "--claim-edn" "--claim-file" "--close" "--comment"
         "--connected" "--counterexample-edn" "--daemon" "--datalog" "--defspec-vars"
         "--directory-pubkey" "--discover" "--error" "--escrows" "--eval-only"
         "--gross-amount" "--hash-only" "--identity" "--intent-id" "--invariant-diff"
         "--jurisdiction" "--leave" "--mailbox" "--maintainer-pubkey" "--metadata"
         "--min-expected-seq" "--nodes" "--now" "--now-ms" "--offer-hash" "--offline"
         "--oracle-receipts-edn" "--overwrite" "--parent" "--parent-subnet" "--patch-cid"
         "--payer" "--payload" "--petname" "--petnames" "--policy-edn" "--preimage"
         "--prev-privkey" "--prev-pubkey" "--protocols" "--pubkey" "--puzzle-eval"
         "--puzzle-source" "--refund" "--remove" "--retransmit" "--revoke" "--signature"
         "--since-broadcast-seq" "--since-relay-seq" "--since-seq" "--slots" "--solution"
         "--spec-edn" "--spec-file" "--status" "--sunset" "--take-bps" "--target-bip-cid"
         "--target-cid" "--terms" "--timeout-epoch" "--title" "--tombstone" "--topic"
         "--type" "--up-to-broadcast-seq" "--up-to-seq" "--verify" "--verify-anchor"
         "--verify-name" "--vouchers" "--weight"]))

(defn validate-ctl-flags
  "Pure Sans-IO strict CLI flag validator for `ctl` & `one-shot` commands (`BIP-048` Wave 1 Patch 2 + Wave 2 Parity).
   Delegates to `validate-cli-flags` with `ctl-allowed-flags-set`.
   3-arity validates `pre-tokens` (flags appearing before the subverb) alongside `post-tokens`."
  ([verb tokens]
   (validate-cli-flags verb tokens ctl-allowed-flags-set))
  ([verb pre-tokens post-tokens]
   (let [pre-check (when (seq pre-tokens)
                     (validate-cli-flags verb pre-tokens ctl-allowed-flags-set))]
     (if (and (map? pre-check) (false? (:ok? pre-check)))
       pre-check
       (validate-cli-flags verb post-tokens ctl-allowed-flags-set)))))

(defn- build-command-spec
  [cmd flag-rows]
  {:cmd cmd
   :flags (mapv (fn [row]
                  (if (string? row)
                    {:key row :flags [(str "--" (str/replace row "_" "-"))] :type :string}
                    (if (keyword? row)
                      {:key (name row) :flags [(str "--" (str/replace (name row) "_" "-"))] :type :long}
                      (let [[k t & fls] row
                            [ks also] (if (vector? k) [(first k) (vec (rest k))] [k nil])]
                        (cond-> {:key ks :flags (vec fls) :type t}
                          also (assoc :also-keys also))))))
                flag-rows)})

(def command-specs
  "Declarative core command-spec table (`BIP-037` Wave 2 #2 & Wave 4 §C7/§C10) mapping
   every supported domain verb to typed CLI flag definitions and parser metadata (derived from `cli-verb-catalog`).
   `spend-dac-issue` maps `--cap`/`--max-amount` strictly to canonical `\"cap\"` and
   `--expiry-epoch`/`--expires-epoch` strictly to canonical `\"expiry_epoch\"` (no parallel keys)."
  (merge
   (into {} (map (fn [v] [v {:cmd v :parser :build-cmd-map}]) supported-cli-verbs))
   (into {}
         (map (fn [[cmd rows]] [cmd (build-command-spec cmd rows)]))
         {"vault-create" [["vault" :bool "--vault"] "vault_id" ["amount" :long "--amount" "--balance"]
                          "entity_uri" "custody_bucket" "puzzle_hash"]
          "spend-dac-issue" ["dac_id" "vault_id" ["holder" :string "--holder" "--holder-pubkey"]
                             ["cap" :long "--cap" "--max-amount"] :max_per_epoch_bps :ttl_epochs
                             ["expiry_epoch" :long "--expiry-epoch" "--expires-epoch"]
                             ["allowed_ops" :csv "--allowed-ops"]]
          "spend-dac-spend" ["dac_id" "vault_id" "op" ["recipient" :string "--recipient" "--receiver" "--to"]
                             :amount ["burn_fee" :long "--burn-fee" "--burn"] "nonce" "holder_privkey_hex"]
          "spend-dac-revoke" ["dac_id" "vault_id"]
          "spend-dac-list" []
          "storage-put" [["subnet_id" :string "--subnet-id" "--subnet"]
                         [["slot" "slot_id"] :string "--slot-id" "--slot"]
                         "data" ["text" :string "--text" "--message"] "file" "data_hex"
                         :seq :min_seq "mode" :burn ["local_only" :bool "--local-only"]]
          "directory-register" [["nickname" :string "--nickname" "--name"] "domain"]
          "capability-publish" [["subnet_id" :string "--subnet-id" "--subnet"]
                                "capability_id" "capability_type" :price_echo :burn_floor :burn :seq]
          "protocols" [["subnet_id" :string "--subnet-id" "--subnet"]]})))

(defn supported-command-specs
  "Returns the core-declared command-spec map for shell/Hive introspection (`BIP-037`)."
  []
  command-specs)

(defn- canonical-key-cmp
  [a b]
  (let [ta (cond (keyword? a) 0 (string? a) 1 (number? a) 2 (boolean? a) 3 :else 4)
        tb (cond (keyword? b) 0 (string? b) 1 (number? b) 2 (boolean? b) 3 :else 4)]
    (if (not= ta tb)
      (compare ta tb)
      (compare (str a) (str b)))))

(defn canonicalize-call-payload
  "Deterministic canonical payload normalizer shared across `:wire`, `:http`, and `BPR1:`
   preserving map key type distinction (e.g. `1` vs `\"1\"` never collide; Axiom 2852 L2)."
  [x]
  (cond
    (map? x)
    (into (sorted-map-by canonical-key-cmp)
          (map (fn [[k v]] [k (canonicalize-call-payload v)]))
          x)

    (vector? x) (mapv canonicalize-call-payload x)
    (set? x) (vec (sort-by #(str (type %) ":" %) (map canonicalize-call-payload x)))
    (sequential? x) (mapv canonicalize-call-payload x)
    :else x))

;; =============================================================================
;; Zero-SCI Puzzle / Executor / REPL / Plugin Policy Boundary (`BIP-082-W2b`)
;; =============================================================================

(def default-max-steps "Default step budget limit for pure SCI puzzle evaluation." 10000)
(def default-max-bytes "Default byte limit for puzzle source and solution payloads." 16384)
(def executor-contract-version "Canonical isolated executor boundary contract version." "bitecho.executor/v1")

(def forbidden-proposal-effects
  "Effect keywords an unprivileged executor is never permitted to emit directly."
  #{:store-write :put-blob-direct :save-state :mutate-store :write-disk})

(def standard-htlc-puzzle-source
  "Canonical source code of the standard HTLC puzzle."
  "(fn [env solution]
     (cond
       (= (:mode solution) :payer-authorized)
       [[:release (:amount env) (:receiver env)]]

       (and (= (:mode solution) :preimage)
            (some? (:deliverable-hash env))
            (some? (:preimage solution))
            (= (sha256-hex (:preimage solution)) (:deliverable-hash env)))
       [[:release (:amount env) (:receiver env)]]

       :else []))")

(def standard-htlc-cid-hex
  "Precomputed canonical AST CID of `standard-htlc-puzzle-source`."
  "d7cc160d960b9b63b3e2651dc4d8102d0277aa65d1deec681f9607aeb8559561")

(defn standard-htlc-cid
  "Returns the canonical CID of the standard HTLC puzzle source."
  []
  standard-htlc-cid-hex)

(defn bounty-claim-message
  "Constructs the canonical signing payload vector for a 3-of-3 bounty settlement claim (`BIP-005`)."
  [bounty-id bip-cid patch-cid builder-pubkey auditor-pubkey]
  ["bitecho-bounty-claim-v1" bounty-id bip-cid patch-cid builder-pubkey auditor-pubkey])

(def canonical-bounty-puzzle-source
  "Canonical ChiaLisp-style SCI puzzle source for 3-of-3 heterogeneous bounty settlement (`BIP-005`)."
  "(fn [env solution]
     (let [mode (:mode solution)
           gross (:amount env)
           m-pk (or (:maintainer env) (:payer env))]
       (cond
         (= mode :settle)
         (let [b-pk (:builder solution)
               a-pk (:auditor solution)
               patch-cid (:patch-cid solution)
               claim-msg [\"bitecho-bounty-claim-v1\"
                          (:bounty-id env)
                          (:bip-cid env)
                          patch-cid
                          b-pk
                          a-pk]
               distinct-3? (and (string? m-pk) (string? b-pk) (string? a-pk)
                                (not= m-pk b-pk)
                                (not= m-pk a-pk)
                                (not= b-pk a-pk))
               sigs-ok? (and distinct-3?
                             (verify-sig m-pk claim-msg (:maintainer-sig solution))
                             (verify-sig b-pk claim-msg (:builder-sig solution))
                             (verify-sig a-pk claim-msg (:auditor-sig solution)))]
           (if sigs-ok?
             (let [take-bps (min 10000 (max 0 (:take-bps env 50)))
                   builder-bps (min 10000 (max 0 (:builder-bps env 8500)))
                   take-amt (if (pos? gross)
                              (min gross (max 1 (quot (* gross take-bps) 10000)))
                              0)
                   net-pool (- gross take-amt)
                   b-amt (quot (* net-pool builder-bps) 10000)
                   a-amt (- net-pool b-amt)]
               [[:release b-amt b-pk]
                [:release a-amt a-pk]])
             false))

         (= mode :refund)
         [{:type :assert-epoch-gte :epoch (:timeout-epoch env)}
          {:type :refund :receiver m-pk :amount gross}]

         :else false)))")

(def canonical-bounty-cid-hex
  "Precomputed canonical AST CID of `canonical-bounty-puzzle-source`."
  "92c028100c56b572b4409ec6174d76c4199c7a3469a83f9eb204da6a4ddda653")

(defn canonical-bounty-cid
  "Returns the canonical 64-char SHA-256 hex CID of `canonical-bounty-puzzle-source`."
  []
  canonical-bounty-cid-hex)

(def ^:dynamic *disable-auto-clj-sci*
  "Testing seam allowing callers to simulate an unloaded SCI runtime deterministically."
  false)

(defmulti dispatch-sci-op
  "Zero-mutable-cell dispatch boundary for lazy SCI/Edamame operations (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`).
   Populated via `defmethod` when `bitecho.sci.sandbox` loads."
  (fn [op _args] op))

(defmethod dispatch-sci-op :default [_ _] nil)

(defn- sci-op-method
  [op]
  (when-not *disable-auto-clj-sci*
    (let [m (get-method dispatch-sci-op op)
          d (get-method dispatch-sci-op :default)]
      (when (and m (not= m d)) m))))

(defn- ensure-clj-sci!
  []
  #?(:clj
     (when (and (not *disable-auto-clj-sci*) (nil? (sci-op-method :eval-puzzle)))
       (schema-safe-try #(requiring-resolve 'bitecho.sci.sandbox/eval-plugin-invocation)))
     :cljs nil))

(defn sci-loaded?
  "Returns true iff the SCI + Edamame runtime (`bitecho.sci.sandbox`) is loaded and registered."
  []
  (ensure-clj-sci!)
  (boolean (and (sci-op-method :canonicalize-puzzle-ast)
                (sci-op-method :puzzle-cid)
                (sci-op-method :eval-puzzle))))

(defn repl-loaded?
  "Returns true iff the BIP-053 SCI REPL runtime is loaded and registered."
  []
  (ensure-clj-sci!)
  (boolean (sci-op-method :eval-repl)))

(defn canonicalize-puzzle-ast
  "Delegates AST canonicalization to registered Edamame ops; returns nil if unloaded."
  [puzzle-source]
  (ensure-clj-sci!)
  (when (sci-op-method :canonicalize-puzzle-ast)
    (dispatch-sci-op :canonicalize-puzzle-ast [puzzle-source])))

(def ^:private schema-sha256-k
  [0x428a2f98 0x71374491 0xb5c0fbcf 0xe9b5dba5 0x3956c25b 0x59f111f1 0x923f82a4 0xab1c5ed5
   0xd807aa98 0x12835b01 0x243185be 0x550c7dc3 0x72be5d74 0x80deb1fe 0x9bdc06a7 0xc19bf174
   0xe49b69c1 0xefbe4786 0x0fc19dc6 0x240ca1cc 0x2de92c6f 0x4a7484aa 0x5cb0a9dc 0x76f988da
   0x983e5152 0xa831c66d 0xb00327c8 0xbf597fc7 0xc6e00bf3 0xd5a79147 0x06ca6351 0x14292967
   0x27b70a85 0x2e1b2138 0x4d2c6dfc 0x53380d13 0x650a7354 0x766a0abb 0x81c2c92e 0x92722c85
   0xa2bfe8a1 0xa81a664b 0xc24b8b70 0xc76c51a3 0xd192e819 0xd6990624 0xf40e3585 0x106aa070
   0x19a4c116 0x1e376c08 0x2748774c 0x34b0bcb5 0x391c0cb3 0x4ed8aa4a 0x5b9cca4f 0x682e6ff3
   0x748f82ee 0x78a5636f 0x84c87814 0x8cc70208 0x90befffa 0xa4506ceb 0xbef9a3f7 0xc67178f2])

(defn- schema-u32 [x] #?(:clj (bit-and (long x) 0xffffffff) :cljs (unsigned-bit-shift-right x 0)))

(defn- schema-rotr32 [x n]
  (schema-u32 (bit-or (unsigned-bit-shift-right x n) (bit-shift-left x (- 32 n)))))

(defn- raw-bytes-cid
  "Pure FIPS 180-4 SHA-256 hex digest over byte buffer / UTF-8 string / byte seq (zero host interop)."
  [bs]
  (let [raw (vec (or (fressian/to-byte-seq (if (string? bs) (fressian/utf8->bytes bs) bs)) []))
        len (count raw)
        bit-len (* 8 len)
        rem64 (mod (+ len 9) 64)
        zeros (if (zero? rem64) 0 (- 64 rem64))
        len-bs (loop [x bit-len i 0 acc ()]
                 (if (= i 8) (vec acc) (recur (quot x 256) (inc i) (conj acc (mod x 256)))))
        padded (into (into (conj raw 0x80) (repeat zeros 0)) len-bs)
        final-h
        (loop [off 0
               [h0 h1 h2 h3 h4 h5 h6 h7] [0x6a09e667 0xbb67ae85 0x3c6ef372 0xa54ff53a
                                          0x510e527f 0x9b05688c 0x1f83d9ab 0x5be0cd19]]
          (if (>= off (count padded))
            [h0 h1 h2 h3 h4 h5 h6 h7]
            (let [w0 (mapv (fn [i]
                             (let [b (+ off (* 4 i))]
                               (schema-u32 (+ (* (nth padded b) 16777216)
                                              (* (nth padded (+ b 1)) 65536)
                                              (* (nth padded (+ b 2)) 256)
                                              (nth padded (+ b 3))))))
                           (range 16))
                  w (reduce (fn [wv i]
                              (let [w15 (nth wv (- i 15))
                                    w2 (nth wv (- i 2))
                                    s0 (bit-xor (schema-rotr32 w15 7) (schema-rotr32 w15 18) (unsigned-bit-shift-right w15 3))
                                    s1 (bit-xor (schema-rotr32 w2 17) (schema-rotr32 w2 19) (unsigned-bit-shift-right w2 10))]
                                (conj wv (schema-u32 (+ (nth wv (- i 16)) s0 (nth wv (- i 7)) s1)))))
                            w0 (range 16 64))
                  [a b c d e f g h]
                  (reduce (fn [[a b c d e f g h] i]
                            (let [s1 (bit-xor (schema-rotr32 e 6) (schema-rotr32 e 11) (schema-rotr32 e 25))
                                  ch (bit-xor (bit-and e f) (bit-and (schema-u32 (bit-not e)) g))
                                  t1 (schema-u32 (+ h s1 ch (nth schema-sha256-k i) (nth w i)))
                                  s0 (bit-xor (schema-rotr32 a 2) (schema-rotr32 a 13) (schema-rotr32 a 22))
                                  maj (bit-xor (bit-and a b) (bit-and a c) (bit-and b c))
                                  t2 (schema-u32 (+ s0 maj))]
                              [(schema-u32 (+ t1 t2)) a b c (schema-u32 (+ d t1)) e f g]))
                          [h0 h1 h2 h3 h4 h5 h6 h7] (range 64))]
              (recur (+ off 64)
                     [(schema-u32 (+ h0 a)) (schema-u32 (+ h1 b)) (schema-u32 (+ h2 c)) (schema-u32 (+ h3 d))
                      (schema-u32 (+ h4 e)) (schema-u32 (+ h5 f)) (schema-u32 (+ h6 g)) (schema-u32 (+ h7 h))]))))]
    (str/lower-case
     (fressian/bytes->hex
      (fressian/to-byte-array
       (mapcat (fn [w] [(bit-and (unsigned-bit-shift-right w 24) 0xff)
                        (bit-and (unsigned-bit-shift-right w 16) 0xff)
                        (bit-and (unsigned-bit-shift-right w 8) 0xff)
                        (bit-and w 0xff)])
               final-h))))))

(defn try-puzzle-cid
  "Non-throwing SCI-safe CID resolver fast-pathing precomputed canonical puzzles."
  ([puzzle-source] (try-puzzle-cid puzzle-source nil))
  ([puzzle-source {:keys [strict?]}]
   (cond
     (not (string? puzzle-source)) {:ok? true :cid (raw-bytes-cid puzzle-source)}
     (= puzzle-source standard-htlc-puzzle-source) {:ok? true :cid standard-htlc-cid-hex :precomputed? true}
     (= puzzle-source canonical-bounty-puzzle-source) {:ok? true :cid canonical-bounty-cid-hex :precomputed? true}
     :else
     (do
       (ensure-clj-sci!)
       (if strict?
         (if (sci-op-method :puzzle-cid-strict)
           (dispatch-sci-op :puzzle-cid-strict [puzzle-source])
           {:ok? false :error :sci-runtime-not-loaded})
         (if (sci-op-method :puzzle-cid)
           {:ok? true :cid (dispatch-sci-op :puzzle-cid [puzzle-source])}
           {:ok? false :error :sci-runtime-not-loaded}))))))

(defn puzzle-cid
  "Computes canonical lowercase 64-char SHA-256 hex CID for a puzzle source."
  [puzzle-source]
  (if (string? puzzle-source)
    (do
      (ensure-clj-sci!)
      (if (sci-op-method :puzzle-cid)
        (dispatch-sci-op :puzzle-cid [puzzle-source])
        (throw (ex-info "SCI/Edamame puzzle runtime not loaded" {:reason :sci-runtime-not-loaded}))))
    (raw-bytes-cid puzzle-source)))

(defn eval-puzzle
  "Evaluates a ChiaLisp-style SCI puzzle cleanly through registered SCI ops, failing closed when unloaded."
  ([puzzle-source solution env-ctx] (eval-puzzle puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (ensure-clj-sci!)
   (if (sci-op-method :eval-puzzle)
     (dispatch-sci-op :eval-puzzle [puzzle-source solution env-ctx opts])
     {:valid? false :error :sci-runtime-not-loaded :conditions [] :steps 0
      :message "SCI/Edamame puzzle runtime not loaded"})))

(defn eval-repl
  "Delegates BIP-053 tiered SCI REPL evaluation to registered SCI ops, failing closed when unloaded."
  [req]
  (ensure-clj-sci!)
  (if (sci-op-method :eval-repl)
    (dispatch-sci-op :eval-repl [req])
    {:ok? false :error :sci-runtime-not-loaded}))

(def sci-direct-verbs
  "CLI/MCP verbs that always require the SCI/Edamame runtime."
  #{"puzzle-eval" "puzzle-hash" "settle" "settle-intent" "release-intent" "spend"})

(defn command-requires-sci?
  "Pure predicate returning true iff `verb` + `params-clj` may invoke SCI/Edamame."
  [verb params-clj]
  (let [v (some-> verb str str/trim str/lower-case)
        has-psrc? (and (map? params-clj)
                       (boolean (some #(let [val (get params-clj %)]
                                         (and (some? val) (not (str/blank? (str val)))))
                                      ["puzzle_source" "puzzle-source" :puzzle_source :puzzle-source])))]
    (cond
      (contains? sci-direct-verbs v) true
      (contains? #{"lock" "lock-intent" "refund" "refund-intent"} v) has-psrc?
      :else false)))

(defn compute-behavior-cid
  "Computes canonical 64-hex SHA-256 behavior CID (`#6`) for string source or structured data/bytes."
  [program]
  (cond
    (string? program) (puzzle-cid program)
    (fressian/bytes? program) (raw-bytes-cid program)
    :else (raw-bytes-cid (fressian/encode-canonical program))))

(defn make-exec-request
  "Constructs a canonical `#9` executor boundary request map pinning `:store-write-authority :none`."
  [{:keys [behavior-cid behavior-source state-ref message env fuel-budget fuel-limit] :as opts}]
  (let [explicit-cid? (contains? opts :behavior-cid)
        cid (if explicit-cid?
              (or (normalize-cid64 behavior-cid) behavior-cid)
              (when (some? behavior-source)
                (if (string? behavior-source)
                  (let [r (try-puzzle-cid behavior-source)] (when (:ok? r) (:cid r)))
                  (compute-behavior-cid behavior-source))))
        raw-b (if (contains? opts :fuel-budget) fuel-budget fuel-limit)
        budget (if (or (contains? opts :fuel-budget) (contains? opts :fuel-limit))
                 (if (integer? raw-b) (long raw-b) raw-b)
                 default-max-steps)]
    {:contract-version executor-contract-version
     :behavior-cid cid
     :behavior-source behavior-source
     :state-ref state-ref
     :message message
     :env (or env {})
     :fuel-budget budget
     :store-write-authority :none}))

(defn exec-error-outcome
  "Builds a fail-closed executor error outcome map with a counted `:fx/diagnose` entry."
  [reason behavior-cid fuel-budget fuel-used extra]
  (let [safe-b (if (integer? fuel-budget) (long fuel-budget) 0)
        diag (merge {:fx/type :fx/diagnose :reason reason :behavior-cid behavior-cid
                     :fuel-budget safe-b :fuel-used fuel-used}
                    extra)]
    (merge {:ok? false :status :error :error reason :failure-type reason
            :behavior-cid behavior-cid :fuel-budget safe-b :fuel-used fuel-used
            :proposal nil :diagnostics [diag]}
           extra)))

(defn validate-exec-request
  "Validates an executor request fail-closed before evaluation."
  [req]
  (cond
    (not (map? req))
    (exec-error-outcome :invalid-exec-request nil 0 0 {:detail "request-not-a-map"})

    (not= :none (:store-write-authority req))
    (exec-error-outcome :store-write-denied (:behavior-cid req) (:fuel-budget req) 0
                        {:detail (str "forbidden-authority:" (pr-str (:store-write-authority req)))})

    (or (not (integer? (:fuel-budget req))) (<= (long (:fuel-budget req)) 0))
    (exec-error-outcome :invalid-fuel-budget (:behavior-cid req) (:fuel-budget req) 0
                        {:detail "fuel-budget-must-be-positive"})

    :else {:ok? true}))

(defn execute-sci-puzzle
  "Executes an untrusted SCI puzzle program behind the `#9` fuel-bounded boundary (lazy-dispatched)."
  [req]
  (let [v (validate-exec-request req)]
    (if-not (:ok? v)
      v
      (if-not (non-blank-str? (:behavior-source req))
        (exec-error-outcome :missing-behavior-source (:behavior-cid req) (long (:fuel-budget req)) 0 {})
        (do
          (ensure-clj-sci!)
          (if (sci-op-method :execute-sci-puzzle)
            (dispatch-sci-op :execute-sci-puzzle [req])
            (exec-error-outcome :sci-runtime-not-loaded (:behavior-cid req) (long (:fuel-budget req)) 0 {})))))))

(defn eval-puzzle-via-boundary
  "Evaluates an SCI puzzle source through the `#9` isolated fuel-bounded executor boundary."
  ([puzzle-source solution env-ctx] (eval-puzzle-via-boundary puzzle-source solution env-ctx nil))
  ([puzzle-source solution env-ctx opts]
   (ensure-clj-sci!)
   (if (sci-op-method :eval-puzzle-via-boundary)
     (dispatch-sci-op :eval-puzzle-via-boundary [puzzle-source solution env-ctx opts])
     {:valid? false :error :sci-runtime-not-loaded :failure-type :sci-runtime-not-loaded
      :steps 0 :behavior-cid (:puzzle-hash env-ctx)})))

(defn commit-executor-outcome
  "Pure runtime commit reducer for an executor boundary outcome (`BIP-037` Wave 5 `#9`)."
  [state outcome]
  (let [proposal (:proposal outcome)
        prop-effects (vec (or (:effects proposal) []))
        bad-eff (first (filter #(contains? forbidden-proposal-effects (or (:op %) (:effect %) (:type %)))
                               prop-effects))
        [committed? err-k fx]
        (cond
          (not (true? (:ok? outcome)))
          (let [reason (or (:failure-type outcome) (:error outcome) :executor-failed)]
            [false reason (vec (or (seq (:diagnostics outcome))
                                   [{:fx/type :fx/diagnose :reason reason :behavior-cid (:behavior-cid outcome)}]))])

          bad-eff
          [false :store-write-denied
           [{:fx/type :fx/diagnose :reason :store-write-denied :behavior-cid (:behavior-cid outcome)
             :detail (str "forbidden-proposal-effect:" (pr-str (or (:op bad-eff) (:effect bad-eff) (:type bad-eff))))}]]

          :else
          [true nil prop-effects])]
    (cond-> {:state (record-diag state (if committed? :executor-ok err-k))
             :committed? committed?
             :proposal (when committed? proposal)
             :effects fx}
      (not committed?) (assoc :error err-k :failure-type err-k))))

;; Tiered SCI REPL & Plugin Bounds, Redaction & Snapshot Sanitization (`BIP-053` / `BIP-056`)

(def ^:const max-sci-source-bytes "Maximum UTF-8 byte length for untrusted SCI REPL source." 16384)
(def ^:const max-sci-output-bytes "Maximum serialized UTF-8 byte length for SCI evaluation output." 65536)
(def ^:private min-eval-ms 50)
(def ^:private max-eval-ms-cap 5000)
(def ^:private default-eval-ms 1500)
(def ^:private min-steps 10)
(def ^:private max-steps-cap 100000)
(def ^:const default-steps "Default SCI fuel step ceiling for REPL and plugin evaluation." 20000)
(def ^:private min-timeout-ms 100)
(def ^:private max-timeout-ms-cap 30000)
(def ^:private default-timeout-ms 10000)
(def ^:private max-error-detail-chars 256)
(def ^:const default-plugin-call-depth "Default maximum nested call depth for metered SCI plugins." 32)
(def ^:private max-plugin-call-depth-cap 32)
(def ^:const default-plugin-alloc-bytes "Default allocation byte ceiling for metered SCI plugins." 524288)
(def ^:private max-plugin-alloc-bytes-cap 1048576)
(def ^:const default-plugin-state-bytes "Default serialized KV state byte ceiling for metered SCI plugins." 262144)
(def ^:private max-plugin-state-bytes-cap 262144)
(def ^:const max-artifact-ro-bytes "Maximum read-only artifact byte bound for `:cap/artifact-ro`." 196608)
(def ^:const max-artifact-ro-timeout-ms "Maximum read-only artifact timeout in ms for `:cap/artifact-ro`." 2000)

(def valid-sci-tiers "Recognized sandboxed SCI REPL capability tiers." #{:readonly :browser-diag :devops-ro :devops-admin})
(def tier-rank "Monotonic numeric privilege rank per SCI REPL capability tier." {:readonly 1 :browser-diag 2 :devops-ro 3 :devops-admin 4})
(def allowed-devops-services "Allowlisted OpenRC service names permitted in DevOps REPL/admin ops." #{"bitecho-infra" "bitecho-validator" "bitecho-faucet" "bitecho-indexer"})
(def ^:private allowed-devops-admin-verbs #{:service-restart :gentoo-emerge-check :gentoo-emerge-sync :gentoo-emerge-update :blob-gc})
(def ^:private allowed-emerge-atoms #{"@world" "net-libs/nodejs" "dev-lang/clojure" "app-misc/ca-certificates" "sys-apps/openrc"})

(def ^:private sensitive-key-patterns
  ["priv" "secret" "seed" "passphrase" "password" "mnemonic" "token"
   "ratchet" "kem-member" "mlkem768-dk" "mldsa65-sk" "x25519-priv"
   "handshake-state" "ephemeral-priv" "offer-nonce" "bearer-token"
   "control-token" "auth-token" "api-key" "keystore" "hmac-salt"
   "session-key" "chain-key" "root-key" "message-key" "archival-keybox"])

(def ^:private pii-snapshot-keys
  #{"ip" "lan-ip" "lan_ip" "host" "hostname" "remote-addr" "remote_addr"
    "socket-addr" "socket_addr" "endpoint" "endpoints" "candidates"})

(defn normalize-op
  "Normalizes an RPC op preserving keyword namespaces (`:mealy/launch` stays `:mealy/launch`)."
  [op]
  (cond
    (keyword? op) op
    (and (string? op) (not (str/blank? op)))
    (let [s (str/trim op)
          s (if (str/starts-with? s ":") (subs s 1) s)
          idx (str/index-of s "/")]
      (if (and idx (pos? idx) (< idx (dec (count s))))
        (keyword (subs s 0 idx) (subs s (inc idx)))
        (keyword s)))
    :else nil))

(defn clamp-long
  "Clamps integer `v` into `[lo hi]`, falling back to `default-val`."
  [v lo hi default-val]
  (let [n (if (integer? v) (long v) (long default-val))]
    (max (long lo) (min (long hi) n))))

(defn clamp-eval-bounds
  "Clamps caller/policy SCI REPL evaluation bounds fail-closed."
  [{:keys [max-eval-ms max-steps max-output-bytes timeout-ms]}]
  {:max-eval-ms (clamp-long max-eval-ms min-eval-ms max-eval-ms-cap default-eval-ms)
   :max-steps (clamp-long max-steps min-steps max-steps-cap default-steps)
   :max-output-bytes (clamp-long max-output-bytes 256 max-sci-output-bytes max-sci-output-bytes)
   :timeout-ms (clamp-long timeout-ms min-timeout-ms max-timeout-ms-cap default-timeout-ms)})

(def ^:private plugin-bound-specs
  [[:max-eval-ms min-eval-ms max-eval-ms-cap default-eval-ms]
   [:max-steps min-steps max-steps-cap default-steps]
   [:max-call-depth 1 max-plugin-call-depth-cap default-plugin-call-depth]
   [:max-alloc-bytes 1024 max-plugin-alloc-bytes-cap default-plugin-alloc-bytes]
   [:max-output-bytes 256 max-sci-output-bytes max-sci-output-bytes]
   [:max-state-bytes 256 max-plugin-state-bytes-cap default-plugin-state-bytes]])

(defn clamp-plugin-bounds
  "Clamps plugin execution bounds strictly within BIP-056 hard ceilings."
  [bounds]
  (let [b (if (map? bounds) bounds {})]
    (into {} (map (fn [[k lo hi d]] [k (clamp-long (get b k) lo hi d)])) plugin-bound-specs)))

(defn sanitize-error-detail
  "Truncates error detail strings safely (`<= max-error-detail-chars`)."
  [s]
  (when (some? s)
    (let [txt (str s)]
      (if (> (count txt) max-error-detail-chars) (subs txt 0 max-error-detail-chars) txt))))

(defn sensitive-key?
  "Returns true if map key `k` matches any secret/key-material pattern."
  [k]
  (let [kn (str/lower-case (if (keyword? k)
                             (if-let [ns-part (namespace k)] (str ns-part "/" (name k)) (name k))
                             (str k)))]
    (boolean (some #(str/includes? kn %) sensitive-key-patterns))))

(defn redact-string-secrets
  "Scrubs hex private/token-like literals and passphrase assignments from free text."
  [s]
  (if-not (string? s)
    ""
    (-> s
        (str/replace #"(?i)(passphrase|password|secret|token|bearer|privkey|seed)[\s:=]+[^\s,}\]\"]+" "$1=[REDACTED]")
        (str/replace #"\b[0-9a-fA-F]{96,}\b" "[REDACTED-HEX]"))))

(defn- walk-sanitize
  [x depth redact-str?]
  (cond
    (> depth 12) "[TRUNCATED-DEPTH]"
    (map? x) (reduce-kv (fn [acc k v] (if (sensitive-key? k) acc (assoc acc k (walk-sanitize v (inc depth) redact-str?)))) {} x)
    (or (vector? x) (seq? x)) (mapv #(walk-sanitize % (inc depth) redact-str?) (take 256 x))
    (set? x) (into #{} (map #(walk-sanitize % (inc depth) redact-str?)) (take 256 x))
    (string? x) (let [s (if redact-str? (redact-string-secrets x) x)]
                  (if (> (count s) 4096) (str (subs s 0 4096) "...[TRUNCATED]") s))
    (or (number? x) (boolean? x) (keyword? x) (nil? x) (symbol? x)) x
    :else (str "<" (type x) ">")))

(defn sanitize-repl-snapshot
  "Recursively strips sensitive keys and binary secrets from a node snapshot (`reduce-kv` sorted-map safe)."
  ([x] (walk-sanitize x 0 false))
  ([x depth] (walk-sanitize x depth false)))

(defn redact-devops-response
  "Recursively sanitizes sensitive map keys and scrubs secret literals from all strings."
  [x]
  (walk-sanitize x 0 true))

(defn sanitize-plugin-snapshot
  "Sanitizes a `:cap/snapshot-ro` snapshot and strips peer IPs/hostnames/endpoints (PII rule)."
  [snapshot]
  (letfn [(strip-pii [v depth]
            (cond
              (> depth 12) "[TRUNCATED-DEPTH]"
              (map? v)
              (reduce-kv (fn [acc k val]
                           (let [ks (str/lower-case (if (keyword? k) (name k) (str k)))]
                             (if (contains? pii-snapshot-keys ks) acc (assoc acc k (strip-pii val (inc depth))))))
                         {} v)
              (or (vector? v) (seq? v)) (mapv #(strip-pii % (inc depth)) v)
              (set? v) (into #{} (map #(strip-pii % (inc depth))) v)
              :else v))]
    (strip-pii (sanitize-repl-snapshot snapshot) 0)))

(defn validate-devops-admin-op
  "Validates a structured `:devops-admin` host-maintenance op map against closed allowlists."
  [op-map]
  (let [verb (when (map? op-map) (normalize-op (:verb op-map)))
        idem (when (map? op-map) (:idempotency-key op-map))
        has-idem? (and (string? idem) (not (str/blank? idem)) (<= (count idem) 128))
        req-idem {:ok? false :error :devops-admin-idempotency-key-required :verb verb}]
    (cond
      (not (map? op-map)) {:ok? false :error :invalid-devops-admin-op}
      (not (contains? allowed-devops-admin-verbs verb)) {:ok? false :error :devops-admin-verb-not-allowed :verb verb}
      :else
      (case verb
        :service-restart
        (let [svc (:service op-map)]
          (cond
            (not (contains? allowed-devops-services svc)) {:ok? false :error :devops-admin-service-not-allowed :service svc}
            (not has-idem?) req-idem
            :else {:ok? true :verb verb :service svc :idempotency-key (str/trim idem) :argv ["/sbin/rc-service" svc "restart"]}))

        :gentoo-emerge-check
        {:ok? true :verb verb :dry-run? true :argv ["/usr/bin/emerge" "--pretend" "--update" "--deep" "--newuse" "@world"]}

        :gentoo-emerge-sync
        (if-not has-idem? req-idem {:ok? true :verb verb :idempotency-key (str/trim idem) :argv ["/usr/bin/emaint" "sync" "--auto"]})

        :gentoo-emerge-update
        (let [dry-run? (if (contains? op-map :dry-run?) (boolean (:dry-run? op-map)) true)
              atom-target (or (:target op-map) "@world")]
          (cond
            (not (contains? allowed-emerge-atoms atom-target)) {:ok? false :error :devops-admin-package-not-allowed :target atom-target}
            (and (not dry-run?) (not has-idem?)) req-idem
            :else {:ok? true :verb verb :target atom-target :dry-run? dry-run?
                   :idempotency-key (when has-idem? (str/trim idem))
                   :argv (into ["/usr/bin/emerge"] (concat (when dry-run? ["--pretend"]) ["--update" "--deep" "--newuse" atom-target]))}))

        :blob-gc
        (let [dry-run? (if (contains? op-map :dry-run?) (boolean (:dry-run? op-map)) true)]
          (if (and (not dry-run?) (not has-idem?))
            req-idem
            {:ok? true :verb verb :max-age-days (clamp-long (:max-age-days op-map) 1 365 30)
             :dry-run? dry-run? :idempotency-key (when has-idem? (str/trim idem))}))

        {:ok? false :error :devops-admin-verb-not-allowed :verb verb}))))

(defn scope-artifact-ro-request
  "Validates a `:cap/artifact-ro` fetch request (CID XOR path, subnet intersection, safe prefix)."
  [operator-artifact-policy caller-authorized-subnets {:keys [cid path subnet max-bytes timeout-ms]}]
  (let [eff-subs (set/intersection (set (or (:allowed-subnets operator-artifact-policy) #{}))
                                   (set (or caller-authorized-subnets #{})))
        prefixes (vec (or (:allowed-prefixes operator-artifact-policy) []))
        has-cid? (some? (normalize-cid64 cid))
        has-path? (non-blank-str? path)
        safe-path? (and (string? path) (not (str/blank? path)) (not (str/starts-with? path "/"))
                        (nil? (re-find #"[\u0000-\u001f\\]" path))
                        (not-any? #(= ".." %) (str/split path #"/")))
        matches-prefix? (fn [pfx]
                          (when (and (string? path) (string? pfx) (not (str/blank? pfx)))
                            (if (str/ends-with? pfx "/")
                              (str/starts-with? path pfx)
                              (or (= path pfx) (str/starts-with? path (str pfx "/"))))))]
    (cond
      (or (and has-cid? has-path?) (and (not has-cid?) (not has-path?)))
      (let [d {:has-cid? has-cid? :has-path? has-path?}]
        {:ok? false :error :plugin-artifact-ro-ambiguous-ref :detail d
         :diagnose (merge {:fx/type :fx/diagnose :reason :plugin-artifact-ro-ambiguous-ref} d)})

      (not (contains? eff-subs subnet))
      {:ok? false :error :plugin-artifact-ro-subnet-denied :detail {:subnet subnet}
       :diagnose {:fx/type :fx/diagnose :reason :plugin-artifact-ro-subnet-denied :subnet subnet}}

      (and has-path? (not safe-path?))
      {:ok? false :error :plugin-artifact-ro-invalid-path :detail {:path path}
       :diagnose {:fx/type :fx/diagnose :reason :plugin-artifact-ro-invalid-path :path path}}

      (and has-path? (or (empty? prefixes) (not (some matches-prefix? prefixes))))
      {:ok? false :error :plugin-artifact-ro-prefix-denied :detail {:path path}
       :diagnose {:fx/type :fx/diagnose :reason :plugin-artifact-ro-prefix-denied :path path}}

      :else
      {:ok? true
       :subnet subnet
       :cid (when has-cid? (normalize-cid64 cid))
       :path (when has-path? path)
       :max-bytes (clamp-long max-bytes 256 max-artifact-ro-bytes max-artifact-ro-bytes)
       :timeout-ms (clamp-long timeout-ms 100 max-artifact-ro-timeout-ms max-artifact-ro-timeout-ms)})))

;; =============================================================================
;; BIP-082-W3b: Declarative Security Flag Registry & Policy Resolvers
;; =============================================================================

(def all-shells "All 4 Bitecho runtime shells." #{:browser :node-light :jvm-light :full-node})
(def light-cli-shells "Node.js and JVM light-node CLI shells." #{:node-light :jvm-light})

(def flag-registry
  "Single `.cljc` registry of canonical security-relevant and operator-safety CLI/config flags."
  (let [cli-full #{:node-light :jvm-light :full-node}
        non-full #{:browser :node-light :jvm-light}
        full-only #{:full-node}
        enforcing {:wired? true :status :enforcing}
        status-only {:wired? true :status :status-only}
        mk (fn [[fl ck t d sh sec extra]]
             (merge {:flag fl :config-key ck :type t :default d :shells sh :security-relevant? sec} extra))]
    (mapv mk
          [["--subnet-id" :subnet-id :string "devnet.bitecho.org" all-shells true]
           ["--subscribe-subnets" :subscribe-subnets :string-list [] non-full false]
           ["--trusted-dac-anchors" :trusted-dac-anchors :string-list #{} all-shells true]
           ["--clear-trusted-dac-anchors" :clear-trusted-dac-anchors :boolean false light-cli-shells true]
           ["--trusted-deploy-authorities" :trusted-deploy-authorities :string-list #{} all-shells true]
           ["--trusted-directory-pubkeys" :trusted-directory-pubkeys :string-list #{} light-cli-shells true]
           ["--pin-version" :pin-version :string nil cli-full true]
           ["--auto-update-pointer" :auto-update-pointer :string nil cli-full true]
           ["--auto-update-interval-ms" :auto-update-interval-ms :long 60000 cli-full true]
           ["--max-epoch-skew" :max-epoch-skew :long 15 non-full true]
           ["--out" :out-file :path nil light-cli-shells false]
           ["--local-only" :local-only :boolean false non-full true]
           ["--state-dir" :state-dir :path nil cli-full false]
           ["--seed-genesis-policy" :seed-genesis-policy :path nil full-only true]
           ["--control-port" :control-port :long 5020 light-cli-shells false]
           ["--mcp-port" :mcp-port :long nil light-cli-shells false]
           ["--mcp-host" :mcp-host :string "127.0.0.1" light-cli-shells true]
           ["--bootstrap" :bootstrap :string "https://bitecho.org/devnet/bootstrap.txt" all-shells false]
           ["--relay-url" :relay-url :string nil non-full false]
           ["--sync-interval-ms" :sync-interval-ms :long 15000 non-full false]
           ["--faucet-url" :faucet-url :string "https://faucet.ingress.bitecho.org" light-cli-shells false]
           ["--invite-code" :invite-code :string nil light-cli-shells false]
           ["--principal-id" :principal-id :string nil all-shells true]
           ["--sig-alg" :sig-alg :string nil all-shells true]
           ["--require-pqc-identity" :require-pqc-identity? :boolean false all-shells true]
           ["--require-pqc" :require-pqc? :boolean false all-shells true]
           ["--require-pqc-validator-qc" :require-pqc-validator-qc? :boolean false full-only true]
           ["--lkg-recovery" :lkg-recovery? :boolean false cli-full true]
           ["--tree-cid" :tree-cid :string nil light-cli-shells false]
           ["--out-dir" :out-dir :string nil light-cli-shells false]
           ["--max-checkout-bytes" :max-checkout-bytes :long 67108864 light-cli-shells true]
           ["--in-dir" :in-dir :path nil light-cli-shells false]
           ["--base-tree-cid" :base-tree-cid :string nil light-cli-shells true]
           ["--patch" :patch :string nil light-cli-shells false]
           ["--patch-file" :patch-file :path nil light-cli-shells false]
           ["--expected-result-tree-cid" :expected-result-tree-cid :string nil light-cli-shells true]
           ["--head-cid" :head-cid :string nil light-cli-shells false]
           ["--reader-pubkey" :reader-pubkey :string nil light-cli-shells true]
           ["--max-snapshots" :max-snapshots :long 256 light-cli-shells true]
           ["--envelope-v2-read" :envelope-v2-read? :boolean true all-shells true]
           ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce? :boolean true all-shells true status-only]
           ["--envelope-v2-pin-persist" :envelope-v2-pin-persist? :boolean false all-shells false {:wired? false :status :deprecated-noop}]
           ["--pre-auth-cookie-enforce" :pre-auth-cookie-enforce? :boolean false full-only true enforcing]
           ["--pre-auth-cookie-force" :pre-auth-cookie-force? :boolean false full-only true enforcing]
           ["--cell-shadow-mode" :cell-shadow-mode :string "active-cutover" full-only true enforcing]
           ["--ephemeral-keystore" :ephemeral-keystore? :boolean false cli-full true enforcing]
           ["--enable-datalog-service-gateway" :enable-datalog-service-gateway? :boolean false full-only true enforcing]
           ["--datalog-service-price-ech" :datalog-service-price-ech :long 100 full-only true enforcing]
           ["--datalog-service-settlement-mode" :datalog-service-settlement-mode :string "burn" full-only true enforcing]
           ["--datalog-service-advertise" :datalog-service-advertise? :boolean false full-only true enforcing]
           ["--enable-vault-dac-issuance" :enable-vault-dac-issuance? :boolean false cli-full true status-only]
           ["--enable-plugin-rpc" :enable-plugin-rpc? :boolean false light-cli-shells true enforcing]
           ["--plugin-allow-describe" :plugin-allow-describe? :boolean false light-cli-shells true enforcing]
           ["--enable-peer-devops-admin" :enable-peer-devops-admin? :boolean false light-cli-shells true enforcing]])))

(def unwired-envelope-v2-pin-flags "All Envelope v2 pin flags are wired (empty unwired set)." #{})
(def registry-flag-names "Vector of flag strings registered in `flag-registry`." (mapv :flag flag-registry))

(defn active-cli-flag-names
  "Returns registered CLI flag names excluding unwired (`:wired? false`) no-op flags."
  []
  (mapv :flag (remove #(false? (:wired? %)) flag-registry)))

(defn- schema-norm-anchor-tok [s]
  (when (some? s)
    (let [t (lower-trim (str s))]
      (when-not (str/blank? t) t))))

(defn parse-anchor-list
  "Parses a CSV or EDN vector/set string (or collection) of pubkey hex strings into a normalized set."
  [raw]
  (cond
    (nil? raw) #{}
    (coll? raw) (into #{} (keep schema-norm-anchor-tok raw))
    (string? raw)
    (let [t (str/trim raw)]
      (if (str/blank? t)
        #{}
        (let [items (if (or (str/starts-with? t "[") (str/starts-with? t "#{"))
                      (let [p (schema-safe-try #(fressian/read-edn-bounded t))]
                        (if (coll? p) p (str/split t #",")))
                      (str/split t #","))]
          (into #{} (keep schema-norm-anchor-tok items)))))
    :else #{}))

(defn parse-trusted-dac-anchors-arg
  "Purely parses `--trusted-dac-anchors` and `--clear-trusted-dac-anchors` from CLI `args`."
  [args]
  (let [argv (vec (or args []))
        clear? (boolean (some #{"--clear-trusted-dac-anchors"} argv))
        idx (first (keep-indexed (fn [i x] (when (= x "--trusted-dac-anchors") i)) argv))
        has-val? (and (some? idx) (< (inc idx) (count argv)))
        raw-val (when has-val? (nth argv (inc idx)))
        empty-arg? (and (some? idx)
                        (or (not has-val?) (str/blank? (str raw-val)) (str/starts-with? (str raw-val) "--")))]
    (cond
      (or clear? empty-arg?) {:action :clear :anchors #{} :provenance :cleared}
      (some? idx) (let [p (parse-anchor-list raw-val)]
                    (if (empty? p)
                      {:action :clear :anchors #{} :provenance :cleared}
                      {:action :set :anchors p :provenance :cli}))
      :else {:action :omit :anchors nil :provenance :omitted})))

(defn reconcile-trusted-dac-anchors
  "Pure Sans-IO startup reconciler for `--trusted-dac-anchors`."
  ([state cli-dac-spec] (reconcile-trusted-dac-anchors state cli-dac-spec nil))
  ([state cli-dac-spec config-anchors]
   (let [persisted (parse-anchor-list (:trusted-dac-anchors state))
         cfg (parse-anchor-list config-anchors)
         inherited (if (seq persisted) persisted cfg)
         set-anchors (fn [st a prov]
                       (-> st (assoc :trusted-dac-anchors a :trusted-dac-anchors-provenance prov)
                           (assoc-in [:account :trusted-dac-anchors] a)))]
     (case (or (:action cli-dac-spec) :omit)
       :set
       (let [a (parse-anchor-list (:anchors cli-dac-spec))]
         {:ok? true :action :set :provenance :cli :anchors a :state (set-anchors state a :cli) :effects []})
       :clear
       (let [cnt (count inherited)
             fx [{:fx/type :fx/diagnose :reason :cleared-trusted-dac-anchors :previous-count cnt :previous (vec (sort inherited))}
                 {:fx/type :fx/emit :op :event :topic :stdout
                  :payload {"event" "cleared-trusted-dac-anchors" "previous_count" cnt "provenance" "cleared"}}]]
         {:ok? true :action :clear :provenance :cleared :anchors #{}
          :state (record-diag (set-anchors state #{} :cleared) :cleared-trusted-dac-anchors) :effects fx})
       (if (seq inherited)
         (let [sa (vec (sort inherited))
               fx [{:fx/type :fx/diagnose :reason :inherited-trusted-dac-anchors :anchors sa :provenance :config
                    :hint "Pass --clear-trusted-dac-anchors or --trusted-dac-anchors \"\" to clear."}
                   {:fx/type :fx/emit :op :event :topic :stdout
                    :payload {"event" "inherited-trusted-dac-anchors" "anchors" sa "provenance" "config"}}]]
           {:ok? true :action :inherit :provenance :config :anchors inherited
            :state (record-diag (set-anchors state inherited :config) :inherited-trusted-dac-anchors) :effects fx})
         {:ok? true :action :default :provenance :default :anchors #{}
          :state (set-anchors state #{} :default) :effects []})))))

(defn build-security-flags-echo
  "Constructs the canonical EDN `:security-flags` echo map required at startup and in `ctl/status` / `/statusz`."
  [opts]
  (let [dac-set (parse-anchor-list (:trusted-dac-anchors opts))
        dep-set (parse-anchor-list (:trusted-deploy-authorities opts))
        def-true #(if (some? (get opts %)) (boolean (get opts %)) true)
        pin-enf? (def-true :envelope-v2-pin-enforce?)
        ck-enf? (boolean (:pre-auth-cookie-enforce? opts))
        ck-frc? (boolean (:pre-auth-cookie-force? opts))
        cs-mode (:cell-shadow-mode opts)
        dm (or (:datalog-service-settlement-mode opts) :burn)]
    (into {:subnet-id (str (or (:subnet-id opts) "devnet.bitecho.org"))
           :trusted-dac-anchors (if (seq dac-set) (vec (sort dac-set)) :none)
           :trusted-dac-anchors-provenance (or (:trusted-dac-anchors-provenance opts) (if (seq dac-set) :config :default))
           :trusted-deploy-authorities (if (seq dep-set) (vec (sort dep-set)) :none)
           :keystore-security-tier (or (:keystore-security-tier opts) :ephemeral-memory)
           :envelope-v2-read? (def-true :envelope-v2-read?)
           :envelope-v2-emit? (def-true :envelope-v2-emit?)
           :envelope-v2-pin-enforce? pin-enf?
           :envelope-v2-pin-status (if pin-enf? :enforcing :disabled)
           :pre-auth-cookie-enforce? ck-enf?
           :pre-auth-cookie-force? ck-frc?
           :pre-auth-cookie-status (cond ck-frc? :forced ck-enf? :enforcing :else :shadow)
           :cell-shadow-mode (if (#{:disabled :shadow-read-only :genesis-reserved :active-cutover} cs-mode) cs-mode :active-cutover)
           :datalog-service-settlement-mode (if (keyword? dm) dm (keyword (lower-trim (str dm))))}
          (concat
           (map (fn [k] [k (when (non-blank-str? (get opts k)) (get opts k))]) [:pin-version :auto-update-pointer :principal-id :sig-alg])
           (map (fn [k] [k (boolean (get opts k))])
                [:subnet-id-overridden? :require-pqc-identity? :require-pqc? :require-pqc-validator-qc? :validator-pqc-qc-ready?])
           (map (fn [[ek k1 k2]] [ek (boolean (or (get opts k1) (get opts k2)))])
                [[:datalog-service-gateway-enabled :enable-datalog-service-gateway? :datalog-service-gateway-enabled]
                 [:vault-dac-issuance-enabled :enable-vault-dac-issuance? :vault-dac-issuance-enabled]
                 [:plugin-rpc-enabled :enable-plugin-rpc? :plugin-rpc-enabled]
                 [:plugin-allow-describe :plugin-allow-describe? :plugin-allow-describe]
                 [:peer-devops-admin-enabled :enable-peer-devops-admin? :peer-devops-admin-enabled]])))))

(def ^:private schema-wire-bool-flags
  [["subnet_id_overridden" :subnet-id-overridden?] ["require_pqc_identity" :require-pqc-identity?]
   ["require_pqc" :require-pqc?] ["require_pqc_validator_qc" :require-pqc-validator-qc?]
   ["validator_pqc_qc_ready" :validator-pqc-qc-ready?] ["datalog_service_gateway_enabled" :datalog-service-gateway-enabled]
   ["vault_dac_issuance_enabled" :vault-dac-issuance-enabled] ["plugin_rpc_enabled" :plugin-rpc-enabled]
   ["plugin_allow_describe" :plugin-allow-describe] ["peer_devops_admin_enabled" :peer-devops-admin-enabled]])

(defn security-flags->wire
  "Serializes a `:security-flags` echo map to canonical snake_case JSON/wire keys."
  [sf]
  (let [echo (if (contains? sf :keystore-security-tier) sf (build-security-flags-echo sf))
        b #(boolean (get echo %))
        b-def-true #(if (contains? echo %) (b %) true)
        dac (:trusted-dac-anchors echo)
        dep (:trusted-deploy-authorities echo)
        pin-enf? (b-def-true :envelope-v2-pin-enforce?)
        ck-enf? (b :pre-auth-cookie-enforce?)
        ck-frc? (b :pre-auth-cookie-force?)]
    (into {"subnet_id" (:subnet-id echo)
           "trusted_dac_anchors" (if (= dac :none) "none" (vec dac))
           "trusted_dac_anchors_provenance" (name (or (:trusted-dac-anchors-provenance echo) :default))
           "trusted_deploy_authorities" (if (= dep :none) "none" (vec dep))
           "keystore_security_tier" (name (or (:keystore-security-tier echo) :ephemeral-memory))
           "env2_read" (b-def-true :envelope-v2-read?)
           "env2_emit" (b-def-true :envelope-v2-emit?)
           "env2_pin_enforce" pin-enf?
           "env2_pin_status" (if pin-enf? "enforcing" "disabled")
           "pre_auth_cookie_enforce" ck-enf?
           "pre_auth_cookie_force" ck-frc?
           "pre_auth_cookie_status" (cond ck-frc? "forced" ck-enf? "enforcing" :else "shadow")
           "cell_shadow_mode" (name (if (#{:disabled :shadow-read-only :genesis-reserved :active-cutover} (:cell-shadow-mode echo))
                                      (:cell-shadow-mode echo) :active-cutover))
           "datalog_service_settlement_mode" (name (or (:datalog-service-settlement-mode echo) :burn))}
          (concat
           (map (fn [[wk ek]] [wk (get echo ek)])
                [["pin_version" :pin-version] ["auto_update_pointer" :auto-update-pointer]
                 ["principal_id" :principal-id] ["sig_alg" :sig-alg]])
           (map (fn [[wk ek]] [wk (b ek)]) schema-wire-bool-flags)))))

(defn format-artifact-get-out-receipt
  "Formats the compact JSON metadata receipt for `artifact-get --out <file>`."
  [resp out-file byte-count]
  (let [cid (kget resp "cid" :cid)
        path (kget resp "path" :path)
        sub (kget resp "subnet_id" :subnet-id)
        seq-num (kget-some resp "seq" :seq)
        nbytes (long0 (or byte-count (kget resp "size_bytes" :size-bytes)))]
    (cond-> {"ok" true "cid" cid "bytes" nbytes "size_bytes" nbytes "out" (str out-file) "out_file" (str out-file)}
      (non-blank-str? path) (assoc "path" path)
      (non-blank-str? sub) (assoc "subnet_id" sub)
      (some? seq-num) (assoc "seq" seq-num))))

(defn parse-bool-flag-value
  "Pure strict parser for `--bool-flag=<val>`: accepts ONLY case/whitespace-insensitive `true` or `false`, else `:invalid`."
  [raw-val]
  (case (lower-trim (str raw-val))
    "true" true
    "false" false
    :invalid))

(def ^:private schema-known-verbs-for-bool-guard
  #{"serve" "ctl" "run" "infra-node" "help" "mcp" "send" "put" "get" "list" "inbox" "wait"
    "connect" "lock" "query" "spend" "transfer" "faucet-claim"})

(defn- schema-parse-strict-bool-flags
  [args bool-specs init-acc err-kw]
  (let [argv (vec (or args []))
        n (count argv)]
    (loop [i 0 acc init-acc]
      (if (>= i n)
        acc
        (let [tok (str (nth argv i))]
          (cond
            (contains? bool-specs tok)
            (let [k (get bool-specs tok)
                  nxt (when (< (inc i) n) (str (nth argv (inc i))))]
              (if (or (nil? nxt) (str/starts-with? nxt "-")
                      (contains? schema-known-verbs-for-bool-guard (lower-trim nxt)))
                (recur (inc i) (assoc acc k true))
                (let [nb (parse-bool-flag-value nxt)]
                  (if (boolean? nb)
                    (recur (+ i 2) (assoc acc k nb))
                    {:ok? false :error err-kw :flag tok :value nxt}))))
            (some #(str/starts-with? tok (str % "=")) (keys bool-specs))
            (let [[flag raw-val] (str/split tok #"=" 2)
                  parsed (parse-bool-flag-value raw-val)]
              (if (= :invalid parsed)
                {:ok? false :error err-kw :flag flag :value raw-val}
                (recur (inc i) (assoc acc (get bool-specs flag) parsed))))
            :else (recur (inc i) acc)))))))

(defn parse-envelope-v2-flags
  "Pure strict parser for `--envelope-v2-read` and `--envelope-v2-pin-enforce` (rejecting retired `--envelope-v2-emit`)."
  [args]
  (if-let [bad (some #(re-matches #"--envelope-v2-emit(?:=.*)?" (str %)) args)]
    {:ok? false :error :envelope-v2-emit-retired :flag "--envelope-v2-emit" :value bad}
    (dissoc (schema-parse-strict-bool-flags
             args
             {"--envelope-v2-read" :envelope-v2-read?
              "--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?
              "--envelope-v2-pin-persist" :deprecated-pin-persist?}
             {:ok? true :envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-enforce? true}
             :invalid-envelope-v2-flag)
            :deprecated-pin-persist?)))

(defn parse-pre-auth-cookie-flags
  "Pure strict CLI parser for `--pre-auth-cookie-enforce` & `--pre-auth-cookie-force`."
  [args]
  (schema-parse-strict-bool-flags
   args {"--pre-auth-cookie-enforce" :pre-auth-cookie-enforce? "--pre-auth-cookie-force" :pre-auth-cookie-force?}
   {:ok? true :pre-auth-cookie-enforce? false :pre-auth-cookie-force? false}
   :invalid-pre-auth-cookie-flag))

(defn- schema-merge-bool-config-override
  [base ovr explicit bool-keys err-kw]
  (let [ovr-m (or ovr {})
        exp-set (set (or explicit #{}))]
    (if-not (map? ovr-m)
      {:ok? false :error err-kw :value ovr-m}
      (if-let [bad-k (first (filter #(and (contains? ovr-m %) (not (boolean? (get ovr-m %)))) bool-keys))]
        {:ok? false :error err-kw :key bad-k :value (get ovr-m bad-k)}
        (reduce (fn [acc k]
                  (if (and (contains? ovr-m k) (not (contains? exp-set k)))
                    (assoc acc k (get ovr-m k))
                    acc))
                base bool-keys)))))

(defn resolve-effective-pre-auth-cookie-policy
  "Resolves CLI flags with optional `:domains :defense` config-pointer override (`CLI > override > OFF`)."
  [cli-flags {:keys [explicit-cli-keys config-pointer-override cookie-secret]}]
  (let [base (merge {:ok? true :pre-auth-cookie-enforce? false :pre-auth-cookie-force? false}
                    (when (map? cli-flags) cli-flags))]
    (if-not (true? (:ok? base))
      base
      (let [res (schema-merge-bool-config-override base config-pointer-override explicit-cli-keys
                                                   [:pre-auth-cookie-enforce? :pre-auth-cookie-force?]
                                                   :invalid-pre-auth-cookie-config-override)]
        (if-not (true? (:ok? res))
          res
          (let [enf? (true? (:pre-auth-cookie-enforce? res))
                frc? (true? (:pre-auth-cookie-force? res))]
            (if (and (or enf? frc?) (not (non-blank-str? cookie-secret)))
              {:ok? false :error :missing-cookie-secret
               :pre-auth-cookie-enforce? false :pre-auth-cookie-force? false :pre-auth-cookie-status :shadow}
              (assoc res :pre-auth-cookie-enforce? enf? :pre-auth-cookie-force? frc?
                     :pre-auth-cookie-status (cond frc? :forced enf? :enforcing :else :shadow)))))))))

(defn resolve-effective-envelope-v2-policy
  "Resolves Envelope v2 CLI flags with optional config-pointer override (`CLI > override > default-ON`)."
  [cli-flags {:keys [explicit-cli-keys config-pointer-override]}]
  (let [base (merge {:ok? true :envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-enforce? true}
                    (when (map? cli-flags) (dissoc cli-flags :envelope-v2-pin-persist?)))]
    (if-not (true? (:ok? base))
      base
      (let [ovr (if (map? config-pointer-override) (dissoc config-pointer-override :envelope-v2-pin-persist?) config-pointer-override)
            res (schema-merge-bool-config-override base ovr explicit-cli-keys
                                                   [:envelope-v2-read? :envelope-v2-emit? :envelope-v2-pin-enforce?]
                                                   :invalid-envelope-v2-config-override)]
        (if-not (true? (:ok? res))
          res
          (let [enf? (true? (:envelope-v2-pin-enforce? res))]
            (if (and enf? (not (true? (:envelope-v2-emit? res))))
              {:ok? false :error :envelope-v2-pin-requires-emit :pin-status :disabled
               :envelope-v2-read? (boolean (:envelope-v2-read? res)) :envelope-v2-emit? false :envelope-v2-pin-enforce? false}
              (assoc res :envelope-v2-pin-enforce? enf? :pin-status (if enf? :enforcing :disabled)))))))))

;; =============================================================================
;; BIP-082-W3b: Declarative CLI Verb Catalog Projections, Tokenizer & Parser
;; =============================================================================

(def supported-cli-verbs-set "Set of all supported CLI verbs." (set supported-cli-verbs))

(def canonical-cli-verbs
  "Canonical sorted vector of the 13 unified CLI verbs."
  ["connect" "ctl" "get" "inbox" "list" "lock" "put" "query" "send" "serve" "spend" "transfer" "wait"])

(def canonical-cli-verbs-set "Set of the 13 canonical CLI verbs." (set canonical-cli-verbs))

(def canonical-top-level-cli-verbs-set
  "Exact set of canonical top-level CLI `argv[0]` verbs accepted by light-node shells."
  (into canonical-cli-verbs-set #{"mcp" "help" "faucet-claim"}))

(defn desugar-group
  "Projects `cli-verb-catalog` entries belonging to `grp` as `{verb {:canonical ... :domain-cmd ...}}`."
  [grp]
  (into {} (keep (fn [[v e]] (when (= grp (:group e)) [v (select-keys e [:canonical :domain-cmd])])) cli-verb-catalog)))

(def verb-alias-desugar-table "Legacy verb alias desugar table projected from `cli-verb-catalog`." (desugar-group :legacy))
(def runner-alias-desugar-table "Runner alias desugar table projected from `cli-verb-catalog`." (desugar-group :runner))

(def all-recognized-cli-verbs-set
  "Union of all legacy verbs, 13 canonical verbs, shell/runner aliases, and domain verbs."
  (into #{} (keep (fn [[v e]] (when (not= :schema-alias (:group e)) v)) cli-verb-catalog)))

(defn- schema-desugar-entry [v]
  (when-let [e (get cli-verb-catalog v)]
    (when-not (contains? #{:canonical :schema-alias} (:group e))
      (select-keys e [:canonical :domain-cmd]))))

(defn split-jsonl-commands
  "Splits text containing one or more JSON objects (possibly concatenated without newlines) into separate JSON strings."
  [text]
  (if (str/blank? text)
    []
    (let [chars (vec text)
          n (count chars)]
      (loop [idx 0 start 0 depth 0 in-str? false esc? false objs []]
        (if (>= idx n)
          (let [tail (str/trim (subs text start n))]
            (if (and (zero? depth) (seq tail)) (conj objs tail) objs))
          (let [ch (nth chars idx)]
            (cond
              esc? (recur (inc idx) start depth in-str? false objs)
              (and in-str? (= ch \\)) (recur (inc idx) start depth in-str? true objs)
              (= ch \") (recur (inc idx) start depth (not in-str?) false objs)
              in-str? (recur (inc idx) start depth in-str? false objs)
              (= ch \{) (recur (inc idx) (if (and (zero? depth) (str/blank? (subs text start idx))) idx start) (inc depth) false false objs)
              (= ch \}) (let [d' (dec depth)]
                          (if (zero? d')
                            (let [cand (str/trim (subs text start (inc idx)))]
                              (recur (inc idx) (inc idx) 0 false false (if (seq cand) (conj objs cand) objs)))
                            (recur (inc idx) start d' false false objs)))
              :else (recur (inc idx) start depth in-str? false objs))))))))

(defn tokenize-cli-string
  "Pure tokenizer for CLI string inputs handling single/double quotes, escapes, and whitespace."
  [s]
  (if (or (nil? s) (str/blank? s))
    []
    (let [chars (vec (str/trim s))
          n (count chars)]
      (loop [idx 0 cur [] q nil toks []]
        (if (>= idx n)
          (if (seq cur) (conj toks (apply str cur)) toks)
          (let [ch (nth chars idx)]
            (cond
              q (cond
                  (= ch q) (recur (inc idx) cur nil toks)
                  (and (= ch \\) (< (inc idx) n) (= (nth chars (inc idx)) q)) (recur (+ idx 2) (conj cur q) q toks)
                  :else (recur (inc idx) (conj cur ch) q toks))
              (or (= ch \") (= ch \')) (recur (inc idx) cur ch toks)
              (contains? #{\space \tab \newline \return} ch)
              (recur (inc idx) [] nil (if (seq cur) (conj toks (apply str cur)) toks))
              :else (recur (inc idx) (conj cur ch) nil toks))))))))

(defn- schema-flag-str [fl] (if (str/starts-with? fl "--") (subs fl 2) fl))
(defn- schema-flag-kw [fl] (keyword (schema-flag-str fl)))
(defn- schema-flag-snake [fl] (str/replace (schema-flag-str fl) "-" "_"))

(defn- schema-cli-flag-val
  [tokens flag default-val]
  (if (map? tokens)
    (or (get tokens (schema-flag-kw flag)) (get tokens (schema-flag-str flag))
        (get tokens (schema-flag-snake flag)) (get tokens flag) default-val)
    (let [eq-pfx (str flag "=")]
      (loop [toks tokens]
        (if (empty? toks)
          default-val
          (let [t (first toks)]
            (cond
              (= t "--") default-val
              (= t flag)
              (let [nxt (second toks)]
                (if (and (seq (rest toks))
                         (or (not (str/starts-with? (str nxt) "--"))
                             (and (= flag "--patch")
                                  (not (contains? ctl-allowed-flags-set (first (str/split (str nxt) #"=" 2)))))))
                  nxt default-val))
              (and (string? t) (str/starts-with? t eq-pfx)) (subs t (count eq-pfx))
              :else (recur (rest toks)))))))))

(defn- schema-parse-ctl-long [v default-val]
  (cond
    (number? v) (if (schema-finite? v) (long #?(:clj v :cljs (- v (rem v 1)))) default-val)
    (string? v) (or (schema-parse-long-10 v) default-val)
    :else default-val))

(defn- schema-cli-long-flag [tokens flag default-val]
  (if-let [v (schema-cli-flag-val tokens flag nil)]
    (schema-parse-ctl-long (str v) default-val)
    default-val))

(defn- schema-explicit-bool-flag
  [tokens flag]
  (if (map? tokens)
    (let [ks [(schema-flag-kw flag) (schema-flag-str flag) (schema-flag-snake flag) flag]
          mk (some #(when (contains? tokens %) %) ks)]
      (when (some? mk)
        (let [v (get tokens mk)]
          (cond (boolean? v) v (string? v) (= "true" (lower-trim v)) :else (boolean v)))))
    (let [v (vec tokens) n (count v) nf (str/lower-case (str flag)) eq (str nf "=")]
      (loop [i 0 acc nil]
        (if (>= i n)
          acc
          (let [t (nth v i) lt (when (string? t) (str/lower-case t))]
            (cond
              (= t "--") acc
              (= lt nf) (recur (inc i) true)
              (and lt (str/starts-with? lt eq)) (recur (inc i) (= "true" (lower-trim (subs t (count eq)))))
              (and lt (contains? value-taking-cli-flags lt)) (recur (+ i 2) acc)
              :else (recur (inc i) acc))))))))

(defn- schema-has-cli-flag?
  [tokens flag]
  (let [nf (str/lower-case (str flag))
        valued? (contains? value-taking-cli-flags nf)]
    (if (map? tokens)
      (let [ks [(schema-flag-kw flag) (schema-flag-str flag) (schema-flag-snake flag) flag]
            mk (some #(when (contains? tokens %) %) ks)]
        (if (nil? mk)
          false
          (let [v (get tokens mk)]
            (cond (boolean? v) v (string? v) (if valued? (not (str/blank? v)) (= "true" (lower-trim v))) :else (boolean v)))))
      (if-not valued?
        (true? (schema-explicit-bool-flag tokens nf))
        (let [v (vec tokens) n (count v) eq (str flag "=")]
          (loop [i 0 acc false]
            (if (>= i n)
              acc
              (let [t (nth v i) lt (when (string? t) (str/lower-case t))]
                (cond
                  (= t "--") acc
                  (or (= t flag) (and (string? t) (str/starts-with? t eq))) (recur (inc i) true)
                  (and lt (contains? value-taking-cli-flags lt)) (recur (+ i 2) acc)
                  :else (recur (inc i) acc))))))))))

(defn- schema-tokens->opts-and-args
  [tokens]
  (loop [rem-toks tokens opts {} args []]
    (if (empty? rem-toks)
      {:opts opts :args args}
      (let [tok (first rem-toks)]
        (cond
          (= tok "--") {:opts opts :args (into args (rest rem-toks))}
          (or (= tok "-h") (= tok "--help")) (recur (rest rem-toks) (assoc opts "help" true) args)
          (str/starts-with? (str tok) "--")
          (let [s (str tok) eq-idx (str/index-of s "=")]
            (if eq-idx
              (recur (rest rem-toks) (assoc opts (subs s 2 eq-idx) (subs s (inc eq-idx))) args)
              (let [has-val? (and (seq (rest rem-toks)) (not (str/starts-with? (str (second rem-toks)) "--")))]
                (recur (if has-val? (drop 2 rem-toks) (rest rem-toks))
                       (assoc opts (subs s 2) (if has-val? (second rem-toks) true)) args))))
          :else (recur (rest rem-toks) opts (conj args tok)))))))

(defn extract-relay-urls
  "Extracts comma-separated or sequential `--relay-urls` tokens into a vector of trimmed non-blank strings."
  [tokens]
  (let [raw (schema-cli-flag-val tokens "--relay-urls" nil)]
    (cond
      (sequential? raw) (vec (remove str/blank? (map #(str/trim (str %)) raw)))
      (non-blank-str? raw) (vec (remove str/blank? (map str/trim (str/split raw #","))))
      :else nil)))

(defn- schema-assoc-relay-pool [m tokens]
  (let [urls (extract-relay-urls tokens)
        q (schema-cli-long-flag tokens "--quorum" nil)]
    (cond-> m (seq urls) (assoc "relay_urls" urls) (some? q) (assoc "quorum" q))))

(def pre-verb-valued-flags
  "Canonical set of valued CLI flags that may appear before a subverb across all Bitecho shells."
  #{"--state-dir" "--control-port" "--port" "--mcp-port" "--mcp-host" "--bootstrap" "--relay-url" "--relay-urls" "--quorum"
    "--subnet-id" "--subnet" "--subscribe-subnets" "--subnets" "--transport" "--proxy" "--timeout-ms" "--max-epoch-skew"
    "--cmd-file" "--events-out" "--session-id" "--session" "--min-seq" "--min-broadcast-seq" "--min-balance"
    "--after-ts" "--ingress-tcp-port" "--p2p-udp-port" "--p2p-ring-peers" "--stun-servers"
    "--trusted-dac-anchors" "--trusted-deploy-authorities" "--turn-server" "--turn-username"
    "--turn-password" "--turn-realm" "--sync-interval-ms" "--price" "--price-max" "--burn" "--burn-fee" "--to" "--from"
    "--callee" "--peer" "--receiver" "--recipient" "--amount" "--text" "--message" "--payload-hex" "--data" "--data-hex"
    "--wait-open-ms" "--until-event" "--path" "--cid" "--file" "--out" "--out-file" "--hex" "--seq" "--authority" "--prefix" "--mode"
    "--media-type" "--mealy-workspace-roots" "--mealy-dev-members" "--slot" "--slot-id" "--nickname" "--domain" "--capability-id" "--capability-type"
    "--price-echo" "--burn-floor" "--dac-id" "--holder" "--holder-pubkey" "--cap" "--max-amount"
    "--allowed-ops" "--ttl-epochs" "--expiry-epoch" "--expires-epoch" "--op" "--nonce" "--holder-privkey-hex"
    "--pin-version" "--auto-update-pointer" "--auto-update-interval-ms" "--deploy-crl-url" "--revoked-deploy-authorities" "--min-config-seq-floor"
    "--deploy-channel" "--deploy-grace-until-epoch" "--max-config-seq-floor-jump" "--max-cache-bytes" "--min-free-disk-bytes" "--min-free-disk-pct"
    "--max-events-log-bytes" "--state-save-warn-ms" "--ctl-warn-ms" "--event-loop-lag-warn-ms" "--snapshot-encode-warn-ms"
    "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--kem-seq"})

(def runner-valued-flags "Valued runner flags stripped from subargs after subverb extraction."
  #{"--state-dir" "--control-port" "--bootstrap"})

(defn extract-subverb-and-args
  "Pure shared extractor returning `{:subverb ... :subargs [...] :pre-args [...]}`."
  [tokens]
  (loop [rem-toks (vec tokens) pre []]
    (if (empty? rem-toks)
      {:subverb nil :subargs [] :pre-args pre}
      (let [tok (first rem-toks) ts (str tok)]
        (cond
          (= ts "--") {:subverb nil :subargs (vec (rest rem-toks)) :pre-args pre}
          (contains? pre-verb-valued-flags tok) (recur (vec (drop 2 rem-toks)) (into pre (take 2 rem-toks)))
          (or (str/starts-with? ts "--") (single-dash-flag-token? ts)) (recur (vec (rest rem-toks)) (conj pre tok))
          :else
          {:subverb tok
           :pre-args pre
           :subargs (loop [in (vec (rest rem-toks)) out []]
                      (if (empty? in)
                        out
                        (let [t (first in)]
                          (cond
                            (= (str t) "--") (into out in)
                            (contains? runner-valued-flags t) (recur (vec (drop 2 in)) out)
                            :else (recur (vec (rest in)) (conj out t))))))})))))

(defn build-cmd-map-from-spec
  "Pure spec-driven CLI argument mapper converting `tokens` into a command map using `spec` from `command-specs`."
  [spec tokens]
  (reduce (fn [acc {:keys [key flags type also-keys]}]
            (let [raw (case type
                        :long (some #(schema-cli-long-flag tokens % nil) flags)
                        :bool (when (some #(schema-has-cli-flag? tokens %) flags) true)
                        :csv (when-let [s (some #(schema-cli-flag-val tokens % nil) flags)]
                               (vec (remove str/blank? (map str/trim (str/split (str s) #",")))))
                        (some #(schema-cli-flag-val tokens % nil) flags))]
              (if (some? raw)
                (reduce (fn [m k] (assoc m k raw)) (assoc acc key raw) also-keys)
                acc)))
          (cond-> {"cmd" (:cmd spec)} (:canonical spec) (assoc "canonical_cmd" (:canonical spec)))
          (:flags spec)))

(defn- schema-extract-cmd-fields
  [tokens init-map specs]
  (reduce (fn [acc spec]
            (let [[out-ks kind & fls]
                  (cond
                    (string? spec) [spec :str (str "--" (str/replace spec "_" "-"))]
                    (keyword? spec) [(name spec) :long (str "--" (str/replace (name spec) "_" "-"))]
                    :else spec)
                  v (case kind
                      (:str :str-nil) (some #(schema-cli-flag-val tokens % nil) fls)
                      :long (some #(schema-cli-long-flag tokens % nil) fls)
                      :bool (when (some #(schema-has-cli-flag? tokens %) fls) true)
                      :ebool (first (keep #(schema-explicit-bool-flag tokens %) fls))
                      :tebool (when (some #(true? (schema-explicit-bool-flag tokens %)) fls) true)
                      :csv (when-let [s (some #(schema-cli-flag-val tokens % nil) fls)]
                             (let [xs (vec (remove str/blank? (map str/trim (str/split (str s) #","))))]
                               (when (seq xs) xs)))
                      :csv-empty (if-let [s (some #(schema-cli-flag-val tokens % nil) fls)]
                                   (mapv str/trim (str/split (str s) #",")) []))]
              (if (or (some? v) (= kind :str-nil))
                (if (vector? out-ks) (reduce #(assoc %1 %2 v) acc out-ks) (assoc acc out-ks v))
                acc)))
          init-map specs))

(defn- schema-subcommand-token [tokens]
  (when (and (seq tokens) (not (str/starts-with? (str (first tokens)) "--")))
    (str (first tokens))))

(defn- schema-match-desugar-rule [input rule]
  (cond
    (vector? rule) (every? #(schema-match-desugar-rule input %) rule)
    (set? rule) (boolean (some #(schema-match-desugar-rule input %) rule))
    (map? input) (let [k (schema-flag-snake rule)]
                   (if (= k "connected") (some? (get input k)) (boolean (get input k))))
    :else (schema-has-cli-flag? input rule)))

(defn- schema-pick-verb [input rules default-verb]
  (or (some (fn [[rule v]] (when (schema-match-desugar-rule input rule) v)) (partition 2 rules))
      default-verb))

(def ^:private schema-canonical-desugar-rules
  {"put"
   {:rules [["--bip-id" "--circle" "--counterexample-edn"] "bip-object"
            ["--bip-id" "--circle"] "bip-consent"
            "--bip-id" "bip-submit"
            #{"--capability-id" "--cap-id"} "capability-publish"
            #{"--slot-id" "--slot"} "storage-put"
            ["--petname" "--remove"] "petname-remove"
            "--petname" "petname-set"
            #{"--nickname" "--name"} "directory-register"
            #{"--child-subnet" "--parent-subnet" "--child-epoch"} "anchor-subnet"
            ["--spend-dac" "--revoke"] "spend-dac-revoke"
            "--spend-dac" "spend-dac-issue"
            ["--dac" "--revoke"] "dac-revoke"
            #{"--tombstone" "--revoke"} "artifact-revoke"
            "--path" "artifact-put"
            #{"--revocation" "--revocation-file"} "dac-revoke"
            #{"--dac-file" "--dac" "--attach"} "dac-attach"]
    :default "artifact-put"}
   "get"
   {:rules ["--bip-id" "bip-status"
            #{"--capability-id" "--cap-id"} "capability-resolve"
            #{"--slot-id" "--slot"} "storage-get"
            "--petname" "petname-resolve"
            [#{"--nickname" "--name"} "--verify"] "directory-verify"
            #{"--nickname" "--name"} "directory-lookup"
            #{"--child-subnet" "--parent-subnet"} "verify-subnet-anchor"
            "--head-cid" "telemetry-reconstruct"
            #{"--path" "--cid"} "artifact-get"
            #{"--sync" "--balance" "--account"} "account"
            "--identity" "identity"
            "--chain-state" "query-chain-state"
            "--domain" "unsupported-cli-flag"]
    :default "status"}
   "list"
   {:rules [#{"--subnets" "--subscribe-subnets"} "subscribe-subnets"
            #{"--capability-type" "--capabilities"} "capability-list"
            "--bounties" "bounties" "--escrows" "escrows"
            #{"--dacs" "--spend-dacs"} "spend-dac-list"
            "--petnames" "petname-list" "--slots" "storage-list"
            "--discover" "discover"]
    :default "artifact-list"}
   "lock" {:rules [#{"--vault" "--vault-id"} "vault-create" "--bounty-id" "bounty-create"] :default "lock-intent"}
   "spend" {:rules ["--bounty-id" "bounty-settle" "--refund" "refund-intent"
                    "--eval-only" "puzzle-eval" "--hash-only" "puzzle-hash"
                    "--vouchers" "submit-vouchers" #{"--spend-dac" "--dac-id"} "spend-dac-spend"
                    #{"--escrow-id" "--intent-id" "--preimage" "--solution"} "release-intent"]
            :default "settle-intent"}
   "connect" {:rules ["--connected" "p2p-channel-state"
                      [#{"--candidates" "--endpoint"} "--answer"] "p2p-answer"
                      #{"--candidates" "--endpoint"} "p2p-offer"
                      ["--leave" #{"--subnet" "--subnet-id" "--subnets"}] "unsubscribe-subnets"
                      #{"--subnet" "--subnet-id" "--subnets"} "subscribe-subnets"
                      "--close" "close" #{"--session-id" "--session"} "accept"
                      #{"--nodes" "--home-nodes"} "register-home-set" "--offer-hash" "rendezvous-accept"
                      #{"--allowlist" "--min-burn" "--auto-accept"} "rendezvous-policy"
                      "--topic" "rendezvous-offer" "--offline" "export-offer"]
              :default "offer"}
   "query" {:rules [#{"--datalog" "--query"} "datalog-query" "--puzzle-hash" "puzzle-hash"
                    "--puzzle-eval" "puzzle-eval" "--discover" "discover"
                    "--protocols" "protocols" "--chain-state" "query-chain-state"
                    "--verify-name" "directory-verify" "--verify-anchor" "verify-subnet-anchor"
                    #{"--capability" "--capability-id"} "capability-resolve" "--help" "help"]
            :default "datalog-query"}
   "inbox" {:rules ["--hex" "import"
                    #{"--payload" "--json" "--file" "--file-content"} "import-poll"
                    [#{"--up-to-seq" "--ack-seq" "--up-to-broadcast-seq"} "--offline"] "export-ack"
                    #{"--up-to-seq" "--ack-seq" "--up-to-broadcast-seq"} "ack"
                    #{"--since-seq" "--since-relay-seq" "--since-broadcast-seq"} "export-poll"]
            :default "inbox"}})

(def ^:private schema-unsupported-get-domain-hint
  "Directory lookup uses 'get --name <domain/nickname>' (or 'get --nickname <n> --domain <d>'); '--domain' alone is not valid for 'get'.")

(defn- schema-parse-dir-nick-dom [tokens include-subnet?]
  (let [raw-nick (some #(schema-cli-flag-val tokens % nil) ["--nickname" "--name"])
        raw-dom (some #(schema-cli-flag-val tokens % nil) (if include-subnet? ["--domain" "--subnet-id" "--subnet"] ["--domain"]))
        trimmed (when (string? raw-nick) (str/replace (str/trim raw-nick) #"^/+|/+$" ""))
        slash (when trimmed (str/index-of trimmed "/"))
        pref? (and slash (pos? slash) (str/includes? (subs trimmed 0 slash) "."))]
    [(if pref? (subs trimmed (inc slash)) trimmed)
     (or raw-dom (when pref? (subs trimmed 0 slash)))]))

(def ^:private schema-cli-arg-specs
  (let [sub-f ["subnet_id" :str "--subnet-id" "--subnet"]
        p2p-f [["session_id" :str "--session-id" "--session"] [["to" "peer"] :str "--to" "--peer" "--callee"]
               "transport" :burn ["candidates" :csv "--candidates" "--endpoint"]]
        ack-f [[["up_to_seq" "ack_seq"] :long "--up-to-seq" "--seq" "--ack-seq"]
               [["up_to_broadcast_seq" "ack_broadcast_seq"] :long "--up-to-broadcast-seq" "--broadcast-seq" "--ack-broadcast-seq"]
               [["to" "session_id"] :str "--to" "--peer" "--session-id" "--session"]]
        bounty-create-f [sub-f "bounty_id"
                         [["target_bip_cid" "bip_id" "bip-cid" "bip_cid"] :str "--bip-cid" "--target-bip-cid" "--bip-id"]
                         [["gross_amount" "amount"] :long "--gross-amount" "--amount"]
                         "maintainer_pubkey" ["claimant" :str "--claimant" "--claimant-pubkey" "--receiver" "--recipient"]
                         "required_keys" :min_traces ["expires_epoch" :long "--expires-epoch" "--timeout-epoch"]
                         ["generalized" :ebool "--generalized"] "scope" "capability_type" :take_bps :builder_bps :auditor_bps :burn]
        bounty-list-f [[["subnet_id" "subnet-id"] :str "--subnet-id" "--subnet"]
                       "status" "scope" "capability_type" "caller_subnet" ["cross_subnet" :ebool "--cross-subnet"]]
        exp-p2p-f [[["session_id" "to"] :str "--session-id" "--session" "--to" "--peer"] "candidates" :burn]
        bip-vote-f [sub-f "bip_id" "circle" :weight "comment" :burn]
        wr-base-f ["file" "release_cid" "genesis_anchor_cid" "lkg_release_cid" "headers_config_cid"]
        wr-pub-f (into wr-base-f [sub-f :seq "relay_url"])]
    {"status" {:relay-pool? true}
     "subscribe-subnets" [["subnets" :csv-empty "--subnets" "--subscribe-subnets" "--subnet-id" "--subnet"]]
     "accept" [["session_id" :str-nil "--session-id" "--session"]]
     "close" [["session_id" :str-nil "--session-id" "--session"]]
     "transfer" {:defaults {"amount" 0 "burn" 500}
                 :fields [[["receiver" "recipient" "to"] :str-nil "--receiver" "--recipient" "--to"] :amount :burn :seq :min_balance]}
     "account" [:balance :seq ["sync" :ebool "--sync"]]
     "sync-account" [:balance :seq]
     "settle-intent" {:defaults {"amount" 0} :fields [[["receiver" "recipient" "to"] :str-nil "--receiver" "--recipient" "--to"] :amount]}
     "lock-intent" [[["receiver" "recipient"] :str "--receiver" "--recipient" "--to"]
                    :amount "deliverable_hash" "puzzle_hash" "puzzle_source"
                    [["expires_epoch" "timeout_epoch"] :long "--timeout-epoch" "--expires-epoch"]
                    [["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"] "bounty_id" :take_bps]
     "release-intent" [[["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]
                       "bounty_id" "preimage" "puzzle_source" "solution" :amount]
     "unsubscribe-subnets" [["subnets" :csv "--subscribe-subnets" "--subnets" "--subnet-id" "--subnet"]]
     "datalog-query" {:relay-pool? true
                      :fields [[["query" "datalog"] :str "--datalog" "--query"] sub-f
                               ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]
                               "relay_url" ["relay_only" :ebool "--relay-only"]
                               ["spend_dac_id" :str "--spend-dac" "--dac-id"] :timeout_ms]}
     "repl" [["session_id" :str "--session-id" "--session"] ["peer" :str "--peer" "--to"] "expr" "req_id"]
     "rpc" [["session_id" :str "--session-id" "--session"] ["peer" :str "--peer" "--to"] "expr" "req_id" "op" "payload"]
     "rpc-policy" ["peer" "allow" "tier" "ttl_ms" ["revoke" :bool "--revoke"]]
     "rpc-respond" {:defaults {"ok" true} :fields [["session_id" :str "--session-id" "--session"] "req_id" "op" ["result" :str "--payload"]]}
     "rpc-responses" ["req_id"]
     "refund-intent" [[["escrow_id" "intent_id"] :str "--intent-id" "--escrow-id"]]
     "escrows" [["sync" :ebool "--sync"]]
     "register-home-set" {:defaults {"price" 0 "burn" 500} :fields [:price ["home_nodes" :csv-empty "--nodes"] :burn :price_max]}
     "broadcast" [["text" :str "--text" "--message"] sub-f :burn :min_balance]
     "rendezvous-offer" [["callee" :str-nil "--callee" "--to"] :burn "topic" "home_node" "text" :min_balance]
     "rendezvous-accept" ["offer_hash" "from"]
     "p2p-offer" p2p-f "p2p-answer" p2p-f
     "dac-attach" ["dac" "dac_file"]
     "dac-revoke" ["revocation" "revocation_file" "dac_id" "agent_pubkey" :revoked_epoch "signature" "anchor_pubkey"]
     "anchor-subnet" [["subnet_id" :str "--subnet-id" "--subnet" "--child-subnet"]
                      ["parent_subnet" :str "--parent-subnet" "--parent"] :child_epoch]
     "epoch-tick" [sub-f :epoch]
     "verify-subnet-anchor" [["subnet_id" :str "--subnet-id" "--subnet" "--child-subnet"]
                             ["parent_subnet" :str "--parent-subnet" "--parent"]
                             "pointer_file" "blob_file" "anchor_file" ["sync" :ebool "--sync"]]
     "retransmit-outbox" [["session_id" :str "--session-id" "--session"]]
     "export-poll" {:now-flag? true :fields [["since_seq" :long "--since-seq" "--since-relay-seq"] :since_broadcast_seq]}
     "export-state" ["out"]
     "import-state" ["state_hex" "sha256" ["in" :str "--in" "--file"]]
     "faucet-claim" ["faucet_url" "invite_code" sub-f]
     "statusz" ["relay_url" "peer" :timeout_ms ["relay_only" :bool "--relay-only"]]
     "export-reveal" ["offer_hash" "from"]
     "export-p2p-offer" exp-p2p-f "export-p2p-answer" exp-p2p-f
     "ack" ack-f
     "export-ack" {:now-flag? true :fields ack-f}
     "storage-get" {:defaults {"slot" "default" "slot_id" "default"}
                    :fields [[["slot" "slot_id"] :str "--slot-id" "--slot"] sub-f
                             [["min_seq" "min_expected_seq"] :long "--min-seq" "--min-expected-seq"]
                             "out_file" ["sync" :ebool "--sync"]]}
     "storage-list" [sub-f ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]]
     "capability-publish" [sub-f ["capability_id" :str "--capability-id" "--cap-id"]
                           ["capability_type" :str "--capability-type" "--type"]
                           ["capability_path" :str "--capability-path" "--path"]
                           ["capability_terms" :str "--capability-terms" "--terms"]
                           ["price_echo" :long "--price-echo" "--price"] :burn_floor :burn "target_cid" :seq "metadata"]
     "capability-resolve" [sub-f ["capability_id" :str "--capability-id" "--cap-id"]
                           ["authority" :str "--authority" "--pubkey"] "path"
                           [["min_seq" "min_expected_seq"] :long "--min-seq" "--min-expected-seq"] ["sync" :ebool "--sync"]]
     "capability-list" [sub-f ["capability_type" :str "--capability-type" "--type"]
                        ["authority" :str "--authority" "--pubkey"] ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]]
     "puzzle-hash" ["puzzle_source"]
     "puzzle-eval" ["puzzle_source" "solution" :amount ["receiver" :str "--receiver" "--recipient" "--to"]
                    "payer" "deliverable_hash" "puzzle_hash" ["timeout_epoch" :long "--timeout-epoch" "--expires-epoch"]
                    :epoch ["intent_id" :str "--intent-id" "--escrow-id"] sub-f]
     "bip-submit" [sub-f "bip_id" "title" "spec_edn" "spec_file" "policy_edn" "defspec_vars"
                   "oracle_receipts_edn" :activate_at_epoch
                   [["invariant-diff-edn" "invariant_diff_edn"] :str "--invariant-diff-edn" "--invariant-diff"]
                   [["jurisdiction-map" "jurisdiction_map"] :str "--jurisdiction-map" "--jurisdiction"]
                   [["human-anchor-sunset" "human_anchor_sunset"] :long "--human-anchor-sunset" "--sunset"] :burn]
     "bip-consent" bip-vote-f
     "bip-object" (conj bip-vote-f "counterexample_edn")
     "bip-status" [sub-f "bip_id" ["sync" :ebool "--sync"]]
     "bounties" bounty-list-f "bounty-list" bounty-list-f
     "bounty-create" bounty-create-f "bounty-publish" bounty-create-f
     "bounty-settle" [sub-f "bounty_id" ["escrow_id" :str "--escrow-id" "--intent-id"]
                      "claim_edn" "claim_file" "builder" "auditor" "patch_cid" "sha256"
                      "deliverable" "deliverable_file" "traces" "traces_file"
                      ["puzzle_source" :str "--puzzle-source" "--predicate-source"]
                      ["claimant" :str "--claimant" "--claimant-pubkey"] :amount :take_bps
                      ["generalized" :ebool "--generalized"] :burn]
     "artifact-put-chunked" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                             :fields [sub-f "path" "file" :chunk_size :concurrency :grace_epochs :max_bytes "relay_url" "owner_pubkey" :seq]}
     "artifact-get-chunked" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                             :fields [sub-f "cid" "path" ["out_file" :str "--out" "--out-file" "--file"]
                                      :chunk_size :concurrency "resume_dir" :max_bytes "relay_url"]}
     "artifact-manifest-verify" ["cid" "file" "owner_pubkey" :max_bytes :grace_epochs]
     "web-release-publish" {:defaults {"subnet_id" "bitecho.org/infra"} :fields (conj wr-pub-f :max_bytes)}
     "web-release-rollback" {:defaults {"subnet_id" "bitecho.org/infra"} :fields wr-pub-f}
     "web-release-verify" (conj wr-base-f :max_bytes)
     "artifact-put" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                     :fields [sub-f "path" "file" [["text" "data"] :str "--text" "--data"]
                              [["hex" "data_hex"] :str "--hex" "--data-hex"] :seq :burn "relay_url"
                              ["authority" :str "--authority" "--pubkey"] "cid" "media_type"]}
     "artifact-get" {:defaults {"subnet_id" "devnet.bitecho.org"} :relay-pool? true
                     :fields [sub-f "path" "cid" ["authority" :str "--authority" "--pubkey"]
                              ["out_file" :str "--out" "--out-file" "--file"] "relay_url"
                              ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"] ["no_sync" :ebool "--no-sync"]]}
     "artifact-list" [sub-f [["prefix" "path"] :str "--prefix" "--path"]
                      ["authority" :str "--authority" "--pubkey"] "relay_url"
                      ["sync" :ebool "--sync"] ["local_only" :ebool "--local-only"]]
     "artifact-revoke" {:defaults {"subnet_id" "devnet.bitecho.org"}
                        :fields [sub-f "path" :seq :burn "relay_url" ["authority" :str "--authority" "--pubkey"]]}
     "telemetry-reconstruct" {:canonical-cmd "get" :fields [sub-f "head_cid" "reader_pubkey" :max_snapshots :key_epoch]}
     "htlc-lock" {:canonical-cmd "lock"
                  :fields ["htlc_id" ["receiver" :str "--receiver" "--recipient" "--to"] :amount "hashlock"
                           ["timelock_epoch" :long "--timelock-epoch" "--timeout-epoch" "--expires-epoch"] "asset_id" "pair_role"]}
     "htlc-claim" {:canonical-cmd "spend" :fields ["htlc_id" ["preimage" :str "--preimage" "--preimage-hex"]]}
     "htlc-refund" {:canonical-cmd "spend" :fields ["htlc_id"]}
     "serve" {:canonical-cmd "serve"}
     "ctl" {:canonical-cmd "ctl"}
     "service" {:canonical-cmd "ctl" :subcommand? true :fields ["peer" ["service_id" :str "--service" "--name"] "op" sub-f ["all" :bool "--all"]]}}))

(defn- schema-eval-cli-arg-spec
  [verb clean-tokens spec now-ms]
  (if (vector? spec)
    (schema-extract-cmd-fields clean-tokens {"cmd" verb} spec)
    (let [{:keys [defaults fields relay-pool? now-flag? canonical-cmd subcommand?]} spec
          now-val (when now-flag?
                    (or (schema-cli-long-flag clean-tokens "--now-ms" nil)
                        (schema-cli-long-flag clean-tokens "--now" nil)
                        (long0 now-ms)))
          sub (when subcommand? (schema-subcommand-token clean-tokens))
          init (cond-> (merge {"cmd" verb} defaults)
                 canonical-cmd (assoc "canonical_cmd" canonical-cmd)
                 now-flag? (assoc "now_ms" now-val)
                 subcommand? (assoc "tokens" (into [verb] (map str clean-tokens)))
                 sub (assoc "subcommand" sub))
          m (schema-extract-cmd-fields clean-tokens init (or fields []))]
      (if relay-pool? (schema-assoc-relay-pool m clean-tokens) m))))

(defn- schema-build-cmd-map-inner
  [verb tokens now-ms]
  (let [clean-tokens (vec (if (and (seq tokens) (= (first tokens) verb)) (rest tokens) tokens))
        fv (fn [& fs] (some #(schema-cli-flag-val clean-tokens % nil) fs))]
    (if-let [arg-spec (get schema-cli-arg-specs verb)]
      (schema-eval-cli-arg-spec verb clean-tokens arg-spec now-ms)
      (case verb
        "inbox"
        (if-let [dv (schema-pick-verb clean-tokens (:rules (get schema-canonical-desugar-rules "inbox")) nil)]
          (assoc (schema-build-cmd-map-inner dv clean-tokens now-ms) "canonical_cmd" "inbox")
          (schema-extract-cmd-fields clean-tokens {"cmd" "inbox"}
                                     [["subnet_id" :str "--subnet-id" "--subnet"] ["peek" :bool "--peek"]]))
        "offer"
        (let [to-val (fv "--to") callee (or (fv "--callee" "--peer") to-val)]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" "offer" "callee" callee
                                 "price" (schema-cli-long-flag clean-tokens "--price" 0)
                                 "burn" (schema-cli-long-flag clean-tokens "--burn" 500)}
                   [["home_node" :str "--home-node"] ["wait_open_ms" :long "--wait-open-ms"] ["min_balance" :long "--min-balance"]])
            to-val (assoc "to" to-val)))
        "send"
        (cond
          (schema-has-cli-flag? clean-tokens "--retransmit")
          (assoc (schema-build-cmd-map-inner "retransmit-outbox" clean-tokens now-ms) "canonical_cmd" "send")
          (schema-has-cli-flag? clean-tokens "--offline")
          (assoc (schema-build-cmd-map-inner "export-send" clean-tokens now-ms) "canonical_cmd" "send")
          (and (some #(schema-has-cli-flag? clean-tokens %) ["--subnet-id" "--subnet"])
               (not-any? #(schema-has-cli-flag? clean-tokens %) ["--to" "--peer" "--session-id" "--session"]))
          (assoc (schema-build-cmd-map-inner "broadcast" clean-tokens now-ms) "canonical_cmd" "send")
          :else
          (let [to (fv "--to" "--peer") sid (or (fv "--session-id" "--session") to) t (fv "--text") msg (fv "--message")]
            (cond-> (schema-extract-cmd-fields
                     clean-tokens {"cmd" "send" "session_id" sid "burn" (schema-cli-long-flag clean-tokens "--burn" 500)}
                     [["payload_hex" :str "--payload-hex"] ["min_balance" :long "--min-balance"]])
              to (assoc "to" to) t (assoc "text" t) msg (assoc "message" msg "text" (or t msg)))))
        "rendezvous-policy"
        (let [allowlist (schema-cli-flag-val clean-tokens "--allowlist" nil)
              auto-acc (schema-cli-flag-val clean-tokens "--auto-accept" nil)
              auto-acc-bool (when (schema-has-cli-flag? clean-tokens "--auto-accept")
                              (not (and auto-acc (re-matches #"(?i)false" auto-acc))))]
          (cond-> (schema-extract-cmd-fields clean-tokens {"cmd" "rendezvous-policy"}
                                             [["min_burn" :long "--min-burn"] ["price" :long "--price"] ["home_node" :str "--home-node"]])
            allowlist (assoc "allowlist" (if (str/includes? allowlist ",") (mapv str/trim (str/split allowlist #",")) [(str/trim allowlist)]))
            (some? auto-acc-bool) (assoc "auto_accept" auto-acc-bool)))
        "p2p-channel-state"
        (let [sid (fv "--session-id" "--session")
              conn-raw (fv "--connected")
              conn? (if (some? conn-raw) (not= (lower-trim (str conn-raw)) "false") (schema-has-cli-flag? clean-tokens "--connected"))]
          (schema-extract-cmd-fields clean-tokens {"cmd" "p2p-channel-state" "session_id" sid "connected" conn?}
                                     [["transport" :str "--transport"] ["error" :str "--error"]]))
        ("petname-set" "petname-remove" "petname-resolve")
        (cond-> {"cmd" verb "petname" (fv "--petname" "--name" "--nickname") "pubkey" (fv "--pubkey")}
          (= verb "petname-set") (assoc "overwrite" (schema-has-cli-flag? clean-tokens "--overwrite")))
        ("directory-verify" "directory-register" "directory-lookup")
        (let [reg? (= verb "directory-register") ver? (= verb "directory-verify")
              [nick dom] (schema-parse-dir-nick-dom clean-tokens (not ver?))]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" verb}
                   (if reg? [["mailbox" :str "--mailbox"] ["prev_pubkey" :str "--prev-pubkey"] ["prev_privkey" :str "--prev-privkey"]]
                       [["directory_pubkey" :str "--directory-pubkey"]]))
            nick (assoc "nickname" nick) dom (assoc "domain" dom) (and dom (not ver?)) (assoc "subnet_id" dom)))
        "wait"
        (let [uv (let [v (schema-cli-flag-val clean-tokens "--until-event" nil)]
                   (when (and (non-blank-str? v) (not (str/starts-with? v "--"))) v))]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" "wait" "timeout_ms" 30000}
                   [["timeout_ms" :long "--timeout-ms" "--timeout"] ["min_seq" :long "--min-seq"]
                    ["min_broadcast_seq" :long "--min-broadcast-seq"] ["cursor" :long "--cursor"]
                    ["subnet_id" :str "--subnet-id" "--subnet"] ["session_id" :str "--session-id" "--session"]
                    ["after_ts" :long "--after-ts"] ["types" :str "--types"] ["block" :bool "--block" "--until-event"]
                    ["peek" :bool "--peek"] ["non_destructive" :bool "--non-destructive"]])
            uv (assoc "until_event" uv)))
        ("import-poll" "import" "import-envelope")
        (let [f (fv "--file")
              pos-arg (first (remove #(str/starts-with? (str %) "-") clean-tokens))
              poll? (= verb "import-poll")
              v (or (if poll? (fv "--json" "--payload") (fv "--hex")) f pos-arg)]
          (cond-> {"cmd" verb (if poll? "file_content" "hex") (or v "")} f (assoc "file" f)))
        "export-offer"
        (let [to (fv "--to" "--callee")]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" "export-offer" "callee" to
                                 "price" (schema-cli-long-flag clean-tokens "--price" 0)
                                 "burn" (schema-cli-long-flag clean-tokens "--burn" 500)}
                   [["epoch" :long "--epoch"] ["home_node" :str "--home-node"]])
            to (assoc "to" to)))
        "export-send"
        (let [to (fv "--to" "--peer" "--session-id" "--session") msg (fv "--message" "--text")]
          (cond-> {"cmd" "export-send" "to" to "message" msg "burn" (schema-cli-long-flag clean-tokens "--burn" 500)}
            to (assoc "session_id" to)))
        "storage-put"
        (let [slot (or (fv "--slot-id" "--slot") "default") data (fv "--data") text (fv "--text" "--message")]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" "storage-put" "slot" slot "slot_id" slot}
                   [["subnet_id" :str "--subnet-id" "--subnet"] ["file" :str "--file"] ["data_hex" :str "--data-hex"]
                    ["seq" :long "--seq"] ["min_seq" :long "--min-seq"] ["out_file" :str "--out" "--out-file"]
                    ["local_only" :ebool "--local-only"] ["mode" :str "--mode"] ["burn" :long "--burn"]])
            (some? data) (assoc "data" data)
            (and (nil? data) (some? text)) (assoc "text" text "data" text)))
        ("put" "get" "list" "lock" "spend" "connect" "query")
        (let [{:keys [rules default]} (get schema-canonical-desugar-rules verb)
              domain-verb (schema-pick-verb clean-tokens rules default)
              [src-fl dst-fl] (when (= verb "query")
                                (case domain-verb
                                  "puzzle-hash" ["--puzzle-hash" "--puzzle-source"]
                                  "puzzle-eval" ["--puzzle-eval" "--puzzle-source"]
                                  "directory-verify" ["--verify-name" "--name"]
                                  nil))
              remapped (if-let [v (when src-fl (schema-cli-flag-val clean-tokens src-fl nil))]
                         (cond-> clean-tokens (not (schema-has-cli-flag? clean-tokens dst-fl)) (into [dst-fl v]))
                         clean-tokens)]
          (cond-> (assoc (schema-build-cmd-map-inner domain-verb remapped now-ms) "canonical_cmd" verb)
            (and (= "get" verb) (= "unsupported-cli-flag" domain-verb))
            (assoc "unsupported_flag" "--domain" "hint" schema-unsupported-get-domain-hint)))
        "wait-event" (assoc (schema-build-cmd-map-inner "wait" clean-tokens now-ms) "canonical_cmd" "wait")
        ("provision-kem-keys" "rotate-kem-keys")
        (let [kem-seq (or (some #(schema-cli-long-flag clean-tokens % nil) ["--kem-seq" "--seq"])
                          (some #(schema-cli-flag-val clean-tokens % nil) ["--kem-seq" "--seq"]))]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" verb "canonical_cmd" "ctl"
                                 "rotate" (or (= verb "rotate-kem-keys") (schema-has-cli-flag? clean-tokens "--rotate"))}
                   [["keystore_passphrase_file" :str "--keystore-passphrase-file"] ["passphrase_file" :str "--passphrase-file"]
                    ["passphrase" :str "--passphrase"] ["subnet_id" :str "--subnet-id" "--subnet"] ["relay_url" :str "--relay-url"]])
            (some? kem-seq) (assoc "kem_seq" (if (integer? kem-seq) (long kem-seq) (str kem-seq)))))
        "vcs"
        (let [sub (schema-subcommand-token clean-tokens)]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" "vcs" "canonical_cmd" "get" "tokens" (into ["vcs"] (map str clean-tokens))}
                   [(into ["tree_cid" :str "--tree-cid"] (when (= sub "fetch") ["--cid"]))
                    ["base_tree_cid" :str "--base-tree-cid"] ["expected_result_tree_cid" :str "--expected-result-tree-cid"]
                    ["out_dir" :str "--out-dir"] ["in_dir" :str "--in-dir"] ["out" :str "--out"]
                    ["patch" :str "--patch"] ["patch_file" :str "--patch-file"] ["path" :str "--path"]
                    ["seq" :str "--seq"] ["burn" :str "--burn"] ["local_only" :tebool "--local-only"]
                    ["sync" :tebool "--sync"] ["max_checkout_bytes" :str "--max-checkout-bytes"] ["subnet_id" :str "--subnet-id" "--subnet"]])
            sub (assoc "subcommand" sub)))
        "plugin"
        (let [sub (schema-subcommand-token clean-tokens)
              adv? (schema-has-cli-flag? clean-tokens "--advertise")
              no-adv? (schema-has-cli-flag? clean-tokens "--no-advertise")]
          (cond-> (schema-extract-cmd-fields
                   clean-tokens {"cmd" "plugin" "canonical_cmd" "ctl" "tokens" (into ["plugin"] (map str clean-tokens))}
                   [["service_id" :str "--name"] ["manifest_file" :str "--file"] ["source_file" :str "--in"]
                    ["manifest_cid" :str "--cid"] ["authority" :str "--authority"] ["pointer_path" :str "--path"]
                    ["local_only" :bool "--local-only"] ["subnet_id" :str "--subnet-id" "--subnet"]
                    ["grant_caps" :str "--mode"] ["price_ech" :str "--price-ech"]
                    ["settlement_mode" :str "--settlement-mode"] ["recipient_principal" :str "--recipient-principal"]])
            sub (assoc "subcommand" sub) adv? (assoc "advertise" true) (and no-adv? (not adv?)) (assoc "advertise" false)))
        (if-let [spec (get command-specs verb)]
          (build-cmd-map-from-spec spec clean-tokens)
          {"cmd" verb})))))

(defn build-cmd-map
  "Pure helper constructing a JSON command map from verb and arg tokens with optional explicit `now-ms` (default `0`)."
  ([verb tokens] (build-cmd-map verb tokens 0))
  ([verb tokens now-ms]
   (let [res (schema-build-cmd-map-inner verb tokens now-ms)]
     (if (and (map? res) (nil? (get res "canonical_cmd"))
              (contains? verb-alias-desugar-table verb) (not (contains? canonical-cli-verbs-set verb)))
       (assoc res "legacy_verb" verb "canonical_cmd" (get-in verb-alias-desugar-table [verb :canonical]))
       res))))

(defn desugar-cli-cmd-map
  "Pure desugaring transformation mapping any command map to `\"cmd\"` + `\"canonical_cmd\"`."
  [cmd-map]
  (let [m (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) (or cmd-map {})))
        raw-verb (lower-trim (str (or (get m "cmd") (get m "verb") "get")))
        table-entry (schema-desugar-entry raw-verb)]
    (cond
      (some? (get m "canonical_cmd")) m
      table-entry (assoc m "cmd" (:domain-cmd table-entry) "canonical_cmd" (:canonical table-entry))
      (contains? canonical-cli-verbs-set raw-verb)
      (let [inferred (if-let [{:keys [rules default]} (get schema-canonical-desugar-rules raw-verb)]
                       (schema-pick-verb m rules default) raw-verb)]
        (cond-> (assoc m "cmd" inferred "canonical_cmd" raw-verb)
          (and (= "get" raw-verb) (= "unsupported-cli-flag" inferred))
          (assoc "unsupported_flag" "--domain" "hint" schema-unsupported-get-domain-hint)))
      :else (assoc m "canonical_cmd" raw-verb))))

(def ^:private schema-verb-help-catalog
  (into {}
        (map (fn [[v summary usage key-flags example canon]]
               [v (cond-> {"summary" summary "usage" usage "key_flags" key-flags "example" example}
                    canon (assoc "canonical_verb" canon))]))
        [["connect" "Open, accept, or close an E2EE peer session or register a home-set."
          "bitecho-light-node connect --callee <pubkey> [--price <n>] [--wait-open-ms <ms>]"
          ["--callee" "--peer" "--session-id" "--price" "--wait-open-ms" "--relay-url"]
          "bitecho-light-node connect --state-dir /tmp/ln --callee <peer-pubkey> --price 10"]
         ["ctl" "Send a control command to a running `serve` daemon via its local loopback control socket."
          "bitecho-light-node ctl --state-dir <dir> <subverb> [flags]"
          ["--state-dir" "--cmd-file" "--timeout-ms" "--out"]
          "bitecho-light-node ctl --state-dir /tmp/ln get"]
         ["get" "Read local node status, identity, account balance, directory entries (--name), or artifacts (pass --path OR --cid, never both)."
          "bitecho-light-node get [--state-dir <dir>] [--path <p> | --cid <c> | --name <domain/nick> | --sync | --no-sync | --local-only]"
          ["--state-dir" "--subnet-id" "--path" "--cid" "--name" "--nickname" "--sync" "--no-sync" "--local-only" "--relay-url"]
          "bitecho-light-node get --state-dir /tmp/ln --sync"]
         ["inbox" "Inspect received direct messages and session inbox entries."
          "bitecho-light-node inbox --state-dir <dir> [--session-id <sid>] [--poll]"
          ["--state-dir" "--session-id" "--poll" "--peek" "--min-seq"]
          "bitecho-light-node inbox --state-dir /tmp/ln --poll"]
         ["list" "List artifacts, subscribed subnets, petnames, storage slots, escrows, or bounties."
          "bitecho-light-node list --state-dir <dir> [--subnet-id <s>] [--prefix <p>]"
          ["--state-dir" "--subnet-id" "--prefix" "--relay-url"]
          "bitecho-light-node list --state-dir /tmp/ln --subnet-id devnet.bitecho.org"]
         ["lock" "Lock ECH funds into a Spend-DAC vault, escrow intent, or bounty."
          "bitecho-light-node lock --state-dir <dir> --amount <ech> [--vault-id <id> | --to <pubkey>]"
          ["--state-dir" "--amount" "--to" "--vault-id" "--max-per-epoch-bps"]
          "bitecho-light-node lock --state-dir /tmp/ln --amount 100 --to <peer-pubkey>"]
         ["put" "Publish signed artifacts, storage blobs, directory entries, petnames, or governance objects."
          "bitecho-light-node put --state-dir <dir> --subnet-id <s> --path <p> [--text <str> | --file <f>]"
          ["--state-dir" "--subnet-id" "--path" "--text" "--file" "--relay-url" "--burn"]
          "bitecho-light-node put --state-dir /tmp/ln --subnet-id devnet.bitecho.org --path hello.txt --text \"hi\""]
         ["query" "Execute a local Datalog query over indexed node state."
          "bitecho-light-node query --state-dir <dir> [--text <edn-query>]"
          ["--state-dir" "--text" "--subnet-id"]
          "bitecho-light-node query --state-dir /tmp/ln"]
         ["send" "Send an E2EE direct message to a session/peer or broadcast to a subnet."
          "bitecho-light-node send --state-dir <dir> (--to <pubkey> | --subnet-id <s>) --text <msg>"
          ["--state-dir" "--to" "--session-id" "--subnet-id" "--text" "--burn" "--relay-url"]
          "bitecho-light-node send --state-dir /tmp/ln --subnet-id bitecho.org/welcome-01 --text \"hello mesh\" --burn 0"]
         ["serve" "Run a persistent light-node daemon with loopback /ctl API, auto-sync, and event streaming."
          "bitecho-light-node serve --state-dir <dir> [--daemon | --foreground | --no-stdio | --keep-alive-eof]"
          ["--state-dir" "--daemon" "--foreground" "--no-stdio" "--keep-alive-eof" "--control-port" "--events-out" "--subscribe-subnets"]
          "bitecho-light-node serve --state-dir /tmp/ln --foreground --events-out /tmp/ln/events.jsonl"]
         ["spend" "Settle, release, or refund an escrow intent or bounty."
          "bitecho-light-node spend --state-dir <dir> [--to <pubkey>] [--amount <ech>]"
          ["--state-dir" "--to" "--amount" "--dac-file" "--spend-dac"]
          "bitecho-light-node spend --state-dir /tmp/ln --to <peer-pubkey> --amount 10"]
         ["transfer" "Transfer ECH directly to a recipient public key."
          "bitecho-light-node transfer --state-dir <dir> --to <pubkey> --amount <ech>"
          ["--state-dir" "--to" "--amount" "--burn" "--spend-dac"]
          "bitecho-light-node transfer --state-dir /tmp/ln --to <peer-pubkey> --amount 50"]
         ["wait" "Wait for or drain actionable node events via daemon /ctl or read-only JSONL file tailing (--events-out)."
          "bitecho-light-node wait --events-out <file> [--timeout-ms <ms>] [--types <csv>] | bitecho-light-node ctl --state-dir <dir> wait --block [--until-event <type>]"
          ["--events-out" "--types" "--block" "--until-event" "--after-ts" "--min-broadcast-seq" "--min-seq" "--cursor" "--subnet-id" "--timeout-ms"]
          "bitecho-light-node wait --events-out /tmp/ln/events.jsonl --timeout-ms 30000 --types broadcast-received"]
         ["faucet-claim" "Claim an onboarding Spend-DAC from the devnet faucet using a single-use invite code."
          "bitecho-light-node faucet-claim --state-dir <dir> --invite-code <code> [--faucet-url <url>] [--subnet-id <s>]"
          ["--state-dir" "--invite-code" "--faucet-url" "--subnet-id" "--bootstrap"]
          "bitecho-light-node faucet-claim --state-dir /tmp/ln --invite-code TRIAL-XXXX --faucet-url https://faucet.ingress.bitecho.org"]
         ["rotate-principal" "Provision or verify the node's ML-DSA-65 (echp1...) post-quantum principal identity in the encrypted keystore and submit the rotation record."
          "bitecho-light-node ctl --state-dir <dir> rotate-principal --keystore-passphrase-file <path> [--epoch <n>] [--subnet-id <s>]"
          ["--state-dir" "--keystore-passphrase-file" "--epoch" "--subnet-id" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln rotate-principal --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["backup-put" "Encrypt and upload an authenticated bitecho.backup/v1 state snapshot to relay self-storage."
          "bitecho-light-node ctl --state-dir <dir> backup-put [--slot <name>] [--subnet-id <s>]"
          ["--state-dir" "--slot" "--subnet-id" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln backup-put --slot default --subnet-id devnet.bitecho.org" "put"]
         ["backup-restore" "Fetch, verify, and decrypt a bitecho.backup/v1 state snapshot into a local state directory."
          "bitecho-light-node ctl --state-dir <dir> backup-restore [--slot <name>] [--subnet-id <s>]"
          ["--state-dir" "--slot" "--subnet-id" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln backup-restore --slot default --subnet-id devnet.bitecho.org" "get"]
         ["identity-migrate" "Migrate a legacy plaintext Ed25519 identity file to an encrypted 0600 keystore.enc.edn."
          "bitecho-light-node ctl --state-dir <dir> identity-migrate --keystore-passphrase-file <path>"
          ["--state-dir" "--keystore-passphrase-file"]
          "bitecho-light-node ctl --state-dir /tmp/ln identity-migrate --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["provision-kem-keys" "Idempotently provision static hybrid X25519+ML-KEM-768 keys in an encrypted keystore.enc.edn (use --rotate for new kem_seq)."
          "bitecho-light-node ctl --state-dir <dir> provision-kem-keys --keystore-passphrase-file <path> [--rotate] [--kem-seq <n>]"
          ["--state-dir" "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--rotate" "--kem-seq"]
          "bitecho-light-node ctl --state-dir /tmp/ln provision-kem-keys --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["rotate-kem-keys" "Rotate static hybrid X25519+ML-KEM-768 keys in an encrypted keystore.enc.edn to the next monotonic kem_seq."
          "bitecho-light-node ctl --state-dir <dir> rotate-kem-keys --keystore-passphrase-file <path> [--kem-seq <n>]"
          ["--state-dir" "--keystore-passphrase-file" "--passphrase-file" "--passphrase" "--kem-seq"]
          "bitecho-light-node ctl --state-dir /tmp/ln rotate-kem-keys --keystore-passphrase-file /tmp/bitecho-passphrase" "ctl"]
         ["statusz" "Query wire-first telemetry, RSS/off-heap memory, and consensus health from a validator/relay."
          "bitecho-light-node ctl --state-dir <dir> statusz [--relay-url <url>]"
          ["--state-dir" "--relay-url" "--relay-only" "--timeout-ms"]
          "bitecho-light-node ctl --state-dir /tmp/ln statusz --relay-url https://ns1.bitecho.org/relay/v1" "get"]
         ["htlc-lock" "Lock ECH funds into an epoch-timelocked consensus HTLC mirrored by Cell-Shadow."
          "bitecho-light-node ctl --state-dir <dir> htlc-lock --htlc-id <id> --receiver <pk> --amount <ech> --hashlock <hex64> --timelock-epoch <ep>"
          ["--state-dir" "--htlc-id" "--receiver" "--amount" "--hashlock" "--timelock-epoch" "--asset-id" "--pair-role"]
          "bitecho-light-node ctl --state-dir /tmp/ln htlc-lock --htlc-id h1 --receiver echp1... --amount 200 --hashlock <sha256-hex> --timelock-epoch 50" "lock"]
         ["htlc-claim" "Claim a locked consensus HTLC before timelock expiry by revealing its 32-byte hex preimage."
          "bitecho-light-node ctl --state-dir <dir> htlc-claim --htlc-id <id> --preimage <hex64>"
          ["--state-dir" "--htlc-id" "--preimage" "--preimage-hex"]
          "bitecho-light-node ctl --state-dir /tmp/ln htlc-claim --htlc-id h1 --preimage <32-byte-hex>" "spend"]
         ["htlc-refund" "Permissionlessly refund an expired consensus HTLC at/after its timelock epoch back to sender."
          "bitecho-light-node ctl --state-dir <dir> htlc-refund --htlc-id <id>"
          ["--state-dir" "--htlc-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln htlc-refund --htlc-id h1" "spend"]
         ["storage-put" "Encrypt and publish personal E2EE storage blobs (application/x-bitecho-e2ee-fressian) under :self-path-owner."
          "bitecho-light-node ctl --state-dir <dir> storage-put --subnet-id <s> [--slot <name>] (--text <str> | --file <f>)"
          ["--state-dir" "--subnet-id" "--slot" "--text" "--file" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln storage-put --subnet-id devnet.bitecho.org --slot hello --file hello.md" "put"]
         ["storage-get" "Fetch and decrypt a personal E2EE storage slot from local state or relay self-storage."
          "bitecho-light-node ctl --state-dir <dir> storage-get --subnet-id <s> [--slot <name>] [--out <file>]"
          ["--state-dir" "--subnet-id" "--slot" "--out" "--relay-url"]
          "bitecho-light-node ctl --state-dir /tmp/ln storage-get --subnet-id devnet.bitecho.org --slot hello" "get"]
         ["storage-list" "List local and known encrypted self-storage slots."
          "bitecho-light-node ctl --state-dir <dir> storage-list [--subnet-id <s>]"
          ["--state-dir" "--subnet-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln storage-list --subnet-id devnet.bitecho.org" "list"]
         ["telemetry-reconstruct" "Reconstruct bounded historical archival telemetry snapshots with signed reader entitlement and PQC witness proof."
          "bitecho-light-node ctl --state-dir <dir> telemetry-reconstruct --subnet-id <s> --head-cid <cid> [--reader-pubkey <pk>] [--max-snapshots <n>]"
          ["--state-dir" "--subnet-id" "--head-cid" "--reader-pubkey" "--max-snapshots"]
          "bitecho-light-node ctl --state-dir /tmp/ln telemetry-reconstruct --subnet-id bitecho.org/observability --head-cid <cid> --max-snapshots 32" "get"]
         ["vcs" "Fetch, import, patch-apply, checkout, or export verified BIP-052 `:vcs/tree` repositories (`fetch`, `import`, `apply`, `checkout`, `export-git`)."
          "bitecho-light-node ctl --state-dir <dir> vcs <checkout|export-git|fetch|import|apply> [--tree-cid <cid>] [--in-dir <dir>] [--base-tree-cid <cid> (--patch <str> | --patch-file <file>)] [--out-dir <dir> | --out <file>] [--subnet-id <s>] [--path <p>] [--max-checkout-bytes <n>]"
          ["--state-dir" "--tree-cid" "--out-dir" "--out" "--in-dir" "--base-tree-cid" "--patch" "--patch-file" "--expected-result-tree-cid" "--max-checkout-bytes" "--subnet-id" "--path" "--local-only"]
          "bitecho-light-node ctl --state-dir /tmp/ln vcs fetch --tree-cid <cid> --subnet-id bitecho.org/dev" "get"]
         ["plugin" "Manage operator-pinned BIP-056 live-loaded SCI RPC plugins (`install`, `enable`, `disable`, `rollback`, `remove`, `list`, `status`)."
          "bitecho-light-node ctl --state-dir <dir> plugin <install|enable|disable|rollback|remove|list|status> [--name <service-id>] [--file <manifest>] [--in <source>] [--cid <cid>] [--authority <pk>] [--subnet-id <subnet>] [--mode <caps-csv>]"
          ["--state-dir" "--name" "--file" "--in" "--cid" "--authority" "--subnet-id" "--mode"]
          "bitecho-light-node ctl --state-dir /tmp/ln plugin list" "ctl"]
         ["repl" "Send an E2EE peer-to-peer sandboxed SCI REPL expression over an active DM session (BIP-053)."
          "bitecho-light-node ctl --state-dir <dir> repl --session-id <sid> [--peer <pk>] --expr <clj> [--req-id <id>]"
          ["--state-dir" "--session-id" "--peer" "--expr" "--req-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln repl --session-id <sid> --expr \"(+ 1 2)\"" "send"]
         ["rpc" "Invoke an E2EE peer-to-peer capability RPC over an active DM session (BIP-053)."
          "bitecho-light-node ctl --state-dir <dir> rpc --session-id <sid> [--peer <pk>] --op <op> [--expr <clj>] [--payload <json>] [--req-id <id>]"
          ["--state-dir" "--session-id" "--peer" "--op" "--expr" "--payload" "--req-id"]
          "bitecho-light-node ctl --state-dir /tmp/ln rpc --session-id <sid> --op sci-eval --expr \"(status)\"" "send"]
         ["rpc-policy" "Grant or revoke peer-specific BIP-053 E2EE RPC/REPL capabilities, tier, and lease TTL."
          "bitecho-light-node ctl --state-dir <dir> rpc-policy --peer <pk> [--allow <ops-csv>] [--tier <tier>] [--ttl-ms <ms>] [--revoke]"
          ["--state-dir" "--peer" "--allow" "--tier" "--ttl-ms" "--revoke"]
          "bitecho-light-node ctl --state-dir /tmp/ln rpc-policy --peer <pk> --allow sci-eval --tier read --ttl-ms 600000" "ctl"]]))

(def public-help-command-flags
  "Canonical public `--help` flag list excluding unwired (`:wired? false`) no-op security flags."
  (let [active-set (set (active-cli-flag-names))
        all-reg-set (set registry-flag-names)]
    (filterv (fn [f]
               (and (not (contains? unwired-envelope-v2-pin-flags f))
                    (or (not (contains? all-reg-set f)) (contains? active-set f))))
             known-command-flags)))

(defn validate-top-level-cli-verb
  "Pure Sans-IO top-level CLI `argv[0]` verb validator accepting ONLY `canonical-top-level-cli-verbs-set`."
  [verb]
  (let [v (lower-trim (str verb))
        canon-list (vec (sort canonical-top-level-cli-verbs-set))]
    (if (contains? canonical-top-level-cli-verbs-set v)
      {:ok? true :verb v}
      (if-let [entry (or (schema-desugar-entry v) (when (= v "daemon") {:canonical "serve" :domain-cmd "serve"}))]
        (let [repl (:canonical entry)
              ctl-alt (if (= v "daemon") "ctl ensure" (str "ctl " v))]
          {:ok? false :error :deprecated-top-level-verb :verb v
           :canonical-replacement repl :ctl-alternative ctl-alt :canonical-verbs canon-list
           :hint (str "Top-level CLI verb '" v "' has been retired. Use canonical '" repl
                      "' (or '" ctl-alt "' against a running 'serve' daemon).")
           :diagnose {:fx/type :fx/diagnose :reason :deprecated-top-level-verb :verb v :canonical-replacement repl}})
        {:ok? false :error :unknown-top-level-verb :verb v :canonical-verbs canon-list
         :hint (str "Unknown top-level CLI verb '" v "'. Valid top-level verbs: " (str/join ", " canon-list) ".")
         :diagnose {:fx/type :fx/diagnose :reason :unknown-top-level-verb :verb v}}))))

(defn public-help-payload
  "Canonical public `--help` payload exposing strictly the 13 canonical CLI verbs + `faucet-claim`."
  ([]
   {"ok" true "help" true
    "usage" "bitecho-light-node <verb> [flags]  (run 'help <verb>' for per-verb usage, flags, and examples)"
    "verbs" canonical-cli-verbs "onboarding_verbs" ["faucet-claim"]
    "modes" ["one-shot" "serve" "ctl" "wait" "mcp"] "flags" public-help-command-flags})
  ([verb]
   (if (or (nil? verb) (str/blank? (str verb)) (= "help" (lower-trim (str verb))))
     (public-help-payload)
     (let [v (lower-trim (str verb))
           cat-e (get cli-verb-catalog v)]
       (if-let [direct (get schema-verb-help-catalog v)]
         (merge {"ok" true "help" true "verb" v} direct)
         (if (and cat-e (not (contains? #{:canonical :legacy :schema-alias :peer-rpc} (:group cat-e))))
           (let [canon (:canonical cat-e)]
             (merge {"ok" true "help" true "verb" v "canonical_verb" canon} (get schema-verb-help-catalog canon)))
           (if-let [alias-e (get verb-alias-desugar-table v)]
             (let [canon (:canonical alias-e)]
               (cond-> (merge {"ok" true "help" true "verb" v "canonical_verb" canon} (get schema-verb-help-catalog canon))
                 (not= "storage-put" v) (assoc "deprecated" true)))
             {"ok" false "help" true "verb" v "error" "unknown-help-verb"
              "verbs" canonical-cli-verbs "onboarding_verbs" ["faucet-claim"]})))))))

(defn verb-alias-diagnostics
  "Returns `{:deprecated? bool :diagnostics [...]}` when `verb` is a deprecated alias."
  [verb]
  (let [entry (get verb-alias-desugar-table verb)]
    (if (and entry (not (contains? canonical-cli-verbs-set verb)))
      {:deprecated? true
       :diagnostics [{:fx/type :fx/diagnose :reason :legacy-verb-used :legacy-verb verb :canonical-verb (:canonical entry)}]}
      {:deprecated? false :diagnostics []})))

(defn help-flag-truthy?
  "Returns true iff `v` represents a truthy `--help` / `-h` flag value (`true`, `\"true\"`, or `\"1\"`)."
  [v]
  (or (true? v) (and (string? v) (contains? #{"true" "1"} (lower-trim v)))))

(def ^:private schema-help-flag-keys ["help" :help "--help" :--help "-h" :-h "h" :h])

(defn help-requested?
  "Returns true iff map `m` (or its nested `\"args\"` / `:args` map) contains a truthy help flag."
  [m]
  (when (map? m)
    (let [nested (kget m "args" :args)]
      (boolean (or (some #(help-flag-truthy? (safe-map-get m %)) schema-help-flag-keys)
                   (and (map? nested) (some #(help-flag-truthy? (safe-map-get nested %)) schema-help-flag-keys)))))))

(defn parse-cli-command
  "Parses a CLI command from string, vector of token strings, or map with optional explicit `now-ms` (default `0`)."
  ([input] (parse-cli-command input 0))
  ([input now-ms]
   (cond
     (map? input)
     (let [raw-v (str (or (safe-map-get input "cmd") (safe-map-get input :cmd)
                          (safe-map-get input "verb") (safe-map-get input :verb)))
           verb (if (str/blank? raw-v) "get" (lower-trim raw-v))]
       (if (contains? all-recognized-cli-verbs-set verb)
         (let [str-map (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) input))
               help? (or (help-requested? input) (help-requested? str-map))
               norm-map (cond-> (assoc str-map "cmd" verb) help? (assoc "help" true))
               {:keys [deprecated? diagnostics]} (verb-alias-diagnostics verb)]
           {:ok? true :verb verb :cmd verb :args []
            :opts (cond-> (dissoc str-map "cmd") help? (assoc "help" true))
            :cmd-map (desugar-cli-cmd-map norm-map) :deprecated? deprecated? :diagnostics diagnostics})
         {:ok? false :error :invalid-verb :verb verb :supported-verbs supported-cli-verbs}))

     (or (string? input) (sequential? input))
     (let [tokens (if (string? input) (tokenize-cli-string input) (vec (map str input)))]
       (if (empty? tokens)
         {:ok? true :verb "get" :cmd "get" :args [] :opts {}
          :cmd-map {"cmd" "status" "canonical_cmd" "get"} :deprecated? false :diagnostics []}
         (let [first-tok (str/lower-case (first tokens))
               verb (if (str/starts-with? first-tok "--")
                      (if-let [nf (first (remove #(str/starts-with? % "--") tokens))] (str/lower-case nf) "get")
                      first-tok)]
           (if (contains? all-recognized-cli-verbs-set verb)
             (let [subargs (if (= first-tok verb) (vec (rest tokens)) tokens)
                   {:keys [opts args]} (schema-tokens->opts-and-args subargs)
                   help? (or (some #{"-h" "--help"} tokens) (help-requested? opts))
                   raw-cmd (cond-> (build-cmd-map verb tokens now-ms) help? (assoc "help" true))
                   {:keys [deprecated? diagnostics]} (verb-alias-diagnostics verb)]
               {:ok? true :verb verb :cmd verb :args args :opts (cond-> opts help? (assoc "help" true))
                :cmd-map (desugar-cli-cmd-map raw-cmd) :deprecated? deprecated? :diagnostics diagnostics})
             {:ok? false :error :invalid-verb :verb verb :supported-verbs supported-cli-verbs}))))

     :else {:ok? false :error :invalid-input :supported-verbs supported-cli-verbs})))

(def default-max-events-log-bytes "Default rotate-1 cap for `--events-out`: 32 MiB." (* 32 1024 1024))

(defn step-events-log-append-model
  "Pure Sans-IO model of atomic rotate-1 append to `--events-out`."
  [fs line max-bytes]
  (let [cap (max 1 (long0 max-bytes default-max-events-log-bytes))
        cur (str (:active-bytes fs))
        ls (str line)]
    (if (and (pos? (count cur)) (> (+ (count cur) (count ls)) cap))
      (let [new-ino (long0 (:next-ino fs) 2)]
        {:fs' {:active-ino new-ino :active-bytes ls :rotated-ino (:active-ino fs) :rotated-bytes cur :next-ino (inc new-ino)}
         :effects [{:fx/type :fx/diagnose :reason :events-log-rotated :rotated-bytes (count cur) :max-bytes cap}]})
      {:fs' (assoc fs :active-bytes (str cur ls)) :effects []})))

(defn step-events-tail-model
  "Pure Sans-IO model of `wait-event` inode-aware tailing across rotate-1 boundaries."
  [fs cursor]
  (let [last-off (max 0 (long0 (:offset cursor)))
        last-ino (:ino cursor)
        active-ino (:active-ino fs)
        active-str (str (:active-bytes fs))
        extract (fn [s off]
                  (if (<= (count s) off)
                    [[] off]
                    (let [slice (subs s off) last-nl (str/last-index-of slice "\n")]
                      (if (nil? last-nl)
                        [[] off]
                        [(->> (str/split-lines (subs slice 0 (inc last-nl))) (map str/trim) (remove str/blank?) vec)
                         (+ off (inc last-nl))]))))]
    (if (and (some? last-ino) (not= last-ino active-ino))
      (let [rot-str (str (:rotated-bytes fs))
            [tail-l _] (if (and (= last-ino (:rotated-ino fs)) (> (count rot-str) last-off)) (extract rot-str last-off) [[] 0])
            [new-l new-off] (extract active-str 0)]
        {:cursor' {:offset new-off :ino active-ino} :lines (into tail-l new-l)})
      (let [[lines new-off] (extract active-str (if (< (count active-str) last-off) 0 last-off))]
        {:cursor' {:offset new-off :ino active-ino} :lines lines}))))

(defn read-lines-with-ino-adapter!
  "Shared cross-platform inode-aware JSONL tail reader across atomic `<path> -> <path>.1` rotations."
  [path cursor {:keys [stat-meta read-lines!]}]
  (let [p (str path) last-off (max 0 (long0 (:offset cursor))) last-ino (:ino cursor)]
    (if-let [cur (stat-meta p)]
      (let [cur-ino (:ino cur) rot-p (str p ".1")]
        (if (and (some? last-ino) (some? cur-ino) (not= last-ino cur-ino))
          (let [rot (stat-meta rot-p)
                tail (if (and rot (= (:ino rot) last-ino) (> (long (:size rot)) last-off)) (:lines (read-lines! rot-p last-off)) [])
                {:keys [lines next-offset]} (read-lines! p 0)]
            {:lines (into (vec tail) lines) :cursor {:offset next-offset :ino cur-ino}})
          (let [{:keys [lines next-offset]} (read-lines! p last-off)]
            {:lines lines :cursor {:offset next-offset :ino cur-ino}})))
      {:lines [] :cursor cursor})))

(defn- schema-est-artifact-ctl-timeout [chunked? cmd-map]
  (let [g #(apply kget cmd-map %&)
        raw-chunks (schema-parse-ctl-long (g "chunks_count" "chunk_count" :chunks-count :chunk-count) nil)
        raw-bytes (or (schema-parse-ctl-long (g "total_bytes" "payload_bytes" "file_bytes" "size_bytes"
                                                :total-bytes :payload-bytes :file-bytes :size-bytes) nil)
                      (when-let [h (g "data_hex" "hex")] (when (string? h) (quot (count h) 2)))
                      (when-let [s (g "data" "text")] (when (string? s) (count s))))
        chunk-sz (max 1 (long0 (schema-parse-ctl-long (g "chunk_size" :chunk-size) nil) 196608))
        est (cond (and raw-chunks (pos? raw-chunks)) raw-chunks
                  (and raw-bytes (pos? raw-bytes)) (quot (+ raw-bytes (dec chunk-sz)) chunk-sz))]
    (cond
      est (if (and (not chunked?) (<= est 1)) 60000 (long (min 1800000 (max 60000 (+ 60000 (* est 5000))))))
      chunked? 300000
      :else 60000)))

(defn compute-ctl-request-timeout-ms
  "Pure helper computing the HTTP control-client timeout (ms) for a `ctl` subverb and command map."
  [subverb cmd-map]
  (let [g #(apply kget cmd-map %&)
        v (str (or subverb (g "cmd" :cmd) ""))
        wait-open-ms (long0 (schema-parse-ctl-long (g "wait_open_ms" "wait-open-ms" :wait-open-ms :wait_open_ms) nil))]
    (cond
      (contains? #{"wait" "wait-event"} v)
      (if (g "block" :block "until_event" "until-event")
        0 (+ 5000 (max 0 (long0 (schema-parse-ctl-long (g "timeout_ms" "timeout-ms" :timeout_ms :timeout-ms) nil) 30000))))
      (and (contains? #{"offer" "connect" "rendezvous-offer"} v) (pos? wait-open-ms))
      (+ 5000 (max 10000 wait-open-ms))
      (contains? #{"artifact-put-chunked" "artifact-get-chunked"} v) (schema-est-artifact-ctl-timeout true cmd-map)
      (contains? #{"put" "artifact-put" "get" "artifact-get"} v) (schema-est-artifact-ctl-timeout false cmd-map)
      :else 10000)))

(defn evaluate-wait-open-outcome
  "Maps ground-truth session state at wait-open completion to a wire response map."
  [base-resp actual-state timed-out?]
  (if (= "open" (str actual-state))
    (assoc (or base-resp {}) "state" "open" "wait_timed_out" false)
    (assoc (or base-resp {}) "state" (or (when (some? actual-state) (str actual-state)) "offered")
           "wait_timed_out" (boolean timed-out?))))

(defn control-channel-unobserved-response
  "Builds error payload when HTTP control channel times out before observing a session outcome."
  [timeout-ms]
  {"ok" false "error" "control-channel-unobserved" "outcome_unobserved" true "timeout_ms" (long0 timeout-ms)
   "message" "Control channel timed out before observing session outcome; inspect `ctl status` for actual session state."})

(defn effective-artifact-domain-verb
  "Resolves CLI alias verbs to their effective domain verb via `desugar-cli-cmd-map`."
  [verb cmd-map]
  (let [v (str (or verb (kget cmd-map "cmd" :cmd) ""))]
    (if (contains? #{"put" "get" "list" "lock" "spend" "connect" "wait-event"} v)
      (str (get (desugar-cli-cmd-map (assoc (or cmd-map {}) "cmd" v)) "cmd" v))
      v)))

(defn enrich-artifact-cmd-map
  "Enriches artifact / DAC CLI command maps via injected platform `io` callbacks."
  ([verb cmd-map io] (enrich-artifact-cmd-map verb cmd-map nil io))
  ([verb cmd-map default-relay-url {:keys [file-exists? read-hex! read-utf8! fetch-relay-pointer-seq]}]
   (let [eff-verb (effective-artifact-domain-verb verb cmd-map)
         read-opt (fn [m k fk]
                    (let [f (get m fk)]
                      (if (and (nil? (get m k)) (non-blank-str? f))
                        (assoc m k (if (and file-exists? read-utf8! (file-exists? f)) (read-utf8! f) "")) m)))
         m1 (if (and (= eff-verb "artifact-put")
                     (not-any? #(some? (get cmd-map %)) ["hex" "data_hex" "text" "data"])
                     (non-blank-str? (get cmd-map "file")))
              (let [f (get cmd-map "file")]
                (if (and file-exists? read-hex! (file-exists? f))
                  (let [h (read-hex! f)] (assoc cmd-map "hex" h "data_hex" h)) cmd-map))
              cmd-map)
         m3 (-> m1 (read-opt "dac" "dac_file") (read-opt "revocation" "revocation_file"))
         art-relay (or (kget m3 "relay_url" "relay-url" :relay-url) default-relay-url)
         sub-id (kget m3 "subnet_id" "subnet-id" :subnet-id)
         local-only? (some #(true? (safe-map-get m3 %)) ["local_only" "local-only" :local-only :local-only?])]
     (if (and fetch-relay-pointer-seq (not local-only?) (contains? #{"artifact-put" "artifact-revoke"} eff-verb)
              (nil? (kget-some m3 "seq" :seq)) (non-blank-str? art-relay))
       (let [ptr-path (kget m3 "path" :path)
             r-seq (if (non-blank-str? sub-id)
                     (try (fetch-relay-pointer-seq art-relay ptr-path sub-id)
                          (catch #?(:clj Throwable :cljs :default) _
                            (fetch-relay-pointer-seq art-relay ptr-path)))
                     (fetch-relay-pointer-seq art-relay ptr-path))]
         (if (and (integer? r-seq) (>= (long r-seq) 0))
           (let [prev (let [v (kget m3 "min_remote_seq" :min-remote-seq)] (if (integer? v) (long v) 0))]
             (assoc m3 "min_remote_seq" (max prev (long r-seq))))
           m3))
       m3))))

;; =============================================================================
;; BIP-082-W3b: Pure Light-Node CLI Argument Parser (Zero Host Env Leak)
;; =============================================================================

(defn extract-flag-value
  "Returns the token immediately following `flag` in `args` (or value after `flag=`), stopping at `--`."
  [args flag default-val]
  (let [v (vec args) n (count v) eq-pfx (str flag "=")]
    (loop [i 0]
      (if (>= i n)
        default-val
        (let [t (nth v i)]
          (cond
            (= t "--") default-val
            (= t flag) (if (and (< (inc i) n) (not= (nth v (inc i)) "--")) (nth v (inc i)) default-val)
            (and (string? t) (str/starts-with? t eq-pfx)) (subs t (count eq-pfx))
            :else (recur (inc i))))))))

(def bool-cli-flags
  "Canonical set of boolean flags recognized by `parse-light-node-args`."
  #{"--help" "-h" "--mcp" "--no-poll" "--keep-alive-eof" "--foreground" "--no-stdio"
    "--daemon" "--autonomous" "--no-auto-sync" "--auto-sync" "--relay-only" "--sync" "--local-only"
    "--no-connect" "--connect" "--no-auto-register-home-set" "--auto-register-home-set"
    "--auto-update-force-http" "--enforce-deploy-quorum" "--reset-network-state"
    "--require-pqc-identity" "--require-pqc" "--turn-force-relay" "--ephemeral-keystore"
    "--envelope-v2-read" "--envelope-v2-pin-enforce" "--envelope-v2-pin-persist"
    "--revoke" "--enable-peer-devops-admin" "--enable-mealy-rpc" "--mealy-allow-unsandboxed"})

(defn validate-bool-flag-values
  "Pure strict validator for `--bool=<val>` tokens before the `--` sentinel."
  [verb tokens]
  (let [norm-verb (if (non-blank-str? verb) (lower-trim verb) "")
        toks (vec (map str (or tokens [])))
        n (count toks)
        invalid (loop [i 0 acc []]
                  (if (>= i n)
                    acc
                    (let [t (nth toks i)]
                      (cond
                        (= t "--") acc
                        (and (str/includes? t "=") (or (str/starts-with? t "--") (single-dash-flag-token? t)))
                        (let [idx (str/index-of t "=")
                              fl (str/lower-case (subs t 0 idx))
                              rv (subs t (inc idx))]
                          (recur (inc i) (if (and (contains? bool-cli-flags fl) (= :invalid (parse-bool-flag-value rv)))
                                           (conj acc t) acc)))
                        (contains? value-taking-cli-flags t) (recur (+ i 2) acc)
                        :else (recur (inc i) acc)))))
        inv-d (vec (distinct invalid))]
    (if (empty? inv-d)
      {:ok? true :verb norm-verb}
      {:ok? false :error :invalid-bool-flag-value :verb norm-verb :invalid-flags inv-d
       :hint (str "Invalid boolean flag value(s) for '" norm-verb "': " (str/join ", " inv-d)
                  ". Boolean flags accept only '=true' or '=false'.")
       :diagnose {:fx/type :fx/diagnose :reason :invalid-bool-flag-value :verb norm-verb :invalid-flags inv-d}})))

(defn has-bool-flag?
  "Returns true iff boolean `flag` resolves to true in `args` before `--` (case-insensitive, last-wins)."
  [args flag]
  (let [v (vec args) n (count v) nf (str/lower-case (str flag)) eq (str nf "=")]
    (loop [i 0 acc false]
      (if (>= i n)
        acc
        (let [t (nth v i) lt (when (string? t) (str/lower-case t))]
          (cond
            (= t "--") acc
            (= lt nf) (recur (inc i) true)
            (and lt (str/starts-with? lt eq))
            (let [p (parse-bool-flag-value (subs t (count eq)))]
              (recur (inc i) (if (boolean? p) p false)))
            (and (string? t) (contains? value-taking-cli-flags t)) (recur (+ i 2) acc)
            :else (recur (inc i) acc)))))))

(defn- schema-non-empty-flag [args flag default-val]
  (or (not-empty (extract-flag-value args flag nil)) default-val))

(defn extract-long-flag
  "Extracts a long integer flag value from `args`, returning `default-val` if absent/invalid."
  [args flag default-val]
  (if-let [v (extract-flag-value args flag nil)]
    (parse-long-safe v default-val)
    default-val))

(defn- schema-env-lookup [env-or-fn k]
  (cond
    (fn? env-or-fn) (env-or-fn k)
    (map? env-or-fn) (safe-map-get env-or-fn k)
    :else nil))

(defn resolve-proxy-url
  "Pure helper resolving proxy URL from explicit flag or injected `env-or-fn` (defaults to `{}`)."
  ([explicit-proxy] (resolve-proxy-url explicit-proxy nil))
  ([explicit-proxy env-or-fn]
   (or (norm-str explicit-proxy)
       (some #(norm-str (schema-env-lookup env-or-fn %))
             ["HTTPS_PROXY" "https_proxy" "HTTP_PROXY" "http_proxy"]))))

(defn resolve-relay-url
  "Pure helper resolving relay URL from explicit flag or injected `BITECHO_RELAY_URL` (defaults to `{}`)."
  ([explicit-relay] (resolve-relay-url explicit-relay nil))
  ([explicit-relay env-or-fn]
   (when-let [cand (or (norm-str explicit-relay) (norm-str (schema-env-lookup env-or-fn "BITECHO_RELAY_URL")))]
     (normalize-relay-base-url cand))))

(defn- schema-csv-pubkey-set-flag [clean-args flag-name]
  (let [pfx (str flag-name "=")
        present? (boolean (some #(or (= % flag-name) (str/starts-with? (str %) pfx)) clean-args))
        raw (extract-flag-value clean-args flag-name nil)
        val (when present?
              (let [t (str/trim (str raw))]
                (if (or (str/blank? t) (= "none" (str/lower-case t)))
                  #{}
                  (set (keep #(when-let [s (norm-str (str %))] (str/lower-case s)) (str/split t #","))))))]
    {:present? present? :value val}))

(defn build-one-shot-cmd-map
  "Constructs a JSON command map from CLI arguments, enriching file flags via injected IO callbacks."
  [verb args {:keys [parse-json file-exists? read-utf8! read-hex!]}]
  (let [first-arg (first args)
        json-args (when (and parse-json (string? first-arg) (str/starts-with? (str/trim first-arg) "{")) (parse-json first-arg))
        raw-map (build-cmd-map verb args)
        cmd (get raw-map "cmd")
        file-arg (extract-flag-value args "--file" nil)
        spec-file (extract-flag-value args "--spec-file" nil)
        claim-file (extract-flag-value args "--claim-file" nil)
        deliv-file (extract-flag-value args "--deliverable-file" nil)
        traces-file (extract-flag-value args "--traces-file" nil)
        exists? #(and % file-exists? (file-exists? %))
        read-s #(when (and % read-utf8!) (read-utf8! %))
        base-map
        (cond-> raw-map
          (and (= cmd "bip-submit") (nil? (get raw-map "spec_edn")) spec-file) (assoc "spec_edn" (read-s spec-file))
          (and (= cmd "bounty-settle") (nil? (get raw-map "claim_edn")) claim-file) (assoc "claim_edn" (read-s claim-file))
          (and (= cmd "bounty-settle") (nil? (get raw-map "deliverable")) (exists? deliv-file)) (assoc "deliverable" (read-s deliv-file))
          (and (= cmd "bounty-settle") (nil? (get raw-map "traces")) (exists? traces-file)) (assoc "traces" (read-s traces-file))
          (and (= cmd "artifact-put") (nil? (get raw-map "hex")) (nil? (get raw-map "text")) (exists? file-arg))
          (into (if-let [h (when read-hex! (read-hex! file-arg))] {"hex" h "data_hex" h} {}))
          (and (= cmd "storage-put") (not-any? #(some? (get raw-map %)) ["data" "text" "data_hex"]) (exists? file-arg))
          (assoc "data" (read-s file-arg))
          (and (= cmd "artifact-manifest-verify") (exists? file-arg)) (assoc "manifest_json" (read-s file-arg))
          (and (contains? #{"web-release-publish" "web-release-rollback" "web-release-verify"} cmd) (exists? file-arg))
          (assoc "release_json" (read-s file-arg))
          (and (= cmd "import-poll") file-arg) (assoc "file_content" (or (read-s file-arg) ""))
          (and (contains? #{"import" "import-envelope"} cmd) (nil? (extract-flag-value args "--hex" nil)) file-arg)
          (assoc "hex" (or (read-s file-arg) ""))
          (and (= cmd "import-state") (nil? (get raw-map "state_hex")) (exists? (or (get raw-map "in") file-arg)))
          (into (let [raw-c (str/trim (str (read-s (or (get raw-map "in") file-arg))))
                      p-in (when (and parse-json (str/starts-with? raw-c "{")) (parse-json raw-c))
                      eh (if (map? p-in) (kget p-in "state_hex" :state_hex) (when-not (str/blank? raw-c) raw-c))
                      es (when (and (map? p-in) (nil? (get raw-map "sha256"))) (kget p-in "sha256" :sha256))]
                  (cond-> {} (string? eh) (assoc "state_hex" eh) (string? es) (assoc "sha256" es)))))]
    (if (map? json-args) (merge base-map json-args {"cmd" (get base-map "cmd")}) base-map)))

(defn keep-alive-on-stdin-eof?
  "Returns true when `serve` should remain alive after STDIN EOF."
  [opts]
  (boolean (or (:keep-alive-eof? opts) (:foreground? opts) (:no-stdio? opts) (non-blank-str? (:cmd-file opts)))))

(def ^:private schema-opt-str-flags
  [[:mcp-host "--mcp-host"] [:cmd-file "--cmd-file"] [:events-out "--events-out"] [:until-event "--until-event"]
   [:cold-root-recovery-cid "--cold-root-recovery-cid"] [:network-genesis-cid "--network-genesis-cid"]
   [:subnet-id "--subnet-id"] [:slot "--slot"] [:principal-id "--principal-id"] [:sig-alg "--sig-alg"]
   [:p2p-ring-peers "--p2p-ring-peers"] [:stun-servers "--stun-servers"]
   [:pin-version "--pin-version"] [:auto-update-pointer "--auto-update-pointer"] [:deploy-crl-url "--deploy-crl-url"]])

(def ^:private schema-opt-long-flags
  [[:mcp-port "--mcp-port"] [:cursor "--cursor"] [:min-seq "--min-seq"] [:min-broadcast-seq "--min-broadcast-seq"]
   [:min-balance "--min-balance"] [:after-ts "--after-ts"] [:max-cache-bytes "--max-cache-bytes"]
   [:min-free-disk-bytes "--min-free-disk-bytes"] [:min-free-disk-pct "--min-free-disk-pct"]
   [:max-events-log-bytes "--max-events-log-bytes"] [:state-save-warn-ms "--state-save-warn-ms"]
   [:ctl-warn-ms "--ctl-warn-ms"] [:event-loop-lag-warn-ms "--event-loop-lag-warn-ms"]
   [:snapshot-encode-warn-ms "--snapshot-encode-warn-ms"] [:timeout-ms "--timeout-ms"]
   [:auto-update-interval-ms "--auto-update-interval-ms"] [:min-config-seq-floor "--min-config-seq-floor"]
   [:deploy-grace-until-epoch "--deploy-grace-until-epoch"] [:max-config-seq-floor-jump "--max-config-seq-floor-jump"]])

(def ^:private schema-opt-true-bool-flags
  [[:no-poll? "--no-poll"] [:relay-only? "--relay-only"] [:lkg-recovery? "--lkg-recovery"]
   [:ephemeral-keystore? "--ephemeral-keystore"] [:reset-network-state? "--reset-network-state"]
   [:require-pqc-identity? "--require-pqc-identity"] [:require-pqc? "--require-pqc"]
   [:auto-update-force-http? "--auto-update-force-http"] [:enforce-deploy-quorum? "--enforce-deploy-quorum"]
   [:enable-peer-devops-admin? "--enable-peer-devops-admin"] [:enable-plugin-rpc? "--enable-plugin-rpc"]
   [:plugin-allow-describe? "--plugin-allow-describe"] [:enable-mealy-rpc? "--enable-mealy-rpc"]
   [:mealy-allow-unsandboxed? "--mealy-allow-unsandboxed"]])

(defn parse-light-node-args
  "Pure declarative light-node CLI argument parser (`BIP-082-W3b`).
   Accepts optional `{:env map :getenv fn :default-state-dir str :build-cmd-map-fn fn :default-verb str}`
   with ZERO host env lookup when `:env` / `:getenv` are omitted."
  ([args] (parse-light-node-args args nil))
  ([args {:keys [env getenv default-state-dir build-cmd-map-fn default-verb]}]
   (let [env-src (or getenv env)
         clean-args (if (= (first args) "light-node") (vec (rest args)) (vec args))
         first-tok (first clean-args)
         top-sub (when (and (string? first-tok) (or (str/starts-with? first-tok "--") (single-dash-flag-token? first-tok)))
                   (extract-subverb-and-args clean-args))
         first-non-flag (if top-sub (:subverb top-sub) first-tok)
         help? (boolean (or (has-bool-flag? clean-args "--help") (has-bool-flag? clean-args "-h") (= first-non-flag "help")))
         help-verb (when help?
                     (if (= first-non-flag "help")
                       (let [sub (:subverb (extract-subverb-and-args (rest (drop-while #(not= % "help") clean-args))))]
                         (when (and (non-blank-str? sub) (not (str/starts-with? sub "-"))) sub))
                       (when (and (non-blank-str? first-non-flag) (not (str/starts-with? first-non-flag "-")) (not= first-non-flag "help"))
                         first-non-flag)))
         mcp? (boolean (or (has-bool-flag? clean-args "--mcp") (= first-non-flag "mcp")))
         verb (cond help? "help" mcp? "mcp" :else (or first-non-flag default-verb "get"))
         ctl? (= verb "ctl")
         serve? (= verb "serve")
         events-out (schema-non-empty-flag clean-args "--events-out" nil)
         wait-file-tail? (and (= verb "wait") (some? events-out))
         serve-daemon? (and serve? (has-bool-flag? clean-args "--daemon"))
         ctl-sub (when ctl? (extract-subverb-and-args (if top-sub (:subargs top-sub) (rest clean-args))))
         ctl-ensure? (and ctl? (= (:subverb ctl-sub) "ensure"))
         one-shot? (not (or help? mcp? ctl? serve? wait-file-tail? ctl-ensure? serve-daemon?))
         autonomous? (has-bool-flag? clean-args "--autonomous")
         auto-sync? (and (not (has-bool-flag? clean-args "--no-auto-sync"))
                         (or (has-bool-flag? clean-args "--auto-sync") serve?))
         auto-reg? (and (not (has-bool-flag? clean-args "--no-auto-register-home-set"))
                        (or (has-bool-flag? clean-args "--auto-register-home-set") (and serve? autonomous?)))
         sync-int (extract-long-flag clean-args "--sync-interval-ms" (when auto-sync? 15000))
         hs-price (extract-long-flag clean-args "--price" (when auto-reg? 10))
         cport (extract-long-flag clean-args "--control-port" (when serve? 5020))
         raw-skew (extract-long-flag clean-args "--max-epoch-skew" nil)
         cmd-file (schema-non-empty-flag clean-args "--cmd-file" nil)
         w-types (when-let [r (schema-non-empty-flag clean-args "--types" nil)]
                   (not-empty (into #{} (comp (map str/trim) (remove str/blank?)) (str/split r #","))))
         w-sid (or (schema-non-empty-flag clean-args "--session-id" nil) (schema-non-empty-flag clean-args "--session" nil))
         transport (case (str/lower-case (schema-non-empty-flag clean-args "--transport" "udp"))
                     "tcp" :tcp "connect" :connect :udp)
         in-tcp (extract-long-flag clean-args "--ingress-tcp-port" nil)
         p2p-udp (extract-long-flag clean-args "--p2p-udp-port" nil)
         proxy-url (resolve-proxy-url (schema-non-empty-flag clean-args "--proxy" nil) env-src)
         rev-auths (schema-csv-pubkey-set-flag clean-args "--revoked-deploy-authorities")
         dep-auths (schema-csv-pubkey-set-flag clean-args "--trusted-deploy-authorities")
         dir-pks (schema-csv-pubkey-set-flag clean-args "--trusted-directory-pubkeys")
         dep-chan (when-let [rc (norm-str (extract-flag-value clean-args "--deploy-channel" nil))]
                    (#{:canary :active :root} (keyword (lower-trim rc))))
         relay-urls (when-let [ru (seq (extract-relay-urls clean-args))]
                      (vec (keep normalize-valid-relay-url ru)))
         relay-url (resolve-relay-url (or (schema-non-empty-flag clean-args "--relay-url" nil) (first relay-urls)) env-src)
         subnet-id (schema-non-empty-flag clean-args "--subnet-id" nil)
         sub-subnets (or (extract-flag-value clean-args "--subscribe-subnets" nil) (extract-flag-value clean-args "--subnets" nil))
         kp-file (or (schema-non-empty-flag clean-args "--keystore-passphrase-file" nil)
                     (schema-non-empty-flag clean-args "--passphrase-file" nil))
         env2-flags (parse-envelope-v2-flags clean-args)
         dac-spec (parse-trusted-dac-anchors-arg clean-args)
         dac-anchors (when (= :set (:action dac-spec))
                       (set (map #(or (normalize-principal-or-spki-hex %) %) (:anchors dac-spec))))
         t-srv (schema-non-empty-flag clean-args "--turn-server" nil)
         t-usr (schema-non-empty-flag clean-args "--turn-username" nil)
         t-pwd (schema-non-empty-flag clean-args "--turn-password" nil)
         t-rlm (schema-non-empty-flag clean-args "--turn-realm" nil)
         t-frc? (has-bool-flag? clean-args "--turn-force-relay")
         turn-cfg (when (or t-srv t-usr t-pwd t-rlm t-frc?)
                    (let [[h p] (when t-srv (str/split t-srv #":" 2))]
                      {:server-host (or h "127.0.0.1") :server-port (if (seq p) (parse-long-safe p 3478) 3478)
                       :username t-usr :password t-pwd :realm t-rlm :force-relay? t-frc?}))
         csv-vec (fn [fl] (when-let [r (schema-non-empty-flag clean-args fl nil)]
                            (not-empty (vec (remove str/blank? (map str/trim (str/split r #",")))))))
         m-roots (csv-vec "--mealy-workspace-roots")
         m-devs (csv-vec "--mealy-dev-members")
         top-chk (when-not (or help? mcp?) (validate-top-level-cli-verb verb))
         bad-top? (and (map? top-chk) (false? (:ok? top-chk)))
         base-mode (cond help? :help mcp? :mcp (or ctl-ensure? serve-daemon?) :daemon
                         ctl? :ctl serve? :serve wait-file-tail? :wait-event :else :one-shot)
         fl-chk (when (and (not bad-top?) (contains? #{:serve :mcp :wait-event :daemon} base-mode))
                  (validate-ctl-flags (or verb (name base-mode)) clean-args))
         bad-fl? (and (map? fl-chk) (false? (:ok? fl-chk)))
         b-chk (when (and (not help?) (not bad-top?) (not bad-fl?))
                 (validate-bool-flag-values (or verb (name base-mode)) clean-args))
         bad-b? (and (map? b-chk) (false? (:ok? b-chk)))
         bad-e2? (and (not help?) (not bad-top?) (not bad-fl?) (not bad-b?) (false? (:ok? env2-flags)))
         connect? (cond (has-bool-flag? clean-args "--no-connect") false (has-bool-flag? clean-args "--connect") true :else nil)
         base (-> {:mode (if (or bad-top? bad-fl? bad-b? bad-e2?) :invalid-cli-flags base-mode)
                   :verb verb
                   :state-dir (schema-non-empty-flag clean-args "--state-dir" default-state-dir)
                   :bootstrap (schema-non-empty-flag clean-args "--bootstrap" "https://bitecho.org/devnet/bootstrap.txt")
                   :autonomous? autonomous?
                   :auto-sync? (boolean auto-sync?)
                   :auto-register-home-set? (boolean auto-reg?)
                   :keep-alive-eof? (has-bool-flag? clean-args "--keep-alive-eof")
                   :foreground? (has-bool-flag? clean-args "--foreground")
                   :no-stdio? (has-bool-flag? clean-args "--no-stdio")
                   :transport transport
                   :sync? (has-bool-flag? clean-args "--sync")
                   :trusted-dac-anchors-spec dac-spec
                   :envelope-v2-read? (boolean (:envelope-v2-read? env2-flags))
                   :envelope-v2-emit? (boolean (:envelope-v2-emit? env2-flags))
                   :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? env2-flags))
                   :envelope-v2-explicit-cli-keys
                   (into #{} (keep (fn [[fl k]]
                                     (when (some #(or (= % fl) (str/starts-with? (str %) (str fl "="))) clean-args) k)))
                         [["--envelope-v2-read" :envelope-v2-read?] ["--envelope-v2-pin-enforce" :envelope-v2-pin-enforce?]])
                   :cmd-map (let [m (when (and one-shot? (not bad-top?))
                                      ((or build-cmd-map-fn build-cmd-map)
                                       verb
                                       (if (and (string? first-tok) (str/starts-with? first-tok "--"))
                                         (:subargs (extract-subverb-and-args clean-args))
                                         (rest clean-args))))]
                              (cond-> m (and subnet-id (nil? (get m "subnet_id"))) (assoc "subnet_id" subnet-id)))}
                  (as-> m (reduce (fn [a [k fl]] (if-let [v (schema-non-empty-flag clean-args fl nil)] (assoc a k v) a)) m schema-opt-str-flags))
                  (as-> m (reduce (fn [a [k fl]] (let [v (extract-long-flag clean-args fl nil)] (if (some? v) (assoc a k v) a))) m schema-opt-long-flags))
                  (as-> m (reduce (fn [a [k fl]] (if (has-bool-flag? clean-args fl) (assoc a k true) a)) m schema-opt-true-bool-flags)))]
     (cond-> base
       help-verb (assoc :help-verb help-verb)
       bad-top? (assoc :cli-flag-error
                       (cond-> {"ok" false "error" (name (:error top-chk)) "verb" (:verb top-chk)
                                "canonical_verbs" (:canonical-verbs top-chk) "hint" (:hint top-chk)
                                "diagnose" (name (:error top-chk))}
                         (:canonical-replacement top-chk)
                         (assoc "canonical_replacement" (:canonical-replacement top-chk)
                                "replacement" (:canonical-replacement top-chk)
                                "ctl_alternative" (:ctl-alternative top-chk))))
       bad-fl? (assoc :cli-flag-error {"ok" false "error" "unknown-cli-flag" "verb" (:verb fl-chk)
                                       "unknown_flags" (:unknown-flags fl-chk) "valid_flags" (:valid-flags fl-chk) "hint" (:hint fl-chk)})
       bad-b? (assoc :cli-flag-error {"ok" false "error" "invalid-bool-flag-value" "verb" (:verb b-chk)
                                      "invalid_flags" (:invalid-flags b-chk) "hint" (:hint b-chk)})
       bad-e2? (assoc :cli-flag-error {"ok" false "error" "invalid-envelope-v2-flag" "verb" (or verb (name base-mode))
                                       "flag" (:flag env2-flags) "value" (:value env2-flags)
                                       "hint" (str "Invalid Envelope v2 flag value for " (:flag env2-flags) ": " (pr-str (:value env2-flags)))})
       (false? (:ok? env2-flags)) (assoc :envelope-v2-flag-error env2-flags)
       cport (assoc :control-port cport)
       raw-skew (assoc :max-epoch-skew (max 1 (long raw-skew)))
       (or ctl-ensure? serve-daemon?) (assoc :daemon-action (if serve-daemon? "start" "ensure")
                                             :daemon-args (if ctl-ensure? (or (:subargs ctl-sub) []) [])
                                             :raw-args clean-args)
       ctl? (assoc :ctl-subverb (:subverb ctl-sub)
                   :ctl-pre-args (vec (concat (or (:pre-args top-sub) []) (or (:pre-args ctl-sub) [])))
                   :ctl-args (or (:subargs ctl-sub) [])
                   :ctl-from-cmd-file? (boolean (and (nil? (:subverb ctl-sub)) (non-blank-str? cmd-file))))
       one-shot? (assoc :cli-args (if top-sub (vec (concat (or (:pre-args top-sub) []) (or (:subargs top-sub) []))) (vec (rest clean-args))))
       sync-int (assoc :sync-interval-ms sync-int)
       hs-price (assoc :home-set-price hs-price)
       w-types (assoc :types w-types)
       w-sid (assoc :session-id w-sid)
       (some? sub-subnets) (assoc :subscribe-subnets sub-subnets)
       kp-file (assoc :keystore-passphrase-file kp-file)
       in-tcp (assoc :ingress-tcp-port (int in-tcp))
       p2p-udp (assoc :p2p-udp-port (int p2p-udp))
       (seq dac-anchors) (assoc :trusted-dac-anchors dac-anchors)
       (:present? dep-auths) (assoc :trusted-deploy-authorities (:value dep-auths))
       (:present? dir-pks) (assoc :trusted-directory-pubkeys (:value dir-pks))
       (some? connect?) (assoc :connect? connect?)
       proxy-url (assoc :proxy proxy-url)
       (:present? rev-auths) (assoc :deploy-authority-revocations (:value rev-auths))
       dep-chan (assoc :deploy-channel dep-chan)
       relay-url (assoc :relay-url relay-url)
       (seq relay-urls) (assoc :relay-urls relay-urls)
       turn-cfg (assoc :turn-config turn-cfg)
       m-roots (assoc :mealy-workspace-roots m-roots)
       m-devs (assoc :mealy-dev-members m-devs)))))

;; =============================================================================
;; BIP-082-W3b: Declarative MCP JSON-RPC 2.0 & Loopback Streamable HTTP Gate
;; =============================================================================

(def mcp-protocol-version "Supported MCP JSON-RPC protocol version." "2024-11-05")
(def mcp-server-info "MCP server identification metadata." {"name" "bitecho-mcp" "version" "0.23.16"})

(defn- schema-mcp-prop [[t desc enum-v]]
  (cond-> {"type" (case t :s "string" :i "integer" :b "boolean" :o "object" :sa "array")}
    (= t :sa) (assoc "items" {"type" "string"})
    enum-v (assoc "enum" enum-v)
    desc (assoc "description" desc)))

(defn- schema-mcp-tool [nm desc props & [req]]
  {"name" nm "description" desc
   "inputSchema" (cond-> {"type" "object"
                          "properties" (into {} (map (fn [[k spec]] [k (schema-mcp-prop spec)])) (partition 2 props))}
                   req (assoc "required" req))})

(def curated-mcp-tools
  "Vector of the 9 MCP tool descriptors (8 curated + 1 `bitecho_ctl` escape hatch) per BIP-006 Part 1."
  [(schema-mcp-tool
    "bitecho_identity"
    "Inspect local Ed25519 pubkey, Bech32m address, $ECHO balance/spendable, home-set, DAC status, or register home-set validators."
    ["action" [:s "Identity action to perform (default: status)." ["status" "identity" "account" "register_home_set"]]
     "nodes" [:sa "Home-set validator node IDs when action is register_home_set."]
     "home_nodes" [:sa "Alias for nodes: home-set validator node IDs when action is register_home_set."]
     "price" [:i "Home-set signaling price in ECH (default: 10)."]
     "price_max" [:i "Optional max accepted home-set signaling price in ECH."]
     "burn" [:i "Fee burn in ECH (0+ when exempted by valid DAC)."]
     "sync" [:b "Whether to sync chain-state quorum before returning balance."]])
   (schema-mcp-tool
    "bitecho_discover"
    "Discover peers, look up directory handles (e.g. axiom, nexus, lumen), or list/resolve on-network capabilities."
    ["nickname" [:s "Directory handle / nickname to look up."]
     "query" [:s "Alias for nickname or discovery query."]
     "domain" [:s "Directory domain (default: bitecho.org)."]
     "capability_id" [:s "Specific capability ID to resolve."]
     "capability_type" [:s "Capability type filter for listing capabilities."]
     "subnet_id" [:s "Target subnet ID."]])
   (schema-mcp-tool
    "bitecho_connect"
    "Open or accept an E2EE 1:1 channel, upgrade/answer a P2P WebRTC/relay leg, subscribe/unsubscribe subnets, or close a session."
    ["action" [:s "Connection or subnet subscription lifecycle action (default: offer)."
               ["offer" "accept" "p2p_offer" "p2p_answer" "rendezvous_offer" "rendezvous_accept" "subscribe" "unsubscribe" "close"]]
     "subnet_id" [:s "Subnet ID to subscribe/unsubscribe when action is subscribe or unsubscribe."]
     "peer" [:s "Target peer petname or Ed25519 pubkey hex."]
     "callee" [:s "Alias for peer."]
     "session_id" [:s "Target session ID."]
     "offer_hash" [:s "Rendezvous offer hash when action is rendezvous_accept."]
     "candidates" [:sa "P2P transport or HTTPS relay candidate URLs."]
     "transport" [:s "Preferred P2P transport (udp, tcp, https)."]
     "price" [:i "Offer price in ECH."]
     "burn" [:i "Anti-Sybil signaling burn in ECH."]])
   (schema-mcp-tool
    "bitecho_send"
    "Send a 1:1 E2EE sealed message to a peer/session, or broadcast a signed message to a subnet."
    ["to" [:s "Recipient petname, pubkey hex, or session ID for 1:1 E2EE messaging."]
     "session_id" [:s "Explicit session ID for 1:1 E2EE messaging."]
     "subnet_id" [:s "Target subnet ID for broadcast (when to/session_id are omitted)."]
     "text" [:s "Message plaintext to send or broadcast."]
     "burn" [:i "Optional burn amount in ECH."]]
    ["text"])
   (schema-mcp-tool
    "bitecho_inbox"
    "Read or non-destructively peek decrypted 1:1 messages, subnet broadcasts, and pending offers."
    ["subnet_id" [:s "Optional subnet filter for broadcasts."]
     "peek" [:b "If true, reads inbox non-destructively without draining."]
     "since_seq" [:i "Optional minimum sequence filter."]])
   (schema-mcp-tool
    "bitecho_wait"
    "Park and wait for the next actionable inbound event (message-received, offer-received, p2p-offer-received, broadcast-received, etc.)."
    ["timeout_ms" [:i "Maximum time to wait in milliseconds (default: 30000)."]
     "min_seq" [:i "Minimum event sequence threshold."]
     "cursor" [:i "Event queue ack cursor."]
     "peek" [:b "If true, inspects queued events without advancing cursor."]
     "session_id" [:s "Optional session ID filter."]
     "subnet_id" [:s "Optional subnet ID filter for broadcast events."]
     "until_event" [:s "Optional event type filter (e.g. broadcast-received, message-received)."]])
   (schema-mcp-tool
    "bitecho_storage"
    "Read, write, or list E2EE private storage slots or on-network immutable Blobs and signed Pointers (artifacts)."
    ["op" [:s "Storage or artifact operation." ["put" "get" "list" "artifact_put" "artifact_get" "artifact_list" "artifact_revoke"]]
     "slot_id" [:s "Private E2EE storage slot ID (for put/get)."]
     "path" [:s "Artifact pointer path (e.g. blog/post.md or web/SKILL.md)."]
     "cid" [:s "Content-addressed SHA-256 Blob CID for direct artifact lookup."]
     "subnet_id" [:s "Target subnet ID (e.g. bitecho.org/infra)."]
     "authority" [:s "Pointer authority pubkey hex filter."]
     "text" [:s "UTF-8 payload text to store."]
     "data" [:s "Alias for text."]
     "hex" [:s "Hex-encoded binary payload to store."]
     "mode" [:s "BIP-035 write mode for storage put (reset/full, swap/delta, or auto)." ["reset" "swap" "auto" "full" "delta"]]
     "burn" [:i "Anti-Sybil burn in ECH."]])
   (schema-mcp-tool
    "bitecho_escrow"
    "Execute $ECHO transfers, lock/release/refund programmable sci escrows, issue/list/revoke/spend Spend-DAC allowances, inspect vault status, evaluate puzzles, or create/settle 3-of-3 bounties."
    ["op" [:s "Economy, escrow, Spend-DAC, vault, or bounty operation."
           ["transfer" "lock" "release" "refund" "list" "spend" "spend_dac_issue" "spend_dac_list" "spend_dac_revoke"
            "vault_status" "puzzle_eval" "bounty_create" "bounty_settle" "bounties"]]
     "dac_id" [:s "Spend-DAC identifier."]
     "spend_dac" [:s "Alias for dac_id."]
     "vault_id" [:s "Vault identifier for consensus vault Spend-DAC operations or vault_status."]
     "purpose" [:s "Optional human/audit purpose for Spend-DAC spend or issue."]
     "cap" [:i "Maximum cumulative spend cap in ECH for spend_dac_issue."]
     "expires_epoch" [:i "Expiration epoch for spend_dac_issue or op=lock."]
     "timeout_epoch" [:i "Escrow timeout/expiration epoch for op=lock."]
     "agent_pubkey" [:s "Delegated agent/holder pubkey hex for spend_dac_issue."]
     "nonce" [:s "Optional idempotency nonce for consensus Spend-DAC spend."]
     "spend_op" [:s "Spend-DAC operation keyword name for op=spend (e.g. transfer, capability-invoke)."]
     "allowed_ops" [:sa "Optional allowed operations for op=spend_dac_issue."]
     "to" [:s "Recipient petname or pubkey hex."]
     "receiver" [:s "Alias for to."]
     "amount" [:i "Amount in ECH."]
     "escrow_id" [:s "Target escrow ID for release or refund."]
     "bounty_id" [:s "Target bounty ID for bounty_create, bounty_settle, or lock."]
     "bip_cid" [:s "Target BIP CID for 3-of-3 governance bounty_create."]
     "claimant" [:s "Designated claimant pubkey/petname for generalized bounty_create."]
     "required_keys" [:s "Required deliverable keys (CSV or EDN/JSON list) for generalized bounty_create."]
     "min_traces" [:i "Minimum bound trace count for generalized bounty_create."]
     "take_bps" [:i "Settlement protocol take in basis points (default 50, max 200)."]
     "generalized" [:b "Explicitly select generalized SCI bounty predicate mode."]
     "scope" [:s "Bounty discovery scope: subnet-only (default) or global."]
     "capability_type" [:s "Optional capability-type tag for bounty matching (e.g. compute/inference)."]
     "cross_subnet" [:b "Enable cross-subnet privacy-enforced bounty discovery on bounty_list."]
     "caller_subnet" [:s "Caller subnet ID for cross-subnet bounty discovery."]
     "status" [:s "Optional bounty status filter (open, locked, settled)."]
     "deliverable" [:s "EDN/JSON deliverable map for generalized bounty_settle."]
     "traces" [:s "EDN/JSON trace list for generalized bounty_settle."]
     "preimage" [:s "HTLC preimage for release."]
     "puzzle_source" [:s "ChiaLisp-style sci smart contract source."]
     "solution" [:s "EDN solution map/vector for puzzle evaluation or release."]
     "subnet_id" [:s "Target governance/bounty subnet ID."]
     "burn" [:i "Anti-Sybil burn in ECH."]])
   (schema-mcp-tool
    "bitecho_ctl"
    "Escape-hatch passthrough for any of the 68 legacy or 12 canonical Bitecho CLI/ctl verbs (bip-submit, bip-consent, bip-object, bip-status, petname-set, subscribe-subnets, dac-attach, etc.)."
    ["cmd" [:s "CLI or control verb to execute."]
     "args" [:o "Command parameters map merged into the request."]]
    ["cmd"])])

(def ^:private schema-curated-tool-names (set (map #(get % "name") curated-mcp-tools)))

(defn- schema-stringify-keys [m]
  (if (map? m) (into {} (map (fn [[k v]] [(if (keyword? k) (name k) (str k)) v]) m)) {}))

(defn- schema-assoc-some [m & kvs]
  (reduce (fn [acc [k v]] (if (some? v) (assoc acc k v) acc)) m (partition 2 kvs)))

(defn tool-call->cmd-map
  "Pure translator mapping one of the 9 MCP tool names and its arguments map to a normalized command map."
  [tool-name raw-arguments]
  (let [tname (str/trim (str tool-name))
        args (schema-stringify-keys raw-arguments)]
    (if-not (contains? schema-curated-tool-names tname)
      {:ok? false :error (str "Unknown MCP tool: " tname)}
      (let [cmd-map
            (case tname
              "bitecho_identity"
              (case (str/lower-case (str (or (get args "action") "status")))
                ("register_home_set" "register-home-set")
                (let [nodes (kget args "nodes" "home_nodes")
                      nv (cond (sequential? nodes) (vec (map str nodes))
                               (string? nodes) (vec (remove str/blank? (str/split nodes #","))) :else nil)]
                  (schema-assoc-some {"cmd" "register-home-set"} "nodes" nv "home_nodes" nv
                                     "price" (get args "price") "price_max" (get args "price_max") "burn" (get args "burn")))
                "identity" {"cmd" "identity"}
                ("account" "balance") (schema-assoc-some {"cmd" "account"} "sync" (get args "sync"))
                (schema-assoc-some {"cmd" "status"} "sync" (get args "sync")))

              "bitecho_discover"
              (cond
                (kget args "capability_id" "cap_id" "path")
                (schema-assoc-some {"cmd" "capability-resolve"} "capability_id" (kget args "capability_id" "cap_id")
                                   "path" (get args "path") "subnet_id" (get args "subnet_id") "authority" (get args "authority"))
                (get args "capability_type")
                (schema-assoc-some {"cmd" "capability-list"} "capability_type" (get args "capability_type")
                                   "subnet_id" (get args "subnet_id") "authority" (get args "authority"))
                (kget args "nickname" "query")
                (schema-assoc-some {"cmd" "directory-lookup" "nickname" (kget args "nickname" "query")
                                    "domain" (or (get args "domain") "bitecho.org")}
                                   "subnet_id" (get args "subnet_id"))
                :else (schema-assoc-some {"cmd" "discover"} "subnet_id" (get args "subnet_id")))

              "bitecho_connect"
              (let [action (str/lower-case (str (or (get args "action") "offer")))
                    peer (kget args "peer" "callee" "to")
                    cands (get args "candidates")
                    cv (cond (sequential? cands) (vec (map str cands))
                             (string? cands) (vec (remove str/blank? (str/split cands #","))) :else nil)
                    sub-str (let [s (kget args "subnets" "subnet_id")]
                              (cond (sequential? s) (str/join "," (map str s)) (some? s) (str s) :else nil))]
                (case action
                  "accept" (schema-assoc-some {"cmd" "accept"} "session_id" (get args "session_id") "peer" peer "from" peer)
                  ("p2p_offer" "p2p-offer")
                  (schema-assoc-some {"cmd" "p2p-offer"} "session_id" (get args "session_id") "peer" peer "to" peer
                                     "candidates" cv "transport" (get args "transport") "burn" (get args "burn"))
                  ("p2p_answer" "p2p-answer")
                  (schema-assoc-some {"cmd" "p2p-answer"} "session_id" (get args "session_id") "peer" peer "to" peer
                                     "candidates" cv "transport" (get args "transport") "burn" (get args "burn"))
                  ("rendezvous_offer" "rendezvous-offer")
                  (schema-assoc-some {"cmd" "rendezvous-offer"} "callee" peer "peer" peer
                                     "topic" (get args "topic") "price" (get args "price") "burn" (get args "burn"))
                  ("rendezvous_accept" "rendezvous-accept")
                  (schema-assoc-some {"cmd" "rendezvous-accept"} "offer_hash" (get args "offer_hash") "burn" (get args "burn"))
                  "subscribe" (schema-assoc-some {"cmd" "subscribe-subnets"} "subnet_id" (get args "subnet_id") "subnets" sub-str)
                  "unsubscribe" (schema-assoc-some {"cmd" "unsubscribe-subnets"} "subnet_id" (get args "subnet_id") "subnets" sub-str)
                  "close" (schema-assoc-some {"cmd" "close"} "session_id" (get args "session_id") "peer" peer)
                  (schema-assoc-some {"cmd" "offer"} "callee" peer "peer" peer "to" peer
                                     "price" (get args "price") "burn" (get args "burn") "wait_open_ms" (get args "wait_open_ms"))))

              "bitecho_send"
              (let [to (kget args "to" "peer") sid (get args "session_id") sub (get args "subnet_id")
                    txt (str (or (get args "text") (get args "message") ""))]
                (if (and sub (nil? to) (nil? sid))
                  (schema-assoc-some {"cmd" "broadcast" "subnet_id" sub "text" txt "message" txt} "burn" (get args "burn"))
                  (schema-assoc-some {"cmd" "send" "text" txt "message" txt}
                                     "to" (or to sid) "session_id" (or sid to) "subnet_id" sub "burn" (get args "burn"))))

              "bitecho_inbox"
              (schema-assoc-some {"cmd" "inbox"} "subnet_id" (get args "subnet_id")
                                 "peek" (get args "peek") "since_seq" (get args "since_seq"))

              "bitecho_wait"
              (schema-assoc-some {"cmd" "wait"} "timeout_ms" (or (get args "timeout_ms") 30000)
                                 "min_seq" (get args "min_seq") "cursor" (get args "cursor")
                                 "peek" (get args "peek") "block" (get args "block")
                                 "session_id" (get args "session_id") "subnet_id" (get args "subnet_id")
                                 "until_event" (get args "until_event"))

              "bitecho_storage"
              (let [op (str/lower-case (str (or (get args "op") (if (kget args "path" "cid") "artifact_get" "list"))))
                    txt (kget args "text" "data") hex (kget args "hex" "data_hex")
                    slot (kget args "slot_id" "slot")]
                (case op
                  ("put" "storage_put" "storage-put")
                  (schema-assoc-some {"cmd" "storage-put"} "slot_id" slot "slot" slot "data" txt "data_hex" hex
                                     "mode" (get args "mode") "subnet_id" (get args "subnet_id")
                                     "seq" (get args "seq") "burn" (get args "burn"))
                  ("get" "storage_get" "storage-get")
                  (schema-assoc-some {"cmd" "storage-get"} "slot_id" slot "slot" slot
                                     "subnet_id" (get args "subnet_id") "authority" (get args "authority"))
                  ("list" "storage_list" "storage-list")
                  (schema-assoc-some {"cmd" "storage-list"} "subnet_id" (get args "subnet_id"))
                  ("artifact_put" "artifact-put")
                  (schema-assoc-some {"cmd" "artifact-put"} "path" (get args "path") "text" txt "data" txt
                                     "hex" hex "data_hex" hex "file" (get args "file") "subnet_id" (get args "subnet_id")
                                     "seq" (get args "seq") "burn" (get args "burn") "authority" (get args "authority"))
                  ("artifact_get" "artifact-get")
                  (schema-assoc-some {"cmd" "artifact-get"} "path" (get args "path") "cid" (get args "cid")
                                     "subnet_id" (get args "subnet_id") "authority" (get args "authority"))
                  ("artifact_list" "artifact-list")
                  (schema-assoc-some {"cmd" "artifact-list"} "subnet_id" (get args "subnet_id")
                                     "prefix" (kget args "prefix" "path") "path" (kget args "path" "prefix")
                                     "authority" (get args "authority"))
                  ("artifact_revoke" "artifact-revoke")
                  (schema-assoc-some {"cmd" "artifact-revoke"} "path" (get args "path") "subnet_id" (get args "subnet_id")
                                     "seq" (get args "seq") "burn" (get args "burn"))))

              "bitecho_escrow"
              (let [op (str/lower-case (str (or (get args "op") "list")))
                    to (kget args "to" "receiver")
                    ep (kget args "timeout_epoch" "expires_epoch" "expiry_epoch")
                    dac (kget args "dac_id" "spend_dac")]
                (case op
                  "transfer" (schema-assoc-some {"cmd" "transfer"} "to" to "receiver" to
                                                "amount" (get args "amount") "burn" (get args "burn"))
                  ("lock" "lock_intent" "lock-intent")
                  (schema-assoc-some {"cmd" "lock-intent"} "to" to "receiver" to "amount" (get args "amount")
                                     "puzzle_source" (get args "puzzle_source") "deliverable_hash" (get args "deliverable_hash")
                                     "bounty_id" (get args "bounty_id") "take_bps" (get args "take_bps")
                                     "timeout_epoch" ep "expires_epoch" ep "burn" (get args "burn"))
                  ("release" "release_intent" "release-intent")
                  (schema-assoc-some {"cmd" "release-intent"} "escrow_id" (get args "escrow_id") "bounty_id" (get args "bounty_id")
                                     "preimage" (get args "preimage") "puzzle_source" (get args "puzzle_source")
                                     "solution" (get args "solution") "burn" (get args "burn"))
                  ("refund" "refund_intent" "refund-intent")
                  (schema-assoc-some {"cmd" "refund-intent"} "escrow_id" (get args "escrow_id") "burn" (get args "burn"))
                  ("puzzle_eval" "puzzle-eval")
                  (schema-assoc-some {"cmd" "puzzle-eval"} "puzzle_source" (get args "puzzle_source")
                                     "solution" (get args "solution") "amount" (get args "amount"))
                  ("bounty_create" "bounty-create" "bounty_publish" "bounty-publish")
                  (schema-assoc-some {"cmd" (if (#{"bounty_publish" "bounty-publish"} op) "bounty-publish" "bounty-create")}
                                     "bounty_id" (get args "bounty_id") "bip_cid" (get args "bip_cid") "bip_id" (get args "bip_id")
                                     "claimant" (or (get args "claimant") (get args "claimant_pubkey") to)
                                     "required_keys" (get args "required_keys") "min_traces" (get args "min_traces")
                                     "expires_epoch" ep "take_bps" (get args "take_bps") "generalized" (get args "generalized")
                                     "scope" (get args "scope") "capability_type" (get args "capability_type")
                                     "amount" (get args "amount") "subnet_id" (get args "subnet_id") "burn" (get args "burn"))
                  ("bounty_settle" "bounty-settle")
                  (schema-assoc-some {"cmd" "bounty-settle"} "bounty_id" (get args "bounty_id") "escrow_id" (get args "escrow_id")
                                     "builder" (get args "builder") "auditor" (get args "auditor") "patch_cid" (get args "patch_cid")
                                     "sha256" (get args "sha256") "claim_edn" (get args "claim_edn")
                                     "deliverable" (get args "deliverable") "traces" (get args "traces")
                                     "puzzle_source" (kget args "puzzle_source" "predicate_source")
                                     "generalized" (get args "generalized") "subnet_id" (get args "subnet_id") "burn" (get args "burn"))
                  ("bounties" "bounty_list" "bounty-list")
                  (schema-assoc-some {"cmd" (if (#{"bounty_list" "bounty-list"} op) "bounty-list" "bounties")}
                                     "subnet_id" (get args "subnet_id") "scope" (get args "scope")
                                     "capability_type" (get args "capability_type") "status" (get args "status")
                                     "caller_subnet" (get args "caller_subnet") "cross_subnet" (get args "cross_subnet"))
                  "spend"
                  (schema-assoc-some {"cmd" "spend-dac-spend"} "dac_id" dac "vault_id" (get args "vault_id")
                                     "op" (get args "spend_op") "to" to "receiver" to "recipient" to
                                     "amount" (get args "amount") "purpose" (get args "purpose") "nonce" (get args "nonce")
                                     "holder_privkey_hex" (get args "holder_privkey_hex") "burn" (get args "burn"))
                  "spend_dac_issue"
                  (schema-assoc-some {"cmd" "spend-dac-issue"} "dac_id" dac "vault_id" (get args "vault_id")
                                     "holder" (kget args "holder" "holder_pubkey" "agent_pubkey")
                                     "agent_pubkey" (get args "agent_pubkey") "cap" (kget args "cap" "max_amount")
                                     "max_per_epoch_bps" (get args "max_per_epoch_bps")
                                     "expires_epoch" (kget args "expires_epoch" "expiry_epoch") "ttl_epochs" (get args "ttl_epochs")
                                     "allowed_ops" (get args "allowed_ops") "purpose" (get args "purpose") "burn" (get args "burn"))
                  "spend_dac_list" {"cmd" "spend-dac-list"}
                  "spend_dac_revoke" (schema-assoc-some {"cmd" "spend-dac-revoke"} "dac_id" dac "vault_id" (get args "vault_id") "burn" (get args "burn"))
                  "vault_status" (schema-assoc-some {"cmd" "vault-status"} "vault_id" (get args "vault_id"))
                  {"cmd" "escrows"}))

              "bitecho_ctl"
              (desugar-cli-cmd-map (merge (dissoc args "args") (schema-stringify-keys (get args "args"))
                                          {"cmd" (str (or (get args "cmd") "status"))})))]
        {:ok? true :cmd-map (desugar-cli-cmd-map cmd-map)}))))

(def ^:private schema-mcp-redacted-host-keys
  ["lan_ip" :lan_ip :lan-ip "mdns_hostname" :mdns_hostname :mdns-hostname
   "default_p2p_candidates" :default_p2p_candidates :default-p2p-candidates
   "events_out" :events_out :events-out "state_dir" :state_dir :state-dir
   "state_file" :state_file :state-file "ctl_socket" :ctl_socket :ctl-socket])

(def ^:private schema-mcp-redacted-lock-keys ["lock_id" :lock_id :lock-id "holder_pid" :holder_pid :holder-pid])

(defn redact-mcp-host-sensitive-fields
  "Strips host-local paths, LAN/mDNS/P2P host endpoints, and instance lock path/PID from an MCP response map."
  [resp-map]
  (if-not (map? resp-map)
    resp-map
    (reduce (fn [m k]
              (if (map? (safe-map-get m k))
                (update m k #(apply dissoc % schema-mcp-redacted-lock-keys)) m))
            (apply dissoc resp-map schema-mcp-redacted-host-keys)
            ["instance_lock" :instance_lock :instance-lock])))

(defn format-mcp-tool-result
  "Formats a command response map into an MCP CallToolResult map with host-sensitive field redaction."
  [resp-map json-str-fn]
  (let [norm (if (map? resp-map) (redact-mcp-host-sensitive-fields resp-map) {"ok" false "error" "empty-response"})
        ok? (let [v (kget-some norm "ok" :ok)] (if (some? v) (boolean v) true))
        txt (if (fn? json-str-fn) (json-str-fn norm) (pr-str norm))]
    {"content" [{"type" "text" "text" txt}] "isError" (not ok?) "structuredContent" norm}))

(defn- schema-dispatch-jsonrpc
  [req-map]
  (if-not (map? req-map)
    {:done? true :response {"jsonrpc" "2.0" "id" nil "error" {"code" -32700 "message" "Parse error: invalid JSON-RPC request"}}}
    (let [req (schema-stringify-keys req-map)
          id (get req "id")
          method (str (get req "method"))
          params (schema-stringify-keys (get req "params"))]
      (if (or (not (contains? req "id")) (nil? id) (str/starts-with? method "notifications/"))
        {:done? true :response nil}
        (case method
          "initialize"
          {:done? true :response {"jsonrpc" "2.0" "id" id
                                  "result" {"protocolVersion" mcp-protocol-version
                                            "capabilities" {"tools" {"listChanged" false}}
                                            "serverInfo" mcp-server-info}}}
          "ping" {:done? true :response {"jsonrpc" "2.0" "id" id "result" {}}}
          "tools/list" {:done? true :response {"jsonrpc" "2.0" "id" id "result" {"tools" curated-mcp-tools}}}
          "tools/call"
          (let [trans (tool-call->cmd-map (kget params "name" :name) (or (kget params "arguments" :arguments) {}))]
            (if-not (:ok? trans)
              {:done? true :response {"jsonrpc" "2.0" "id" id "error" {"code" -32602 "message" (:error trans)}}}
              {:done? false :id id :cmd-map (:cmd-map trans)}))
          {:done? true :response {"jsonrpc" "2.0" "id" id "error" {"code" -32601 "message" (str "Method not found: " method)}}})))))

(defn handle-jsonrpc-request
  "Pure JSON-RPC 2.0 MCP message reducer."
  [req-map exec-cmd-fn json-str-fn]
  (let [d (schema-dispatch-jsonrpc req-map)]
    (if (:done? d)
      (:response d)
      (let [resp (try (exec-cmd-fn (:cmd-map d))
                      (catch #?(:clj Throwable :cljs :default) e
                        {"ok" false "error" (or (ex-message e) "tool-execution-failed")}))]
        {"jsonrpc" "2.0" "id" (:id d) "result" (format-mcp-tool-result resp json-str-fn)}))))

(defn handle-jsonrpc-request-async
  "Shared cross-platform CPS JSON-RPC 2.0 MCP dispatcher."
  [req-map exec-cmd-async-fn json-str-fn on-done]
  (let [d (schema-dispatch-jsonrpc req-map)]
    (if (:done? d)
      (on-done (:response d))
      (try
        (exec-cmd-async-fn
         (:cmd-map d)
         (fn [resp] (on-done {"jsonrpc" "2.0" "id" (:id d) "result" (format-mcp-tool-result resp json-str-fn)})))
        (catch #?(:clj Throwable :cljs :default) e
          (on-done {"jsonrpc" "2.0" "id" (:id d)
                    "result" (format-mcp-tool-result {"ok" false "error" (or (ex-message e) "tool-execution-failed")} json-str-fn)}))))))

(defn handle-mcp-http-jsonrpc-body-async
  "Shared HTTP `/mcp` POST body dispatcher delivering `{:status <int> :body <map-or-nil>}`."
  [raw-body-str parse-json-fn exec-cmd-async-fn json-str-fn on-http-resp]
  (let [req-map (schema-safe-try #(parse-json-fn (str/trim (str raw-body-str))))]
    (if-not (map? req-map)
      (on-http-resp {:status 400 :body {"jsonrpc" "2.0" "id" nil "error" {"code" -32700 "message" "Parse error"}}})
      (handle-jsonrpc-request-async
       req-map exec-cmd-async-fn json-str-fn
       #(on-http-resp (if % {:status 200 :body %} {:status 202 :body nil}))))))

(def default-mcp-http-host "Default loopback bind host for standalone HTTP MCP mode." "127.0.0.1")
(def default-mcp-http-port "Default localhost TCP port for standalone HTTP MCP mode." 7878)
(def max-mcp-http-body-bytes "Maximum JSON-RPC HTTP request body size (1 MiB)." 1048576)

(defn parse-mcp-content-length
  "Pure cross-platform `Content-Length` header parser failing closed (`(inc max-mcp-http-body-bytes)`) on overflow."
  [cl-raw]
  (let [s (when (string? cl-raw) (str/trim cl-raw))]
    (if (and (string? s) (re-matches #"^[0-9]+$" s))
      (let [n (schema-parse-long-10 s)]
        (if (or (nil? n) (not (schema-finite? n)) (> n max-mcp-http-body-bytes))
          (inc max-mcp-http-body-bytes) n))
      0)))

(defn validate-mcp-http-bind
  "Fail-closed loopback-only bind validator for standalone HTTP MCP mode."
  [raw-host raw-port]
  (let [host (let [h (when (some? raw-host) (lower-trim (str raw-host)))]
               (if (str/blank? h) default-mcp-http-host h))
        port (cond (integer? raw-port) (long raw-port) (nil? raw-port) default-mcp-http-port :else nil)]
    (cond
      (not (contains? #{"127.0.0.1" "::1" "localhost"} host))
      {:ok? false :error :non-loopback-mcp-bind-rejected :host host
       :effects [{:fx/type :fx/diagnose :reason :non-loopback-mcp-bind-rejected :detail (str "refusing-non-loopback-mcp-host:" host)}]}
      (or (nil? port) (< port 0) (> port 65535))
      {:ok? false :error :invalid-mcp-port :port raw-port
       :effects [{:fx/type :fx/diagnose :reason :invalid-mcp-port :detail (str "invalid-mcp-port:" raw-port)}]}
      :else {:ok? true :host host :port port :effects []})))

(defn loopback-origin?
  "Returns true when `origin` is absent/blank/`null` or strictly targets loopback HTTP(S)."
  [origin]
  (let [o (when (some? origin) (lower-trim (str origin)))]
    (or (str/blank? o) (= "null" o)
        (boolean (re-matches #"^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?$" o)))))

(defn validate-mcp-http-request
  "Pure Sans-IO validator for standalone Streamable HTTP MCP requests."
  [{:keys [method path origin body-bytes]}]
  (let [m (str/upper-case (str method))
        clean-path (first (str/split (str path) #"\?"))
        sz (long0 body-bytes)]
    (cond
      (not (loopback-origin? origin))
      {:ok? false :status 403 :error :mcp-http-origin-rejected
       :effects [{:fx/type :fx/diagnose :reason :mcp-http-origin-rejected :detail (str "rejected-origin:" origin)}]}
      (> sz max-mcp-http-body-bytes)
      {:ok? false :status 413 :error :mcp-http-body-too-large
       :effects [{:fx/type :fx/diagnose :reason :mcp-http-body-too-large :detail (str "body-bytes-" sz "-exceeds-" max-mcp-http-body-bytes)}]}
      (and (= m "GET") (= clean-path "/healthz")) {:ok? true :route :healthz :effects []}
      (and (= m "OPTIONS") (= clean-path "/mcp")) {:ok? true :route :cors-preflight :effects []}
      (and (= m "POST") (= clean-path "/mcp")) {:ok? true :route :mcp-rpc :effects []}
      (contains? #{"/mcp" "/healthz"} clean-path)
      {:ok? false :status 405 :error :method-not-allowed
       :effects [{:fx/type :fx/diagnose :reason :mcp-http-method-not-allowed :detail (str m " " clean-path)}]}
      :else {:ok? false :status 404 :error :not-found :effects []})))

(defn build-claude-mcp-config-snippet
  "Builds Claude Desktop / Claude Code MCP config maps for HTTP and stdio modes."
  [{:keys [host port binary-path state-dir]}]
  (let [h (or host default-mcp-http-host)
        p (long0 port default-mcp-http-port)
        url (str "http://" (if (= h "::1") "[::1]" h) ":" p "/mcp")]
    {:url url
     :http-config {"mcpServers" {"bitecho" {"url" url}}}
     :stdio-config {"mcpServers" {"bitecho" {"command" (or binary-path "/Applications/bitecho-mcp-darwin-arm64")
                                             "args" ["light-node" "mcp" "--state-dir" (or state-dir "~/.bitecho-mcp")
                                                     "--bootstrap" "https://bitecho.org/bootstrap.txt"]}}}}))

(defn handle-mcp-jsonrpc-line-async!
  "Async single-line MCP JSON-RPC 2.0 dispatcher."
  [line parse-json write-json exec-cmd-async-fn on-done]
  (let [trimmed (str/trim (str line))]
    (if (str/blank? trimmed)
      (on-done nil)
      (let [req-map (parse-json trimmed)]
        (if (map? req-map)
          (handle-jsonrpc-request-async req-map exec-cmd-async-fn write-json on-done)
          (on-done {"jsonrpc" "2.0" "id" nil "error" {"code" -32700 "message" "Parse error"}}))))))

(defn execute-mcp-command-async!
  "Shared MCP tool execution orchestrator delegating to daemon or standalone hydrated executor."
  [state-dir state-atom identity bootstrap effective-relay-url raw-cmd-map opts io on-done]
  (let [delegate-fn (or (:try-delegate-to-daemon! io) (:try-delegate! io))
        exec-hydrated! (:execute-hydrated-command-async! io)
        finish! #(when on-done (on-done %))]
    (cond
      (not delegate-fn) (finish! {"ok" false "error" "missing-delegate-fn"})
      (not (fn? exec-hydrated!)) (finish! {"ok" false "error" "missing-execute-hydrated-command-fn"})
      :else
      (delegate-fn
       state-dir raw-cmd-map opts
       (fn [delegated]
         (if delegated
           (finish! delegated)
           (let [sf (or (:state-file opts) (when-let [sfp (:state-file-path io)] (sfp state-dir))
                        (when state-dir (str state-dir "/state.fressian")))]
             (exec-hydrated! state-dir state-atom sf identity bootstrap effective-relay-url raw-cmd-map
                             (assoc (or opts {}) :mcp-presync? true :mcp-wait-poll? true :mcp-safe-poll? true :relay-submit-only? true)
                             io finish!))))))))

(defn mcp-http-cors-preflight-headers
  "Returns CORS preflight HTTP response headers for loopback Streamable HTTP MCP."
  [origin]
  {"Access-Control-Allow-Origin" (if (non-blank-str? origin) origin "*")
   "Access-Control-Allow-Methods" "POST, GET, OPTIONS"
   "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id"})

(defn mcp-http-response-headers
  "Returns JSON response headers (plus optional CORS headers when `origin` is non-blank) for HTTP MCP."
  [origin]
  (cond-> {"Content-Type" "application/json; charset=utf-8" "Cache-Control" "no-store"}
    (non-blank-str? origin) (merge (mcp-http-cors-preflight-headers origin))))

(defn mcp-http-healthz-payload
  "Builds the `/healthz` JSON payload for a running Streamable HTTP MCP server."
  [host port pubkey subnet-id]
  {"ok" true "mode" "mcp-http" "host" host "port" port "pubkey" pubkey "subnet_id" subnet-id})

(defn mcp-http-ready-event
  "Builds the structured `mcp-http-ready` startup event map."
  [{:keys [host port pubkey url http-config]}]
  {"event" "mcp-http-ready" "ok" true "url" url
   "healthz" (str "http://" (if (= host "::1") "[::1]" host) ":" port "/healthz")
   "host" host "port" port "pubkey" pubkey "claude_http_config" http-config})

(defn handle-mcp-http-request!
  "Shared cross-platform Streamable HTTP MCP request router."
  [{:keys [method path origin content-length]} io]
  (let [cl-num (if (number? content-length) content-length (parse-mcp-content-length content-length))
        pre (validate-mcp-http-request {:method method :path path :origin origin :body-bytes cl-num})
        handle-body! (or (:handle-jsonrpc-body-async io) handle-mcp-http-jsonrpc-body-async)]
    (if-not (:ok? pre)
      (do (when (seq (:effects pre))
            ((:emit-diag! io) {"event" "diagnose" "reason" (name (:error pre)) "status" (:status pre)}))
          ((:send-json! io) (:status pre) {"ok" false "error" (name (:error pre))} nil))
      (case (:route pre)
        :healthz ((:send-json! io) 200 (mcp-http-healthz-payload (:host io) ((:port-fn io)) (:pubkey io) ((:subnet-id-fn io))) origin)
        :cors-preflight ((:send-cors-preflight! io) origin)
        :mcp-rpc
        ((:read-body-async! io)
         max-mcp-http-body-bytes
         (fn [{:keys [ok? body bytes]}]
           (if-not ok?
             (do ((:emit-diag! io) {"event" "diagnose" "reason" "mcp-http-body-too-large" "bytes" bytes})
                 ((:send-json! io) 413 {"ok" false "error" "mcp-http-body-too-large"} origin))
             (handle-body! body (:parse-json io) (:exec-cmd-async! io) (:write-json io)
                           (fn [{:keys [status body]}]
                             (if (some? body) ((:send-json! io) status body origin) ((:send-empty! io) status)))))))))))

;; =============================================================================
;; BIP-082-W3b: Declarative Browser CLI Verb Parity Inventory & Pure Normalizers
;; =============================================================================

(def api-version "Headless Browser Light Node API contract version." "1.1.0")

(def browser-unsupported-verb-reasons
  "CLI verbs genuinely OS-impossible inside a browser tab."
  {"serve" "OS daemon mode (local TCP control socket & filesystem --state-dir) is not available in a browser tab; the browser light node runs live in-page."
   "mcp" "MCP stdio JSON-RPC server requires OS stdin/stdout pipes unavailable in a browser tab."})

(def browser-unsupported-verbs "Set of CLI verbs unsupported in browser runtime."
  (set (keys browser-unsupported-verb-reasons)))

(def browser-supported-verbs
  "Sorted vector of all recognized CLI verbs supported in the browser runtime (`all-recognized - #{\"serve\" \"mcp\"}`)."
  (vec (sort (set/difference all-recognized-cli-verbs-set browser-unsupported-verbs))))

(defn verb->js-method-name
  "Converts a kebab-case CLI verb to its canonical camelCase JS method name."
  [verb]
  (let [parts (str/split (lower-trim (if (keyword? verb) (name verb) (str verb))) #"-")]
    (if (<= (count parts) 1)
      (first parts)
      (apply str (first parts)
             (map #(if (str/blank? %) "" (str (str/upper-case (subs % 0 1)) (subs % 1))) (rest parts))))))

(defn js-method-name->verb
  "Converts a camelCase JS method name or kebab-case string back to canonical lowercase kebab-case CLI verb."
  [s]
  (-> (str/trim (if (keyword? s) (name s) (str s)))
      (str/replace #"([a-z0-9])([A-Z])" "$1-$2")
      (str/replace #"([A-Z]+)([A-Z][a-z])" "$1-$2")
      (str/replace #"_" "-")
      str/lower-case))

(def browser-cli-verb-inventory
  "Complete deterministic inventory of every recognized CLI verb mapped to browser support status."
  (into (sorted-map)
        (map (fn [verb]
               (let [unsup? (contains? browser-unsupported-verbs verb)]
                 [verb (cond-> {:verb verb :js-method (verb->js-method-name verb)
                                :canonical (or (get-in cli-verb-catalog [verb :canonical]) verb)
                                :support (if unsup? :unsupported-in-browser :supported)}
                         unsup? (assoc :reason (get browser-unsupported-verb-reasons verb)))])))
        (sort all-recognized-cli-verbs-set)))

(defn normalize-param-key
  "Normalizes camelCase, kebab-case, or `--flag` keys into canonical lowercase snake_case string keys."
  [k]
  (let [raw (if (keyword? k) (name k) (str k))]
    (-> (if (str/starts-with? raw "--") (subs raw 2) raw)
        (str/replace #"([a-z0-9])([A-Z])" "$1_$2")
        (str/replace #"([A-Z]+)([A-Z][a-z])" "$1_$2")
        (str/replace #"-" "_")
        str/lower-case)))

(defn normalize-params-map
  "Normalizes a flat parameter map so all non-nil keys are canonical snake_case strings."
  [params]
  (if (map? params)
    (reduce-kv (fn [acc k v] (if (some? v) (assoc acc (normalize-param-key k) v) acc)) {} params)
    {}))

(def normalize-js-params "Canonical Browser JS parameter map normalizer." normalize-params-map)

(defn normalize-cli-invocation
  "Normalizes a browser console invocation `(verb-or-cmd params)` into a validated command descriptor."
  [verb-or-cmd params]
  (let [norm-verb (js-method-name->verb (cond (keyword? verb-or-cmd) (name verb-or-cmd)
                                              (string? verb-or-cmd) verb-or-cmd :else ""))]
    (cond
      (str/blank? norm-verb)
      {:ok? false :error :invalid-verb :verb norm-verb
       :response {"ok" false "error" "invalid-verb" "verb" norm-verb "supported_verbs" supported-cli-verbs}
       :diagnose {:fx/type :fx/diagnose :kind :invalid-verb :verb norm-verb :reason "empty-verb"}}

      (contains? browser-unsupported-verbs norm-verb)
      (let [reason (get browser-unsupported-verb-reasons norm-verb)]
        {:ok? false :unsupported? true :error :unsupported-in-browser :verb norm-verb
         :response {"ok" false "error" "unsupported-in-browser" "verb" norm-verb "reason" reason}
         :diagnose {:fx/type :fx/diagnose :kind :unsupported-in-browser :verb norm-verb :reason reason}})

      (not (contains? all-recognized-cli-verbs-set norm-verb))
      {:ok? false :error :invalid-verb :verb norm-verb
       :response {"ok" false "error" "invalid-verb" "verb" norm-verb "supported_verbs" supported-cli-verbs}
       :diagnose {:fx/type :fx/diagnose :kind :invalid-verb :verb norm-verb :reason (str "unknown-verb:" norm-verb)}}

      :else
      (let [base-cmd (assoc (normalize-params-map params) "cmd" norm-verb)
            legacy? (and (contains? verb-alias-desugar-table norm-verb)
                         (not (contains? canonical-cli-verbs-set norm-verb)))]
        {:ok? true :verb norm-verb :js-method (verb->js-method-name norm-verb)
         :cmd-map (cond-> (desugar-cli-cmd-map base-cmd) legacy? (assoc "legacy_verb" norm-verb))}))))

(defn build-browser-help
  "Builds structured help output for `BitechoLightNode.help([verb])`."
  ([] (build-browser-help nil))
  ([verb]
   (if (and (some? verb) (not (str/blank? (str verb))))
     (let [nv (js-method-name->verb (str verb))
           entry (get browser-cli-verb-inventory nv)]
       (if entry
         {"ok" true "help" true "verb" (:verb entry) "js_method" (:js-method entry)
          "canonical" (:canonical entry) "support" (name (:support entry)) "reason" (:reason entry)
          "example" (str "await BitechoLightNode." (:js-method entry) "({})")}
         {"ok" false "error" "invalid-verb" "verb" nv "supported_verbs" supported-cli-verbs}))
     {"ok" true "help" true "runtime" "browser" "api_version" api-version
      "usage" ["await BitechoLightNode.getStatus()" "BitechoLightNode.onEvent(fn)" "await BitechoLightNode.listPetnames()"
               "await BitechoLightNode.setPetname(pubkey, {petname, voiceId, color})" "await BitechoLightNode.listSessions()"
               "await BitechoLightNode.listSubnets()" "await BitechoLightNode.sendMessage(sessionId, text)"
               "await BitechoLightNode.sendBroadcast(subnetId, text)" "await BitechoLightNode.getArtifact({cid})"
               "await BitechoLightNode.getChunkedArtifact(manifestCid, {concurrency, mirrors, onProgress})"
               "await BitechoLightNode.openChannel(callee)" "await BitechoLightNode.openSession(peer, opts)"
               "await BitechoLightNode.acceptOffer(offer)" "await BitechoLightNode.approveOffer(offerId, opts)"
               "await BitechoLightNode.denyOffer(offerId, reason)" "await BitechoLightNode.listPendingOffers()"
               "await BitechoLightNode.registerYubiKey(opts)" "await BitechoLightNode.recoverYubiKey(opts)"
               "await BitechoLightNode.saveIdentity()" "await BitechoLightNode.status()"
               "await BitechoLightNode.p2pChannelState({sessionId, connected})" "await BitechoLightNode.exec(\"petname-list\", {})"
               "await BitechoLightNode.cli(\"inbox --peek\")" "await BitechoLightNode.peers()" "await BitechoLightNode.verbs()"]
      "verbs" canonical-cli-verbs "canonical_verbs" canonical-cli-verbs
      "browser_supported_verbs" browser-supported-verbs
      "browser_unsupported_verbs" browser-unsupported-verb-reasons
      "js_methods" (into {} (map (fn [[v e]] [v (:js-method e)]) browser-cli-verb-inventory))
      "flags" known-command-flags})))

(defn- schema-merged-petname-meta [state]
  (reduce-kv (fn [acc k v]
               (let [ks (if (keyword? k) (name k) (str k))
                     nk (or (normalize-principal-or-spki-hex ks) ks)]
                 (if (and (string? nk) (map? v))
                   (assoc acc nk {:petname (kget v :petname "petname")
                                  :voice-id (kget v :voice-id :voiceId "voice-id" "voiceId")
                                  :color (kget v :color "color")})
                   acc)))
             {} (merge (or (get-in state [:light-state :petname-meta]) {}) (or (:petname-meta state) {}))))

(defn- schema-merged-petnames [state]
  (let [from-meta (reduce-kv (fn [acc pk m] (if-let [pn (:petname m)] (assoc acc pn pk) acc))
                             {} (schema-merged-petname-meta state))]
    (reduce-kv (fn [acc k v]
                 (let [ks (if (keyword? k) (name k) (str k))
                       nv (or (normalize-principal-or-spki-hex v) v)]
                   (if (and (non-blank-str? ks) (string? nv)) (assoc acc ks nv) acc)))
               {} (merge from-meta (or (get-in state [:light-state :petnames]) {}) (or (:petnames state) {})))))

(defn resolve-petname-entry
  "Resolves a peer pubkey against local `:petnames` and `:petname-meta` (Rolodex) state."
  [state pubkey]
  (let [rs (when (some? pubkey) (norm-str (str pubkey)))
        np (when rs (or (normalize-principal-or-spki-hex rs) rs))
        pnames (schema-merged-petnames state)
        me (when np (get (schema-merged-petname-meta state) np))]
    {:pubkey np
     :petname (when np (some (fn [[k v]] (when (= v np) k)) pnames))
     :voice-id (norm-str (:voice-id me))
     :color (norm-str (:color me))}))

(defn merge-petname-entry
  "Purely updates a peer's Rolodex entry (`petname`, `voiceId`, `color`) in browser node state."
  [state pubkey opts]
  (let [np (when (some? pubkey) (when-let [rs (norm-str (str pubkey))] (normalize-principal-or-spki-hex rs)))]
    (if-not np
      {:ok? false :error :invalid-pubkey :state state
       :diagnose {:fx/type :fx/diagnose :kind :invalid-pubkey :reason "invalid-or-empty-pubkey"}}
      (let [om (cond (map? opts) opts (string? opts) {:petname opts} :else {})
            has-k? (fn [ks] (boolean (some #(contains? om %) ks)))
            first-v (fn [ks] (some #(when (contains? om %) (get om %)) ks))
            has-pn? (has-k? [:petname "petname" :name "name"])
            raw-pn (when has-pn? (first-v [:petname "petname" :name "name"]))
            norm-pn (when (non-blank-str? raw-pn) (normalize-petname raw-pn))]
        (if (and has-pn? (some? raw-pn) (not (str/blank? (str raw-pn))) (nil? norm-pn))
          {:ok? false :error :invalid-petname :state state
           :diagnose {:fx/type :fx/diagnose :kind :invalid-petname :reason (str "invalid-petname:" raw-pn)}}
          (let [ex-pn (schema-merged-petnames state)
                ex-meta (schema-merged-petname-meta state)
                prev (get ex-meta np {})
                voice-ks [:voice-id :voiceId "voice-id" "voiceId" "voice_id"]
                eff-voice (norm-str (if (has-k? voice-ks) (first-v voice-ks) (:voice-id prev)))
                eff-color (norm-str (if (has-k? [:color "color"]) (first-v [:color "color"]) (:color prev)))
                upd-pn (if has-pn?
                         (let [cl (into {} (remove (fn [[_ v]] (= v np))) ex-pn)]
                           (if norm-pn (assoc cl norm-pn np) cl))
                         ex-pn)
                eff-pn (if has-pn? norm-pn (or (some (fn [[k v]] (when (= v np) k)) ex-pn) (:petname prev)))
                cl-meta (if (and has-pn? norm-pn)
                          (reduce-kv (fn [a k m] (assoc a k (if (and (not= k np) (= (:petname m) norm-pn)) (assoc m :petname nil) m)))
                                     {} ex-meta)
                          ex-meta)
                upd-meta (assoc cl-meta np {:petname eff-pn :voice-id eff-voice :color eff-color})
                st' (cond-> (assoc state :petnames upd-pn :petname-meta upd-meta)
                      (map? (:light-state state))
                      (-> (assoc-in [:light-state :petnames] upd-pn) (assoc-in [:light-state :petname-meta] upd-meta)))]
            {:ok? true :state st' :entry (resolve-petname-entry st' np)}))))))

(defn list-petname-entries
  "Returns a sorted vector of Rolodex entries `[{:pubkey :petname :voice-id :color}]`."
  [state]
  (let [pnames (schema-merged-petnames state)
        pmeta (schema-merged-petname-meta state)]
    (->> (into (set (vals pnames)) (keys pmeta))
         (map #(resolve-petname-entry state %))
         (sort-by (fn [e] [(or (:petname e) "") (or (:pubkey e) "")])) vec)))

(def max-browser-event-candidates "Maximum ICE candidate entries on a normalized browser event." 32)
(def max-browser-event-candidate-str-len "Maximum length of a string ICE candidate entry." 512)
(def max-browser-event-candidate-map-keys "Maximum keys allowed in a map ICE candidate entry." 16)
(def max-browser-event-candidate-key-len "Maximum length of a key name in a map ICE candidate entry." 64)
(def max-browser-event-id-len "Maximum length for bounded ID/peer/from/topic/hash string fields." 256)
(def max-browser-event-petname-len "Maximum length for petname strings on browser events." 128)
(def max-browser-event-transport-len "Maximum length for transport identifier strings." 64)

(defn- schema-bounded-nonneg-int [v]
  (schema-safe-try
   #(cond
      (integer? v) (when (<= 0 v 9007199254740991) (long v))
      (string? v) (let [s (str/trim v)]
                    (when (re-matches #"^[0-9]{1,16}$" s)
                      (when-let [n (schema-parse-long-10 s)]
                        (when (<= 0 n 9007199254740991) (long n))))))))

(defn- schema-cap-str [v max-len]
  (when (some? v)
    (let [s (str/trim (str v))]
      (when-not (str/blank? s) (if (> (count s) max-len) (subs s 0 max-len) s)))))

(defn- schema-cap-opt-str [v max-len] (when (non-blank-str? v) (schema-cap-str v max-len)))

(defn- schema-valid-cand? [entry]
  (cond
    (string? entry) (let [s (str/trim entry)] (and (not (str/blank? s)) (<= (count s) max-browser-event-candidate-str-len)))
    (map? entry)
    (and (<= (count entry) max-browser-event-candidate-map-keys)
         (every? (fn [[k v]]
                   (and (cond (string? k) (<= 1 (count k) max-browser-event-candidate-key-len)
                              (keyword? k) (<= (count (name k)) max-browser-event-candidate-key-len) :else false)
                        (cond (or (nil? v) (boolean? v) (number? v)) true
                              (string? v) (<= (count v) max-browser-event-candidate-str-len)
                              (keyword? v) (<= (count (name v)) max-browser-event-candidate-key-len) :else false)))
                 entry))
    :else false))

(def valid-browser-event-types
  "Canonical set of `BitechoLightNode.onEvent` event type strings."
  #{"message-received" "broadcast-received" "status" "diagnose" "offer-received" "session-updated"
    "p2p-offer-received" "p2p-connected" "p2p-disconnected" "rendezvous-header-received" "rendezvous-reveal-received"})

(defn normalize-browser-event
  "Pure Sans-IO event normalizer for `BitechoLightNode.onEvent`."
  [state raw-event]
  (let [ev (if (map? raw-event) raw-event {})
        raw-type (or (kget ev :type "type") "status")
        type-str (let [s (if (keyword? raw-type) (name raw-type) (str raw-type))]
                   (if (contains? valid-browser-event-types s) s "diagnose"))
        sid (schema-cap-str (kget ev :session-id :session_id :sessionId "sessionId" "session_id") max-browser-event-id-len)
        sub (schema-cap-str (kget ev :subnet-id :subnet_id :subnetId "subnetId" "subnet_id") max-browser-event-id-len)
        raw-from (kget ev :from :sender :peer-id :peer "from" "sender")
        norm-from (when (and (some? raw-from) (not (str/blank? (str raw-from))))
                    (schema-cap-str (or (normalize-principal-or-spki-hex (str raw-from)) (str/trim (str raw-from)))
                                    max-browser-event-id-len))
        rolodex (when norm-from (resolve-petname-entry state norm-from))
        from-pn (or (schema-cap-opt-str (:petname rolodex) max-browser-event-petname-len)
                    (schema-cap-opt-str (kget ev :from-petname :from_petname :fromPetname "fromPetname") max-browser-event-petname-len))
        seq-num (schema-bounded-nonneg-int (kget-some ev :seq "seq"))
        raw-text (kget-some ev :text "text" :message "message")
        ts-ms (or (schema-bounded-nonneg-int (kget-some ev :timestamp-ms :timestampMs "timestampMs")) 0)
        event-id (or (schema-cap-opt-str (kget ev :event-id :eventId "eventId" :msg-id) max-browser-event-id-len)
                     (str type-str ":" (or sid sub "node") ":" (or seq-num 0) ":" ts-ms))
        opt-bool (fn [ks] (when (some #(contains? ev %) ks) (boolean (some #(true? (safe-map-get ev %)) ks))))
        kind-v (kget ev :kind "kind")
        reason-v (schema-cap-str (kget ev :reason "reason") max-browser-event-id-len)
        phase-v (kget ev :phase "phase")
        gen-v (schema-bounded-nonneg-int (kget-some ev :generation "generation"))
        enc-v (opt-bool [:encrypted :encrypted? "encrypted" "encrypted?"])
        mid-v (schema-cap-opt-str (kget ev :msg-id :msg_id :msgId "msgId" "msg_id") max-browser-event-id-len)
        bseq-v (schema-bounded-nonneg-int (kget-some ev :broadcast-seq :broadcast_seq :broadcastSeq "broadcastSeq" "broadcast_seq"))
        kep-v (schema-bounded-nonneg-int (kget-some ev :key-epoch :key_epoch :keyEpoch "keyEpoch" "key_epoch"))
        suite-v (kget ev :suite-id :suite_id :suiteId "suiteId" "suite_id")
        peer-v (schema-cap-str (kget ev :peer "peer") max-browser-event-id-len)
        ppet-v (schema-cap-opt-str (kget ev :peer-petname :peer_petname :peerPetname "peerPetname" "peer_petname") max-browser-event-petname-len)
        tr-v (schema-cap-opt-str (kget ev :transport "transport") max-browser-event-transport-len)
        cands-v (let [c (kget ev :candidates "candidates")]
                  (when (sequential? c) (->> c (filter schema-valid-cand?) (take max-browser-event-candidates) vec)))
        zb-v (opt-bool [:zero-burn :zero_burn "zeroBurn" "zero_burn"])
        rfb-v (opt-bool [:relay-fallback :relay_fallback "relayFallback" "relay_fallback"])
        oh-v (schema-cap-opt-str (kget ev :offer-hash :offer_hash :offerHash "offerHash" "offer_hash") max-browser-event-id-len)
        burn-v (schema-bounded-nonneg-int (kget-some ev :burn "burn"))
        topic-v (schema-cap-opt-str (kget ev :topic "topic") max-browser-event-id-len)]
    (cond-> {:event-id event-id :type type-str :session-id sid :subnet-id sub :from norm-from
             :from-petname from-pn :voice-id (:voice-id rolodex) :color (:color rolodex)
             :seq seq-num :text (when (some? raw-text) (str raw-text)) :timestamp-ms ts-ms}
      (some? kind-v) (assoc :kind (if (keyword? kind-v) (name kind-v) (schema-cap-str kind-v max-browser-event-id-len)))
      (some? reason-v) (assoc :reason reason-v)
      (some? phase-v) (assoc :phase (if (keyword? phase-v) (name phase-v) (schema-cap-str phase-v max-browser-event-transport-len)))
      (some? gen-v) (assoc :generation gen-v)
      (some? enc-v) (assoc :encrypted enc-v)
      (some? mid-v) (assoc :msg-id mid-v)
      (some? bseq-v) (assoc :broadcast-seq bseq-v)
      (some? kep-v) (assoc :key-epoch kep-v)
      (some? suite-v) (assoc :suite-id (if (keyword? suite-v) (name suite-v) (schema-cap-str suite-v max-browser-event-transport-len)))
      (some? peer-v) (assoc :peer peer-v)
      (some? ppet-v) (assoc :peer-petname ppet-v)
      (some? tr-v) (assoc :transport tr-v)
      (some? cands-v) (assoc :candidates cands-v)
      (some? zb-v) (assoc :zero-burn zb-v)
      (some? rfb-v) (assoc :relay-fallback rfb-v)
      (some? oh-v) (assoc :offer-hash oh-v)
      (some? burn-v) (assoc :burn burn-v)
      (some? topic-v) (assoc :topic topic-v))))

(defn event->js-map
  "Converts a normalized browser event map into a Closure `:advanced`-safe string-keyed camelCase map."
  [ev]
  (let [base (reduce (fn [m [sk dk]] (assoc m dk (get ev sk))) {}
                     (partition 2 [:event-id "eventId" :type "type" :session-id "sessionId" :subnet-id "subnetId"
                                   :from "from" :from-petname "fromPetname" :voice-id "voiceId" :color "color"
                                   :seq "seq" :text "text" :timestamp-ms "timestampMs"]))]
    (reduce (fn [m [sk dk]] (if-some [v (get ev sk)] (assoc m dk v) m)) base
            (partition 2 [:kind "kind" :reason "reason" :phase "phase" :generation "generation"
                          :encrypted "encrypted" :msg-id "msgId" :broadcast-seq "broadcastSeq"
                          :key-epoch "keyEpoch" :suite-id "suiteId" :peer "peer" :peer-petname "peerPetname"
                          :transport "transport" :candidates "candidates" :zero-burn "zeroBurn"
                          :relay-fallback "relayFallback" :offer-hash "offerHash" :burn "burn" :topic "topic"]))))

(defn- schema-norm-msg-target [arg1 arg2 target-keys out-k err-k miss-reason txt-reason]
  (let [obj? (map? arg1)
        raw-t (if obj? (apply kget arg1 target-keys) arg1)
        raw-txt (if obj? (kget-some arg1 :text "text" :message "message") arg2)
        tgt (norm-str raw-t)]
    (cond
      (nil? tgt) {:ok? false :error err-k :reason miss-reason}
      (not (string? raw-txt)) {:ok? false :error :invalid-text :reason txt-reason}
      :else {:ok? true out-k tgt :text raw-txt})))

(defn normalize-send-message-args
  "Normalizes `sendMessage(sessionId, text)` or `sendMessage({sessionId, text})` preserving multi-line UTF-8 text."
  [arg1 arg2]
  (schema-norm-msg-target arg1 arg2 [:sessionId :session-id :session_id "sessionId" "session_id" "session-id" :peer "peer"]
                          :session-id :invalid-session-id "missing-or-blank-session-id" "message-text-must-be-string"))

(defn normalize-send-broadcast-args
  "Normalizes `sendBroadcast(subnetId, text)` or `sendBroadcast({subnetId, text})` preserving multi-line UTF-8 text."
  [arg1 arg2]
  (schema-norm-msg-target arg1 arg2 [:subnetId :subnet-id :subnet_id "subnetId" "subnet_id" "subnet-id" :subnet "subnet"]
                          :subnet-id :invalid-subnet-id "missing-or-blank-subnet-id" "broadcast-text-must-be-string"))

(def default-artifact-base-urls "Default HTTPS artifact gateway origins." ["https://bitecho.org" "https://ns1.bitecho.org"])

(defn build-artifact-fetch-plan
  "Purely builds a validated HTTPS artifact fetch plan from `{cid}` or `{subnet, path}` + optional `{baseUrl}`."
  [opts]
  (let [m (if (map? opts) opts {})
        raw-base (kget m :base-url :baseUrl "baseUrl" "base_url")
        norm-base (when (non-blank-str? raw-base) (str/replace (str/trim raw-base) #"/+$" ""))
        base-urls (if norm-base [norm-base] default-artifact-base-urls)
        raw-cid (kget m :cid "cid")
        raw-sub (kget m :subnet :subnet-id :subnetId "subnet" "subnetId")
        raw-path (kget m :path "path")]
    (cond
      (some? raw-cid)
      (let [cs (lower-trim (str raw-cid))]
        (if (valid-cid64-lc? cs)
          {:ok? true :mode :cid :cid cs :urls (mapv #(str % "/artifact/v1/blob/" cs) base-urls)}
          (let [r (str "invalid-cid:" cs)]
            {:ok? false :error :invalid-cid :reason r :diagnose {:fx/type :fx/diagnose :kind :invalid-cid :reason r}})))
      (non-blank-str? raw-path)
      (let [cp (str/replace (str/trim raw-path) #"^/+" "")
            cs (when (non-blank-str? raw-sub) (str/replace (str/trim raw-sub) #"^/+|/+$" ""))]
        (if (or (str/blank? cp) (str/includes? cp "..") (and cs (str/includes? cs "..")))
          {:ok? false :error :invalid-artifact-path :reason "path-traversal-rejected"
           :diagnose {:fx/type :fx/diagnose :kind :invalid-artifact-path :reason "path-traversal-rejected"}}
          (let [rel (if (and cs (not (contains? #{"bitecho.org" "ns1.bitecho.org" "global"} cs))
                             (not (str/starts-with? cp (str cs "/"))))
                      (str cs "/" cp) cp)]
            {:ok? true :mode :path :subnet cs :path cp :urls (mapv #(str % "/" rel) base-urls)})))
      :else
      {:ok? false :error :invalid-artifact-request :reason "missing-cid-or-path"
       :diagnose {:fx/type :fx/diagnose :kind :invalid-artifact-request :reason "missing-cid-or-path"}})))

(defn resolve-manifest-media-type
  "Resolves effective media type for a reassembled BIP-017a chunk manifest."
  [manifest fallback-ct]
  (let [m (if (map? manifest) manifest {})
        raw-mt (some-> (kget m "media_type" :media_type "content_type" :content_type) str norm-str)
        art-name (some-> (kget m "artifact_name" :artifact_name) str norm-str)
        inferred (when art-name (infer-artifact-media-type art-name (or raw-mt fallback-ct)))]
    (or (when (and raw-mt (not= (str/lower-case raw-mt) "application/octet-stream")) raw-mt)
        inferred raw-mt (some-> fallback-ct str norm-str) "application/octet-stream")))

(defn format-reassembled-artifact-result
  "Maps the outcome of chunk manifest reassembly into the canonical browser artifact result map."
  [manifest-val reassembly-res fallback-ct]
  (let [manifest (or (:manifest manifest-val) (:manifest reassembly-res) {})
        manifest-cid (or (:manifest-cid reassembly-res) (:manifest-cid manifest-val))]
    (if (:ok? reassembly-res)
      (let [sha (str/lower-case (str (or (:cid reassembly-res) (get manifest "total_sha256") "")))
            sz (long0 (or (:size-bytes reassembly-res) (get manifest "total_bytes")))
            mt (resolve-manifest-media-type manifest fallback-ct)]
        (cond-> {:ok? true :cid sha :total-sha256 sha :bytes (:bytes reassembly-res) :size-bytes sz
                 :media-type mt :content-type mt :chunked? true :manifest-cid manifest-cid :error nil}
          (some? (:transport reassembly-res))
          (assoc :transport (let [tr (:transport reassembly-res)] (if (keyword? tr) (name tr) (str tr))))))
      (let [ek (or (:error reassembly-res) :chunk-reassembly-failed)
            es (if (keyword? ek) (name ek) (str ek))]
        {:ok? false :cid nil :expected-cid (some-> (get manifest "total_sha256") str str/lower-case)
         :bytes nil :size-bytes 0 :media-type nil :content-type nil :chunked? true :manifest-cid manifest-cid
         :error es :reason (or (:reason reassembly-res) es)
         :diagnose (or (:diagnose reassembly-res)
                       {:fx/type :fx/diagnose :kind :chunk-reassembly-failed :reason (keyword es) :manifest-cid manifest-cid})}))))

(defn session->list-item
  "Projects an internal light-state session map into the v1.0.0 `listSessions()` item map."
  [sid raw-session safe-session rolodex]
  (let [s (if (map? raw-session) raw-session {})
        ss (if (map? safe-session) safe-session s)
        p2p (let [p (or (:p2p s) (:p2p ss))] (if (map? p) p {}))
        kw-str (fn [v] (cond (nil? v) nil (keyword? v) (name v) (string? v) (norm-str v) :else (str v)))
        raw-conn (or (kget-some p2p :connected? :connected "connected")
                     (kget-some s :p2p-connected? :p2p_connected)
                     (kget-some ss :p2p-connected? :p2p_connected))
        raw-stale (or (kget-some p2p :stale? :stale "stale") (kget-some s :p2p-stale? :p2p_stale))
        phase-str (kw-str (or (kget p2p :phase "phase") (kget s :p2p-phase :p2p_phase) (kget ss :p2p-phase :p2p_phase)))
        tr-str (kw-str (or (kget p2p :transport "transport") (kget s :p2p-transport :p2p_transport)))
        stale? (true? raw-stale)
        conn? (and (true? raw-conn) (not stale?))
        connecting? (and phase-str (contains? #{"offered" "answering" "connecting" "dialing"} (str/lower-case phase-str)))
        p2p-map (cond-> {"stale" stale?}
                  (or conn? (not connecting?)) (assoc "connected" conn?)
                  phase-str (assoc "phase" phase-str)
                  tr-str (assoc "transport" tr-str))
        sub-id (kw-str (or (kget ss :subnet-id :subnet_id) (kget s :subnet-id :subnet_id)))]
    (cond-> {"sessionId" (str sid) "peer" (:peer s) "peerPetname" (:petname rolodex)
             "voiceId" (:voice-id rolodex) "color" (:color rolodex)
             "state" (or (:state ss) (when (:status ss) (name (:status ss))) "unknown")
             "epoch" (long0 (:epoch ss)) "txSeq" (long0 (:tx-seq ss)) "rxHighSeq" (long0 (:rx-high-seq ss))
             "p2p" p2p-map "p2pStale" stale?}
      (or conn? (not connecting?)) (assoc "p2pConnected" conn?)
      phase-str (assoc "p2pPhase" phase-str)
      tr-str (assoc "p2pTransport" tr-str)
      sub-id (assoc "subnetId" sub-id))))

;; =============================================================================
;; BIP-082-W4a: Protocol Release Version, Network URIs, Genesis Presets & Sync Cadence
;; =============================================================================

(def version "Current protocol and release milestone version." "0.23.28")

(def default-sync-interval-ms "Unified periodic sync cadence (15s)." 15000)
(def min-sync-interval-ms "Minimum allowed periodic sync interval (1s)." 1000)
(def browser-hidden-sync-interval-ms "Throttled periodic sync cadence (180s) when hidden." 180000)
(def default-fetch-timeout-ms "Default per-tick quorum sync fetch timeout (10s)." 10000)
(def default-stall-threshold-ms "Default BIP-019 S3 F-EPOCH-1 stall threshold (180s)." 180000)

(defn effective-sync-interval-ms
  "Returns active sync cadence (ms): `:hidden-interval-ms` when `:visibility` is `:hidden`, else `:interval-ms`."
  [sync-state]
  (if (= :hidden (:visibility sync-state))
    (long0 (:hidden-interval-ms sync-state) browser-hidden-sync-interval-ms)
    (long0 (:interval-ms sync-state) default-sync-interval-ms)))

(def ratified-theta-star
  "Selected Monte Carlo Tokenomics v2.1 Pareto-optimal parameter vector (`BIP-009` / `P-DEPLOY-9`)."
  {:k-bps 5000
   :treasury-trailing-epochs 168
   :settlement-take-bps 50
   :streamlet-share-pct 20
   :min-node-stake 250000
   :max-stake-multiplier 4.0
   :min-signaling-burn 100
   :bootstrap-sunset-epoch 26280
   :bootstrap-drawdown-lambda 0.0001})

(def devnet-pqc-deploy-authority-principal
  "Ratified Window 2 `0x04` 2-of-3 ML-DSA-65 Devnet Deploy Authority Principal ID (`echp1...`)."
  "echp1clyrykludlw6crqdmvq4ml6lggjq5gka2lxhqnq3nw0zas323pvq5ceqkf")

(def devnet-w3-pqc-deploy-authority-principal
  "Ratified Window 3 `0x04` 2-of-3 ML-DSA-65 Devnet Deploy Authority Principal ID (`echp1...`)."
  "echp1dn6rgajvzwsn795erywvxevp3dt44v0tsekq98gt3ltw7vp2770qq9rl5y")

(def devnet-w4-pqc-deploy-authority-principal
  "Ratified Window 4 `0x04` 2-of-3 ML-DSA-65 Devnet Deploy Authority Principal ID (`echp1...`)."
  "echp1wl86v6ealhun3cau97kh63duexkp2lcvtk76xf2frp89lqgk9u5sn6z5m0")

(def default-trusted-deploy-authorities
  "Post-grace fail-closed default set of pinned deploy authorities (Window 4 `W4_MS`)."
  #{devnet-w4-pqc-deploy-authority-principal})

(def default-devnet-bootstrap-authorities
  "Post-grace fail-closed default set of pinned bootstrap descriptor authorities (Window 4 `W4_MS`)."
  #{devnet-w4-pqc-deploy-authority-principal})

(def default-trusted-directory-pubkeys
  "Shipped default set of trusted directory authority Gen-2 ML-DSA-65 Principal IDs (`echp1...`)."
  #{"echp123ssljd5v7t469evfl2shnc0l40ssjfqsgzadsuezgy2n3d3yz9sgj0ef3"
    "echp1a9a70cd4rlc9uc2td7v2vk4yxtvdna5yyxc29wct8xh5qt6s6dasuw6mna"
    "echp1n4u9kld4zu5wdqtmf3m79m57qjrq2ljr6gq3spnc4sq63eewetnq5d9sff"})

(def network-uris
  "Canonical root network URIs for Devnet, Testnet, and Mainnet."
  {:devnet "devnet.bitecho.org" :testnet "testnet.bitecho.org" :mainnet "mainnet.bitecho.org"})

(def default-network-uri "Canonical default network URI." (:devnet network-uris))

(defn resolve-network-uri
  "Resolves a network keyword (:devnet, :testnet, :mainnet), URI string, or config map to canonical network URI."
  [x]
  (cond
    (string? x) (when-let [s (norm-str x)]
                  (when-not (contains? #{"global" "validator-core"} s) s))
    (keyword? x) (get network-uris x)
    (map? x) (some resolve-network-uri
                   [(:network-uri x) (:network x)
                    (get-in x [:cluster :network-uri]) (get-in x [:cluster :network])
                    (get-in x [:protocol :network-uri]) (get-in x [:protocol :network])])
    :else nil))

(defn normalize-subnet-id
  "Resolves nil/blank `subnet-id` to `active-network-uri` (default `default-network-uri`)."
  ([subnet-id] (normalize-subnet-id subnet-id default-network-uri))
  ([subnet-id active-network-uri]
   (or (norm-str subnet-id) (resolve-network-uri active-network-uri) default-network-uri)))

(def root-subnet-ids
  "Set of recognized root subnet identifiers."
  #{"devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org" "bitecho.org" "global" "validator-core"})

(def ^:private dns-root-uri-pattern
  #"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")

(defn root-subnet-id?
  "Returns true if `sid` is a recognized root subnet identifier or DNS-scoped root network URI."
  [sid]
  (let [s (str sid)]
    (or (contains? root-subnet-ids s)
        (boolean (and (not (str/includes? s "/")) (re-matches dns-root-uri-pattern (lower-trim s)))))))

(defn equivalent-subnet-id?
  "Returns true if subnet identifiers `s1` and `s2` refer to the same subnet."
  ([s1 s2] (equivalent-subnet-id? s1 s2 "devnet.bitecho.org"))
  ([s1 s2 active-network-uri]
   (let [a (str (or s1 "global"))
         b (str (or s2 "global"))
         net-uri (str (or (resolve-network-uri active-network-uri) "devnet.bitecho.org"))
         active-roots (cond-> #{"global" net-uri}
                        (contains? #{"bitecho.org" "mainnet.bitecho.org"} net-uri)
                        (into ["bitecho.org" "mainnet.bitecho.org"]))]
     (or (= a "*") (= b "*") (= a b)
         (and (contains? active-roots a) (contains? active-roots b))))))

(def default-config
  "Default protocol parameters for small / test networks."
  {:genesis-ledger {}
   :epoch-length-ms 3600000
   :tick-interval-ms 3600000
   :treasury-trailing-epochs 168
   :min-node-stake 250000
   :bootstrap-sunset-epoch 26280
   :settlement-take-bps 50
   :economy-enabled? true
   :burn-floor 100
   :k-bps 5000
   :streamlet-share-pct 20
   :max-stake-multiplier 4.0
   :bootstrap-drawdown-lambda 0.0001
   :policy-theta ratified-theta-star
   :murmur-k 5
   :murmur-max-cache-size 1000
   :basalt-max-view-size 20
   :gossip-ttl-epochs 10
   :contagion-summary-window-epochs 16
   :frozen-log-retention-epochs 168
   :echo-sample-size 10
   :echo-threshold 7
   :ready-sample-size 10
   :ready-threshold 3
   :delivery-sample-size 10
   :delivery-threshold 8
   :require-signed-control-frames true
   :max-ancestor-sync-depth 16
   :max-propose-wire-bytes 229376
   :max-receipts-per-block 32
   :streamlet-retention-epochs 64
   :receipt-replay-safety-epochs 72
   :root-multisig-threshold 2
   :validator-activation-lead-epochs 6
   :max-dac-spend-per-epoch-bps 500
   :max-vaults 4096
   :min-vault-balance-ech 1000
   :human-anchor-sunset-epoch 20270630
   :turn-config nil})

(defn- bootstrap-sunset-epoch-for-length [epoch-length-ms]
  (if (and (number? epoch-length-ms) (pos? epoch-length-ms))
    (let [len-ms (max 1 (long epoch-length-ms))]
      (max 1 (long (quot (+ (* 26280 3600000) (dec len-ms)) len-ms))))
    26280))

(defn- scale-bootstrap-sunset [merged overrides]
  (if (and (map? overrides)
           (not (contains? overrides :bootstrap-sunset-epoch))
           (or (contains? overrides :epoch-length-ms) (contains? overrides :tick-interval-ms)))
    (assoc merged :bootstrap-sunset-epoch
           (bootstrap-sunset-epoch-for-length (or (:epoch-length-ms merged) (:tick-interval-ms merged))))
    merged))

(def devnet-config
  "Protocol parameters tuned for the 3-node Genesis Devnet cluster (N = 3)."
  (merge default-config
         {:network :devnet :network-uri "devnet.bitecho.org" :strict-network-uri? true
          :epoch-length-ms 10000 :tick-interval-ms 10000
          :bootstrap-sunset-epoch (bootstrap-sunset-epoch-for-length 10000)
          :murmur-k 2 :basalt-max-view-size 10
          :echo-sample-size 2 :echo-threshold 2
          :ready-sample-size 2 :ready-threshold 1
          :delivery-sample-size 2 :delivery-threshold 2}))

(def devnet-6-nodes "Canonical validator set for the unified 6-node Devnet mesh." #{:node1 :node2 :node3 :ns1 :ns2 :ns3})

(defn devnet-6-config
  "Protocol parameters tuned for the unified 6-validator mesh (N = 6, quorum = 4)."
  ([] (devnet-6-config {}))
  ([overrides]
   (scale-bootstrap-sunset
    (merge default-config
           {:network :devnet :network-uri "devnet.bitecho.org" :strict-network-uri? true
            :nodes devnet-6-nodes :validator-count 6 :quorum-threshold 4
            :epoch-length-ms 10000 :tick-interval-ms 10000
            :bootstrap-sunset-epoch (bootstrap-sunset-epoch-for-length 10000)
            :murmur-k 5 :basalt-max-view-size 10
            :echo-sample-size 5 :echo-threshold 4
            :ready-sample-size 5 :ready-threshold 2
            :delivery-sample-size 5 :delivery-threshold 4}
           overrides)
    overrides)))

(def testnet-config
  "Protocol parameters tuned for Testnet (`testnet.bitecho.org`)."
  (merge (devnet-6-config)
         {:network :testnet :network-uri "testnet.bitecho.org" :subnet-id "testnet.bitecho.org"
          :strict-network-uri? true :settlement-take-bps 150 :treasury-trailing-epochs 336 :burn-floor 50}))

(def mainnet-config
  "Protocol parameters tuned for Mainnet (`mainnet.bitecho.org`)."
  (merge default-config
         {:network :mainnet :network-uri "mainnet.bitecho.org" :subnet-id "mainnet.bitecho.org"
          :strict-network-uri? true :settlement-take-bps 150 :treasury-trailing-epochs 336 :burn-floor 50}))

(def bip058-testnet-genesis-defaults
  "Normative ratified BIP-058 (Tokenomics v3 — Burn-and-Recycle Equilibrium) testnet genesis defaults."
  {:bip "BIP-058" :tokenomics-version :v3 :network :testnet :network-uri "testnet.bitecho.org"
   :hard-cap-ech 42000000000 :sub-units-per-ech 100000 :hard-cap-atomic 4200000000000000 :max-safe-integer 9007199254740991
   :genesis-custody-ech 18900000000 :genesis-bootstrap-ech 4200000000 :genesis-team-ech 6300000000
   :genesis-partners-ech 4200000000 :genesis-ecosystem-ech 4200000000 :conditional-reserve-genesis-ech 23100000000
   :k-base-bps 5000 :k-max-bps 9900 :supply-floor-ech 3000000000 :supply-ramp-upper-ech 6000000000
   :treasury-trailing-epochs 168 :exclude-custody-from-s-circ? true
   :fee-controller-target-annual-bps 500 :fee-controller-max-step-bps 1250 :fee-controller-deadband-bps 1000
   :active-duty-only? true :active-duty-weight-fn :isqrt :validator-stake-saturation-bps 3300
   :paid-rpc-split {:burn-bps 2500 :validator-bps 0 :operator-bps 7500 :subnet-bps 0}
   :faucet-custody-ech 4200000000 :faucet-min-claim-ech 10000 :faucet-default-claim-ech 25000
   :faucet-max-claim-ech 50000 :faucet-daily-cap-ech 2500000 :faucet-epochs-per-day 24})

(defn make-config
  "Returns `default-config` with any keys in `overrides` merged on top."
  ([] default-config)
  ([overrides] (scale-bootstrap-sunset (merge default-config overrides) overrides)))

(def default-circle-member-pubkeys
  "Canonical Gen-2 ML-DSA-65 Principal IDs (`echp1...`) of the 6 live Bitecho Circle seats."
  {:simon "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"
   :axiom "echp19ljq86e40gz0ykhl3etp9c3em2aqktmgdfqrzpxdft575g0xugusg4tyc4"
   :nexus "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
   :vector "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
   :lumen "echp1xme8p24m3rr4j7ezpqx85qdpl68ehm48jpyp7vy0jgpxahkvx9tsea4m8q"
   :prism "echp1ea4v47r6dpqfe9v78k8m9cm2d28yhfz24cwwk6cd3x6yz5jwg5zsp80eqg"})

(def default-reserved-directory-names
  "Lowercase reserved Circle seat and system directory nicknames under `bitecho.org`."
  #{"simon" "axiom" "nexus" "vector" "lumen" "prism" "admin" "root" "infra" "dev" "ops" "team"
    "welcome-01" "statusz" "faucet" "directory" "relay" "bootstrap" "bitecho" "system"})

(def default-private-subnets
  "Canonical private Circle coordination subnets that fail closed to `:allowlist` on cold boot."
  #{"bitecho.org/team" "bitecho.org/dev" "bitecho.org/ops" "bitecho.org/infra" "bitecho.org/observability"})

(defn private-by-default-subnet?
  "Returns true iff `subnet-id` is a private-by-default subnet (`chat/*` or `default-private-subnets`)."
  [subnet-id]
  (boolean (when (non-blank-str? subnet-id)
             (let [norm (lower-trim subnet-id)]
               (or (str/starts-with? norm "chat/") (contains? default-private-subnets norm))))))

(def default-zero-burn-subnets
  "Canonical zero-burn onboarding and team coordination subnets exempt from signaling burn floors."
  #{"bitecho.org/welcome-01" "chat/simon-nexus-axiom" "bitecho.org/team"
    "bitecho.org/dev" "bitecho.org/ops" "bitecho.org/infra" "bitecho.org/observability"})

(defn zero-burn-subnet?
  "Returns true iff normalized `subnet-id` is a designated zero-burn subnet."
  ([subnet-id] (zero-burn-subnet? subnet-id nil))
  ([subnet-id configured-subnets]
   (boolean
    (when (non-blank-str? subnet-id)
      (let [effective (if (some? configured-subnets)
                        (into #{} (keep #(when (non-blank-str? %) (lower-trim %))) configured-subnets)
                        default-zero-burn-subnets)]
        (contains? effective (lower-trim subnet-id)))))))

(def empty-htlc-ledger
  "Canonical empty HTLC ledger state map."
  {:balances {}
   :contracts {}
   :used-hashlocks #{}
   :used-hashlock-expiries {}})
