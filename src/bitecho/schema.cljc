(ns bitecho.schema
  "BIP-048 Wave 1: Zero-dependency pure `.cljc` declarative verb/entity schema registry
   (`SC-1`, `SC-2`, `SC-4a`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand.
   - Strict fail-closed conformance on `:cli` / `:rpc` / `:mcp` / missing `:ingress`
     (returning `:missing`, `:invalid`, `:excess`, and self-correcting `:valid-flags` hints).
   - Open-world `:excess` preservation on versioned `:wire` envelopes (`N / N-1`).
   - Closed secret-key rejection on `:fx/persist` payloads (`:secret-persist-rejected`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]))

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

(defn parse-long-safe
  "Parses a number or string into a `long` safely. Returns `default-val` (default `nil`) on failure or nil."
  ([v] (parse-long-safe v nil))
  ([v default-val]
   (cond
     (integer? v) (long v)
     (number? v) (if (platform/finite? v) (platform/trunc v) default-val)
     (string? v) (if-let [n (platform/parse-long v 10)]
                   (if (platform/safe-int? n) n default-val)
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
               (str/starts-with? hex-str pqc/ed25519-spki-prefix-hex))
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
        (= 64 (count clean)) (str pqc/ed25519-spki-prefix-hex clean)
        :else clean))))

(defn normalize-ed25519-pubkey-hex
  "Returns lowercase trimmed 64-char raw or 88-char SPKI Ed25519 pubkey hex string, else `nil`."
  [s]
  (when (non-blank-str? s)
    (let [t (str/lower-case (str/trim s))]
      (when (or (re-matches #"[0-9a-f]{64}" t)
                (and (= 88 (count t))
                     (str/starts-with? t pqc/ed25519-spki-prefix-hex)
                     (re-matches #"[0-9a-f]{88}" t)))
        t))))

(defn valid-principal?
  "Returns true iff `x` is a checksum-verified `echp1...`/`ech1...` principal or valid 64/88-hex Ed25519 key."
  [x]
  (boolean
   (when (and (string? x) (not (str/blank? x)))
     (let [sl (str/lower-case (str/trim x))]
       (cond
         (str/starts-with? sl "echp1") (:ok? (crypto/bech32m->principal sl))
         (str/starts-with? sl "ech1") (:ok? (crypto/bech32m->pubkey-strict sl))
         (= 88 (count sl)) (and (str/starts-with? sl pqc/ed25519-spki-prefix-hex)
                                (re-matches #"[0-9a-f]{88}" sl))
         (= 64 (count sl)) (re-matches #"[0-9a-f]{64}" sl)
         :else false)))))

(defn non-blank-string?
  "Returns true iff `x` is a non-blank string."
  [x]
  (boolean (and (string? x) (not (str/blank? x)))))

(defn safe-long-int?
  "Returns true iff `x` is an integer within signed 64-bit `long` range (guards against BigInt overflow
   and non-numeric casts across JVM and CLJS)."
  [x]
  (boolean
   #?(:clj (and (integer? x)
                (>= x -9223372036854775808)
                (<= x 9223372036854775807))
      :cljs (and (integer? x) (platform/safe-int? x)))))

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
  "Returns true iff `x` is a byte array (JVM) or Uint8Array (CLJS)."
  [x]
  (platform/bytes-buf? x))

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
       (platform/safe-try #(requiring-resolve 'bitecho.sci.sandbox/eval-plugin-invocation)))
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

(defn- raw-bytes-cid [bs] (str/lower-case (crypto/sha256-hex bs)))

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

