(ns bitecho.transport.rpc
  "BIP-039 Wave C (Pillar 1): Pure Sans-IO `.cljc` Transport-Agnostic RPC Framing,
   MTU Enforcement, Tier 2 Payment Parity & Generation-Tagged Correlation Reducer.

   Rules enforced:
   - Rule 2 (Pure Sans-IO): Zero network I/O, zero wall-clock reads, zero mutable state.
   - Rule 4 (Single Authority): Client in-flight correlation is a single generation-tagged
     map updated exclusively by `(reduce-rpc-client state event) -> [new-state effects]`.
   - Rule 5 (Zero Silent Failures): Every invalid frame, MTU violation, missing voucher,
     stale-generation response, unknown req-id, timeout, or transport reset emits a
     counted `:diagnose` effect."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.data :as core-data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.physics.receipt :as phys-receipt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Canonical RPC Operations, MTU Bound & Tier-2 Payment Policy
;; =============================================================================

(def supported-rpc-ops
  "Exact 15 canonical RPC ops: BIP-039 Draft 2 rev 2 §2 Pillar 1 + `:statusz` Tier 1 read
   + BIP-UNIFIED-STORAGE-RPC-PHASE2 stateless `:blob-put-chunk` (retaining `:blob-put` n+1 alias)."
  #{:relay-send
    :relay-poll
    :relay-ack
    :chain-state
    :statusz
    :blob-put
    :blob-put-chunk
    :blob-get-chunk
    :pointer-put
    :pointer-get
    :pointer-list
    :directory-register
    :directory-lookup
    :datalog-query
    :capability-invoke})

(def mutating-storage-rpc-ops
  "Mutating storage RPC ops that require a cryptographically verified outer envelope `:sender`."
  #{:blob-put
    :blob-put-chunk
    :pointer-put})

(def ^:const max-blob-chunk-bytes
  "BIP-022 / BIP-UNIFIED-STORAGE-RPC-PHASE2 WebRTC/UDP DataChannel MTU-safe chunk bound (192 KiB)."
  chunk-const/max-rpc-storage-chunk-bytes)

(def ^:const legacy-http-sunset-releases
  "Hard 1-release sunset for transitional legacy HTTP compatibility routes
   (`/relay/v1/*`, `/artifact/v1/*`, `/directory/v1/*`)."
  1)

(def paid-read-rpc-ops
  "RPC ops subject to Tier 2 `:voucher` / Spend-DAC verification once paid reads engage."
  #{:blob-get-chunk
    :datalog-query
    :capability-invoke})

(def tier-1-core-protocol-legacy-prefixes
  "Day-1 Tier 1 core-protocol allowlist for transitional legacy HTTP routes
   (never serves arbitrary Tier 2 blobs unauthenticated when paid reads engage)."
  ["/relay/v1/"
   "/directory/v1/"
   "/artifact/v1/pointer"
   "/artifact/v1/list"])

(defn- hex64?
  [s]
  (boolean (and (string? s)
                (= 64 (count s))
                (re-matches #"[0-9a-fA-F]{64}" s))))

;; =============================================================================
;; 2. Uniform `:rpc-req` / `:rpc-res` Frame Constructors & Validators
;; =============================================================================

(defn make-rpc-req
  "Constructs a canonical `:rpc-req` frame."
  ([req-id op payload]
   (make-rpc-req req-id op payload nil))
  ([req-id op payload voucher]
   (cond-> {:type :rpc-req
            :req-id (str req-id)
            :op op
            :payload (or payload {})}
     (some? voucher) (assoc :voucher voucher))))

(defn make-rpc-res
  "Constructs a canonical `:rpc-res` frame."
  ([req-id ok? data]
   (make-rpc-res req-id ok? data nil))
  ([req-id ok? data error]
   {:type :rpc-res
    :req-id (str req-id)
    :ok? (boolean ok?)
    :data (or data {})
    :error error}))

(defn- fail-diagnose
  [error extra]
  (let [diag (merge {:fx/type :fx/diagnose :type :diagnose :reason error} extra)]
    {:ok? false
     :error error
     :diagnose diag}))

(defn- byte-array?
  [x]
  #?(:clj (bytes? x)
     :cljs (instance? js/Uint8Array x)))

(defn- byte-array-len
  [b]
  #?(:clj (alength ^bytes b)
     :cljs (.-length b)))

(defn validate-rpc-req
  "Validates a `:rpc-req` frame including op membership, BIP-022 192 KiB `:blob-get-chunk`
   MTU bounds, and BIP-UNIFIED-STORAGE-RPC-PHASE2 stateless `:blob-put-chunk` (1 <= len <= 192 KiB
   + SHA-256(:bytes) == :cid, zero partial reassembly buffers), `:pointer-put`, and `:pointer-get`.
   Fails closed with counted `:diagnose`."
  [req]
  (cond
    (not (map? req))
    (fail-diagnose :invalid-rpc-frame {:detail "not-a-map"})

    (not= :rpc-req (:type req))
    (fail-diagnose :invalid-rpc-frame {:detail "expected-type-rpc-req" :got (:type req)})

    (or (not (string? (:req-id req))) (str/blank? (:req-id req)))
    (fail-diagnose :missing-rpc-req-id {})

    (not (contains? supported-rpc-ops (:op req)))
    (fail-diagnose :unsupported-rpc-op {:op (:op req)})

    (not (map? (:payload req)))
    (fail-diagnose :invalid-rpc-payload {:op (:op req)})

    (= :blob-get-chunk (:op req))
    (let [{:keys [cid offset length]} (:payload req)]
      (cond
        (not (hex64? cid))
        (fail-diagnose :invalid-chunk-cid {:cid cid})

        (or (not (integer? offset)) (neg? (long offset)))
        (fail-diagnose :invalid-chunk-range {:offset offset :length length})

        (or (not (integer? length)) (<= (long length) 0))
        (fail-diagnose :invalid-chunk-range {:offset offset :length length})

        (> (long length) max-blob-chunk-bytes)
        (fail-diagnose :chunk-length-exceeds-mtu
                       {:length (long length) :max-bytes max-blob-chunk-bytes})

        :else
        {:ok? true :req req}))

    (= :blob-put-chunk (:op req))
    (let [{:keys [cid bytes]} (:payload req)]
      (cond
        (not (hex64? cid))
        (fail-diagnose :invalid-chunk-cid {:cid cid})

        (or (not (byte-array? bytes)) (<= (byte-array-len bytes) 0))
        (fail-diagnose :invalid-chunk-bytes {:cid cid})

        (> (byte-array-len bytes) max-blob-chunk-bytes)
        (fail-diagnose :chunk-length-exceeds-mtu
                       {:cid cid
                        :length (byte-array-len bytes)
                        :max-bytes max-blob-chunk-bytes})

        (not= (str/lower-case cid)
              (str/lower-case (crypto/sha256-hex bytes)))
        (fail-diagnose :chunk-cid-mismatch
                       {:cid (str/lower-case cid)
                        :length (byte-array-len bytes)})

        :else
        {:ok? true :req req}))

    (= :pointer-put (:op req))
    (let [{:keys [pointer]} (:payload req)]
      (if (map? pointer)
        {:ok? true :req req}
        (fail-diagnose :invalid-pointer-payload {:op :pointer-put})))

    (= :pointer-get (:op req))
    (let [{:keys [path]} (:payload req)]
      (if (and (string? path) (not (str/blank? path)))
        {:ok? true :req req}
        (fail-diagnose :invalid-pointer-query {:op :pointer-get :path path})))

    :else
    {:ok? true :req req}))

(defn validate-rpc-res
  "Validates a `:rpc-res` frame."
  [res]
  (cond
    (not (map? res))
    (fail-diagnose :invalid-rpc-response {:detail "not-a-map"})

    (not= :rpc-res (:type res))
    (fail-diagnose :invalid-rpc-response {:detail "expected-type-rpc-res" :got (:type res)})

    (or (not (string? (:req-id res))) (str/blank? (:req-id res)))
    (fail-diagnose :missing-rpc-req-id {})

    (not (boolean? (:ok? res)))
    (fail-diagnose :invalid-rpc-response {:detail "missing-ok-bool"})

    :else
    {:ok? true :res res}))

;; =============================================================================
;; 2b. Canonical JSON Wire Serialization / Deserialization (H2.3)
;; =============================================================================

(defn- kw->wire-key
  "Preserves keyword namespaces as flat snake_case wire keys
   (e.g. `:pointer/seq` -> `\"pointer_seq\"`, `:pointer/target` -> `\"pointer_target\"`)
   and normalizes kebab-case to snake_case for cross-runtime JSON fidelity.

   BIP-039 Wave D (L2) Wire Contract Note:
   JSON objects do not carry Clojure keyword namespaces. Outbound `rpc-res->json-map`
   flattens `:ns/name` to `\"ns_name\"`, and inbound `keywordize-json-keys` restores
   `\"ns_name\"` to flat kebab-case `:ns-name` (e.g. `:pointer-seq`, NOT `:pointer/seq`).
   Callers consuming JSON-roundtripped RPC `:data` should read flat kebab-case keys."
  [k]
  (let [raw (cond
              (keyword? k) (if-let [ns-s (namespace k)]
                             (str ns-s "_" (name k))
                             (name k))
              :else (str k))]
    (-> raw
        (str/replace #"-" "_")
        (str/replace #"\?$" ""))))

(defn- normalize-json-value
  [v]
  (cond
    (keyword? v) (if-let [ns-s (namespace v)]
                   (str ns-s "/" (name v))
                   (name v))
    (symbol? v) (str v)
    (map? v) (into {} (map (fn [[k val]] [(kw->wire-key k) (normalize-json-value val)]) v))
    (set? v) (mapv normalize-json-value v)
    (sequential? v) (mapv normalize-json-value v)
    :else v))

(defn rpc-res->json-map
  "Converts an internal `:rpc-res` frame to canonical snake_case JSON wire shape
   (`{\"type\" \"rpc-res\", \"req_id\" ..., \"ok\" bool, \"data\" ..., \"error\" ...}`),
   preserving namespaced keys like `:pointer/seq` -> `\"pointer_seq\"`."
  [res]
  (cond-> {"type" "rpc-res"
           "req_id" (str (or (:req-id res) ""))
           "ok" (boolean (:ok? res))
           "data" (normalize-json-value (or (:data res) {}))
           "error" (when-let [e (:error res)]
                     (if (keyword? e) (name e) (str e)))}
    (:settlement-receipt res) (assoc "settlement_receipt" (normalize-json-value (:settlement-receipt res)))
    (:diagnose res) (assoc "diagnose" (normalize-json-value (:diagnose res)))))

(defn- json-key->kw
  "Normalizes a JSON string or keyword key (snake_case or kebab-case) to a kebab-case keyword."
  [k]
  (cond
    (keyword? k) k
    (string? k) (keyword (str/replace k #"_" "-"))
    :else (keyword (str k))))

(defn- keywordize-json-keys
  "Recursively keywordizes string-keyed JSON maps into kebab-case keyword maps so
   `validate-rpc-req`, `enforce-rpc-voucher-policy`, and all 13 RPC handlers see
   identical keyword keys across `:wire` (Fressian) and `:http` (`JSON.parse`)."
  [v]
  (cond
    (map? v) (into {} (map (fn [[k val]] [(json-key->kw k) (keywordize-json-keys val)]) v))
    (sequential? v) (mapv keywordize-json-keys v)
    :else v))

(defn json-map->rpc-req
  "Normalizes a JSON-decoded map (string or keyword keys) into a canonical `:rpc-req` frame,
   recursively keywordizing `:payload` and `:voucher` maps (BIP-039 Wave C H1)."
  [raw]
  (when (map? raw)
    (let [get-any (fn [& ks] (some #(get raw %) ks))
          raw-op (get-any :op "op")
          op-kw (cond
                  (keyword? raw-op) raw-op
                  (and (string? raw-op) (not (str/blank? raw-op))) (keyword (str/replace raw-op #"_" "-"))
                  :else nil)
          req-id (get-any :req-id :req_id "req_id" "req-id")
          raw-payload (or (get-any :payload "payload") {})
          payload (if (map? raw-payload) (keywordize-json-keys raw-payload) raw-payload)
          raw-voucher (get-any :voucher "voucher")
          voucher (if (map? raw-voucher) (keywordize-json-keys raw-voucher) raw-voucher)
          raw-payment (get-any :payment "payment")]
      (cond-> {:type :rpc-req
               :req-id (if (some? req-id) (str req-id) "")
               :op op-kw
               :payload payload}
        (some? voucher) (assoc :voucher voucher)
        (map? raw-payment) (assoc :payment raw-payment)))))

(defn json-map->rpc-res
  "Normalizes a JSON-decoded map (string or keyword keys) into a canonical `:rpc-res` frame,
   recursively keywordizing `:data`, and validates it via `validate-rpc-res`."
  [raw]
  (if-not (map? raw)
    (fail-diagnose :invalid-rpc-response {:detail "not-a-map"})
    (let [get-any (fn [& ks]
                    (some (fn [k] (when (contains? raw k) (get raw k))) ks))
          req-id (get-any :req-id :req_id "req_id" "req-id")
          ok-val (get-any :ok? :ok "ok" "ok?")
          raw-data (or (get-any :data "data") {})
          data (if (map? raw-data) (keywordize-json-keys raw-data) raw-data)
          err-raw (get-any :error "error")
          err-kw (cond
                   (nil? err-raw) nil
                   (keyword? err-raw) err-raw
                   (and (string? err-raw) (not (str/blank? err-raw))) (keyword err-raw)
                   :else :rpc-error)
          res (make-rpc-res (or req-id "") (boolean ok-val) data err-kw)]
      (validate-rpc-res res))))

;; =============================================================================
;; 3. Tier 2 `:voucher` Cryptographic Spend-DAC Parity & Legacy HTTP Sunset (L3/L4)
;; =============================================================================

(defn- norm-voucher-key
  [k]
  (-> (name k) (str/replace #"([a-z])([A-Z])" "$1-$2") str/lower-case (str/replace "_" "-") keyword))

(defn- norm-kw-token
  [x]
  (cond
    (keyword? x) x
    (string? x) (when-let [s (not-empty (str/trim x))]
                  (keyword (if (str/starts-with? s ":") (subs s 1) s)))
    :else nil))

(defn- normalize-voucher-keys
  [m]
  (reduce-kv (fn [acc k v]
               (if (or (keyword? k) (string? k))
                 (let [nk (norm-voucher-key k)]
                   (if (and (contains? acc nk) (string? k)) acc (assoc acc nk v)))
                 acc))
             {} m))

(defn- normalize-spend-dac-voucher
  "Normalizes a `:spend-dac` voucher map from either Fressian (keyword keys) or
   JSON/JS-decoded (kebab-case, snake_case, or camelCase string/keyword keys) form into
   the canonical record expected by `bitecho.economy.spend-dac/verify-spend-dac-signature`."
  [voucher]
  (when (map? voucher)
    (let [m (normalize-voucher-keys voucher)
          raw-ops (:allowed-ops m)
          norm-ops (when (some? raw-ops) (into #{} (keep norm-kw-token) raw-ops))]
      (cond-> {:dac-id (:dac-id m)
               :type (norm-kw-token (:type m))
               :issuer (:issuer m)
               :holder (:holder m)
               :cap (:cap m)
               :issued-epoch (or (:issued-epoch m) 0)
               :expiry-epoch (or (:expiry-epoch m) 0)
               :spent (or (:spent m) 0)
               :revoked? (boolean (if (contains? m :revoked?) (:revoked? m) (:revoked m)))
               :signature (:signature m)}
        (some? norm-ops) (assoc :allowed-ops norm-ops)
        (some? (:nonce m)) (assoc :nonce (:nonce m))
        (some? (:seq m)) (assoc :seq (:seq m))))))

(defn valid-rpc-voucher?
  "BIP-039 Wave D (L3) + BIP-038 Gate 4 (N4): Real cryptographic Spend-DAC validator
   for Tier 2 `:voucher` proofs attached to `:rpc-req`. Verifies Ed25519 issuer signature
   via `spend-dac/verify-spend-dac-signature`, non-revocation, positive remaining cap,
   epoch expiry, and trusted issuer anchor.
   Fails closed (N4) when `:current-epoch` is missing/non-integer or `:trusted-dac-anchors`
   is empty/omitted. Shape-only / forged vouchers always fail closed."
  ([voucher]
   (valid-rpc-voucher? voucher {}))
  ([voucher {:keys [current-epoch trusted-dac-anchors revoked-dacs op rotation-registry]}]
   (boolean
    (when-let [dac (normalize-spend-dac-voucher voucher)]
      (let [cap (long (or (:cap dac) 0))
            spent (long (or (:spent dac) 0))
            expiry (long (or (:expiry-epoch dac) 0))
            issuer-canon (principal/canonical-principal-id (:issuer dac) {:allow-v0? true})
            trusted-raw (when (seq trusted-dac-anchors) trusted-dac-anchors)
            revoked-set (or revoked-dacs #{})
            raw-ops (:allowed-ops dac)
            allowed-ops-set (when (some? raw-ops)
                              (set (map #(if (keyword? %) % (keyword (str %))) raw-ops)))
            op-allowed? (or (nil? op)
                            (nil? allowed-ops-set)
                            (contains? allowed-ops-set (if (keyword? op) op (keyword (str op)))))]
        (and (= :spend-dac (:type dac))
             (integer? current-epoch)
             (seq trusted-raw)
             (pos? cap)
             (< spent cap)
             (not (:revoked? dac))
             (not (contains? revoked-set (:dac-id dac)))
             (<= (long current-epoch) expiry)
             issuer-canon
             (some #(principal/principal-equal? issuer-canon % rotation-registry) trusted-raw)
             op-allowed?
             (spend-dac/verify-spend-dac-signature dac)))))))

(defn init-voucher-ledger-state
  "BIP-038 Gate 4 (L3) + BIP-057 Pre-Gate: Initializes pure server-side Spend-DAC spend,
   multi-epoch nullifier, and monotonic `:seq` HWM ledger."
  []
  {:spent {}
   :seen-nullifiers-by-epoch {}
   :seen-seq-hwm {}
   :diagnostics {:charged 0
                 :replayed 0
                 :cap-exceeded 0
                 :invalid-voucher 0}})

(def ^:private nullifier-retention-epochs 16)

(def ^:private max-safe-integer 9007199254740991)

(defn- parse-voucher-seq
  "BIP-057 Pre-Gate r3 (`Lumen H1` / `Axiom M1`): Bounds-checks optional `:seq` / `\"seq\"` / `:voucher-seq`
   strictly within `[1 .. 9007199254740991]` (`MAX_SAFE_INTEGER`) BEFORE coercing via `(long ...)` so
   wire Fressian `BigInt` values never throw `IllegalArgumentException` on JVM."
  [voucher req]
  (let [vm (if (map? voucher) voucher {})
        rm (if (map? req) req {})
        has-seq? (or (contains? vm :seq)
                     (contains? vm "seq")
                     (contains? rm :voucher-seq))]
    (if-not has-seq?
      {:present? false :ok? true :seq nil}
      (let [raw-seq (cond
                      (contains? vm :seq) (:seq vm)
                      (contains? vm "seq") (get vm "seq")
                      :else (:voucher-seq rm))]
        (if (and (integer? raw-seq)
                 (>= raw-seq 1)
                 (<= raw-seq max-safe-integer))
          {:present? true :ok? true :seq (long raw-seq)}
          {:present? true :ok? false :raw raw-seq})))))

(defn canonical-principal-str
  "BIP-057 Pre-Gate (Twin A L1) + BIP-059 S2: Canonicalizes principal / pubkey strings across
   88-hex Ed25519 SPKI, raw 64-hex Ed25519, ech1, and ML-DSA-65 `echp1...` principals."
  [v]
  (when (some? v)
    (let [s (str/lower-case (str/trim (str v)))]
      (when-not (str/blank? s)
        (or (principal/canonical-raw32-hex s)
            (principal/canonical-principal-id s {:allow-v0? true})
            s)))))

(defn- evaluate-rpc-voucher-check
  "BIP-059 S0/S2: Single unified pure Sans-IO voucher validation helper (signature, holder binding,
   monotonic `:seq` HWM, multi-epoch `[dac-id nonce]` nullifier window, and cap check).
   Used identically by `reduce-rpc-voucher-charge` and `enforce-rpc-voucher-policy-pure`."
  [ledger-state req {:keys [charge-amount current-epoch defer?] :as opts}]
  (let [st (or ledger-state (init-voucher-ledger-state))
        op (:op req)
        voucher (:voucher req)
        dac (normalize-spend-dac-voucher voucher)
        invalid-charge? (and (some? charge-amount)
                             (or (not (integer? charge-amount))
                                 (neg? (long charge-amount))))
        amt (if invalid-charge? 0 (long (or charge-amount 1)))
        check-opts (assoc opts :op op)
        v-ok? (and (not invalid-charge?) dac (valid-rpc-voucher? voucher check-opts))
        norm-sender (canonical-principal-str (:verified-sender opts))
        norm-holder (when (map? dac) (canonical-principal-str (:holder dac)))
        missing-sender? (and (true? (:require-verified-sender? opts)) (nil? norm-sender))
        rot-reg (:rotation-registry opts)
        holder-ok? (if (true? (:require-verified-sender? opts))
                     (and (some? norm-sender) (some? norm-holder)
                          (principal/principal-equal? norm-sender norm-holder rot-reg))
                     (or (nil? norm-sender)
                         (and (some? norm-holder)
                              (principal/principal-equal? norm-sender norm-holder rot-reg))))]
    (cond
      invalid-charge?
      {:ok? false :diag-key :invalid-voucher :result (fail-diagnose :invalid-charge-amount {:op op :charge-amount charge-amount})}

      (not v-ok?)
      {:ok? false :diag-key :invalid-voucher :result (fail-diagnose :voucher-required {:op op})}

      missing-sender?
      {:ok? false :diag-key :invalid-voucher
       :result (fail-diagnose :missing-verified-sender {:op op :dac-id (:dac-id dac)})}

      (not holder-ok?)
      {:ok? false :diag-key :invalid-voucher
       :result (fail-diagnose :voucher-holder-mismatch {:op op :dac-id (:dac-id dac)})}

      :else
      (let [dac-id (str (:dac-id dac))
            cur-ep (long (or current-epoch 0))
            cap (long (or (:cap dac) 0))
            nonce (str (or (:nonce voucher) (get voucher "nonce") (:req-id req) ""))
            seq-info (parse-voucher-seq voucher req)
            vseq (when (:ok? seq-info) (:seq seq-info))
            prior-hwm (long (get-in st [:seen-seq-hwm dac-id] 0))
            nullifier [dac-id nonce]
            min-keep-ep (- cur-ep nullifier-retention-epochs)
            pruned-buckets (into {}
                                 (filter (fn [[ep _]] (>= (long ep) min-keep-ep)))
                                 (or (:seen-nullifiers-by-epoch st) {}))
            epoch-seen (get pruned-buckets cur-ep #{})
            seen-in-window? (boolean (some #(contains? % nullifier) (vals pruned-buckets)))
            prior-spent (long (max (long (or (:spent dac) 0))
                                   (long (get-in st [:spent dac-id] 0))))
            rem-bal (max 0 (- cap prior-spent))
            next-spent (+ prior-spent amt)]
        (cond
          (not (:ok? seq-info))
          {:ok? false :diag-key :invalid-voucher :pruned-buckets pruned-buckets
           :result (fail-diagnose :voucher-invalid-seq {:dac-id dac-id :epoch cur-ep :seq (str (:raw seq-info))})}

          (and (some? vseq) (<= vseq prior-hwm))
          {:ok? false :diag-key :replayed :pruned-buckets pruned-buckets
           :result (fail-diagnose :voucher-replay {:dac-id dac-id :epoch cur-ep :seq vseq :hwm prior-hwm})}

          seen-in-window?
          {:ok? false :diag-key :replayed :pruned-buckets pruned-buckets
           :result (fail-diagnose :voucher-replay {:dac-id dac-id :epoch cur-ep :nonce nonce})}

          (if defer? (not (pos? rem-bal)) (> next-spent cap))
          {:ok? false :diag-key :cap-exceeded :pruned-buckets pruned-buckets
           :result (fail-diagnose :voucher-cap-exceeded
                                  (cond-> {:dac-id dac-id :spent prior-spent :cap cap}
                                    (not defer?) (assoc :charge amt)))}

          :else
          {:ok? true
           :dac-id dac-id
           :cur-ep cur-ep
           :vseq vseq
           :nullifier nullifier
           :pruned-buckets pruned-buckets
           :epoch-seen epoch-seen
           :next-spent next-spent
           :remaining (- cap next-spent)
           :rem-bal rem-bal})))))

(defn reduce-rpc-voucher-charge
  "BIP-038 Gate 4 + BIP-057 Pre-Gate + BIP-059 S0: Pure Sans-IO server-side Spend-DAC spend &
   multi-epoch nullifier / monotonic `:seq` HWM reducer.
   Returns `[new-ledger-state result]`."
  [ledger-state req opts]
  (let [st (or ledger-state (init-voucher-ledger-state))
        chk (evaluate-rpc-voucher-check st req (assoc opts :defer? false))]
    (if-not (:ok? chk)
      [(cond-> (update-in st [:diagnostics (:diag-key chk)] (fnil inc 0))
         (:pruned-buckets chk) (assoc :seen-nullifiers-by-epoch (:pruned-buckets chk)))
       (:result chk)]
      [(cond-> (-> st
                   (assoc :seen-nullifiers-by-epoch
                          (assoc (:pruned-buckets chk) (:cur-ep chk) (conj (:epoch-seen chk) (:nullifier chk))))
                   (assoc-in [:spent (:dac-id chk)] (:next-spent chk))
                   (update-in [:diagnostics :charged] (fnil inc 0)))
         (some? (:vseq chk)) (assoc-in [:seen-seq-hwm (:dac-id chk)] (:vseq chk)))
       {:ok? true
        :dac-id (:dac-id chk)
        :epoch (:cur-ep chk)
        :spent (:next-spent chk)
        :remaining (:remaining chk)}])))

(defn enforce-rpc-voucher-policy-pure
  "BIP-059 S0: 100% pure Sans-IO RPC voucher policy evaluator returning `[new-ledger-state result]`.
   Zero atoms, zero `swap!`, zero `deref` (Rule 2). Shares the exact same `evaluate-rpc-voucher-check`
   nullifier/HWM/holder/cap logic across both immediate and deferred commit modes."
  [_transport ledger-state req {:keys [paid-reads-enabled? defer-voucher-commit? defer-voucher-commit-ops gateway-paid-ops] :as opts}]
  (let [st (or ledger-state (init-voucher-ledger-state))
        op (:op req)]
    (if-not (and (true? paid-reads-enabled?)
                 (contains? paid-read-rpc-ops op))
      [st {:ok? true :charged? false :op op}]
      (let [gw-payment? (and (set? gateway-paid-ops)
                             (contains? gateway-paid-ops op)
                             (map? (or (:payment req) (get-in req [:payload :payment]))))
            defer? (or (true? defer-voucher-commit?)
                       (and (set? defer-voucher-commit-ops)
                            (contains? defer-voucher-commit-ops op)))]
        (cond
          gw-payment?
          (let [norm-sender (canonical-principal-str (:verified-sender opts))
                missing-sender? (and (true? (:require-verified-sender? opts)) (nil? norm-sender))]
            (if missing-sender?
              [st (fail-diagnose :rpc-unverified-sender {:op op})]
              [st {:ok? true :gateway-deferred? true}]))

          defer?
          (let [chk (evaluate-rpc-voucher-check st req (assoc opts :defer? true))]
            (if-not (:ok? chk)
              [st (:result chk)]
              [st {:ok? true
                   :charged? false
                   :deferred? true
                   :op op
                   :dac-id (:dac-id chk)
                   :remaining (:rem-bal chk)}]))

          :else
          (let [[st' r] (reduce-rpc-voucher-charge st req opts)]
            [st' (if (:ok? r) (assoc r :charged? true :op op) r)]))))))

(defn enforce-rpc-voucher-policy
  "Enforces identical Tier 2 cryptographic Spend-DAC `:voucher` verification across
   `:wire` (UDP/DataChannel) and `:http` (`POST /relay/v1/send`). Output is transport-invariant.
   BIP-059 S0 (Rule 2): Contains ZERO `swap!`/atom mutations in pure `.cljc`.
   Shells inject `:voucher-charge-fn` (`(fn [reduce-fn] -> res)`) and `:voucher-ledger-read-fn`
   (`(fn [] ledger-st)`) or callers pass a pure `:voucher-ledger-state` map."
  [transport req {:keys [paid-reads-enabled? voucher-charge-fn voucher-ledger-read-fn voucher-ledger-state
                         defer-voucher-commit? defer-voucher-commit-ops gateway-paid-ops] :as opts}]
  (let [op (:op req)]
    (if-not (and (true? paid-reads-enabled?)
                 (contains? paid-read-rpc-ops op))
      {:ok? true :charged? false :op op}
      (let [gw-payment? (and (set? gateway-paid-ops)
                             (contains? gateway-paid-ops op)
                             (map? (or (:payment req) (get-in req [:payload :payment]))))
            defer? (or (true? defer-voucher-commit?)
                       (and (set? defer-voucher-commit-ops)
                            (contains? defer-voucher-commit-ops op)))]
        (cond
          gw-payment?
          (second (enforce-rpc-voucher-policy-pure transport nil req opts))

          defer?
          (let [ledger-st (or (when (fn? voucher-ledger-read-fn) (voucher-ledger-read-fn))
                              voucher-ledger-state)]
            (if-not (map? ledger-st)
              (fail-diagnose :voucher-ledger-unconfigured {:op op})
              (second (enforce-rpc-voucher-policy-pure transport ledger-st req opts))))

          (fn? voucher-charge-fn)
          (voucher-charge-fn (fn [st] (enforce-rpc-voucher-policy-pure transport st req opts)))

          (map? voucher-ledger-state)
          (let [[st' r] (enforce-rpc-voucher-policy-pure transport voucher-ledger-state req opts)]
            (assoc r :voucher-ledger-state st'))

          :else
          (second (enforce-rpc-voucher-policy-pure transport nil req opts)))))))

(defn tier-1-legacy-http-allowed?
  "Day-1 Tier 1 core-protocol allowlist check for transitional legacy HTTP routes.
   When `:paid-reads-enabled?` is true, `/artifact/v1/blob/*` (Tier 2 paid blobs) is
   rejected fail-closed so legacy HTTP can never bypass `:voucher` checks."
  [path {:keys [paid-reads-enabled?]}]
  (let [p (str (or path ""))]
    (if (true? paid-reads-enabled?)
      (boolean (some #(str/starts-with? p %) tier-1-core-protocol-legacy-prefixes))
      true)))

(def permanent-relay-tunnel-paths
  "BIP-039 Wave E (Gate 2): HTTP relay wire-tunnel endpoints permanently exempt
   from legacy HTTP sunset. Protocol RPCs run as signed Fressian `:rpc-req`/`:rpc-res`
   envelopes over these endpoints when UDP/DataChannel `:wire` is unavailable."
  #{"/relay/v1/send"
    "/relay/v1/poll"
    "/relay/v1/ack"})

(def legacy-http-protocol-prefixes
  "Transitional legacy HTTP protocol prefixes subject to the BIP-039 1-release sunset.
   Note: `/relay/v1/{send,poll,ack}` are permanently exempt via `permanent-relay-tunnel-paths`."
  ["/relay/v1/"
   "/artifact/v1/"
   "/directory/v1/"])

(defn legacy-http-route-allowed?
  "BIP-039 Wave D (L4) + Wave E (Gate 2): Enforces legacy HTTP sunset for
   `/artifact/v1/*`, `/directory/v1/*`, and `/relay/v1/chain-state` once
   `:legacy-http-sunset-enforced?` is true or `current-epoch >= legacy-http-sunset-epoch`,
   returning HTTP `410 Gone` + counted `:diagnose`.
   Permanently exempts HTTP relay wire-tunnel paths (`/relay/v1/send`, `/relay/v1/poll`,
   `/relay/v1/ack`) as well as Tier 1 core-asset routes (`/`, `/docs/*`, `/plans/*`,
   `/git/*`, `/dist/*`, `/config/*`, `/healthz`, `/statusz`, `/status`, `/.well-known/*`)."
  [path {:keys [legacy-http-sunset-enforced? legacy-http-sunset-epoch current-epoch] :as opts}]
  (let [p (str (or path ""))
        is-relay-tunnel? (contains? permanent-relay-tunnel-paths p)
        is-legacy-proto? (and (not is-relay-tunnel?)
                              (boolean (some #(str/starts-with? p %) legacy-http-protocol-prefixes)))
        sunset-active? (or (true? legacy-http-sunset-enforced?)
                           (and (integer? legacy-http-sunset-epoch)
                                (integer? current-epoch)
                                (>= (long current-epoch) (long legacy-http-sunset-epoch))))]
    (cond
      (not is-legacy-proto?)
      {:allowed? true :exempt? true}

      sunset-active?
      {:allowed? false
       :status 410
       :error :legacy-http-sunset
       :hint "Legacy HTTP protocol routes are sunset; use POST /relay/v1/send (:rpc-req) or UDP wire RPC."
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :legacy-http-sunset
                  :path p}}

      (not (tier-1-legacy-http-allowed? p opts))
      {:allowed? false
       :status 402
       :error :voucher-required
       :hint "Use POST /relay/v1/send (:rpc-req) or UDP wire RPC with a signed Spend-DAC :voucher."
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :voucher-required
                  :path p}}

      :else
      {:allowed? true :exempt? false})))

;; =============================================================================
;; 4. Pluggable Transport Route Selector (Zero HTTP Sockets When Wire Open)
;; =============================================================================

(defn select-transport-route
  "Pure pluggable transport selector:
   - Prefers `:wire` (UDP/DataChannel) with `:http-sockets-opened 0` whenever `:wire-open?`
     is true and `:relay-only?` is false.
   - Falls back to `:http` (`POST /relay/v1/send` carrying signed Fressian `:rpc-req`)
     when wire is unavailable or `:relay-only?` is true.
   - Fails closed with `:no-transport-available` + `:diagnose` when neither is available."
  [{:keys [wire-open? http-url relay-only?]}]
  (cond
    (and (true? wire-open?) (not (true? relay-only?)))
    {:route :wire
     :http-sockets-opened 0}

    (and (string? http-url) (not (str/blank? http-url)))
    {:route :http
     :endpoint (str (str/replace http-url #"/+$" "") "/relay/v1/send")
     :http-sockets-opened 1
     :legacy-sunset-releases legacy-http-sunset-releases}

    :else
    {:route :none
     :http-sockets-opened 0
     :error :no-transport-available
     :diagnose {:fx/type :fx/diagnose
                :type :diagnose
                :reason :no-transport-available}}))

(defn make-http-fallback-diagnose
  "Pure Rule 5 counted diagnostic for wire -> HTTP fallback on `:chain-state` / `:statusz`."
  [op cause]
  (let [reason (case op
                 :statusz :statusz-http-fallback
                 :chain-state :chain-state-http-fallback
                 :rpc-http-fallback)]
    {:fx/type :fx/diagnose
     :type :diagnose
     :reason reason
     :op op
     :cause (or cause :wire-unavailable)}))

(def ^:const default-max-relay-unchanged-ticks
  "Wave 11A (Axiom Binding M1): Maximum consecutive periodic relay chain-state sync ticks
   allowed with zero `finalized-epoch` advancement before treating the relay as stale/pinned
   and falling back to in-band validator quorum."
  2)

(defn evaluate-relay-chain-state-freshness
  "Wave 11A (Axiom Binding M1): Pure Sans-IO freshness & monotonicity check for signed
   `/relay/v1/chain-state` `2f+1` validator quorum snapshots.
   Prevents a relay from regressing or pinning a client to a stale-but-valid quorum snapshot:
   - `snap-finalized-epoch < local-finalized-epoch` (when `local > 0`): fails closed with
     `:fresh? false`, `:reason :relay-chain-state-stale-quorum`, `:detail :epoch-regression`.
   - `snap-finalized-epoch == local-finalized-epoch` (when `local > 0`) for
     `>= max-unchanged-ticks` consecutive ticks: fails closed with `:fresh? false`,
     `:reason :relay-chain-state-stale-quorum`, `:detail :epoch-pinned`.
   - `snap-finalized-epoch > local-finalized-epoch` (or `local == 0`): `:fresh? true` and
     resets `:next-unchanged` to `0`."
  [{:keys [snap-finalized-epoch local-finalized-epoch
           snap-network-generation local-network-generation
           consecutive-unchanged max-unchanged-ticks]}]
  (let [snap-ep (max 0 (long (or snap-finalized-epoch 0)))
        local-ep (max 0 (long (or local-finalized-epoch 0)))
        snap-gen (long (or snap-network-generation 1))
        local-gen (long (or local-network-generation 1))
        prev-unchanged (max 0 (long (or consecutive-unchanged 0)))
        cap (max 1 (long (or max-unchanged-ticks default-max-relay-unchanged-ticks)))]
    (cond
      (< snap-gen local-gen)
      {:fresh? false
       :reason :relay-chain-state-stale-quorum
       :detail :network-generation-regression
       :next-unchanged prev-unchanged
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :relay-chain-state-stale-quorum
                  :detail :network-generation-regression
                  :snap-network-generation snap-gen
                  :local-network-generation local-gen
                  :snap-finalized-epoch snap-ep
                  :local-finalized-epoch local-ep}}

      (> snap-gen local-gen)
      {:fresh? true
       :next-unchanged 0
       :diagnose nil}

      (and (pos? local-ep) (< snap-ep local-ep))
      {:fresh? false
       :reason :relay-chain-state-stale-quorum
       :detail :epoch-regression
       :next-unchanged prev-unchanged
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :relay-chain-state-stale-quorum
                  :detail :epoch-regression
                  :snap-finalized-epoch snap-ep
                  :local-finalized-epoch local-ep}}

      (and (pos? local-ep) (= snap-ep local-ep))
      (let [next-u (inc prev-unchanged)]
        (if (>= next-u cap)
          {:fresh? false
           :reason :relay-chain-state-stale-quorum
           :detail :epoch-pinned
           :next-unchanged next-u
           :diagnose {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :relay-chain-state-stale-quorum
                      :detail :epoch-pinned
                      :snap-finalized-epoch snap-ep
                      :local-finalized-epoch local-ep
                      :consecutive-unchanged next-u}}
          {:fresh? true
           :next-unchanged next-u
           :diagnose nil}))

      :else
      {:fresh? true
       :next-unchanged 0
       :diagnose nil})))

(defn choose-rpc-transport-order
  "Pure Sans-IO transport-preference planner for `:chain-state` and `:statusz` across
   all 3 light-node shells (Browser, Node.js, JVM; Rules 2, 5).
   - Explicit `--relay-only` (or `:transport` in `#{:http-relay :connect}`): selects `[:http]`
     directly with zero fallback diagnostic (fails closed with `[]` + `:no-transport-available`
     if no HTTP URL is available).
   - Wave 11A (`CPU-SLIM-2`): For periodic `:chain-state` auto-sync (`:periodic-auto-sync? true`)
     when no persistent wire channel is open (`(not :persistent-wire-open?)`) and an HTTP relay
     URL is configured, prefers `[:http :wire]` (or `[:http]`) so periodic ticks reuse HTTPS
     `/relay/v1/chain-state` (with identical `2f+1` validator quorum verification + Binding M1
     freshness guard) instead of opening 6 ephemeral PQ-DTLS handshakes every 15s.
   - Otherwise, when `:wire-available?` is true: prefers `:wire` first (`[:wire :http]` if HTTP
     fallback URL is present, else `[:wire]`) with zero fallback diagnostic.
   - When `:wire-available?` is false: falls back to `[:http]` with a counted `:diagnose`
     (`:chain-state-http-fallback` or `:statusz-http-fallback`), or fails closed with `[]` +
     `:no-transport-available` if no HTTP URL is present."
  [{:keys [op relay-only? transport wire-available? http-fallback-url periodic-auto-sync? persistent-wire-open?]}]
  (let [explicit-http? (or (true? relay-only?)
                           (= :http-relay transport)
                           (= :connect transport))
        has-http? (and (string? http-fallback-url) (not (str/blank? http-fallback-url)))]
    (cond
      explicit-http?
      (if has-http?
        {:order [:http]
         :explicit-http? true
         :diagnose nil}
        {:order []
         :explicit-http? true
         :error :no-transport-available
         :diagnose {:fx/type :fx/diagnose
                    :type :diagnose
                    :reason :no-transport-available
                    :op op}})

      (and (= :chain-state op)
           (true? periodic-auto-sync?)
           (not (true? persistent-wire-open?))
           has-http?)
      {:order (if (true? wire-available?) [:http :wire] [:http])
       :explicit-http? false
       :periodic-http-preferred? true
       :diagnose nil}

      (true? wire-available?)
      {:order (if has-http? [:wire :http] [:wire])
       :explicit-http? false
       :diagnose nil}

      has-http?
      {:order [:http]
       :explicit-http? false
       :diagnose (make-http-fallback-diagnose op :wire-unavailable)}

      :else
      {:order []
       :explicit-http? false
       :error :no-transport-available
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :no-transport-available
                  :op op}})))

;; =============================================================================
;; 5. Single-Authority Generation-Tagged RPC Client Correlation Reducer (Rule 4)
;; =============================================================================

(defn init-rpc-client-state
  "Initializes the single-authority generation-tagged RPC client correlation state."
  []
  {:generation 1
   :pending {}
   :diagnostics {:sent 0
                 :completed 0
                 :timed-out 0
                 :reset-failed 0
                 :stale-ignored 0
                 :duplicate-req-id 0
                 :dropped 0
                 :wire-routed 0
                 :http-routed 0}})

(defn reduce-rpc-client
  "Pure `(reduce-rpc-client state event) -> [new-state effects]` reducer for in-flight RPC
   request correlation. Enforces generation monotonicity, duplicate req-id rejection,
   timeout eviction, transport-reset fail-loud cleanup, and zero silent drops (Rules 4 & 5)."
  [state event]
  (let [st (or state (init-rpc-client-state))
        cur-gen (long (or (:generation st) 1))]
    (case (:type event)
      :send-req
      (let [{:keys [req-id op route now-ms timeout-ms]} event
            rid (str req-id)]
        (if (contains? (:pending st) rid)
          [(update-in st [:diagnostics :duplicate-req-id] (fnil inc 0))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :duplicate-rpc-req-id
             :req-id rid
             :op op}]]
          (let [now (long (or now-ms 0))
                tout (long (or timeout-ms 15000))
                route-key (if (= route :http) :http-routed :wire-routed)
                st' (-> st
                        (assoc-in [:pending rid] {:req-id rid
                                                  :op op
                                                  :route (or route :wire)
                                                  :gen cur-gen
                                                  :sent-ms now
                                                  :deadline-ms (+ now tout)})
                        (update-in [:diagnostics :sent] (fnil inc 0))
                        (update-in [:diagnostics route-key] (fnil inc 0)))]
            [st' [{:fx/type :fx/send
                   :op :transmit-rpc
                   :route (or route :wire)
                   :gen cur-gen
                   :req-id rid
                   :rpc-op op}]])))

      :recv-res
      (let [raw-gen (:gen event)
            res (:res event)
            rid (str (:req-id res))]
        (cond
          (nil? raw-gen)
          [(update-in st [:diagnostics :dropped] (fnil inc 0))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :missing-rpc-gen
             :req-id rid}]]

          (< (long raw-gen) cur-gen)
          [(update-in st [:diagnostics :stale-ignored] (fnil inc 0))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :stale-rpc-response
             :req-id rid
             :event-gen (long raw-gen)
             :current-gen cur-gen}]]

          (not (contains? (:pending st) rid))
          [(update-in st [:diagnostics :dropped] (fnil inc 0))
           [{:fx/type :fx/diagnose
             :type :diagnose
             :reason :unknown-rpc-req-id
             :req-id rid
             :gen (long raw-gen)}]]

          :else
          (let [entry (get-in st [:pending rid])
                st' (-> st
                        (update :pending dissoc rid)
                        (update-in [:diagnostics :completed] (fnil inc 0)))]
            [st' [{:fx/type :fx/emit
                   :op :complete-rpc
                   :req-id rid
                   :rpc-op (:op entry)
                   :gen cur-gen
                   :res res}]])))

      :tick-timeout
      (let [now (long (or (:now-ms event) 0))
            expired (filter (fn [[_ v]] (>= now (long (:deadline-ms v)))) (:pending st))]
        (if (empty? expired)
          [st []]
          (let [expired-ids (mapv first expired)
                st' (-> (reduce (fn [s rid] (update s :pending dissoc rid)) st expired-ids)
                        (update-in [:diagnostics :timed-out] (fnil + 0) (count expired-ids)))
                effs (vec (mapcat (fn [[rid entry]]
                                    [{:fx/type :fx/emit
                                      :op :complete-rpc
                                      :req-id rid
                                      :rpc-op (:op entry)
                                      :gen (:gen entry)
                                      :res (make-rpc-res rid false {} :rpc-timeout)}
                                     {:fx/type :fx/diagnose
                                      :type :diagnose
                                      :reason :rpc-timeout
                                      :req-id rid
                                      :op (:op entry)}])
                                  expired))]
            [st' effs])))

      :transport-reset
      (let [reason (or (:reason event) :transport-reset)
            pending-entries (vec (:pending st))
            next-gen (inc cur-gen)
            st' (-> st
                    (assoc :generation next-gen :pending {})
                    (update-in [:diagnostics :reset-failed] (fnil + 0) (count pending-entries)))
            effs (vec (mapcat (fn [[rid entry]]
                                [{:fx/type :fx/emit
                                  :op :complete-rpc
                                  :req-id rid
                                  :rpc-op (:op entry)
                                  :gen cur-gen
                                  :res (make-rpc-res rid false {} reason)}
                                 {:fx/type :fx/diagnose
                                  :type :diagnose
                                  :reason :rpc-transport-reset
                                  :req-id rid
                                  :op (:op entry)
                                  :old-gen cur-gen
                                  :new-gen next-gen}])
                              pending-entries))]
        [st' effs])

      [(update-in st [:diagnostics :dropped] (fnil inc 0))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :unknown-rpc-client-event
         :event-type (:type event)}]])))

;; =============================================================================
;; 6. Multisig Pointer Sender Authorization & Idempotent Storage Metering (Phase 2)
;; =============================================================================

(defn- norm-identity-str
  [s]
  (or (principal/canonical-principal-id s {:allow-v0? true})
      (when (and (string? s) (not (str/blank? s)))
        (str/lower-case (str/trim s)))))

(defn extract-quorum-signers-for-pointer
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 (Axiom A + L1/L2): Purely extracts the union of
   ACL-verified signer sets across ALL matching rules in `policy`'s `:subnet/path-acl`
   using canonical `core-data/match-path-pattern` (exact, `prefix/*`, `<pubkey>` owner).
   Supports `:signers`, `:pubkeys`, `:pubkey`, `<pubkey>` owner extraction, and
   `:signers-path` (resolved via optional `(:signers-by-path opts)`).
   Never reads unverified proof-claimed signers."
  ([policy pointer]
   (extract-quorum-signers-for-pointer policy pointer {}))
  ([policy pointer {:keys [signers-by-path]}]
   (let [path (when (map? pointer) (:pointer/path pointer))
         rules (when (map? policy) (:subnet/path-acl policy))]
     (if-not (and (string? path) (not (str/blank? path)) (sequential? rules))
       #{}
       (reduce
        (fn [acc rule]
          (let [m (core-data/match-path-pattern (:pattern rule) path)]
            (if-not (:matched? m)
              acc
              (let [principal (:principal rule)
                    spath (:signers-path principal)
                    raw-from-path (when (and (string? spath) (map? signers-by-path))
                                    (get signers-by-path spath))
                    from-path (cond
                                (map? raw-from-path) (or (:signers raw-from-path) (:pubkeys raw-from-path))
                                (coll? raw-from-path) raw-from-path
                                :else nil)
                    candidates (concat (:signers principal)
                                       (:pubkeys principal)
                                       from-path
                                       (when-let [pk (:pubkey principal)] [pk])
                                       (when-let [owner (:owner m)] [owner]))]
                (into acc (keep norm-identity-str) candidates)))))
        #{}
        rules)))))

(defn remaining-voucher-balance
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 (Axiom L3 + PR3 L2): Computes remaining Spend-DAC
   voucher balance as `(max 0 (- cap (max voucher-spent ledger-spent)))` rather than raw `:cap`.
   Fails closed to `0` (never throws) on missing or non-integer `:cap`, `:spent`, or `ledger-spent`."
  ([voucher]
   (remaining-voucher-balance voucher 0))
  ([voucher ledger-spent]
   (if-not (map? voucher)
     0
     (let [raw-cap (cond
                     (contains? voucher :cap) (:cap voucher)
                     (contains? voucher "cap") (get voucher "cap")
                     :else nil)
           raw-spent (cond
                       (contains? voucher :spent) (:spent voucher)
                       (contains? voucher "spent") (get voucher "spent")
                       :else 0)
           raw-ledger (if (nil? ledger-spent) 0 ledger-spent)]
       (if (and (integer? raw-cap)
                (integer? raw-spent)
                (integer? raw-ledger))
         (let [cap (long (max 0 (long raw-cap)))
               v-spent (long (max 0 (long raw-spent)))
               l-spent (long (max 0 (long raw-ledger)))]
           (long (max 0 (- cap (max v-spent l-spent)))))
         0)))))

(defn- unwrap-client-spend-dac-entry
  [entry]
  (when (map? entry)
    (let [m (normalize-voucher-keys entry)
          inner (or (:spend-dac m) (:signed-spend-dac m) entry)]
      (when (map? inner)
        (normalize-spend-dac-voucher inner)))))

(defn select-storage-rpc-voucher
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4 (Client Voucher Attachment): Pure Sans-IO selector
   that picks the best eligible signed `:spend-dac` voucher for a storage RPC op from
   explicit `explicit-voucher`, `(:spend-dacs state)`, or `(:faucet-spend-dacs state)`.
   - Filters out revoked, expired (`expiry-epoch < current-epoch`), exhausted (`remaining <= 0`
     or `< required-ech`), holder-mismatched (when `:holder-id` supplied), and op-disallowed
     (`:allowed-ops` excluding `op`) vouchers.
   - Normalizes string-keyed JS `explicit-voucher` maps identically to keyword-keyed EDN maps.
   - Stamps a per-RPC `:nonce` (`nonce` or `req-id`) so multi-chunk reads/writes never
     collide on the server's epoch-scoped `[dac-id nonce]` nullifier ledger.
   - Fails closed with counted `:diagnose` (`:storage-voucher-not-found` /
     `:storage-voucher-ineligible`) when no eligible voucher is available."
  ([state]
   (select-storage-rpc-voucher state {}))
  ([state {:keys [op explicit-voucher spend-dac-id current-epoch required-ech req-id nonce trusted-dac-anchors holder-id]}]
   (let [eff-state (if (and (map? state) (map? (:light-state state)))
                     (:light-state state)
                     state)
         eff-ep (if (integer? current-epoch)
                  (long current-epoch)
                  (when (and (map? eff-state) (integer? (:epoch eff-state)))
                    (long (:epoch eff-state))))
         raw-anchors (or trusted-dac-anchors
                         (when (map? eff-state) (:trusted-dac-anchors eff-state)))
         trusted-set (when (seq raw-anchors)
                       (into #{} (keep norm-identity-str) raw-anchors))
         holder-norm (norm-identity-str holder-id)
         min-ech (long (max 1 (long (or required-ech 1))))
         eff-nonce (let [n (or nonce req-id)]
                     (when (and (some? n) (not (str/blank? (str n))))
                       (str n)))
         op-kw (when op (if (keyword? op) op (keyword (str op))))
         eligible? (fn [dac]
                     (when (and (map? dac) (= :spend-dac (:type dac)))
                       (let [rem-bal (remaining-voucher-balance dac)
                             exp (long (or (:expiry-epoch dac) 0))
                             issuer-lc (norm-identity-str (:issuer dac))
                             holder-lc (norm-identity-str (:holder dac))
                             raw-ops (:allowed-ops dac)
                             ops-set (when (seq raw-ops)
                                       (set (map #(if (keyword? %) % (keyword (str %))) raw-ops)))
                             op-ok? (or (nil? op-kw)
                                        (nil? ops-set)
                                        (contains? ops-set op-kw))
                             not-expired? (or (nil? eff-ep) (<= eff-ep exp))
                             anchor-ok? (or (nil? trusted-set)
                                            (and issuer-lc (contains? trusted-set issuer-lc)))
                             holder-ok? (or (nil? holder-norm)
                                            (and holder-lc (principal/principal-equal? holder-norm holder-lc)))]
                         (and (not (:revoked? dac))
                              not-expired?
                              op-ok?
                              anchor-ok?
                              holder-ok?
                              (>= rem-bal min-ech)
                              (some? issuer-lc)
                              (string? (:signature dac))
                              (not (str/blank? (:signature dac)))))))
         stamp-nonce (fn [dac]
                       (if eff-nonce
                         (assoc dac :nonce eff-nonce)
                         dac))]
     (if (map? explicit-voucher)
       (let [dac (unwrap-client-spend-dac-entry explicit-voucher)]
         (if (eligible? dac)
           {:ok? true
            :voucher (stamp-nonce dac)
            :dac-id (:dac-id dac)
            :remaining-ech (remaining-voucher-balance dac)
            :source :explicit}
           {:ok? false
            :voucher nil
            :error :storage-voucher-ineligible
            :diagnose {:fx/type :fx/diagnose
                       :type :diagnose
                       :reason :storage-voucher-ineligible
                       :op op-kw
                       :dac-id (:dac-id dac)}}))
       (let [candidates (->> (concat (vals (or (when (map? eff-state) (:spend-dacs eff-state)) {}))
                                     (vals (or (when (map? eff-state) (:faucet-spend-dacs eff-state)) {})))
                             (keep unwrap-client-spend-dac-entry)
                             vec)
             filtered (if (and (string? spend-dac-id) (not (str/blank? spend-dac-id)))
                        (filterv #(= (str spend-dac-id) (str (:dac-id %))) candidates)
                        candidates)
             eligible (filterv eligible? filtered)]
         (if (empty? eligible)
           (let [reason (if (empty? filtered)
                          :storage-voucher-not-found
                          :storage-voucher-ineligible)]
             {:ok? false
              :voucher nil
              :error reason
              :diagnose {:fx/type :fx/diagnose
                         :type :diagnose
                         :reason reason
                         :op op-kw
                         :requested-dac-id spend-dac-id
                         :candidate-count (count filtered)}})
           (let [chosen (first (sort-by (fn [d]
                                          [(long (or (:expiry-epoch d) 0))
                                           (- (remaining-voucher-balance d))
                                           (str (:dac-id d))])
                                        eligible))]
             {:ok? true
              :voucher (stamp-nonce chosen)
              :dac-id (:dac-id chosen)
              :remaining-ech (remaining-voucher-balance chosen)
              :source :state})))))))

(def default-auto-storage-voucher-cap-ech
  "Default cap for auto-provisioned self-signed browser/client storage Spend-DACs."
  100000)

(def default-auto-storage-voucher-expiry-epochs
  "Default validity window for auto-provisioned self-signed storage Spend-DACs (~50k epochs)."
  50000)

(defn auto-storage-voucher-dac-id
  "FOLLOWUP-LUMEN0173: Mints a deterministic per-epoch, per-issuer storage voucher DAC ID
   (`<prefix>-<epoch>-<pk12>`), canonicalizing 88-hex Ed25519 SPKI and raw 64-hex keys
   identically so Circle / multi-tenant users never collide on `[:spent dac-id]`,
   `[:seen-seq-hwm dac-id]`, or `[dac-id nonce]`."
  [dac-id-prefix eff-ep pubkey-hex]
  (let [prefix (let [p (some-> dac-id-prefix str str/trim not-empty)]
                 (or p "vdac-browser-storage"))
        ep (long (or eff-ep 0))
        canon-pk (or (canonical-principal-str pubkey-hex)
                     (norm-identity-str pubkey-hex)
                     "")
        pk-tag (subs (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes canon-pk)))) 0 12)]
    (str prefix "-" ep "-" pk-tag)))

(defn prepare-self-signed-storage-voucher-unsigned
  "Wave 40 D1 + Bug B1: Pure Sans-IO unsigned preparation for self-signed storage Spend-DAC
   vouchers (supports both synchronous `ensure-self-signed-storage-voucher` and async
   WebCrypto/WebAuthn providers where `:privkey-bytes` is `nil`). Accepts optional `:holder-id`
   (e.g. derived `echp1...` ML-DSA-65 principal) while keeping `:issuer` = normalized `pubkey-hex`."
  [state {:keys [op pubkey-hex holder-id current-epoch req-id cap expiry-epochs dac-id-prefix]}]
  (let [base-st (if (map? state) state {})
        eff-ep (long (max (long (or current-epoch 0))
                          (long (or (:epoch base-st) 0))
                          (long (or (:finalized-epoch base-st) 0))))
        op-kw (when op (if (keyword? op) op (keyword (str op))))
        norm-holder (norm-identity-str holder-id)
        existing (select-storage-rpc-voucher
                  base-st
                  (cond-> {:op op-kw}
                    (pos? eff-ep) (assoc :current-epoch eff-ep)
                    req-id (assoc :req-id req-id)
                    norm-holder (assoc :holder-id norm-holder)))]
    (if (:ok? existing)
      {:ok? true
       :provisioned? false
       :needs-sign? false
       :state base-st
       :voucher (:voucher existing)
       :dac-id (:dac-id existing)
       :effective-epoch eff-ep}
      (let [norm-pk (norm-identity-str pubkey-hex)]
        (cond
          (nil? norm-pk)
          {:ok? false
           :provisioned? false
           :needs-sign? false
           :state base-st
           :error :storage-voucher-auto-provision-skipped
           :diagnose {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :storage-voucher-auto-provision-skipped
                      :cause :missing-signing-key
                      :op op-kw}}

          (not (pos? eff-ep))
          {:ok? false
           :provisioned? false
           :needs-sign? false
           :state base-st
           :error :storage-voucher-auto-provision-skipped
           :diagnose {:fx/type :fx/diagnose
                      :type :diagnose
                      :reason :storage-voucher-auto-provision-skipped
                      :cause :epoch-not-synced
                      :op op-kw
                      :epoch eff-ep}}

          :else
          (let [eff-cap (long (max 1 (long (or cap default-auto-storage-voucher-cap-ech))))
                eff-ttl (long (max 1 (long (or expiry-epochs default-auto-storage-voucher-expiry-epochs))))
                dac-id (auto-storage-voucher-dac-id dac-id-prefix eff-ep norm-pk)
                prep (spend-dac/prepare-spend-dac-unsigned
                      norm-pk
                      {:dac-id dac-id
                       :holder (or norm-holder norm-pk)
                       :cap eff-cap
                       :issued-epoch eff-ep
                       :expiry-epoch (+ eff-ep eff-ttl)
                       :allowed-ops spend-dac/default-faucet-allowed-ops})]
            {:ok? true
             :provisioned? false
             :needs-sign? true
             :state base-st
             :dac-id dac-id
             :effective-epoch eff-ep
             :prep prep
             :signing-bytes (:signing-bytes prep)}))))))

(defn finalize-self-signed-storage-voucher
  "Wave 40 D1: Pure finalizer attaching signature `sig` to `prepare-self-signed-storage-voucher-unsigned`."
  [state prep-res sig req-id]
  (let [base-st (if (map? state) state {})
        dac-id (:dac-id prep-res)
        rec (spend-dac/finalize-spend-dac-with-sig (:prep prep-res) sig)
        next-st (assoc-in base-st [:spend-dacs dac-id] rec)
        stamped (if (and (some? req-id) (not (str/blank? (str req-id))))
                  (assoc rec :nonce (str req-id))
                  rec)]
    {:ok? true
     :provisioned? true
     :state next-st
     :voucher stamped
     :dac-id dac-id
     :effective-epoch (:effective-epoch prep-res)}))

(defn ensure-self-signed-storage-voucher
  "lumen-0173 (BIP-UNIFIED-STORAGE-RPC-PHASE2): Pure Sans-IO helper that ensures a
   client state map has an eligible signed `:spend-dac` voucher for storage RPC `op`."
  [state {:keys [op privkey-bytes req-id] :as opts}]
  (let [prep-res (prepare-self-signed-storage-voucher-unsigned state opts)]
    (cond
      (not (:ok? prep-res))
      (dissoc prep-res :needs-sign?)

      (not (:needs-sign? prep-res))
      (dissoc prep-res :needs-sign?)

      (nil? privkey-bytes)
      {:ok? false
       :provisioned? false
       :state (:state prep-res)
       :error :storage-voucher-auto-provision-skipped
       :diagnose {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :storage-voucher-auto-provision-skipped
                  :cause :missing-signing-key
                  :op (when op (if (keyword? op) op (keyword (str op))))}}

      :else
      (finalize-self-signed-storage-voucher
       (:state prep-res)
       prep-res
       (crypto/sign privkey-bytes (:signing-bytes prep-res))
       req-id))))

(defn resolve-trusted-dac-anchors
  "Pure Sans-IO resolver for trusted Spend-DAC issuer pubkeys on full-node/infra RPC servers.
   Precedence:
   1. Explicit non-empty `:trusted-dac-anchors` in node `config`.
   2. Explicit non-empty `:trusted-dac-anchors` in `subnet-inst` (`:config`, `:policy`, or top-level).
   3. Cold-boot fallback union of `:release-signers`, `[:policy :subnet/gate :gate/trust-anchors]`,
      `[:policy :subnet/trust-anchors]`, `[:config :subnet/trust-anchors]`, and
      `config/default-circle-member-pubkeys` (so Circle anchors and infra trust-anchors verify
      cleanly on cold boot without extra config flags).
   Always returns a set of normalized lowercase trimmed non-blank pubkey strings."
  [node-config subnet-inst]
  (let [norm-set (fn [xs]
                   (into #{}
                         (keep (fn [x]
                                 (when (some? x)
                                   (let [s (str/lower-case (str/trim (str x)))]
                                     (when-not (str/blank? s) s)))))
                         (or xs [])))
        explicit-cfg (norm-set (:trusted-dac-anchors node-config))
        explicit-inst (or (seq (norm-set (get-in subnet-inst [:config :trusted-dac-anchors])))
                          (seq (norm-set (get-in subnet-inst [:policy :trusted-dac-anchors])))
                          (seq (norm-set (:trusted-dac-anchors subnet-inst))))]
    (cond
      (seq explicit-cfg) explicit-cfg
      explicit-inst (set explicit-inst)
      :else
      (norm-set
       (concat (:release-signers node-config)
               (get-in subnet-inst [:policy :subnet/gate :gate/trust-anchors])
               (get-in subnet-inst [:policy :subnet/trust-anchors])
               (get-in subnet-inst [:config :subnet/trust-anchors])
               (vals config/default-circle-member-pubkeys))))))

(defn disk-blob-candidate-paths
  "Pure Sans-IO CAS cold-blob path resolver for `:blob-get-chunk`.
   Given candidate `state-dirs` and `cid`, validates `cid` as 64-hex (lowercase normalized)
   and returns ordered path-segment vectors `[dir \"blobs\" prefix ncid]` (2-char sharded
   layout written by `write-disk-blob-async!`) followed by `[dir \"blobs\" ncid]` (legacy
   flat fallback) for each distinct non-blank directory. Fails closed to `[]` on invalid CID."
  [state-dirs cid]
  (let [raw (when (some? cid) (str/lower-case (str/trim (str cid))))]
    (if-not (and (string? raw) (re-matches #"[0-9a-f]{64}" raw))
      []
      (let [prefix (subs raw 0 2)
            dirs (->> (if (sequential? state-dirs) state-dirs [state-dirs])
                      (keep (fn [d]
                              (when (some? d)
                                (let [trimmed (str/replace (str/trim (str d)) #"/+$" "")]
                                  (when-not (str/blank? trimmed) trimmed)))))
                      distinct)]
        (into []
              (mapcat (fn [d]
                        [[d "blobs" prefix raw]
                         [d "blobs" raw]]))
              dirs)))))

(defn normalize-blob-media-type
  "Pure Sans-IO media-type sanitizer for `:blob-get-chunk` responses.
   Extracts `:media-type` / `:media_type` / `:blob/media-type` (or a raw string),
   trims and rejects blank/control-char/oversized (> 128 chars) values, defaulting
   fail-closed to `\"application/octet-stream\"`."
  [x]
  (let [raw (cond
              (string? x) x
              (map? x) (or (:media-type x)
                           (:media_type x)
                           (:blob/media-type x)
                           (get x "media-type")
                           (get x "media_type"))
              :else nil)
        s (when (string? raw) (str/trim raw))]
    (if (and (string? s)
             (pos? (count s))
             (<= (count s) 128)
             (not (re-find #"[\r\n\u0000]" s)))
      s
      "application/octet-stream")))

(defn merge-chunk-media-type
  "Pure Sans-IO accumulator for `:blob-get-chunk` media-type across slices.
   Preserves the first non-default (`not= \"application/octet-stream\"`) media-type
   seen across chunks, defaulting to `\"application/octet-stream\"`."
  [acc-mt chunk-data]
  (let [prev (normalize-blob-media-type acc-mt)
        cur (normalize-blob-media-type chunk-data)]
    (if (not= prev "application/octet-stream")
      prev
      cur)))

(defn verify-storage-rpc-voucher-balance
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4 (Fail-Closed Server Verification):
   Cryptographically validates an attached storage RPC `:spend-dac` voucher via
   `valid-rpc-voucher?` (Ed25519 signature, trusted issuer anchor, non-revoked,
   non-expired, op-allowed) before computing remaining balance against optional
   `ledger-spent` / `voucher-ledger-state`.
   NEVER trusts raw `:cap` on unverified/forged maps — fails closed to `:balance 0`."
  ([voucher]
   (verify-storage-rpc-voucher-balance voucher {}))
  ([voucher {:keys [current-epoch trusted-dac-anchors revoked-dacs op ledger-spent voucher-ledger-state verified-sender require-verified-sender? req-id rotation-registry]}]
   (if (nil? voucher)
     {:ok? false :present? false :balance 0 :reason :missing-voucher}
     (let [dac (normalize-spend-dac-voucher voucher)
           norm-sender (canonical-principal-str verified-sender)
           norm-holder (when (map? dac) (canonical-principal-str (:holder dac)))
           missing-sender? (and (true? require-verified-sender?) (nil? norm-sender))
           holder-ok? (if (true? require-verified-sender?)
                        (and (some? norm-sender) (some? norm-holder)
                             (principal/principal-equal? norm-sender norm-holder rotation-registry))
                        (or (nil? norm-sender)
                            (and (some? norm-holder)
                                 (principal/principal-equal? norm-sender norm-holder rotation-registry))))
           seq-info (parse-voucher-seq voucher {:req-id req-id})]
       (cond
         (not (and dac (valid-rpc-voucher? voucher {:current-epoch current-epoch
                                                    :trusted-dac-anchors trusted-dac-anchors
                                                    :revoked-dacs revoked-dacs
                                                    :op op
                                                    :rotation-registry rotation-registry})))
         {:ok? false
          :present? true
          :balance 0
          :reason :invalid-voucher
          :dac-id (when (map? dac) (:dac-id dac))}

         missing-sender?
         {:ok? false
          :present? true
          :balance 0
          :reason :missing-verified-sender
          :dac-id (:dac-id dac)}

         (not holder-ok?)
         {:ok? false
          :present? true
          :balance 0
          :reason :holder-mismatch
          :dac-id (:dac-id dac)}

         (not (:ok? seq-info))
         {:ok? false
          :present? true
          :balance 0
          :reason :voucher-invalid-seq
          :dac-id (:dac-id dac)}

         :else
         (let [dac-id (str (:dac-id dac))
               cur-ep (long (or current-epoch 0))
               vseq (:seq seq-info)
               prior-hwm (long (get-in voucher-ledger-state [:seen-seq-hwm dac-id] 0))
               nonce (str (or (when (map? voucher) (or (:nonce voucher) (get voucher "nonce"))) req-id ""))
               nullifier [dac-id nonce]
               min-keep-ep (- cur-ep nullifier-retention-epochs)
               seen-in-window? (and (map? voucher-ledger-state)
                                    (not (str/blank? nonce))
                                    (boolean
                                     (some #(contains? (val %) nullifier)
                                           (filter (fn [[ep _]] (>= (long ep) min-keep-ep))
                                                   (or (:seen-nullifiers-by-epoch voucher-ledger-state) {})))))
               seq-replayed? (and (map? voucher-ledger-state)
                                  (some? vseq)
                                  (<= vseq prior-hwm))]
           (if (or seq-replayed? seen-in-window?)
             {:ok? false
              :present? true
              :balance 0
              :reason :voucher-replay
              :dac-id dac-id}
             (let [eff-ledger (long (max (long (or ledger-spent 0))
                                         (long (get-in voucher-ledger-state [:spent dac-id] 0))))
                   bal (remaining-voucher-balance dac eff-ledger)]
               {:ok? true
                :present? true
                :balance bal
                :dac-id dac-id}))))))))

(defn maybe-attach-pointer-mldsa65-binding
  "Bug B4: Attaches `:pointer/mldsa65-pk` + `:pointer/mldsa65-pk-sig` to an unrotated
   single-authority Ed25519 `pointer` before `:pointer-put` when absent and authority matches `opts`."
  [pointer opts]
  (if-not (and (map? pointer) (map? opts) (nil? (:pointer/mldsa65-pk-sig pointer)))
    pointer
    (let [ptype (get-in pointer [:pointer/proof :proof/type])
          auth (norm-identity-str (:pointer/authority pointer))
          norm64 (when (and auth (not (str/starts-with? auth "echp1"))) (principal/canonical-raw32-hex auth))
          opt64 (kp/normalize-pubkey-hex (or (:pubkey-hex opts) (:pubkey opts)
                                             (when-let [p (:key-provider opts)] (try (kp/public-key p) (catch #?(:clj Throwable :cljs :default) _ nil)))))
          signer (when (and norm64 (= norm64 opt64) (not (contains? #{:quorum :directory-entity} ptype)) (not (map? (:pointer/principal-proof pointer))))
                   (or (:mldsa65-signer opts) (:signer opts) (kp/derive-cold-boot-mldsa65-signer opts opts)))
          rpk (:signer-pk signer)
          dsa-pk (cond (string? rpk) (norm-identity-str rpk) (fressian/bytes? rpk) (str/lower-case (basalt/bytes->hex rpk)))]
      (if-not (and dsa-pk (= (* 2 pqc/mldsa65-pk-bytes) (count dsa-pk)))
        pointer
        (let [csig (norm-identity-str (or (:mldsa65-pk-sig opts) (:mldsa65-pk-sig signer)))
              sig-hex (or (when (and csig (= 128 (count csig))) csig)
                          (try
                            (let [msg (pqc/mldsa65-pk-binding-bytes norm64 dsa-pk)
                                  priv (or (:privkey-bytes opts) (get-in opts [:keypair :private-key]) (get-in opts [:keypair :private]))
                                  sb (cond priv (crypto/sign priv msg)
                                           (:key-provider opts) (let [r (kp/sign (:key-provider opts) msg)] (when (fressian/bytes? r) r)))]
                              (when (and (fressian/bytes? sb) (= 64 (fressian/count-bytes sb)))
                                (str/lower-case (basalt/bytes->hex sb))))
                            (catch #?(:clj Throwable :cljs :default) _ nil)))]
          (if sig-hex (assoc pointer :pointer/mldsa65-pk dsa-pk :pointer/mldsa65-pk-sig sig-hex) pointer))))))

(defn pointer-sender-authorized?
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 (Axiom A) + Bug B4: Pure fail-closed check verifying that
   the cryptographically verified outer envelope `verified-sender` is authorized to
   submit `pointer` via `:pointer-put`:
   - Single-authority pointers: `verified-sender` matches normalized `:pointer/authority`
     OR (for unrotated Ed25519 authorities not in `rotation-registry` `:prev->new`) carries
     a cryptographically valid inline ML-DSA-65 key-binding (`:pointer/mldsa65-pk` +
     `:pointer/mldsa65-pk-sig`) binding `:pointer/authority` to `verified-sender`.
   - Multisig/quorum pointers (`:proof/type` in `#{:quorum :directory-entity}` or
     `:pointer/principal-proof`): `verified-sender` matches `:pointer/authority` OR is
     a member of ACL-supplied `:quorum-signers` (never trusts unverified proof-claimed signers)."
  ([pointer verified-sender]
   (pointer-sender-authorized? pointer verified-sender {}))
  ([pointer verified-sender {:keys [quorum-signers rotation-registry]}]
   (let [sender (norm-identity-str verified-sender)
         authority (when (map? pointer) (norm-identity-str (:pointer/authority pointer)))
         proof (when (map? pointer) (:pointer/proof pointer))
         ptype (:proof/type proof)
         multisig? (or (contains? #{:quorum :directory-entity} ptype)
                       (map? (:pointer/principal-proof pointer)))
         acl-set (when (seq quorum-signers)
                   (into #{} (keep norm-identity-str) quorum-signers))]
     (boolean
      (and (map? pointer)
           sender
           (or (and authority (principal/principal-equal? sender authority rotation-registry))
               (and (not multisig?)
                    authority
                    (core-data/pointer-inline-mldsa65-binding-valid? pointer sender rotation-registry))
               (and multisig?
                    (seq acl-set)
                    (boolean (some #(principal/principal-equal? sender % rotation-registry) acl-set)))))))))

(defn compute-storage-rpc-cost
  "BIP-049 Wave 2B + BIP-UNIFIED-STORAGE-RPC-PHASE2: Pure byte/op cost calculation for
   storage RPC ops delegating byte-metered ops to `bitecho.physics.receipt/meter-padded-wire-bytes`
   (0 for zero-burn subnets or public-web allowlisted reads)."
  [op bytes-count {:keys [write-ech-per-kib read-ech-per-kib pointer-write-ech pointer-read-ech
                          zero-burn-subnets subnet public-web-allowlisted?]}]
  (let [zero-set (into #{} (map str) (or zero-burn-subnets #{}))
        in-zero-subnet? (and (some? subnet) (contains? zero-set (str subnet)))]
    (cond
      in-zero-subnet? 0

      (or (= op :blob-put-chunk) (= op :blob-put))
      (phys-receipt/meter-padded-wire-bytes bytes-count {:rate-per-kib (long (or write-ech-per-kib 0))})

      (= op :blob-get-chunk)
      (if (true? public-web-allowlisted?)
        0
        (phys-receipt/meter-padded-wire-bytes bytes-count {:rate-per-kib (long (or read-ech-per-kib 0))}))

      (= op :pointer-put)
      (long (max 0 (long (or pointer-write-ech 0))))

      (= op :pointer-get)
      (if (true? public-web-allowlisted?)
        0
        (long (max 0 (long (or pointer-read-ech 0)))))

      :else 0)))

(defn init-storage-metering-state
  "Initializes pure bounded idempotency state for storage RPC metering."
  []
  {:seen-keys #{}
   :seen-order []
   :diagnostics {:charged 0
                 :shadow-logged 0
                 :shadow-covered 0
                 :idempotent-hits 0
                 :rejected-insufficient 0
                 :voucher-auth-ok 0
                 :voucher-auth-failed 0
                 :total-would-charge-ech 0
                 :total-charged-ech 0}})

(defn- safe-map-get
  "CLJS `sorted-map`-safe map lookup (avoids CompareError on string-keyed sorted-maps)."
  [m k]
  (when (map? m)
    (try
      (get m k)
      (catch #?(:clj Exception :cljs :default) _
        nil))))

(defn normalize-storage-metering-mode
  "Normalizes `:metering-mode` / `:storage-rpc-metering-mode` to `:shadow` (safe default
   when omitted/`nil`) or `:enforce`. Fails closed (throws `ex-info` with
   `:error :invalid-storage-rpc-metering-mode`) on any unrecognized explicit value (Axiom M1)."
  [mode]
  (cond
    (nil? mode) :shadow
    (or (= mode :shadow) (= mode "shadow")) :shadow
    (or (= mode :enforce) (= mode "enforce")) :enforce
    :else (throw (ex-info (str "Invalid storage RPC metering mode: " (pr-str mode)
                               " (expected :shadow or :enforce)")
                          {:error :invalid-storage-rpc-metering-mode
                           :mode mode}))))

(defn resolve-storage-metering-policy
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4: Pure policy resolver merging
   `:storage-metering-policy`, `:storage-rpc-metering-mode`, and `:storage-rpc-enforce?`.
   Defaults safely to `{:metering-mode :shadow}` when omitted, and fails closed
   (`ex-info`) if an explicit `:storage-rpc-metering-mode` or `:metering-mode` is invalid."
  [config]
  (let [cfg (when (map? config) config)
        base (let [p (safe-map-get cfg :storage-metering-policy)]
               (if (map? p) p {}))
        base-mode (safe-map-get base :metering-mode)
        cfg-mode (safe-map-get cfg :storage-rpc-metering-mode)
        _ (when (some? base-mode) (normalize-storage-metering-mode base-mode))
        _ (when (some? cfg-mode) (normalize-storage-metering-mode cfg-mode))
        explicit-mode (or (when (true? (safe-map-get cfg :storage-rpc-enforce?)) :enforce)
                          cfg-mode
                          base-mode)
        mode (normalize-storage-metering-mode explicit-mode)]
    (assoc base :metering-mode mode)))

(def storage-rpc-cli-flags
  "Canonical CLI flags for BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4 enforcement gate."
  #{"--storage-rpc-enforce" "--storage-rpc-metering-mode"})

(defn parse-storage-rpc-cli-flags
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4: Pure portable CLI flag parser extracting
   `--storage-rpc-enforce` and `--storage-rpc-metering-mode <shadow|enforce>` from `argv`
   with last-flag-wins precedence (sequential scan).
   Returns `{}` when omitted so default config safely preserves `:shadow` mode.
   Fails closed (`ex-info`) on missing or invalid `--storage-rpc-metering-mode` values (Axiom M1)."
  [argv]
  (let [v (vec (or argv []))
        n (count v)]
    (loop [i 0
           result {}]
      (if (>= i n)
        result
        (let [arg (str (nth v i))]
          (cond
            (= arg "--storage-rpc-enforce")
            (recur (inc i)
                   {:storage-rpc-enforce? true
                    :storage-rpc-metering-mode :enforce})

            (= arg "--storage-rpc-metering-mode")
            (if (>= (inc i) n)
              (throw (ex-info "Missing value for --storage-rpc-metering-mode (expected shadow or enforce)"
                              {:error :invalid-storage-rpc-metering-mode
                               :flag "--storage-rpc-metering-mode"}))
              (let [raw (str/lower-case (str/trim (str (nth v (inc i)))))
                    m (normalize-storage-metering-mode raw)]
                (recur (+ i 2)
                       {:storage-rpc-enforce? (= m :enforce)
                        :storage-rpc-metering-mode m})))

            (str/starts-with? arg "--storage-rpc-metering-mode=")
            (let [raw (str/lower-case (str/trim (subs arg (count "--storage-rpc-metering-mode="))))
                  m (normalize-storage-metering-mode raw)]
              (recur (inc i)
                     {:storage-rpc-enforce? (= m :enforce)
                      :storage-rpc-metering-mode m}))

            :else
            (recur (inc i) result)))))))

(defn storage-metering-status-summary
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4: Pure, bounded, CLJS `sorted-map`-safe projection
   of storage RPC metering state (and optional voucher ledger state) for `/statusz`
   telemetry export (Node + JVM parity). Emits zero voucher/signature/secret fields."
  ([meter-state]
   (storage-metering-status-summary meter-state nil nil))
  ([meter-state policy]
   (storage-metering-status-summary meter-state policy nil))
  ([meter-state policy voucher-ledger-state]
   (let [st (when (map? meter-state) meter-state)
         diag (when (map? st) (safe-map-get st :diagnostics))
         vdiag (when (map? voucher-ledger-state) (safe-map-get voucher-ledger-state :diagnostics))
         raw-mode (when (map? policy)
                    (or (when (true? (safe-map-get policy :storage-rpc-enforce?)) :enforce)
                        (safe-map-get policy :metering-mode)
                        (safe-map-get policy :storage-rpc-metering-mode)))
         mode (if (or (= raw-mode :enforce) (= raw-mode "enforce")) :enforce :shadow)
         nn (fn [v] (long (max 0 (long (if (number? v) v 0)))))
         charged (nn (safe-map-get diag :charged))
         shadow-logged (nn (safe-map-get diag :shadow-logged))
         shadow-covered (nn (safe-map-get diag :shadow-covered))
         idempotent-hits (nn (safe-map-get diag :idempotent-hits))
         rejected-unpaid (nn (safe-map-get diag :rejected-insufficient))
         total-requests (+ charged shadow-logged shadow-covered idempotent-hits rejected-unpaid)
         dedupe-entries (long (if-let [sk (safe-map-get st :seen-keys)]
                                (if (counted? sk) (count sk) 0)
                                0))
         voucher-ok (+ (nn (safe-map-get vdiag :charged))
                       (nn (safe-map-get diag :voucher-auth-ok)))
         voucher-failed (+ (nn (safe-map-get vdiag :invalid-voucher))
                           (nn (safe-map-get vdiag :replayed))
                           (nn (safe-map-get vdiag :cap-exceeded))
                           (nn (safe-map-get diag :voucher-auth-failed)))
         total-would-charge-ech (nn (safe-map-get diag :total-would-charge-ech))
         total-charged-ech (nn (safe-map-get diag :total-charged-ech))]
     {:mode (name mode)
      :enforce_enabled (= mode :enforce)
      :total_requests total-requests
      :would_charge_count shadow-logged
      :charged_count charged
      :rejected_unpaid_count rejected-unpaid
      :dedupe_hits idempotent-hits
      :dedupe_entries dedupe-entries
      :voucher_auth_ok voucher-ok
      :voucher_auth_failed voucher-failed
      :total_would_charge_ech total-would-charge-ech
      :total_charged_ech total-charged-ech
      :total_ech_metered (if (= mode :enforce) total-charged-ech total-would-charge-ech)})))

(defn- sender-prefix
  [sender]
  (let [s (str (or sender ""))]
    (if (> (count s) 16) (subs s 0 16) s)))

(defn- record-dedupe-key
  [st dedupe-key max-entries]
  (if (or (nil? dedupe-key) (contains? (:seen-keys st) dedupe-key))
    st
    (let [cap (long (max 1 (long (or max-entries 10000))))
          order' (conj (vec (:seen-order st)) dedupe-key)]
      (if (> (count order') cap)
        (let [evicted (first order')
              trimmed (subvec order' 1)]
          (-> st
              (assoc :seen-order trimmed)
              (update :seen-keys (fn [s] (conj (disj (or s #{}) evicted) dedupe-key)))))
        (-> st
            (assoc :seen-order order')
            (update :seen-keys (fnil conj #{}) dedupe-key))))))

(defn reduce-storage-rpc-metering
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 (Axiom C + L3 + PR4 Client Voucher Telemetry):
   Pure idempotent storage RPC metering reducer. Returns `[new-state result]`.
   - Retries/duplicates keyed by `[op normalized-sender normalized-cid]` are charged once only.
   - When `(:commit? policy)` is explicitly `false`, evaluates admission/cost without consuming
     the dedupe slot or incrementing counters (so failed submits never burn idempotency keys).
   - Tracks `:voucher-auth-ok` (verified Spend-DAC attached) and `:voucher-auth-failed`
     (voucher attached but failed cryptographic/anchor/expiry check) in BOTH `:shadow` and `:enforce`.
   - `:metering-mode :shadow` never rejects; only counts `:shadow-logged` (`would_charge_count`)
     when the request is not already covered by a verified voucher with `balance >= cost`, and emits
     `:storage-rpc-meter-shadow` diagnostic with ZERO voucher/signature/secret fields.
   - `:metering-mode :enforce` fails closed with `:storage-voucher-insufficient` when
     `(:voucher-balance event 0) < cost`."
  [meter-state {:keys [op sender cid bytes-count subnet public-web-allowlisted?
                       voucher-balance voucher-present? voucher-verified?]} policy]
  (let [st (or meter-state (init-storage-metering-state))
        mode (or (:metering-mode policy) :shadow)
        commit? (if (contains? policy :commit?) (boolean (:commit? policy)) true)
        norm-sender (norm-identity-str sender)
        norm-cid (norm-identity-str cid)
        dedupe-key (when (and norm-sender norm-cid) [op norm-sender norm-cid])
        idempotent-hit? (boolean (and dedupe-key (contains? (:seen-keys st) dedupe-key)))
        raw-cost (if idempotent-hit?
                   0
                   (compute-storage-rpc-cost op bytes-count
                                             (assoc policy
                                                    :subnet subnet
                                                    :public-web-allowlisted? public-web-allowlisted?)))
        bal (long (or voucher-balance 0))
        v-ok? (true? voucher-verified?)
        v-failed? (and (true? voucher-present?) (not v-ok?))
        covered-by-voucher? (and v-ok? (>= bal raw-cost))
        max-entries (:max-dedupe-entries policy)]
    (cond
      idempotent-hit?
      [(if commit?
         (update-in st [:diagnostics :idempotent-hits] (fnil inc 0))
         st)
       {:ok? true
        :mode mode
        :idempotent-hit? true
        :charged-ech 0
        :would-charge-ech 0}]

      (= mode :shadow)
      (let [would-charge (if covered-by-voucher? 0 raw-cost)
            diag {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :storage-rpc-meter-shadow
                  :op op
                  :sender-prefix (sender-prefix norm-sender)
                  :cid norm-cid
                  :would-charge-ech would-charge
                  :voucher-verified? v-ok?
                  :idempotent-hit? false}
            st' (if commit?
                  (cond-> (record-dedupe-key st dedupe-key max-entries)
                    v-ok? (update-in [:diagnostics :voucher-auth-ok] (fnil inc 0))
                    v-failed? (update-in [:diagnostics :voucher-auth-failed] (fnil inc 0))
                    covered-by-voucher? (update-in [:diagnostics :shadow-covered] (fnil inc 0))
                    (not covered-by-voucher?) (-> (update-in [:diagnostics :shadow-logged] (fnil inc 0))
                                                  (update-in [:diagnostics :total-would-charge-ech] (fnil + 0) raw-cost)))
                  st)]
        [st' {:ok? true
              :mode :shadow
              :idempotent-hit? false
              :charged-ech 0
              :would-charge-ech would-charge
              :voucher-verified? v-ok?
              :diagnose diag}])

      :else
      (if (or v-failed? (< bal raw-cost))
        [(cond-> (update-in st [:diagnostics :rejected-insufficient] (fnil inc 0))
           v-failed? (update-in [:diagnostics :voucher-auth-failed] (fnil inc 0)))
         (fail-diagnose :storage-voucher-insufficient
                        {:op op
                         :sender-prefix (sender-prefix norm-sender)
                         :cid norm-cid
                         :required-ech raw-cost
                         :balance-ech bal
                         :voucher-failed? v-failed?})]
        (let [split-res (when (map? (:split-policy policy))
                          (phys-receipt/split-rollup-charge
                           raw-cost
                           (:split-policy policy)
                           {:asset-id (or (:asset-id policy) :ECHO)}))
              split-invalid? (and (map? split-res) (false? (:ok? split-res)))]
          [(if commit?
             (cond-> (-> (record-dedupe-key st dedupe-key max-entries)
                         (update-in [:diagnostics :charged] (fnil inc 0))
                         (update-in [:diagnostics :total-charged-ech] (fnil + 0) raw-cost)
                         (update-in [:diagnostics :total-would-charge-ech] (fnil + 0) raw-cost))
               v-ok? (update-in [:diagnostics :voucher-auth-ok] (fnil inc 0))
               split-invalid? (update-in [:diagnostics :invalid-receipt-split-policy] (fnil inc 0)))
             (cond-> st
               split-invalid? (update-in [:diagnostics :invalid-receipt-split-policy] (fnil inc 0))))
           (cond-> {:ok? true
                    :mode :enforce
                    :idempotent-hit? false
                    :charged-ech raw-cost
                    :would-charge-ech raw-cost
                    :voucher-verified? v-ok?}
             (some? split-res)
             (assoc :receipt-split split-res))])))))

;; =============================================================================
;; 7. Unified Server-Side RPC Dispatcher (Identical Across `:wire` & `:http`)
;; =============================================================================

(defn- invoke-rpc-handler
  "Invokes an RPC handler with verified `(handler payload auth-ctx)`, falling back cleanly
   to legacy 1-arity `(handler payload)` for existing handlers."
  [handler payload auth-ctx]
  #?(:clj (try
            (handler payload auth-ctx)
            (catch clojure.lang.ArityException _
              (handler payload)))
     :cljs (handler payload auth-ctx)))

(defn dispatch-rpc-request
  "Pure unified server-side RPC dispatcher invoked identically by UDP/DataChannel wire
   listeners (`:wire`) and HTTP `POST /relay/v1/send` (`:http`).
   Runs `validate-rpc-req`, verified sender binding (Axiom E), `enforce-rpc-voucher-policy`,
   and dispatches to `(:handlers ctx)` passing `(handler payload auth-ctx)`."
  [transport req ctx]
  (let [v (validate-rpc-req req)]
    (if-not (:ok? v)
      (assoc (make-rpc-res (or (:req-id req) "") false {} (:error v))
             :diagnose (:diagnose v))
      (let [op (:op req)
            verified-sender (norm-identity-str (or (get-in ctx [:auth-ctx :sender])
                                                   (:verified-sender ctx)))
            require-sender? (or (true? (:require-verified-sender? ctx))
                                (contains? ctx :auth-ctx))
            auth-ctx {:sender verified-sender
                      :principal-id (or (get-in ctx [:auth-ctx :principal-id])
                                        (:verified-principal-id ctx))
                      :trusted-socket-addr (or (get-in ctx [:auth-ctx :trusted-socket-addr])
                                               (:trusted-socket-addr ctx))
                      :transport transport
                      :req-id (:req-id req)
                      :voucher (:voucher req)
                      :payment (:payment req)
                      :now-ms (or (get-in ctx [:auth-ctx :now-ms])
                                  (:now-ms ctx))
                      :complete-now-ms (or (get-in ctx [:auth-ctx :complete-now-ms])
                                           (:complete-now-ms ctx))}]
        (if (and require-sender?
                 (contains? mutating-storage-rpc-ops op)
                 (nil? verified-sender))
          (let [err (fail-diagnose :rpc-unverified-sender {:op op :transport transport})]
            (assoc (make-rpc-res (:req-id req) false {} (:error err))
                   :diagnose (:diagnose err)))
          (let [vp (enforce-rpc-voucher-policy transport req (assoc ctx :verified-sender verified-sender))]
            (if-not (:ok? vp)
              (assoc (make-rpc-res (:req-id req) false {} (:error vp))
                     :diagnose (:diagnose vp))
              (let [handler (get-in ctx [:handlers op])]
                (if-not (fn? handler)
                  (assoc (make-rpc-res (:req-id req) false {} :rpc-handler-not-configured)
                         :diagnose {:fx/type :fx/diagnose
                                    :type :diagnose
                                    :reason :rpc-handler-not-configured
                                    :op op})
                  (let [hres (invoke-rpc-handler handler (:payload req) auth-ctx)]
                    (if (:ok? hres)
                      (cond-> (make-rpc-res (:req-id req) true (:data hres) nil)
                        (:settlement-receipt hres) (assoc :settlement-receipt (:settlement-receipt hres)))
                      (cond-> (make-rpc-res (:req-id req) false (or (:data hres) {}) (or (:error hres) :rpc-handler-failed))
                        (:diagnose hres) (assoc :diagnose (:diagnose hres))))))))))))))

(defn- normalize-rpc-ctx-handlers
  "Ensures `ctx` has a `:handlers` map, supporting shorthand `:chain-state-fn`,
   `:directory-lookup-fn`, `:blob-put-chunk-fn`, `:blob-get-chunk-fn`, etc. when `:handlers` is omitted."
  [ctx]
  (if (map? (:handlers ctx))
    ctx
    (let [shorthand (reduce (fn [acc op]
                              (if-let [f (get ctx (keyword (str (name op) "-fn")))]
                                (assoc acc op f)
                                acc))
                            {}
                            supported-rpc-ops)]
      (assoc ctx :handlers shorthand))))

(defn- normalize-relay-rpc-input
  "Normalizes `raw-env` into raw wire bytes (decoding hex strings without permissive v1
   Fressian decode so `:v 2` frames ALWAYS undergo strict v2 Fressian bounds per Vector M1)
   or passes through an already-decoded map."
  [raw-env]
  (try
    (cond
      (map? raw-env) raw-env
      (string? raw-env) (basalt/hex->bytes (str/trim raw-env))
      (fressian/bytes? raw-env) raw-env
      :else nil)
    (catch #?(:clj Throwable :cljs :default) _ nil)))

(defn try-dispatch-relay-rpc-envelope
  "BIP-039 Wave E (Gate 3) + BIP-059-S5-1b r2 Dual-Read: Pure Sans-IO interceptor for signed
   Fressian `:rpc-req` (v1) and `:rpc/call` (Envelope v2) envelopes submitted to `POST /relay/v1/send`.
   - Passes raw bytes straight into `unwrap-authenticated-agent-event` with `:channel :http` and
     mandatory `:net-uri` so `:v 2` frames ALWAYS undergo strict v2 Fressian bounds, network URI
     binding, and E2EE-only op channel enforcement (`Vector M1`).
   - Returns `{:handled? false}` if `raw-env` is not a valid authenticated `:rpc-req`/`:rpc/call`
     (allowing normal relay messages or 403 invalid-signature rejection to proceed).
   - When handled, dispatches through `dispatch-rpc-request :http` with verified outer
     `:sender` binding, `:replicate? false` (never fan-out point-to-point RPCs across relays),
     and strict `inline` XOR `async /poll` delivery."
  ([raw-env rpc-ctx]
   (try-dispatch-relay-rpc-envelope raw-env rpc-ctx {}))
  ([raw-env rpc-ctx {:keys [async?] :as opts}]
   (let [raw-input (normalize-relay-rpc-input raw-env)
         unwrap-opts (cond-> (assoc (or opts {}) :channel :http :envelope-v2-read? true)
                       (and (nil? (:net-uri opts))
                            (or (:network-uri rpc-ctx) (:net-uri rpc-ctx)))
                       (assoc :net-uri (or (:network-uri rpc-ctx) (:net-uri rpc-ctx)))
                       (contains? opts :envelope-v2-read?)
                       (assoc :envelope-v2-read? (boolean (:envelope-v2-read? opts)))
                       (and (not (contains? opts :envelope-v2-read?))
                            (contains? rpc-ctx :envelope-v2-read?))
                       (assoc :envelope-v2-read? (boolean (:envelope-v2-read? rpc-ctx))))
         u-res (when (some? raw-input)
                 (env2/unwrap-authenticated-agent-event-detailed raw-input unwrap-opts))
         inner (when (:ok? u-res) (:event u-res))]
     (if-not (and (map? inner) (= :rpc-req (:type inner)))
       (cond-> {:handled? false}
         (and (map? u-res) (not (:ok? u-res)))
         (assoc :error (:error u-res)
                :diagnose (:diagnose u-res)
                :effects (:effects u-res)))
       (let [sender (or (:sender inner) (when (map? raw-input) (:sender raw-input)))
             norm-ctx (-> (normalize-rpc-ctx-handlers (or rpc-ctx {}))
                          (assoc :verified-sender sender
                                 :require-verified-sender? true))
             rpc-res (dispatch-rpc-request :http inner norm-ctx)
             res-bytes (fressian/encode-wire rpc-res)
             async-mode? (boolean (or async? (:async? inner)))
             status (cond
                      (:ok? rpc-res) 200
                      (contains? #{:voucher-required :storage-voucher-insufficient :datalog-fuel-exceeded
                                   :rpc-payment-required :rpc-price-exceeded :rpc-insufficient-balance
                                   :rpc-quote-expired :rpc-late-commit-dropped} (:error rpc-res)) 402
                      (contains? #{:rpc-unverified-sender :validator-forbidden-capability :unauthorized-pointer-sender
                                   :forbidden-witness-descriptor-publish :unauthorized-chain-state-cosign} (:error rpc-res)) 403
                      (contains? #{:rate-limited :datalog-session-cap-exceeded :datalog-principal-session-limit
                                   :datalog-anon-budget-exhausted :datalog-principal-cooldown
                                   :witness-cadence-exceeded} (:error rpc-res)) 429
                      (= :not-found (:error rpc-res)) 404
                      :else 400)]
         {:handled? true
          :replicate? false
          :inline? (not async-mode?)
          :enqueue-poll? async-mode?
          :sender sender
          :status status
          :rpc-res rpc-res
          :rpc-res-bytes res-bytes
          :rpc-res-hex (when-not async-mode?
                         (basalt/bytes->hex res-bytes))})))))
