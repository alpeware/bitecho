(ns bitecho.transport.peer-rpc
  "BIP-053 PR 1: Pure 0-Atom Sans-IO E2EE Peer-to-Peer RPC Allowlist Policy,
   Server-Side Anti-Replay & Rate-Limit Reducer, Secret-Redacting Snapshot Sanitizer,
   and Closed `:devops-admin` Parameter Validator.

   Rules enforced:
   - Rule 2 (Pure Sans-IO): 0 atoms, 0 I/O, 0 wall-clock reads, 0 static `sci.core`
     or `economy.puzzle` requires (`FEAT-BROWSER-BUNDLE-SCI-SPLIT` safe).
   - Rule 4 (Single Authority): Server-side anti-replay (`seen-req-ids`) and per-peer
     rate-limit windows live in a single bounded state map updated exclusively via
     `(reduce-peer-rpc-server state event) -> [new-state effects]`.
   - Rule 5 (Zero Silent Failures): Every denial, replay, rate-limit hit, spoofed
     inner sender, expired grant, or invalid admin op emits a counted `:diagnose`
     and redacted audit record."
  (:require [bitecho.crypto :as crypto]
            [clojure.edn :as edn]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Bounds, Tiers & Closed Allowlists
;; =============================================================================

(def ^:const ^{:doc "Max UTF-8 bytes of a single SCI REPL expression."} max-sci-source-bytes 16384)
(def ^:const ^{:doc "Max UTF-8 bytes of serialized SCI REPL output."} max-sci-output-bytes 65536)
(def ^:const ^{:doc "Min wall-clock eval bound in ms."} min-eval-ms 50)
(def ^:const ^{:doc "Max wall-clock eval bound in ms."} max-eval-ms-cap 5000)
(def ^:const ^{:doc "Default wall-clock eval bound in ms."} default-eval-ms 1500)
(def ^:const ^{:doc "Min host-fn step budget."} min-steps 10)
(def ^:const ^{:doc "Max host-fn step budget."} max-steps-cap 100000)
(def ^:const ^{:doc "Default host-fn step budget."} default-steps 20000)
(def ^:const ^{:doc "Min RPC timeout in ms."} min-timeout-ms 100)
(def ^:const ^{:doc "Max RPC timeout in ms."} max-timeout-ms-cap 30000)
(def ^:const ^{:doc "Default RPC timeout in ms."} default-timeout-ms 10000)
(def ^:const ^{:doc "Max chars in redacted audit expression preview."} max-audit-preview-chars 120)
(def ^:const ^{:doc "Max chars in sanitized error detail."} max-error-detail-chars 256)
(def ^:const ^{:doc "Default server-side anti-replay dedup window in ms."} default-replay-window-ms 300000)
(def ^:const ^{:doc "Max tracked seen-req-ids entries."} default-max-seen-req-ids 2048)
(def ^:const ^{:doc "Max tracked per-peer rate-limit buckets."} default-max-rate-peers 1024)
(def ^:const ^{:doc "Default max peer-RPC requests per minute per peer."} default-rate-limit-per-min 30)
(def ^:const ^{:doc "Default browser-diag ephemeral grant TTL in ms (30 min)."} default-browser-diag-ttl-ms 1800000)
(def ^:const ^{:doc "Max browser-diag ephemeral grant TTL in ms (2 hours)."} max-browser-diag-ttl-ms 7200000)

(def builtin-peer-rpc-ops
  "Built-in BIP-053 peer-RPC ops. Policy allowlists remain op-extensible for namespaced
   ops (e.g. `:mealy/launch`, `:mealy/chat`, `:mealy/traces`, `:mealy/stop`)."
  #{:statusz :peer-diag :sci-eval})

(defn- utf8-bytes
  [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- utf8-byte-len
  [s]
  (let [bs (utf8-bytes s)]
    #?(:clj (alength ^bytes bs)
       :cljs (.-length bs))))

(defn normalize-op
  "Normalizes an RPC op preserving keyword namespaces (`:mealy/launch` stays `:mealy/launch`).
   Rejects blank strings or non-keyword/non-string values."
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

(defn make-peer-rpc-req
  "Constructs a canonical E2EE `:peer-rpc-req` frame (op-extensible, reserving optional
   informational `:app-id`, `:app-origin`, and `:capability-scope` metadata for Step 4)."
  ([req-id op payload]
   (make-peer-rpc-req req-id op payload nil))
  ([req-id op payload {:keys [req-ts-ms app-id app-origin capability-scope]}]
   (cond-> {:type :peer-rpc-req
            :req-id (str req-id)
            :op (normalize-op op)
            :payload (if (map? payload) payload {})}
     (integer? req-ts-ms) (assoc :req-ts-ms (long req-ts-ms))
     (and (string? app-id) (not (str/blank? app-id))) (assoc :app-id (str/trim app-id))
     (and (string? app-origin) (not (str/blank? app-origin))) (assoc :app-origin (str/trim app-origin))
     (some? capability-scope) (assoc :capability-scope capability-scope))))

(defn make-peer-rpc-res
  "Constructs a canonical E2EE `:peer-rpc-res` frame."
  ([req-id ok? data]
   (make-peer-rpc-res req-id ok? data nil))
  ([req-id ok? data error]
   {:type :peer-rpc-res
    :req-id (str req-id)
    :ok? (boolean ok?)
    :data (if (map? data) data {})
    :error error}))

(defn validate-peer-rpc-req
  "Validates a `:peer-rpc-req` frame (op-extensible keyword op, non-blank req-id, map payload,
   and bounded `:expr` for `:sci-eval`). Fails closed with counted `:diagnose`."
  [req]
  (let [fail (fn [err extra]
               {:ok? false
                :error err
                :diagnose (merge {:effect :diagnose :type :diagnose :reason err} extra)})
        norm-op (when (map? req) (normalize-op (:op req)))]
    (cond
      (not (map? req))
      (fail :invalid-peer-rpc-frame {:detail "not-a-map"})

      (not= :peer-rpc-req (:type req))
      (fail :invalid-peer-rpc-frame {:detail "expected-type-peer-rpc-req"})

      (or (not (string? (:req-id req))) (str/blank? (:req-id req)) (> (count (:req-id req)) 128))
      (fail :missing-rpc-req-id {})

      (nil? norm-op)
      (fail :peer-rpc-invalid-op {:raw-op (:op req)})

      (not (map? (:payload req)))
      (fail :invalid-rpc-payload {:op norm-op})

      (= norm-op :sci-eval)
      (let [expr (get-in req [:payload :expr])]
        (cond
          (or (not (string? expr)) (str/blank? expr))
          (fail :missing-sci-expr {:op :sci-eval})

          (> (utf8-byte-len expr) max-sci-source-bytes)
          (fail :sci-expr-too-large {:op :sci-eval :max-bytes max-sci-source-bytes})

          :else
          {:ok? true :req (assoc req :op norm-op)}))

      :else
      {:ok? true :req (assoc req :op norm-op)})))

(def valid-sci-tiers
  "Strict hierarchy of sandboxed SCI REPL capability tiers."
  #{:readonly :browser-diag :devops-ro :devops-admin})

(def tier-rank
  "Numeric ordering for tier comparisons."
  {:readonly 1
   :browser-diag 2
   :devops-ro 3
   :devops-admin 4})

(def allowed-devops-services
  "Closed allowlist of OpenRC services manageable via `:devops-admin` (zero raw shell)."
  #{"bitecho-infra" "bitecho-validator"})

(def allowed-devops-admin-verbs
  "Closed allowlist of structured host-maintenance verbs for `:devops-admin`."
  #{:service-restart
    :gentoo-emerge-check
    :gentoo-emerge-sync
    :gentoo-emerge-update
    :blob-gc})

(def allowed-emerge-atoms
  "Closed allowlist of Gentoo package atoms allowed in `:gentoo-emerge-update`."
  #{"@world" "net-libs/nodejs" "dev-lang/clojure" "app-misc/ca-certificates" "sys-apps/openrc"})

(def ^:private sensitive-key-patterns
  "Case-insensitive key substrings that MUST NEVER leak into SCI snapshots, outputs, or audits."
  ["priv" "secret" "seed" "passphrase" "password" "mnemonic" "token"
   "ratchet" "kem-member" "mlkem768-dk" "mldsa65-sk" "x25519-priv"
   "handshake-state" "ephemeral-priv" "offer-nonce" "bearer-token"
   "control-token" "auth-token" "api-key" "keystore" "hmac-salt"
   "session-key" "chain-key" "root-key" "message-key" "archival-keybox"])

;; =============================================================================
;; 2. Normalization, Clamping & Secret Redaction
;; =============================================================================

(defn normalize-pubkey
  "Normalizes a hex pubkey or principal-id to lowercase trimmed string, or nil."
  [pk]
  (when (and (string? pk) (not (str/blank? pk)))
    (str/lower-case (str/trim pk))))

(defn clamp-long
  "Clamps integer `v` into `[lo hi]`, falling back to `default-val`."
  [v lo hi default-val]
  (let [n (if (integer? v) (long v) (long default-val))]
    (max (long lo) (min (long hi) n))))

(defn clamp-eval-bounds
  "Clamps caller/policy SCI evaluation bounds fail-closed (`Lumen L3`)."
  [{:keys [max-eval-ms max-steps max-output-bytes timeout-ms]}]
  {:max-eval-ms (clamp-long max-eval-ms min-eval-ms max-eval-ms-cap default-eval-ms)
   :max-steps (clamp-long max-steps min-steps max-steps-cap default-steps)
   :max-output-bytes (clamp-long max-output-bytes 256 max-sci-output-bytes max-sci-output-bytes)
   :timeout-ms (clamp-long timeout-ms min-timeout-ms max-timeout-ms-cap default-timeout-ms)})

(defn sanitize-error-detail
  "Truncates error detail strings safely (`<= max-error-detail-chars`)."
  [s]
  (when (some? s)
    (let [txt (str s)]
      (if (> (count txt) max-error-detail-chars)
        (subs txt 0 max-error-detail-chars)
        txt))))

(defn sensitive-key?
  "Returns true if map key `k` matches any secret/key-material pattern."
  [k]
  (let [kn (str/lower-case (if (keyword? k)
                             (if-let [ns-part (namespace k)]
                               (str ns-part "/" (name k))
                               (name k))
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

(defn sanitize-repl-snapshot
  "Recursively strips all sensitive keys and non-printable/opaque binary secrets from a
   node state snapshot before binding it read-only into SCI (`Lumen M2`).
   Safe for CLJS string-keyed `sorted-map`s (uses `reduce-kv`, never probes mixed keys)."
  ([x] (sanitize-repl-snapshot x 0))
  ([x depth]
   (cond
     (> depth 12) "[TRUNCATED-DEPTH]"
     (map? x)
     (reduce-kv
      (fn [acc k v]
        (if (sensitive-key? k)
          acc
          (assoc acc k (sanitize-repl-snapshot v (inc depth)))))
      {}
      x)
     (vector? x) (mapv #(sanitize-repl-snapshot % (inc depth)) (take 256 x))
     (set? x) (into #{} (map #(sanitize-repl-snapshot % (inc depth))) (take 256 x))
     (seq? x) (mapv #(sanitize-repl-snapshot % (inc depth)) (take 256 x))
     (string? x) (if (> (count x) 4096)
                   (str (subs x 0 4096) "...[TRUNCATED]")
                   x)
     (or (number? x) (boolean? x) (keyword? x) (nil? x) (symbol? x)) x
     :else (str "<" (type x) ">"))))

(defn make-audit-record
  "Constructs a redacted audit record (`Axiom M2`): logs `:expr-sha256` and a bounded
   redacted preview (`<= 120` chars), NEVER raw expressions or secret fields."
  [{:keys [sender op tier req-id ok? error duration-ms expr now-ms app-origin capability-scope]}]
  (let [expr-str (when (string? expr) expr)
        expr-hash (when expr-str
                    (str/lower-case (crypto/sha256-hex (utf8-bytes expr-str))))
        preview (when expr-str
                  (let [red (redact-string-secrets expr-str)]
                    (if (> (count red) max-audit-preview-chars)
                      (str (subs red 0 max-audit-preview-chars) "...")
                      red)))]
    (cond-> {:event :peer-rpc-audit
             :sender (normalize-pubkey sender)
             :op (normalize-op op)
             :tier tier
             :req-id (when (some? req-id) (str req-id))
             :ok? (boolean ok?)
             :error error
             :duration-ms (long (max 0 (or duration-ms 0)))
             :timestamp-ms (long (or now-ms 0))}
      expr-hash (assoc :expr-sha256 expr-hash)
      preview (assoc :expr-preview preview)
      (and (string? app-origin) (not (str/blank? app-origin))) (assoc :app-origin app-origin)
      (some? capability-scope) (assoc :capability-scope capability-scope))))

;; =============================================================================
;; 3. Closed `:devops-admin` Parameter Validation (`Axiom L1`, `Lumen M2`)
;; =============================================================================

(defn validate-devops-admin-op
  "Validates a structured `:devops-admin` host-maintenance op map against closed allowlists.
   Zero free shell strings can ever pass. Mutating ops require a non-blank `:idempotency-key`."
  [op-map]
  (let [verb (when (map? op-map) (normalize-op (:verb op-map)))
        idem (when (map? op-map) (:idempotency-key op-map))
        has-idem? (and (string? idem) (not (str/blank? idem)) (<= (count idem) 128))]
    (cond
      (not (map? op-map))
      {:ok? false :error :invalid-devops-admin-op}

      (not (contains? allowed-devops-admin-verbs verb))
      {:ok? false :error :devops-admin-verb-not-allowed :verb verb}

      (= verb :service-restart)
      (let [svc (:service op-map)]
        (cond
          (not (contains? allowed-devops-services svc))
          {:ok? false :error :devops-admin-service-not-allowed :service svc}
          (not has-idem?)
          {:ok? false :error :devops-admin-idempotency-key-required :verb verb}
          :else
          {:ok? true
           :verb verb
           :service svc
           :idempotency-key (str/trim idem)
           :argv ["/sbin/rc-service" svc "restart"]}))

      (= verb :gentoo-emerge-check)
      {:ok? true
       :verb verb
       :dry-run? true
       :argv ["/usr/bin/emerge" "--pretend" "--update" "--deep" "--newuse" "@world"]}

      (= verb :gentoo-emerge-sync)
      (if-not has-idem?
        {:ok? false :error :devops-admin-idempotency-key-required :verb verb}
        {:ok? true
         :verb verb
         :idempotency-key (str/trim idem)
         :argv ["/usr/bin/emaint" "sync" "--auto"]})

      (= verb :gentoo-emerge-update)
      (let [dry-run? (if (contains? op-map :dry-run?) (boolean (:dry-run? op-map)) true)
            atom-target (or (:target op-map) "@world")]
        (cond
          (not (contains? allowed-emerge-atoms atom-target))
          {:ok? false :error :devops-admin-package-not-allowed :target atom-target}
          (and (not dry-run?) (not has-idem?))
          {:ok? false :error :devops-admin-idempotency-key-required :verb verb}
          :else
          {:ok? true
           :verb verb
           :target atom-target
           :dry-run? dry-run?
           :idempotency-key (when has-idem? (str/trim idem))
           :argv (if dry-run?
                   ["/usr/bin/emerge" "--pretend" "--update" "--deep" "--newuse" atom-target]
                   ["/usr/bin/emerge" "--update" "--deep" "--newuse" atom-target])}))

      (= verb :blob-gc)
      (let [max-age-days (clamp-long (:max-age-days op-map) 1 365 30)
            dry-run? (if (contains? op-map :dry-run?) (boolean (:dry-run? op-map)) true)]
        (if (and (not dry-run?) (not has-idem?))
          {:ok? false :error :devops-admin-idempotency-key-required :verb verb}
          {:ok? true
           :verb verb
           :max-age-days max-age-days
           :dry-run? dry-run?
           :idempotency-key (when has-idem? (str/trim idem))}))

      :else
      {:ok? false :error :devops-admin-verb-not-allowed :verb verb})))

;; =============================================================================
;; 4. Pure Zero-Trust Default-Deny Allowlist Evaluation
;; =============================================================================

(defn init-peer-rpc-policy
  "Returns a canonical fail-closed (default-deny) peer-RPC policy map."
  ([] (init-peer-rpc-policy nil))
  ([opts]
   {:default-allow #{}
    :enable-devops-admin? (boolean (:enable-devops-admin? opts))
    :peers (into {}
                 (keep (fn [[k v]]
                         (when-let [nk (normalize-pubkey k)]
                           [nk v])))
                 (or (:peers opts) {}))
    :subnets (or (:subnets opts) {})}))

(defn- normalize-allow-set
  [allow-coll]
  (into #{} (keep normalize-op) (or allow-coll #{})))

(defn- grant-expired?
  [grant current-epoch now-ms]
  (let [exp-ep (:expires-epoch grant)
        exp-ms (:expires-at-ms grant)]
    (or (and (integer? exp-ep) (integer? current-epoch) (> (long current-epoch) (long exp-ep)))
        (and (integer? exp-ms) (integer? now-ms) (> (long now-ms) (long exp-ms))))))

(defn authorize-peer-rpc
  "Pure fail-closed authorization check for an E2EE peer-RPC request.
   - `policy`: local node policy map (default deny-all).
   - `ctx`:
     - `:authenticated-sender` (verified ratchet peer pubkey; REQUIRED)
     - `:inner-sender` (optional payload sender; if present and != authenticated-sender -> FAIL CLOSED)
     - `:op` (keyword/string op; op-extensible including `:mealy/*` for Step 4!)
     - `:member-subnets` (set of subnet IDs where `authenticated-sender` is a locally verified member)
     - `:current-epoch` (optional integer)
     - `:now-ms` (optional integer)
   Returns `{:ok? true :grant-source :peer|:subnet :op ... :sci-tier ... :bounds ... :rate-limit ...}`
   or `{:ok? false :error ... :diagnose {...}}`."
  [policy {:keys [authenticated-sender inner-sender op member-subnets current-epoch now-ms]}]
  (let [auth-pk (normalize-pubkey authenticated-sender)
        inner-pk (normalize-pubkey inner-sender)
        norm-op (normalize-op op)
        pol (if (map? policy) policy (init-peer-rpc-policy))
        fail (fn [err extra]
               {:ok? false
                :error err
                :diagnose (merge {:effect :diagnose
                                  :type :diagnose
                                  :reason err
                                  :sender auth-pk
                                  :op norm-op}
                                 extra)})]
    (cond
      (nil? auth-pk)
      (fail :peer-rpc-unauthenticated {})

      (and (some? inner-pk) (not= inner-pk auth-pk))
      (fail :peer-rpc-sender-mismatch {:inner-sender inner-pk})

      (nil? norm-op)
      (fail :peer-rpc-invalid-op {:raw-op op})

      :else
      (let [peer-grant (get-in pol [:peers auth-pk])
            peer-active? (and (map? peer-grant)
                              (not (grant-expired? peer-grant current-epoch now-ms)))
            peer-allows? (and peer-active?
                              (contains? (normalize-allow-set (:allow peer-grant)) norm-op))
            verified-subs (into #{} (filter string?) (or member-subnets #{}))
            matching-subnet (when-not peer-allows?
                              (first
                               (keep (fn [[sid sgrant]]
                                       (when (and (map? sgrant)
                                                  (not (grant-expired? sgrant current-epoch now-ms))
                                                  (or (false? (:require-verified-member? sgrant))
                                                      (contains? verified-subs sid))
                                                  (contains? (normalize-allow-set (:allow sgrant)) norm-op))
                                         {:subnet-id sid :grant sgrant}))
                                     (:subnets pol))))]
        (cond
          (and (map? peer-grant) (not peer-active?))
          (fail :peer-rpc-grant-expired {:grant-source :peer})

          peer-allows?
          (let [tier (:sci-tier peer-grant)]
            (cond
              (and (= norm-op :sci-eval) (not (contains? valid-sci-tiers tier)))
              (fail :peer-rpc-missing-sci-tier {:grant-source :peer :tier tier})

              (and (= tier :devops-admin) (not (true? (:enable-devops-admin? pol))))
              (fail :peer-rpc-devops-admin-disabled {:grant-source :peer})

              :else
              {:ok? true
               :grant-source :peer
               :sender auth-pk
               :op norm-op
               :sci-tier tier
               :bounds (clamp-eval-bounds peer-grant)
               :rate-limit {:max-per-min (clamp-long (get-in peer-grant [:rate-limit :max-per-min])
                                                     1 600 default-rate-limit-per-min)}}))

          matching-subnet
          (let [sgrant (:grant matching-subnet)
                tier (:sci-tier sgrant)]
            (cond
              ;; Hard invariant: subnet grant can NEVER escalate to :devops-admin
              (= tier :devops-admin)
              (fail :peer-rpc-subnet-admin-forbidden {:grant-source :subnet
                                                      :subnet-id (:subnet-id matching-subnet)})

              (and (= norm-op :sci-eval) (not (contains? valid-sci-tiers tier)))
              (fail :peer-rpc-missing-sci-tier {:grant-source :subnet
                                                :subnet-id (:subnet-id matching-subnet)
                                                :tier tier})

              :else
              {:ok? true
               :grant-source :subnet
               :subnet-id (:subnet-id matching-subnet)
               :sender auth-pk
               :op norm-op
               :sci-tier tier
               :bounds (clamp-eval-bounds sgrant)
               :rate-limit {:max-per-min (clamp-long (get-in sgrant [:rate-limit :max-per-min])
                                                     1 600 default-rate-limit-per-min)}}))

          :else
          (fail :peer-rpc-op-denied {}))))))

;; =============================================================================
;; 5. Single-Authority Server-Side Anti-Replay & Rate-Limit Reducer (Rule 4 & 5)
;; =============================================================================

(defn init-peer-rpc-server-state
  "Initializes single-authority server-side peer-RPC state (policy, bounded seen-req-ids,
   bounded per-peer rate-limit buckets, generation counter, and diagnostics)."
  ([] (init-peer-rpc-server-state nil))
  ([opts]
   {:generation 1
    :policy (init-peer-rpc-policy (:policy opts))
    :seen-req-ids {}
    :rate-buckets {}
    :devops-admin-idempotency {}
    :replay-window-ms (clamp-long (:replay-window-ms opts) 1000 3600000 default-replay-window-ms)
    :max-seen-req-ids (clamp-long (:max-seen-req-ids opts) 64 16384 default-max-seen-req-ids)
    :max-rate-peers (clamp-long (:max-rate-peers opts) 16 4096 default-max-rate-peers)
    :max-devops-idempotency (clamp-long (:max-devops-idempotency opts) 64 8192 4096)
    :diagnostics {:allowed 0
                  :denied 0
                  :replayed 0
                  :rate-limited 0
                  :expired 0
                  :devops-idempotency-replayed 0
                  :last-error nil}}))

(defn check-and-record-devops-idempotency
  "Pure durable `:devops-admin` `:idempotency-key` deduplication (`Axiom L1`).
   Survives `seen-req-ids` eviction at 2048 so admin mutations cannot be replayed.
   Returns `[new-state {:ok? true}]` or `[state {:ok? false :error :devops-admin-idempotency-replay}]`."
  [state idempotency-key op now-ms]
  (let [st (or state (init-peer-rpc-server-state))
        k (when (and (string? idempotency-key) (not (str/blank? idempotency-key)))
            (str/trim idempotency-key))]
    (if (nil? k)
      [st {:ok? false :error :devops-admin-invalid-idempotency-key}]
      (let [idem (or (:devops-admin-idempotency st) {})
            max-cap (long (or (:max-devops-idempotency st) 4096))]
        (if (contains? idem k)
          [(-> st
               (update-in [:diagnostics :devops-idempotency-replayed] (fnil inc 0))
               (assoc-in [:diagnostics :last-error] :devops-admin-idempotency-replay))
           {:ok? false :error :devops-admin-idempotency-replay :idempotency-key k}]
          (let [next-idem (assoc idem k {:ts-ms (long (or now-ms 0)) :op op})
                bounded (if (<= (count next-idem) max-cap)
                          next-idem
                          (into {} (take-last max-cap (sort-by #(:ts-ms (val %)) next-idem))))]
            [(assoc st :devops-admin-idempotency bounded)
             {:ok? true :idempotency-key k}]))))))

(defn- prune-seen-req-ids
  [seen now-ms window-ms max-entries]
  (let [cutoff (- (long now-ms) (long window-ms))
        live (into {} (filter (fn [[_ ts]] (>= (long ts) cutoff))) (or seen {}))]
    (if (<= (count live) max-entries)
      live
      (into {} (take-last max-entries (sort-by val live))))))

(defn- prune-rate-bucket
  [timestamps now-ms]
  (let [cutoff (- (long now-ms) 60000)]
    (vec (filter #(>= (long %) cutoff) (or timestamps [])))))

(defn- prune-rate-map
  [buckets now-ms max-peers]
  (let [cleaned (reduce-kv (fn [acc k ts-vec]
                             (let [v (prune-rate-bucket ts-vec now-ms)]
                               (if (seq v) (assoc acc k v) acc)))
                           {}
                           (or buckets {}))]
    (if (<= (count cleaned) max-peers)
      cleaned
      (into {} (take-last max-peers (sort-by #(peek (val %)) cleaned))))))

(defn reduce-peer-rpc-server
  "Pure single-authority reducer: `(reduce-peer-rpc-server state event) -> [new-state effects]`.
   Supported events:
   - `{:type :admit-req :req-id ... :authenticated-sender ... :inner-sender ... :op ...
       :member-subnets ... :current-epoch ... :now-ms ... :req-ts-ms ... :expr ...}`
   - `{:type :grant-peer :peer ... :allow ... :sci-tier ... :ttl-ms ... :expires-epoch ... :now-ms ...}`
   - `{:type :revoke-peer :peer ...}`
   - `{:type :set-policy :policy ...}`"
  [state event]
  (let [st (or state (init-peer-rpc-server-state))
        etype (:type event)]
    (case etype
      :set-policy
      [(-> st
           (assoc :policy (init-peer-rpc-policy (:policy event)))
           (update :generation inc))
       []]

      :grant-peer
      (let [pk (normalize-pubkey (:peer event))
            now-ms (long (or (:now-ms event) 0))
            ttl-ms (when (integer? (:ttl-ms event))
                     (clamp-long (:ttl-ms event) 1000 max-browser-diag-ttl-ms default-browser-diag-ttl-ms))
            grant (cond-> {:allow (normalize-allow-set (:allow event))
                           :sci-tier (:sci-tier event)}
                    ttl-ms (assoc :expires-at-ms (+ now-ms ttl-ms))
                    (integer? (:expires-epoch event)) (assoc :expires-epoch (long (:expires-epoch event)))
                    (map? (:rate-limit event)) (assoc :rate-limit (:rate-limit event)))]
        (if (nil? pk)
          [st [{:effect :diagnose :type :diagnose :reason :invalid-peer-pubkey}]]
          [(-> st
               (assoc-in [:policy :peers pk] grant)
               (update :generation inc))
           [{:effect :audit :event :peer-rpc-grant-updated :peer pk :tier (:sci-tier grant)}]]))

      :revoke-peer
      (let [pk (normalize-pubkey (:peer event))]
        (if (nil? pk)
          [st [{:effect :diagnose :type :diagnose :reason :invalid-peer-pubkey}]]
          [(-> st
               (update-in [:policy :peers] dissoc pk)
               (update :generation inc))
           [{:effect :audit :event :peer-rpc-grant-revoked :peer pk}]]))

      :admit-req
      (let [now-ms (long (or (:now-ms event) 0))
            req-id (when (and (string? (:req-id event)) (not (str/blank? (:req-id event))))
                     (str/trim (:req-id event)))
            sender (normalize-pubkey (:authenticated-sender event))
            win-ms (:replay-window-ms st default-replay-window-ms)
            seen1 (prune-seen-req-ids (:seen-req-ids st) now-ms win-ms (:max-seen-req-ids st default-max-seen-req-ids))
            req-ts (:req-ts-ms event)
            delta-ms (when (integer? req-ts)
                       (#?(:clj Math/abs :cljs js/Math.abs) (- now-ms (long req-ts))))
            stale-ts? (boolean (when (number? delta-ms)
                                 (> (long delta-ms) (long win-ms))))
            dedup-key (when (and sender req-id) [sender req-id])
            replayed? (and dedup-key (contains? seen1 dedup-key))
            auth-res (authorize-peer-rpc (:policy st) event)]
        (cond
          (nil? req-id)
          [(-> st
               (assoc :seen-req-ids seen1)
               (update-in [:diagnostics :denied] (fnil inc 0))
               (assoc-in [:diagnostics :last-error] :missing-rpc-req-id))
           [{:effect :diagnose :type :diagnose :reason :missing-rpc-req-id :sender sender}]]

          (not (:ok? auth-res))
          (let [err (:error auth-res)
                diag-k (if (= err :peer-rpc-grant-expired) :expired :denied)]
            [(-> st
                 (assoc :seen-req-ids seen1)
                 (update-in [:diagnostics diag-k] (fnil inc 0))
                 (assoc-in [:diagnostics :last-error] err))
             [(:diagnose auth-res)
              {:effect :audit
               :record (make-audit-record {:sender sender
                                           :op (:op event)
                                           :req-id req-id
                                           :ok? false
                                           :error err
                                           :expr (:expr event)
                                           :now-ms now-ms
                                           :app-origin (:app-origin event)
                                           :capability-scope (:capability-scope event)})}]])

          stale-ts?
          [(-> st
               (assoc :seen-req-ids seen1)
               (update-in [:diagnostics :replayed] (fnil inc 0))
               (assoc-in [:diagnostics :last-error] :peer-rpc-stale-timestamp))
           [{:effect :diagnose :type :diagnose :reason :peer-rpc-stale-timestamp :sender sender :req-id req-id}
            {:effect :audit
             :record (make-audit-record {:sender sender
                                         :op (:op auth-res)
                                         :tier (:sci-tier auth-res)
                                         :req-id req-id
                                         :ok? false
                                         :error :peer-rpc-stale-timestamp
                                         :expr (:expr event)
                                         :now-ms now-ms
                                         :app-origin (:app-origin event)
                                         :capability-scope (:capability-scope event)})}]]

          replayed?
          [(-> st
               (assoc :seen-req-ids seen1)
               (update-in [:diagnostics :replayed] (fnil inc 0))
               (assoc-in [:diagnostics :last-error] :peer-rpc-replay-detected))
           [{:effect :diagnose :type :diagnose :reason :peer-rpc-replay-detected :sender sender :req-id req-id}
            {:effect :audit
             :record (make-audit-record {:sender sender
                                         :op (:op auth-res)
                                         :tier (:sci-tier auth-res)
                                         :req-id req-id
                                         :ok? false
                                         :error :peer-rpc-replay-detected
                                         :expr (:expr event)
                                         :now-ms now-ms
                                         :app-origin (:app-origin event)
                                         :capability-scope (:capability-scope event)})}]]

          :else
          (let [buckets1 (prune-rate-map (:rate-buckets st) now-ms (:max-rate-peers st default-max-rate-peers))
                peer-ts (get buckets1 sender [])
                max-pm (get-in auth-res [:rate-limit :max-per-min] default-rate-limit-per-min)]
            (if (>= (count peer-ts) max-pm)
              [(-> st
                   (assoc :seen-req-ids seen1 :rate-buckets buckets1)
                   (update-in [:diagnostics :rate-limited] (fnil inc 0))
                   (assoc-in [:diagnostics :last-error] :peer-rpc-rate-limited))
               [{:effect :diagnose :type :diagnose :reason :peer-rpc-rate-limited :sender sender :req-id req-id}
                {:effect :audit
                 :record (make-audit-record {:sender sender
                                             :op (:op auth-res)
                                             :tier (:sci-tier auth-res)
                                             :req-id req-id
                                             :ok? false
                                             :error :peer-rpc-rate-limited
                                             :expr (:expr event)
                                             :now-ms now-ms
                                             :app-origin (:app-origin event)
                                             :capability-scope (:capability-scope event)})}]]
              (let [seen2 (assoc seen1 dedup-key now-ms)
                    buckets2 (assoc buckets1 sender (conj peer-ts now-ms))]
                [(-> st
                     (assoc :seen-req-ids seen2 :rate-buckets buckets2)
                     (update-in [:diagnostics :allowed] (fnil inc 0)))
                 [{:effect :execute-peer-rpc
                   :req-id req-id
                   :sender sender
                   :op (:op auth-res)
                   :sci-tier (:sci-tier auth-res)
                   :bounds (:bounds auth-res)
                   :grant-source (:grant-source auth-res)}]])))))

      [st [{:effect :diagnose :type :diagnose :reason :unknown-peer-rpc-event :event-type etype}]])))

;; =============================================================================
;; 7. Pure E2EE Session Wire Framing (`BPR1:`)
;; =============================================================================

(def ^:const ^{:doc "ASCII wire prefix distinguishing E2EE peer-RPC frames from chat text."}
  peer-rpc-wire-prefix "BPR1:")

(def ^:const ^{:doc "Maximum encoded wire frame length in characters (`64 KiB` + envelope overhead)."}
  max-peer-rpc-wire-chars 73728)

(defn encode-peer-rpc-frame
  "Encodes a `:peer-rpc-req` or `:peer-rpc-res` map into a `BPR1:` UTF-8 string
   for transmission inside an authenticated E2EE `:sealed-message`.
   Returns `nil` if `msg` is not a valid peer-RPC map or exceeds `max-peer-rpc-wire-chars`."
  [msg]
  (when (and (map? msg)
             (contains? #{:peer-rpc-req :peer-rpc-res} (:bitecho/type msg)))
    (let [s (str peer-rpc-wire-prefix (pr-str msg))]
      (when (<= (count s) max-peer-rpc-wire-chars)
        s))))

(defn decode-peer-rpc-frame
  "Decodes a `BPR1:` wire string from an unsealed E2EE session payload.
   Returns the parsed map iff it starts with `BPR1:` and parses safely via
   `clojure.edn/read-string` (`{:readers {}}`) to a map with `:bitecho/type` in
   `#{:peer-rpc-req :peer-rpc-res}`, else `nil` (so normal chat messages pass through)."
  [text]
  (when (and (string? text)
             (str/starts-with? text peer-rpc-wire-prefix)
             (<= (count text) max-peer-rpc-wire-chars))
    (try
      (let [parsed (edn/read-string {:readers {}} (subs text (count peer-rpc-wire-prefix)))]
        (when (and (map? parsed)
                   (contains? #{:peer-rpc-req :peer-rpc-res} (:bitecho/type parsed)))
          parsed))
      (catch #?(:clj Exception :cljs :default) _
        nil))))

;; =============================================================================
;; 8. Pure Structured `:devops-admin` Fixed-Binary Argv Builder (Zero `sh -c`)
;; =============================================================================

(defn build-devops-admin-argv
  "Purely maps a validated `:devops-admin` op-map into `{:ok? true :bin \"/abs/path\" :argv [...] :timeout-ms ... :max-bytes ...}`
   with ZERO shell invocation (`sh -c` is impossible) and strictly allowlisted service/atom arguments.
   Returns fail-closed `{:ok? false :error ...}` on any invalid or disallowed parameter."
  [op-map]
  (let [v (validate-devops-admin-op op-map)]
    (if-not (:ok? v)
      v
      (case (:verb v)
        :service-restart
        {:ok? true
         :verb :service-restart
         :idempotency-key (:idempotency-key v)
         :bin "/sbin/rc-service"
         :argv [(:service v) "restart"]
         :timeout-ms 10000
         :max-bytes 65536}

        :gentoo-emerge-check
        {:ok? true
         :verb :gentoo-emerge-check
         :idempotency-key (:idempotency-key v)
         :bin "/usr/bin/emerge"
         :argv ["--pretend" "--update" "--deep" "--newuse" "@world"]
         :timeout-ms 15000
         :max-bytes 65536}

        :gentoo-emerge-sync
        {:ok? true
         :verb :gentoo-emerge-sync
         :idempotency-key (:idempotency-key v)
         :bin "/usr/bin/emaint"
         :argv ["sync" "--auto"]
         :timeout-ms 30000
         :max-bytes 65536}

        :gentoo-emerge-update
        {:ok? true
         :verb :gentoo-emerge-update
         :idempotency-key (:idempotency-key v)
         :bin "/usr/bin/emerge"
         :argv (into ["--update" "--deep" "--newuse"] (:atoms v))
         :timeout-ms 30000
         :max-bytes 65536}

        :blob-gc
        {:ok? true
         :verb :blob-gc
         :idempotency-key (:idempotency-key v)
         :bin :in-process-blob-gc
         :argv []
         :timeout-ms 10000
         :max-bytes 65536}

        {:ok? false :error :devops-admin-verb-not-allowed}))))
