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
            [bitecho.rpc.registry :as rpc-reg]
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
   informational `:app-id`, `:app-origin`, and `:capability-scope` metadata for Step 4).
   BIP-059 S0: populates both `:bitecho/type` (canonical wire key) and `:type` (legacy alias)
   so frames encode/decode cleanly across N/N-1 peers."
  ([req-id op payload]
   (make-peer-rpc-req req-id op payload nil))
  ([req-id op payload {:keys [req-ts-ms app-id app-origin capability-scope]}]
   (cond-> {:bitecho/type :peer-rpc-req
            :type :peer-rpc-req
            :req-id (str req-id)
            :op (normalize-op op)
            :payload (if (map? payload) payload {})}
     (integer? req-ts-ms) (assoc :req-ts-ms (long req-ts-ms))
     (and (string? app-id) (not (str/blank? app-id))) (assoc :app-id (str/trim app-id))
     (and (string? app-origin) (not (str/blank? app-origin))) (assoc :app-origin (str/trim app-origin))
     (some? capability-scope) (assoc :capability-scope capability-scope))))

(defn make-peer-rpc-res
  "Constructs a canonical E2EE `:peer-rpc-res` frame (populating both `:bitecho/type` and `:type`)."
  ([req-id ok? data]
   (make-peer-rpc-res req-id ok? data nil))
  ([req-id ok? data error]
   {:bitecho/type :peer-rpc-res
    :type :peer-rpc-res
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
        ftype (when (map? req) (or (:bitecho/type req) (:type req)))
        norm-op (when (map? req) (normalize-op (:op req)))]
    (cond
      (not (map? req))
      (fail :invalid-peer-rpc-frame {:detail "not-a-map"})

      (not= :peer-rpc-req ftype)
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
  "Closed allowlist of OpenRC services manageable via `:devops-admin` / `:devops/*` (zero raw shell)."
  #{"bitecho-infra" "bitecho-validator" "bitecho-faucet" "bitecho-indexer"})

(def allowed-structured-devops-ops
  "Closed allowlist of structured BIP-053 M1 `:devops/*` host ops (zero raw shell)."
  #{:devops/service-status
    :devops/service-restart
    :devops/portage-dry-run
    :devops/disk-free
    :devops/mem-info})

(def mutating-devops-ops
  "Subset of structured `:devops/*` ops that mutate host state and strictly require an idempotency key."
  #{:devops/service-restart})

(defn devops-op?
  "Returns true iff `op` normalizes to a `:devops/*` namespaced keyword."
  [op]
  (let [n (normalize-op op)]
    (and (keyword? n) (= "devops" (namespace n)))))

(defn plugin-op?
  "Returns true iff `op` normalizes to `:plugin/describe` or a `:plugin.<service-id>/<op>` keyword."
  [op]
  (let [n (normalize-op op)
        ns-p (when (keyword? n) (namespace n))]
    (boolean (or (= n :plugin/describe)
                 (and ns-p (str/starts-with? ns-p "plugin."))))))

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

(defn- valid-idempotency-key?
  [k]
  (and (string? k)
       (not (str/blank? k))
       (<= (count (str/trim k)) 128)
       (nil? (re-find #"[\x00-\x1f\x7f]" k))))

(defn redact-devops-response
  "Recursively sanitizes sensitive map keys and scrubs secret literals from all strings
   in a devops host-op response before caching or replying."
  [x]
  (letfn [(scrub [v depth]
            (cond
              (> depth 12) "[TRUNCATED-DEPTH]"
              (map? v)
              (reduce-kv
               (fn [acc k val]
                 (if (sensitive-key? k)
                   acc
                   (assoc acc k (scrub val (inc depth)))))
               {}
               v)
              (vector? v) (mapv #(scrub % (inc depth)) (take 256 v))
              (set? v) (into #{} (map #(scrub % (inc depth))) (take 256 v))
              (seq? v) (mapv #(scrub % (inc depth)) (take 256 v))
              (string? v) (let [red (redact-string-secrets v)]
                            (if (> (count red) 4096)
                              (str (subs red 0 4096) "...[TRUNCATED]")
                              red))
              (or (number? v) (boolean? v) (keyword? v) (nil? v) (symbol? v)) v
              :else (str "<" (type v) ">")))]
    (scrub x 0)))

(def ^:private service-devops-payload-keys
  #{:service "service"
    :idempotency-key "idempotency-key" "idempotency_key"
    :req-id "req-id" "req_id"})

(def ^:private no-arg-devops-payload-keys
  #{:idempotency-key "idempotency-key" "idempotency_key"
    :req-id "req-id" "req_id"})

(defn- extract-payload-idem-key
  [payload opts]
  (let [raw (or (when (map? payload)
                  (or (:idempotency-key payload)
                      (get payload "idempotency_key")
                      (get payload "idempotency-key")
                      (:req-id payload)
                      (get payload "req_id")
                      (get payload "req-id")))
                (:idempotency-key opts)
                (:req-id opts))]
    (when (valid-idempotency-key? raw)
      (str/trim raw))))

(defn validate-devops-op
  "Pure validator for BIP-053 M1 structured `:devops/*` host ops.
   Fails closed with `:devops-admin-disabled`, `:devops-op-not-allowed`,
   `:devops-arg-invalid`, or `:devops-idempotency-key-required`."
  ([op payload]
   (validate-devops-op op payload nil))
  ([op payload opts]
   (let [norm-op (normalize-op op)
         fail (fn [err extra]
                (merge {:ok? false
                        :error err
                        :op norm-op
                        :diagnose (merge {:effect :diagnose :type :diagnose :reason err :op norm-op} extra)}
                       extra))]
     (cond
       (and (map? opts) (contains? opts :enable-peer-devops-admin?) (not (true? (:enable-peer-devops-admin? opts))))
       (fail :devops-admin-disabled {})

       (not (contains? allowed-structured-devops-ops norm-op))
       (fail :devops-op-not-allowed {:raw-op op})

       (and (some? payload) (not (map? payload)))
       (fail :devops-arg-invalid {:detail "payload-must-be-map"})

       :else
       (let [p (or payload {})
             service-op? (contains? #{:devops/service-status :devops/service-restart} norm-op)
             allowed-keys (if service-op? service-devops-payload-keys no-arg-devops-payload-keys)
             bad-keys (remove #(contains? allowed-keys %) (keys p))
             mutating? (contains? mutating-devops-ops norm-op)
             idem-key (extract-payload-idem-key p opts)]
         (cond
           (seq bad-keys)
           (fail :devops-arg-invalid {:unexpected-keys (mapv str bad-keys)})

           service-op?
           (let [svc (or (:service p) (get p "service"))]
             (cond
               (not (and (string? svc) (contains? allowed-devops-services svc)))
               (fail :devops-arg-invalid {:service svc})

               (and mutating? (nil? idem-key))
               (fail :devops-idempotency-key-required {:service svc})

               :else
               {:ok? true
                :op norm-op
                :mutating? mutating?
                :service svc
                :idempotency-key idem-key}))

           (and mutating? (nil? idem-key))
           (fail :devops-idempotency-key-required {})

           :else
           {:ok? true
            :op norm-op
            :mutating? mutating?
            :idempotency-key idem-key}))))))

(defn build-structured-devops-plan
  "Pure structured host-ops plan & fixed-binary argv builder (BIP-053 M1).
   Strictly gated behind `:enable-peer-devops-admin? true` (default `false`, fail-closed
   `:devops-admin-disabled`). NEVER produces shell strings (`:shell false` always)."
  ([op payload]
   (build-structured-devops-plan op payload nil))
  ([op payload opts]
   (let [norm-op (normalize-op op)]
     (if-not (true? (:enable-peer-devops-admin? opts))
       {:ok? false
        :error :devops-admin-disabled
        :op norm-op
        :diagnose {:effect :diagnose :type :diagnose :reason :devops-admin-disabled :op norm-op}}
       (let [v (validate-devops-op norm-op payload opts)]
         (if-not (:ok? v)
           v
           (case (:op v)
             :devops/service-status
             {:ok? true
              :op :devops/service-status
              :mutating? false
              :service (:service v)
              :idempotency-key (:idempotency-key v)
              :bin "/sbin/rc-service"
              :argv [(:service v) "status"]
              :cmd-argv ["rc-service" (:service v) "status"]
              :timeout-ms 10000
              :max-bytes 65536
              :shell false}

             :devops/service-restart
             {:ok? true
              :op :devops/service-restart
              :mutating? true
              :service (:service v)
              :idempotency-key (:idempotency-key v)
              :bin "/sbin/rc-service"
              :argv [(:service v) "restart"]
              :cmd-argv ["rc-service" (:service v) "restart"]
              :timeout-ms 10000
              :max-bytes 65536
              :shell false}

             :devops/portage-dry-run
             {:ok? true
              :op :devops/portage-dry-run
              :mutating? false
              :idempotency-key (:idempotency-key v)
              :bin "/usr/bin/emerge"
              :argv ["-upDN" "--getbinpkgonly" "@world"]
              :cmd-argv ["emerge" "-upDN" "--getbinpkgonly" "@world"]
              :timeout-ms 15000
              :max-bytes 65536
              :shell false}

             :devops/disk-free
             {:ok? true
              :op :devops/disk-free
              :mutating? false
              :idempotency-key (:idempotency-key v)
              :bin "/bin/df"
              :argv ["-h"]
              :cmd-argv ["df" "-h"]
              :timeout-ms 5000
              :max-bytes 65536
              :shell false}

             :devops/mem-info
             {:ok? true
              :op :devops/mem-info
              :mutating? false
              :idempotency-key (:idempotency-key v)
              :bin "/usr/bin/free"
              :argv ["-m"]
              :cmd-argv ["free" "-m"]
              :timeout-ms 5000
              :max-bytes 65536
              :shell false}

             {:ok? false
              :error :devops-op-not-allowed
              :op norm-op
              :diagnose {:effect :diagnose :type :diagnose :reason :devops-op-not-allowed :op norm-op}})))))))

;; =============================================================================
;; 4. Pure Zero-Trust Default-Deny Allowlist Evaluation
;; =============================================================================

(defn init-peer-rpc-policy
  "Returns a canonical fail-closed (default-deny) peer-RPC policy map."
  ([] (init-peer-rpc-policy nil))
  ([opts]
   (let [enable-admin? (boolean (or (:enable-peer-devops-admin? opts)
                                    (:enable-devops-admin? opts)))]
     {:default-allow #{}
      :enable-devops-admin? enable-admin?
      :enable-peer-devops-admin? enable-admin?
      :enable-plugin-rpc? (boolean (:enable-plugin-rpc? opts))
      :peers (into {}
                   (keep (fn [[k v]]
                           (when-let [nk (normalize-pubkey k)]
                             [nk v])))
                   (or (:peers opts) {}))
      :subnets (or (:subnets opts) {})})))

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

      (and (devops-op? norm-op)
           (not (true? (or (:enable-peer-devops-admin? pol)
                           (:enable-devops-admin? pol)))))
      (fail :devops-admin-disabled {})

      (and (plugin-op? norm-op)
           (not (true? (:enable-plugin-rpc? pol))))
      (fail :plugin-rpc-disabled {})

      (and (plugin-op? norm-op)
           (true? (:enable-plugin-rpc? pol)))
      {:ok? true
       :grant-source :plugin-rpc
       :sender auth-pk
       :op norm-op
       :sci-tier nil
       :bounds (clamp-eval-bounds nil)
       :rate-limit {:max-per-min default-rate-limit-per-min}}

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

              (and (= tier :devops-admin)
                   (not (true? (or (:enable-peer-devops-admin? pol)
                                   (:enable-devops-admin? pol)))))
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
              ;; Hard invariant: subnet grant can NEVER escalate to :devops-admin or :devops/*
              (or (= tier :devops-admin) (devops-op? norm-op))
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
   bounded per-peer rate-limit buckets, bounded devops idempotency ring buffer, generation
   counter, and diagnostics)."
  ([] (init-peer-rpc-server-state nil))
  ([opts]
   {:generation 1
    :policy (init-peer-rpc-policy (:policy opts))
    :seen-req-ids {}
    :rate-buckets {}
    :devops-admin-idempotency {}
    :devops-admin-idempotency-order []
    :devops-inflight {}
    :replay-window-ms (clamp-long (:replay-window-ms opts) 1000 3600000 default-replay-window-ms)
    :max-seen-req-ids (clamp-long (:max-seen-req-ids opts) 64 16384 default-max-seen-req-ids)
    :max-rate-peers (clamp-long (:max-rate-peers opts) 16 4096 default-max-rate-peers)
    :max-devops-idempotency (clamp-long (:max-devops-idempotency opts) 1 8192 4096)
    :diagnostics {:allowed 0
                  :denied 0
                  :replayed 0
                  :rate-limited 0
                  :expired 0
                  :devops-admin-disabled 0
                  :devops-invalid 0
                  :devops-idempotency-key-required 0
                  :devops-idempotency-replayed 0
                  :last-error nil}}))

(defn devops-service-descriptor
  "BIP-059 S4a-2 (`Axiom 2854 L1`): Canonical immutable descriptor for structured `:devops/*`
   host ops enforcing `:retention :durable-ring` and `:require-grant? true`."
  []
  {:service-id "devops"
   :ops allowed-structured-devops-ops
   :pricing-model :free
   :settlement-mode :free
   :price-ech 0
   :retention :durable-ring
   :require-grant? true
   :executor-id :exec/devops-argv
   :allowed-roles #{:relay :node :light-node}})

(defn- bump-peer-diag
  [st k]
  (update-in st [:diagnostics k] (fnil inc 0)))

(defn devops-idempotency-cache-key
  "Returns canonical scoped cache key `[peer-or-global norm-op trimmed-key]`."
  [peer op idempotency-key]
  [(or (normalize-pubkey peer) :global)
   (normalize-op op)
   (str/trim (str idempotency-key))])

(defn- evict-devops-idempotency-ring
  [idem order max-cap]
  (let [cap (max 1 (long (or max-cap 4096)))]
    (if (<= (count order) cap)
      [idem order]
      (let [drop-n (- (count order) cap)
            evict-keys (subvec order 0 drop-n)
            keep-order (subvec order drop-n)
            idem' (apply dissoc idem evict-keys)]
        [idem' keep-order]))))

(defn check-and-record-devops-idempotency
  "Pure durable `:devops-admin` / `:devops/*` bounded ring-buffer idempotency check (`Axiom L1` / BIP-053 M1 / BIP-059 S4a-2).
   Survives `seen-req-ids` eviction so admin mutations cannot be replayed.
   - Missing/invalid key -> `[st' {:ok? false :duplicate? false :error :devops-idempotency-key-required :state st'}]`
   - Payload mismatch -> `[st' {:ok? false :duplicate? false :error :rpc-idempotency-payload-mismatch :state st'}]`
   - Replay -> `[st' {:ok? false :duplicate? true :error :devops-admin-idempotency-replay :idempotency-key k :cache-key ck :cached-response ... :state st'}]`
   - Saturated ring -> `[st' {:ok? false :duplicate? false :error :devops-idempotency-ring-full :state st'}]`
   - Fresh -> `[st' {:ok? true :duplicate? false :idempotency-key k :cache-key ck :state st'}]`."
  ([state idempotency-key op now-ms]
   (check-and-record-devops-idempotency state idempotency-key op now-ms nil))
  ([state idempotency-key op now-ms opts]
   (let [st (or state (init-peer-rpc-server-state))
         k (when (valid-idempotency-key? idempotency-key)
             (str/trim idempotency-key))]
     (if (nil? k)
       (let [st' (-> st
                     (bump-peer-diag :devops-idempotency-key-required)
                     (assoc-in [:diagnostics :last-error] :devops-idempotency-key-required))]
         [st' {:ok? false
               :duplicate? false
               :error :devops-idempotency-key-required
               :state st'}])
       (let [norm-op (normalize-op op)
             peer (normalize-pubkey (:peer opts))
             cache-key (devops-idempotency-cache-key peer norm-op k)
             idem (or (:devops-admin-idempotency st) {})
             win-ms (long (or (:replay-window-ms st) default-replay-window-ms))
             inflight-cutoff (- (long (or now-ms 0)) win-ms)
             inflight (into {}
                            (filter (fn [[_ v]] (>= (long (or (:ts-ms v) 0)) inflight-cutoff)))
                            (or (:devops-inflight st) {}))
             order (vec (or (:devops-admin-idempotency-order st) (keys idem)))
             max-cap (long (or (:max-devops-idempotency st) 4096))
             incoming-sha (:payload-sha256 opts)]
         (cond
           (contains? idem cache-key)
           (let [entry (get idem cache-key)
                 stored-sha (:payload-sha256 entry)]
             (if (and stored-sha incoming-sha (not= stored-sha incoming-sha))
               (let [st' (-> st
                             (bump-peer-diag :rpc-idempotency-payload-mismatch)
                             (assoc-in [:diagnostics :last-error] :rpc-idempotency-payload-mismatch))]
                 [st' {:ok? false
                       :duplicate? false
                       :error :rpc-idempotency-payload-mismatch
                       :idempotency-key k
                       :cache-key cache-key
                       :state st'}])
               (let [st' (-> st
                             (bump-peer-diag :devops-idempotency-replayed)
                             (assoc-in [:diagnostics :last-error] :devops-admin-idempotency-replay))]
                 [st' {:ok? false
                       :duplicate? true
                       :error :devops-admin-idempotency-replay
                       :idempotency-key k
                       :cache-key cache-key
                       :cached-response (:response entry)
                       :state st'}])))

           (>= (+ (count idem) (count inflight)) max-cap)
           (let [st' (-> st
                         (bump-peer-diag :devops-idempotency-ring-full)
                         (assoc-in [:diagnostics :last-error] :devops-idempotency-ring-full))]
             [st' {:ok? false
                   :duplicate? false
                   :error :devops-idempotency-ring-full
                   :idempotency-key k
                   :cache-key cache-key
                   :state st'}])

           :else
           (let [entry (cond-> {:ts-ms (long (or now-ms 0))
                                :op norm-op
                                :peer peer
                                :idempotency-key k}
                         incoming-sha (assoc :payload-sha256 incoming-sha)
                         (contains? opts :cached-response)
                         (assoc :response (redact-devops-response (:cached-response opts))))
                 [idem' order'] (evict-devops-idempotency-ring
                                 (assoc idem cache-key entry)
                                 (conj order cache-key)
                                 max-cap)
                 st' (assoc st
                            :devops-admin-idempotency idem'
                            :devops-admin-idempotency-order order')]
             [st' {:ok? true
                   :duplicate? false
                   :idempotency-key k
                   :cache-key cache-key
                   :state st'}])))))))

(defn record-devops-idempotency-response
  "Atomically records a secret-redacted devops host-op response into the bounded
   idempotency ring buffer (moving from `:devops-inflight` and preserving `:payload-sha256`)
   so subsequent replays return the cached response without re-executing the host operation."
  ([state idempotency-key op response now-ms]
   (record-devops-idempotency-response state idempotency-key op response now-ms nil))
  ([state idempotency-key op response now-ms opts]
   (let [st (or state (init-peer-rpc-server-state))
         k (when (valid-idempotency-key? idempotency-key)
             (str/trim idempotency-key))]
     (if (nil? k)
       [st {:ok? false :error :devops-idempotency-key-required}]
       (let [norm-op (normalize-op op)
             peer (normalize-pubkey (:peer opts))
             cache-key (devops-idempotency-cache-key peer norm-op k)
             idem (or (:devops-admin-idempotency st) {})
             inflight (or (:devops-inflight st) {})
             inf-entry (get inflight cache-key)
             order (vec (or (:devops-admin-idempotency-order st) (keys idem)))
             max-cap (long (or (:max-devops-idempotency st) 4096))
             redacted (redact-devops-response response)
             existing (get idem cache-key)
             psha (or (:payload-sha256 opts) (:payload-sha256 inf-entry) (:payload-sha256 existing))
             entry (cond-> (assoc (or existing inf-entry {:ts-ms (long (or now-ms 0))
                                                          :op norm-op
                                                          :peer peer
                                                          :idempotency-key k})
                                  :response redacted
                                  :completed-at-ms (long (or now-ms 0)))
                     psha (assoc :payload-sha256 psha))
             order1 (if (contains? idem cache-key) order (conj order cache-key))]
         (if (and (not (contains? idem cache-key)) (>= (count idem) max-cap))
           [(-> (assoc st :devops-inflight (dissoc inflight cache-key))
                (bump-peer-diag :devops-idempotency-ring-full)
                (assoc-in [:diagnostics :last-error] :devops-idempotency-ring-full))
            {:ok? false :error :devops-idempotency-ring-full :idempotency-key k :cache-key cache-key}]
           (let [[idem' order'] (evict-devops-idempotency-ring
                                 (assoc idem cache-key entry)
                                 order1
                                 max-cap)
                 st' (assoc st
                            :devops-admin-idempotency idem'
                            :devops-admin-idempotency-order order'
                            :devops-inflight (dissoc inflight cache-key))]
             [st' {:ok? true
                   :idempotency-key k
                   :cache-key cache-key
                   :cached-response redacted}])))))))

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
        cur-gen (long (or (:generation st) 1))
        ev-gen (:generation event)
        etype (:type event)]
    (if (and (integer? ev-gen) (< (long ev-gen) cur-gen))
      [(update-in st [:diagnostics :ignored-stale] (fnil inc 0))
       [{:effect :diagnose
         :type :diagnose
         :reason :stale-peer-rpc-generation
         :event-type etype
         :event-generation (long ev-gen)
         :current-generation cur-gen}]]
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

        :record-devops-response
        (let [now-ms (long (or (:now-ms event) 0))
              sender (normalize-pubkey (or (:sender event) (:authenticated-sender event)))
              norm-op (normalize-op (:op event))
              idem-key (or (:idempotency-key event) (:req-id event))
              [st' res] (record-devops-idempotency-response
                         st idem-key norm-op (:response event) now-ms {:peer sender})]
          (if (:ok? res)
            [st' []]
            [st' [{:effect :diagnose
                   :type :diagnose
                   :reason (:error res)
                   :sender sender
                   :op norm-op}]]))

        :admit-req
        (let [now-ms (long (or (:now-ms event) 0))
              req-id (when (and (string? (:req-id event)) (not (str/blank? (:req-id event))))
                       (str/trim (:req-id event)))
              sender (normalize-pubkey (:authenticated-sender event))
              norm-op (normalize-op (:op event))
              is-devops? (devops-op? norm-op)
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
                   (cond-> (= err :devops-admin-disabled)
                     (update-in [:diagnostics :devops-admin-disabled] (fnil inc 0)))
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

            is-devops?
            (let [plan (build-structured-devops-plan
                        norm-op
                        (:payload event)
                        {:enable-peer-devops-admin? (true? (or (get-in st [:policy :enable-peer-devops-admin?])
                                                               (get-in st [:policy :enable-devops-admin?])))
                         :req-id req-id
                         :idempotency-key (:idempotency-key event)})]
              (if-not (:ok? plan)
                (let [err (:error plan)]
                  [(-> st
                       (assoc :seen-req-ids seen1)
                       (update-in [:diagnostics :denied] (fnil inc 0))
                       (update-in [:diagnostics :devops-invalid] (fnil inc 0))
                       (cond-> (= err :devops-admin-disabled)
                         (update-in [:diagnostics :devops-admin-disabled] (fnil inc 0)))
                       (cond-> (= err :devops-idempotency-key-required)
                         (update-in [:diagnostics :devops-idempotency-key-required] (fnil inc 0)))
                       (assoc-in [:diagnostics :last-error] err))
                   [(assoc (:diagnose plan) :sender sender :req-id req-id)
                    {:effect :audit
                     :record (make-audit-record {:sender sender
                                                 :op norm-op
                                                 :tier (:sci-tier auth-res)
                                                 :req-id req-id
                                                 :ok? false
                                                 :error err
                                                 :now-ms now-ms
                                                 :app-origin (:app-origin event)
                                                 :capability-scope (:capability-scope event)})}]])
                (let [idem-key (or (:idempotency-key plan) req-id)
                      cache-key (devops-idempotency-cache-key sender norm-op idem-key)
                      payload-sha (rpc-reg/canonical-payload-sha256 (or (:payload event) {}))
                      idem (or (:devops-admin-idempotency st) {})
                      inflight-cutoff (- now-ms (long win-ms))
                      inflight (into {}
                                     (filter (fn [[_ v]] (>= (long (or (:ts-ms v) 0)) inflight-cutoff)))
                                     (or (:devops-inflight st) {}))
                      max-cap (long (or (:max-devops-idempotency st) 4096))
                      committed-entry (get idem cache-key)
                      inflight-entry (get inflight cache-key)]
                  (cond
                    ;; 1. Already committed in durable DevOps ring -> verify payload-sha256 before replay!
                    (some? committed-entry)
                    (let [[st-dup dup-res] (check-and-record-devops-idempotency
                                            (assoc st :seen-req-ids seen1)
                                            idem-key norm-op now-ms {:peer sender :payload-sha256 payload-sha})]
                      (if (= :rpc-idempotency-payload-mismatch (:error dup-res))
                        [(bump-peer-diag st-dup :denied)
                         [{:effect :diagnose
                           :type :diagnose
                           :reason :rpc-idempotency-payload-mismatch
                           :sender sender
                           :op norm-op
                           :req-id req-id
                           :idempotency-key idem-key}
                          {:effect :audit
                           :record (make-audit-record {:sender sender
                                                       :op norm-op
                                                       :tier (:sci-tier auth-res)
                                                       :req-id req-id
                                                       :ok? false
                                                       :error :rpc-idempotency-payload-mismatch
                                                       :now-ms now-ms
                                                       :app-origin (:app-origin event)
                                                       :capability-scope (:capability-scope event)})}]]
                        [(bump-peer-diag st-dup :replayed)
                         [{:effect :diagnose
                           :type :diagnose
                           :reason :devops-admin-idempotency-replay
                           :sender sender
                           :op norm-op
                           :req-id req-id
                           :idempotency-key idem-key
                           :duplicate? true}
                          {:effect :return-cached-devops-response
                           :req-id req-id
                           :sender sender
                           :op norm-op
                           :idempotency-key idem-key
                           :cache-key cache-key
                           :duplicate? true
                           :cached-response (:cached-response dup-res)}
                          {:effect :audit
                           :record (make-audit-record {:sender sender
                                                       :op norm-op
                                                       :tier (:sci-tier auth-res)
                                                       :req-id req-id
                                                       :ok? true
                                                       :error :devops-admin-idempotency-replay
                                                       :now-ms now-ms
                                                       :app-origin (:app-origin event)
                                                       :capability-scope (:capability-scope event)})}]]))

                    ;; 2. Concurrent retry while DevOps op is STILL in-flight -> fail closed :rpc-request-in-flight!
                    (some? inflight-entry)
                    (let [mismatch? (and (:payload-sha256 inflight-entry)
                                         (not= (:payload-sha256 inflight-entry) payload-sha))
                          err (if mismatch? :rpc-idempotency-payload-mismatch :rpc-request-in-flight)]
                      [(-> (assoc st :seen-req-ids seen1)
                           (bump-peer-diag err)
                           (assoc-in [:diagnostics :last-error] err))
                       [{:effect :diagnose
                         :type :diagnose
                         :reason err
                         :sender sender
                         :op norm-op
                         :req-id req-id
                         :idempotency-key idem-key}
                        {:effect :audit
                         :record (make-audit-record {:sender sender
                                                     :op norm-op
                                                     :tier (:sci-tier auth-res)
                                                     :req-id req-id
                                                     :ok? false
                                                     :error err
                                                     :now-ms now-ms
                                                     :app-origin (:app-origin event)
                                                     :capability-scope (:capability-scope event)})}]])

                    ;; 3. Saturated bounded durable DevOps ring (committed + in-flight) -> fail closed!
                    (>= (+ (count idem) (count inflight)) max-cap)
                    [(-> (assoc st :seen-req-ids seen1)
                         (bump-peer-diag :devops-idempotency-ring-full)
                         (assoc-in [:diagnostics :last-error] :devops-idempotency-ring-full))
                     [{:effect :diagnose
                       :type :diagnose
                       :reason :devops-idempotency-ring-full
                       :sender sender
                       :op norm-op
                       :req-id req-id
                       :idempotency-key idem-key
                       :cap max-cap}
                      {:effect :audit
                       :record (make-audit-record {:sender sender
                                                   :op norm-op
                                                   :tier (:sci-tier auth-res)
                                                   :req-id req-id
                                                   :ok? false
                                                   :error :devops-idempotency-ring-full
                                                   :now-ms now-ms
                                                   :app-origin (:app-origin event)
                                                   :capability-scope (:capability-scope event)})}]]

                    ;; 4. Fresh DevOps execution: enforce rate limit, then track in :devops-inflight
                    :else
                    (let [buckets1 (prune-rate-map (:rate-buckets st) now-ms (:max-rate-peers st default-max-rate-peers))
                          peer-ts (get buckets1 sender [])
                          max-pm (get-in auth-res [:rate-limit :max-per-min] default-rate-limit-per-min)]
                      (if (>= (count peer-ts) max-pm)
                        [(-> st
                             (assoc :seen-req-ids seen1 :rate-buckets buckets1)
                             (bump-peer-diag :rate-limited)
                             (assoc-in [:diagnostics :last-error] :peer-rpc-rate-limited))
                         [{:effect :diagnose :type :diagnose :reason :peer-rpc-rate-limited :sender sender :req-id req-id}
                          {:effect :audit
                           :record (make-audit-record {:sender sender
                                                       :op norm-op
                                                       :tier (:sci-tier auth-res)
                                                       :req-id req-id
                                                       :ok? false
                                                       :error :peer-rpc-rate-limited
                                                       :now-ms now-ms
                                                       :app-origin (:app-origin event)
                                                       :capability-scope (:capability-scope event)})}]]
                        (let [seen2 (assoc seen1 dedup-key now-ms)
                              buckets2 (assoc buckets1 sender (conj peer-ts now-ms))
                              inf-rec {:ts-ms now-ms
                                       :op norm-op
                                       :peer sender
                                       :req-id req-id
                                       :idempotency-key idem-key
                                       :payload-sha256 payload-sha}
                              st-inf (-> st
                                         (assoc :seen-req-ids seen2
                                                :rate-buckets buckets2
                                                :devops-inflight (assoc inflight cache-key inf-rec))
                                         (bump-peer-diag :allowed))]
                          [st-inf
                           [{:effect :execute-peer-rpc
                             :req-id req-id
                             :sender sender
                             :op norm-op
                             :sci-tier (:sci-tier auth-res)
                             :bounds (:bounds auth-res)
                             :grant-source (:grant-source auth-res)
                             :devops-plan plan
                             :idempotency-key idem-key
                             :payload-sha256 payload-sha
                             :cache-key cache-key}]])))))))

            (and replayed? (not (plugin-op? norm-op)))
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
                (let [seen2 (if (plugin-op? norm-op) seen1 (assoc seen1 dedup-key now-ms))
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

        [st [{:effect :diagnose :type :diagnose :reason :unknown-peer-rpc-event :event-type etype}]]))))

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
   BIP-059 S0: accepts either `:bitecho/type` or `:type` and guarantees `:bitecho/type`
   is stamped on the wire for deployed-decoder N/N-1 compatibility.
   Returns `nil` if `msg` is not a valid peer-RPC map or exceeds `max-peer-rpc-wire-chars`."
  [msg]
  (when (map? msg)
    (let [ftype (or (:bitecho/type msg) (:type msg))]
      (when (contains? #{:peer-rpc-req :peer-rpc-res} ftype)
        (let [norm-msg (assoc msg :bitecho/type ftype)
              s (str peer-rpc-wire-prefix (pr-str norm-msg))]
          (when (<= (count s) max-peer-rpc-wire-chars)
            s))))))

(defn decode-peer-rpc-frame
  "Decodes a `BPR1:` wire string from an unsealed E2EE session payload.
   Returns the parsed map iff it starts with `BPR1:` and parses safely via
   `clojure.edn/read-string` (`{:readers {}}`) to a map with `:bitecho/type` (or legacy
   `:type`) in `#{:peer-rpc-req :peer-rpc-res}`, normalizing both keys, else `nil`."
  [text]
  (when (and (string? text)
             (str/starts-with? text peer-rpc-wire-prefix)
             (<= (count text) max-peer-rpc-wire-chars))
    (try
      (let [parsed (edn/read-string {:readers {}} (subs text (count peer-rpc-wire-prefix)))
            ftype (when (map? parsed) (or (:bitecho/type parsed) (:type parsed)))]
        (when (contains? #{:peer-rpc-req :peer-rpc-res} ftype)
          (if (:bitecho/type parsed)
            parsed
            (assoc parsed :bitecho/type ftype))))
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
