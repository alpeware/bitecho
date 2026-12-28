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
  (:require [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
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
(def ^:const ^{:doc "Default server-side anti-replay dedup window in ms (legacy wall-clock fallback)."} default-replay-window-ms 300000)
(def ^:const ^{:doc "Default max consensus-epoch skew for epoch-anchored peer-RPC freshness (~30 epochs)."} default-max-epoch-skew 30)
(def ^:const ^{:doc "Max tracked seen-req-ids entries."} default-max-seen-req-ids 2048)
(def ^:const ^{:doc "Max tracked per-peer rate-limit buckets."} default-max-rate-peers 1024)
(def ^:const ^{:doc "Default max peer-RPC requests per minute per peer."} default-rate-limit-per-min 30)
(def ^:const ^{:doc "Default browser-diag ephemeral grant TTL in ms (30 min)."} default-browser-diag-ttl-ms 1800000)
(def ^:const ^{:doc "Max browser-diag ephemeral grant TTL in ms (2 hours)."} max-browser-diag-ttl-ms 7200000)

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
  ([req-id op payload {:keys [req-ts-ms epoch app-id app-origin capability-scope grant grant-v1]}]
   (cond-> {:bitecho/type :peer-rpc-req
            :type :peer-rpc-req
            :req-id (str req-id)
            :op (normalize-op op)
            :payload (if (map? payload) payload {})}
     (integer? req-ts-ms) (assoc :req-ts-ms (long req-ts-ms))
     (and (integer? epoch) (pos? (long epoch))) (assoc :epoch (long epoch))
     (and (string? app-id) (not (str/blank? app-id))) (assoc :app-id (str/trim app-id))
     (and (string? app-origin) (not (str/blank? app-origin))) (assoc :app-origin (str/trim app-origin))
     (some? capability-scope) (assoc :capability-scope capability-scope)
     (map? (or grant grant-v1)) (assoc :grant (or grant grant-v1)))))

(defn make-peer-rpc-res
  "Constructs a canonical E2EE `:peer-rpc-res` frame (populating both `:bitecho/type` and `:type`)."
  ([req-id ok? data]
   (make-peer-rpc-res req-id ok? data nil nil))
  ([req-id ok? data error]
   (make-peer-rpc-res req-id ok? data error nil))
  ([req-id ok? data error {:keys [epoch]}]
   (cond-> {:bitecho/type :peer-rpc-res
            :type :peer-rpc-res
            :req-id (str req-id)
            :ok? (boolean ok?)
            :data (if (map? data) data {})
            :error error}
     (and (integer? epoch) (pos? (long epoch))) (assoc :epoch (long epoch)))))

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

(defn- walk-sanitize
  [x depth redact-str?]
  (cond
    (> depth 12) "[TRUNCATED-DEPTH]"
    (map? x)
    (reduce-kv (fn [acc k v] (if (sensitive-key? k) acc (assoc acc k (walk-sanitize v (inc depth) redact-str?)))) {} x)
    (vector? x) (mapv #(walk-sanitize % (inc depth) redact-str?) (take 256 x))
    (set? x) (into #{} (map #(walk-sanitize % (inc depth) redact-str?)) (take 256 x))
    (seq? x) (mapv #(walk-sanitize % (inc depth) redact-str?) (take 256 x))
    (string? x) (let [s (if redact-str? (redact-string-secrets x) x)]
                  (if (> (count s) 4096) (str (subs s 0 4096) "...[TRUNCATED]") s))
    (or (number? x) (boolean? x) (keyword? x) (nil? x) (symbol? x)) x
    :else (str "<" (type x) ">")))

(defn sanitize-repl-snapshot
  "Recursively strips all sensitive keys and non-printable/opaque binary secrets from a
   node state snapshot before binding it read-only into SCI (`Lumen M2`).
   Safe for CLJS string-keyed `sorted-map`s (uses `reduce-kv`, never probes mixed keys)."
  ([x] (walk-sanitize x 0 false))
  ([x depth] (walk-sanitize x depth false)))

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
  (walk-sanitize x 0 true))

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
           (let [mk (fn [op-k mut? bin argv cmd-argv timeout-ms extra]
                      (merge {:ok? true :op op-k :mutating? mut? :idempotency-key (:idempotency-key v)
                              :bin bin :argv argv :cmd-argv cmd-argv :timeout-ms timeout-ms :max-bytes 65536 :shell false}
                             extra))]
             (case (:op v)
               :devops/service-status
               (mk :devops/service-status false "/sbin/rc-service" [(:service v) "status"] ["rc-service" (:service v) "status"] 10000 {:service (:service v)})

               :devops/service-restart
               (mk :devops/service-restart true "/sbin/rc-service" [(:service v) "restart"] ["rc-service" (:service v) "restart"] 10000 {:service (:service v)})

               :devops/portage-dry-run
               (mk :devops/portage-dry-run false "/usr/bin/emerge" ["-upDN" "--getbinpkgonly" "@world"] ["emerge" "-upDN" "--getbinpkgonly" "@world"] 15000 nil)

               :devops/disk-free
               (mk :devops/disk-free false "/bin/df" ["-h"] ["df" "-h"] 5000 nil)

               :devops/mem-info
               (mk :devops/mem-info false "/usr/bin/free" ["-m"] ["free" "-m"] 5000 nil)

               {:ok? false
                :error :devops-op-not-allowed
                :op norm-op
                :diagnose {:effect :diagnose :type :diagnose :reason :devops-op-not-allowed :op norm-op}}))))))))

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
      :plugin-allow-describe? (boolean (:plugin-allow-describe? opts))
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
    (if (and (integer? exp-ep) (integer? current-epoch) (pos? (long current-epoch)))
      (> (long current-epoch) (long exp-ep))
      (boolean (and (integer? exp-ms) (integer? now-ms) (> (long now-ms) (long exp-ms)))))))

(defn- pqc-principal?
  [pk]
  (boolean (and (string? pk)
                (str/starts-with? pk "echp1")
                (:ok? (principal/normalize-principal pk {:allow-v0? false})))))

(defn- principal-in-set?
  [pk id-set rot-reg]
  (let [als (when (map? rot-reg) (principal/identity-alias-set pk rot-reg))]
    (boolean (or (contains? id-set pk)
                 (and (seq als) (some id-set als))
                 (and (map? rot-reg)
                      (some #(principal/principal-equal? pk % rot-reg) id-set))))))

(defn- lookup-peer-grant
  [peers auth-pk rot-reg]
  (or (get peers auth-pk)
      (when (and (map? rot-reg) (map? peers))
        (some (fn [[k v]] (when (principal/principal-equal? auth-pk k rot-reg) v)) peers))))

(def ^:private grant-kw-keys #{:bitecho/type :grant/kind :kind :signer-alg :context :sig-alg})

(defn- ->kw
  [x]
  (if (string? x)
    (some-> x str/trim (str/replace #"^:" "") not-empty keyword)
    x))

(defn normalize-wire-grant-v1
  "Normalizes JSON string/snake_case keys and keyword fields on wire `:grant-v1` maps."
  [x]
  (cond
    (map? x)
    (reduce-kv
     (fn [acc k v]
       (let [k' (if (string? k) (->kw (str/replace k "_" "-")) k)]
         (assoc acc k' (cond
                         (= :grant/ops k') (if (coll? v) (into #{} (map ->kw) v) v)
                         (grant-kw-keys k') (->kw v)
                         :else (normalize-wire-grant-v1 v)))))
     {} x)
    (sequential? x) (mapv normalize-wire-grant-v1 x)
    :else x))

(defn verify-peer-rpc-grant
  "Cryptographically verifies a signed `:grant-v1` (`0x03` ML-DSA-65 or `0x04` Multisig)
   for peer-RPC / `:devops/*` / `:devops-admin` authorization (V-HH4-2).
   Normalizes JSON string/snake_case keys and fails closed on wrong kind, forged signature,
   expired epoch, revoked principal/grant, or wrong grantee."
  [raw-grant {:keys [sender op trust-anchors current-epoch revoked-ids rotation-registry
                     require-pqc? require-pqc-identity? network-uri genesis-cid
                     dsa-provider parent-chain subnet path]}]
  (let [pk (normalize-pubkey sender)
        g (when (and (map? raw-grant) pk)
            (normalize-wire-grant-v1 (dissoc raw-grant :verified? "verified?")))]
    (cond
      (or (nil? g) (not= :grant-v1 (:bitecho/type g))) {:ok? false :error :peer-rpc-grant-invalid}
      (not (contains? #{:peer-rpc :devops} (:grant/kind g))) {:ok? false :error :peer-rpc-grant-kind-invalid}
      :else
      (let [pol (cond-> {:trust-anchors (or trust-anchors #{})
                         :revoked-ids (set (or revoked-ids #{}))
                         :rotation-registry rotation-registry
                         :require-pqc-identity? (boolean (or require-pqc-identity? require-pqc?))
                         :current-epoch (long (or current-epoch 0))}
                  network-uri (assoc :network-uri network-uri)
                  genesis-cid (assoc :genesis-cid genesis-cid)
                  dsa-provider (assoc :dsa-provider dsa-provider))
            sig-res (grant/verify-grant-signature g pol)
            gs (:grant/subnet g)
            ops (set (:grant/ops g))
            req-op (cond
                     (and (= op :sci-eval) (not (contains? ops op)) (contains? ops :devops-admin)) :devops-admin
                     (and (or (nil? op) (plugin-op? op)) (not (contains? ops op)) (contains? ops :capability-invoke)) :capability-invoke
                     :else (or op :capability-invoke))
            pglob (:grant/path-glob g)
            req-path (or path (when (string? pglob)
                                (str (str/replace pglob #"/\*\*?$" "")
                                     (when (re-find #"/\*\*?$" pglob) "/invoke"))))
            auth-res (when (:ok? sig-res)
                       (grant/authorized?
                        {:grant g :parent-chain parent-chain :policy pol
                         :request (cond-> {:subnet (or subnet (if (string? gs) gs (first gs))) :op req-op :actor pk}
                                    req-path (assoc :path req-path))}))]
        (if (and (:ok? sig-res) (:ok? auth-res))
          {:ok? true :grant-id (:grant/id g)}
          {:ok? false :error (or (:error sig-res) (:error auth-res) :peer-rpc-grant-rejected)})))))

(defn- verify-plugin-wire-credential
  [raw-cred opts]
  (if-not (map? raw-cred)
    {:ok? false :error :plugin-wire-dac-rejected}
    (let [san (dissoc raw-cred :verified? "verified?" :subject "subject" :plugin-scopes "plugin-scopes")]
      (cond
        (= :grant-v1 (->kw (or (:bitecho/type san) (get san "bitecho/type"))))
        (verify-peer-rpc-grant san opts)

        (:require-pqc? opts)
        {:ok? false :error :pqc-identity-required}

        :else
        (let [vres (data/verify-dac san {:expected-agent-pubkey (:sender opts)
                                         :trust-anchors (:trust-anchors opts)
                                         :current-epoch (long (or (:current-epoch opts) 0))
                                         :revoked-dac-ids (into (:revoked-ids opts) (:revoked-dac-ids opts))
                                         :rotation-registry (:rotation-registry opts)
                                         :disallow-never-expires? true
                                         :required-scope "capability-invoke"})]
          (if (:ok? vres) {:ok? true} {:ok? false :error (or (:error vres) :plugin-wire-dac-rejected)}))))))

(defn authorize-peer-rpc
  "Pure fail-closed authorization check for an E2EE peer-RPC request.
   Enforces default-deny allowlists, fail-closed `:revoked-ids` (with `:rotation-registry`
   alias resolution), `:require-pqc?` / `:require-pqc-identity?` for `:devops/*` and
   `:sci-eval` `:devops-admin`, and signed `:grant-v1` / DAC verification (V-HH4-2 / N6)."
  [policy {:keys [authenticated-sender inner-sender op member-subnets current-epoch now-ms
                  rotation-registry revoked-ids revoked-dac-ids require-pqc? require-pqc-identity?
                  trust-anchors grant grant-v1 dac payload profile dsa-provider parent-chain
                  network-uri genesis-cid] :as ctx}]
  (let [auth-pk (normalize-pubkey authenticated-sender)
        inner-pk (normalize-pubkey inner-sender)
        norm-op (normalize-op op)
        pol (if (map? policy) policy (init-peer-rpc-policy))
        rot-reg (or rotation-registry (:rotation-registry pol))
        rev-set (into (set (keep normalize-pubkey (or (:revoked-ids pol) #{})))
                      (keep normalize-pubkey (or revoked-ids #{})))
        devops-on? (true? (or (:enable-peer-devops-admin? pol) (:enable-devops-admin? pol)))
        req-pqc? (boolean (or require-pqc? require-pqc-identity?
                              (:require-pqc? pol) (:require-pqc-identity? pol)))
        raw-grant (or grant grant-v1
                      (when (map? payload)
                        (or (:grant payload) (:grant-v1 payload)
                            (get payload "grant") (get payload "grant_v1"))))
        raw-dac (or dac (when (map? payload) (or (:dac payload) (get payload "dac"))))
        ok-res (fn [src grant-map tier extra]
                 (merge {:ok? true :grant-source src :sender auth-pk :op norm-op :sci-tier tier
                         :bounds (clamp-eval-bounds grant-map)
                         :rate-limit {:max-per-min (clamp-long (get-in grant-map [:rate-limit :max-per-min])
                                                               1 600 default-rate-limit-per-min)}}
                        extra))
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

      (and (seq rev-set) (principal-in-set? auth-pk rev-set rot-reg))
      (fail :peer-revoked {})

      (and (some? inner-pk) (not (or (= inner-pk auth-pk)
                                     (and (map? rot-reg) (principal/principal-equal? auth-pk inner-pk rot-reg)))))
      (fail :peer-rpc-sender-mismatch {:inner-sender inner-pk})

      (nil? norm-op)
      (fail :peer-rpc-invalid-op {:raw-op op})

      (and (devops-op? norm-op) (not devops-on?))
      (fail :devops-admin-disabled {})

      (and (plugin-op? norm-op)
           (not (true? (:enable-plugin-rpc? pol))))
      (fail :plugin-rpc-disabled {})

      (and (= norm-op :plugin/describe)
           (not (true? (:plugin-allow-describe? pol))))
      (fail :plugin-describe-disabled {})

      (and (= norm-op :plugin/describe)
           (true? (:plugin-allow-describe? pol)))
      (ok-res :plugin-describe nil nil nil)

      :else
      (let [peer-grant (lookup-peer-grant (:peers pol) auth-pk rot-reg)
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
                                     (:subnets pol))))
            grant-opts {:sender auth-pk :op norm-op
                        :trust-anchors (or trust-anchors (:trust-anchors pol) #{})
                        :current-epoch current-epoch :revoked-ids rev-set
                        :revoked-dac-ids revoked-dac-ids :rotation-registry rot-reg
                        :require-pqc? req-pqc? :dsa-provider dsa-provider
                        :parent-chain parent-chain :subnet (:subnet ctx)
                        :network-uri (or network-uri (:network-uri pol))
                        :genesis-cid (or genesis-cid (:genesis-cid pol))}]
        (cond
          (and (map? peer-grant) (not peer-active?))
          (fail :peer-rpc-grant-expired {:grant-source :peer})

          peer-allows?
          (let [tier (:sci-tier peer-grant)
                admin-req? (or (devops-op? norm-op)
                               (and (= norm-op :sci-eval)
                                    (or (= tier :devops-admin)
                                        (= :devops-admin (or profile (when (map? payload) (:profile payload)))))))
                need-grant? (or (true? (:require-grant? pol))
                                (true? (:require-grant? peer-grant))
                                (and admin-req? (or req-pqc? (some? raw-grant))))]
            (cond
              (and (= norm-op :sci-eval) (not (contains? valid-sci-tiers tier)))
              (fail :peer-rpc-missing-sci-tier {:grant-source :peer :tier tier})

              (and (= tier :devops-admin) (not devops-on?))
              (fail :peer-rpc-devops-admin-disabled {:grant-source :peer})

              (and admin-req? req-pqc?
                   (not (or (pqc-principal? auth-pk)
                            (and (map? rot-reg)
                                 (pqc-principal? (principal/resolve-authoritative-id rot-reg auth-pk))))))
              (fail :pqc-identity-required {:grant-source :peer})

              (and need-grant? (nil? raw-grant))
              (fail :peer-rpc-grant-required {:grant-source :peer})

              need-grant?
              (let [gres (verify-peer-rpc-grant raw-grant grant-opts)]
                (if-not (:ok? gres)
                  (fail (:error gres) {:grant-source :grant-v1})
                  (ok-res :peer peer-grant tier {:grant-id (:grant-id gres)})))

              :else
              (ok-res :peer peer-grant tier nil)))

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
              (ok-res :subnet sgrant tier {:subnet-id (:subnet-id matching-subnet)})))

          (and (plugin-op? norm-op) (or raw-grant raw-dac))
          (let [vres (verify-plugin-wire-credential (or raw-grant raw-dac) grant-opts)]
            (if (:ok? vres)
              (ok-res :plugin-rpc nil nil (when (:grant-id vres) {:grant-id (:grant-id vres)}))
              (fail (:error vres) {:grant-source :plugin-dac})))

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
    :max-epoch-skew (clamp-long (:max-epoch-skew opts) 1 10000 default-max-epoch-skew)
    :max-seen-req-ids (clamp-long (:max-seen-req-ids opts) 64 16384 default-max-seen-req-ids)
    :max-rate-peers (clamp-long (:max-rate-peers opts) 16 4096 default-max-rate-peers)
    :max-devops-idempotency (clamp-long (:max-devops-idempotency opts) 1 8192 4096)
    :diagnostics {:allowed 0
                  :denied 0
                  :replayed 0
                  :rate-limited 0
                  :expired 0
                  :peer-rpc-wallclock-fallback 0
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
             incoming-sha (:payload-sha256 opts)
             fail-idem (fn [diag-k err dup? extra]
                         (let [st' (-> st (bump-peer-diag diag-k) (assoc-in [:diagnostics :last-error] err))]
                           [st' (merge {:ok? false :duplicate? dup? :error err
                                        :idempotency-key k :cache-key cache-key :state st'} extra)]))]
         (cond
           (contains? idem cache-key)
           (let [entry (get idem cache-key)
                 stored-sha (:payload-sha256 entry)]
             (if (and stored-sha incoming-sha (not= stored-sha incoming-sha))
               (fail-idem :rpc-idempotency-payload-mismatch :rpc-idempotency-payload-mismatch false nil)
               (fail-idem :devops-idempotency-replayed :devops-admin-idempotency-replay true {:cached-response (:response entry)})))

           (>= (+ (count idem) (count inflight)) max-cap)
           (fail-idem :devops-idempotency-ring-full :devops-idempotency-ring-full false nil)

           :else
           (let [entry (cond-> {:ts-ms (long (or now-ms 0)) :op norm-op :peer peer :idempotency-key k}
                         incoming-sha (assoc :payload-sha256 incoming-sha)
                         (contains? opts :cached-response)
                         (assoc :response (redact-devops-response (:cached-response opts))))
                 [idem' order'] (evict-devops-idempotency-ring (assoc idem cache-key entry) (conj order cache-key) max-cap)
                 st' (assoc st :devops-admin-idempotency idem' :devops-admin-idempotency-order order')]
             [st' {:ok? true :duplicate? false :idempotency-key k :cache-key cache-key :state st'}])))))))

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
              cur-ep (when (integer? (:current-epoch event)) (long (:current-epoch event)))
              req-ep (when-let [e (or (:req-epoch event) (:epoch event))] (when (integer? e) (long e)))
              epoch-freshness? (and cur-ep req-ep (pos? cur-ep) (pos? req-ep))
              max-ep-skew (long (or (:max-epoch-skew event) (:max-epoch-skew st) default-max-epoch-skew))
              abs-l (fn [x] (if (neg? x) (- x) x))
              stale-ep? (and epoch-freshness? (> (abs-l (- cur-ep req-ep)) max-ep-skew))
              req-ts (:req-ts-ms event)
              wc-fallback? (and (not epoch-freshness?) (integer? req-ts))
              stale-ts? (and wc-fallback? (> (abs-l (- now-ms (long req-ts))) (long win-ms)))
              dedup-key (when (and sender req-id) [sender req-id])
              replayed? (and dedup-key (contains? seen1 dedup-key))
              auth-res (authorize-peer-rpc (:policy st) event)
              mk-diag (fn [reason extra]
                        (merge {:effect :diagnose :type :diagnose :reason reason :sender sender :req-id req-id} extra))
              mk-audit (fn [ok? err extra]
                         {:effect :audit
                          :record (make-audit-record
                                   (merge {:sender sender :op (or (:op auth-res) norm-op) :tier (:sci-tier auth-res)
                                           :req-id req-id :ok? ok? :error err :now-ms now-ms
                                           :app-origin (:app-origin event) :capability-scope (:capability-scope event)}
                                          extra))})
              bump-st (fn [s diag-k err]
                        (-> s
                            (assoc :seen-req-ids seen1)
                            (bump-peer-diag diag-k)
                            (assoc-in [:diagnostics :last-error] err)))
              with-wc-fb (fn [[s fx]]
                           (if wc-fallback?
                             [(bump-peer-diag s :peer-rpc-wallclock-fallback)
                              (conj (vec fx) (mk-diag :peer-rpc-wallclock-fallback {:current-epoch cur-ep :req-epoch req-ep}))]
                             [s fx]))]
          (cond
            (nil? req-id)
            [(bump-st st :denied :missing-rpc-req-id)
             [{:effect :diagnose :type :diagnose :reason :missing-rpc-req-id :sender sender}]]

            (not (:ok? auth-res))
            (let [err (:error auth-res)
                  diag-k (if (= err :peer-rpc-grant-expired) :expired :denied)]
              [(-> (bump-st st diag-k err)
                   (cond-> (= err :devops-admin-disabled) (bump-peer-diag :devops-admin-disabled)))
               [(:diagnose auth-res) (mk-audit false err {:op (:op event) :tier nil :expr (:expr event)})]])

            stale-ep?
            [(bump-st st :replayed :peer-rpc-stale-epoch)
             [(mk-diag :peer-rpc-stale-epoch {:current-epoch cur-ep :req-epoch req-ep :max-epoch-skew max-ep-skew})
              (mk-audit false :peer-rpc-stale-epoch {:expr (:expr event)})]]

            stale-ts?
            (with-wc-fb
              [(bump-st st :replayed :peer-rpc-stale-timestamp)
               [(mk-diag :peer-rpc-stale-timestamp {})
                (mk-audit false :peer-rpc-stale-timestamp {:expr (:expr event)})]])

            :else
            (with-wc-fb
              (cond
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
                      [(-> (bump-st st :denied err)
                           (bump-peer-diag :devops-invalid)
                           (cond-> (= err :devops-admin-disabled) (bump-peer-diag :devops-admin-disabled))
                           (cond-> (= err :devops-idempotency-key-required) (bump-peer-diag :devops-idempotency-key-required)))
                       [(assoc (:diagnose plan) :sender sender :req-id req-id)
                        (mk-audit false err {:op norm-op})]])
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
                             [(mk-diag :rpc-idempotency-payload-mismatch {:op norm-op :idempotency-key idem-key})
                              (mk-audit false :rpc-idempotency-payload-mismatch {:op norm-op})]]
                            [(bump-peer-diag st-dup :replayed)
                             [(mk-diag :devops-admin-idempotency-replay {:op norm-op :idempotency-key idem-key :duplicate? true})
                              {:effect :return-cached-devops-response :req-id req-id :sender sender
                               :op norm-op :idempotency-key idem-key :cache-key cache-key
                               :duplicate? true :cached-response (:cached-response dup-res)}
                              (mk-audit true :devops-admin-idempotency-replay {:op norm-op})]]))

                    ;; 2. Concurrent retry while DevOps op is STILL in-flight -> fail closed :rpc-request-in-flight!
                        (some? inflight-entry)
                        (let [mismatch? (and (:payload-sha256 inflight-entry)
                                             (not= (:payload-sha256 inflight-entry) payload-sha))
                              err (if mismatch? :rpc-idempotency-payload-mismatch :rpc-request-in-flight)]
                          [(bump-st st err err)
                           [(mk-diag err {:op norm-op :idempotency-key idem-key})
                            (mk-audit false err {:op norm-op})]])

                    ;; 3. Saturated bounded durable DevOps ring (committed + in-flight) -> fail closed!
                        (>= (+ (count idem) (count inflight)) max-cap)
                        [(bump-st st :devops-idempotency-ring-full :devops-idempotency-ring-full)
                         [(mk-diag :devops-idempotency-ring-full {:op norm-op :idempotency-key idem-key :cap max-cap})
                          (mk-audit false :devops-idempotency-ring-full {:op norm-op})]]

                    ;; 4. Fresh DevOps execution: enforce rate limit, then track in :devops-inflight
                        :else
                        (let [buckets1 (prune-rate-map (:rate-buckets st) now-ms (:max-rate-peers st default-max-rate-peers))
                              peer-ts (get buckets1 sender [])
                              max-pm (get-in auth-res [:rate-limit :max-per-min] default-rate-limit-per-min)]
                          (if (>= (count peer-ts) max-pm)
                            [(bump-st (assoc st :rate-buckets buckets1) :rate-limited :peer-rpc-rate-limited)
                             [(mk-diag :peer-rpc-rate-limited {}) (mk-audit false :peer-rpc-rate-limited {:op norm-op})]]
                            (let [seen2 (assoc seen1 dedup-key now-ms)
                                  buckets2 (assoc buckets1 sender (conj peer-ts now-ms))
                                  inf-rec {:ts-ms now-ms :op norm-op :peer sender :req-id req-id
                                           :idempotency-key idem-key :payload-sha256 payload-sha}]
                              [(-> st
                                   (assoc :seen-req-ids seen2 :rate-buckets buckets2
                                          :devops-inflight (assoc inflight cache-key inf-rec))
                                   (bump-peer-diag :allowed))
                               [{:effect :execute-peer-rpc :req-id req-id :sender sender :op norm-op
                                 :sci-tier (:sci-tier auth-res) :bounds (:bounds auth-res)
                                 :grant-source (:grant-source auth-res) :devops-plan plan
                                 :idempotency-key idem-key :payload-sha256 payload-sha :cache-key cache-key}]])))))))

                (and replayed? (not (plugin-op? norm-op)))
                [(bump-st st :replayed :peer-rpc-replay-detected)
                 [(mk-diag :peer-rpc-replay-detected {})
                  (mk-audit false :peer-rpc-replay-detected {:expr (:expr event)})]]

                :else
                (let [buckets1 (prune-rate-map (:rate-buckets st) now-ms (:max-rate-peers st default-max-rate-peers))
                      peer-ts (get buckets1 sender [])
                      max-pm (get-in auth-res [:rate-limit :max-per-min] default-rate-limit-per-min)]
                  (if (>= (count peer-ts) max-pm)
                    [(bump-st (assoc st :rate-buckets buckets1) :rate-limited :peer-rpc-rate-limited)
                     [(mk-diag :peer-rpc-rate-limited {})
                      (mk-audit false :peer-rpc-rate-limited {:expr (:expr event)})]]
                    (let [seen2 (if (plugin-op? norm-op) seen1 (assoc seen1 dedup-key now-ms))
                          buckets2 (assoc buckets1 sender (conj peer-ts now-ms))]
                      [(-> st
                           (assoc :seen-req-ids seen2 :rate-buckets buckets2)
                           (bump-peer-diag :allowed))
                       [{:effect :execute-peer-rpc :req-id req-id :sender sender
                         :op (:op auth-res) :sci-tier (:sci-tier auth-res)
                         :bounds (:bounds auth-res) :grant-source (:grant-source auth-res)}]])))))))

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

(def ^:private allowed-subprocess-env-keys ["PATH" "LANG" "LC_ALL" "HOME" "TERM"])

(defn scrub-subprocess-env
  "Purely filters an environment map to the minimal allowlist (`PATH`, `LANG`, `LC_ALL`,
   `HOME`, `TERM`), stripping all secrets (`BITECHO_*`, `KEYSTORE_*`, `SSH_*`, `AWS_*`,
   `CLOUDFLARE_*`, `GOOGLE_*`, etc.) and supplying a safe default `PATH` if absent (V-HH4-3)."
  [env-map]
  (let [m (if (map? env-map)
            (reduce (fn [acc k]
                      (let [v (get env-map k)]
                        (if (and (string? v) (not (str/blank? v))) (assoc acc k v) acc)))
                    {} allowed-subprocess-env-keys)
            {})]
    (if (contains? m "PATH") m (assoc m "PATH" "/usr/sbin:/usr/bin:/sbin:/bin"))))

(defn build-devops-admin-argv
  "Purely maps a validated `:devops-admin` op-map into `{:ok? true :bin \"/abs/path\" :argv [...] :timeout-ms ... :max-bytes ...}`
   with ZERO shell invocation (`sh -c` is impossible) and strictly allowlisted service/atom arguments.
   Returns fail-closed `{:ok? false :error ...}` on any invalid or disallowed parameter."
  [op-map]
  (let [v (validate-devops-admin-op op-map)
        mk (fn [verb bin argv timeout-ms]
             {:ok? true :verb verb :idempotency-key (:idempotency-key v)
              :bin bin :argv argv :timeout-ms timeout-ms :max-bytes 65536})]
    (if-not (:ok? v)
      v
      (case (:verb v)
        :service-restart (mk :service-restart "/sbin/rc-service" [(:service v) "restart"] 10000)
        :gentoo-emerge-check (mk :gentoo-emerge-check "/usr/bin/emerge" ["--pretend" "--update" "--deep" "--newuse" "@world"] 15000)
        :gentoo-emerge-sync (mk :gentoo-emerge-sync "/usr/bin/emaint" ["sync" "--auto"] 30000)
        :gentoo-emerge-update
        (mk :gentoo-emerge-update "/usr/bin/emerge"
            (cond-> ["--update" "--deep" "--newuse"]
              (:dry-run? v) (conj "--pretend")
              (:target v) (conj (:target v))
              (and (nil? (:target v)) (seq (:atoms v))) (into (:atoms v)))
            30000)
        :blob-gc (mk :blob-gc :in-process-blob-gc [] 10000)
        {:ok? false :error :devops-admin-verb-not-allowed}))))
