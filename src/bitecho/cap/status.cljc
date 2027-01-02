(ns bitecho.cap.status
  "Canonical Pure Sans-IO Status, Observability, Encrypted Telemetry Archive, Incident Postmortem,
   and Error Taxonomy Capability (`BIP-082-W4a`, Blueprint §3.3 / §5.1 Layer 4; `Rules 2, 4, 5`).
   - 0 atoms/volatiles, 0 wall-clock/RNG, 0 I/O, 0 host interop.
   - Preserves `schema/safe-map-get` throughout to prevent CLJS `sorted-map` `CompareError` on
     string-keyed maps (such as `:petnames`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as pointer]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]))

;; =============================================================================
;; Part I: Canonical Send-Path Error Taxonomy
;; =============================================================================

(def valid-categories
  "Canonical error category set defined by BIP-022 §4.1 A.3."
  #{:auth :transport :session :storage :lifecycle :validation})

(def error-catalog
  "Canonical map of error keyword -> {:category :recoverable? :diagnose-reason}."
  {:session-not-open          {:category :session    :recoverable? true  :diagnose-reason :session-not-open}
   :session-not-found         {:category :session    :recoverable? false :diagnose-reason :session-not-found}
   :session-quarantined       {:category :session    :recoverable? true  :diagnose-reason :session-quarantined}
   :replay-rejected           {:category :session    :recoverable? false :diagnose-reason :replay-rejected}
   :subnet-mismatch           {:category :validation :recoverable? false :diagnose-reason :subnet-mismatch}
   :insufficient-balance      {:category :validation :recoverable? false :diagnose-reason :insufficient-balance}
   :payload-too-large         {:category :validation :recoverable? false :diagnose-reason :payload-too-large}
   :invalid-request           {:category :validation :recoverable? false :diagnose-reason :invalid-request}
   :peer-unreachable          {:category :transport  :recoverable? true  :diagnose-reason :peer-unreachable}
   :transport-disconnected    {:category :transport  :recoverable? true  :diagnose-reason :transport-disconnected}
   :dial-failed               {:category :transport  :recoverable? true  :diagnose-reason :dial-failed}
   :p2p-no-candidates         {:category :transport  :recoverable? true  :diagnose-reason :p2p-no-candidates}
   :send-failed               {:category :transport  :recoverable? true  :diagnose-reason :send-failed}
   :hardware-unlock-required  {:category :auth       :recoverable? true  :diagnose-reason :hardware-unlock-required}
   :keystore-unlock-failed    {:category :auth       :recoverable? true  :diagnose-reason :keystore-unlock-failed}
   :storage-publish-failed    {:category :storage    :recoverable? true  :diagnose-reason :storage-publish-failed}
   :artifact-out-write-failed {:category :storage    :recoverable? true  :diagnose-reason :artifact-out-write-failed}
   :duplicate-instance        {:category :lifecycle  :recoverable? false :diagnose-reason :duplicate-instance}
   :unknown-error             {:category :lifecycle  :recoverable? false :diagnose-reason :unknown-error}})

(def canonical-error-codes
  "Set of all canonical BIP-022 Stage A error keywords."
  (set (keys error-catalog)))

(defn- sanitize-detail-value
  [v]
  (cond
    (or (nil? v) (boolean? v) (number? v) (keyword? v)) v
    (string? v) (let [trimmed (str/trim (first (str/split-lines v)))]
                  (if (> (count trimmed) 240)
                    (subs trimmed 0 240)
                    trimmed))
    (map? v) (reduce-kv (fn [acc k val]
                          (assoc acc
                                 (if (keyword? k) k (str k))
                                 (sanitize-detail-value val)))
                        {}
                        v)
    (sequential? v) (mapv sanitize-detail-value (take 32 v))
    (set? v) (mapv sanitize-detail-value (take 32 v))
    :else (sanitize-detail-value (str v))))

(defn sanitize-detail
  "Normalizes an error detail payload into a clean, serializable map with zero raw exception objects
   or multi-line stack traces."
  [detail]
  (cond
    (nil? detail) {}
    (map? detail) (sanitize-detail-value detail)
    :else {:reason (sanitize-detail-value detail)}))

(defn classify-error
  "Classifies any raw keyword, string, or legacy shell error token into a canonical error keyword
   from `canonical-error-codes`. Never leaks raw Java/JS stack trace text as an error code."
  [raw-err]
  (cond
    (contains? error-catalog raw-err) raw-err

    (keyword? raw-err)
    (classify-error (name raw-err))

    (string? raw-err)
    (let [s (-> raw-err str/trim str/lower-case)]
      (cond
        (contains? error-catalog (keyword s)) (keyword s)
        (or (= s "not-connected")
            (= s "disconnected")
            (str/includes? s "not-connected")
            (str/includes? s "transport-disconnected")) :transport-disconnected
        (or (= s "hardware-unlock-required")
            (str/includes? s "hardware-unlock")) :hardware-unlock-required
        (or (= s "keystore-unlock-failed")
            (str/includes? s "keystore-unlock")) :keystore-unlock-failed
        (or (= s "session-not-open")
            (str/includes? s "session-not-open")) :session-not-open
        (or (= s "session-not-found")
            (str/includes? s "session-not-found")) :session-not-found
        (or (= s "session-quarantined")
            (str/includes? s "quarantin")) :session-quarantined
        (or (= s "replay-detected")
            (= s "replay-rejected")
            (str/includes? s "replay")) :replay-rejected
        (or (= s "subnet-mismatch")
            (str/includes? s "subnet-mismatch")) :subnet-mismatch
        (or (= s "insufficient-balance")
            (= s "insufficient-funds")
            (str/includes? s "insufficient-balance")) :insufficient-balance
        (or (= s "payload-too-large")
            (str/includes? s "too-large")) :payload-too-large
        (or (= s "storage-publish-failed")
            (str/includes? s "storage-publish")) :storage-publish-failed
        (or (= s "artifact-out-write-failed")
            (str/includes? s "artifact-out-write")) :artifact-out-write-failed
        (or (= s "duplicate-instance")
            (str/includes? s "duplicate-instance")) :duplicate-instance
        (or (= s "p2p-no-candidates")
            (str/includes? s "no-candidates")) :p2p-no-candidates
        (or (= s "dial-failed")
            (str/includes? s "connectexception")
            (str/includes? s "econnrefused")) :dial-failed
        (or (= s "mesh-send-failed")
            (= s "peer-unreachable")
            (str/includes? s "unreachable")) :peer-unreachable
        (or (= s "send-failed")
            (str/starts-with? s "send-failed:")) :send-failed
        (or (= s "malformed-request")
            (= s "invalid-request")
            (= s "invalid-json-response")) :invalid-request
        :else :unknown-error))

    :else :unknown-error))

(defn canonical-error
  "Constructs a canonical BIP-022 §4.1 A.3 error map:
   `{:ok false :error <kw> :category <cat> :recoverable? <bool> :detail <map>}`."
  ([code]
   (canonical-error code {}))
  ([code detail]
   (let [canon-code (classify-error code)
         spec (get error-catalog canon-code (get error-catalog :unknown-error))]
     {:ok false
      :error canon-code
      :category (:category spec)
      :recoverable? (:recoverable? spec)
      :detail (sanitize-detail detail)})))

(defn canonical-error->wire
  "Converts a canonical error map into the uniform JSON/wire string-keyed response map."
  ([err-map]
   (canonical-error->wire err-map nil))
  ([err-map extra-fields]
   (let [canon (if (and (map? err-map) (contains? error-catalog (:error err-map)))
                 err-map
                 (canonical-error (or (:error err-map) (get err-map "error") err-map)
                                  (or (:detail err-map) (get err-map "detail") {})))
         wire-detail (reduce-kv (fn [acc k v]
                                  (assoc acc (if (keyword? k) (str/replace (name k) "-" "_") (str k)) v))
                                {}
                                (:detail canon))
         base {"ok" false
               "error" (name (:error canon))
               "category" (name (:category canon))
               "recoverable" (boolean (:recoverable? canon))
               "detail" wire-detail}]
     (if (map? extra-fields)
       (merge extra-fields base)
       base))))

(defn diagnose-effect
  "Builds a counted Rule 5 `:diagnose` effect map from a canonical error map."
  [err-map]
  (let [canon (if (and (map? err-map) (contains? error-catalog (:error err-map)))
                err-map
                (canonical-error err-map {}))]
    {:fx/type :fx/diagnose
     :reason (:error canon)
     :category (:category canon)
     :recoverable? (:recoverable? canon)
     :detail (:detail canon)}))

(defn record-error-diagnostic
  "Purely increments Rule 5 `:diagnostics` counters on `state` for `err-map`."
  [state err-map]
  (let [canon (if (and (map? err-map) (contains? error-catalog (:error err-map)))
                err-map
                (canonical-error err-map {}))]
    (-> (or state {})
        (update-in [:diagnostics (:error canon)] (fnil inc 0))
        (update-in [:diagnostics :send-path-errors] (fnil inc 0)))))

;; =============================================================================
;; Part II: Incident Postmortem Validator & Public Status Snapshot
;; =============================================================================

(def postmortem-schema-id
  "Canonical schema identifier for Bitecho blameless incident postmortem EDN records."
  :bitecho/incident-postmortem-v1)

(def valid-severities
  "Allowed incident severity tiers."
  #{:sev-1 :sev-2 :sev-3})

(def required-slo-tracks
  "All three mandatory SLO tracks required in every incident postmortem."
  [:consensus-finality :edge-fleet :single-relay-client])

(def default-status-rate-limit
  "Default maximum public `GET /status` requests per IP per minute."
  60)

(def default-status-window-ms
  "Sliding window duration (ms) for public `GET /status` rate limiting."
  60000)

(def default-status-retry-after-sec
  "Retry-After header duration (seconds) returned on HTTP 429."
  5)

(defn validate-postmortem-record
  "Validates a `:bitecho/incident-postmortem-v1` EDN record.
   Returns `{:ok? bool :errors [...] :diagnostics [...]}` with counted `:diagnose` effects on failure."
  [rec]
  (let [errors
        (cond-> []
          (not (map? rec))
          (conj :not-a-map)

          (and (map? rec) (not= postmortem-schema-id (:schema rec)))
          (conj :invalid-schema-id)

          (and (map? rec) (not (schema/non-blank-str? (:incident-id rec))))
          (conj :missing-incident-id)

          (and (map? rec) (not (contains? valid-severities (:severity rec))))
          (conj :invalid-severity)

          (and (map? rec) (not (schema/non-blank-str? (:window-utc rec))))
          (conj :missing-window-utc)

          (and (map? rec) (not (schema/non-blank-str? (:window-cst rec))))
          (conj :missing-window-cst)

          (and (map? rec) (not (and (number? (:detection-lag-min rec))
                                    (not (neg? (double (:detection-lag-min rec)))))))
          (conj :invalid-detection-lag-min)

          (and (map? rec)
               (let [slo (:slo-breakdown rec)]
                 (or (not (map? slo))
                     (not (every? (fn [k]
                                    (let [entry (get slo k)]
                                      (and (map? entry)
                                           (number? (:error-budget-burn-pct entry)))))
                                  required-slo-tracks)))))
          (conj :invalid-slo-breakdown)

          (and (map? rec)
               (let [hyps (:hypotheses rec)]
                 (or (not (vector? hyps))
                     (empty? hyps)
                     (not (every? (fn [h]
                                    (and (map? h)
                                         (schema/non-blank-str? (:claim h))
                                         (contains? #{:verified :falsified} (:status h))
                                         (or (= :verified (:status h))
                                             (schema/non-blank-str? (:falsifier h)))))
                                  hyps)))))
          (conj :invalid-hypotheses)

          (and (map? rec)
               (let [items (:action-items rec)]
                 (or (not (vector? items))
                     (empty? items)
                     (not (every? (fn [a]
                                    (and (map? a)
                                         (schema/non-blank-str? (:bip-id a))
                                         (schema/non-blank-str? (:invariant-test a))))
                                  items)))))
          (conj :invalid-action-items)

          (and (map? rec)
               (let [cids (:evidence-cids rec)]
                 (or (not (vector? cids))
                     (empty? cids)
                     (not (every? schema/normalize-cid64 cids)))))
          (conj :invalid-evidence-cids))
        diags (mapv (fn [err]
                      {:fx/type :fx/diagnose
                       :reason :postmortem-validation-failed
                       :error err
                       :incident-id (when (map? rec) (:incident-id rec))})
                    errors)]
    {:ok? (empty? errors)
     :errors errors
     :diagnostics diags}))

(defn build-status-snapshot
  "Builds a compact (~2 KiB) JSON-ready map for public `GET /status`."
  [{:keys [finalized-epoch release-seq relays error-budget updated-at-ms ok?]}]
  {:ok (if (some? ok?) (boolean ok?) true)
   :finalized_epoch (schema/long0 finalized-epoch)
   :release_seq (schema/long0 release-seq)
   :relays (mapv (fn [r]
                   {:url (str (:url r))
                    :status (if (keyword? (:status r)) (name (:status r)) (str (or (:status r) "unknown")))
                    :ewma_rtt_ms (double (or (:ewma-rtt-ms r) (:ewma_rtt_ms r) 0.0))
                    :finalized_epoch (long (or (:finalized-epoch r) (:finalized_epoch r) 0))})
                 (or relays []))
   :error_budget (or error-budget
                     {:consensus_finality_pct 100.0
                      :edge_fleet_pct 100.0
                      :single_relay_client_pct 100.0})
   :updated_at_ms (schema/long0 updated-at-ms)})

(defn init-status-rate-limiter
  "Initializes a pure sliding-window IP rate limiter for `GET /status` (default 60 req/min/IP)."
  ([]
   (init-status-rate-limiter nil))
  ([opts]
   {:limit (schema/long0 (:limit opts) default-status-rate-limit)
    :window-ms (schema/long0 (:window-ms opts) default-status-window-ms)
    :retry-after-sec (schema/long0 (:retry-after-sec opts) default-status-retry-after-sec)
    :buckets {}
    :diagnostics {:rate-limited 0}}))

(defn check-status-rate-limit
  "Evaluates the sliding-window rate limit for `ip` at `now-ms`.
   Returns `{:allowed? bool :retry-after-sec int :remaining int :state new-state :diagnose diag-or-nil}`."
  [state ip now-ms]
  (let [st (or state (init-status-rate-limiter))
        limit (schema/long0 (:limit st) default-status-rate-limit)
        window-ms (schema/long0 (:window-ms st) default-status-window-ms)
        retry-sec (schema/long0 (:retry-after-sec st) default-status-retry-after-sec)
        now (schema/long0 now-ms)
        norm-ip (if (schema/non-blank-str? ip) (str/trim ip) "unknown")
        cutoff (- now window-ms)
        prev-ts (get-in st [:buckets norm-ip] [])
        active-ts (filterv #(> (long %) cutoff) prev-ts)]
    (if (>= (count active-ts) limit)
      (let [diag {:fx/type :fx/diagnose
                  :reason :status-rate-limited
                  :ip norm-ip
                  :limit limit
                  :window-ms window-ms
                  :retry-after-sec retry-sec
                  :now-ms now}
            next-st (-> st
                        (assoc-in [:buckets norm-ip] active-ts)
                        (update-in [:diagnostics :rate-limited] schema/inc0))]
        {:allowed? false
         :retry-after-sec retry-sec
         :remaining 0
         :state next-st
         :diagnose diag})
      (let [next-ts (conj active-ts now)
            next-st (assoc-in st [:buckets norm-ip] next-ts)]
        {:allowed? true
         :retry-after-sec retry-sec
         :remaining (max 0 (- limit (count next-ts)))
         :state next-st
         :diagnose nil}))))

;; =============================================================================
;; Part III: Core Observability Engine & Privacy-Preserving Digest/SLA
;; =============================================================================

;; =============================================================================
;; 1. P-OBS-1: Core Step Instrumentation (Pure Sans-IO)
;; =============================================================================

(def level-rank
  "Ordered severity levels for observability records."
  {:debug 0
   :info 1
   :warn 2
   :error 3})

(def default-observability-config
  "Default configuration for P-OBS-1 core step instrumentation."
  {:enabled? true
   :default-level :info
   :step-levels {}
   :max-records-per-step 8
   :max-bytes-per-record 2048
   :sampling-rate 1.0
   :hmac-salt "bitecho-obs-v1"})

(defn level-enabled?
  "Returns true if `level` meets or exceeds `min-level`."
  [level min-level]
  (>= (long (get level-rank (keyword (or level :info)) 1))
      (long (get level-rank (keyword (or min-level :info)) 1))))

(defn estimate-record-bytes
  "Pure deterministic UTF-8 byte-size estimator for a record or structure."
  [x]
  (let [s (pr-str x)]
    (fressian/count-bytes (fressian/utf8->bytes s))))

(defn hash-source-id
  "Computes an HMAC-SHA256-equivalent keyed SHA-256 hex digest of `source-id` using `salt`.
   Published telemetry digests NEVER carry raw client IP addresses."
  ([source-id]
   (hash-source-id source-id (:hmac-salt default-observability-config)))
  ([source-id salt]
   (let [raw (str (or salt "bitecho-obs-v1") "|" (str/trim (str (or source-id "unknown"))))
         inner (crypto/sha256 (fressian/utf8->bytes raw))
         outer (crypto/sha256 (fressian/utf8->bytes (str (or salt "bitecho-obs-v1") "|hmac|" (fressian/bytes->hex inner))))]
     (str/lower-case (fressian/bytes->hex outer)))))

(defn- safe-truncate-str
  [s max-chars]
  (let [txt (str s)]
    (if (<= (count txt) max-chars)
      txt
      (subs txt 0 (max 0 max-chars)))))

(defn bounded-delta-summary
  "Pure bounded summary of state transition from `state-before` to `state-after`.
   Never throws on huge or adversarial state maps."
  ([state-before state-after]
   (bounded-delta-summary state-before state-after 512))
  ([state-before state-after max-bytes]
   (let [b (if (map? state-before) state-before {})
         a (if (map? state-after) state-after {})
         all-keys (into (set (keys b)) (keys a))
         changed (->> all-keys
                      (filter (fn [k] (not= (get b k) (get a k))))
                      (map #(if (keyword? %) (name %) (str %)))
                      sort
                      vec)
         cap-keys (vec (take 16 changed))
         head-before (long (or (:head-epoch b) (:epoch b) 0))
         head-after (long (or (:head-epoch a) (:epoch a) 0))
         fin-before (long (or (:finalized-epoch b) (:epoch b) 0))
         fin-after (long (or (:finalized-epoch a) (:epoch a) 0))
         summary {:changed-keys cap-keys
                  :changed-count (count changed)
                  :head-epoch-delta (- head-after head-before)
                  :finalized-epoch-delta (- fin-after fin-before)}]
     (if (<= (estimate-record-bytes summary) (long (or max-bytes 512)))
       summary
       {:changed-count (count changed)
        :head-epoch-delta (- head-after head-before)
        :finalized-epoch-delta (- fin-after fin-before)
        :truncated? true}))))

(defn- enforce-record-byte-budget
  [rec max-bytes]
  (let [budget (max 128 (long (or max-bytes 2048)))]
    (if (<= (estimate-record-bytes rec) budget)
      rec
      (let [r1 (assoc rec :data {:truncated? true} :truncated? true)]
        (if (<= (estimate-record-bytes r1) budget)
          r1
          (let [r2 (assoc r1 :delta-summary {:truncated? true})]
            (if (<= (estimate-record-bytes r2) budget)
              r2
              {:schema "bitecho-obs-record-v1"
               :node-id (safe-truncate-str (:node-id rec) 24)
               :seq (:seq rec)
               :step (:step rec)
               :level (:level rec)
               :head-epoch (:head-epoch rec)
               :finalized-epoch (:finalized-epoch rec)
               :duration-ms (:duration-ms rec)
               :truncated? true})))))))

(defn decide-log-record
  "Pure P-OBS-1 decision function:
   `(decide-log-record state-before state-after timing-ms config) -> record-or-nil`.
   Deterministic, side-effect-free, and strictly bounded by `:max-bytes-per-record`."
  [state-before state-after timing-ms config]
  (let [cfg (merge default-observability-config (when (map? config) config))]
    (when (true? (:enabled? cfg))
      (let [step (keyword (or (:step cfg) :step))
            level (keyword (or (:level cfg) :info))
            min-level (or (get-in cfg [:step-levels step])
                          (:default-level cfg)
                          :info)]
        (when (level-enabled? level min-level)
          (let [st-a (if (map? state-after) state-after {})
                st-b (if (map? state-before) state-before {})
                node-id (str (or (:node-id cfg) (:node-id st-a) (:node-id st-b) "unknown"))
                seq-num (schema/long0 (:seq cfg) 1)
                head-ep (long (or (:head-epoch st-a) (:epoch st-a) (:head-epoch st-b) (:epoch st-b) 0))
                fin-ep (long (or (:finalized-epoch st-a) (:finalized-epoch st-b) head-ep))
                max-bytes (schema/long0 (:max-bytes-per-record cfg) 2048)
                delta (bounded-delta-summary st-b st-a (quot max-bytes 2))
                raw-rec {:schema "bitecho-obs-record-v1"
                         :node-id node-id
                         :seq seq-num
                         :head-epoch head-ep
                         :finalized-epoch fin-ep
                         :epoch head-ep
                         :step step
                         :level level
                         :duration-ms (max 0 (schema/long0 timing-ms))
                         :delta-summary delta
                         :data (if (map? (:data cfg)) (:data cfg) {})
                         :truncated? false}]
            (enforce-record-byte-budget raw-rec max-bytes)))))))

(defn wrap-step
  "Pure P-OBS-1 instrumentation wrapper around a Sans-IO `step-fn`:
   - Always returns the exact `:result` of `(step-fn state event)` unaltered.
   - Never throws an instrumentation error into the step.
   - Enforces `:max-records-per-step` and `:max-bytes-per-record`."
  [step-fn state event opts]
  (let [result (step-fn state event)
        cfg (merge default-observability-config (when (map? opts) opts))
        base-seq (schema/long0 (:seq cfg) 1)]
    (if-not (true? (:enabled? cfg))
      {:result result
       :records []
       :next-seq base-seq
       :obs-error nil}
      (try
        (let [state-after (cond
                            (and (map? result) (contains? result :state)) (:state result)
                            (and (vector? result) (seq result)) (first result)
                            (map? result) result
                            :else state)
              eff-count (count (when (map? result) (or (:effects result) (:fx result))))
              timing-ms (schema/long0 (:duration-ms cfg))
              rec (decide-log-record state state-after timing-ms
                                     (cond-> (assoc cfg :seq base-seq)
                                       (pos? eff-count) (assoc-in [:data :effects-count] eff-count)))
              extra (vec (or (:extra-records cfg) []))
              max-recs (max 1 (schema/long0 (:max-records-per-step cfg) 8))
              all-recs (cond-> []
                         rec (conj rec)
                         (seq extra) (into extra))
              capped (vec (take max-recs all-recs))
              dropped-cnt (max 0 (- (count all-recs) (count capped)))]
          {:result result
           :records capped
           :next-seq (+ base-seq (count capped))
           :dropped-records dropped-cnt
           :obs-error nil})
        (catch #?(:clj Exception :cljs :default) ex
          {:result result
           :records []
           :next-seq base-seq
           :obs-error {:fx/type :fx/diagnose
                       :reason :obs-instrumentation-error
                       :message (str ex)}})))))

;; =============================================================================
;; 2. P-OBS-2: Sequenced Sink Router, Crash-Context Ring Buffer & Disk Rotation
;; =============================================================================

(def default-crash-context-max-records
  "Maximum number of records retained in the P-OBS-2 crash-context ring buffer."
  64)
(def default-crash-context-max-bytes
  "Maximum byte budget (32 KiB) for the P-OBS-2 crash-context ring buffer."
  32768)
(def default-disk-file-bytes
  "Maximum bytes per rotated P-OBS-2 disk log file (10 MiB)."
  (* 10 1024 1024))
(def default-disk-max-files
  "Maximum number of rotated P-OBS-2 disk log files (5 files)."
  5)
(def default-disk-max-total-bytes
  "Maximum total bytes across rotated P-OBS-2 disk log files (50 MiB)."
  (* 50 1024 1024))
(def default-network-digest-max-bytes
  "Maximum byte budget per node for a P-OBS-4 published network telemetry digest (16 KiB)."
  16384)
(def default-network-publish-interval-ms
  "Default publish interval for P-OBS-4 network telemetry digests (60s)."
  60000)
(def default-max-frozen-ms
  "Wave 11B: Default maximum allowed time with unchanged `finalized-epoch` before opening a
   `:finalization-stall` interval (60s), ensuring joint `head == finalized` freezes are detected."
  60000)
(def default-daily-rollup-retention-days
  "Wave 11B: Default number of UTC days retained in per-node `:daily-rollups` (>= 35d for 30d SLA)."
  35)
(def ^:const utc-day-ms
  "Exact duration of a UTC day in milliseconds."
  86400000)

(defn- pad2
  [n]
  (let [v (long n)]
    (if (< v 10) (str "0" v) (str v))))

(defn- pad4
  [n]
  (let [v (long n)]
    (cond
      (< v 10) (str "000" v)
      (< v 100) (str "00" v)
      (< v 1000) (str "0" v)
      :else (str v))))

(defn epoch-ms->day-utc
  "Pure Sans-IO UTC calendar date converter (`epoch-ms -> \"YYYY-MM-DD\"`) using integer
   civil-from-days arithmetic (identical across JVM & CLJS, zero host timezone/locale drift)."
  [epoch-ms]
  (let [ms (max 0 (schema/long0 epoch-ms))
        z (+ (quot ms utc-day-ms) 719468)
        era (quot (if (>= z 0) z (- z 146096)) 146097)
        doe (- z (* era 146097))
        yoe (quot (+ (- doe (quot doe 1460))
                     (quot doe 36524)
                     (- (quot doe 146096)))
                  365)
        y (+ yoe (* era 400))
        doy (- doe (+ (* 365 yoe) (quot yoe 4) (- (quot yoe 100))))
        mp (quot (+ (* 5 doy) 2) 153)
        d (+ (- doy (quot (+ (* 153 mp) 2) 5)) 1)
        m (+ mp (if (< mp 10) 3 -9))
        yr (+ y (if (<= m 2) 1 0))]
    (str (pad4 yr) "-" (pad2 m) "-" (pad2 d))))

(defn observability-paths
  "Canonical P-OBS-2 / P-OBS-4 Blob+Pointer paths on the `bitecho.org/observability` subnet."
  [node-id]
  (let [nid (str/replace (str (or node-id "unknown")) #"[^a-zA-Z0-9._-]" "_")]
    {:subnet "bitecho.org/observability"
     :digest-path (str "telemetry/" nid "/digest.edn")
     :crash-context-path (str "telemetry/" nid "/crash-context.edn")
     :index-path "telemetry/index.edn"}))

(defn indexeddb-record-schema
  "Canonical browser IndexedDB record schema matching P-OBS-1 core records."
  [rec]
  {:schema "bitecho-obs-record-v1"
   :store "records"
   :db "bitecho-observability"
   :node-id (str (or (:node-id rec) "browser"))
   :seq (schema/long0 (:seq rec))
   :head-epoch (long (or (:head-epoch rec) (:epoch rec) 0))
   :finalized-epoch (long (or (:finalized-epoch rec) (:epoch rec) 0))
   :step (keyword (or (:step rec) :step))
   :level (keyword (or (:level rec) :info))
   :duration-ms (schema/long0 (:duration-ms rec))
   :delta-summary (or (:delta-summary rec) {})
   :data (or (:data rec) {})})

(defn append-crash-context
  "Appends `rec` to the bounded crash-context ring buffer (<= 64 records, <= 32 KiB)."
  ([ring-buf rec]
   (append-crash-context ring-buf rec default-crash-context-max-records default-crash-context-max-bytes))
  ([ring-buf rec max-records max-bytes]
   (let [capped-rec (enforce-record-byte-budget rec (min 1024 (quot max-bytes 2)))
         buf0 (conj (vec (or ring-buf [])) capped-rec)
         buf1 (if (> (count buf0) max-records)
                (subvec buf0 (- (count buf0) max-records))
                buf0)]
     (loop [b buf1]
       (if (or (<= (count b) 1)
               (<= (estimate-record-bytes b) max-bytes))
         b
         (recur (subvec b 1)))))))

(defn plan-disk-rotation
  "Pure P-OBS-2 disk rotation policy enforcing the 50 MiB total cap (5 x 10 MiB files)."
  [disk-state record-bytes]
  (let [file-cap (schema/long0 (:file-size-bytes disk-state) default-disk-file-bytes)
        max-files (schema/long0 (:max-files disk-state) default-disk-max-files)
        total-cap (schema/long0 (:max-bytes disk-state) default-disk-max-total-bytes)
        rec-b (max 0 (schema/long0 record-bytes))
        files (vec (or (:files disk-state) []))
        active-b (schema/long0 (:active-bytes disk-state))
        next-active (+ active-b rec-b)]
    (if (< next-active file-cap)
      (let [cur-total (reduce + 0 (conj (map :bytes files) next-active))]
        (assoc disk-state
               :active-bytes next-active
               :total-bytes (min total-cap cur-total)
               :rotated? false))
      (let [next-idx (inc (schema/long0 (:rotation-seq disk-state)))
            rotated-files (conj files {:file (str "obs-" next-idx ".log")
                                       :bytes (min file-cap next-active)})
            trimmed (if (> (count rotated-files) max-files)
                      (subvec rotated-files (- (count rotated-files) max-files))
                      rotated-files)
            total-b (reduce + 0 (map :bytes trimmed))]
        (assoc disk-state
               :files trimmed
               :active-bytes 0
               :rotation-seq next-idx
               :total-bytes (min total-cap total-b)
               :rotated? true)))))

(defn init-sink-router
  "Initializes single-authority P-OBS-2 sink router state (`Rule 4`)."
  [{:keys [node-id disk-enabled? network-enabled? indexeddb-enabled?]}]
  {:node-id (str (or node-id "unknown"))
   :next-seq 1
   :sinks {:disk {:enabled? (if (some? disk-enabled?) (boolean disk-enabled?) true)
                  :healthy? true
                  :max-bytes default-disk-max-total-bytes
                  :file-size-bytes default-disk-file-bytes
                  :max-files default-disk-max-files
                  :active-bytes 0
                  :total-bytes 0
                  :files []
                  :last-seq 0
                  :seq-gaps []}
           :network {:enabled? (if (some? network-enabled?) (boolean network-enabled?) true)
                     :healthy? true
                     :subnet "bitecho.org/observability"
                     :max-digest-bytes default-network-digest-max-bytes
                     :interval-ms default-network-publish-interval-ms
                     :last-seq 0
                     :seq-gaps []}
           :indexeddb {:enabled? (boolean indexeddb-enabled?)
                       :healthy? true
                       :db-name "bitecho-observability"
                       :store-name "records"
                       :max-records 4096
                       :last-seq 0
                       :seq-gaps []}}
   :crash-context []
   :dropped 0
   :diagnostics {}})

(defn route-records
  "Pure P-OBS-2 sink router transition:
   `(route-records router-state records sink-outcomes) -> [new-router-state effects]`.
   - Stamps monotonic `:seq` on each record at write time.
   - Appends to bounded crash-context ring buffer.
   - Isolates per-sink failures (`:disk-full`, `:network-unreachable`, `:indexeddb-quota-exceeded`):
     records seq gaps, emits counted `:diagnose` to surviving sinks, and never blocks core."
  [router-state records sink-outcomes]
  (let [outcomes (or sink-outcomes {})
        start-seq (long (:next-seq router-state 1))
        stamped (vec (map-indexed (fn [idx r]
                                    (assoc r
                                           :schema "bitecho-obs-record-v1"
                                           :node-id (or (:node-id r) (:node-id router-state))
                                           :seq (+ start-seq idx)))
                                  records))
        end-seq (+ start-seq (count stamped))
        new-crash-ctx (reduce append-crash-context (:crash-context router-state []) stamped)
        enabled-sinks (filterv (fn [k] (true? (get-in router-state [:sinks k :enabled?])))
                               [:disk :network :indexeddb])]
    (if (empty? stamped)
      [router-state []]
      (let [first-seq (:seq (first stamped))
            last-written-seq (:seq (peek stamped))
            batch-bytes (reduce + 0 (map estimate-record-bytes stamped))
            {:keys [sinks diagnostics dropped effects]}
            (reduce
             (fn [acc sink-kw]
               (let [outcome (get outcomes sink-kw {:ok? true})
                     s-state (get-in acc [:sinks sink-kw])]
                 (if (true? (:ok? outcome))
                   (let [prev-seq (long (:last-seq s-state 0))
                         gap? (> first-seq (inc prev-seq))
                         s1 (cond-> (assoc s-state :healthy? true :last-seq last-written-seq)
                              gap? (update :seq-gaps conj {:from (inc prev-seq) :to (dec first-seq)})
                              (= sink-kw :disk) (plan-disk-rotation batch-bytes))]
                     (-> acc
                         (assoc-in [:sinks sink-kw] s1)
                         (update :effects conj {:fx/type :fx/emit :op :sink
                                                :sink sink-kw
                                                :records (if (= sink-kw :indexeddb)
                                                           (mapv indexeddb-record-schema stamped)
                                                           stamped)})))
                   (let [cause (or (:error outcome) :sink-write-failed)
                         diag {:fx/type :fx/diagnose
                               :reason :sink-write-failed
                               :sink sink-kw
                               :cause cause
                               :skipped-seq-from first-seq
                               :skipped-seq-to last-written-seq}
                         s1 (-> s-state
                                (assoc :healthy? false :last-error cause)
                                (update :seq-gaps conj {:from first-seq :to last-written-seq :cause cause}))]
                     (-> acc
                         (assoc-in [:sinks sink-kw] s1)
                         (update :dropped + (count stamped))
                         (update-in [:diagnostics :sink-write-failed] schema/inc0)
                         (update :effects conj diag))))))
             {:sinks (:sinks router-state)
              :diagnostics (:diagnostics router-state {})
              :dropped (long (:dropped router-state 0))
              :effects []}
             enabled-sinks)]
        [(assoc router-state
                :next-seq end-seq
                :sinks sinks
                :crash-context new-crash-ctx
                :dropped dropped
                :diagnostics diagnostics)
         effects]))))

;; =============================================================================
;; 3. P-OBS-3: Host & Service Collector Schema Constructors
;; =============================================================================

(defn collect-nodejs-runtime
  "Builds a P-OBS-3 Node.js runtime telemetry record."
  [{:keys [node-id rss-bytes heap-used-bytes heap-total-bytes external-bytes event-loop-lag-ms gc-pause-ms]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :nodejs-runtime
   :node-id (str (or node-id "unknown"))
   :rss-bytes (schema/long0 rss-bytes)
   :heap-used-bytes (schema/long0 heap-used-bytes)
   :heap-total-bytes (schema/long0 heap-total-bytes)
   :external-bytes (schema/long0 external-bytes)
   :event-loop-lag-ms (double (or event-loop-lag-ms 0.0))
   :gc-pause-ms (double (or gc-pause-ms 0.0))})

(defn collect-relay-metric
  "Builds a P-OBS-3 relay service telemetry record."
  [{:keys [node-id poll-queue-depth fanout-count active-waiters dropped]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :relay
   :node-id (str (or node-id "unknown"))
   :poll-queue-depth (schema/long0 poll-queue-depth)
   :fanout-count (schema/long0 fanout-count)
   :active-waiters (schema/long0 active-waiters)
   :dropped (schema/long0 dropped)})

(defn collect-supervisor-event
  "Builds a P-OBS-3 / P-OBS-4 supervisor lifecycle record carrying preserved crash-context."
  [{:keys [node-id event exit-code signal cause crash-context]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :supervisor
   :node-id (str (or node-id "unknown"))
   :event (keyword (or event :respawn))
   :exit-code (when (some? exit-code) (long exit-code))
   :signal (when signal (str signal))
   :cause (keyword (or cause :unknown))
   :crash-context-count (count (or crash-context []))
   :crash-context (vec (take default-crash-context-max-records (or crash-context [])))})

;; =============================================================================
;; 4. P-OBS-4: Published Telemetry Digest & Pure Six-Nines SLA Accountant
;; =============================================================================

(def ^:private forbidden-raw-ip-keys
  #{:client-ip :source-ip :remote-addr :ip :raw-ip
    "client_ip" "source_ip" "remote_addr" "ip" "raw_ip"})

(defn strip-raw-ip-fields
  "Recursively strips any raw client IP keys from maps before network digest publication."
  [x]
  (cond
    (map? x) (into {}
                   (keep (fn [[k v]]
                           (when-not (contains? forbidden-raw-ip-keys k)
                             [k (strip-raw-ip-fields v)])))
                   x)
    (vector? x) (mapv strip-raw-ip-fields x)
    (sequential? x) (mapv strip-raw-ip-fields x)
    :else x))

(defn build-telemetry-digest
  "Builds a privacy-preserving P-OBS-4 published telemetry digest (<= 16 KiB).
   Explicitly names BOTH `:head-epoch` and `:finalized-epoch`, computes `:epoch-finality-gap`,
   includes `:version` / `:bundle-sha256` / `:daily-rollups` (<= 35d bounded), and strips raw IPs."
  [{:keys [node-id version bundle-sha256 uptime-ms restart-count restart-causes
           head-epoch finalized-epoch attest-root service-counters defense-counters
           crash-context-cid downtime-events daily-rollups runtime-summary]}]
  (let [head (schema/long0 head-epoch)
        fin (schema/long0 finalized-epoch)
        gap (if (and (pos? head) (pos? fin)) (max 0 (- head fin)) 0)
        clean-rollups (when (seq daily-rollups)
                        (->> (strip-raw-ip-fields daily-rollups)
                             (filter #(and (map? %) (string? (:day-utc %))))
                             (sort-by :day-utc)
                             (take-last default-daily-rollup-retention-days)
                             vec))
        base (cond-> {:schema "bitecho-telemetry-digest-v1"
                      :subnet "bitecho.org/observability"
                      :node-id (str (or node-id "unknown"))
                      :uptime-ms (max 0 (schema/long0 uptime-ms))
                      :restart-count (max 0 (schema/long0 restart-count))
                      :restart-causes (vec (take 16 (or restart-causes [])))
                      :head-epoch head
                      :finalized-epoch fin
                      :epoch-finality-gap gap
                      :attest-root (when attest-root (str attest-root))
                      :service-counters (strip-raw-ip-fields (or service-counters {}))
                      :defense-counters (strip-raw-ip-fields (or defense-counters {}))
                      :runtime-summary (strip-raw-ip-fields (or runtime-summary {}))
                      :crash-context-cid (when crash-context-cid (str crash-context-cid))
                      :downtime-events (vec (take 64 (strip-raw-ip-fields (or downtime-events []))))}
               version (assoc :version (str version))
               bundle-sha256 (assoc :bundle-sha256 (str bundle-sha256))
               (seq clean-rollups) (assoc :daily-rollups clean-rollups))]
    (if (<= (estimate-record-bytes base) default-network-digest-max-bytes)
      base
      (let [t1 (assoc base
                      :service-counters {:truncated? true}
                      :runtime-summary {:truncated? true}
                      :truncated? true)]
        (if (<= (estimate-record-bytes t1) default-network-digest-max-bytes)
          t1
          (assoc t1 :downtime-events (vec (take-last 16 (:downtime-events t1)))))))))

(def deploy-attributable-causes
  "Restart/downtime causes attributable to planned deployments rather than service faults."
  #{:planned-deploy :unified-rollout :pointer-update :kexec-reboot :rolling-upgrade})

(defn p99-ms
  "Pure P99 percentile over a numeric sample collection (returns 0.0 when empty)."
  [samples]
  (let [v (vec (sort (keep #(when (number? %) (double %)) samples)))
        n (count v)]
    (if (zero? n)
      0.0
      (let [idx (min (dec n) (max 0 (dec (long (platform/ceil (* 0.99 (double n)))))))]
        (nth v idx)))))

(defn compute-heap-slope-bytes-per-min
  "Pure linear heap slope (bytes/minute) between earliest and latest `{:ts-ms :heap-used}` samples."
  [samples]
  (let [valid (vec (sort-by :ts-ms (filter #(and (number? (:ts-ms %)) (number? (:heap-used %))) samples)))]
    (if (< (count valid) 2)
      0.0
      (let [first-s (first valid)
            last-s (peek valid)
            dt-ms (- (double (:ts-ms last-s)) (double (:ts-ms first-s)))]
        (if (<= dt-ms 0.0)
          0.0
          (* (/ (- (double (:heap-used last-s)) (double (:heap-used first-s))) dt-ms) 60000.0))))))

(defn- clamp-interval
  [ev win-start now-ts]
  (let [s0 (long (or (:started-ms ev) (:start-ms ev) 0))
        e0 (long (or (:ended-ms ev) (:end-ms ev) (+ s0 (schema/long0 (:duration-ms ev)))))
        s (if win-start (max s0 win-start) s0)
        e (if now-ts (min e0 now-ts) e0)]
    (when (> e s)
      {:node-id (str (or (:node-id ev) "unknown"))
       :start-ms s
       :end-ms e
       :cause (keyword (or (:cause ev) :unknown))})))

(defn- merge-intervals
  "Pure sweepline union over `{:start-ms :end-ms :cause :slo}` intervals."
  [intervals]
  (let [sorted (sort-by (juxt :start-ms :end-ms) (filter #(> (:end-ms %) (:start-ms %)) intervals))]
    (reduce (fn [acc iv]
              (if (empty? acc)
                [iv]
                (let [prev (peek acc)]
                  (if (<= (:start-ms iv) (:end-ms prev))
                    (let [causes (into (set (or (:causes prev) [(:cause prev)]))
                                       (or (:causes iv) [(:cause iv)]))
                          slos (into (set (or (:slos prev) [(:slo prev)]))
                                     (or (:slos iv) [(:slo iv)]))
                          cause (if (every? deploy-attributable-causes causes) :planned-deploy :unplanned)]
                      (conj (pop acc)
                            {:start-ms (:start-ms prev)
                             :end-ms (max (:end-ms prev) (:end-ms iv))
                             :cause cause
                             :causes causes
                             :slo (if (= 1 (count slos)) (first slos) :multi)
                             :slos slos}))
                    (conj acc iv)))))
            []
            sorted)))

(defn- overlap-threshold-intervals
  "Sweepline emitting maximal intervals where >= `min-concurrent` distinct nodes are simultaneously down."
  [node-intervals min-concurrent slo-tag]
  (if (or (empty? node-intervals) (<= min-concurrent 0))
    []
    (let [points (sort-by (juxt :t :delta)
                          (mapcat (fn [iv]
                                    [{:t (:start-ms iv) :delta 1 :node (:node-id iv) :cause (:cause iv)}
                                     {:t (:end-ms iv) :delta -1 :node (:node-id iv) :cause (:cause iv)}])
                                  node-intervals))]
      (loop [pts points
             active-counts {}
             active-causes {}
             open-start nil
             open-causes #{}
             out []]
        (if (empty? pts)
          out
          (let [t (:t (first pts))
                [batch rest-pts] (split-with #(= t (:t %)) pts)
                [next-counts next-causes]
                (reduce (fn [[ac cs] {:keys [delta node cause]}]
                          (let [prev-c (long (get ac node 0))
                                new-c (+ prev-c delta)]
                            (if (pos? new-c)
                              [(assoc ac node new-c) (update cs node (fnil conj #{}) cause)]
                              [(dissoc ac node) (dissoc cs node)])))
                        [active-counts active-causes]
                        batch)
                now-down (count next-counts)
                cur-causes (into #{} (mapcat identity) (vals next-causes))]
            (cond
              (and (nil? open-start) (>= now-down min-concurrent))
              (recur rest-pts next-counts next-causes t cur-causes out)

              (and (some? open-start) (< now-down min-concurrent))
              (let [all-c (into open-causes cur-causes)
                    c (if (and (seq all-c) (every? deploy-attributable-causes all-c)) :planned-deploy :unplanned)]
                (recur rest-pts next-counts next-causes nil #{}
                       (if (> t open-start)
                         (conj out {:start-ms open-start :end-ms t :duration-ms (- t open-start) :cause c :slo slo-tag})
                         out)))

              (some? open-start)
              (recur rest-pts next-counts next-causes open-start (into open-causes cur-causes) out)

              :else
              (recur rest-pts next-counts next-causes nil #{} out))))))))

(defn compute-six-nines-sla
  "Pure P-OBS-4 / D39.6 six-nines SLA accountant over published telemetry digests.
   Computes true cluster/service-level availability via interval-sweepline Union-of-Breach-Intervals
   across three user-facing SLOs:
   1. Consensus quorum breach (`< 4/6` validators healthy simultaneously, i.e. >= 3 overlapping down)
   2. Consensus finalization stall (`:finalization-stall` intervals or live `head - finalized > 10`)
   3. Edge ingress outage (`< 1/3` infra nodes `ns1..ns3` serving simultaneously, i.e. all 3 down)
   Publishes auditable `:breach-intervals`, split `:consensus-availability` / `:edge-availability`,
   fixed-denominator `:per-node-fleet-availability` (`N * window-ms`), `:error-budget-remaining-ms`,
   and `:version-converged?`."
  [digests {:keys [window-ms now-ms quorum-loss-threshold edge-outage-threshold]}]
  (let [win-ms (max 1 (long (or window-ms 86400000)))
        now-ts (when (some? now-ms) (long now-ms))
        win-start (when now-ts (- now-ts win-ms))
        raw-events (mapcat (fn [d]
                             (let [nid (str (or (:node-id d) "unknown"))]
                               (map #(assoc % :node-id (or (:node-id %) nid))
                                    (or (:downtime-events d) []))))
                           digests)
        all-events (if win-start
                     (filter (fn [ev]
                               (let [ended (schema/kget ev :ended-ms :started-ms)]
                                 (or (nil? ended) (>= (long ended) win-start))))
                             raw-events)
                     raw-events)
        ;; Per-node diagnostic totals (kept for fleet churn visibility)
        deploy-ms (reduce + 0 (map #(schema/long0 (:duration-ms %))
                                   (filter #(contains? deploy-attributable-causes (keyword (:cause %)))
                                           all-events)))
        node-service-ms (reduce + 0 (map #(schema/long0 (:duration-ms %))
                                         (remove #(contains? deploy-attributable-causes (keyword (:cause %)))
                                                 all-events)))
        unexplained (count (filter #(or (nil? (:cause %)) (= :unknown (keyword (:cause %)))) all-events))
        ;; Sweepline cluster breach intervals
        clamped (keep #(clamp-interval % win-start now-ts) all-events)
        stall-ivs (map #(assoc % :slo :finalization-stall :duration-ms (- (:end-ms %) (:start-ms %)))
                       (filter #(= :finalization-stall (:cause %)) clamped))
        node-down-ivs (remove #(= :finalization-stall (:cause %)) clamped)
        edge-down-ivs (filter #(str/starts-with? (str (:node-id %)) "ns") node-down-ivs)
        node-count (max 1 (count digests))
        q-thresh (long (or quorum-loss-threshold (if (>= node-count 4) 3 1)))
        e-thresh (long (or edge-outage-threshold 3))
        quorum-breaches (overlap-threshold-intervals node-down-ivs q-thresh :quorum-loss)
        stall-breaches (overlap-threshold-intervals stall-ivs q-thresh :finalization-stall)
        edge-breaches (overlap-threshold-intervals edge-down-ivs e-thresh :edge-outage)
        consensus-union (merge-intervals (concat quorum-breaches stall-breaches))
        edge-union (merge-intervals edge-breaches)
        cluster-union (merge-intervals (concat consensus-union edge-union))
        sum-ms (fn [ivs] (reduce + 0 (map #(- (:end-ms %) (:start-ms %)) ivs)))
        consensus-breach-ms (min win-ms (sum-ms consensus-union))
        edge-breach-ms (min win-ms (sum-ms edge-union))
        ;; Fallback to node-service-ms only when legacy events lack timestamps (duration-only fixtures)
        has-timestamps? (some #(or (:started-ms %) (:start-ms %)) all-events)
        service-breach-union (remove #(= :planned-deploy (:cause %)) cluster-union)
        cluster-breach-ms (if (or has-timestamps? (empty? all-events))
                            (min win-ms (sum-ms cluster-union))
                            (min win-ms node-service-ms))
        service-breach-ms (if (or has-timestamps? (empty? all-events))
                            (min win-ms (sum-ms service-breach-union))
                            (min win-ms node-service-ms))
        svc-avail (max 0.0 (- 1.0 (/ (double service-breach-ms) (double win-ms))))
        consensus-avail (max 0.0 (- 1.0 (/ (double consensus-breach-ms) (double win-ms))))
        edge-avail (max 0.0 (- 1.0 (/ (double edge-breach-ms) (double win-ms))))
        fleet-avail (max 0.0 (- 1.0 (/ (double (+ deploy-ms node-service-ms))
                                       (double (* node-count win-ms)))))
        tot-avail (max 0.0 (- 1.0 (/ (double (+ deploy-ms node-service-ms)) (double win-ms))))
        budget-ms (* 0.000001 (double win-ms))
        budget-rem-ms (- budget-ms (double service-breach-ms))
        head-max (if (seq digests) (apply max (map #(schema/long0 (:head-epoch %)) digests)) 0)
        fin-max (if (seq digests) (apply max (map #(schema/long0 (:finalized-epoch %)) digests)) 0)
        max-fin-lag (if (seq digests)
                      (apply max (map (fn [d]
                                        (let [h (schema/long0 (:head-epoch d))
                                              f (schema/long0 (:finalized-epoch d))]
                                          (if (and (pos? h) (pos? f)) (max 0 (- h f)) 0)))
                                      digests))
                      0)
        nodes-reporting (vec (sort (distinct (keep :node-id digests))))
        versions (vec (sort-by (juxt #(str (:version %)) #(str (:bundle-sha256 %)))
                               (distinct (keep (fn [d]
                                                 (when (schema/kget d :version :bundle-sha256)
                                                   {:version (:version d) :bundle-sha256 (:bundle-sha256 d)}))
                                               digests))))
        version-converged? (<= (count versions) 1)
        pub-intervals (mapv (fn [iv]
                              {:start-ms (:start-ms iv)
                               :end-ms (:end-ms iv)
                               :duration-ms (- (:end-ms iv) (:start-ms iv))
                               :cause (:cause iv)
                               :slo (:slo iv)})
                            (take 64 cluster-union))]
    (cond-> {:schema "bitecho-sla-report-v1"
             :window-ms win-ms
             :digest-count (count digests)
             :nodes-reporting nodes-reporting
             :cluster-breach-ms cluster-breach-ms
             :consensus-breach-ms consensus-breach-ms
             :edge-breach-ms edge-breach-ms
             :deploy-downtime-ms deploy-ms
             :node-service-downtime-ms node-service-ms
             :service-downtime-ms service-breach-ms
             :total-downtime-ms (+ deploy-ms node-service-ms)
             :service-availability svc-avail
             :consensus-availability consensus-avail
             :edge-availability edge-avail
             :per-node-fleet-availability fleet-avail
             :total-availability tot-avail
             :error-budget-ms budget-ms
             :error-budget-remaining-ms budget-rem-ms
             :six-nines-met? (>= svc-avail 0.999999)
             :breach-intervals pub-intervals
             :unexplained-restarts unexplained
             :head-epoch-max head-max
             :finalized-epoch-max fin-max
             :max-finalization-lag-epochs max-fin-lag
             :version-converged? version-converged?
             :versions-reporting versions}
      now-ts (assoc :computed-at-ms now-ts :window-start-ms win-start))))

(defn- bounded-tail
  [coll max-n]
  (let [v (vec (or coll []))]
    (if (> (count v) max-n)
      (subvec v (- (count v) max-n))
      v)))

(defn record-daily-sla-rollup
  "Wave 11B: Pure bounded UTC-day SLA rollup accumulator matching the locked `Nexus 2325` / 11C
   contract (`:day-utc`, `:observed-ms`, `:stall-ms`, `:deploy-ms`, `:crash-ms`, `:stall-count`,
   `:max-stall-ms`, `:first-sample-ms`, `:last-sample-ms`). Retains up to `max-days` (default 35)
   most recent UTC days sorted ascending by `:day-utc`."
  [rollups {:keys [now-ms dt-ms stalled? stall-closed-duration-ms restart-cause restart-duration-ms max-days]}]
  (let [ts (max 0 (schema/long0 now-ms))
        day (epoch-ms->day-utc ts)
        cap (max 1 (long (or max-days default-daily-rollup-retention-days)))
        dt (max 0 (min 120000 (schema/long0 dt-ms)))
        r-dur (max 0 (min utc-day-ms (schema/long0 restart-duration-ms)))
        r-cause (when restart-cause (keyword restart-cause))
        deploy-add (if (and (pos? r-dur) (contains? deploy-attributable-causes r-cause)) r-dur 0)
        crash-add (if (and (pos? r-dur) (not (contains? deploy-attributable-causes r-cause))) r-dur 0)
        stall-add (if stalled? dt 0)
        closed-dur (when (some? stall-closed-duration-ms) (max 0 (long stall-closed-duration-ms)))
        by-day (reduce (fn [m r]
                         (if (and (map? r) (string? (:day-utc r)))
                           (assoc m (:day-utc r) r)
                           m))
                       {}
                       (or rollups []))
        prev (get by-day day)
        first-ms (if prev (min (schema/long0 (:first-sample-ms prev) ts) ts) ts)
        last-ms (if prev (max (schema/long0 (:last-sample-ms prev) ts) ts) ts)
        obs-ms (min utc-day-ms (+ (schema/long0 (:observed-ms prev)) dt))
        stall-ms (min utc-day-ms (+ (schema/long0 (:stall-ms prev)) stall-add))
        deploy-ms (min utc-day-ms (+ (schema/long0 (:deploy-ms prev)) deploy-add))
        crash-ms (min utc-day-ms (+ (schema/long0 (:crash-ms prev)) crash-add))
        stall-cnt (+ (schema/long0 (:stall-count prev)) (if (some? closed-dur) 1 0))
        max-stall (max (schema/long0 (:max-stall-ms prev)) (schema/long0 closed-dur))
        updated {:day-utc day
                 :observed-ms obs-ms
                 :stall-ms stall-ms
                 :deploy-ms deploy-ms
                 :crash-ms crash-ms
                 :stall-count stall-cnt
                 :max-stall-ms max-stall
                 :first-sample-ms first-ms
                 :last-sample-ms last-ms}
        sorted (vec (sort-by :day-utc (vals (assoc by-day day updated))))]
    (bounded-tail sorted cap)))

(defn record-startup-event
  "Pure D39.5 / Wave 11B telemetry lifecycle transition on node startup.
   Classifies restarts as planned (`:clean-shutdown-cause` or `:planned-deploy`) when a
   graceful shutdown marker was persisted prior to exit, or `:unplanned-crash` otherwise,
   and preserves/updates bounded 35-day `:daily-rollups` across restarts."
  [prev-ledger {:keys [node-id now-ms]}]
  (let [nid (str (or node-id (:node-id prev-ledger) "unknown"))
        ts (max 0 (schema/long0 now-ms))]
    (if-not (map? prev-ledger)
      {:schema "bitecho-telemetry-lifecycle-v1"
       :node-id nid
       :restart-count 0
       :restart-causes []
       :downtime-events []
       :daily-rollups []
       :last-heartbeat-ms ts
       :clean-shutdown-ms nil
       :clean-shutdown-cause nil
       :active-stall-started-ms nil}
      (let [clean-ms (:clean-shutdown-ms prev-ledger)
            planned? (some? clean-ms)
            cause (if planned?
                    (keyword (or (:clean-shutdown-cause prev-ledger) :planned-deploy))
                    :unplanned-crash)
            started-ms (long (or (if planned? clean-ms (:last-heartbeat-ms prev-ledger)) ts))
            dur-ms (max 0 (- ts started-ms))
            ev {:node-id nid
                :cause cause
                :started-ms started-ms
                :ended-ms ts
                :duration-ms dur-ms}
            prev-causes (or (:restart-causes prev-ledger) [])
            prev-events (or (:downtime-events prev-ledger) [])
            next-rollups (record-daily-sla-rollup (:daily-rollups prev-ledger)
                                                  {:now-ms ts
                                                   :dt-ms 0
                                                   :restart-cause cause
                                                   :restart-duration-ms dur-ms})]
        {:schema "bitecho-telemetry-lifecycle-v1"
         :node-id nid
         :restart-count (inc (max 0 (schema/long0 (:restart-count prev-ledger))))
         :restart-causes (bounded-tail (conj (vec prev-causes) cause) 16)
         :downtime-events (bounded-tail (conj (vec prev-events) ev) 64)
         :daily-rollups next-rollups
         :last-heartbeat-ms ts
         :clean-shutdown-ms nil
         :clean-shutdown-cause nil
         ;; BIP-019 S3: Preserve ongoing finalization stall across restarts so sla/latest.edn
         ;; records true end-to-end wall-clock stall duration until finalization advances.
         :active-stall-started-ms (:active-stall-started-ms prev-ledger)
         :last-finalized-epoch (:last-finalized-epoch prev-ledger)
         :last-finalized-advanced-ms (:last-finalized-advanced-ms prev-ledger)}))))

(defn record-shutdown-marker
  "Pure D39.5 transition on graceful shutdown (`SIGTERM`/`SIGINT`), marking the exit
   so the next startup classifies the restart as deploy-attributable rather than a crash."
  [ledger {:keys [now-ms cause]}]
  (let [ts (max 0 (schema/long0 now-ms))]
    (assoc (or ledger {})
           :clean-shutdown-ms ts
           :clean-shutdown-cause (keyword (or cause :planned-deploy))
           :last-heartbeat-ms ts)))

(defn record-stall-sample
  "Pure D39.5 / BIP-019 / Wave 11B heartbeat & consensus finalization-stall detector.
   Opens a `:finalization-stall` interval when `head-epoch - finalized-epoch > max-healthy-lag`
   (default 10) OR when `finalized-epoch` has not advanced for `>= eff-max-frozen-ms`
   (defaults to `default-max-frozen-ms` = 60s unless caller explicitly passes `:max-frozen-ms nil`),
   closes it into `:downtime-events` once finalization catches up, and updates bounded 35-day `:daily-rollups`."
  [ledger {:keys [node-id now-ms head-epoch finalized-epoch max-healthy-lag] :as opts}]
  (let [base (or ledger (record-startup-event nil {:node-id node-id :now-ms now-ms}))
        nid (str (or node-id (:node-id base) "unknown"))
        ts (max 0 (schema/long0 now-ms))
        prev-hb (schema/long0 (:last-heartbeat-ms base) ts)
        dt-ms (max 0 (min 120000 (- ts prev-hb)))
        head (schema/long0 head-epoch)
        fin (schema/long0 finalized-epoch)
        max-lag (max 1 (long (or max-healthy-lag 10)))
        eff-max-frozen (if (contains? opts :max-frozen-ms)
                         (:max-frozen-ms opts)
                         default-max-frozen-ms)
        prev-fin (:last-finalized-epoch base)
        prev-adv-ms (:last-finalized-advanced-ms base)
        fin-advanced? (and (pos? fin) (or (nil? prev-fin) (> fin (long prev-fin))))
        next-fin (if (pos? fin) fin prev-fin)
        next-adv-ms (cond
                      fin-advanced? ts
                      (some? prev-adv-ms) (long prev-adv-ms)
                      (pos? fin) ts
                      :else nil)
        frozen-stalled? (and (some? eff-max-frozen)
                             (pos? fin)
                             (not fin-advanced?)
                             (some? next-adv-ms)
                             (>= (- ts (long next-adv-ms)) (long eff-max-frozen)))
        lag-stalled? (and (pos? head) (pos? fin) (> (- head fin) max-lag))
        stalled? (or lag-stalled? frozen-stalled?)
        active-start (:active-stall-started-ms base)
        closing? (and (not stalled?) (some? active-start))
        closed-dur (when closing? (max 0 (- ts (long active-start))))
        next-rollups (record-daily-sla-rollup (:daily-rollups base)
                                              {:now-ms ts
                                               :dt-ms dt-ms
                                               :stalled? stalled?
                                               :stall-closed-duration-ms closed-dur})
        base' (assoc base
                     :last-heartbeat-ms ts
                     :last-finalized-epoch next-fin
                     :last-finalized-advanced-ms next-adv-ms
                     :daily-rollups next-rollups)]
    (cond
      (and stalled? (nil? active-start))
      (assoc base' :active-stall-started-ms ts)

      closing?
      (let [ev {:node-id nid
                :cause :finalization-stall
                :started-ms (long active-start)
                :ended-ms ts
                :duration-ms closed-dur}]
        (-> base'
            (assoc :active-stall-started-ms nil)
            (update :downtime-events #(bounded-tail (conj (vec (or % [])) ev) 64))))

      :else
      base')))

(defn effective-downtime-events
  "Returns all recorded `:downtime-events` plus an in-progress `:finalization-stall`
   event if a consensus stall is currently active at `now-ms`."
  [ledger now-ms]
  (let [events (vec (or (:downtime-events ledger) []))
        active-start (:active-stall-started-ms ledger)]
    (if (some? active-start)
      (let [ts (max (long active-start) (long (or now-ms active-start)))]
        (bounded-tail (conj events {:node-id (str (or (:node-id ledger) "unknown"))
                                    :cause :finalization-stall
                                    :started-ms (long active-start)
                                    :ended-ms ts
                                    :duration-ms (max 0 (- ts (long active-start)))
                                    :ongoing? true})
                      64))
      events)))

(defn- compute-window-rollup-sla
  [digests win-ms now-ts]
  (let [w-ms (max 1 (long win-ms))
        win-start (max 0 (- (long now-ts) w-ms))
        node-summaries
        (keep (fn [d]
                (let [rollups (or (:daily-rollups d) [])
                      slices (keep (fn [r]
                                     (let [r-start (schema/long0 (:first-sample-ms r))
                                           r-end (schema/long0 (:last-sample-ms r) r-start)
                                           r-obs (min utc-day-ms (max 0 (schema/long0 (:observed-ms r))))
                                           r-stall (min utc-day-ms (max 0 (schema/long0 (:stall-ms r))))
                                           r-dep (min utc-day-ms (max 0 (schema/long0 (:deploy-ms r))))
                                           r-crash (min utc-day-ms (max 0 (schema/long0 (:crash-ms r))))
                                           r-cnt (max 0 (schema/long0 (:stall-count r)))
                                           r-max (max 0 (schema/long0 (:max-stall-ms r)))
                                           lo (max r-start win-start)
                                           hi (min r-end (long now-ts))
                                           span (max 0 (- r-end r-start))
                                           ov (max 0 (- hi lo))]
                                       (cond
                                         (and (pos? span) (= ov span))
                                         {:obs r-obs :stall r-stall :deploy r-dep :crash r-crash :cnt r-cnt :max r-max}

                                         (pos? ov)
                                         (let [frac (min 1.0 (/ (double ov) (double span)))]
                                           {:obs (long (platform/round (* (double r-obs) frac)))
                                            :stall (long (platform/round (* (double r-stall) frac)))
                                            :deploy (long (platform/round (* (double r-dep) frac)))
                                            :crash (long (platform/round (* (double r-crash) frac)))
                                            :cnt r-cnt
                                            :max r-max})

                                         (and (zero? span) (<= win-start r-start (long now-ts)))
                                         {:obs (min r-obs w-ms) :stall r-stall :deploy r-dep :crash r-crash :cnt r-cnt :max r-max}

                                         :else nil)))
                                   rollups)]
                  (when (seq slices)
                    {:node-id (str (or (:node-id d) "unknown"))
                     :observed-ms (min w-ms (reduce + 0 (map :obs slices)))
                     :stall-ms (reduce + 0 (map :stall slices))
                     :deploy-ms (reduce + 0 (map :deploy slices))
                     :crash-ms (reduce + 0 (map :crash slices))
                     :stall-count (reduce + 0 (map :cnt slices))
                     :max-stall-ms (reduce max 0 (map :max slices))})))
              digests)
        n-rollups (count node-summaries)
        tot-obs (reduce + 0 (map :observed-ms node-summaries))
        tot-stall (reduce + 0 (map :stall-ms node-summaries))
        tot-deploy (reduce + 0 (map :deploy-ms node-summaries))
        tot-crash (reduce + 0 (map :crash-ms node-summaries))
        tot-unplanned (+ tot-stall tot-crash)
        expected-ms (* w-ms (max 1 (count digests)))
        cov (if (and (pos? expected-ms) (pos? tot-obs))
              (max 0.0 (min 1.0 (/ (double tot-obs) (double expected-ms))))
              0.0)
        avail (when (pos? tot-obs)
                (max 0.0 (min 1.0 (/ (double (max 0 (- tot-obs tot-unplanned)))
                                     (double tot-obs)))))]
    {:window-ms w-ms
     :window-start-ms win-start
     :computed-at-ms (long now-ts)
     :observed-ms tot-obs
     :expected-ms expected-ms
     :coverage-ratio cov
     :window-complete? (>= cov 0.95)
     :availability avail
     :unplanned-downtime-ms tot-unplanned
     :stall-ms tot-stall
     :deploy-ms tot-deploy
     :crash-ms tot-crash
     :stall-count (reduce + 0 (map :stall-count node-summaries))
     :max-stall-ms (reduce max 0 (map :max-stall-ms node-summaries))
     :nodes-with-rollups n-rollups}))

(defn compute-multi-window-sla
  "Wave 11B: Pure multi-window (`24h` / `7d` / `30d`) SLA summary over published digests'
   `:daily-rollups` with honest `:observed-ms` and `:coverage-ratio` (never inventing
   unobserved history; `:availability` is `nil` when `:observed-ms == 0`)."
  [digests {:keys [now-ms]}]
  (let [ts (schema/long0 now-ms)
        d-list (vec (or digests []))]
    {:computed-at-ms ts
     :digest-count (count d-list)
     :windows {:24h (compute-window-rollup-sla d-list utc-day-ms ts)
               :7d (compute-window-rollup-sla d-list (* 7 utc-day-ms) ts)
               :30d (compute-window-rollup-sla d-list (* 30 utc-day-ms) ts)}}))

(defn build-telemetry-index
  "Wave 11B: Builds a compact privacy-preserving `telemetry/index.edn` summary (<= 16 KiB,
   zero raw IPs) indexing every reporting fleet node's digest path, epochs, version, and
   retained `:daily-rollups` day count."
  [digests {:keys [now-ms subnet]}]
  (let [ts (schema/long0 now-ms)
        sub (str (or subnet "bitecho.org/infra"))
        entries (->> (or digests [])
                     (filter map?)
                     (map (fn [d]
                            (let [nid (str (or (:node-id d) "unknown"))
                                  paths (observability-paths nid)
                                  rollups (or (:daily-rollups d) [])]
                              (cond-> {:node-id nid
                                       :digest-path (:digest-path paths)
                                       :head-epoch (schema/long0 (:head-epoch d))
                                       :finalized-epoch (schema/long0 (:finalized-epoch d))
                                       :daily-rollup-days (count rollups)}
                                (:version d) (assoc :version (str (:version d)))
                                (:bundle-sha256 d) (assoc :bundle-sha256 (str (:bundle-sha256 d)))))))
                     (sort-by :node-id)
                     vec)]
    (strip-raw-ip-fields
     {:schema "bitecho-telemetry-index-v1"
      :subnet sub
      :computed-at-ms ts
      :node-count (count entries)
      :nodes entries})))

(defn prepare-telemetry-index-publication
  "Wave 11B: Pure builder for `bitecho.org/infra @ telemetry/index.edn` (`<= 16 KiB`, zero raw IPs)."
  [digests opts]
  (let [idx (build-telemetry-index digests opts)
        edn-str (pr-str idx)
        edn-bytes (fressian/utf8->bytes edn-str)]
    {:subnet (:subnet idx)
     :path "telemetry/index.edn"
     :index idx
     :edn-str edn-str
     :edn-bytes edn-bytes
     :byte-size (fressian/count-bytes edn-bytes)}))

(defn prepare-sla-publication
  "Pure D39.5 / Wave 11B rolling SLA report builder (`sla/latest.edn`) over published node digests,
   preserving all 24h six-nines sweepline fields and attaching honest `24h`/`7d`/`30d` `:windows`."
  [digests opts]
  (let [sla0 (compute-six-nines-sla digests opts)
        mw (compute-multi-window-sla digests opts)
        sla (assoc sla0 :windows (:windows mw))
        edn-str (pr-str sla)
        edn-bytes (fressian/utf8->bytes edn-str)]
    {:subnet "bitecho.org/infra"
     :path "sla/latest.edn"
     :sla sla
     :edn-str edn-str
     :edn-bytes edn-bytes
     :byte-size (fressian/count-bytes edn-bytes)}))

(def ^:const default-validator-snapshot-interval-ms "Nominal periodic validator snapshot interval (60s)." 60000)
(def ^:const default-elevated-snapshot-interval-ms "Elevated-pressure validator snapshot interval (120s)." 120000)
(def ^:const default-shedding-snapshot-interval-ms "Shedding-pressure validator snapshot interval (300s)." 300000)
(def ^:const max-validator-snapshot-interval-ms "Hard upper bound on validator snapshot backoff (600s)." 600000)
(def ^:const default-nominal-pointer-snapshot-debounce-ms "Nominal pointer snapshot trailing debounce (5s)." 5000)
(def ^:const default-elevated-pointer-snapshot-backoff-ms "Elevated-pressure pointer snapshot debounce (5s)." 5000)
(def ^:const default-shedding-pointer-snapshot-backoff-ms "Shedding-pressure pointer snapshot debounce (30s)." 30000)
(def ^:const max-pointer-snapshot-backoff-ms "Hard upper bound on pointer snapshot debounce (60s)." 60000)

(defn- normalize-pressure-tier
  [pressure-state]
  (let [kw (cond
             (keyword? pressure-state) pressure-state
             (string? pressure-state) (keyword (schema/lower-trim pressure-state))
             :else :nominal)]
    (if (contains? #{:nominal :elevated :shedding} kw) kw :nominal)))

(defn effective-validator-snapshot-interval-ms
  "Pure Wave 23A CPU self-preservation interval selector (nominal unchanged, monotonic & bounded)."
  [{:keys [min-interval-ms elevated-interval-ms shedding-interval-ms pressure-state]}]
  (let [base-ms (-> (long (or min-interval-ms default-validator-snapshot-interval-ms)) (max 1000) (min max-validator-snapshot-interval-ms))
        elev-ms (-> (long (or elevated-interval-ms default-elevated-snapshot-interval-ms)) (max base-ms) (min max-validator-snapshot-interval-ms))
        shed-ms (-> (long (or shedding-interval-ms default-shedding-snapshot-interval-ms)) (max elev-ms) (min max-validator-snapshot-interval-ms))]
    (case (normalize-pressure-tier pressure-state) :shedding shed-ms :elevated elev-ms base-ms)))

(defn decide-validator-snapshot-persistence
  "Pure Wave 23A + BIP-066 Wave 1 validator snapshot persistence decision (Rule 2 + Rule 5).
   Always persists on `force? true` or first save; skips when `current-epoch <= last-saved-epoch`;
   emits counted `:diagnose` on pressure backoff."
  [{:keys [force? last-saved-ms now-ms min-interval-ms pressure-state current-epoch last-saved-epoch] :as opts}]
  (let [tier (normalize-pressure-tier pressure-state)
        last-ms (schema/long0 last-saved-ms)
        base-ms (-> (long (or min-interval-ms default-validator-snapshot-interval-ms)) (max 1000) (min max-validator-snapshot-interval-ms))
        eff-ms (effective-validator-snapshot-interval-ms opts)
        elapsed (- (schema/long0 now-ms) last-ms)
        clean-epoch? (and (not force?)
                          (pos? last-ms)
                          (number? current-epoch)
                          (number? last-saved-epoch)
                          (<= (long current-epoch) (long last-saved-epoch)))
        persist? (if clean-epoch?
                   false
                   (or (boolean force?) (<= last-ms 0) (>= elapsed eff-ms)))
        backed-off? (and (not clean-epoch?) (not persist?) (not= tier :nominal) (>= elapsed base-ms))]
    {:persist? persist?
     :backed-off? backed-off?
     :clean-epoch? clean-epoch?
     :pressure-state tier
     :base-interval-ms base-ms
     :effective-interval-ms eff-ms
     :elapsed-ms elapsed
     :effects (if backed-off?
                [{:fx/type :fx/diagnose :reason :snapshot-encode-backoff-shedding
                  :pressure-state tier :elapsed-ms elapsed :base-interval-ms base-ms :effective-interval-ms eff-ms}]
                [])}))

(defn decide-pointer-snapshot-backoff
  "Pure Wave 23A + BIP-066 Wave 1 pointer snapshot trailing-debounce decision
   (`force?`/first save immediate; 5s nominal coalescing; bounded backoff under pressure)."
  [{:keys [force? last-saved-ms now-ms pressure-state nominal-interval-ms elevated-interval-ms shedding-interval-ms]}]
  (let [tier (normalize-pressure-tier pressure-state)
        last-ms (schema/long0 last-saved-ms)
        nom-ms (-> (long (or nominal-interval-ms default-nominal-pointer-snapshot-debounce-ms)) (max 0) (min max-pointer-snapshot-backoff-ms))
        elev-ms (-> (long (or elevated-interval-ms default-elevated-pointer-snapshot-backoff-ms)) (max 1000) (min max-pointer-snapshot-backoff-ms))
        shed-ms (-> (long (or shedding-interval-ms default-shedding-pointer-snapshot-backoff-ms)) (max elev-ms) (min max-pointer-snapshot-backoff-ms))
        eff-ms (case tier :shedding shed-ms :elevated elev-ms nom-ms)
        elapsed (max 0 (- (schema/long0 now-ms) last-ms))
        immediate? (or (boolean force?) (<= last-ms 0) (zero? eff-ms) (>= elapsed eff-ms))
        delay-ms (if immediate? 0 (max 1 (- eff-ms elapsed)))
        backed-off? (and (not immediate?) (not= tier :nominal))
        coalesced? (and (not immediate?) (= tier :nominal))]
    {:persist? immediate?
     :defer? (not immediate?)
     :backed-off? backed-off?
     :coalesced? coalesced?
     :pressure-state tier
     :effective-interval-ms eff-ms
     :delay-ms delay-ms
     :elapsed-ms elapsed
     :effects (cond
                backed-off?
                [{:fx/type :fx/diagnose :reason :pointer-snapshot-backoff-shedding
                  :pressure-state tier :elapsed-ms elapsed :delay-ms delay-ms :effective-interval-ms eff-ms}]
                coalesced?
                [{:fx/type :fx/diagnose :reason :pointer-snapshot-coalesced-nominal
                  :pressure-state tier :elapsed-ms elapsed :delay-ms delay-ms :effective-interval-ms eff-ms}]
                :else [])}))

(defn should-persist-validator-snapshot?
  "Pure throttle decision for validator snapshot persistence (`D38.1`, backed off under pressure in Wave 23A)."
  [opts]
  (:persist? (decide-validator-snapshot-persistence opts)))

(defn prepare-telemetry-publication
  "Pure P-OBS-4 publication builder: constructs a privacy-preserving `bitecho-telemetry-digest-v1`
   EDN payload (<= 16 KiB, zero raw IPs) along with its canonical `telemetry/<node-id>/digest.edn`
   path and UTF-8 bytes ready for Blob+Pointer publication."
  [opts]
  (let [digest (build-telemetry-digest opts)
        paths (observability-paths (:node-id digest))
        edn-str (pr-str digest)
        edn-bytes (fressian/utf8->bytes edn-str)]
    {:subnet (:subnet paths)
     :path (:digest-path paths)
     :digest digest
     :edn-str edn-str
     :edn-bytes edn-bytes
     :byte-size (fressian/count-bytes edn-bytes)}))

;; =============================================================================
;; Part IV: Encrypted Telemetry Archive & Bounded Range Reconstruction
;; =============================================================================

;; =============================================================================
;; 1. Constants & Bounds (`BIP-050 §3.1`)
;; =============================================================================

(def ^:const archive-schema-version
  "Canonical sealed telemetry snapshot schema."
  "bitecho.telemetry-snapshot/v1")

(def ^:const max-telemetry-pre-seal-bytes
  "Strict `<= 16 KiB` pre-seal serialized telemetry digest cap."
  16384)

(def ^:const max-range-snapshots
  "Maximum snapshots walked by a single bounded `reconstruct-range` call."
  256)

(def ^:const max-range-unsealed-bytes
  "Maximum cumulative plaintext bytes unsealed by a single `reconstruct-range` call (4 MiB)."
  4194304)

(def ^:const global-max-unsealed-bytes
  "Global cumulative plaintext ceiling across concurrent archival range sessions (16 MiB)."
  16777216)

(defn- fast-sha256-hex
  [bs]
  (platform/fast-bytes->hex (crypto/sha256 bs)))

(defn fast-merkle-branch-hash
  "Computes exact `pointer/merkle-branch-hash` (`0x01 || fressian([\"bitecho-merkle-branch-v1\" l r])`)
   for valid 64-hex lowercase child hashes without Fressian writer allocation overhead."
  [left-hash right-hash]
  (if-let [buf (platform/merkle-branch-162-bytes left-hash right-hash)]
    (fast-sha256-hex buf)
    (pointer/merkle-branch-hash left-hash right-hash)))

(defn- arch-fail
  ([code]
   (arch-fail code {}))
  ([code detail]
   {:ok? false
    :error code
    :effects [(merge {:fx/type :fx/diagnose
                      :code code
                      :phase :telemetry-archive
                      :last-error code
                      :dropped 1}
                     detail)]}))

(defn- snapshot-aad
  [norm-sub key-epoch ep-fin prev-cid]
  (fressian/encode-canonical
   ["bitecho-telemetry-snapshot-v1"
    norm-sub
    (long key-epoch)
    (long ep-fin)
    (if (some? prev-cid) (str/lower-case (str prev-cid)) "")]))

;; =============================================================================
;; 2. Redaction, Suite-v2 DEK Wrapping & Sealing (`P-OBS-4`)
;; =============================================================================

(defn seal-telemetry-snapshot
  "Purely redacts and seals a `P-OBS-4` telemetry digest into an immutable `:retention/archive`
   snapshot encrypted with ChaCha20-Poly1305 + per-snapshot 32-byte `DEK` wrapped under `reader`'s
   `suite-v2` hybrid KEM (`X25519 + ML-KEM-768`). Rejects oversized digests `> 16 KiB` fail-closed
   with `:telemetry-digest-too-large`."
  [{:keys [subnet-id key-epoch epoch-finalized witness-epoch prev-cid digest dek reader kem-provider]}]
  (let [norm-sub (sb/normalize-subnet-id subnet-id)
        norm-prev (when (some? prev-cid) (schema/lower-trim (str prev-cid)))]
    (cond
      (nil? norm-sub)
      (arch-fail :invalid-subnet-id)

      (or (not (integer? key-epoch)) (not (pos? (long key-epoch)))
          (not (integer? epoch-finalized)) (neg? (long epoch-finalized))
          (not (integer? witness-epoch)) (neg? (long witness-epoch)))
      (arch-fail :invalid-telemetry-metadata)

      (and (some? norm-prev) (not (schema/valid-cid64? norm-prev)))
      (arch-fail :telemetry-chain-broken {:prev-cid prev-cid})

      (not (map? digest))
      (arch-fail :invalid-telemetry-digest)

      (or (not (map? reader))
          (nil? (:x25519-pub reader))
          (nil? (:mlkem768-ek reader)))
      (arch-fail :invalid-kem-keys)

      :else
      (let [clean-digest (strip-raw-ip-fields digest)
            pt-bytes (fressian/encode-canonical clean-digest)
            pt-len (fressian/count-bytes pt-bytes)]
        (if (> pt-len max-telemetry-pre-seal-bytes)
          (arch-fail :telemetry-digest-too-large {:byte-size pt-len :max-bytes max-telemetry-pre-seal-bytes})
          (let [aad (snapshot-aad norm-sub key-epoch epoch-finalized norm-prev)
                x-res (sb/strip-x25519-pub-spki (:x25519-pub reader))
                kem-res (sb/strip-mlkem768-ek-spki (:mlkem768-ek reader))]
            (if-not (and (:ok? x-res) (:ok? kem-res))
              (arch-fail :invalid-kem-keys)
              (let [box (sealed/seal-hybrid-dek-box
                         {:pt-bytes pt-bytes
                          :aad aad
                          :dek dek
                          :x25519-pub-bytes (:bytes x-res)
                          :mlkem768-ek-bytes (:bytes kem-res)
                          :norm-sub norm-sub
                          :key-epoch key-epoch
                          :epoch-finalized epoch-finalized
                          :suite sb/mti-cipher-suite
                          :kem-provider kem-provider})]
                (if-not (:ok? box)
                  (arch-fail :telemetry-seal-failed)
                  (let [envelope {:schema archive-schema-version
                                  :retention-policy :retention/archive
                                  :subnet-id norm-sub
                                  :key-epoch (long key-epoch)
                                  :epoch-finalized (long epoch-finalized)
                                  :witness-epoch (long witness-epoch)
                                  :prev-cid norm-prev
                                  :cipher "chacha20-poly1305"
                                  :nonce (:nonce box)
                                  :ciphertext (:ciphertext box)
                                  :unsealed-bytes pt-len
                                  :wrapped-dek (:wrapped-dek box)}
                        sealed-bytes (fressian/encode-canonical envelope)
                        snap-cid (fast-sha256-hex sealed-bytes)
                        put-check (data/validate-chunk snap-cid sealed-bytes)]
                    (if-not (:ok? put-check)
                      (arch-fail (or (:error put-check) :telemetry-seal-failed))
                      (assoc envelope
                             :ok? true
                             :dek (:dek box)
                             :snapshot-cid snap-cid
                             :sealed-bytes sealed-bytes
                             :size-bytes (:size-bytes put-check)
                             :effects []))))))))))))

(defn unseal-telemetry-snapshot
  "Decrypts and authenticates a sealed telemetry snapshot using either an explicit `dek`
   or hybrid KEM unwrapping via `reader`."
  ([snap reader]
   (unseal-telemetry-snapshot snap reader nil))
  ([snap reader opts]
   (let [norm-sub (sb/normalize-subnet-id (:subnet-id snap))
         snap-cid (some-> (:snapshot-cid snap) str/lower-case str/trim)
         sealed-bytes (:sealed-bytes snap)]
     (if-not (and (map? snap) norm-sub (fressian/bytes? sealed-bytes)
                  (string? snap-cid)
                  (= 64 (count snap-cid))
                  (= snap-cid (fast-sha256-hex sealed-bytes)))
       (arch-fail :telemetry-chain-broken {:snapshot-cid snap-cid})
       (let [aad (snapshot-aad norm-sub (:key-epoch snap) (:epoch-finalized snap) (:prev-cid snap))
             pt-bytes (sealed/open-hybrid-dek-box
                       {:nonce (:nonce snap)
                        :ciphertext (:ciphertext snap)
                        :aad aad
                        :explicit-dek (or (:dek opts) (:dek snap))
                        :wrapped-dek (:wrapped-dek snap)
                        :reader reader
                        :norm-sub norm-sub
                        :key-epoch (:key-epoch snap)
                        :epoch-finalized (:epoch-finalized snap)
                        :kem-provider (:kem-provider opts)})]
         (if-not (fressian/bytes? pt-bytes)
           (arch-fail :telemetry-decrypt-failed {:snapshot-cid snap-cid})
           (let [pt-len (fressian/count-bytes pt-bytes)
                 hdr-len (:unsealed-bytes snap)]
             (if-not (and (integer? hdr-len) (= pt-len (long hdr-len)))
               (arch-fail :telemetry-chain-broken {:reason :unsealed-bytes-mismatch
                                                   :snapshot-cid snap-cid
                                                   :header-bytes hdr-len
                                                   :actual-bytes pt-len})
               (let [dec-res (fressian/decode-wire-bounded pt-bytes :standard)]
                 (if (and (:ok? dec-res) (map? (:value dec-res)))
                   (assoc (:value dec-res)
                          :snapshot-cid snap-cid
                          :unsealed-bytes pt-len
                          :ok? true)
                   (arch-fail :telemetry-decrypt-failed {:snapshot-cid snap-cid})))))))))))

;; =============================================================================
;; 3. Fast Marginal Merkle Inclusion & Bounded `reconstruct-range`
;; =============================================================================

(defn- fast-merkle-leaf-hash
  [ptr]
  (let [canon (pointer/canonical-pointer-map ptr)
        sig (when-let [s (:pointer/sig ptr)] (schema/lower-trim (str s)))
        enc (fressian/encode-canonical ["bitecho-merkle-leaf-v1" canon sig])
        prefixed (platform/byte-concat (platform/bytes-from [0]) enc)]
    (fast-sha256-hex prefixed)))

(defn- verify-cached-merkle-inclusion
  "Verifies a cached-batch `bitecho-merkle-proof-v1` inclusion proof against `expected-root`.
   When `verify-pointers?` is false (batch root is signed by PQC witness quorum), executes
   O(log N) SHA-256 leaf + branch inclusion checks (`<= 500 us/snapshot`) matching `Axiom L1`.
   Returns updated `branch-cache` map `{[left right] parent}` when valid, or `nil` when invalid."
  [mp expected-root expected-snap-cid verify-pointers? branch-cache]
  (if (true? verify-pointers?)
    (let [r (pointer/verify-merkle-proof mp expected-root)]
      (when (and (:ok? r)
                 (= (str/lower-case (str expected-snap-cid))
                    (str/lower-case (str (get-in mp [:pointer :pointer/target])))))
        (or branch-cache {})))
    (let [ptr (:pointer mp)]
      (when (and (map? mp)
                 (= "bitecho-merkle-proof-v1" (:proof/version mp))
                 (map? ptr)
                 (= expected-snap-cid (:pointer/target ptr)))
        (let [leaf-h (fast-merkle-leaf-hash ptr)]
          (when (= leaf-h (:leaf-hash mp))
            (let [[cur-h next-cache]
                  (reduce (fn [[cur bcache] step]
                            (if-not cur
                              (reduced [nil bcache])
                              (let [h (:hash step)
                                    pos (:position step)]
                                (if (and (string? h) (contains? #{:left :right} pos))
                                  (let [l (if (= pos :left) h cur)
                                        r (if (= pos :left) cur h)
                                        k [l r]]
                                    (if-let [cached (get bcache k)]
                                      [cached bcache]
                                      (let [bh (fast-merkle-branch-hash l r)]
                                        [bh (assoc bcache k bh)])))
                                  (reduced [nil bcache])))))
                          [leaf-h (or branch-cache {})]
                          (:steps mp))]
              (when (and cur-h
                         (= expected-root cur-h))
                next-cache))))))))

(defn reconstruct-range
  "Walks `:prev-cid` backward from `head-cid` over `store-map`, enforcing:
   - Exact `SHA-256(sealed-bytes) == expected-cid`
   - Cycle detection & unbroken chain continuity (`:telemetry-chain-broken`)
   - Strict `<= :max-range-snapshots` (`256`) and `<= :max-unsealed-bytes` (`4 MiB`) / `global` (`16 MiB`)
   - Cached PQC witness batch Merkle inclusion (`<= 500 us/snapshot` median marginal CPU)."
  ([head-cid store-map reader]
   (reconstruct-range head-cid store-map reader {}))
  ([head-cid store-map reader {:keys [global-used-bytes cached-witness-batch skip-witness-verify? verify-pointers? kem-provider]
                               :as opts
                               :or {verify-pointers? false}}]
   (let [req-snaps (:max-range-snapshots opts)
         req-bytes (:max-unsealed-bytes opts)
         lim-snaps (min max-range-snapshots (max 1 (long (or req-snaps max-range-snapshots))))
         lim-bytes (min max-range-unsealed-bytes (max 1 (long (or req-bytes max-range-unsealed-bytes))))
         glob-used (max 0 (schema/long0 global-used-bytes))
         eff-kem (or kem-provider (pqc/default-mlkem768-provider))
         batch-ok? (true? (:batch-verified? cached-witness-batch))
         batch-root (:merkle-root cached-witness-batch)
         batch-proofs (:merkle-proofs cached-witness-batch)
         skip-w? (true? skip-witness-verify?)]
     (loop [cur-cid (some-> head-cid str/lower-case str/trim)
            seen #{}
            acc []
            total-bytes 0
            branch-cache {}]
       (if (nil? cur-cid)
         {:ok? true
          :snapshots (vec (reverse acc))
          :total-unsealed-bytes total-bytes
          :effects []}
         (cond
           (contains? seen cur-cid)
           (arch-fail :telemetry-chain-broken {:reason :cycle :snapshot-cid cur-cid})

           (>= (count acc) lim-snaps)
           (arch-fail :telemetry-range-cap-exceeded {:reason :max-range-snapshots :limit lim-snaps})

           :else
           (let [snap (get store-map cur-cid)]
             (if-not (map? snap)
               (arch-fail :telemetry-chain-broken {:reason :missing-snapshot :snapshot-cid cur-cid})
               (let [u-bytes (schema/long0 (:unsealed-bytes snap))
                     next-total (+ total-bytes u-bytes)]
                 (cond
                   (or (> next-total lim-bytes)
                       (> (+ glob-used next-total) global-max-unsealed-bytes))
                   (arch-fail :telemetry-range-cap-exceeded {:reason :max-unsealed-bytes :total-bytes next-total})

                   :else
                   (let [next-bcache (if skip-w?
                                       branch-cache
                                       (when batch-ok?
                                         (verify-cached-merkle-inclusion
                                          (get batch-proofs cur-cid)
                                          batch-root
                                          cur-cid
                                          verify-pointers?
                                          branch-cache)))]
                     (if (nil? next-bcache)
                       (arch-fail :unwitnessed-historical-snapshot {:snapshot-cid cur-cid})
                       (let [unsealed (unseal-telemetry-snapshot snap reader {:kem-provider eff-kem})]
                         (if-not (:ok? unsealed)
                           unsealed
                           (let [actual-len (schema/long0 (:unsealed-bytes unsealed))
                                 actual-next (+ total-bytes actual-len)]
                             (if (or (> actual-next lim-bytes)
                                     (> (+ glob-used actual-next) global-max-unsealed-bytes))
                               (arch-fail :telemetry-range-cap-exceeded {:reason :max-unsealed-bytes
                                                                         :total-bytes actual-next})
                               (recur (when-let [p (:prev-cid snap)] (schema/lower-trim (str p)))
                                      (conj seen cur-cid)
                                      (conj acc unsealed)
                                      actual-next
                                      next-bcache)))))))))))))))))

;; =============================================================================
;; 4. Signed Reader Entitlement & Keybox-First Write Recovery (`§3.2`, `Prism seq 43 L3`)
;; =============================================================================

(defn reader-entitlement-signing-tuple
  "Domain-separated canonical signing tuple for historical archival decrypt permission (`Axiom L2`).
   Binds optional `:expires-at-epoch` when supplied; callers enforce `<= max-entitlement-epoch-span` (`512`)."
  [{:keys [subnet-id reader-pubkey epoch-range nonce expires-at-epoch]}]
  (let [norm-sub (sb/normalize-subnet-id subnet-id)
        norm-pk (or (principal/normalize-witness-pubkey reader-pubkey)
                    (some-> reader-pubkey str/lower-case str/trim))
        from-ep (long (first epoch-range))
        to-ep (long (second epoch-range))
        base ["bitecho-archival-decrypt-v1" norm-sub norm-pk from-ep to-ep (str nonce)]]
    (if (some? expires-at-epoch)
      (conj base (long expires-at-epoch))
      base)))

(defn sign-reader-entitlement
  "Constructs a signed `:reader-entitlement` proof for 4-arity `resolve-decrypt-epoch-key`."
  ([kp req]
   (sign-reader-entitlement kp req nil))
  ([kp {:keys [subnet-id epoch-range nonce expires-at-epoch]} dsa-provider]
   (let [ent (cond-> {:subnet-id (sb/normalize-subnet-id subnet-id)
                      :reader-pubkey (:pub-hex kp)
                      :epoch-range [(long (first epoch-range)) (long (second epoch-range))]
                      :nonce (str nonce)
                      :sig-alg (or (:alg kp) :ed25519)}
               (some? expires-at-epoch)
               (assoc :expires-at-epoch (long expires-at-epoch)))
         sig (principal/sign-canonical-witness kp (reader-entitlement-signing-tuple ent) dsa-provider)]
     (assoc ent :sig sig))))

(defn plan-keybox-first-write
  "Enforces mandatory write ordering (`BIP-050 §3.2`):
   1. Persist encrypted archival keybox into `keystore.enc.edn` (`0600` + `fsync` + dir `fsync`) FIRST.
   2. Persist non-secret settled entitlement receipt into `state.fressian` AFTER."
  [{:keys [subnet-id key-epoch charges]}]
  {:ok? true
   :subnet-id (sb/normalize-subnet-id subnet-id)
   :key-epoch (long key-epoch)
   :write-order [:keystore-enc-edn :state-fressian]
   :charges (schema/long0 charges)})

(defn reconcile-archival-write-crash
  "Non-blocking crash recovery for keybox-first persistence (`BIP-050 §3.2`, `Prism seq 43 L3`):
   - Receipt without keybox -> free idempotent keybox re-fetch (`0` additional charges).
   - Keybox without receipt -> reconciles receipt from chain anchor (`0` additional charges)
     or emits `:archival-entitlement-receipt-missing` without blocking node startup."
  [{:keys [keystore-has-keybox? state-has-receipt?]} {:keys [chain-receipt-exists?]}]
  (cond
    (and (not keystore-has-keybox?) state-has-receipt?)
    {:ok? true
     :recovery-action :refetch-keybox-free
     :additional-charges 0
     :blocks-startup? false
     :effects []}

    (and keystore-has-keybox? (not state-has-receipt?))
    (if (true? chain-receipt-exists?)
      {:ok? true
       :recovery-action :reconciled-from-chain
       :additional-charges 0
       :blocks-startup? false
       :effects []}
      {:ok? false
       :error :archival-entitlement-receipt-missing
       :recovery-action :reconcile-failed
       :additional-charges 0
       :blocks-startup? false
       :effects [{:fx/type :fx/diagnose
                  :code :archival-entitlement-receipt-missing
                  :phase :startup-recovery
                  :last-error :archival-entitlement-receipt-missing
                  :dropped 1}]})

    :else
    {:ok? true
     :recovery-action :ok-complete
     :additional-charges 0
     :blocks-startup? false
     :effects []}))

(defn reconcile-archival-startup
  "Non-blocking startup reconciler scanning persisted `[:archival-entitlement-receipts]`
   against unlocked `keystore.enc.edn` `:archival-keyboxes` (`W2.5`, `Prism seq 43 L3`).
   - Never blocks startup (`:blocks-startup? false`) and incurs `0` additional charges.
   - Enqueues missing keyboxes into `:pending-archival-keybox-refetches`.
   - Reconciles missing receipts from `:chain-receipts` or emits counted
     `:archival-entitlement-receipt-missing` diagnostics."
  [state archival-keyboxes {:keys [chain-receipts]}]
  (let [st0 (if (map? state) state {})
        kboxes (if (map? archival-keyboxes) archival-keyboxes {})
        rcpts (if (map? (:archival-entitlement-receipts st0))
                (:archival-entitlement-receipts st0)
                {})
        pairs (distinct
               (concat
                (for [[sub eps] rcpts
                      :when (map? eps)
                      [ep _] eps]
                  [(sb/normalize-subnet-id sub) (long ep)])
                (for [[sub eps] kboxes
                      :when (map? eps)
                      [ep _] eps]
                  [(sb/normalize-subnet-id sub) (long ep)])))
        result (reduce
                (fn [{:keys [state effects] :as acc} [norm-sub ep]]
                  (if (or (nil? norm-sub) (not (pos? (long ep))))
                    acc
                    (let [has-kb? (map? (or (get-in kboxes [norm-sub ep])
                                            (some (fn [[s m]]
                                                    (when (= (sb/normalize-subnet-id s) norm-sub)
                                                      (get m ep)))
                                                  kboxes)))
                          rcpt-entry (or (get-in rcpts [norm-sub ep])
                                         (some (fn [[s m]]
                                                 (when (= (sb/normalize-subnet-id s) norm-sub)
                                                   (get m ep)))
                                               rcpts))
                          has-rcpt? (map? rcpt-entry)
                          chain-r (or (get-in chain-receipts [norm-sub ep])
                                      (get-in chain-receipts [norm-sub (str ep)])
                                      (get chain-receipts [norm-sub ep])
                                      (get chain-receipts [norm-sub (str ep)])
                                      (some (fn [[k v]]
                                              (when (and (vector? k)
                                                         (= 2 (count k))
                                                         (= (sb/normalize-subnet-id (first k)) norm-sub)
                                                         (= (long (second k)) ep))
                                                v))
                                            chain-receipts))
                          rec (reconcile-archival-write-crash
                               {:keystore-has-keybox? has-kb?
                                :state-has-receipt? has-rcpt?}
                               {:chain-receipt-exists? (or (true? (:settled? chain-r))
                                                           (map? chain-r))})
                          act (:recovery-action rec)
                          next-effs (into effects (or (:effects rec) []))
                          next-st (case act
                                    :refetch-keybox-free
                                    (let [existing (vec (or (:pending-archival-keybox-refetches state) []))
                                          dup? (some #(and (= norm-sub (:subnet-id %))
                                                           (= ep (long (:key-epoch % -1))))
                                                     existing)]
                                      (if dup?
                                        state
                                        (assoc state :pending-archival-keybox-refetches
                                               (conj existing (cond-> {:subnet-id norm-sub :key-epoch ep}
                                                                (:bundle-cid rcpt-entry)
                                                                (assoc :bundle-cid (:bundle-cid rcpt-entry)))))))

                                    :reconciled-from-chain
                                    (assoc-in state [:archival-entitlement-receipts norm-sub ep]
                                              {:bundle-cid (or (:bundle-cid chain-r)
                                                               (get-in kboxes [norm-sub ep :bundle-cid]))
                                               :settled-epoch (long (or (:settled-epoch chain-r)
                                                                        (:epoch state)
                                                                        0))})

                                    :reconcile-failed
                                    (update-in state [:diagnostics :archival-entitlement-receipt-missing] schema/inc0)

                                    state)]
                      {:state next-st :effects next-effs})))
                {:state st0 :effects []}
                pairs)]
    {:ok? true
     :blocks-startup? false
     :additional-charges 0
     :state (:state result)
     :effects (:effects result)}))

;; =============================================================================
;; 5. Wave 11C (`BIP-050-DATALOG-TELEMETRY-HYDRATION`): Pure Fact Normalization
;; =============================================================================

(def ^:const max-telemetry-stall-events
  "Maximum per-digest / per-node `:stall` events projected into `clj-datalog`."
  64)

(def ^:const max-telemetry-daily-rollups
  "Maximum per-digest / per-node `:daily-rollup` entries projected into `clj-datalog` (>= 35d SLA)."
  40)

(def ^:const max-utc-day-ms
  "Exact duration of a UTC day in milliseconds."
  86400000)

(def ^:private max-safe-telemetry-int
  "Exact IEEE-754 double-safe positive integer bound for JS/CLJS parity."
  9007199254740991)

(def ^:private extra-forbidden-ip-keys
  #{"client-ip" "client_ip" "clientip"
    "source-ip" "source_ip" "sourceip"
    "remote-addr" "remote_addr" "remoteaddr"
    "remote-ip" "remote_ip" "remoteip"
    "peer-ip" "peer_ip" "peerip"
    "ip-addr" "ip_addr" "ipaddr"
    "raw-ip" "raw_ip" "rawip"
    "ip"})

(def ^:private ipv4-literal-re
  #"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9.])")

(def ^:private ipv6-literal-re
  #"(?i)(?<![0-9a-f:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?::[0-9a-f]{1,4}){1,6}|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))(?![0-9a-f:])")

(defn- forbidden-ip-key?
  [k]
  (let [raw (cond
              (keyword? k) (name k)
              (string? k) k
              :else nil)]
    (when raw
      (contains? extra-forbidden-ip-keys (schema/lower-trim raw)))))

(defn- redact-ip-str
  "Replaces embedded IPv4 and IPv6 literals inside `s` with `[redacted-ip]`.
   Returns `[clean-str redaction-count]`."
  [s]
  (let [s0 (str s)
        n4 (count (re-seq ipv4-literal-re s0))
        s1 (if (pos? n4) (str/replace s0 ipv4-literal-re "[redacted-ip]") s0)
        n6 (count (re-seq ipv6-literal-re s1))
        s2 (if (pos? n6) (str/replace s1 ipv6-literal-re "[redacted-ip]") s1)]
    [s2 (+ n4 n6)]))

(defn- scrub-telemetry-deep
  "Runs `strip-raw-ip-fields` plus case-insensitive IP-key stripping and embedded IPv4/IPv6
   literal redaction across nested maps, vectors, and strings. Returns `[clean-val redacted-count]`."
  [x]
  (let [counter (fn walk [v cnt]
                  (cond
                    (map? v)
                    (reduce-kv
                     (fn [[acc c] k val]
                       (if (forbidden-ip-key? k)
                         [acc (inc c)]
                         (let [[clean-v c'] (walk val c)]
                           [(assoc acc k clean-v) c'])))
                     [{} cnt]
                     v)

                    (vector? v)
                    (reduce
                     (fn [[acc c] item]
                       (let [[clean-i c'] (walk item c)]
                         [(conj acc clean-i) c']))
                     [[] cnt]
                     v)

                    (sequential? v)
                    (reduce
                     (fn [[acc c] item]
                       (let [[clean-i c'] (walk item c)]
                         [(conj acc clean-i) c']))
                     [[] cnt]
                     v)

                    (set? v)
                    (reduce
                     (fn [[acc c] item]
                       (let [[clean-i c'] (walk item c)]
                         [(conj acc clean-i) c']))
                     [#{} cnt]
                     v)

                    (string? v)
                    (let [[clean-s n] (redact-ip-str v)]
                      [clean-s (+ cnt n)])

                    :else [v cnt]))]
    (counter (strip-raw-ip-fields x) 0)))

(defn- map-get-alias
  "Reads the first present key in `keys-seq` without CLJS `{:keys [foo-bar foo_bar]}` shadowing."
  [m keys-seq]
  (when (map? m)
    (reduce (fn [_ k]
              (if (contains? m k)
                (reduced (get m k))
                nil))
            nil
            keys-seq)))

(defn- safe-nonneg-long
  [x default]
  (cond
    (integer? x) (long (max 0 (min max-safe-telemetry-int (long x))))
    (number? x)
    (let [d (double x)]
      (if (platform/finite? d)
        (long (max 0 (min max-safe-telemetry-int (long d))))
        default))
    :else default))

(defn- safe-opt-long
  [x]
  (when (some? x)
    (cond
      (integer? x) (safe-nonneg-long x nil)
      (number? x)
      (let [d (double x)]
        (when (platform/finite? d)
          (long (max 0 (min max-safe-telemetry-int (long d))))))
      :else nil)))

(defn- safe-opt-double
  [x]
  (when (number? x)
    (let [d (double x)]
      (when (and (platform/finite? d)
                 (>= d 0.0))
        d))))

(defn- safe-clean-str
  [x max-len]
  (when (and (some? x) (not (str/blank? (str x))))
    (let [s (str/trim (str x))
          [redacted _] (redact-ip-str s)]
      (if (> (count redacted) max-len)
        (subs redacted 0 max-len)
        redacted))))

(defn- safe-day-utc
  [x]
  (when (string? x)
    (let [s (str/trim x)]
      (when (re-matches #"\d{4}-\d{2}-\d{2}" s)
        (let [mo (long (platform/parse-long (subs s 5 7) 10))
              dy (long (platform/parse-long (subs s 8 10) 10))]
          (when (and (<= 1 mo 12) (<= 1 dy 31))
            s))))))

(defn- safe-cause-kw
  [x]
  (cond
    (keyword? x)
    (if-let [s (safe-clean-str (name x) 64)]
      (keyword s)
      :unknown)
    (schema/non-blank-str? x)
    (let [clean (-> (str/trim x)
                    (str/replace #"^:+" "")
                    (str/lower-case)
                    (str/replace #"[^a-z0-9_-]" "-"))]
      (if (str/blank? clean)
        :unknown
        (keyword (if (> (count clean) 64) (subs clean 0 64) clean))))
    :else :unknown))

(defn- normalize-daily-rollup-fact
  [norm-node-id norm-sub entry]
  (when (map? entry)
    (when-let [day-utc (safe-day-utc (map-get-alias entry [:day-utc :day_utc "day_utc" "day-utc"]))]
      (let [first-ms (safe-nonneg-long (map-get-alias entry [:first-sample-ms :first_sample_ms "first_sample_ms" "first-sample-ms" :started-ms "started_ms"]) 0)
            last-ms (safe-nonneg-long (map-get-alias entry [:last-sample-ms :last_sample_ms "last_sample_ms" "last-sample-ms" :ended-ms "ended_ms"]) first-ms)
            end-ms (max first-ms last-ms)
            raw-obs (safe-nonneg-long (map-get-alias entry [:observed-ms :observed_ms "observed_ms" "observed-ms"]) 0)
            obs-ms (min max-utc-day-ms raw-obs)
            stall-ms (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:stall-ms :stall_ms "stall_ms" "stall-ms"]) 0))
            deploy-ms (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:deploy-ms :deploy_ms "deploy_ms" "deploy-ms"]) 0))
            crash-ms (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:crash-ms :crash_ms "crash_ms" "crash-ms"]) 0))
            stall-cnt (safe-nonneg-long (map-get-alias entry [:stall-count :stall_count "stall_count" "stall-count"]) 0)
            max-stall (min max-utc-day-ms (safe-nonneg-long (map-get-alias entry [:max-stall-ms :max_stall_ms "max_stall_ms" "max-stall-ms"]) 0))]
        (cond-> {:telemetry/key ["daily-rollup" norm-node-id day-utc]
                 :telemetry/node-id norm-node-id
                 :telemetry/kind :daily-rollup
                 :telemetry/day-utc day-utc
                 :telemetry/window :day
                 :telemetry/observed-ms obs-ms
                 :telemetry/stall-ms stall-ms
                 :telemetry/deploy-ms deploy-ms
                 :telemetry/crash-ms crash-ms
                 :telemetry/stall-count stall-cnt
                 :telemetry/max-stall-ms max-stall
                 :telemetry/first-sample-ms first-ms
                 :telemetry/last-sample-ms end-ms
                 :telemetry/started-ms first-ms
                 :telemetry/ended-ms end-ms}
          norm-sub (assoc :telemetry/subnet norm-sub))))))

(defn- normalize-stall-fact
  [norm-node-id norm-sub head-ep fin-ep wit-ep entry]
  (when (map? entry)
    (let [cause (safe-cause-kw (map-get-alias entry [:cause :reason :type "cause" "reason" "type"]))
          started-ms (safe-nonneg-long (map-get-alias entry [:started-ms :started_ms "started_ms" "started-ms" :start-ms "start_ms" :ts-ms "ts_ms"]) 0)
          raw-ended (safe-opt-long (map-get-alias entry [:ended-ms :ended_ms "ended_ms" "ended-ms" :end-ms "end_ms"]))
          raw-dur (safe-opt-long (map-get-alias entry [:duration-ms :duration_ms "duration_ms" "duration-ms"]))
          ended-ms (cond
                     (some? raw-ended) (max started-ms raw-ended)
                     (some? raw-dur) (+ started-ms raw-dur)
                     :else started-ms)
          dur-ms (if (some? raw-dur) raw-dur (max 0 (- ended-ms started-ms)))
          day-utc (safe-day-utc (map-get-alias entry [:day-utc :day_utc "day_utc" "day-utc"]))]
      (cond-> {:telemetry/key ["stall" norm-node-id started-ms ended-ms (name cause)]
               :telemetry/node-id norm-node-id
               :telemetry/kind :stall
               :telemetry/cause cause
               :telemetry/started-ms started-ms
               :telemetry/ended-ms ended-ms
               :telemetry/duration-ms dur-ms}
        norm-sub (assoc :telemetry/subnet norm-sub)
        (some? wit-ep) (assoc :telemetry/epoch wit-ep)
        (some? fin-ep) (assoc :telemetry/finalized-epoch fin-ep)
        (some? head-ep) (assoc :telemetry/head-epoch head-ep)
        day-utc (assoc :telemetry/day-utc day-utc)))))

(defn digest->telemetry-facts
  "Purely normalizes a decoded P-OBS-4 telemetry digest into bounded, IP-redacted
   `:telemetry/*` fact maps ready for `bitecho.cap.datalog`.
   - Applies `strip-raw-ip-fields` + case-insensitive IP key removal + embedded IPv4/IPv6 redaction.
   - Enforces `<= max-telemetry-pre-seal-bytes` (16 KiB) pre-seal canonical byte cap.
   - Bounds per-digest `:downtime-events` to `64` and `:daily-rollups` to `40` (most recent).
   - Implements the locked `Nexus 2325` `:daily-rollups` contract verbatim:
     `{:day-utc \"YYYY-MM-DD\" :observed-ms N :stall-ms N :deploy-ms N :crash-ms N
       :stall-count N :max-stall-ms N :first-sample-ms T0 :last-sample-ms T1}`."
  ([digest] (digest->telemetry-facts digest {}))
  ([digest {:keys [snapshot-cid subnet-id epoch-finalized witness-epoch]}]
   (if-not (map? digest)
     (arch-fail :invalid-telemetry-digest)
     (let [[clean-digest redacted-cnt] (scrub-telemetry-deep digest)
           encoded-res (try
                         {:ok? true :bytes (fressian/encode-canonical clean-digest)}
                         (catch #?(:clj Throwable :cljs :default) _
                           {:ok? false}))]
       (if-not (:ok? encoded-res)
         (arch-fail :invalid-telemetry-digest)
         (let [pt-len (fressian/count-bytes (:bytes encoded-res))]
           (if (> pt-len max-telemetry-pre-seal-bytes)
             (arch-fail :telemetry-digest-too-large
                        {:byte-size pt-len :max-bytes max-telemetry-pre-seal-bytes})
             (let [norm-node (or (safe-clean-str
                                  (map-get-alias clean-digest [:node-id :node_id "node_id" "node-id"])
                                  128)
                                 "unknown")
                   norm-sub (when-let [s (or subnet-id
                                             (map-get-alias clean-digest [:subnet :subnet-id :subnet_id "subnet" "subnet_id"]))]
                              (sb/normalize-subnet-id s))
                   norm-snap (when (schema/non-blank-str? snapshot-cid)
                               (let [c (schema/lower-trim snapshot-cid)]
                                 (when (schema/valid-cid64? c) c)))
                   head-ep (safe-nonneg-long (map-get-alias clean-digest [:head-epoch :head_epoch "head_epoch" "head-epoch"]) 0)
                   fin-ep (safe-nonneg-long (or epoch-finalized
                                                (map-get-alias clean-digest [:finalized-epoch :finalized_epoch "finalized_epoch" "finalized-epoch"]))
                                            0)
                   wit-ep (safe-nonneg-long (or witness-epoch
                                                (map-get-alias clean-digest [:witness-epoch :witness_epoch "witness_epoch" "witness-epoch"])
                                                head-ep)
                                            0)
                   runtime-sum (or (map-get-alias clean-digest [:runtime-summary :runtime_summary "runtime_summary" "runtime-summary"]) {})
                   lag-p99 (safe-opt-double
                            (or (map-get-alias clean-digest [:lag-p99-ms :lag_p99_ms "lag_p99_ms" "lag-p99-ms"])
                                (map-get-alias runtime-sum [:lag-p99-ms :lag_p99_ms :event-loop-lag-p99-ms :event_loop_lag_p99_ms
                                                            "lag_p99_ms" "event_loop_lag_p99_ms"])))
                   rss-bytes (safe-opt-long
                              (or (map-get-alias clean-digest [:rss-bytes :rss_bytes "rss_bytes" "rss-bytes"])
                                  (map-get-alias runtime-sum [:rss-bytes :rss_bytes :memory-rss-bytes :memory_rss_bytes
                                                              "rss_bytes" "memory_rss_bytes"])))
                   uptime-ms (safe-opt-long (map-get-alias clean-digest [:uptime-ms :uptime_ms "uptime_ms" "uptime-ms"]))
                   ver (safe-clean-str (map-get-alias clean-digest [:version "version"]) 64)
                   bsha (safe-clean-str (map-get-alias clean-digest [:bundle-sha256 :bundle_sha256 "bundle_sha256" "bundle-sha256"]) 64)
                   raw-stalls (or (map-get-alias clean-digest [:downtime-events :downtime_events "downtime_events" "downtime-events"]) [])
                   stall-seq (if (sequential? raw-stalls) raw-stalls [])
                   all-stalls (->> stall-seq
                                   (keep #(normalize-stall-fact norm-node norm-sub head-ep fin-ep wit-ep %))
                                   (reduce (fn [m f] (assoc m (:telemetry/key f) f)) {})
                                   vals
                                   (sort-by (fn [f] [(:telemetry/started-ms f)
                                                     (:telemetry/ended-ms f)
                                                     (name (:telemetry/cause f))]))
                                   vec)
                   dropped-stalls (max 0 (- (count all-stalls) max-telemetry-stall-events))
                   stall-facts (if (> (count all-stalls) max-telemetry-stall-events)
                                 (vec (take-last max-telemetry-stall-events all-stalls))
                                 all-stalls)
                   raw-rollups (or (map-get-alias clean-digest [:daily-rollups :daily_rollups "daily_rollups" "daily-rollups"]) [])
                   rollup-seq (if (sequential? raw-rollups) raw-rollups [])
                   all-rollups (->> rollup-seq
                                    (keep #(normalize-daily-rollup-fact norm-node norm-sub %))
                                    (reduce (fn [m f]
                                              (let [k (:telemetry/key f)
                                                    prev (get m k)]
                                                (if (or (nil? prev)
                                                        (>= (long (:telemetry/last-sample-ms f))
                                                            (long (:telemetry/last-sample-ms prev)))
                                                        (>= (long (:telemetry/observed-ms f))
                                                            (long (:telemetry/observed-ms prev))))
                                                  (assoc m k f)
                                                  m)))
                                            {})
                                    vals
                                    (sort-by :telemetry/day-utc)
                                    vec)
                   dropped-rollups (max 0 (- (count all-rollups) max-telemetry-daily-rollups))
                   rollup-facts (if (> (count all-rollups) max-telemetry-daily-rollups)
                                  (vec (take-last max-telemetry-daily-rollups all-rollups))
                                  all-rollups)
                   obs-total (if (seq rollup-facts)
                               (reduce + 0 (map :telemetry/observed-ms rollup-facts))
                               (safe-opt-long (map-get-alias clean-digest [:observed-ms :observed_ms "observed_ms" "observed-ms"])))
                   stall-total (if (seq rollup-facts)
                                 (reduce + 0 (map :telemetry/stall-ms rollup-facts))
                                 (when (seq stall-facts)
                                   (reduce + 0 (map :telemetry/duration-ms stall-facts))))
                   stall-cnt-total (if (seq rollup-facts)
                                     (reduce + 0 (map :telemetry/stall-count rollup-facts))
                                     (when (seq stall-facts) (count stall-facts)))
                   digest-key ["digest" norm-node (or norm-sub "") (or norm-snap "latest")]
                   digest-fact (cond-> {:telemetry/key digest-key
                                        :telemetry/node-id norm-node
                                        :telemetry/kind :digest
                                        :telemetry/epoch wit-ep
                                        :telemetry/finalized-epoch fin-ep
                                        :telemetry/head-epoch head-ep}
                                 norm-sub (assoc :telemetry/subnet norm-sub)
                                 norm-snap (assoc :telemetry/snapshot-cid norm-snap)
                                 (some? uptime-ms) (assoc :telemetry/uptime-ms uptime-ms)
                                 (some? lag-p99) (assoc :telemetry/lag-p99-ms lag-p99)
                                 (some? rss-bytes) (assoc :telemetry/rss-bytes rss-bytes)
                                 (some? obs-total) (assoc :telemetry/observed-ms (safe-nonneg-long obs-total 0))
                                 (some? stall-total) (assoc :telemetry/stall-ms (safe-nonneg-long stall-total 0))
                                 (some? stall-cnt-total) (assoc :telemetry/stall-count (safe-nonneg-long stall-cnt-total 0))
                                 ver (assoc :telemetry/version ver)
                                 bsha (assoc :telemetry/bundle-sha256 bsha))]
               {:ok? true
                :node-id norm-node
                :redacted-ip-count redacted-cnt
                :digest-fact digest-fact
                :stall-facts stall-facts
                :daily-rollup-facts rollup-facts
                :facts (into [digest-fact] (concat stall-facts rollup-facts))
                :truncated-stalls dropped-stalls
                :truncated-rollups dropped-rollups
                :byte-size pt-len}))))))))

;; =============================================================================
;; Part V: Canonical `ctl/status` & `/statusz` Renderer
;; =============================================================================

(def status-schema-version
  "Canonical BIP-022 Stage B status wire schema version."
  "bitecho.status/v1")

(def ^:private default-unacked-age-threshold-ms 30000)
(def ^:private default-delivery-ring-max-entries 200)

(defn- g0
  ([m k] (schema/long0 (schema/safe-map-get m k)))
  ([m k & ks] (schema/long0 (apply schema/kget m k ks))))

(defn- status-kw-name
  [v default-str]
  (cond
    (keyword? v) (name v)
    (symbol? v) (name v)
    (schema/non-blank-str? v) v
    :else default-str))

(defn- kw-or-str->snake
  [k]
  (-> (cond
        (keyword? k) (name k)
        (symbol? k) (name k)
        :else (str k))
      (str/replace "-" "_")))

(defn- map->snake-str-map
  [m]
  (if (map? m)
    (reduce-kv (fn [acc k v]
                 (assoc acc (kw-or-str->snake k) v))
               {}
               m)
    {}))

(defn- pubkey->petname
  [state pubkey]
  (when (and (string? pubkey) (map? (schema/safe-map-get state :petnames)))
    (some (fn [[pname pk]]
            (when (= pk pubkey) (str pname)))
          (schema/safe-map-get state :petnames))))

(defn- compute-unacked-aged-count
  [state now-ms]
  (let [now (schema/long0 now-ms)
        thresh (schema/long0 (schema/safe-map-get state :unacked-age-threshold-ms) default-unacked-age-threshold-ms)
        sessions (schema/safe-map-get state :sessions)]
    (if (and (pos? now) (map? sessions))
      (reduce (fn [acc [_ s]]
                (let [outbox (schema/safe-map-get s :outbox)]
                  (if (map? outbox)
                    (+ acc
                       (count (filter (fn [[_ entry]]
                                        (let [ts (g0 entry :sent-at-ms :timestamp-ms)]
                                          (and (pos? ts) (>= (- now ts) thresh))))
                                      outbox)))
                    acc)))
              0
              sessions)
      0)))

(defn- normalize-security-flags
  [state runtime-ctx]
  (let [provided (schema/safe-map-get runtime-ctx :security-flags)
        ptr-ov (schema/safe-map-get state :config-pointer-env2-override)
        explicit-keys (set (or (schema/safe-map-get state :envelope-v2-explicit-cli-keys) #{}))
        cli-env2 (into {} (keep #(let [v (schema/safe-map-get state %)] (when (some? v) [% (boolean v)])))
                       [:envelope-v2-read? :envelope-v2-pin-enforce?])
        eff-env2 (schema/resolve-effective-envelope-v2-policy
                  cli-env2
                  (cond-> {:explicit-cli-keys explicit-keys}
                    (map? ptr-ov) (assoc :config-pointer-override ptr-ov)))
        eff-read? (boolean (if (some? (:envelope-v2-read? eff-env2)) (:envelope-v2-read? eff-env2) true))
        eff-pin-enf? (boolean (if (some? (:envelope-v2-pin-enforce? eff-env2)) (:envelope-v2-pin-enforce? eff-env2) true))
        base-echo (if (map? provided)
                    (let [b (if (contains? provided :keystore-security-tier)
                              provided
                              (schema/build-security-flags-echo provided))]
                      (if (map? ptr-ov)
                        (assoc b :envelope-v2-read? eff-read? :envelope-v2-emit? true :envelope-v2-pin-enforce? eff-pin-enf?)
                        b))
                    (schema/build-security-flags-echo
                     (into {:subnet-id (or (schema/safe-map-get state :subnet-id) "global")
                            :keystore-security-tier (or (schema/safe-map-get state :keystore-security-tier) :ephemeral-memory)
                            :envelope-v2-read? eff-read?
                            :envelope-v2-emit? true
                            :envelope-v2-pin-enforce? eff-pin-enf?
                            :cell-shadow-mode (or (schema/safe-map-get runtime-ctx :cell-shadow-mode)
                                                  :active-cutover)}
                           (concat
                            (map (fn [k] [k (schema/safe-map-get state k)])
                                 [:trusted-dac-anchors :trusted-dac-anchors-provenance
                                  :trusted-deploy-authorities :pin-version :auto-update-pointer
                                  :principal-id :sig-alg])
                            (map (fn [k] [k (boolean (schema/safe-map-get state k false))])
                                 [:subnet-id-overridden? :require-pqc-identity? :require-pqc?
                                  :require-pqc-validator-qc? :validator-pqc-qc-ready?
                                  :enable-peer-devops-admin?])))))
        wire (schema/security-flags->wire base-echo)]
    (assoc wire
           "subnet_override" (boolean (get wire "subnet_id_overridden"))
           "keystore_tier" (get wire "keystore_security_tier"))))

(defn- normalize-lock-status
  [lock-state]
  (let [ls (when (map? lock-state) lock-state)
        role (status-kw-name (or (schema/safe-map-get ls :role) (schema/safe-map-get ls "role")) "unlocked")
        lock-id (or (schema/safe-map-get ls :lock-id) (schema/safe-map-get ls "lock_id"))
        holder-pid (or (schema/safe-map-get ls :holder-pid) (schema/safe-map-get ls "holder_pid"))
        gen (max 0 (g0 ls :generation "generation"))
        reclaimed? (boolean (or (schema/safe-map-get ls :reclaimed-stale-lock?)
                                (schema/safe-map-get ls "reclaimed_stale_lock")
                                false))]
    {"role" role
     "lock_id" lock-id
     "holder_pid" holder-pid
     "generation" gen
     "reclaimed_stale_lock" reclaimed?}))

(defn- normalize-sync-status
  [state sync-state]
  (let [ss (when (map? sync-state) sync-state)
        st-net-gen (schema/long0 (schema/safe-map-get state :network-generation) 1)
        ss-net-gen (schema/long0 (schema/safe-map-get ss :network-generation) 1)
        eff-ss (when (and ss (not (> st-net-gen ss-net-gen))) ss)
        tracker (schema/safe-map-get state :auto-sync-stall-tracker)
        st-diags (schema/safe-map-get state :diagnostics)
        ss-diags (schema/safe-map-get ss :diagnostics)
        enabled? (if (and ss (contains? ss :enabled?)) (boolean (schema/safe-map-get ss :enabled?)) true)
        interval-ms (max schema/min-sync-interval-ms
                         (long (or (when ss (schema/effective-sync-interval-ms ss))
                                   schema/default-sync-interval-ms)))
        in-flight? (boolean (schema/safe-map-get ss :in-flight? false))
        sync-gen (max 0 (g0 ss :generation))
        fin-ep (max 0 (long (or (schema/safe-map-get eff-ss :last-finalized-epoch)
                                (schema/safe-map-get tracker :last-finalized-epoch)
                                (schema/safe-map-get (schema/safe-map-get state :account) :finalized-epoch)
                                (schema/safe-map-get state :epoch)
                                0)))
        stalled? (if (and eff-ss (contains? eff-ss :stalled?))
                   (boolean (schema/safe-map-get eff-ss :stalled?))
                   (boolean (schema/safe-map-get tracker :stalled? false)))
        stall-dur (max 0 (long (or (when (and eff-ss (contains? eff-ss :stall-duration-ms))
                                     (schema/safe-map-get eff-ss :stall-duration-ms))
                                   (schema/safe-map-get tracker :stall-duration-ms)
                                   0)))
        stall-thresh (max 1 (long (or (schema/safe-map-get ss :stall-threshold-ms)
                                      schema/default-stall-threshold-ms)))
        stalled-cnt (max 0 (long (max (g0 ss-diags :auto-sync-stalled :finalized-epoch-stalled)
                                      (g0 st-diags :auto-sync-stalled :finalized-epoch-stalled))))
        last-err (or (schema/safe-map-get eff-ss :last-error)
                     (schema/safe-map-get state :auto-sync-last-error)
                     (schema/safe-map-get st-diags :auto-sync-last-error))
        last-adv (or (schema/safe-map-get eff-ss :last-advanced-ms)
                     (schema/safe-map-get tracker :last-advanced-ms))
        sleep-wake-gap? (boolean (or (schema/safe-map-get eff-ss :sleep-wake-gap-detected?)
                                     (schema/safe-map-get tracker :sleep-wake-gap-detected?)
                                     false))
        last-gap-ms (or (schema/safe-map-get eff-ss :last-sleep-wake-gap-ms)
                        (schema/safe-map-get tracker :last-sleep-wake-gap-ms))]
    {"enabled" enabled?
     "interval_ms" interval-ms
     "in_flight" in-flight?
     "generation" sync-gen
     "finalized_epoch" fin-ep
     "stalled" stalled?
     "stall_duration_ms" stall-dur
     "stall_threshold_ms" stall-thresh
     "stalled_count" stalled-cnt
     "last_error" last-err
     "last_advanced_ms" last-adv
     "sleep_wake_gap_detected" sleep-wake-gap?
     "last_sleep_wake_gap_ms" last-gap-ms}))

(defn- extract-shadow-divergences
  [& diag-maps]
  (reduce (fn [mx dm]
            (if (map? dm)
              (max mx (g0 dm :shadow-divergence) (g0 dm :shadow_divergences)
                   (g0 dm "shadow_divergences") (g0 (schema/safe-map-get dm :causes) :shadow-divergence))
              mx))
          0 diag-maps))

(defn normalize-diagnostics
  "Normalizes light-node / kernel diagnostics into canonical snake_case wire format,
   including `shadow_divergences` (BIP-081 W6 CC-3a shadow-trace gate)."
  ([diag-map]
   (normalize-diagnostics {:diagnostics (or diag-map {})} {} "idle" 0 nil))
  ([state runtime-ctx phase-str eff-gen last-err]
   (let [st-d (or (schema/safe-map-get state :diagnostics) {})
         conn-d (or (schema/safe-map-get (schema/safe-map-get runtime-ctx :conn) :diagnostics)
                    (schema/safe-map-get state :conn-diagnostics) {})
         sync-d (or (schema/safe-map-get (schema/safe-map-get runtime-ctx :sync-state) :diagnostics) {})
         lock-d (or (schema/safe-map-get (schema/safe-map-get runtime-ctx :lock-state) :diagnostics) {})
         ms (schema/safe-map-get runtime-ctx :mesh-summary)
         as-stalled (max (g0 sync-d :auto-sync-stalled) (g0 st-d :auto-sync-stalled) (g0 st-d :finalized-epoch-stalled))]
     (merge (map->snake-str-map st-d) (map->snake-str-map conn-d) (map->snake-str-map sync-d) (map->snake-str-map lock-d)
            {"phase" phase-str
             "generation" (max 0 (long eff-gen))
             "last_error" last-err
             "dropped" (max 0 (+ (long (or (schema/safe-map-get ms :dropped) (schema/safe-map-get conn-d :dropped) 0)) (g0 st-d :dropped)))
             "ignored_stale" (max 0 (+ (long (or (schema/safe-map-get ms :ignored-stale) (schema/safe-map-get conn-d :ignored-stale) 0))
                                       (g0 sync-d :ignored-stale) (g0 lock-d :ignored-stale) (g0 st-d :ignored-stale)))
             "auto_sync_stalled" (max 0 as-stalled)
             "finalized_epoch_stalled" (max 0 (max (g0 sync-d :finalized-epoch-stalled) (g0 st-d :finalized-epoch-stalled) (g0 conn-d :finalized-epoch-stalled) as-stalled))
             "auto_sync_failed" (max 0 (max (g0 sync-d :auto-sync-failed) (g0 conn-d :auto-sync-failed) (g0 st-d :auto-sync-failed)))
             "duplicate_serve_instance_rejected" (max 0 (max (g0 lock-d :duplicate-serve-instance-rejected) (g0 st-d :duplicate-serve-instance-rejected)))
             "stale_serve_lock_reclaimed" (max 0 (max (g0 lock-d :stale-serve-lock-reclaimed) (g0 st-d :stale-serve-lock-reclaimed)))
             "browser_tab_leader_handoff" (max 0 (max (g0 lock-d :browser-tab-leader-handoff) (g0 st-d :browser-tab-leader-handoff)))
             "shadow_divergences" (max 0 (extract-shadow-divergences st-d conn-d sync-d lock-d))}))))

(declare build-storage-telemetry build-latency-telemetry build-os-telemetry normalize-defense-summary-wire)

(declare normalize-off-heap-attribution-wire)

(defn monotonic-delta-ms
  "Pure helper (BIP-033 Item 9 / Gate 4). Converts a monotonic nanosecond delta `(t1-ns - t0-ns)`
   into whole milliseconds, clamping negative deltas to `0` so clock adjustments never produce
   spurious latency spikes."
  [t0-ns t1-ns]
  (if (and (number? t0-ns) (number? t1-ns))
    (max 0 (quot (long (- t1-ns t0-ns)) 1000000))
    0))

(defn ctl-latency-excluded-cmd?
  "Pure helper (BIP-033 Item 9 / Gate 4). Returns true for intentionally blocking long-poll
   `ctl` verbs (`wait`, `wait-event`) that must be excluded from `ctl_latency_ms` / `ctl_latency_high`."
  [cmd]
  (let [s (cond
            (keyword? cmd) (name cmd)
            (string? cmd) cmd
            :else "")]
    (contains? #{"wait" "wait-event"} s)))

(defn compute-transport-healthy?
  "Pure helper (BIP-033 Item 7 / Gate 3). Evaluates live transport liveness decoupled from
   historical `:last-error` (which stays visible in `diagnostics.last_error` for Rule 5 auditability)."
  [{:keys [connected? degraded? sync-stalled? open-count relay-fallback? phase]}]
  (boolean (and connected?
                (not degraded?)
                (not sync-stalled?)
                (or (pos? (schema/long0 open-count))
                    relay-fallback?
                    (= :open phase)
                    (= :connected phase)))))

(defn count-open-sessions
  "Pure helper (BIP-033 Item 8). Counts encrypted sessions whose `:state` is open/active/established."
  [sessions-map]
  (if (map? sessions-map)
    (count (filter (fn [[_ s]]
                     (let [st-val (schema/safe-map-get s :state)
                           st-name (status-kw-name st-val "")]
                       (contains? #{"open" "established" "active"} st-name)))
                   sessions-map))
    0))

(defn record-auto-update-check
  "Pure helper (BIP-033 Item 5 / M2). Updates `:last-check-ms` monotonically and sets or clears
   `:last-error` on an auto-updater telemetry map after each poll tick or fetch attempt."
  [au-map now-ms error-str]
  (let [base (if (map? au-map) au-map {})
        prev-ms (g0 base :last-check-ms)
        cur-ms (if (number? now-ms) (long now-ms) prev-ms)
        err-val (when (and (some? error-str) (not (str/blank? (str error-str))))
                  (str error-str))]
    (assoc base
           :last-check-ms (max prev-ms cur-ms)
           :last-error err-val)))

(defn normalize-auto-update-wire
  "Pure helper (BIP-033 Item 5). Builds the explicit `auto_update` visibility block for `ctl status`."
  [st rctx]
  (let [au (or (schema/safe-map-get rctx :auto-update)
               (schema/safe-map-get st :auto-update)
               {})
        pointer (or (schema/safe-map-get au :pointer)
                    (schema/safe-map-get au "pointer")
                    (schema/safe-map-get st :auto-update-pointer))
        enabled? (boolean (if (contains? au :enabled?)
                            (schema/safe-map-get au :enabled?)
                            (if (contains? au "enabled")
                              (schema/safe-map-get au "enabled")
                              (boolean (schema/non-blank-str? pointer)))))
        auth-count (max 0 (long (or (schema/safe-map-get au :trusted-authorities-count)
                                    (schema/safe-map-get au "trusted_authorities_count")
                                    (count (or (schema/safe-map-get au :trusted-authorities)
                                               (schema/safe-map-get st :trusted-deploy-authorities)
                                               [])))))
        last-check (or (schema/safe-map-get au :last-check-ms)
                       (schema/safe-map-get au "last_check_ms"))
        last-err (or (schema/safe-map-get au :last-error)
                     (schema/safe-map-get au "last_error"))
        disabled-reason (when-not enabled?
                          (or (schema/safe-map-get au :disabled-reason)
                              (schema/safe-map-get au "disabled_reason")
                              "opt-in-flags-not-set"))]
    {"enabled" enabled?
     "pointer" pointer
     "trusted_authorities_count" auth-count
     "last_check_ms" (when (number? last-check) (long last-check))
     "last_error" last-err
     "disabled_reason" disabled-reason}))

(defn- extract-open-peer-ids
  "Pure helper extracting live peer ID strings from a peer map (`p2p-peers` / `ingress-peers`),
   using `safe-map-get` to remain safe on CLJS string-keyed `sorted-map`s."
  [peers-map]
  (if (map? peers-map)
    (vec (keep (fn [[k v]]
                 (let [pid (status-kw-name k nil)
                       v-phase (when (map? v) (schema/safe-map-get v :phase))
                       open-flag (if (map? v) (schema/safe-map-get v :open? ::missing) ::missing)
                       v-open? (if (not= ::missing open-flag)
                                 (boolean open-flag)
                                 (or (nil? v-phase)
                                     (contains? #{:open :connected "open" "connected"} v-phase)))]
                   (when (and (string? pid) (not (str/blank? pid)) v-open?)
                     pid)))
               peers-map))
    []))

(defn derive-node-mesh-summary
  "Pure projection deriving canonical `:mesh-summary` for Node.js (and non-browser) light-nodes
   from single-authority `conn` state plus live `p2p-peers` / `ingress-peers` maps.
   Counts both connected validator / HTTP-relay legs and open direct P2P / ingress peers
   (deduplicated) so `mesh_open_peers` and `peers` match the canonical browser status schema,
   while preserving historical `:last-error` for Rule 5 diagnostics."
  [{:keys [conn p2p-peers ingress-peers]}]
  (let [c (when (map? conn) conn)
        raw-phase (schema/safe-map-get c :phase)
        conn-open? (boolean (or (true? (schema/safe-map-get c :ok?))
                                (= :open raw-phase)
                                (= :connected raw-phase)
                                (= "open" raw-phase)
                                (= "connected" raw-phase)))
        vid-raw (schema/safe-map-get c :validator-id)
        tr-raw (schema/safe-map-get c :transport)
        vid-str (or (status-kw-name vid-raw nil)
                    (status-kw-name tr-raw nil))
        relay-conn? (boolean (and conn-open?
                                  (or (= :http-relay vid-raw)
                                      (= :http-relay tr-raw)
                                      (= "http-relay" vid-str))))
        conn-peer (when conn-open?
                    (if (schema/non-blank-str? vid-str)
                      vid-str
                      "validator"))
        p2p-ids (extract-open-peer-ids p2p-peers)
        ingress-ids (extract-open-peer-ids ingress-peers)
        open-peers (vec (distinct (concat (when conn-peer [conn-peer])
                                          p2p-ids
                                          ingress-ids)))
        dialing-peers (if (and (not conn-open?)
                               (contains? #{:dialing "dialing"} raw-phase)
                               (string? vid-str)
                               (not (str/blank? vid-str)))
                        [vid-str]
                        [])
        closed-peers (if (and (not conn-open?)
                              (contains? #{:down :failed :closed "down" "failed" "closed"} raw-phase)
                              (string? vid-str)
                              (not (str/blank? vid-str)))
                       [vid-str]
                       [])
        diag (schema/safe-map-get c :diagnostics)
        last-err (or (schema/safe-map-get c :last-error)
                     (schema/safe-map-get diag :last-error)
                     (schema/safe-map-get diag :last_error))
        eff-phase (or raw-phase (if (seq open-peers) :open :down))]
    {:phase eff-phase
     :generation (max 0 (g0 c :generation))
     :last-error last-err
     :dropped (max 0 (g0 c :dropped))
     :ignored-stale (max 0 (g0 c :ignored-stale))
     :open-peers open-peers
     :dialing-peers dialing-peers
     :closed-peers closed-peers
     :relay-fallback-active? relay-conn?
     :degraded? (contains? #{:degraded "degraded"} raw-phase)}))

(defn render-status
  "Single canonical Sans-IO status renderer shared by Browser, Node.js Light,
   and JVM Light nodes (plus canonical observability projection for Full Node).
   Reads runtime liveness exclusively from `runtime-ctx` (Rule 4) and never mutates
   or requires persisted `:connected?` / `:connection-error`.
   Returns canonical string-keyed wire map conforming to `bitecho.status/v1`."
  [state runtime-ctx]
  (let [st (or state {})
        rctx (or runtime-ctx {})
        runtime-str (status-kw-name (schema/safe-map-get rctx :runtime) "nodejs")
        now-ms (long (or (schema/safe-map-get rctx :now-ms) (schema/safe-map-get st :now-ms) 0))
        conn (schema/safe-map-get rctx :conn)
        mesh-summary (or (schema/safe-map-get rctx :mesh-summary)
                         (when (and conn (not= "browser" runtime-str))
                           (derive-node-mesh-summary {:conn conn
                                                      :p2p-peers (schema/safe-map-get rctx :p2p-peers)
                                                      :ingress-peers (schema/safe-map-get rctx :ingress-peers)})))
        lock-state (schema/safe-map-get rctx :lock-state)
        sync-state (schema/safe-map-get rctx :sync-state)
        lock-wire (normalize-lock-status lock-state)
        sync-wire (normalize-sync-status st sync-state)
        is-secondary? (= "secondary" (get lock-wire "role"))
        has-live-ctx? (boolean (or conn mesh-summary))
        mesh-open-peers (vec (or (schema/safe-map-get mesh-summary :open-peers) []))
        p2p-rctx-peers (vec (keep (fn [p]
                                    (cond
                                      (string? p) p
                                      (map? p) (or (schema/safe-map-get p :peer) (schema/safe-map-get p "peer"))
                                      :else nil))
                                  (or (schema/safe-map-get rctx :p2p-open-peers) [])))
        user-disconnected? (true? (or (schema/safe-map-get rctx :user-disconnected?)
                                      (schema/safe-map-get mesh-summary :user-disconnected?)))
        p2p-sess-peers (if user-disconnected?
                         []
                         (vec (keep (fn [[_ s]]
                                      (when (true? (schema/safe-map-get (schema/safe-map-get s :p2p) :connected?))
                                        (schema/safe-map-get s :peer)))
                                    (or (schema/safe-map-get st :sessions) {}))))
        open-peers (if user-disconnected?
                     []
                     (vec (distinct (concat mesh-open-peers p2p-rctx-peers p2p-sess-peers))))
        dialing-peers (if user-disconnected?
                        []
                        (vec (or (schema/safe-map-get mesh-summary :dialing-peers) [])))
        closed-peers (vec (or (schema/safe-map-get mesh-summary :closed-peers) []))
        open-count (if user-disconnected?
                     0
                     (if (or (some? mesh-summary) (seq open-peers))
                       (count open-peers)
                       (long (or (schema/safe-map-get rctx :mesh-open-peers)
                                 (schema/safe-map-get st :mesh-open-peers)
                                 0))))
        relay-fallback? (if user-disconnected?
                          false
                          (if (some? mesh-summary)
                            (boolean (schema/safe-map-get mesh-summary :relay-fallback-active? false))
                            (boolean (or (schema/safe-map-get rctx :relay-fallback-active?)
                                         (schema/safe-map-get st :relay-fallback-active?)
                                         false))))
        sessions-map (or (schema/safe-map-get st :sessions) {})
        session-open-count (if user-disconnected? 0 (count-open-sessions sessions-map))
        degraded? (and (not user-disconnected?)
                       (boolean (or (schema/safe-map-get mesh-summary :degraded?)
                                    (= :degraded (schema/safe-map-get conn :phase))
                                    false)))
        raw-phase-base (cond
                         user-disconnected? :closed
                         is-secondary? :standby
                         (some? (schema/safe-map-get mesh-summary :phase)) (schema/safe-map-get mesh-summary :phase)
                         (some? (schema/safe-map-get conn :phase)) (schema/safe-map-get conn :phase)
                         (and has-live-ctx? (pos? open-count)) :open
                         :else :idle)
        raw-phase (if (and (not user-disconnected?)
                           (not is-secondary?)
                           has-live-ctx?
                           (= :idle raw-phase-base)
                           (or (pos? open-count) relay-fallback? (pos? session-open-count)))
                    :open
                    raw-phase-base)
        phase-str (status-kw-name raw-phase "idle")
        eff-gen (max 0 (long (or (schema/safe-map-get mesh-summary :generation)
                                 (schema/safe-map-get conn :generation)
                                 (get lock-wire "generation")
                                 0)))
        diag-last-err (if has-live-ctx?
                        (or (schema/safe-map-get mesh-summary :last-error)
                            (schema/safe-map-get (schema/safe-map-get conn :diagnostics) :last-error)
                            (schema/safe-map-get (schema/safe-map-get conn :diagnostics) :last_error)
                            (schema/safe-map-get conn :last-error))
                        (schema/safe-map-get st :connection-error))
        connected? (cond
                     user-disconnected? false
                     is-secondary? false
                     (contains? rctx :connected?) (boolean (schema/safe-map-get rctx :connected?))
                     has-live-ctx? (boolean (or (pos? open-count)
                                                relay-fallback?
                                                (pos? session-open-count)
                                                (= :open raw-phase)
                                                (= :connected raw-phase)))
                     :else (boolean (schema/safe-map-get st :connected? false)))
        conn-err (if has-live-ctx?
                   (if (and (not degraded?)
                            (or connected? (= :open raw-phase) (= :connected raw-phase)))
                     nil
                     (or (schema/safe-map-get conn :error)
                         diag-last-err))
                   (schema/safe-map-get st :connection-error))
        sync-stalled? (boolean (get sync-wire "stalled"))
        transport-healthy? (cond
                             is-secondary? false
                             (contains? rctx :transport-healthy?) (boolean (schema/safe-map-get rctx :transport-healthy?))
                             has-live-ctx? (compute-transport-healthy?
                                            {:connected? connected?
                                             :degraded? degraded?
                                             :sync-stalled? sync-stalled?
                                             :open-count open-count
                                             :relay-fallback? relay-fallback?
                                             :phase raw-phase})
                             :else (if (contains? st :transport-healthy?)
                                     (boolean (schema/safe-map-get st :transport-healthy?))
                                     (and connected? (nil? conn-err))))
        diagnostics (normalize-diagnostics st rctx phase-str eff-gen diag-last-err)
        inbox-items (or (schema/safe-map-get st :inbox) [])
        sessions-summary (vec (for [[_ s] sessions-map
                                    :let [peer (schema/safe-map-get s :peer)
                                          pname (pubkey->petname st peer)]]
                                (cond-> (select-keys s [:session-id :peer :role :state :tx-seq :epoch :acked-seq :rx-high-seq :replays-deduped :outbox-evicted])
                                  true (assoc :unacked-count (count (or (schema/safe-map-get s :outbox) {})))
                                  pname (assoc :peer-petname pname :peer_petname pname))))
        sessions-detail (vec (for [[sid s] sessions-map
                                   :let [p2p (or (schema/safe-map-get s :p2p) {})
                                         p2p-conn? (boolean (schema/safe-map-get p2p :connected? false))
                                         transport (or (schema/safe-map-get p2p :transport)
                                                       (schema/safe-map-get p2p :remote-transport)
                                                       (schema/safe-map-get (schema/safe-map-get s :p2p-meta) :preferred-transport)
                                                       "mesh")]]
                               {"session_id" sid
                                "peer" (schema/safe-map-get s :peer)
                                "subnet_id" (or (schema/safe-map-get s :subnet-id) (schema/safe-map-get st :subnet-id) "global")
                                "status" (schema/safe-map-get s :state)
                                "p2p_connected" p2p-conn?
                                "p2p_transport" transport
                                "acked_seq" (g0 s :acked-seq)
                                "unacked_count" (count (or (schema/safe-map-get s :outbox) {}))
                                "outbox_evicted" (g0 s :outbox-evicted)
                                "tx_tainted" (boolean (schema/safe-map-get s :tx-tainted? false))
                                "rekey_required" (boolean (schema/safe-map-get s :rekey-required? false))
                                "reoffer_recommended" (boolean (schema/safe-map-get s :reoffer-recommended? false))}))
        petnames-raw (or (schema/safe-map-get st :petnames) {})
        petnames-sorted (try
                          (into (sorted-map) (map (fn [[k v]] [(str k) v]) petnames-raw))
                          (catch #?(:clj Exception :cljs :default) _
                            (sorted-map)))
        dt (or (schema/safe-map-get st :delivery-telemetry) {})
        unacked-aged (compute-unacked-aged-count st now-ms)
        delivery-telemetry-resp {"sent" (g0 dt :sent)
                                 "acked" (g0 dt :acked)
                                 "unacked_aged" unacked-aged
                                 "unacked_age_threshold_ms" (schema/long0 (schema/safe-map-get st :unacked-age-threshold-ms) default-unacked-age-threshold-ms)
                                 "evicted_by_reason" (map->snake-str-map (schema/safe-map-get dt :evicted-by-reason))
                                 "received_but_not_emitted" (map->snake-str-map (schema/safe-map-get dt :received-but-not-emitted))
                                 "fanout" (map->snake-str-map (schema/safe-map-get dt :fanout))
                                 "ring_buffer_count" (count (or (schema/safe-map-get dt :ring-buffer) []))
                                 "ring_buffer_max" default-delivery-ring-max-entries}
        acct (schema/safe-map-get st :account)
        fin-ep (get sync-wire "finalized_epoch")
        epoch (max 0 (long (or (schema/safe-map-get st :epoch) fin-ep 0)))
        balance (max 0 (long (or (schema/safe-map-get acct :balance) (schema/safe-map-get st :balance) 0)))
        spendable (max 0 (long (or (schema/safe-map-get acct :spendable) balance 0)))
        wire-diag (or (schema/safe-map-get st :wire-version-diagnostics) {})
        wire-proto (or (schema/safe-map-get rctx :wire-protocol)
                       {"version" 2
                        "min_supported" 1
                        "max_supported" 2
                        "unsupported_dropped" (g0 wire-diag :unsupported-dropped)
                        "last_unsupported_version" (schema/safe-map-get wire-diag :last-unsupported-version)
                        "wire_format" "fressian-v1"
                        "supported_formats" ["fressian-v1"]
                        "unsupported_format_dropped" (g0 wire-diag :unsupported-format-dropped)
                        "last_unsupported_format" (schema/safe-map-get wire-diag :last-unsupported-format)})
        ver (str (or (schema/safe-map-get rctx :version) schema/version))
        defense-wire (normalize-defense-summary-wire
                      (or (schema/safe-map-get rctx :defense)
                          (schema/safe-map-get st :defense-summary)))
        os-wire (build-os-telemetry (or (schema/safe-map-get rctx :os)
                                        (schema/safe-map-get st :os)))
        wire-kem (when-let [rk (or (schema/safe-map-get st :kem-keys)
                                   (schema/safe-map-get st "kem_keys")
                                   (schema/safe-map-get rctx :kem-keys)
                                   (schema/safe-map-get rctx "kem_keys"))]
                   (sb/kem-keys->wire-map rk))
        raw-bin-sha (or (schema/safe-map-get rctx :binary-sha256)
                        (schema/safe-map-get rctx "binary_sha256")
                        (schema/safe-map-get st :binary-sha256)
                        (schema/safe-map-get st "binary_sha256"))
        norm-bin-sha (when (and (string? raw-bin-sha)
                                (re-matches #"(?i)[0-9a-f]{64}" (str/trim raw-bin-sha)))
                       (schema/lower-trim raw-bin-sha))
        raw-commit (or (schema/safe-map-get rctx :build-commit)
                       (schema/safe-map-get rctx "build_commit")
                       (schema/safe-map-get st :build-commit)
                       (schema/safe-map-get st "build_commit"))
        norm-commit (when (schema/non-blank-str? raw-commit)
                      (str/trim raw-commit))
        net-gen (max 1 (long (or (schema/safe-map-get st :network-generation)
                                 (schema/safe-map-get rctx :network-generation)
                                 1)))
        raw-gcid (or (schema/safe-map-get st :network-genesis-cid)
                     (schema/safe-map-get (schema/safe-map-get st :bootstrap) :network-genesis-cid)
                     (schema/safe-map-get rctx :network-genesis-cid))
        net-gcid (when (schema/non-blank-str? raw-gcid)
                   (schema/lower-trim raw-gcid))]
    (cond-> (merge
             (cond-> {"ok" true
                      "schema_version" status-schema-version
                      "version" ver
                      "runtime" runtime-str
                      "pubkey" (schema/safe-map-get st :pubkey)
                      "subnet_id" (str (or (schema/safe-map-get st :subnet-id) "global"))
                      "subscribed_subnets" (vec (sort (map str (or (schema/safe-map-get st :subscribed-subnets) #{}))))
                      "connected" connected?
                      "transport_healthy" transport-healthy?
                      "phase" phase-str
                      "generation" eff-gen
                      "network_generation" net-gen
                      "network_genesis_cid" net-gcid
                      "finalized_epoch" fin-ep
                      "peers" {"open_count" (max 0 open-count)
                               "p2p_open_count" (max 0 open-count)
                               "session_open_count" (max 0 session-open-count)
                               "open" open-peers
                               "dialing" dialing-peers
                               "closed" closed-peers
                               "relay_fallback_active" relay-fallback?
                               "degraded" degraded?}
                      "auto_update" (normalize-auto-update-wire st rctx)
                      "sessions" sessions-summary
                      "sessions_detail" sessions-detail
                      "petnames_count" (count petnames-sorted)
                      "security_flags" (normalize-security-flags st rctx)
                      "kem_keys" wire-kem
                      "sync" sync-wire
                      "instance_lock" lock-wire
                      "delivery_telemetry" delivery-telemetry-resp
                      "diagnostics" diagnostics
              ;; Backwards-compatible top-level mirrors retained for existing scripts/tools:
                      "connection_error" conn-err
                      "stalled" (get sync-wire "stalled")
                      "stall_duration_ms" (get sync-wire "stall_duration_ms")
                      "finalized_epoch_stalled_count" (get sync-wire "stalled_count")
                      "auto_sync_last_error" (get sync-wire "last_error")
                      "mesh_open_peers" (max 0 open-count)
                      "relay_fallback_active" relay-fallback?
                      "epoch" epoch
                      "balance" balance
                      "spendable" spendable
                      "unread_events" (count (or (schema/safe-map-get st :event-queue) []))
                      "inbox_count" (count inbox-items)
                      "petnames" petnames-sorted
                      "wire_protocol" wire-proto
                      "storage" (build-storage-telemetry (or (schema/safe-map-get rctx :storage) (schema/safe-map-get st :storage)))
                      "latency" (build-latency-telemetry (or (schema/safe-map-get rctx :latency) (schema/safe-map-get st :latency)))}
               norm-bin-sha (assoc "binary_sha256" norm-bin-sha)
               norm-commit (assoc "build_commit" norm-commit))
             (when-let [raw-mem (or (schema/safe-map-get rctx :memory) (schema/safe-map-get st :memory))]
               {"memory" (if (map? raw-mem)
                           (let [nn-m (fn [& ks]
                                        (when-let [v (some #(let [x (schema/safe-map-get raw-mem %)] (when (number? x) x)) ks)]
                                          (max 0 (long v))))
                                 hs (or (schema/safe-map-get raw-mem :heap_spaces) (schema/safe-map-get raw-mem "heap_spaces"))]
                             (cond-> {}
                               (nn-m :rss_bytes :rss-bytes "rss_bytes" "rss-bytes")
                               (assoc "rss_bytes" (nn-m :rss_bytes :rss-bytes "rss_bytes" "rss-bytes"))
                               (nn-m :heap_used_bytes :heap-used-bytes "heap_used_bytes" "heap-used-bytes")
                               (assoc "heap_used_bytes" (nn-m :heap_used_bytes :heap-used-bytes "heap_used_bytes" "heap-used-bytes"))
                               (nn-m :heap_total_bytes :heap-total-bytes "heap_total_bytes" "heap-total-bytes")
                               (assoc "heap_total_bytes" (nn-m :heap_total_bytes :heap-total-bytes "heap_total_bytes" "heap-total-bytes"))
                               (nn-m :external_bytes :external-bytes "external_bytes" "external-bytes")
                               (assoc "external_bytes" (nn-m :external_bytes :external-bytes "external_bytes" "external-bytes"))
                               (nn-m :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes" "array-buffers-bytes")
                               (assoc "array_buffers_bytes" (nn-m :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes" "array-buffers-bytes"))
                               (some? hs)
                               (assoc "heap_spaces" hs)))
                           raw-mem)})
             (when-let [oha (normalize-off-heap-attribution-wire
                             (or (schema/safe-map-get rctx :off-heap-attribution)
                                 (schema/safe-map-get st :off_heap_attribution)
                                 (schema/safe-map-get st "off_heap_attribution")))]
               {"off_heap_attribution" oha}))
      (some? os-wire) (assoc "os" os-wire)
      (some? defense-wire) (assoc "defense" defense-wire))))

(defn normalize-defense-summary-wire
  "BIP-030 §2.4: Normalizes a `defense-status-summary` map into canonical snake_case
   wire format for light-node `ctl status` and full-node `/statusz`."
  [defense-summary]
  (when (map? defense-summary)
    {"enabled" (boolean (if (contains? defense-summary :enabled)
                          (schema/safe-map-get defense-summary :enabled)
                          (schema/safe-map-get defense-summary "enabled" true)))
     "policy_generation" (max 0 (g0 defense-summary :policy-generation :policy_generation "policy_generation"))
     "tracked_sources" (max 0 (g0 defense-summary :tracked-sources :tracked_sources "tracked_sources"))
     "max_tracked_sources" (max 1 (long (or (schema/safe-map-get defense-summary :max-tracked-sources)
                                            (schema/safe-map-get defense-summary :max_tracked_sources)
                                            (schema/safe-map-get defense-summary "max_tracked_sources")
                                            4096)))
     "active_bans" (max 0 (g0 defense-summary :active-bans :active_bans "active_bans"))
     "relay_legs_active" (max 0 (g0 defense-summary :relay-legs-active :relay_legs_active "relay_legs_active"))
     "relay_legs_max" (max 1 (long (or (schema/safe-map-get defense-summary :relay-legs-max)
                                       (schema/safe-map-get defense-summary :relay_legs_max)
                                       (schema/safe-map-get defense-summary "relay_legs_max")
                                       128)))
     "pressure_state" (status-kw-name (or (schema/safe-map-get defense-summary :pressure-state)
                                          (schema/safe-map-get defense-summary :pressure_state)
                                          (schema/safe-map-get defense-summary "pressure_state"))
                                      "nominal")
     "counters" (map->snake-str-map (or (schema/safe-map-get defense-summary :counters)
                                        (schema/safe-map-get defense-summary "counters")
                                        {}))
     "phase2" (map->snake-str-map (or (schema/safe-map-get defense-summary :phase2)
                                      (schema/safe-map-get defense-summary "phase2")
                                      {}))}))

(def default-latency-ring-max
  "BIP-025 §5.3: Bounded 60-sample ring buffer window for latency telemetry."
  60)

(def default-latency-thresholds
  "BIP-025 §5.3: Default threshold (ms) for loud Rule 5 latency diagnostics."
  {:state-save-ms 250
   :ctl-ms 200
   :event-loop-lag-ms 500
   :snapshot-encode-ms 250})

(defn record-latency-sample
  "BIP-025 §5.3: Purely appends `sample-ms` to a bounded latency ring buffer (default 60 samples).
   If `warn-ms` is exceeded, emits a counted Rule 5 `:diagnose` effect with `diag-reason`.
   Returns `[new-ring effects]`."
  ([ring sample-ms]
   (record-latency-sample ring sample-ms nil))
  ([ring sample-ms {:keys [max-samples warn-ms diag-reason]}]
   (let [cap (max 1 (long (or max-samples default-latency-ring-max)))
         val-ms (max 0 (schema/long0 sample-ms))
         v (conj (vec (or ring [])) val-ms)
         trimmed (if (> (count v) cap)
                   (subvec v (- (count v) cap))
                   v)
         effs (if (and (number? warn-ms) (> val-ms (long warn-ms)) (some? diag-reason))
                [{:fx/type :fx/diagnose
                  :reason diag-reason
                  :value-ms val-ms
                  :threshold-ms (long warn-ms)}]
                [])]
     [trimmed effs])))

(defn summarize-latency-ring
  "BIP-025 §5.3: Purely summarizes a latency sample sequence into `{\"last\" n \"p95\" n \"max\" n}`
   satisfying `0 <= last, p95 <= max`."
  [samples]
  (let [xs (mapv #(max 0 (long %)) (filter number? (or samples [])))]
    (if (empty? xs)
      {"last" 0 "p95" 0 "max" 0}
      (let [sorted (vec (sort xs))
            n (count sorted)
            p95-idx (min (dec n) (max 0 (dec (long (platform/ceil (* 0.95 (double n)))))))]
        {"last" (peek xs)
         "p95" (nth sorted p95-idx)
         "max" (peek sorted)}))))

(defn build-storage-telemetry
  "BIP-025 §5.3: Normalizes optional storage metrics into canonical snake_case wire map."
  [storage-ctx]
  (let [s (or storage-ctx {})
        by-tier (or (schema/safe-map-get s :cache-entries-by-tier)
                    (schema/safe-map-get s "cache_entries_by_tier")
                    {})]
    {"state_bytes" (max 0 (g0 s :state-bytes "state_bytes"))
     "cache_bytes" (max 0 (g0 s :cache-bytes "cache_bytes"))
     "cache_index_bytes" (max 0 (g0 s :cache-index-bytes "cache_index_bytes"))
     "cache_entries" (max 0 (g0 s :cache-entries "cache_entries"))
     "cache_entries_by_tier" {"pinned" (max 0 (g0 by-tier :pinned "pinned"))
                              "active_pointer" (max 0 (g0 by-tier :active-pointer "active_pointer"))
                              "historical_unreferenced" (max 0 (g0 by-tier :historical-unreferenced "historical_unreferenced"))}
     "cache_budget_bytes" (max 0 (g0 s :cache-budget-bytes "cache_budget_bytes"))
     "events_log_bytes" (max 0 (g0 s :events-log-bytes "events_log_bytes"))
     "events_log_max_bytes" (max 0 (g0 s :events-log-max-bytes "events_log_max_bytes"))
     "host_free_disk_bytes" (let [hf (or (schema/safe-map-get s :host-free-disk-bytes) (schema/safe-map-get s "host_free_disk_bytes"))]
                              (when (number? hf) (max 0 (long hf))))}))

(defn build-latency-telemetry
  "BIP-025 §5.3: Normalizes latency ring buffers into canonical `last`/`p95`/`max` summaries."
  [latency-ctx]
  (let [l (or latency-ctx {})
        norm (fn [k-kw k-str]
               (let [v (or (schema/safe-map-get l k-kw) (schema/safe-map-get l k-str))]
                 (if (map? v)
                   {"last" (max 0 (g0 v "last" :last))
                    "p95" (max 0 (g0 v "p95" :p95))
                    "max" (max 0 (g0 v "max" :max))}
                   (summarize-latency-ring v))))]
    {"state_save_latency_ms" (norm :state-save-ms "state_save_latency_ms")
     "ctl_latency_ms" (norm :ctl-ms "ctl_latency_ms")
     "event_loop_lag_ms" (norm :event-loop-lag-ms "event_loop_lag_ms")
     "snapshot_encode_ms" (norm :snapshot-encode-ms "snapshot_encode_ms")}))

(defn project-browser-status
  "Thin pure projection over `(render-status state runtime-ctx)` for Browser JS consumers:
   preserves ALL canonical snake_case keys verbatim at top level and projects backwards-compatible
   camelCase aliases so existing UI code continues working without schema drift."
  [canonical-status browser-extras]
  (let [canon (or canonical-status {})
        peers (get canon "peers" {})
        dt (get canon "delivery_telemetry" {})
        camel-aliases {"subnetId" (get canon "subnet_id")
                       "transportHealthy" (get canon "transport_healthy")
                       "meshConnected" (pos? (schema/long0 (get canon "mesh_open_peers")))
                       "meshOpenPeers" (schema/long0 (get canon "mesh_open_peers"))
                       "relayFallbackActive" (boolean (get canon "relay_fallback_active"))
                       "connectedNodes" (vec (get peers "open" []))
                       "closedNodes" (vec (get peers "closed" []))
                       "dialingNodes" (vec (get peers "dialing" []))
                       "degraded" (boolean (get peers "degraded"))
                       "deliveryTelemetry" {"sent" (schema/long0 (get dt "sent"))
                                            "acked" (schema/long0 (get dt "acked"))
                                            "unackedAged" (schema/long0 (get dt "unacked_aged"))
                                            "evictedByReason" (get dt "evicted_by_reason" {})
                                            "receivedButNotEmitted" (get dt "received_but_not_emitted" {})
                                            "fanout" (get dt "fanout" {})
                                            "ringBufferCount" (schema/long0 (get dt "ring_buffer_count"))}
                       "securityFlags" (get canon "security_flags")
                       "kemKeys" (get canon "kem_keys")
                       "instanceLock" (get canon "instance_lock")
                       "autoSync" (get canon "sync")}]
    (merge camel-aliases
           (or browser-extras {})
           canon)))

;; =============================================================================
;; BIP-027 S4: Pure OS Telemetry Parsers & Loud Threshold Hysteresis
;; =============================================================================

(defn parse-proc-net-tcp
  "BIP-027 S4: Purely parses Linux `/proc/net/tcp` (and optional `/proc/net/tcp6`) text into
   `{:established n :close_wait n :time_wait n :listen n :total n}`."
  ([tcp-content]
   (parse-proc-net-tcp tcp-content nil))
  ([tcp-content tcp6-content]
   (let [all-lines (concat (when (string? tcp-content) (str/split-lines tcp-content))
                           (when (string? tcp6-content) (str/split-lines tcp6-content)))]
     (reduce (fn [acc line]
               (let [trimmed (str/trim (or line ""))]
                 (if (or (str/blank? trimmed)
                         (str/starts-with? trimmed "sl"))
                   acc
                   (let [cols (str/split trimmed #"\s+")]
                     (if (>= (count cols) 4)
                       (let [st (str/upper-case (nth cols 3))
                             acc1 (update acc :total inc)]
                         (case st
                           "01" (update acc1 :established inc)
                           "08" (update acc1 :close_wait inc)
                           "06" (update acc1 :time_wait inc)
                           "0A" (update acc1 :listen inc)
                           acc1))
                       acc)))))
             {:established 0
              :close_wait 0
              :time_wait 0
              :listen 0
              :total 0}
             all-lines))))

(defn parse-proc-stat-cpu
  "BIP-027 S4: Purely parses the aggregate `cpu ` line from `/proc/stat` into a map of jiffies
   `{:user :nice :system :idle :iowait :irq :softirq :steal :total}` or `nil` if unparseable."
  [content]
  (when (string? content)
    (when-let [cpu-line (first (filter #(str/starts-with? (str/trim %) "cpu ")
                                       (str/split-lines content)))]
      (let [parts (rest (str/split (str/trim cpu-line) #"\s+"))
            nums (mapv #(or (schema/parse-long-safe %) 0) parts)]
        (when (>= (count nums) 4)
          (let [u (nth nums 0 0)
                ni (nth nums 1 0)
                sy (nth nums 2 0)
                id (nth nums 3 0)
                io (nth nums 4 0)
                irq (nth nums 5 0)
                sirq (nth nums 6 0)
                steal (nth nums 7 0)
                total (reduce + 0 nums)]
            {:user u
             :nice ni
             :system sy
             :idle id
             :iowait io
             :irq irq
             :softirq sirq
             :steal steal
             :total total}))))))

(defn- round-2dp
  [x]
  (let [clamped (max 0.0 (min 100.0 (double x)))]
    (/ (double (platform/round (* 100.0 clamped)))
       100.0)))

(defn compute-cpu-usage-pct
  "BIP-027 S4: Purely computes `{:usage_pct x :steal_pct y}` in `[0.0..100.0]` from two
   `/proc/stat` CPU samples (either raw strings or parsed maps from `parse-proc-stat-cpu`)."
  [prev-sample curr-sample]
  (let [p (if (string? prev-sample) (parse-proc-stat-cpu prev-sample) prev-sample)
        c (if (string? curr-sample) (parse-proc-stat-cpu curr-sample) curr-sample)]
    (if (and (map? p) (map? c))
      (let [d-total (- (long (:total c 0)) (long (:total p 0)))
            d-idle (+ (- (long (:idle c 0)) (long (:idle p 0)))
                      (- (long (:iowait c 0)) (long (:iowait p 0))))
            d-steal (max 0 (- (long (:steal c 0)) (long (:steal p 0))))]
        (if (pos? d-total)
          {:usage_pct (round-2dp (* 100.0 (/ (double (max 0 (- d-total d-idle))) (double d-total))))
           :steal_pct (round-2dp (* 100.0 (/ (double d-steal) (double d-total))))}
          {:usage_pct 0.0 :steal_pct 0.0}))
      {:usage_pct 0.0 :steal_pct 0.0})))

(defn parse-proc-meminfo
  "BIP-027 S4: Purely parses `/proc/meminfo` into host RAM & swap byte metrics:
   `{:total_bytes n :free_bytes n :available_bytes n :swap_total_bytes n :swap_used_bytes n}`."
  [content]
  (let [kv (reduce (fn [acc line]
                     (let [trimmed (str/trim (or line ""))
                           parts (str/split trimmed #"\s+")]
                       (if (>= (count parts) 2)
                         (let [k (first parts)
                               v (schema/parse-long-safe (second parts))]
                           (if (some? v)
                             (assoc acc k (* (long v) 1024))
                             acc))
                         acc)))
                   {}
                   (when (string? content) (str/split-lines content)))
        swap-total (long (get kv "SwapTotal:" 0))
        swap-free (long (get kv "SwapFree:" 0))]
    {:total_bytes (long (get kv "MemTotal:" 0))
     :free_bytes (long (get kv "MemFree:" 0))
     :available_bytes (long (get kv "MemAvailable:" 0))
     :swap_total_bytes swap-total
     :swap_used_bytes (max 0 (- swap-total swap-free))}))

(defn parse-proc-self-limits-nofile
  "Purely parses Linux `/proc/self/limits` text for the `Max open files` row.
   Returns `{:soft <long|nil> :hard <long|nil>}`, normalizing `unlimited` or
   missing/malformed entries to `nil`."
  [content]
  (if-not (string? content)
    {:soft nil :hard nil}
    (let [line (some (fn [l]
                       (let [trimmed (str/trim (or l ""))]
                         (when (str/starts-with? trimmed "Max open files")
                           trimmed)))
                     (str/split-lines content))]
      (if-not line
        {:soft nil :hard nil}
        (let [rest-str (str/trim (subs line (count "Max open files")))
              parts (str/split rest-str #"\s+")
              soft-raw (first parts)
              hard-raw (second parts)]
          {:soft (schema/parse-long-safe soft-raw)
           :hard (schema/parse-long-safe hard-raw)})))))

(defn compute-fd-utilization-pct
  "Purely computes `(open_fds / fd_limit_soft) * 100.0` rounded to 2 decimal places.
   Returns `nil` if `open-fds` is nil/non-number or `fd-limit-soft` is nil/`<= 0`."
  [open-fds fd-limit-soft]
  (when (and (number? open-fds)
             (number? fd-limit-soft)
             (pos? (long fd-limit-soft)))
    (let [raw (* 100.0 (/ (double (max 0 (long open-fds)))
                          (double (long fd-limit-soft))))
          rounded (/ (double (platform/round (* raw 100.0)))
                     100.0)]
      (max 0.0 rounded))))

(def default-os-thresholds
  "BIP-027 S4: Default loud threshold values & hysteresis window for host OS telemetry."
  {:close-wait-high 100
   :open-fds-high 512
   :fd-utilization-high-pct 75.0
   :fd-utilization-reset-pct 60.0
   :disk-free-low-bytes (* 512 1024 1024)
   :cpu-steal-high-pct 20.0
   :swap-used-high-bytes (* 256 1024 1024)
   :hysteresis-ticks 2})

(defn build-fd-pressure-event
  "Purely builds a structured `fd-pressure-high` JSONL event map for light-node
   `auto-sync` emission when `fd_utilization_pct >= threshold`, or `nil` otherwise."
  ([os-sample]
   (build-fd-pressure-event os-sample nil))
  ([os-sample thresholds]
   (let [cfg (merge default-os-thresholds thresholds)
         thresh (double (:fd-utilization-high-pct cfg 75.0))
         s (or os-sample {})
         fds (or (schema/safe-map-get s :open_fds) (schema/safe-map-get s "open_fds"))
         fd-limit (or (schema/safe-map-get s :fd_limit_soft) (schema/safe-map-get s "fd_limit_soft"))
         util (or (let [u (or (schema/safe-map-get s :fd_utilization_pct) (schema/safe-map-get s "fd_utilization_pct"))]
                    (when (number? u) (max 0.0 (double u))))
                  (compute-fd-utilization-pct fds fd-limit))]
     (when (and (number? util) (>= util thresh))
       {"event" "fd-pressure-high"
        "open_fds" (when (number? fds) (max 0 (long fds)))
        "fd_limit_soft" (when (number? fd-limit) (max 0 (long fd-limit)))
        "fd_utilization_pct" util
        "threshold_pct" thresh}))))

(defn init-os-threshold-state
  "BIP-027 S4: Initializes pure OS threshold hysteresis & diagnostic counter state."
  []
  {:streaks {:close_wait_high 0
             :cpu_steal_high 0}
   :counts {:close_wait_high 0
            :open_fds_high 0
            :fd_pressure_high 0
            :disk_free_low 0
            :cpu_steal_high 0
            :swap_used_high 0}
   :active {:close_wait_high false
            :open_fds_high false
            :fd_pressure_high false
            :disk_free_low false
            :cpu_steal_high false
            :swap_used_high false}})

(defn evaluate-os-thresholds
  "BIP-027 S4: Purely evaluates OS telemetry sample against loud thresholds with sustained-2-tick
   hysteresis for `:close_wait_high` and `:cpu_steal_high`, and immediate breach detection for
   `:open_fds_high`, `:fd-pressure-high` (`>= 75%` of `fd_limit_soft`), `:disk_free_low`, and
   `:swap_used_high`.
   Returns `[new-state effects]`."
  ([prev-state os-sample]
   (evaluate-os-thresholds prev-state os-sample nil))
  ([prev-state os-sample thresholds]
   (let [st (merge (init-os-threshold-state) prev-state)
         cfg (merge default-os-thresholds thresholds)
         hyst (max 1 (long (:hysteresis-ticks cfg 2)))
         s (or os-sample {})
         cw (long (or (schema/safe-map-get s :close_wait)
                      (schema/safe-map-get (schema/safe-map-get s :sockets) :close_wait)
                      0))
         steal (double (or (schema/safe-map-get s :cpu_steal_pct)
                           (schema/safe-map-get (schema/safe-map-get s :cpu) :steal_pct)
                           0.0))
         fds (or (schema/safe-map-get s :open_fds) (schema/safe-map-get s "open_fds"))
         fd-limit (or (schema/safe-map-get s :fd_limit_soft) (schema/safe-map-get s "fd_limit_soft"))
         fd-util (or (let [u (or (schema/safe-map-get s :fd_utilization_pct) (schema/safe-map-get s "fd_utilization_pct"))]
                       (when (number? u) (max 0.0 (double u))))
                     (compute-fd-utilization-pct fds fd-limit))
         disk-free (or (schema/safe-map-get s :disk_free_bytes)
                       (schema/safe-map-get (schema/safe-map-get s :disk) :free_bytes))
         swap-used (or (schema/safe-map-get s :swap_used_bytes)
                       (schema/safe-map-get (schema/safe-map-get s :swap) :used_bytes))
         cw-breach? (> cw (long (:close-wait-high cfg)))
         cw-streak (if cw-breach? (inc (long (get-in st [:streaks :close_wait_high] 0))) 0)
         cw-fire? (>= cw-streak hyst)
         steal-breach? (> steal (double (:cpu-steal-high-pct cfg)))
         steal-streak (if steal-breach? (inc (long (get-in st [:streaks :cpu_steal_high] 0))) 0)
         steal-fire? (>= steal-streak hyst)
         fds-fire? (and (number? fds) (> (long fds) (long (:open-fds-high cfg))))
         fd-pressure-thresh (double (:fd-utilization-high-pct cfg 75.0))
         fd-pressure-reset (double (:fd-utilization-reset-pct cfg 60.0))
         prev-fd-active? (boolean (get-in st [:active :fd_pressure_high] false))
         fd-pressure-active? (cond
                               (not (number? fd-util)) false
                               (>= (double fd-util) fd-pressure-thresh) true
                               (and prev-fd-active? (>= (double fd-util) fd-pressure-reset)) true
                               :else false)
         fd-pressure-fire? (and (not prev-fd-active?) fd-pressure-active?)
         disk-fire? (and (number? disk-free) (< (long disk-free) (long (:disk-free-low-bytes cfg))))
         swap-fire? (and (number? swap-used) (> (long swap-used) (long (:swap-used-high-bytes cfg))))
         effs (cond-> []
                cw-fire? (conj {:fx/type :fx/diagnose :reason :close_wait_high :value cw :threshold (:close-wait-high cfg)})
                fds-fire? (conj {:fx/type :fx/diagnose :reason :open_fds_high :value (long fds) :threshold (:open-fds-high cfg)})
                fd-pressure-fire? (conj {:fx/type :fx/diagnose
                                         :reason :fd-pressure-high
                                         :value (double fd-util)
                                         :open-fds (when (number? fds) (long fds))
                                         :fd-limit-soft (when (number? fd-limit) (long fd-limit))
                                         :threshold fd-pressure-thresh})
                disk-fire? (conj {:fx/type :fx/diagnose :reason :disk_free_low :value (long disk-free) :threshold (:disk-free-low-bytes cfg)})
                steal-fire? (conj {:fx/type :fx/diagnose :reason :cpu_steal_high :value steal :threshold (:cpu-steal-high-pct cfg)})
                swap-fire? (conj {:fx/type :fx/diagnose :reason :swap_used_high :value (long swap-used) :threshold (:swap-used-high-bytes cfg)}))
         st' (-> st
                 (assoc-in [:streaks :close_wait_high] cw-streak)
                 (assoc-in [:streaks :cpu_steal_high] steal-streak)
                 (assoc :active {:close_wait_high cw-fire?
                                 :open_fds_high fds-fire?
                                 :fd_pressure_high fd-pressure-active?
                                 :disk_free_low disk-fire?
                                 :cpu_steal_high steal-fire?
                                 :swap_used_high swap-fire?})
                 (cond-> cw-fire? (update-in [:counts :close_wait_high] schema/inc0))
                 (cond-> fds-fire? (update-in [:counts :open_fds_high] schema/inc0))
                 (cond-> fd-pressure-fire? (update-in [:counts :fd_pressure_high] schema/inc0))
                 (cond-> disk-fire? (update-in [:counts :disk_free_low] schema/inc0))
                 (cond-> steal-fire? (update-in [:counts :cpu_steal_high] schema/inc0))
                 (cond-> swap-fire? (update-in [:counts :swap_used_high] schema/inc0)))]
     [st' effs])))

(defn build-os-telemetry
  "BIP-027 S4: Normalizes host OS telemetry into canonical `bitecho.status/v1` `os` wire map."
  [os-ctx]
  (when (map? os-ctx)
    (let [socks (or (schema/safe-map-get os-ctx :sockets) (schema/safe-map-get os-ctx "sockets") {})
          cpu (or (schema/safe-map-get os-ctx :cpu) (schema/safe-map-get os-ctx "cpu") {})
          mem (or (schema/safe-map-get os-ctx :memory) (schema/safe-map-get os-ctx "memory") {})
          swp (or (schema/safe-map-get os-ctx :swap) (schema/safe-map-get os-ctx "swap") {})
          dsk (or (schema/safe-map-get os-ctx :disk) (schema/safe-map-get os-ctx "disk") {})
          fds (or (schema/safe-map-get os-ctx :open_fds) (schema/safe-map-get os-ctx "open_fds"))
          fd-limit (or (schema/safe-map-get os-ctx :fd_limit_soft) (schema/safe-map-get os-ctx "fd_limit_soft"))
          fd-util (or (let [u (or (schema/safe-map-get os-ctx :fd_utilization_pct) (schema/safe-map-get os-ctx "fd_utilization_pct"))]
                        (when (number? u) (max 0.0 (double u))))
                      (compute-fd-utilization-pct fds fd-limit))
          thresh (or (schema/safe-map-get os-ctx :thresholds) (schema/safe-map-get os-ctx "thresholds"))
          fd-pressure (cond
                        (some? (schema/safe-map-get os-ctx :fd_pressure)) (boolean (schema/safe-map-get os-ctx :fd_pressure))
                        (some? (schema/safe-map-get os-ctx "fd_pressure")) (boolean (schema/safe-map-get os-ctx "fd_pressure"))
                        (and (map? thresh) (some? (schema/safe-map-get thresh :fd_pressure_high))) (boolean (schema/safe-map-get thresh :fd_pressure_high))
                        (and (map? thresh) (some? (schema/safe-map-get thresh "fd_pressure_high"))) (boolean (schema/safe-map-get thresh "fd_pressure_high"))
                        (number? fd-util) (>= (double fd-util) (double (:fd-utilization-high-pct default-os-thresholds)))
                        :else nil)
          nn-long (fn [m k1 k2] (max 0 (g0 m k1 k2)))
          nn-dbl (fn [m k1 k2] (max 0.0 (double (or (schema/safe-map-get m k1) (schema/safe-map-get m k2) 0.0))))]
      (cond-> {"sockets" {"established" (nn-long socks :established "established")
                          "close_wait" (nn-long socks :close_wait "close_wait")
                          "time_wait" (nn-long socks :time_wait "time_wait")
                          "listen" (nn-long socks :listen "listen")
                          "total" (nn-long socks :total "total")}
               "cpu" {"usage_pct" (nn-dbl cpu :usage_pct "usage_pct")
                      "steal_pct" (nn-dbl cpu :steal_pct "steal_pct")}
               "memory" {"total_bytes" (nn-long mem :total_bytes "total_bytes")
                         "free_bytes" (nn-long mem :free_bytes "free_bytes")
                         "available_bytes" (nn-long mem :available_bytes "available_bytes")}
               "swap" {"total_bytes" (nn-long swp :total_bytes "total_bytes")
                       "used_bytes" (nn-long swp :used_bytes "used_bytes")}
               "disk" {"free_bytes" (let [v (or (schema/safe-map-get dsk :free_bytes) (schema/safe-map-get dsk "free_bytes"))]
                                      (when (number? v) (max 0 (long v))))
                       "total_bytes" (let [v (or (schema/safe-map-get dsk :total_bytes) (schema/safe-map-get dsk "total_bytes"))]
                                       (when (number? v) (max 0 (long v))))}
               "open_fds" (when (number? fds) (max 0 (long fds)))
               "fd_limit_soft" (when (number? fd-limit) (max 0 (long fd-limit)))
               "fd_utilization_pct" fd-util
               "fd_pressure" fd-pressure}
        (map? thresh)
        (assoc "thresholds" (map->snake-str-map thresh))))))

(defn- normalize-off-heap-attribution-wire
  [raw]
  (when (map? raw)
    (let [nn-opt (fn [k1 k2]
                   (let [v (or (schema/safe-map-get raw k1) (schema/safe-map-get raw k2))]
                     (when (number? v) (max 0 (long v)))))
          dbl-opt (fn [k1 k2]
                    (let [v (or (schema/safe-map-get raw k1) (schema/safe-map-get raw k2))]
                      (when (number? v) (max 0.0 (double v)))))
          signed-opt (fn [k1 k2]
                       (let [v (or (schema/safe-map-get raw k1) (schema/safe-map-get raw k2))]
                         (when (number? v) (long v))))
          missing (or (schema/safe-map-get raw :missing-sources) (schema/safe-map-get raw "missing_sources"))
          gc-mode (or (schema/safe-map-get raw :gc-attribution-mode) (schema/safe-map-get raw "gc_attribution_mode"))]
      (cond-> {"agent_conns_count" (nn-opt :agent-conns-count "agent_conns_count")
               "peer_ice_pwds_count" (nn-opt :peer-ice-pwds-count "peer_ice_pwds_count")
               "passthrough_active_pairs" (nn-opt :passthrough-active-pairs "passthrough_active_pairs")
               "hot_blob_cache_bytes" (nn-opt :hot-blob-cache-bytes "hot_blob_cache_bytes")
               "relay_queue_bytes" (nn-opt :relay-queue-bytes "relay_queue_bytes")
               "datachannel_queue_bytes" (nn-opt :datachannel-queue-bytes "datachannel_queue_bytes")
               "snapshot_scratch_ab_bytes" (nn-opt :snapshot-scratch-ab-bytes "snapshot_scratch_ab_bytes")
               "state_machine_ab_bytes" (nn-opt :state-machine-ab-bytes "state_machine_ab_bytes")
               "datachannel_session_ab_bytes" (nn-opt :datachannel-session-ab-bytes "datachannel_session_ab_bytes")
               "tls_http_static_ab_bytes" (nn-opt :tls-http-static-ab-bytes "tls_http_static_ab_bytes")
               "node_runtime_baseline_ab_bytes" (nn-opt :node-runtime-baseline-ab-bytes "node_runtime_baseline_ab_bytes")
               "v8_pending_gc_ab_bytes" (nn-opt :v8-pending-gc-ab-bytes "v8_pending_gc_ab_bytes")
               "attributed_array_buffers_bytes" (nn-opt :attributed-array-buffers-bytes "attributed_array_buffers_bytes")
               "array_buffers_bytes" (nn-opt :array-buffers-bytes "array_buffers_bytes")
               "external_bytes" (nn-opt :external-bytes "external_bytes")
               "unattributed_array_buffers_bytes" (nn-opt :unattributed-array-buffers-bytes "unattributed_array_buffers_bytes")
               "unattributed_ab_pct" (dbl-opt :unattributed-ab-pct "unattributed_ab_pct")
               "unattributed_rss_bytes_heuristic" (signed-opt :unattributed-rss-bytes-heuristic "unattributed_rss_bytes_heuristic")}
        (some? gc-mode)
        (assoc "gc_attribution_mode" (status-kw-name gc-mode "no-expose-gc"))
        (seq missing)
        (assoc "missing_sources" (mapv #(if (keyword? %) (subs (str %) 1) (str %)) missing))))))

(defn normalize-storage-rpc-metering-wire
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4: Normalizes a `storage-metering-status-summary`
   map into canonical bounded snake_case wire format for Full Node `/statusz` (Node + JVM).
   CLJS `sorted-map`-safe via `safe-map-get`."
  [m]
  (when (map? m)
    (let [raw-mode (or (schema/safe-map-get m :mode) (schema/safe-map-get m "mode"))
          mode-str (if (or (= raw-mode :enforce) (= raw-mode "enforce")) "enforce" "shadow")
          nn (fn [k1 k2]
               (let [v (or (schema/safe-map-get m k1) (schema/safe-map-get m k2))]
                 (max 0 (long (if (number? v) v 0)))))]
      (into {"mode" mode-str "enforce_enabled" (= mode-str "enforce")}
            (map (fn [k] [k (nn (keyword k) k)]))
            ["total_requests" "would_charge_count" "charged_count" "rejected_unpaid_count"
             "dedupe_hits" "dedupe_entries" "voucher_auth_ok" "voucher_auth_failed"
             "total_would_charge_ech" "total_charged_ech" "total_ech_metered"]))))

(defn merge-full-node-statusz-contract
  "Merges canonical Stage B observability keys (`schema_version`, `security_flags`,
   `instance_lock`, normalized `diagnostics`, BIP-027 `:os`, off-heap `memory` detail,
   and `off_heap_attribution`) into Full Node `/statusz` without breaking existing fleet
   monitoring fields (`node_id`, `role`, `leader`, `term`, `finalized_epoch`, `memory`, `passthrough`)."
  [base-statusz runtime-ctx]
  (let [base (or base-statusz {})
        rctx (or runtime-ctx {})
        kw-keys? (boolean (some keyword? (keys base)))
        sec-flags (or (schema/safe-map-get base :security_flags)
                      (schema/safe-map-get base "security_flags")
                      (normalize-security-flags {} rctx))
        sec-flags-norm (if (map? sec-flags)
                         (assoc sec-flags
                                "subnet_override" (boolean (or (get sec-flags "subnet_override")
                                                               (get sec-flags "subnet_id_overridden")
                                                               false))
                                "keystore_tier" (or (get sec-flags "keystore_tier")
                                                    (get sec-flags "keystore_security_tier")
                                                    "ephemeral-memory"))
                         (normalize-security-flags {} rctx))
        lock-wire (normalize-lock-status (schema/safe-map-get rctx :lock-state))
        existing-diag (or (schema/safe-map-get base :diagnostics)
                          (schema/safe-map-get base "diagnostics")
                          {})
        lock-diags (or (schema/safe-map-get (schema/safe-map-get rctx :lock-state) :diagnostics) {})
        os-thresh-counts (schema/safe-map-get rctx :os-threshold-counts)
        key-fn (if kw-keys? keyword name)
        shadow-div (extract-shadow-divergences existing-diag (schema/safe-map-get rctx :diagnostics) base)
        merged-diag (cond-> (merge existing-diag
                                   {(key-fn :duplicate_serve_instance_rejected) (g0 lock-diags :duplicate-serve-instance-rejected)
                                    (key-fn :stale_serve_lock_reclaimed) (g0 lock-diags :stale-serve-lock-reclaimed)
                                    (key-fn :shadow_divergences) shadow-div})
                      (map? os-thresh-counts)
                      (merge (into {} (map (fn [k] [(key-fn k) (g0 os-thresh-counts k)])
                                           [:close_wait_high :open_fds_high :fd_pressure_high
                                            :disk_free_low :cpu_steal_high :swap_used_high]))))
        storage-wire (build-storage-telemetry (or (schema/safe-map-get rctx :storage)
                                                  (schema/safe-map-get base :storage)
                                                  (schema/safe-map-get base "storage")))
        latency-wire (build-latency-telemetry (or (schema/safe-map-get rctx :latency)
                                                  (schema/safe-map-get base :latency)
                                                  (schema/safe-map-get base "latency")))
        os-wire (build-os-telemetry (or (schema/safe-map-get rctx :os)
                                        (schema/safe-map-get base :os)
                                        (schema/safe-map-get base "os")))
        off-heap-wire (normalize-off-heap-attribution-wire
                       (or (schema/safe-map-get rctx :off-heap-attribution)
                           (schema/safe-map-get base :off_heap_attribution)
                           (schema/safe-map-get base "off_heap_attribution")))
        raw-mem (or (schema/safe-map-get base :memory) (schema/safe-map-get base "memory"))
        enriched-mem (when (map? raw-mem)
                       (let [ab (or (schema/safe-map-get raw-mem :array_buffers_bytes)
                                    (schema/safe-map-get raw-mem :array-buffers-bytes)
                                    (schema/safe-map-get raw-mem "array_buffers_bytes"))
                             ext (or (schema/safe-map-get raw-mem :external_bytes)
                                     (schema/safe-map-get raw-mem :external-bytes)
                                     (schema/safe-map-get raw-mem "external_bytes"))
                             max-old (or (schema/safe-map-get raw-mem :max_old_space_mb)
                                         (schema/safe-map-get raw-mem "max_old_space_mb")
                                         (schema/safe-map-get rctx :max-old-space-mb))
                             heap-spaces (or (schema/safe-map-get raw-mem :heap_spaces)
                                             (schema/safe-map-get raw-mem "heap_spaces")
                                             (schema/safe-map-get rctx :heap-spaces))
                             jvm-pools (or (schema/safe-map-get raw-mem :jvm_buffer_pools)
                                           (schema/safe-map-get raw-mem "jvm_buffer_pools")
                                           (schema/safe-map-get rctx :jvm-buffer-pools))]
                         (cond-> raw-mem
                           (number? ab) (assoc (key-fn :array_buffers_bytes) (max 0 (long ab)))
                           (number? ext) (assoc (key-fn :external_bytes) (max 0 (long ext)))
                           (number? max-old) (assoc (key-fn :max_old_space_mb) (max 0 (long max-old)))
                           (some? heap-spaces) (assoc (key-fn :heap_spaces) heap-spaces)
                           (some? jvm-pools) (assoc (key-fn :jvm_buffer_pools) jvm-pools))))
        defense-wire (normalize-defense-summary-wire
                      (or (schema/safe-map-get rctx :defense)
                          (schema/safe-map-get base :defense)
                          (schema/safe-map-get base "defense")))
        metering-wire (normalize-storage-rpc-metering-wire
                       (or (schema/safe-map-get rctx :storage-rpc-metering)
                           (schema/safe-map-get base :storage_rpc_metering)
                           (schema/safe-map-get base "storage_rpc_metering")))
        raw-net-gen (or (schema/safe-map-get rctx :network-generation)
                        (schema/safe-map-get base :network_generation)
                        (schema/safe-map-get base "network_generation")
                        1)
        net-gen (max 1 (long (if (number? raw-net-gen) raw-net-gen 1)))
        raw-gcid (or (schema/safe-map-get rctx :network-genesis-cid)
                     (schema/safe-map-get base :network_genesis_cid)
                     (schema/safe-map-get base "network_genesis_cid"))
        net-gcid (when (schema/non-blank-str? raw-gcid)
                   (schema/lower-trim raw-gcid))]
    (cond-> (assoc base
                   (key-fn :schema_version) status-schema-version
                   (key-fn :network_generation) net-gen
                   (key-fn :network_genesis_cid) net-gcid
                   (key-fn :security_flags) sec-flags-norm
                   (key-fn :instance_lock) lock-wire
                   (key-fn :diagnostics) merged-diag
                   (key-fn :shadow_divergences) shadow-div
                   (key-fn :storage) storage-wire
                   (key-fn :latency) latency-wire)
      (some? enriched-mem) (assoc (key-fn :memory) enriched-mem)
      (some? os-wire) (assoc (key-fn :os) os-wire)
      (some? off-heap-wire) (assoc (key-fn :off_heap_attribution) off-heap-wire)
      (some? defense-wire) (assoc (key-fn :defense) defense-wire)
      (some? metering-wire) (assoc (key-fn :storage_rpc_metering) metering-wire))))

(def default-ab-dedup-ttl-ms
  "Default TTL (10s) for cached off-heap ArrayBuffer dedup walks (`BUG-NS1-LEADER-CPU-STALL`).
   Prevents repeated 25k-node synchronous graph walks on every `/statusz` scrape while
   still bypassing the cache during first-boot `:runtime-baseline-ab` initialization."
  10000)

(defn active-conn-entries
  "Pure helper returning non-closed connection entries with a live `:node` from a
   connection registry map (e.g., `@agent-conns` or `@peer-conns`)."
  [conns-map]
  (if-not (map? conns-map)
    []
    (reduce-kv
     (fn [acc _ c]
       (if (and (map? c)
                (some? (:node c))
                (not= :closed (:phase c)))
         (conj acc c)
         acc))
     []
     conns-map)))

(defn resolve-ab-dedup-cache
  "Pure Sans-IO TTL lookup for cached `{:st-ab-bytes :dc-total-ab-bytes}` measurements
   in `full-node-runtime-metrics` (`BUG-NS1-LEADER-CPU-STALL`).
   Always misses on first boot (`nil? (:runtime-baseline-ab state)`), explicit `:bypass?`,
   empty cache, non-monotonic clock regression, or TTL expiry (`age >= ttl-ms`)."
  ([state now-ms]
   (resolve-ab-dedup-cache state now-ms nil))
  ([state now-ms {:keys [ttl-ms bypass?]}]
   (let [ttl (long (max 1 (long (or ttl-ms default-ab-dedup-ttl-ms))))
         now (schema/long0 now-ms)
         cache (:ab-dedup-cache state)
         st-b (:st-ab-bytes cache)
         dc-b (:dc-total-ab-bytes cache)
         measured-ms (schema/long0 (:measured-at-ms cache))]
     (cond
       (true? bypass?)
       {:hit? false :reason :bypassed}

       (nil? (:runtime-baseline-ab state))
       {:hit? false :reason :first-boot-baseline}

       (or (not (number? st-b))
           (not (number? dc-b))
           (<= measured-ms 0))
       {:hit? false :reason :empty}

       (< now measured-ms)
       {:hit? false :reason :clock-backwards}

       (>= (- now measured-ms) ttl)
       {:hit? false :reason :expired}

       :else
       {:hit? true
        :st-ab-bytes (max 0 (long st-b))
        :dc-total-ab-bytes (max 0 (long dc-b))
        :age-ms (- now measured-ms)}))))

(def default-cpu-wall-ratio-opts
  "Wave 37 (`axiom-217/218`): calibrated e2-micro CPU/wall throttle thresholds
   (observed healthy ~0.21-0.24 vs hypervisor-throttled 0.050-0.072)."
  {:min-ratio-wall-ms 20
   :min-throttle-wall-ms 200
   :throttle-threshold 0.12})

(defn- finite-number?
  [v]
  (platform/finite? v))

(defn evaluate-cpu-wall-ratio
  "Pure Wave 37 (`axiom-217/218`) snapshot-encode CPU/wall ratio evaluator.
   Returns `{:ratio double-or-nil :cpu-throttle-suspected? bool :effects [...]}`.
   Guards zero/negative/non-finite inputs cleanly (`:ratio nil`, never throws or emits NaN)."
  ([cpu-ms wall-ms]
   (evaluate-cpu-wall-ratio cpu-ms wall-ms nil))
  ([cpu-ms wall-ms opts]
   (let [min-ratio-wall (double (or (:min-ratio-wall-ms opts) (:min-ratio-wall-ms default-cpu-wall-ratio-opts)))
         min-throttle-wall (double (or (:min-throttle-wall-ms opts) (:min-throttle-wall-ms default-cpu-wall-ratio-opts)))
         thresh (double (or (:throttle-threshold opts) (:throttle-threshold default-cpu-wall-ratio-opts)))]
     (if-not (and (finite-number? cpu-ms)
                  (finite-number? wall-ms)
                  (>= (double cpu-ms) 0.0)
                  (>= (double wall-ms) min-ratio-wall)
                  (pos? (double wall-ms)))
       {:ratio nil
        :cpu-throttle-suspected? false
        :effects []}
       (let [c (double cpu-ms)
             w (double wall-ms)
             raw (max 0.0 (min 1.0 (/ c w)))
             ratio (/ (double (platform/round (* 1000.0 raw))) 1000.0)
             suspected? (and (>= w min-throttle-wall) (< ratio thresh))]
         {:ratio ratio
          :cpu-throttle-suspected? suspected?
          :effects (if suspected?
                     [{:fx/type :fx/diagnose
                       :reason :host-cpu-throttle-detected
                       :cpu-ms (long c)
                       :wall-ms (long w)
                       :ratio ratio
                       :threshold thresh}]
                     [])})))))

(defn init-full-node-runtime-metrics
  "BIP-048 Wave 2.5 Patch 5 + §5.2 Slice A1-1 (Pure Sans-IO, Rule 4):
   Initializes the single-authority full-node root state map (metrics, status cache/rate-limiter,
   shutdown flag, scratch-buffer guard, off-heap attribution anchor, obs-router, defense-state,
   peer replication queue, passthrough registry, subnet policies, and persistence caches)."
  [{:keys [status-rate-limiter scratch-guard obs-router defense-state
           peer-replication-queue cold-blob-write-queue default-storage-metering payment-ledger]}]
  {:loop-lag-samples []
   :snapshot-encode-samples []
   :last-snapshot-encode-ms 0
   :snapshot-encode-cpu-ms 0
   :snapshot-encode-wall-ms 0
   :snapshot-encode-cpu-wall-ratio nil
   :cpu-throttle-suspected? false
   :last-snapshot-bytes 0
   :last-gc-pause-ms 0
   :http-5xx-count 0
   :heap-samples []
   :loop-sampler-started? false
   :os-telemetry nil
   :os-prev-cpu nil
   :os-threshold-state (init-os-threshold-state)
   :diagnostics {:event-loop-lag-high 0
                 :snapshot-encode-slow 0
                 :snapshot-shutdown-flush-skipped-fresh 0
                 :snapshot-orphan-tmp-cleaned 0
                 :agent-conn-idle-reaped 0
                 :ab-dedup-cache-hits 0
                 :ab-dedup-cache-misses 0
                 :host-cpu-throttle-detected 0
                 :peer-heartbeat-probe-backed-off 0
                 :peer-artifact-replicate-perm-rejected 0
                 :artifact-http-shed-peer-replication-paced 0
                 :cold-blob-write-queue-full 0}
   :ab-dedup-cache {:st-ab-bytes nil
                    :dc-total-ab-bytes nil
                    :measured-at-ms 0
                    :hits 0
                    :misses 0}
   :status-rate-limiter status-rate-limiter
   :status-snapshot-cache {:json nil :updated-at-ms 0}
   :poll-telemetry {:poll-count 0 :last-sample-ms 0 :last-heap-used 0}
   :validator-event-error-count 0
   :shutting-down? false
   :running-bundle-sha256 nil
   :scratch-guard scratch-guard
   :runtime-baseline-ab nil
   :post-gc-anchor {:last-post-gc-ab nil :last-post-gc-attr nil :last-gc-ms 0}
   :attr-gap-hysteresis-high? false
   :obs-router obs-router
   :defense-state defense-state
   :peer-replication-queue peer-replication-queue
   :peer-repl-drain-timer nil
   :peer-repl-drain-at-ms nil
   :peer-heartbeat-state {}
   :peer-repl-in-flight 0
   :peer-repl-last-admitted-ms 0
   :cold-blob-write-queue cold-blob-write-queue
   :active-subnet-policies {}
   :default-storage-metering default-storage-metering
   :payment-ledger payment-ledger
   :mesh-chunk-read-active 0
   :peer-mesh-chunk-handlers {}
   :passthrough-registry {:next-id 1
                          :active-pairs {}
                          :draining-order []
                          :active-timers 0}
   :last-saved-snapshots {}
   :validator-writer-atoms {}
   :anon-agent-id-seq 0})

(defn transition-full-node-runtime-metrics
  "BIP-048 Wave 2.5 Patch 5 (Pure Sans-IO, Rule 4):
   Pure state reducer for consolidated full-node runtime metrics & lifecycle flags."
  [state event]
  (let [st (or state (init-full-node-runtime-metrics {}))]
    (case (:type event)
      :poll-inc
      (update-in st [:poll-telemetry :poll-count] schema/inc0)

      :poll-sample
      (update st :poll-telemetry assoc
              :last-sample-ms (schema/long0 (:now-ms event))
              :last-heap-used (schema/long0 (:heap-used event)))

      :validator-event-error
      (update st :validator-event-error-count schema/inc0)

      :mark-shutting-down
      (assoc st :shutting-down? true)

      :cache-bundle-sha256
      (if (some? (:running-bundle-sha256 st))
        st
        (assoc st :running-bundle-sha256 (:sha256 event)))

      :cache-status-snapshot
      (assoc st :status-snapshot-cache
             {:json (:json event)
              :updated-at-ms (schema/long0 (:updated-at-ms event))})

      :set-attr-gap-hysteresis
      (assoc st :attr-gap-hysteresis-high? (boolean (:high? event)))

      :post-gc-anchor-reset
      (assoc st :post-gc-anchor
             {:last-post-gc-ab (schema/long0 (:ab event))
              :last-post-gc-attr (schema/long0 (:attr event))
              :last-gc-ms (schema/long0 (:now-ms event))})

      :post-gc-anchor-snap-down
      (let [cur (:post-gc-anchor st)
            cur-ab (:last-post-gc-ab cur)
            inc-ab (:ab event)]
        (if (and (number? inc-ab) (number? cur-ab) (< (long inc-ab) (long cur-ab)))
          (assoc st :post-gc-anchor
                 (assoc cur
                        :last-post-gc-ab (long inc-ab)
                        :last-post-gc-attr (schema/long0 (:attr event))))
          st))

      :sample-runtime-baseline-ab
      (let [cur (:runtime-baseline-ab st)
            now-ms (schema/long0 (:now-ms event))
            net-base (max 0 (- (schema/long0 (:current-ab event))
                               (schema/long0 (:app-buckets-bytes event))))
            measured (min 524288 net-base)]
        (cond
          (nil? cur)
          (assoc st :runtime-baseline-ab {:bytes measured :first-ms now-ms})

          (and (true? (:post-gc? event))
               (<= (- now-ms (schema/long0 (:first-ms cur))) 90000)
               (> measured (schema/long0 (:bytes cur))))
          (assoc-in st [:runtime-baseline-ab :bytes] measured)

          :else st))

      :ab-dedup-cache-hit
      (-> st
          (update-in [:ab-dedup-cache :hits] schema/inc0)
          (update :diagnostics update :ab-dedup-cache-hits schema/inc0))

      :ab-dedup-cache-store
      (let [st-b (max 0 (schema/long0 (:st-ab-bytes event)))
            dc-b (max 0 (schema/long0 (:dc-total-ab-bytes event)))
            now-ms (schema/long0 (:now-ms event))]
        (-> st
            (update :ab-dedup-cache
                    (fn [c]
                      (-> (or c {:hits 0 :misses 0})
                          (assoc :st-ab-bytes st-b
                                 :dc-total-ab-bytes dc-b
                                 :measured-at-ms now-ms)
                          (update :misses schema/inc0))))
            (update :diagnostics update :ab-dedup-cache-misses schema/inc0)))

      st)))

(defn sanitize-log-payload
  "Strips raw byte arrays (`bytes`, `Uint8Array`, Node `Buffer`) from logs and events,
   preserving `{:size_bytes ... :cid ... :media_type ...}` metadata (`BIP-018 Track 2`)."
  ([v] (sanitize-log-payload v nil))
  ([v {:keys [size-key cid-key media-type-key]
       :or {size-key :size_bytes cid-key :cid media-type-key :media_type}
       :as opts}]
   (let [raw-bytes? platform/bytes-buf?
         raw-len platform/byte-length]
     (cond
       (raw-bytes? v)
       {size-key (raw-len v)}

       (map? v)
       (let [raw-bs (or (schema/safe-map-get v :blob/bytes)
                        (schema/safe-map-get v :bytes)
                        (schema/safe-map-get v "blob/bytes")
                        (schema/safe-map-get v "bytes"))]
         (if (and (some? raw-bs) (raw-bytes? raw-bs))
           (let [cid-val (or (schema/safe-map-get v :blob/cid) (schema/safe-map-get v :cid) (schema/safe-map-get v "cid"))
                 mt-val (or (schema/safe-map-get v :blob/media-type) (schema/safe-map-get v :media-type)
                            (schema/safe-map-get v :media_type) (schema/safe-map-get v "media_type"))]
             (cond-> {size-key (raw-len raw-bs)}
               cid-val (assoc cid-key cid-val)
               mt-val (assoc media-type-key mt-val)))
           (reduce-kv (fn [acc k val]
                        (if (contains? #{:bytes :blob/bytes "bytes" "blob/bytes"} k)
                          (if (raw-bytes? val)
                            (assoc acc size-key (raw-len val))
                            acc)
                          (assoc acc k (sanitize-log-payload val opts))))
                      {}
                      v)))

       (or (vector? v) (sequential? v))
       (mapv #(sanitize-log-payload % opts) v)

       :else v))))

(defn sample-runtime-baseline-ab
  "Pure BIP-028 Phase 4 runtime baseline ArrayBuffer tracker (`cap-bytes` = 393216 light / 524288 full).
   Returns `[next-state bytes]`."
  [cur current-ab app-buckets-bytes cap-bytes now-ms post-gc?]
  (let [net-base (max 0 (- (schema/long0 current-ab) (schema/long0 app-buckets-bytes)))
        measured (min (long cap-bytes) net-base)]
    (cond
      (nil? cur)
      [{:bytes measured :first-ms now-ms} measured]

      (and post-gc?
           (<= (- (long now-ms) (schema/long0 (:first-ms cur))) 90000)
           (> measured (schema/long0 (:bytes cur))))
      [(assoc cur :bytes measured) measured]

      :else
      [cur (schema/long0 (:bytes cur))])))

;; =============================================================================
;; State Root, Persistence Sanitizer, Telemetry, Memory Accounting, & Guards
;; (Consolidated from deleted `bitecho.state.root` in BIP-081 W2)
;; =============================================================================

(def default-max-waiters
  "Default global maximum concurrent HTTP long-poll waiters."
  512)

(def default-max-agent-conns
  "Default hard cap on active concurrent agent connections."
  256)

(def default-max-chunk-handlers
  "Default hard cap on in-flight mesh chunk handlers."
  256)

(def default-max-ingress-peers
  "Default hard cap on concurrent light-node ingress peer connections."
  128)

(def default-max-p2p-peers
  "Default hard cap on concurrent light-node / browser P2P peer connections."
  128)

(defn utf8-byte-length
  "Returns the exact UTF-8 encoded byte length of string `s` across JVM, Node, and Browser
   (never UTF-16 code-unit count, closing Axiom BIP-028 Phase 1 SMTP flag)."
  [s]
  (platform/byte-length (platform/encode-utf8 (if (nil? s) "" (str s)))))

(defn defense-sources-registry-spec
  "BIP-030 §2.1.1 / BIP-028: Canonical 3-question bounded resource-registry spec for
   `:core/defense` `:sources` tracking table."
  ([]
   (defense-sources-registry-spec 4096))
  ([max-entries]
   {:registry/name :defense/sources
    :registry/bound {:max-entries (max 1 (long (or max-entries 4096)))}
    :registry/reaper :evict-one-source-anti-amnesia
    :registry/destroy! :clear-defense-sources}))

(defn init-light-runtime-telemetry
  "Shared default runtime telemetry map for JVM and Node.js light-node roots."
  [cache-index cache-budget-bytes events-log-max-bytes]
  {:state-save-ms [] :ctl-ms [] :event-loop-lag-ms [] :state-bytes 0
   :events-log-bytes 0 :events-log-max-bytes events-log-max-bytes
   :cache-budget-bytes cache-budget-bytes :cache-index cache-index
   :loop-sampler-started? false :warn-thresholds default-latency-thresholds
   :diagnostics {}})

(defn init-state-root
  "Creates the canonical flat (2-3 level deep) namespaced Unified State Root map
   separating `:core/*` (pure serializable state) from `:shell/*` (live handles,
   registries, telemetry, timers, persistence sanitizer)."
  ([]
   (init-state-root nil))
  ([opts]
   {:core/validator {}
    :core/subnet {}
    :core/relay {}
    :core/defense {}
    :shell/meta {:node-id (:node-id opts)
                 :runtime (or (:runtime opts) :full-node)}
    :shell/http {:conn nil
                 :waiters {}
                 :passthrough-pairs {}
                 :registries {}}
    :shell/mesh {:agent-conns {}
                 :peer-conns {}
                 :peer-ice-pwds {}
                 :chunk-handlers {}
                 :registries {}}
    :shell/persistence {:writers {}
                        :last-saved {}
                        :sanitizer nil}
    :shell/telemetry {:metrics {}
                      :os {}
                      :diagnostics {:telemetry-source-missing 0
                                    :missing-sources []}}
    :shell/timers {}
    :shell/registries {:defense/sources (defense-sources-registry-spec
                                          (or (:max-defense-sources opts) 4096))}}))

(defn valid-registry-spec?
  "Returns true iff `spec` answers all 3 mandatory resource-registry questions:
   `:registry/name`, `:registry/bound` (with positive `:max-entries` or `:max-bytes`),
   `:registry/reaper` (non-nil), and `:registry/destroy!` (non-nil)."
  [spec]
  (and (map? spec)
       (keyword? (:registry/name spec))
       (let [b (:registry/bound spec)]
         (and (map? b)
              (or (and (number? (:max-entries b)) (pos? (long (:max-entries b))))
                  (and (number? (:max-bytes b)) (pos? (long (:max-bytes b)))))))
       (some? (:registry/reaper spec))
       (some? (:registry/destroy! spec))))

(defn register-resource-registry
  "Purely registers a `:shell/*` resource registry in `(:shell/registries root)` after
   verifying the 3-question contract (`:registry/bound`, `:registry/reaper`, `:registry/destroy!`).
   Returns `[new-root effects]` with a counted `:diagnose` effect on contract violation."
  [root spec]
  (if (valid-registry-spec? spec)
    [(assoc-in root [:shell/registries (:registry/name spec)] spec) []]
    [root [{:fx/type :fx/diagnose
            :reason :invalid-registry-spec
            :registry-name (when (map? spec) (:registry/name spec))}]]))

(defn register-persistence-sanitizer
  "Registers a pure persistence sanitizer fn on `root` under `[:shell/persistence :sanitizer]`."
  [root sanitize-fn]
  (assoc-in root [:shell/persistence :sanitizer] sanitize-fn))

(def ^:const default-offheap-attribution-gap-pct-threshold
  "BIP-028 Phase 4: Maximum acceptable unattributed ArrayBuffer percentage (5.0%) before
   emitting Rule 5 `:offheap-attribution-gap-high` diagnostic."
  5.0)

(def ^:const default-offheap-attribution-gap-reset-pct
  "BIP-028 Phase 4 (Axiom L1): Hysteresis reset threshold (3.0%) for `:offheap-attribution-gap-high`."
  3.0)

(defn evaluate-attribution-gap-hysteresis
  "BIP-028 Phase 4 (Axiom L1): Pure hysteresis gate for `:offheap-attribution-gap-high`.
   Triggers when `unattr-pct > 5.0` and `prev-high?` is false; resets when `unattr-pct <= 3.0`."
  [prev-high? unattr-pct]
  (let [pct (double (or unattr-pct 0.0))
        was-high? (boolean prev-high?)]
    (cond
      (and (not was-high?) (> pct default-offheap-attribution-gap-pct-threshold))
      {:high? true :emit-diag? true}

      (and was-high? (<= pct default-offheap-attribution-gap-reset-pct))
      {:high? false :emit-diag? false}

      :else
      {:high? was-high? :emit-diag? false})))

(defn compute-v8-pending-gc-ab-bytes
  "BIP-028 Phase 4 (Axiom L4): Pure calculation of transient uncollected V8 ArrayBuffer bytes
   between periodic post-GC anchors (`last-post-gc-ab`, `last-post-gc-attr`).
   Returns `0` (fail-closed) when no post-GC anchor exists (e.g. `--expose-gc` unavailable).
   Never masks a real retained leak: any bytes surviving the next periodic GC raise
   `last-post-gc-ab`, resetting `v8-pending-gc-ab-bytes` to `0` so `unattributed` spikes."
  [current-ab current-attr {:keys [last-post-gc-ab last-post-gc-attr]}]
  (if (and (number? current-ab) (number? last-post-gc-ab))
    (let [ab-delta (- (long current-ab) (long last-post-gc-ab))
          attr-growth (max 0 (- (schema/long0 current-attr) (schema/long0 last-post-gc-attr)))]
      (max 0 (- ab-delta attr-growth)))
    0))

(defn init-scratch-buffer-guard
  "BIP-028 Phase 4 §2.1: Single-authority generation-tagged guard for reusable Fressian
   snapshot scratch buffers. Prevents overlapping async flushes from mutating an in-flight
   zero-copy `.subarray` view (zero torn writes)."
  []
  {:in-flight? false
   :generation 0
   :busy-fallbacks 0
   :stale-releases 0})

(defn transition-scratch-buffer-guard
  "BIP-028 Phase 4 §2.1: Pure reducer `(transition-scratch-buffer-guard state event) -> [new-state result effects]`.
   Supports `:acquire-scratch` and `:release-scratch` (`:generation`)."
  [state event]
  (let [st (or state (init-scratch-buffer-guard))]
    (case (:type event)
      :acquire-scratch
      (if (:in-flight? st)
        [(update st :busy-fallbacks schema/inc0)
         {:acquired? false :generation (:generation st)}
         [{:fx/type :fx/diagnose
           :reason :snapshot-scratch-busy-fallback
           :active-generation (:generation st)}]]
        (let [next-gen (inc (schema/long0 (:generation st)))]
          [(assoc st :in-flight? true :generation next-gen)
           {:acquired? true :generation next-gen}
           []]))

      :release-scratch
      (let [gen (:generation event)]
        (if (and (:in-flight? st) (= gen (:generation st)))
          [(assoc st :in-flight? false)
           {:released? true :generation gen}
           []]
          [(update st :stale-releases schema/inc0)
           {:released? false :generation (:generation st)}
           [{:fx/type :fx/diagnose
             :reason :stale-scratch-buffer-release
             :event-generation gen
             :current-generation (:generation st)}]]))

      [st {:ok? false} [{:fx/type :fx/diagnose
                         :reason :unknown-scratch-guard-event
                         :event-type (:type event)}]])))

(defn compute-memory-accounting
  "BIP-028 §3.3 & Phase 4 ('Every Memory Byte Accounted For'):
   Computes exact `:attributed-array-buffers-bytes`, `:unattributed-array-buffers-bytes`,
   `:unattributed-ab-pct`, `:unattributed-rss-bytes-heuristic`, and Rule 5 `:effects`
   (`:offheap-attribution-gap-high` when `unattributed-ab-pct > 5.0`).
   Returns `nil` (NEVER `0`) plus `:missing-sources` whenever a required source is absent."
  [memory attribution]
  (let [ab (:array-buffers-bytes memory)
        rss (:rss-bytes memory)
        heap-tot (:heap-total-bytes memory)
        ext (:external-bytes memory)
        nn (fn [k] (max 0 (schema/long0 (get attribution k))))
        hot (nn :hot-blob-cache-bytes)
        relay (nn :relay-queue-bytes)
        dc-q (nn :datachannel-queue-bytes)
        scratch (nn :snapshot-scratch-ab-bytes)
        st-ab (nn :state-machine-ab-bytes)
        dc-sess (nn :datachannel-session-ab-bytes)
        tls-ab (nn :tls-http-static-ab-bytes)
        raw-base (nn :node-runtime-baseline-ab-bytes)
        clamped-base (if (number? ab) (min raw-base (max 0 (long ab))) raw-base)
        pending-gc (nn :v8-pending-gc-ab-bytes)
        attributed (+ hot relay dc-q scratch st-ab dc-sess tls-ab clamped-base)
        missing (cond-> []
                  (not (number? ab)) (conj :memory/array-buffers-bytes)
                  (not (number? rss)) (conj :memory/rss-bytes)
                  (not (number? heap-tot)) (conj :memory/heap-total-bytes)
                  (not (number? ext)) (conj :memory/external-bytes))
        unattr-ab (when (number? ab)
                    (max 0 (- (long ab) attributed pending-gc)))
        unattr-pct (when (number? ab)
                     (if (pos? (long ab))
                       (let [raw-pct (* 10000.0 (/ (double unattr-ab) (double (long ab))))]
                         (/ (double (platform/round raw-pct))
                            100.0))
                       0.0))
        unattr-rss (when (and (number? rss) (number? heap-tot) (number? ext))
                     (- (long rss) (+ (long heap-tot) (long ext))))
        effects (if (and (number? unattr-pct)
                         (> (double unattr-pct) default-offheap-attribution-gap-pct-threshold))
                  [{:fx/type :fx/diagnose
                    :reason :offheap-attribution-gap-high
                    :unattributed-ab-pct unattr-pct
                    :unattributed-array-buffers-bytes unattr-ab
                    :array-buffers-bytes (long ab)
                    :threshold-pct default-offheap-attribution-gap-pct-threshold}]
                  [])]
    {:attributed-array-buffers-bytes attributed
     :unattributed-array-buffers-bytes unattr-ab
     :unattributed-ab-pct unattr-pct
     :v8-pending-gc-ab-bytes pending-gc
     :node-runtime-baseline-ab-bytes clamped-base
     :unattributed-rss-bytes-heuristic unattr-rss
     :missing-sources missing
     :effects effects}))

;; =============================================================================
;; BIP-033 PR 1: Orphan State-Tmp Classification & Events-Log Mirroring Filter
;; =============================================================================

(defn classify-orphan-state-tmps
  "Pure helper (BIP-033 Item 1). Given the base state filename (e.g. `\"state.fressian\"`) and
   a sequence of filenames in the state directory, returns the subset that are orphaned
   barrier/atomic-write temporary files (`<base>.barrier.<ts>.tmp`, `<base>.barrier.tmp`,
   `<base>.tmp-*`), never matching the live state file, `.good`, `.bak`, or lock files."
  [base-filename dir-entries]
  (let [base (str (or base-filename "state.fressian"))
        barrier-exact (str base ".barrier.tmp")
        barrier-prefix (str base ".barrier.")
        tmp-prefix (str base ".tmp-")]
    (vec (filter (fn [fname]
                   (and (string? fname)
                        (or (= fname barrier-exact)
                            (and (str/starts-with? fname barrier-prefix)
                                 (str/ends-with? fname ".tmp"))
                            (str/starts-with? fname tmp-prefix))))
                 (or dir-entries [])))))

(defn mirror-to-events-log?
  "Pure helper (BIP-033 Item 4). Returns true iff `payload` is an asynchronous daemon event
   (carrying an `\"event\"` or `:event` key) that should be appended to `events.jsonl`.
   Synchronous `ctl` request/response maps (e.g. `ctl inbox --peek`) return false so they
   are never mirrored into `events.jsonl`."
  [payload]
  (boolean (and (map? payload)
                (or (some? (get payload "event"))
                    (some? (get payload :event))))))

(defn build-v8-memory-attribution
  "Pure shared V8 memory & off-heap attribution builder for Node.js light & full nodes."
  [{:keys [mem-raw buckets gc-anchor gc-attr-mode heap-spaces]}]
  (let [app-sum (reduce + 0 (vals buckets))
        ab (when mem-raw (schema/long0 (:array-buffers-bytes mem-raw)))
        base-eff (let [b (schema/long0 (:node-runtime-baseline-ab-bytes buckets))]
                   (if mem-raw (min b (max 0 (- ab (- app-sum b)))) b))
        pending-gc (compute-v8-pending-gc-ab-bytes ab (+ (- app-sum (schema/long0 (:node-runtime-baseline-ab-bytes buckets))) base-eff) gc-anchor)
        acct (when mem-raw
               (compute-memory-accounting mem-raw (assoc buckets
                                                         :node-runtime-baseline-ab-bytes base-eff
                                                         :v8-pending-gc-ab-bytes pending-gc)))]
    {:mem-acct acct
     :memory (when mem-raw
               (cond-> {:rss_bytes (:rss-bytes mem-raw)
                        :heap_used_bytes (:heap-used-bytes mem-raw)
                        :heap_total_bytes (:heap-total-bytes mem-raw)
                        :external_bytes (:external-bytes mem-raw)
                        :array_buffers_bytes (:array-buffers-bytes mem-raw)}
                 (seq heap-spaces) (assoc :heap_spaces heap-spaces)))
     :off-heap-attribution
     (when acct
       (merge {:relay-queue-bytes 0 :datachannel-queue-bytes 0}
              buckets
              {:gc-attribution-mode gc-attr-mode
               :array-buffers-bytes (:array-buffers-bytes mem-raw)
               :external-bytes (:external-bytes mem-raw)}
              (select-keys acct [:node-runtime-baseline-ab-bytes :v8-pending-gc-ab-bytes
                                 :attributed-array-buffers-bytes :unattributed-array-buffers-bytes
                                 :unattributed-ab-pct :unattributed-rss-bytes-heuristic])))}))
