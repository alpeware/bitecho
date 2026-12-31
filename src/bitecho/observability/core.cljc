(ns bitecho.observability.core
  "Milestone D38 (`BIP-013` / `v0.23.16`): Pure Sans-IO Core Observability Engine (`Rule 2`, `Rule 4`, `Rule 5`).
   - `P-OBS-1`: Core step instrumentation (`decide-log-record`, `wrap-step`, bounded delta summaries & budgets)
   - `P-OBS-2`: Sequenced sink router, crash-context ring buffer (64 records, <= 32 KiB), disk rotation
     policy (50 MiB cap: 5 x 10 MiB), network digest paths (`bitecho.org/observability`), IndexedDB schema
   - `P-OBS-3`: Host & service collector schema constructors (Node.js, JVM, Browser, DNS, HTTP, Relay, Disk, Supervisor)
     with HMAC-SHA256 source-ID hashing (never raw client IPs in published digests)
   - `P-OBS-4`: Privacy-preserving network telemetry digest builder (<= 16 KiB cap) & pure six-nines SLA accountant."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]))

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
         outer (crypto/sha256 (fressian/utf8->bytes (str (or salt "bitecho-obs-v1") "|hmac|" (basalt/bytes->hex inner))))]
     (str/lower-case (basalt/bytes->hex outer)))))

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
                seq-num (long (or (:seq cfg) 1))
                head-ep (long (or (:head-epoch st-a) (:epoch st-a) (:head-epoch st-b) (:epoch st-b) 0))
                fin-ep (long (or (:finalized-epoch st-a) (:finalized-epoch st-b) head-ep))
                max-bytes (long (or (:max-bytes-per-record cfg) 2048))
                delta (bounded-delta-summary st-b st-a (quot max-bytes 2))
                raw-rec {:schema "bitecho-obs-record-v1"
                         :node-id node-id
                         :seq seq-num
                         :head-epoch head-ep
                         :finalized-epoch fin-ep
                         :epoch head-ep
                         :step step
                         :level level
                         :duration-ms (max 0 (long (or timing-ms 0)))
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
        base-seq (long (or (:seq cfg) 1))]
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
              timing-ms (long (or (:duration-ms cfg) 0))
              rec (decide-log-record state state-after timing-ms
                                     (cond-> (assoc cfg :seq base-seq)
                                       (pos? eff-count) (assoc-in [:data :effects-count] eff-count)))
              extra (vec (or (:extra-records cfg) []))
              max-recs (max 1 (long (or (:max-records-per-step cfg) 8)))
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
  (let [ms (max 0 (long (or epoch-ms 0)))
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
   :seq (long (or (:seq rec) 0))
   :head-epoch (long (or (:head-epoch rec) (:epoch rec) 0))
   :finalized-epoch (long (or (:finalized-epoch rec) (:epoch rec) 0))
   :step (keyword (or (:step rec) :step))
   :level (keyword (or (:level rec) :info))
   :duration-ms (long (or (:duration-ms rec) 0))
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
  (let [file-cap (long (or (:file-size-bytes disk-state) default-disk-file-bytes))
        max-files (long (or (:max-files disk-state) default-disk-max-files))
        total-cap (long (or (:max-bytes disk-state) default-disk-max-total-bytes))
        rec-b (max 0 (long (or record-bytes 0)))
        files (vec (or (:files disk-state) []))
        active-b (long (or (:active-bytes disk-state) 0))
        next-active (+ active-b rec-b)]
    (if (< next-active file-cap)
      (let [cur-total (reduce + 0 (conj (map :bytes files) next-active))]
        (assoc disk-state
               :active-bytes next-active
               :total-bytes (min total-cap cur-total)
               :rotated? false))
      (let [next-idx (inc (long (or (:rotation-seq disk-state) 0)))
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
                         (update :effects conj {:fx/type :fx/emit :op :write-sink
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
                         (update-in [:diagnostics :sink-write-failed] (fnil inc 0))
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
   :rss-bytes (long (or rss-bytes 0))
   :heap-used-bytes (long (or heap-used-bytes 0))
   :heap-total-bytes (long (or heap-total-bytes 0))
   :external-bytes (long (or external-bytes 0))
   :event-loop-lag-ms (double (or event-loop-lag-ms 0.0))
   :gc-pause-ms (double (or gc-pause-ms 0.0))})

(defn collect-jvm-runtime
  "Builds a P-OBS-3 JVM runtime telemetry record."
  [{:keys [node-id heap-used-bytes heap-max-bytes gc-pause-ms thread-count]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :jvm-runtime
   :node-id (str (or node-id "unknown"))
   :heap-used-bytes (long (or heap-used-bytes 0))
   :heap-max-bytes (long (or heap-max-bytes 0))
   :gc-pause-ms (double (or gc-pause-ms 0.0))
   :thread-count (long (or thread-count 0))})

(defn collect-browser-runtime
  "Builds a P-OBS-3 browser runtime telemetry record."
  [{:keys [node-id js-heap-used-bytes js-heap-limit-bytes nav-latency-ms]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :browser-runtime
   :node-id (str (or node-id "browser"))
   :js-heap-used-bytes (long (or js-heap-used-bytes 0))
   :js-heap-limit-bytes (long (or js-heap-limit-bytes 0))
   :nav-latency-ms (double (or nav-latency-ms 0.0))})

(defn collect-dns-metric
  "Builds a P-OBS-3 DNS service telemetry record (hashes query name)."
  [{:keys [node-id query-type name latency-ms rcode salt]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :dns
   :node-id (str (or node-id "unknown"))
   :query-type (str (or query-type "A"))
   :name-hash (hash-source-id name salt)
   :latency-ms (double (or latency-ms 0.0))
   :rcode (str (or rcode "NOERROR"))})

(defn collect-http-metric
  "Builds a P-OBS-3 HTTP service telemetry record (hashes client source ID; never stores raw IP)."
  [{:keys [node-id route status latency-ms bytes source-id salt]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :http
   :node-id (str (or node-id "unknown"))
   :route (str (or route "/"))
   :status (long (or status 200))
   :latency-ms (double (or latency-ms 0.0))
   :bytes (long (or bytes 0))
   :source-hash (hash-source-id source-id salt)})

(defn collect-relay-metric
  "Builds a P-OBS-3 relay service telemetry record."
  [{:keys [node-id poll-queue-depth fanout-count active-waiters dropped]}]
  {:schema "bitecho-obs-collector-v1"
   :collector :relay
   :node-id (str (or node-id "unknown"))
   :poll-queue-depth (long (or poll-queue-depth 0))
   :fanout-count (long (or fanout-count 0))
   :active-waiters (long (or active-waiters 0))
   :dropped (long (or dropped 0))})

(defn collect-disk-metric
  "Builds a P-OBS-3 disk usage telemetry record."
  [{:keys [node-id mount used-bytes total-bytes]}]
  (let [used (max 0 (long (or used-bytes 0)))
        total (max 1 (long (or total-bytes 1)))
        free-pct (* 100.0 (/ (double (max 0 (- total used))) (double total)))]
    {:schema "bitecho-obs-collector-v1"
     :collector :disk
     :node-id (str (or node-id "unknown"))
     :mount (str (or mount "/"))
     :used-bytes used
     :total-bytes total
     :free-pct free-pct}))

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
  (let [head (long (or head-epoch 0))
        fin (long (or finalized-epoch 0))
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
                      :uptime-ms (max 0 (long (or uptime-ms 0)))
                      :restart-count (max 0 (long (or restart-count 0)))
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
      (let [idx (min (dec n) (max 0 (dec (long (Math/ceil (* 0.99 (double n)))))))]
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
        e0 (long (or (:ended-ms ev) (:end-ms ev) (+ s0 (long (or (:duration-ms ev) 0)))))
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
                               (let [ended (or (:ended-ms ev) (:started-ms ev))]
                                 (or (nil? ended) (>= (long ended) win-start))))
                             raw-events)
                     raw-events)
        ;; Per-node diagnostic totals (kept for fleet churn visibility)
        deploy-ms (reduce + 0 (map #(long (or (:duration-ms %) 0))
                                   (filter #(contains? deploy-attributable-causes (keyword (:cause %)))
                                           all-events)))
        node-service-ms (reduce + 0 (map #(long (or (:duration-ms %) 0))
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
        head-max (if (seq digests) (apply max (map #(long (or (:head-epoch %) 0)) digests)) 0)
        fin-max (if (seq digests) (apply max (map #(long (or (:finalized-epoch %) 0)) digests)) 0)
        max-fin-lag (if (seq digests)
                      (apply max (map (fn [d]
                                        (let [h (long (or (:head-epoch d) 0))
                                              f (long (or (:finalized-epoch d) 0))]
                                          (if (and (pos? h) (pos? f)) (max 0 (- h f)) 0)))
                                      digests))
                      0)
        nodes-reporting (vec (sort (distinct (keep :node-id digests))))
        versions (vec (sort-by (juxt #(str (:version %)) #(str (:bundle-sha256 %)))
                               (distinct (keep (fn [d]
                                                 (when (or (:version d) (:bundle-sha256 d))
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
  (let [ts (max 0 (long (or now-ms 0)))
        day (epoch-ms->day-utc ts)
        cap (max 1 (long (or max-days default-daily-rollup-retention-days)))
        dt (max 0 (min 120000 (long (or dt-ms 0))))
        r-dur (max 0 (min utc-day-ms (long (or restart-duration-ms 0))))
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
        first-ms (if prev (min (long (or (:first-sample-ms prev) ts)) ts) ts)
        last-ms (if prev (max (long (or (:last-sample-ms prev) ts)) ts) ts)
        obs-ms (min utc-day-ms (+ (long (or (:observed-ms prev) 0)) dt))
        stall-ms (min utc-day-ms (+ (long (or (:stall-ms prev) 0)) stall-add))
        deploy-ms (min utc-day-ms (+ (long (or (:deploy-ms prev) 0)) deploy-add))
        crash-ms (min utc-day-ms (+ (long (or (:crash-ms prev) 0)) crash-add))
        stall-cnt (+ (long (or (:stall-count prev) 0)) (if (some? closed-dur) 1 0))
        max-stall (max (long (or (:max-stall-ms prev) 0)) (long (or closed-dur 0)))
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
        ts (max 0 (long (or now-ms 0)))]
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
         :restart-count (inc (max 0 (long (or (:restart-count prev-ledger) 0))))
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
  (let [ts (max 0 (long (or now-ms 0)))]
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
        ts (max 0 (long (or now-ms 0)))
        prev-hb (long (or (:last-heartbeat-ms base) ts))
        dt-ms (max 0 (min 120000 (- ts prev-hb)))
        head (long (or head-epoch 0))
        fin (long (or finalized-epoch 0))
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
                                     (let [r-start (long (or (:first-sample-ms r) 0))
                                           r-end (long (or (:last-sample-ms r) r-start))
                                           r-obs (min utc-day-ms (max 0 (long (or (:observed-ms r) 0))))
                                           r-stall (min utc-day-ms (max 0 (long (or (:stall-ms r) 0))))
                                           r-dep (min utc-day-ms (max 0 (long (or (:deploy-ms r) 0))))
                                           r-crash (min utc-day-ms (max 0 (long (or (:crash-ms r) 0))))
                                           r-cnt (max 0 (long (or (:stall-count r) 0)))
                                           r-max (max 0 (long (or (:max-stall-ms r) 0)))
                                           lo (max r-start win-start)
                                           hi (min r-end (long now-ts))
                                           span (max 0 (- r-end r-start))
                                           ov (max 0 (- hi lo))]
                                       (cond
                                         (and (pos? span) (= ov span))
                                         {:obs r-obs :stall r-stall :deploy r-dep :crash r-crash :cnt r-cnt :max r-max}

                                         (pos? ov)
                                         (let [frac (min 1.0 (/ (double ov) (double span)))]
                                           {:obs (long (Math/round (* (double r-obs) frac)))
                                            :stall (long (Math/round (* (double r-stall) frac)))
                                            :deploy (long (Math/round (* (double r-dep) frac)))
                                            :crash (long (Math/round (* (double r-crash) frac)))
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
  (let [ts (long (or now-ms 0))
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
  (let [ts (long (or now-ms 0))
        sub (str (or subnet "bitecho.org/infra"))
        entries (->> (or digests [])
                     (filter map?)
                     (map (fn [d]
                            (let [nid (str (or (:node-id d) "unknown"))
                                  paths (observability-paths nid)
                                  rollups (or (:daily-rollups d) [])]
                              (cond-> {:node-id nid
                                       :digest-path (:digest-path paths)
                                       :head-epoch (long (or (:head-epoch d) 0))
                                       :finalized-epoch (long (or (:finalized-epoch d) 0))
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
             (string? pressure-state) (keyword (str/lower-case (str/trim pressure-state)))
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
        last-ms (long (or last-saved-ms 0))
        base-ms (-> (long (or min-interval-ms default-validator-snapshot-interval-ms)) (max 1000) (min max-validator-snapshot-interval-ms))
        eff-ms (effective-validator-snapshot-interval-ms opts)
        elapsed (- (long (or now-ms 0)) last-ms)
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
        last-ms (long (or last-saved-ms 0))
        nom-ms (-> (long (or nominal-interval-ms default-nominal-pointer-snapshot-debounce-ms)) (max 0) (min max-pointer-snapshot-backoff-ms))
        elev-ms (-> (long (or elevated-interval-ms default-elevated-pointer-snapshot-backoff-ms)) (max 1000) (min max-pointer-snapshot-backoff-ms))
        shed-ms (-> (long (or shedding-interval-ms default-shedding-pointer-snapshot-backoff-ms)) (max elev-ms) (min max-pointer-snapshot-backoff-ms))
        eff-ms (case tier :shedding shed-ms :elevated elev-ms nom-ms)
        elapsed (max 0 (- (long (or now-ms 0)) last-ms))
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
;; BIP-066 Wave 2 (Lumen 1067): Windowed Drop Counter & Sleep-Wake Gap Detection
;; =============================================================================

(def default-drop-window-ms
  "Sliding window duration for recent kernel drop counts (5 minutes = 300,000 ms)."
  300000)

(def default-drop-window-max-entries
  "Strict O(1) memory cap on retained recent drop timestamps."
  256)

(def default-sleep-wake-gap-ms
  "Wall-clock gap threshold between consecutive sync ticks classifying a sleep-wake jump (60s)."
  60000)

(defn record-windowed-drop
  "Pure Sans-IO helper: appends `now-ms` to `timestamps`, evicts entries older than
   `window-ms` (default 300,000 ms), and enforces `max-entries` cap (default 256)."
  ([timestamps now-ms]
   (record-windowed-drop timestamps now-ms nil))
  ([timestamps now-ms opts]
   (let [ts (long (or now-ms 0))
         win-ms (max 1 (long (or (:window-ms opts) default-drop-window-ms)))
         max-n (max 1 (long (or (:max-entries opts) default-drop-window-max-entries)))
         cutoff (- ts win-ms)
         kept (into []
                    (filter #(>= (long %) cutoff))
                    (or timestamps []))]
     (bounded-tail (conj kept ts) max-n))))

(defn count-recent-drops
  "Pure Sans-IO helper: counts timestamps within `[now-ms - window-ms, now-ms]`."
  ([timestamps now-ms]
   (count-recent-drops timestamps now-ms nil))
  ([timestamps now-ms opts]
   (if (or (empty? timestamps) (nil? now-ms) (not (pos? (long now-ms))))
     0
     (let [ts (long now-ms)
           win-ms (max 1 (long (or (:window-ms opts) default-drop-window-ms)))
           cutoff (- ts win-ms)]
       (reduce (fn [acc t]
                 (let [tl (long t)]
                   (if (and (>= tl cutoff) (<= tl ts))
                     (inc acc)
                     acc)))
               0
               timestamps)))))

(defn detect-sleep-wake-gap
  "Pure Sans-IO helper: detects wall-clock jumps `(- now-ms prev-tick-ms) > threshold-ms`
   (default 60,000 ms) between consecutive sync ticks. Returns `{:detected? bool :gap-ms (or long nil)}`."
  ([prev-tick-ms now-ms]
   (detect-sleep-wake-gap prev-tick-ms now-ms nil))
  ([prev-tick-ms now-ms opts]
   (let [thresh (max 1 (long (or (:threshold-ms opts) default-sleep-wake-gap-ms)))]
     (if (and (some? prev-tick-ms) (some? now-ms))
       (let [gap (- (long now-ms) (long prev-tick-ms))]
         (if (> gap thresh)
           {:detected? true :gap-ms gap}
           {:detected? false :gap-ms nil}))
       {:detected? false :gap-ms nil}))))

