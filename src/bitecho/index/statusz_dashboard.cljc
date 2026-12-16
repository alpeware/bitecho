(ns bitecho.index.statusz-dashboard
  "Pure Sans-IO Fleet & Local Light-Node Telemetry Projection and Strict CSP/Security
   Validator for the Bitecho Statusz Dashboard (`FEAT-APP-STATUSZ-DASHBOARD`, Rules 1-6).
   100% pure `.cljc` portable across JVM and ClojureScript."
  (:require [clojure.string :as str]))

(def statusz-dashboard-schema
  "Canonical schema identifier for summarized Bitecho statusz telemetry."
  "bitecho/statusz-dashboard-v1")

(def default-fleet-nodes
  "Default ordered infra relay endpoints displayed in the Fleet Statusz Dashboard."
  [{:id "ns1" :label "ns1.bitecho.org" :url "https://ns1.bitecho.org/statusz"}
   {:id "ns2" :label "ns2.bitecho.org" :url "https://ns2.bitecho.org/statusz"}
   {:id "ns3" :label "ns3.bitecho.org" :url "https://ns3.bitecho.org/statusz"}])

(def default-alert-thresholds
  "Default operational warning thresholds mirrored across UI and pure Sans-IO evaluators."
  {:lag-p95-warn-ms 500
   :close-wait-warn 50
   :epoch-spread-warn 3
   :unattributed-ab-warn-pct 25.0})

(def min-statusz-timeout-ms
  "Lower bound (ms) for read-only `statusz` RPC timeouts."
  500)
(def max-statusz-timeout-ms
  "Upper bound (ms) for read-only `statusz` RPC timeouts."
  15000)
(def default-statusz-timeout-ms
  "Default (ms) for read-only `statusz` RPC timeouts."
  4000)

(defn clamp-statusz-timeout-ms
  "Purely parses and clamps read-only `statusz` timeout_ms into `[500, 15000]` ms,
   defaulting to `4000` when absent or non-numeric."
  [raw]
  (let [parsed (cond
                 (number? raw)
                 (when #?(:clj (Double/isFinite (double raw))
                          :cljs (js/Number.isFinite raw))
                   (long raw))

                 (string? raw)
                 (let [s (str/trim raw)]
                   (when (re-matches #"-?\d+" s)
                     #?(:clj (try (Long/parseLong s) (catch Throwable _ nil))
                        :cljs (let [n (js/parseInt s 10)]
                                (when (js/Number.isFinite n) n)))))

                 :else nil)]
    (if (some? parsed)
      (max min-statusz-timeout-ms (min max-statusz-timeout-ms parsed))
      default-statusz-timeout-ms)))

(defn- mget
  "Reads field from map `m` across string or keyword (hyphen/underscore) variants."
  [m & ks]
  (when (map? m)
    (loop [rem ks]
      (when (seq rem)
        (let [k (first rem)]
          (cond
            (contains? m k) (get m k)
            (and (keyword? k) (contains? m (name k))) (get m (name k))
            (and (string? k) (contains? m (keyword k))) (get m (keyword k))
            :else (recur (rest rem))))))))

(defn- num-or-nil
  [v]
  (when (number? v)
    (when-not #?(:clj (Double/isNaN (double v))
                 :cljs (js/isNaN v))
      v)))

(defn- nonneg-long
  [v]
  (if (number? v)
    (max 0 (long v))
    0))

(defn- bool-true?
  [v]
  (true? v))

(defn normalize-node-telemetry
  "Normalizes a raw `/statusz` or `ctl statusz` node response (flat or `{:statusz ...}` wrapped)
   into a canonical pure telemetry record. Emits a counted `:diagnose` effect if malformed or
   error-flagged."
  [node-id raw-resp]
  (let [nid (str/trim (str (or node-id (mget raw-resp :node_id :node-id "node_id") "unknown")))]
    (if-not (map? raw-resp)
      {:ok? false
       :online? false
       :node-id nid
       :error :invalid-node-telemetry
       :diagnostics [{:effect :diagnose
                      :reason :invalid-node-telemetry
                      :node-id nid}]}
      (let [wrapped (mget raw-resp :statusz "statusz")
            payload (if (map? wrapped) wrapped raw-resp)
            explicit-ok (mget raw-resp :ok "ok")
            inner-ok (mget payload :ok "ok")
            err (or (mget raw-resp :error "error")
                    (mget payload :error "error"))
            online? (and (not (false? explicit-ok))
                         (not (false? inner-ok))
                         (nil? err)
                         (or (some? (mget payload :epoch "epoch"))
                             (some? (mget payload :finalized_epoch :finalized-epoch "finalized_epoch" "finalized-epoch"))
                             (some? (mget payload :role "role"))
                             (some? (mget payload :node_id :node-id "node_id"))))
            mem (or (mget payload :memory "memory") {})
            offheap (or (mget payload :off_heap_attribution :off-heap-attribution "off_heap_attribution" "off-heap-attribution") {})
            lat (or (mget payload :latency "latency") {})
            lag-obj (or (mget lat :event_loop_lag_ms :event-loop-lag-ms "event_loop_lag_ms" "event-loop-lag-ms") {})
            snap-obj (or (mget lat :snapshot_encode_ms :snapshot-encode-ms "snapshot_encode_ms" "snapshot-encode-ms") {})
            save-obj (or (mget lat :state_save_latency_ms :state-save-latency-ms "state_save_latency_ms" "state-save-latency-ms") {})
            ctl-obj (or (mget lat :ctl_latency_ms :ctl-latency-ms "ctl_latency_ms" "ctl-latency-ms") {})
            os-m (or (mget payload :os "os") {})
            sockets (or (mget os-m :sockets "sockets") {})
            cpu (or (mget os-m :cpu "cpu") {})
            os-thresh (or (mget os-m :thresholds "thresholds") {})
            disk (or (mget os-m :disk "disk") {})
            sec (or (mget payload :security_flags :security-flags "security_flags" "security-flags") {})
            def-m (or (mget payload :defense "defense") {})
            def-p2 (or (mget def-m :phase2 "phase2") {})
            pt (or (mget payload :passthrough "passthrough") {})
            st (or (mget payload :storage "storage") {})
            diags (or (mget payload :diagnostics "diagnostics") {})
            rt-diags (or (get-in diags [:runtime :diagnostics-counts])
                         (get-in diags ["runtime" "diagnostics-counts"])
                         {})
            epoch-raw (or (mget payload :finalized_epoch :finalized-epoch "finalized_epoch" "finalized-epoch")
                          (mget payload :epoch "epoch"))
            epoch (when (number? epoch-raw) (long epoch-raw))
            rss-bytes (nonneg-long (or (mget mem :rss-bytes :rss_bytes "rss-bytes" "rss_bytes")
                                       (mget mem :rss "rss")))
            heap-used (nonneg-long (mget mem :heap-used-bytes :heap_used_bytes "heap-used-bytes" "heap_used_bytes"))
            heap-total (nonneg-long (mget mem :heap-total-bytes :heap_total_bytes "heap-total-bytes" "heap_total_bytes"))
            ab-bytes (nonneg-long (or (mget offheap :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes")
                                      (mget mem :array_buffers_bytes :array-buffers-bytes "array_buffers_bytes" "array-buffers-bytes")))
            unattr-pct (double (or (num-or-nil (mget offheap :unattributed_ab_pct :unattributed-ab-pct "unattributed_ab_pct")) 0.0))
            lag-p95 (nonneg-long (mget lag-obj :p95 "p95"))
            lag-max (nonneg-long (mget lag-obj :max "max"))
            close-wait (nonneg-long (mget sockets :close_wait :close-wait "close_wait" "close-wait"))
            established (nonneg-long (mget sockets :established "established"))
            time-wait (nonneg-long (mget sockets :time_wait :time-wait "time_wait" "time-wait"))
            open-fds (nonneg-long (mget os-m :open_fds :open-fds "open_fds"))
            fd-limit (nonneg-long (mget os-m :fd_limit_soft :fd-limit-soft "fd_limit_soft"))
            agent-conns (nonneg-long (mget offheap :agent_conns_count :agent-conns-count "agent_conns_count"))
            pt-pairs (nonneg-long (or (mget pt :active_pairs :active-pairs "active_pairs")
                                      (mget offheap :passthrough_active_pairs :passthrough-active-pairs "passthrough_active_pairs")))
            resolved-id (str/trim (str (or (mget payload :node_id :node-id "node_id") nid)))
            transport (or (mget raw-resp :transport "transport")
                          (mget payload :transport "transport")
                          "http")
            fallback? (boolean (or (mget raw-resp :fallback "fallback")
                                   (mget payload :fallback "fallback")))
            threshold-flags
            (vec (keep (fn [[k v]] (when (true? v) (name k))) os-thresh))]
        {:ok? online?
         :online? online?
         :node-id resolved-id
         :role (some-> (mget payload :role "role") str)
         :leader (some-> (mget payload :leader "leader") str)
         :term (num-or-nil (mget payload :term "term"))
         :epoch epoch
         :healthy-peers (num-or-nil (mget payload :healthy "healthy"))
         :version (some-> (mget payload :version "version") str)
         :runtime (some-> (mget payload :runtime "runtime") str)
         :transport (str transport)
         :fallback? fallback?
         :fallback-cause (some-> (or (mget raw-resp :fallback_cause "fallback_cause")
                                     (mget payload :fallback_cause "fallback_cause"))
                                 str)
         :error (when-not online? (str (or err "offline-or-missing-telemetry")))
         :memory {:rss-bytes rss-bytes
                  :heap-used-bytes heap-used
                  :heap-total-bytes heap-total
                  :array-buffers-bytes ab-bytes
                  :unattributed-ab-pct unattr-pct}
         :latency {:event-loop-lag-last-ms (nonneg-long (mget lag-obj :last "last"))
                   :event-loop-lag-p95-ms lag-p95
                   :event-loop-lag-max-ms lag-max
                   :snapshot-encode-p95-ms (nonneg-long (mget snap-obj :p95 "p95"))
                   :state-save-p95-ms (nonneg-long (mget save-obj :p95 "p95"))
                   :ctl-p95-ms (nonneg-long (mget ctl-obj :p95 "p95"))}
         :os {:cpu-usage-pct (double (or (num-or-nil (mget cpu :usage_pct :usage-pct "usage_pct")) 0.0))
              :cpu-steal-pct (double (or (num-or-nil (mget cpu :steal_pct :steal-pct "steal_pct")) 0.0))
              :close-wait close-wait
              :established established
              :time-wait time-wait
              :total-sockets (nonneg-long (mget sockets :total "total"))
              :open-fds open-fds
              :fd-limit-soft fd-limit
              :fd-pressure? (bool-true? (mget os-m :fd_pressure :fd-pressure "fd_pressure"))
              :disk-free-bytes (nonneg-long (mget disk :free_bytes :free-bytes "free_bytes"))
              :disk-total-bytes (nonneg-long (mget disk :total_bytes :total-bytes "total_bytes"))
              :threshold-flags threshold-flags}
         :connections {:agent-conns-count agent-conns
                       :passthrough-active-pairs pt-pairs
                       :egress-bytes (nonneg-long (mget payload :egress_bytes :egress-bytes "egress_bytes"))
                       :pointer-count (nonneg-long (mget payload :pointer_count :pointer-count "pointer_count"))
                       :cache-entries (nonneg-long (mget st :cache_entries :cache-entries "cache_entries"))
                       :cache-bytes (nonneg-long (mget st :cache_bytes :cache-bytes "cache_bytes"))}
         :security {:sig-alg (some-> (mget sec :sig_alg :sig-alg "sig_alg") str)
                    :require-pqc? (bool-true? (mget sec :require_pqc :require-pqc "require_pqc"))
                    :require-pqc-validator-qc? (bool-true? (mget sec :require_pqc_validator_qc "require_pqc_validator_qc"))
                    :validator-pqc-qc-ready? (bool-true? (mget sec :validator_pqc_qc_ready "validator_pqc_qc_ready"))}
         :defense {:pressure-state (some-> (mget def-m :pressure_state :pressure-state "pressure_state") str)
                   :active-bans (nonneg-long (mget def-m :active_bans :active-bans "active_bans"))
                   :relay-legs-active (nonneg-long (mget def-m :relay_legs_active :relay-legs-active "relay_legs_active"))
                   :pre-auth-challenged (nonneg-long (mget def-p2 :pre_auth_challenged "pre_auth_challenged"))}
         :runtime-diag-counts (into {}
                                    (keep (fn [[k v]]
                                            (when (number? v)
                                              [(if (keyword? k) (name k) (str k)) (long v)])))
                                    rt-diags)
         :diagnostics (if online?
                        []
                        [{:effect :diagnose
                          :reason :node-statusz-offline
                          :node-id resolved-id}])}))))

(defn summarize-fleet-telemetry
  "Pure aggregator folding a collection of `[node-id raw-statusz]` pairs or normalized node maps
   into `{:ok? :schema :nodes :summary :alerts :diagnostics}`. Never throws; fails closed on invalid input."
  ([node-entries]
   (summarize-fleet-telemetry node-entries {}))
  ([node-entries opts]
   (if-not (sequential? node-entries)
     {:ok? false
      :error :invalid-fleet-telemetry-input
      :diagnostics [{:effect :diagnose :reason :invalid-fleet-telemetry-input}]}
     (let [thresh (merge default-alert-thresholds (or (:thresholds opts) {}))
           nodes (mapv (fn [entry]
                         (cond
                           (and (map? entry) (:schema entry)) entry
                           (and (vector? entry) (= 2 (count entry)))
                           (normalize-node-telemetry (first entry) (second entry))
                           (map? entry)
                           (normalize-node-telemetry (mget entry :node-id :node_id :id "node_id" "id") entry)
                           :else
                           (normalize-node-telemetry "unknown" nil)))
                       node-entries)
           online-nodes (vec (filter :online? nodes))
           epochs (vec (keep :epoch online-nodes))
           max-epoch (when (seq epochs) (apply max epochs))
           min-epoch (when (seq epochs) (apply min epochs))
           spread (when (>= (count epochs) 2) (- max-epoch min-epoch))
           annotated-nodes (mapv (fn [n]
                                   (let [ep (:epoch n)
                                         delta (if (and (:online? n) (some? max-epoch) (some? ep))
                                                 (- max-epoch ep)
                                                 nil)]
                                     (assoc n :head-lag-epochs delta)))
                                 nodes)
           max-lag-p95 (reduce max 0 (map #(get-in % [:latency :event-loop-lag-p95-ms] 0) online-nodes))
           total-close-wait (reduce + 0 (map #(get-in % [:os :close-wait] 0) online-nodes))
           total-agent-conns (reduce + 0 (map #(get-in % [:connections :agent-conns-count] 0) online-nodes))
           total-pt-pairs (reduce + 0 (map #(get-in % [:connections :passthrough-active-pairs] 0) online-nodes))
           pqc-qc-count (count (filter #(get-in % [:security :validator-pqc-qc-ready?]) online-nodes))
           leader-node (or (some #(when (= "leader" (str/lower-case (str (:role %)))) %) online-nodes)
                           (first online-nodes))
           leader-id (or (:node-id leader-node)
                         (some-> (:leader leader-node) (str/replace #"^:" "")))
           alerts (cond-> []
                    (empty? online-nodes)
                    (conj {:severity :critical :code :fleet-unreachable :message "No fleet /statusz nodes reachable"})

                    (some (complement :online?) annotated-nodes)
                    (conj {:severity :warning
                           :code :node-offline
                           :message (str "Offline nodes: "
                                         (str/join ", " (map :node-id (remove :online? annotated-nodes))))})

                    (and (some? spread) (> spread (long (:epoch-spread-warn thresh))))
                    (conj {:severity :warning
                           :code :epoch-spread-high
                           :message (str "Epoch spread " spread " exceeds threshold " (:epoch-spread-warn thresh))})

                    (> max-lag-p95 (long (:lag-p95-warn-ms thresh)))
                    (conj {:severity :warning
                           :code :event-loop-lag-high
                           :message (str "Peak event-loop p95 lag " max-lag-p95 " ms")})

                    (> total-close-wait (long (:close-wait-warn thresh)))
                    (conj {:severity :warning
                           :code :close-wait-elevated
                           :message (str "Total CLOSE_WAIT sockets " total-close-wait)})

                    (some #(seq (get-in % [:os :threshold-flags])) online-nodes)
                    (conj {:severity :warning
                           :code :os-threshold-triggered
                           :message "OS threshold alert triggered on one or more nodes"}))
           quorum-healthy? (and (>= (count online-nodes) 2)
                                (some? spread)
                                (<= spread (long (:epoch-spread-warn thresh))))
           all-diags (vec (mapcat :diagnostics annotated-nodes))]
       {:ok? true
        :schema statusz-dashboard-schema
        :nodes annotated-nodes
        :summary {:total-nodes (count annotated-nodes)
                  :online-count (count online-nodes)
                  :offline-count (- (count annotated-nodes) (count online-nodes))
                  :quorum-healthy? quorum-healthy?
                  :leader-id leader-id
                  :max-epoch max-epoch
                  :min-epoch min-epoch
                  :epoch-spread spread
                  :max-lag-p95-ms max-lag-p95
                  :total-close-wait total-close-wait
                  :total-agent-conns total-agent-conns
                  :total-passthrough-pairs total-pt-pairs
                  :pqc-qc-ready-count pqc-qc-count}
        :alerts alerts
        :diagnostics all-diags}))))

(defn normalize-light-node-status
  "Pure normalizer projecting a read-only local browser light-node `status` MCP response
   for display. Redacts/excludes any sensitive fields and fails closed when disconnected."
  [raw-status]
  (if-not (map? raw-status)
    {:ok? false
     :connected? false
     :error :invalid-light-node-status
     :diagnostics [{:effect :diagnose :reason :invalid-light-node-status}]}
    (let [acct (or (mget raw-status :account "account") {})
          peers (or (mget raw-status :peers "peers") {})
          sync-m (or (mget raw-status :sync "sync") {})
          sec (or (mget raw-status :security_flags :security-flags "security_flags" "security-flags") {})
          mem (or (mget raw-status :memory "memory") {})
          lat (or (mget raw-status :latency "latency") {})
          offheap (or (mget raw-status :off_heap_attribution :off-heap-attribution "off_heap_attribution") {})
          st (or (mget raw-status :storage "storage") {})
          diags (or (mget raw-status :diagnostics "diagnostics") {})
          subs (vec (map str (or (mget raw-status :subscribed_subnets :subscribed-subnets "subscribed_subnets") [])))
          top-diags (->> diags
                         (keep (fn [[k v]]
                                 (when (number? v)
                                   [(if (keyword? k) (name k) (str k)) (long v)])))
                         (filter (fn [[_ v]] (pos? v)))
                         (sort-by (fn [[k v]] [(- v) k]))
                         (take 12)
                         vec)]
      {:ok? (not (false? (mget raw-status :ok "ok")))
       :connected? (boolean (mget raw-status :connected "connected"))
       :transport-healthy? (boolean (mget raw-status :transport_healthy :transport-healthy "transport_healthy"))
       :phase (some-> (mget raw-status :phase "phase") str)
       :version (some-> (mget raw-status :version "version") str)
       :runtime (some-> (mget raw-status :runtime "runtime") str)
       :pubkey (some-> (mget raw-status :pubkey "pubkey") str)
       :principal-id (some-> (mget sec :principal_id :principal-id "principal_id") str)
       :sig-alg (some-> (mget sec :sig_alg :sig-alg "sig_alg") str)
       :require-pqc? (bool-true? (mget sec :require_pqc :require-pqc "require_pqc"))
       :finalized-epoch (num-or-nil (or (mget raw-status :finalized_epoch :finalized-epoch "finalized_epoch")
                                        (mget sync-m :finalized_epoch "finalized_epoch")))
       :sync-stalled? (bool-true? (or (mget sync-m :stalled "stalled")
                                      (mget raw-status :stalled "stalled")))
       :balance (nonneg-long (mget acct :balance "balance"))
       :spendable (nonneg-long (mget acct :spendable "spendable"))
       :seq (nonneg-long (mget acct :seq "seq"))
       :peers-open (nonneg-long (mget peers :open_count "open_count"))
       :p2p-open (nonneg-long (mget peers :p2p_open_count "p2p_open_count"))
       :session-open (nonneg-long (mget peers :session_open_count "session_open_count"))
       :subscribed-subnets subs
       :memory {:rss-bytes (nonneg-long (or (mget mem :rss_bytes "rss_bytes")
                                            (mget mem :rss-bytes "rss-bytes")))
                :heap-used-bytes (nonneg-long (mget mem :heap_used_bytes "heap_used_bytes"))
                :unattributed-ab-pct (double (or (num-or-nil (mget offheap :unattributed_ab_pct "unattributed_ab_pct")) 0.0))}
       :latency {:event-loop-lag-p95-ms (nonneg-long (get-in lat [:event_loop_lag_ms :p95]
                                                             (get-in lat ["event_loop_lag_ms" "p95"] 0)))
                 :ctl-p95-ms (nonneg-long (get-in lat [:ctl_latency_ms :p95]
                                                  (get-in lat ["ctl_latency_ms" "p95"] 0)))}
       :storage {:cache-entries (nonneg-long (mget st :cache_entries "cache_entries"))
                 :cache-bytes (nonneg-long (mget st :cache_bytes "cache_bytes"))}
       :top-diagnostics top-diags
       :diagnostics []})))

(def ^:private forbidden-cdn-patterns
  [#"(?i)cdn\.jsdelivr\.net"
   #"(?i)unpkg\.com"
   #"(?i)cdnjs\.cloudflare\.com"
   #"(?i)fonts\.googleapis\.com"
   #"(?i)fonts\.gstatic\.com"
   #"(?i)ajax\.googleapis\.com"
   #"(?i)esm\.sh"])

(def ^:private forbidden-js-sinks
  [#"\beval\s*\("
   #"\bnew\s+Function\s*\("
   #"\.innerHTML\b"
   #"\.outerHTML\b"
   #"\.insertAdjacentHTML\b"
   #"document\.write\s*\("
   #"\bkeystore\b"
   #"\bprivateKey\b"
   #"\bpassphrase\b"])

(defn validate-statusz-app-csp
  "Pure Rule 6 security validator for `web/app/statusz/{index.html,statusz.js,statusz.css}`:
   - Requires strict Content-Security-Policy meta tag (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `base-uri 'none'`, `form-action 'none'`).
   - Rejects external CDNs across HTML, JS, and CSS.
   - Rejects inline `<script>` tags in HTML.
   - Rejects unsafe DOM/eval sinks and secret/keystore identifiers in JS.
   - Verifies read-only MCP bridge calls (`bitecho-mcp-v1`, `bitecho_ctl`, `statusz`, `status`), parent frame source verification (`ev.source !== window.parent`), `getRandomValues`, and absence of wildcard `postMessage`."
  [html-str js-str css-str]
  (let [html (or html-str "")
        js (or js-str "")
        css (or css-str "")
        combined (str html "\n" js "\n" css)
        violations (cond-> []
                     (not (and (str/includes? html "Content-Security-Policy")
                               (str/includes? html "default-src 'none'")
                               (str/includes? html "script-src 'self'")
                               (str/includes? html "style-src 'self'")
                               (str/includes? html "base-uri 'none'")
                               (str/includes? html "form-action 'none'")))
                     (conj :missing-strict-csp-meta)

                     (some #(re-find % combined) forbidden-cdn-patterns)
                     (conj :external-cdn-url-detected)

                     (re-find #"(?i)<script[^>]*>[^<]+</script>" html)
                     (conj :inline-script-detected)

                     (some #(re-find % js) forbidden-js-sinks)
                     (conj :unsafe-js-sink-or-secret-ref)

                     (not (and (str/includes? js "bitecho-mcp-v1")
                               (str/includes? js "bitecho_ctl")
                               (str/includes? js "\"statusz\"")
                               (str/includes? js "\"status\"")))
                     (conj :missing-readonly-mcp-bridge)

                     (re-find #"postMessage\s*\([^)]*,\s*[\"']\*[\"']\s*\)" js)
                     (conj :wildcard-postmessage-origin)

                     (not (and (str/includes? js "ev.source !== window.parent")
                               (str/includes? js "getRandomValues")))
                     (conj :missing-bridge-auth-checks))
        diagnostics (mapv (fn [v]
                            {:effect :diagnose
                             :reason v
                             :app "web/app/statusz"})
                          violations)]
    {:ok? (empty? violations)
     :violations violations
     :diagnostics diagnostics}))
