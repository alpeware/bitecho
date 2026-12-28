(ns bitecho.index.tracker-dashboard
  "Pure Sans-IO projection, velocity analytics, pinned multi-actor live fold, and strict
   CSP/security validation for the Bitecho Tracker Dashboard (`FEAT-APP-TRACKER-DASHBOARD`,
   `ARTIFACT-DATALOG-QUERY`)."
  (:require [bitecho.index.tracker :as tracker]
            [clojure.string :as str]))

(def canonical-actor-pubkeys
  "Pinned Ed25519 SPKI authority pubkeys for the canonical tracker actor logs on `bitecho.org/dev`
   (re-exported from single authority `bitecho.index.tracker/canonical-actor-pubkeys`)."
  tracker/canonical-actor-pubkeys)

(def dashboard-stats-schema
  "Canonical schema identifier for computed tracker dashboard analytics."
  "bitecho/tracker-dashboard-stats-v1")

(def terminal-states
  "Tracker states that represent completed or retired items."
  #{:closed :superseded :tabled})

(def active-states
  "Tracker states representing active work in flight."
  #{:implementing :verifying :in-progress})

(def ^:private priority-rank
  {:p0 0 :p1 1 :p2 2 :p3 3})

(def ^:private ms-per-day 86400000)

(defn- item-closed-ms
  [item]
  (when (= :closed (:state item))
    (or (get-in item [:stage-ts :closed])
        (:last-ts-ms item))))

(defn- item-blocked?
  [item]
  (and (not (contains? terminal-states (:state item)))
       (boolean (or (seq (:blocked-by item))
                    (= :blocked (:state item))))))

(defn- item-waiting-on-simon?
  [item]
  (and (not (contains? terminal-states (:state item)))
       (contains? (set (:waiting-on item)) :simon)))

(defn- sort-items-priority
  [items]
  (->> items
       (sort-by (fn [item]
                  [(get priority-rank (:priority item) 9)
                   (str (:item-id item))]))
       vec))

(defn- freq-map
  [coll]
  (reduce (fn [acc k]
            (let [k* (if (nil? k) :unassigned k)]
              (update acc k* (fnil inc 0))))
          {}
          coll))

(defn- gate-name-str
  [g]
  (cond
    (keyword? g) (name g)
    (string? g) (str/trim g)
    (some? g) (str g)
    :else ""))

(def soak-blocking-gate-pattern
  "Matches blocking gates indicating a soak window or core/validator/relay/canary fleet roll."
  #"(?i)(?:soak|fleet[-_\s]?roll|canary|validator[-_\s]?roll|relay[-_\s]?roll|core[-_\s]?roll)")

(def valid-soak-filter-modes
  "Allowed soak-safety filter modes for `filter-items-by-soak-mode`."
  #{:all :soak-safe :soak-blocked})

(defn extract-soak-blocking-gates
  "Returns vector of normalized blocking-gate strings that mark an item soak- or fleet-roll-blocked."
  [item]
  (let [gates (or (:blocking-gates item) [])]
    (->> gates
         (map gate-name-str)
         (filter #(and (not (str/blank? %))
                       (re-find soak-blocking-gate-pattern %)))
         vec)))

(defn classify-soak-safety-map
  "Purely classifies each tracker item by `:item-id` into `:terminal`, `:soak-safe`, or `:soak-blocked`
   (`FEAT-TRACKER-SOAK-SAFE-FILTER`). Uses explicit `:soak-safe?`, `:blocking-gates`, and bounded
   fixed-point propagation over `:blocked-by` (never matching `:title` or `:item-id` to avoid false positives)."
  [items]
  (let [item-vec (vec (or items []))
        init-cls (reduce
                  (fn [acc item]
                    (let [id (:item-id item)
                          gates (extract-soak-blocking-gates item)
                          entry (cond
                                  (contains? terminal-states (:state item))
                                  {:soak-status :terminal
                                   :reason :terminal
                                   :gates []
                                   :blocked-by-soak []}

                                  (true? (:soak-safe? item))
                                  {:soak-status :soak-safe
                                   :reason :explicit-soak-safe
                                   :gates []
                                   :blocked-by-soak []}

                                  (false? (:soak-safe? item))
                                  {:soak-status :soak-blocked
                                   :reason :explicit-soak-blocked
                                   :gates gates
                                   :blocked-by-soak []}

                                  (seq gates)
                                  {:soak-status :soak-blocked
                                   :reason :soak-gate
                                   :gates gates
                                   :blocked-by-soak []}

                                  :else
                                  {:soak-status :soak-safe
                                   :reason :unblocked-during-soak
                                   :gates []
                                   :blocked-by-soak []})]
                      (assoc acc id entry)))
                  {}
                  item-vec)
        open-items (vec (remove #(contains? terminal-states (:state %)) item-vec))
        max-iters (inc (count open-items))]
    (loop [cls init-cls
           iters 0]
      (if (>= iters max-iters)
        cls
        (let [blocked-ids (into #{}
                                (keep (fn [[id info]]
                                        (when (= :soak-blocked (:soak-status info)) id)))
                                cls)
              [next-cls changed?]
              (reduce
               (fn [[acc ch?] item]
                 (let [id (:item-id item)
                       cur (get acc id)]
                   (if (and (= :soak-safe (:soak-status cur))
                            (not (true? (:soak-safe? item))))
                     (let [hit-deps (->> (or (:blocked-by item) [])
                                         (map str)
                                         (filter blocked-ids)
                                         distinct
                                         sort
                                         vec)]
                       (if (seq hit-deps)
                         [(assoc acc id {:soak-status :soak-blocked
                                         :reason :transitive-soak-dep
                                         :gates []
                                         :blocked-by-soak hit-deps})
                          true]
                         [acc ch?]))
                     [acc ch?])))
               [cls false]
               open-items)]
          (if changed?
            (recur next-cls (inc iters))
            next-cls))))))

(defn filter-items-by-soak-mode
  "Purely filters tracker `items` by `mode` (`:all`, `:soak-safe`, `:soak-blocked`).
   Fails closed with a counted `:diagnose` effect on invalid `mode`."
  [items mode]
  (if-not (contains? valid-soak-filter-modes mode)
    {:ok? false
     :error :invalid-soak-filter-mode
     :diagnostics [{:fx/type :fx/diagnose
                    :reason :invalid-soak-filter-mode
                    :mode mode}]}
    (let [item-vec (vec (or items []))
          cls (classify-soak-safety-map item-vec)
          filtered (case mode
                     :all item-vec
                     :soak-safe (vec (filter #(= :soak-safe (get-in cls [(:item-id %) :soak-status])) item-vec))
                     :soak-blocked (vec (filter #(= :soak-blocked (get-in cls [(:item-id %) :soak-status])) item-vec)))]
      {:ok? true
       :mode mode
       :items filtered
       :classifications cls
       :diagnostics []})))

(defn compute-dashboard-stats
  "Purely computes open/terminal counts, group/priority/owner breakdowns, waiting-on-Simon
   queue, blocked items, and N-day closed velocity from a folded `bitecho/tracker-v1` snapshot.
   Fails closed with a counted `:diagnose` effect when `snapshot` is malformed."
  ([snapshot]
   (compute-dashboard-stats snapshot {}))
  ([snapshot {:keys [now-ms window-days] :or {window-days 7}}]
   (if (or (not (map? snapshot))
           (not= "bitecho/tracker-v1" (:schema snapshot))
           (not (sequential? (:items snapshot))))
     {:ok? false
      :error :invalid-tracker-snapshot
      :diagnostics [{:fx/type :fx/diagnose
                     :reason :invalid-tracker-snapshot
                     :schema (when (map? snapshot) (:schema snapshot))}]}
     (let [items (vec (:items snapshot))
           eff-now (long (or now-ms (:updated-at-ms snapshot) 0))
           win-days (max 1 (long window-days))
           day-end (+ eff-now 1)
           win-start (- day-end (* win-days ms-per-day))
           day-24h-start (- day-end ms-per-day)
           open-items (vec (remove #(contains? terminal-states (:state %)) items))
           terminal-items (vec (filter #(contains? terminal-states (:state %)) items))
           closed-items (vec (filter #(= :closed (:state %)) items))
           active-items (vec (filter #(contains? active-states (:state %)) open-items))
           blocked-items (sort-items-priority (filter item-blocked? open-items))
           waiting-simon (sort-items-priority (filter item-waiting-on-simon? open-items))
           soak-cls (classify-soak-safety-map items)
           soak-safe-count (count (filter #(= :soak-safe (get-in soak-cls [(:item-id %) :soak-status])) open-items))
           soak-blocked-count (count (filter #(= :soak-blocked (get-in soak-cls [(:item-id %) :soak-status])) open-items))
           closed-24h (count (filter (fn [it]
                                       (when-let [ts (item-closed-ms it)]
                                         (and (>= ts day-24h-start) (<= ts eff-now))))
                                     closed-items))
           daily-closed (vec
                         (for [d (range (dec win-days) -1 -1)]
                           (let [bucket-start (- day-end (* (inc d) ms-per-day))
                                 bucket-end (- day-end (* d ms-per-day))
                                 cnt (count (filter (fn [it]
                                                      (when-let [ts (item-closed-ms it)]
                                                        (and (>= ts bucket-start) (< ts bucket-end))))
                                                    closed-items))]
                             {:days-ago d
                              :bucket-start-ms bucket-start
                              :bucket-end-ms bucket-end
                              :count cnt})))
           closed-win (reduce + 0 (map :count daily-closed))
           recent-closed (->> closed-items
                              (filter item-closed-ms)
                              (sort-by item-closed-ms #(compare %2 %1))
                              (take 15)
                              vec)
           waiting-freqs (reduce (fn [acc it]
                                   (reduce (fn [a w] (update a w (fnil inc 0)))
                                           acc
                                           (set (:waiting-on it))))
                                 {}
                                 open-items)]
       {:ok? true
        :schema dashboard-stats-schema
        :updated-at-ms (:updated-at-ms snapshot)
        :updated-by (:updated-by snapshot)
        :event-count (long (or (:event-count snapshot) 0))
        :actors (vec (or (:actors snapshot) []))
        :sweep-counter (:sweep-counter snapshot)
        :total-items (count items)
        :open-count (count open-items)
        :terminal-count (count terminal-items)
        :closed-count (count closed-items)
        :active-count (count active-items)
        :blocked-count (count blocked-items)
        :soak-safe-count soak-safe-count
        :soak-blocked-count soak-blocked-count
        :waiting-on-simon-count (count waiting-simon)
        :simon-go-count (count (filter :simon-go? open-items))
        :by-state (freq-map (map :state items))
        :open-by-priority (freq-map (map :priority open-items))
        :open-by-group (freq-map (map :group open-items))
        :open-by-owner (freq-map (map :owner open-items))
        :open-by-waiting-on waiting-freqs
        :waiting-on-simon waiting-simon
        :blocked-items blocked-items
        :velocity {:window-days win-days
                   :window-start-ms win-start
                   :closed-24h closed-24h
                   :closed-7d closed-win
                   :closed-per-day (/ (double closed-win) (double win-days))
                   :daily-closed daily-closed
                   :recent-closed recent-closed}
        :diagnostics []}))))

(defn- normalize-actor-kw
  [a]
  (cond
    (keyword? a) a
    (string? a) (keyword (str/lower-case (str/trim a)))
    :else nil))

(defn- normalize-hex-lc
  [s]
  (when (and (string? s) (not (str/blank? s)))
    (str/lower-case (str/trim s))))

(def max-tracker-query-chars
  "Maximum character length for a serialized EDN Datalog query accepted over the bridge."
  4096)

(defn advance-actor-high-water-seqs
  "Pure monotonic high-water tracker: updates `prev-seqs` (`{pinned-88hex-pubkey -> max-verified-seq}`)
   using only `:verified? true` entries from `actor-freshness`, never decreasing.
   Keyed by 88-char hex pubkey so it passes `browser/allowed-persistence-key?` natively."
  [prev-seqs actor-freshness]
  (reduce-kv
   (fn [acc actor info]
     (let [s (:seq info)
           pk (normalize-hex-lc (or (:authority info) (get canonical-actor-pubkeys actor)))]
       (if (and (true? (:verified? info)) (number? s) pk)
         (let [cur (or (get acc pk) (get acc actor))]
           (assoc acc pk (if (number? cur) (max (long cur) (long s)) (long s))))
         acc)))
   (or prev-seqs {})
   (or actor-freshness {})))

(defn live-fold-pinned-actor-logs
  "Pure Sans-IO multi-actor live fold & optional `clj-datalog` query (`ARTIFACT-DATALOG-QUERY`).
   Takes `fetched-entries` (`[{:actor :vector :authority <hex> :seq <n> :cid <hex> :log {...}} ...]`)
   and `{:pinned-pubkeys {:axiom ...} :prev-seqs {:axiom 10} :query [...] :now-ms ...}`.
   - Fails closed per actor on authority mismatch (`:tracker-actor-authority-mismatch`),
     spoofed inner `:actor` (`:tracker-actor-id-mismatch`), malformed log (`:tracker-actor-log-invalid`),
     or monotonic `:seq` rollback (`:tracker-actor-seq-rollback`), emitting counted `:diagnose` effects.
   - Folds verified logs via `bitecho.index.tracker/fold-actor-logs` and executes optional
     `clj-datalog` `:query` via `bitecho.index.tracker/query-tracker`."
  ([fetched-entries]
   (live-fold-pinned-actor-logs fetched-entries {}))
  ([fetched-entries {:keys [pinned-pubkeys prev-seqs query now-ms
                            finalized-epoch max-chain-epoch prev-marker-epochs]}]
   (let [pins (or pinned-pubkeys canonical-actor-pubkeys)
         prev-map (or prev-seqs {})
         {:keys [valid-logs freshness diags]}
         (reduce
          (fn [acc entry]
            (let [actor (normalize-actor-kw (:actor entry))
                  expected-pk (normalize-hex-lc (get pins actor))
                  actual-pk (normalize-hex-lc (:authority entry))
                  log (:log entry)
                  seq-num (when (number? (or (:seq entry) (:seq log)))
                            (long (or (:seq entry) (:seq log))))
                  prev-seq (let [raw-prev (or (get prev-map expected-pk)
                                              (get prev-map actor))]
                             (when (number? raw-prev) (long raw-prev)))
                  cid (:cid entry)
                  base-fresh {:actor actor
                              :seq seq-num
                              :cid cid
                              :authority actual-pk
                              :event-count (if (and (map? log) (sequential? (:events log)))
                                             (count (:events log))
                                             0)}
                  prior-seen? (some? prev-seq)]
              (cond
                (and actor
                     (contains? tracker/optional-actor-paths (name actor))
                     (true? (:optional? entry))
                     (true? (:missing? entry))
                     (nil? (:authority entry))
                     (nil? (:log entry)))
                (cond
                  prior-seen?
                  (-> acc
                      (update :diags conj {:fx/type :fx/diagnose
                                           :reason :tracker-actor-seq-rollback
                                           :actor actor
                                           :prev-seq prev-seq
                                           :actual-seq nil})
                      (assoc-in [:freshness actor]
                                (assoc base-fresh
                                       :optional? true
                                       :missing? true
                                       :verified? false
                                       :error :tracker-actor-seq-rollback)))

                  (not (tracker/optional-actor-tolerated? actor now-ms false))
                  (-> acc
                      (update :diags conj {:fx/type :fx/diagnose
                                           :reason :optional-actor-tolerance-expired
                                           :actor actor
                                           :expiry-ms tracker/optional-actor-expiry-ms
                                           :now-ms (when (some? now-ms) (long now-ms))})
                      (assoc-in [:freshness actor]
                                (assoc base-fresh
                                       :optional? true
                                       :missing? true
                                       :verified? false
                                       :error :optional-actor-tolerance-expired)))

                  :else
                  (-> acc
                      (update :diags conj {:fx/type :fx/diagnose
                                           :severity :warning
                                           :reason :optional-actor-log-absent
                                           :actor actor
                                           :expiry-ms tracker/optional-actor-expiry-ms})
                      (assoc-in [:freshness actor]
                                (assoc base-fresh :optional? true :missing? true :verified? false))))

                (or (nil? actor) (nil? expected-pk))
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose
                                         :reason :tracker-actor-unpinned
                                         :actor actor})
                    (assoc-in [:freshness (or actor :unknown)]
                              (assoc base-fresh :verified? false :error :tracker-actor-unpinned)))

                (not= actual-pk expected-pk)
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose
                                         :reason :tracker-actor-authority-mismatch
                                         :actor actor
                                         :expected-authority expected-pk
                                         :actual-authority actual-pk})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-authority-mismatch)))

                (or (not (map? log)) (not (sequential? (:events log))))
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose
                                         :reason :tracker-actor-log-invalid
                                         :actor actor})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-log-invalid)))

                (not= (normalize-actor-kw (:actor log)) actor)
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose
                                         :reason :tracker-actor-id-mismatch
                                         :actor actor
                                         :log-actor (:actor log)})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-id-mismatch)))

                (and (some? prev-seq) (or (nil? seq-num) (< seq-num prev-seq)))
                (-> acc
                    (update :diags conj {:fx/type :fx/diagnose
                                         :reason :tracker-actor-seq-rollback
                                         :actor actor
                                         :prev-seq prev-seq
                                         :actual-seq seq-num})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-seq-rollback)))

                :else
                (-> acc
                    (update :valid-logs conj log)
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? true))))))
          {:valid-logs [] :freshness {} :diags []}
          (or fetched-entries []))
         all-unverified? (empty? valid-logs)]
     (if all-unverified?
       {:ok? false
        :error :no-verified-actor-logs
        :snapshot nil
        :actor-freshness freshness
        :diagnostics (conj diags {:fx/type :fx/diagnose
                                  :reason :no-verified-actor-logs})}
       (let [folded-res (tracker/fold-actor-logs
                         valid-logs
                         (cond-> {:pinned-pubkeys pins}
                           (some? finalized-epoch) (assoc :finalized-epoch finalized-epoch)
                           (some? max-chain-epoch) (assoc :max-chain-epoch max-chain-epoch)
                           (some? prev-marker-epochs) (assoc :prev-marker-epochs prev-marker-epochs)))
             folded (or (:snapshot folded-res) {})
             eff-now (long (or now-ms (:updated-at-ms folded) 0))
             snapshot (assoc folded
                             :schema "bitecho/tracker-v1"
                             :updated-at-ms eff-now
                             :updated-by :live-browser-fold
                             :actor-log-cids (into {}
                                                   (keep (fn [[a f]]
                                                           (when (and (:verified? f) (:cid f))
                                                             [a (:cid f)])))
                                                   freshness))
             stats (compute-dashboard-stats snapshot {:now-ms eff-now})
             q-res (when (some? query)
                     (tracker/query-tracker snapshot query))
             q-err? (and (map? q-res) (false? (:ok? q-res)))
             q-rows (when (and (some? query) (not q-err?))
                      (vec (or (:results q-res) q-res)))
             all-diags (cond-> (into (vec diags) (or (:diagnostics folded-res) []))
                         (and q-err? (:diagnose q-res)) (conj (:diagnose q-res)))]
         (cond-> {:ok? (not q-err?)
                  :snapshot snapshot
                  :stats stats
                  :actor-freshness freshness
                  :diagnostics all-diags}
           (some? q-rows)
           (assoc :query-rows q-rows)
           q-err?
           (assoc :error (:error q-res))))))))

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
   #"document\.write\s*\("
   #"\bkeystore\b"
   #"\bprivateKey\b"
   #"\bpassphrase\b"])

(defn validate-tracker-app-csp
  "Pure Rule 6 security gate for the network-hosted Tracker Dashboard bundle:
   - Requires strict Content-Security-Policy meta tag (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`).
   - Rejects any external CDN URLs across HTML, JS, and CSS.
   - Rejects unsafe DOM/eval sinks (`eval`, `new Function`, `innerHTML`, `outerHTML`, `document.write`)
     and any private-key/keystore/passphrase references in JS.
   - Verifies read-only MCP bridge usage (`bitecho_storage` + `artifact_get` + `bitecho-mcp-v1`)."
  [html-str js-str css-str]
  (let [html (or html-str "")
        js (or js-str "")
        css (or css-str "")
        combined (str html "\n" js "\n" css)
        violations (cond-> []
                     (not (and (str/includes? html "Content-Security-Policy")
                               (str/includes? html "default-src 'none'")
                               (str/includes? html "script-src 'self'")
                               (str/includes? html "style-src 'self'")))
                     (conj :missing-strict-csp-meta)

                     (some #(re-find % combined) forbidden-cdn-patterns)
                     (conj :external-cdn-url-detected)

                     (re-find #"(?i)<script[^>]*>[^<]+</script>" html)
                     (conj :inline-script-detected)

                     (some #(re-find % js) forbidden-js-sinks)
                     (conj :unsafe-js-sink-or-secret-ref)

                     (not (and (str/includes? js "bitecho_storage")
                               (str/includes? js "artifact_get")
                               (str/includes? js "bitecho-mcp-v1")))
                     (conj :missing-readonly-mcp-bridge)

                     (re-find #"postMessage\s*\([^)]*,\s*[\"']\*[\"']\s*\)" js)
                     (conj :wildcard-postmessage-origin)

                     (not (and (str/includes? js "ev.source !== window.parent")
                               (str/includes? js "getRandomValues")
                               (str/includes? js "MAX_EDN_DEPTH")
                               (str/includes? js "SHA-256")))
                     (conj :missing-bridge-auth-or-edn-bounds))
        diagnostics (mapv (fn [v]
                            {:fx/type :fx/diagnose
                             :reason v
                             :app "web/app/tracker"})
                          violations)]
    {:ok? (empty? violations)
     :violations violations
     :diagnostics diagnostics}))

(def soak-and-roll-schema
  "Canonical schema identifier for computed Active Soaks & Fleet Roll summary."
  "bitecho/tracker-soak-roll-v1")

(defn parse-soak-duration-ms
  "Purely parses a soak duration hint (e.g. `72h`, `24h`, `3m`, `7d`) from gate/text `s`
   into milliseconds, or returns `nil` if no duration token is present."
  [s]
  (when (string? s)
    (when-let [[_ num-str unit-str] (re-find #"(?i)(?:^|[^0-9a-z])(\d+)\s*(d|h|hr|hrs|hour|hours|m|min|mins|minute|minutes)(?:$|[^0-9a-z])" s)]
      (let [n #?(:clj (Long/parseLong num-str)
                 :cljs (js/parseInt num-str 10))
            u (str/lower-case unit-str)]
        (when (pos? n)
          (cond
            (= u "d") (* n 86400000)
            (str/starts-with? u "h") (* n 3600000)
            (str/starts-with? u "m") (* n 60000)
            :else nil))))))

(defn- leap-year?
  [y]
  (or (zero? (mod y 400))
      (and (zero? (mod y 4))
           (pos? (mod y 100)))))

(defn- days-in-month
  [y m]
  (case m
    (1 3 5 7 8 10 12) 31
    (4 6 9 11) 30
    2 (if (leap-year? y) 29 28)
    0))

(defn- parse-int-strict
  [s]
  #?(:clj (Long/parseLong s)
     :cljs (js/parseInt s 10)))

(defn parse-soak-deadline-ms
  "Purely parses an explicit UTC ISO-8601 deadline timestamp embedded in a soak gate/text
   (e.g. `48h-shadow-soak-2026-12-17t04:20z` or `2026-12-17T04:20:30.500Z`) into epoch ms.
   Validates strict calendar bounds and returns `nil` if absent or malformed."
  [s]
  (when (string? s)
    (when-let [[_ y-s mo-s d-s h-s mi-s sec-s ms-s]
               (re-find #"(?i)(\d{4})-(\d{2})-(\d{2})t(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?z" s)]
      (let [y (parse-int-strict y-s)
            mo (parse-int-strict mo-s)
            d (parse-int-strict d-s)
            h (parse-int-strict h-s)
            mi (parse-int-strict mi-s)
            sec (if sec-s (parse-int-strict sec-s) 0)
            ms (if ms-s
                 (let [padded (str ms-s (subs "000" (count ms-s)))]
                   (parse-int-strict padded))
                 0)]
        (when (and (<= 1970 y 9999)
                   (<= 1 mo 12)
                   (<= 1 d (days-in-month y mo))
                   (<= 0 h 23)
                   (<= 0 mi 59)
                   (<= 0 sec 59)
                   (<= 0 ms 999))
          #?(:clj (-> (java.time.ZonedDateTime/of (int y) (int mo) (int d)
                                                  (int h) (int mi) (int sec)
                                                  (int (* ms 1000000))
                                                  java.time.ZoneOffset/UTC)
                      .toInstant
                      .toEpochMilli)
             :cljs (js/Date.UTC y (dec mo) d h mi sec ms)))))))

(defn extract-soak-gates
  "Returns vector of normalized soak-related blocking gate strings from tracker `item`."
  [item]
  (let [gates (or (:blocking-gates item) [])]
    (->> gates
         (map gate-name-str)
         (filter #(and (not (str/blank? %))
                       (re-find #"(?i)soak" %)))
         vec)))

(defn extract-non-soak-gates
  "Returns vector of normalized non-soak blocking gate strings from tracker `item`."
  [item]
  (let [gates (or (:blocking-gates item) [])]
    (->> gates
         (map gate-name-str)
         (filter #(and (not (str/blank? %))
                       (not (re-find #"(?i)soak" %))))
         vec)))

(defn- normalize-roll-pointer
  [m]
  (when (map? m)
    (let [cid (or (:code-target-cid m) (get m "code-target-cid")
                  (:light-node-cid m) (get m "light-node-cid"))]
      {:target-version (or (:target-version m) (get m "target-version"))
       :seq (when-let [s (or (:seq m) (get m "seq"))] (long s))
       :activate-at-epoch (when-let [e (or (:activate-at-epoch m) (get m "activate-at-epoch"))] (long e))
       :code-target-cid (when (string? cid) (str/lower-case (str/trim cid)))
       :full-node-cid (when-let [f (or (:full-node-cid m) (get m "full-node-cid"))]
                        (str/lower-case (str/trim (str f))))
       :browser-cid (when-let [b (or (:browser-cid m) (get m "browser-cid"))]
                      (str/lower-case (str/trim (str b))))})))

(defn compute-soak-and-roll-summary
  "Pure Sans-IO summary of soak-gated tracker items and fleet/web-app release roll status
   (`FEAT-APP-TRACKER-SOAK-AND-FLEET-ROLL` + `FEAT-TRACKER-PAST-SOAK-DISPOSITION`).
   Splits genuinely active soaks (`:active-soaks`) from elapsed soaks awaiting explicit actor
   disposition (`:elapsed-soaks`, `:soak-status :awaiting-disposition`, never auto-cleared).
   Fails closed with counted `:diagnose` on malformed snapshot and on each elapsed soak."
  ([snapshot]
   (compute-soak-and-roll-summary snapshot {}))
  ([snapshot {:keys [now-ms active-roll canary-roll web-release]}]
   (if (or (not (map? snapshot))
           (not= "bitecho/tracker-v1" (:schema snapshot))
           (not (sequential? (:items snapshot))))
     {:ok? false
      :error :invalid-tracker-snapshot
      :diagnostics [{:fx/type :fx/diagnose
                     :reason :invalid-tracker-snapshot
                     :schema (when (map? snapshot) (:schema snapshot))}]}
     (let [eff-now (long (or now-ms (:updated-at-ms snapshot) 0))
           open-items (remove #(contains? terminal-states (:state %)) (:items snapshot))
           raw-soaks (->> open-items
                          (keep (fn [item]
                                  (let [sg (extract-soak-gates item)]
                                    (when (seq sg)
                                      (let [non-sg (extract-non-soak-gates item)
                                            [explicit-deadline-ms explicit-deadline-source]
                                            (cond
                                              (number? (:soak-end-ms item))
                                              [(long (:soak-end-ms item)) :soak-end-ms]

                                              :else
                                              (when-let [ts (some parse-soak-deadline-ms sg)]
                                                [ts :gate-iso-deadline]))
                                            raw-target-ms (or (when (number? (:soak-target-ms item))
                                                                (long (:soak-target-ms item)))
                                                              (some parse-soak-duration-ms sg)
                                                              (parse-soak-duration-ms (:next-action item))
                                                              (parse-soak-duration-ms (:title item)))
                                            [fallback-started-ms fallback-start-source]
                                            (cond
                                              (number? (:soak-start-ms item)) [(long (:soak-start-ms item)) :soak-start-ms]
                                              (number? (get-in item [:stage-ts :verifying])) [(long (get-in item [:stage-ts :verifying])) :verifying]
                                              (number? (get-in item [:stage-ts :implementing])) [(long (get-in item [:stage-ts :implementing])) :implementing]
                                              (number? (get-in item [:stage-ts :opened])) [(long (get-in item [:stage-ts :opened])) :opened]
                                              (number? (:last-ts-ms item)) [(long (:last-ts-ms item)) :last-ts-ms]
                                              :else [eff-now :fallback-now])
                                            [started-ms start-source]
                                            (if (and (some? explicit-deadline-ms)
                                                     (not (number? (:soak-start-ms item)))
                                                     (some? raw-target-ms)
                                                     (pos? raw-target-ms))
                                              [(max 0 (- explicit-deadline-ms raw-target-ms)) :derived-from-deadline]
                                              [fallback-started-ms fallback-start-source])
                                            target-ms (or (when (and (some? raw-target-ms) (pos? raw-target-ms))
                                                            raw-target-ms)
                                                          (when (and (some? explicit-deadline-ms)
                                                                     (> explicit-deadline-ms started-ms))
                                                            (- explicit-deadline-ms started-ms)))
                                            [deadline-ms deadline-source]
                                            (cond
                                              (some? explicit-deadline-ms)
                                              [explicit-deadline-ms explicit-deadline-source]

                                              (and (some? target-ms) (pos? target-ms))
                                              [(+ started-ms target-ms) :derived-from-start-and-target]

                                              :else [nil :none])
                                            elapsed-ms (max 0 (- eff-now started-ms))
                                            soak-elapsed? (boolean (and (some? deadline-ms)
                                                                        (<= deadline-ms eff-now)))
                                            remaining-ms (when (some? deadline-ms)
                                                           (max 0 (- deadline-ms eff-now)))
                                            overdue-ms (if soak-elapsed?
                                                         (max 0 (- eff-now deadline-ms))
                                                         0)
                                            progress-pct (cond
                                                           soak-elapsed? 100
                                                           (and (some? target-ms) (pos? target-ms))
                                                           (min 99 (max 0 (int (Math/floor (* 100.0 (/ (double elapsed-ms) (double target-ms)))))))
                                                           :else 0)
                                            soak-status (cond
                                                          soak-elapsed? :awaiting-disposition
                                                          (and (some? remaining-ms) (pos? remaining-ms)) :soaking
                                                          :else :unbounded)]
                                        {:item-id (:item-id item)
                                         :title (:title item)
                                         :priority (:priority item)
                                         :owner (:owner item)
                                         :state (:state item)
                                         :soak-gates sg
                                         :non-soak-gates non-sg
                                         :started-at-ms started-ms
                                         :soak-start-source start-source
                                         :deadline-ms deadline-ms
                                         :deadline-source deadline-source
                                         :target-ms target-ms
                                         :elapsed-ms elapsed-ms
                                         :remaining-ms remaining-ms
                                         :overdue-ms overdue-ms
                                         :progress-pct progress-pct
                                         :soak-status soak-status
                                         :disposition-required? soak-elapsed?
                                         :next-action (:next-action item)})))))
                          vec)
           active-soaks (->> raw-soaks
                             (remove :disposition-required?)
                             (sort-by (fn [s]
                                        [(get priority-rank (:priority s) 9)
                                         (or (:remaining-ms s) 9223372036854775807)
                                         (str (:item-id s))]))
                             vec)
           elapsed-soaks (->> raw-soaks
                              (filter :disposition-required?)
                              (sort-by (fn [s]
                                         [(get priority-rank (:priority s) 9)
                                          (- (long (:overdue-ms s)))
                                          (str (:item-id s))]))
                              vec)
           all-soaks (into active-soaks elapsed-soaks)
           norm-active (normalize-roll-pointer active-roll)
           norm-canary (normalize-roll-pointer canary-roll)
           roll-status (cond
                         (or (nil? norm-active) (nil? norm-canary)) :unavailable
                         (or (and (some? (:code-target-cid norm-active))
                                  (some? (:code-target-cid norm-canary))
                                  (not= (:code-target-cid norm-active)
                                        (:code-target-cid norm-canary)))
                             (and (number? (:seq norm-active))
                                  (number? (:seq norm-canary))
                                  (> (long (:seq norm-canary))
                                     (long (:seq norm-active)))))
                         :canary-in-flight
                         :else :synced)
           canary-in-flight? (= :canary-in-flight roll-status)
           elapsed-diags (mapv (fn [s]
                                 {:fx/type :fx/diagnose
                                  :reason :soak-elapsed-awaiting-disposition
                                  :item-id (:item-id s)
                                  :overdue-ms (:overdue-ms s)
                                  :soak-gates (:soak-gates s)
                                  :non-soak-gates (:non-soak-gates s)})
                               elapsed-soaks)
           diags (cond-> elapsed-diags
                   (= :unavailable roll-status)
                   (conj {:fx/type :fx/diagnose
                          :reason :fleet-roll-pointers-unavailable
                          :has-active? (some? norm-active)
                          :has-canary? (some? norm-canary)}))
           norm-web (when (map? web-release)
                      {:version (or (:version web-release) (get web-release "version"))
                       :seq (when-let [s (or (:seq web-release) (get web-release "seq"))] (long s))
                       :pointer-seq (when-let [ps (or (:pointer-seq web-release) (get web-release "pointer-seq"))] (long ps))
                       :published-at-ms (when-let [ts (or (:published-at-ms web-release) (get web-release "published-at-ms"))] (long ts))
                       :cid (or (:cid web-release) (get web-release "cid"))})]
       {:ok? true
        :schema soak-and-roll-schema
        :now-ms eff-now
        :active-soak-count (count active-soaks)
        :active-soaks active-soaks
        :elapsed-soak-count (count elapsed-soaks)
        :elapsed-soaks elapsed-soaks
        :all-soaks all-soaks
        :fleet-roll {:active norm-active
                     :canary norm-canary
                     :roll-status roll-status
                     :canary-in-flight? canary-in-flight?}
        :web-release norm-web
        :diagnostics diags}))))
