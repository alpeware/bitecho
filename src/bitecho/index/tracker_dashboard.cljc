(ns bitecho.index.tracker-dashboard
  "Pure Sans-IO projection, velocity analytics, pinned multi-actor live fold, and strict
   CSP/security validation for the Bitecho Tracker Dashboard (`FEAT-APP-TRACKER-DASHBOARD`,
   `ARTIFACT-DATALOG-QUERY`)."
  (:require [bitecho.index.tracker :as tracker]
            [clojure.string :as str]))

(def canonical-actor-pubkeys
  "Pinned Ed25519 SPKI authority pubkeys for the 4 canonical tracker actor logs on `bitecho.org/dev`."
  {:axiom  "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
   :lumen  "302a300506032b6570032100ccc35a321c00d0f05a056228a5d0682038235aea817a4a0bd4d6c681f5c970de"
   :nexus  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
   :vector "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"})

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
      :diagnostics [{:effect :diagnose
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
  ([fetched-entries {:keys [pinned-pubkeys prev-seqs query now-ms]}]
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
                                             0)}]
              (cond
                (or (nil? actor) (nil? expected-pk))
                (-> acc
                    (update :diags conj {:effect :diagnose
                                         :reason :tracker-actor-unpinned
                                         :actor actor})
                    (assoc-in [:freshness (or actor :unknown)]
                              (assoc base-fresh :verified? false :error :tracker-actor-unpinned)))

                (not= actual-pk expected-pk)
                (-> acc
                    (update :diags conj {:effect :diagnose
                                         :reason :tracker-actor-authority-mismatch
                                         :actor actor
                                         :expected-authority expected-pk
                                         :actual-authority actual-pk})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-authority-mismatch)))

                (or (not (map? log)) (not (sequential? (:events log))))
                (-> acc
                    (update :diags conj {:effect :diagnose
                                         :reason :tracker-actor-log-invalid
                                         :actor actor})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-log-invalid)))

                (not= (normalize-actor-kw (:actor log)) actor)
                (-> acc
                    (update :diags conj {:effect :diagnose
                                         :reason :tracker-actor-id-mismatch
                                         :actor actor
                                         :log-actor (:actor log)})
                    (assoc-in [:freshness actor]
                              (assoc base-fresh :verified? false :error :tracker-actor-id-mismatch)))

                (and (some? prev-seq) (or (nil? seq-num) (< seq-num prev-seq)))
                (-> acc
                    (update :diags conj {:effect :diagnose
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
        :diagnostics (conj diags {:effect :diagnose
                                  :reason :no-verified-actor-logs})}
       (let [folded-res (tracker/fold-actor-logs valid-logs)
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
             all-diags (cond-> diags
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
                            {:effect :diagnose
                             :reason v
                             :app "web/app/tracker"})
                          violations)]
    {:ok? (empty? violations)
     :violations violations
     :diagnostics diagnostics}))
