(ns bitecho.index.tracker-dashboard
  "Pure Sans-IO projection, velocity analytics, and strict CSP/security validation
   for the first network-hosted Bitecho web app: Tracker Dashboard (`FEAT-APP-TRACKER-DASHBOARD`)."
  (:require [clojure.string :as str]))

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
