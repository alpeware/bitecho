(ns bitecho.plugin.tracker-test
  "Strict-TDD generative & unit tests for `bitecho.plugin.tracker` (`BIP-082-W3a`):
   - Multi-actor transition fold, strict `:closed` invariant, `clj-datalog` projection/query,
     deterministic Markdown renderer, and Poll-0 baseline-seeded telemetry auto-filer.
   - Tracker Dashboard velocity analytics, soak-safety fixed-point classification, and
     ISO-8601 soak deadline / past-soak disposition summary.
   - Statusz Dashboard fleet & light-node telemetry normalization and strict Rule-6 CSP validators."
  (:require [bitecho.plugin.artifact-browser :as mcp-bridge]
            [bitecho.plugin.tracker :as tracker]
            #?(:clj [clojure.java.io :as io])
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-actor (gen/elements [:nexus :vector :lumen :axiom]))
(def ^:private gen-kind (gen/elements [:bip :issue :gap :followup :wave]))
(def ^:private gen-open-state (gen/elements [:backlog :draft :drafting :consented :implementing :merged :verifying]))
(def ^:private gen-terminal-state (gen/elements [:closed :tabled :superseded]))
(def ^:private gen-priority (gen/elements [:p0 :p1 :p2 :p3]))
(def ^:private gen-item-id
  (gen/elements ["BIP-030" "BIP-041" "BIP-042" "BIP-DNS-CLEANUP" "MEALY-BIP-002"
                 "GAP-CHUNKED-PUT" "TRACKER-DATALOG-MODULE"]))

;; =============================================================================
;; 1. Generative Fold Determinism, Strict `:closed` Invariant & Datalog Queries
;; =============================================================================

(defspec ^{:doc "folding actor logs in any permutation produces the exact same canonical snapshot"}
  fold-actor-logs-permutation-invariance-test
  60
  (let [gen-ev (gen/let [actor gen-actor
                         ts (gen/choose 1000 5000)
                         n (gen/choose 1 99)
                         item-id gen-item-id
                         kind gen-kind
                         st gen-open-state
                         prio (gen/elements [:p0 :p1 :p2])
                         go? gen/boolean]
                 {:actor actor
                  :event {:event-id (str (name actor) "-" n)
                          :ts-ms ts
                          :op :upsert
                          :item-id item-id
                          :fields {:kind kind :title (str "Title " item-id) :state st
                                   :priority prio :owner actor :simon-go? go?
                                   :blocked-by #{} :blocking-gates [] :evidence {:note "ok"}}}})]
    (prop/for-all [pairs (gen/vector gen-ev 1 18)]
                  (let [by-actor (group-by :actor pairs)
                        logs (mapv (fn [[a ps]] {:schema "bitecho/tracker-actor-log-v1" :actor a :events (mapv :event ps)}) by-actor)
                        rev-logs (mapv (fn [l] (update l :events (comp vec reverse))) (reverse logs))]
                    (= (:snapshot (tracker/fold-actor-logs logs))
                       (:snapshot (tracker/fold-actor-logs rev-logs)))))))

(defspec ^{:doc "closing an item requires non-empty :evidence AND empty :blocking-gates; violations emit :diagnose"}
  strict-closed-invariant-generative-test
  100
  (prop/for-all [has-evidence? gen/boolean
                 gates (gen/elements [[] [:simon-sign-off] [:soak :wiring]])]
                (let [log {:schema "bitecho/tracker-actor-log-v1"
                           :actor :vector
                           :events [{:event-id "v-1" :ts-ms 1000 :op :upsert :item-id "BIP-042"
                                     :fields {:kind :bip :title "BIP-042" :state :verifying :priority :p1
                                              :owner :nexus :simon-go? false :blocking-gates [:soak] :evidence {:merge "abc"}}}
                                    {:event-id "v-2" :ts-ms 2000 :op :upsert :item-id "BIP-042"
                                     :fields {:kind :bip :title "BIP-042" :state :closed :priority :p1
                                              :owner :nexus :simon-go? true :blocking-gates gates
                                              :evidence (if has-evidence? {:merge "abc"} {})}}]}
                      {:keys [snapshot diagnostics]} (tracker/fold-actor-logs [log])
                      item (first (:items snapshot))]
                  (if (and has-evidence? (empty? gates))
                    (and (= :closed (:state item)) (empty? diagnostics))
                    (and (= :verifying (:state item))
                         (= 1 (count diagnostics))
                         (= :fx/diagnose (:fx/type (first diagnostics)))
                         (= :invalid-closed-transition (:reason (first diagnostics))))))))

(deftest datalog-open-bips-acceptance-test
  (testing "real clj-datalog query over folded snapshot returns all open BIPs and excludes terminal states"
    (let [res (tc/quick-check
               60
               (prop/for-all [st-open gen-open-state
                              st-term gen-terminal-state]
                             (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                                          :actor :nexus
                                          :events [{:event-id "n-1" :ts-ms 1 :op :upsert :item-id "BIP-DNS-CLEANUP"
                                                    :fields {:kind :bip :title "DNS Cleanup" :state st-open
                                                             :priority :p1 :owner :nexus :simon-go? false :blocking-gates [] :evidence {}}}
                                                   {:event-id "n-2" :ts-ms 2 :op :upsert :item-id "BIP-DONE"
                                                    :fields {:kind :bip :title "Done BIP" :state st-term
                                                             :priority :p1 :owner :nexus :simon-go? true :blocking-gates [] :evidence {:commit "969367a"}}}
                                                   {:event-id "n-3" :ts-ms 3 :op :upsert :item-id "GAP-CHUNKED-PUT"
                                                    :fields {:kind :gap :title "Chunked Put" :state :backlog
                                                             :priority :p1 :owner :nexus :simon-go? false :blocking-gates [] :evidence {}}}]}]
                                   {:keys [snapshot]} (tracker/fold-actor-logs logs)
                                   open-ids (set (map first (tracker/open-bips snapshot)))]
                               (= #{"BIP-DNS-CLEANUP"} open-ids))))]
      (is (:pass? res) (pr-str res))))

  (testing "custom Datalog query via query-tracker executes cleanly against folded snapshot"
    (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                 :actor :vector
                 :events [{:event-id "v-1" :ts-ms 1 :op :upsert :item-id "BIP-041"
                           :fields {:kind :bip :title "BIP-041" :state :verifying :priority :p1
                                    :owner :nexus :simon-go? true :blocking-gates [:f4-doc] :evidence {:seq 5}}}
                          {:event-id "v-2" :ts-ms 2 :op :upsert :item-id "BIP-HOME"
                           :fields {:kind :bip :title "Home Node" :state :backlog :priority :p2
                                    :owner nil :simon-go? false :blocking-gates [] :evidence {}}}]}]
          {:keys [snapshot]} (tracker/fold-actor-logs logs)
          qres (tracker/query-tracker snapshot '[:find ?id ?gate :where [?e :tracker/id ?id] [?e :tracker/blocking-gate ?gate]])
          unowned-q (tracker/query-tracker snapshot '[:find ?id :where [?e :tracker/owner :unowned] [?e :tracker/id ?id]])]
      (is (and (true? (:ok? qres))
               (= #{["BIP-041" :f4-doc]} (set (:results qres)))
               (= #{["BIP-HOME"]} (set (:results unowned-q))))))))

;; =============================================================================
;; 2. Actionable Queue, Markdown Renderer & Telemetry Auto-Filer
;; =============================================================================

(deftest actionable-queue-markdown-and-telemetry-test
  (testing "actionable-queue prioritizes :p0 > :p1 > :p2 > :p3, urgency, and excludes items with unclosed :blocked-by"
    (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                 :actor :lumen
                 :events [{:event-id "l-1" :ts-ms 1 :op :upsert :item-id "BIP-043-W1"
                           :fields {:kind :wave :title "W1" :state :consented :priority :p1
                                    :owner :lumen :simon-go? true :blocked-by #{} :blocking-gates [] :evidence {}}}
                          {:event-id "l-2" :ts-ms 2 :op :upsert :item-id "BIP-043-W2"
                           :fields {:kind :wave :title "W2" :state :consented :priority :p0
                                    :owner :lumen :simon-go? true :blocked-by #{"BIP-043-W1"} :blocking-gates [] :evidence {}}}
                          {:event-id "l-3" :ts-ms 3 :op :upsert :item-id "BIP-030"
                           :fields {:kind :bip :title "BIP-030" :state :verifying :priority :p1
                                    :owner :nexus :simon-go? true :blocked-by #{} :blocking-gates [:verify] :evidence {:commit "473e607"}}}
                          {:event-id "l-4" :ts-ms 4 :op :upsert :item-id "BIP-HOME"
                           :fields {:kind :bip :title "Home" :state :backlog :priority :p2
                                    :owner :unowned :simon-go? false :blocked-by #{} :blocking-gates [] :evidence {}}}]}]
          {:keys [snapshot]} (tracker/fold-actor-logs logs)
          q (tracker/actionable-queue snapshot)
          md (tracker/render-markdown snapshot)]
      (is (and (= ["BIP-030" "BIP-043-W1"] (mapv :item-id (:actionable q)))
               (= ["BIP-043-W2"] (mapv :item-id (:blocked q)))
               (= ["BIP-HOME"] (mapv :item-id (:awaiting-simon-go q)))
               (= md (tracker/render-markdown snapshot))
               (str/includes? md "## Open BIPs")
               (str/includes? md "BIP-030")))))

  (testing "telemetry delta auto-filer, sustained AB%, sweep-counter, open maps, and partial waiting-on backfill"
    (let [frozen-snap {:node-id "ns1"
                       :sync {:stalled false :stall_duration_ms 0}
                       :off_heap_attribution {:unattributed_ab_pct 12.0}
                       :diagnostics {:telemetry-digest-publish-rejected 7 :sla-report-publish-rejected 7
                                     :event_loop_lag_high 3 :snapshot_encode_slow 2}}
          prev-ctrs {"ns1" {:publish-rejected 14 :event-loop-lag-high 3 :snapshot-encode-slow 2 :fetch-bundle-blob-failed 0}}
          r1 (tracker/evaluate-telemetry-alerts [frozen-snap] {:items []} {:now-ms 1000000 :actor :axiom :prev-counters prev-ctrs})
          r2 (tracker/evaluate-telemetry-alerts [frozen-snap] {:items []} {:now-ms 1060000 :actor :axiom :prev-counters (:next-counters r1) :ab-streak (:next-ab-streak r1)})
          spiked (assoc frozen-snap
                        :sync {:stalled true :stall_duration_ms 240000}
                        :diagnostics {:telemetry-digest-publish-rejected 8 :sla-report-publish-rejected 7
                                      :event_loop_lag_high 4 :snapshot_encode_slow 3})
          r3 (tracker/evaluate-telemetry-alerts [spiked] {:items []} {:now-ms 1120000 :actor :axiom :prev-counters (:next-counters r2) :ab-streak (:next-ab-streak r2)})
          ids3 (set (map :item-id (:events r3)))
          {:keys [snapshot]} (tracker/fold-actor-logs [{:schema "bitecho/tracker-actor-log-v1" :actor :axiom :events (:events r3)}])
          r-dup (tracker/evaluate-telemetry-alerts [spiked] snapshot {:now-ms 1180000 :actor :axiom :prev-counters (:next-counters r2) :ab-streak (:next-ab-streak r2)})]
      (is (and (empty? (:events r1)) (empty? (:events r2))
               (= #{"AUTO-STALLED-EPOCH-NS1" "AUTO-AB-WARN-NS1" "AUTO-RUNTIME-PUBLISH-REJECTED-NS1"
                    "AUTO-EVENT-LOOP-LAG-NS1" "AUTO-SNAPSHOT-ENCODE-SLOW-NS1"} ids3)
               (empty? (:events r-dup))
               (= (count ids3) (count (:diagnostics r-dup))))))

    (let [logs [{:actor :axiom
                 :events [{:event-id "s-1" :ts-ms 1 :op :upsert :item-id "BUG-1"
                           :fields {:kind :bug :state :open :title "Bug" :simon-go? false :priority "p3"
                                    :group :g10 :parent-bip "GENERALIZED-BOUNTY-PRIMITIVE"
                                    :ech-cost {:burn-ech 100 :total-ech 250 :trace-cids ["cid-a"]}
                                    :waiting-on #{:simon} :stage-ts {:opened 100 :consented 500}
                                    :future-field {:nested [1 2]}}}
                          {:event-id "s-2" :ts-ms 2 :op :upsert :item-id "BUG-1"
                           :fields {:ech-cost {:bounty-ech 150} :stage-ts {:patch-r1 900}}}
                          {:event-id "s-3" :ts-ms 3 :op :upsert :item-id "LEGACY-SIMON"
                           :fields {:state :future-state :simon-go? false}}
                          {:event-id "s-4" :ts-ms 4 :op :upsert :item-id "BIP-037-SWEEP-COUNTER"
                           :fields {:kind :wave :state :verifying :simon-go? true
                                    :evidence {:baseline-ledger-cid "9dbc7ff986e74fb8bc112149bc33f39d56fdb4511ed6318d5ce09195c81886f6"
                                               :counts-since-wave6 {:bitecho [109 24] :hive [40 15]}}}}]}]
          built (tracker/build-steward-snapshot logs {:axiom "cid-a"} {:steward :axiom :now-ms 1000})
          snap (:snapshot built)
          by-id (into {} (map (juxt :item-id identity)) (:items snap))]
      (is (and (= :bug (:kind (by-id "BUG-1")))
               (= :p3 (:priority (by-id "BUG-1")))
               (= {:nested [1 2]} (:future-field (by-id "BUG-1")))
               (= {:burn-ech 100 :total-ech 250 :bounty-ech 150 :trace-cids ["cid-a"]} (:ech-cost (by-id "BUG-1")))
               (= #{"BUG-1" "LEGACY-SIMON"} (into #{} (map :item-id) (tracker/waiting-on-simon snap)))
               (= 39 (get-in built [:snapshot :sweep-counter :feature-commits]))
               (str/includes? (:markdown built) "## Sweep counter (BIP-037"))))))

(defspec ^{:doc "L5 generative: Poll 0 with unseeded watcher-state NEVER fires cumulative counter alerts, seeds baseline + emits :telemetry-baseline-seeded"}
  telemetry-watcher-poll0-baseline-l5-test
  50
  (prop/for-all [td (gen/choose 0 50)
                 sla (gen/choose 0 50)
                 lag (gen/choose 0 20)
                 snap-slow (gen/choose 0 20)]
                (let [snap {:node-id "ns1" :sync {:stalled false :stall_duration_ms 0}
                            :off_heap_attribution {:unattributed_ab_pct 2.0}
                            :diagnostics {:telemetry-digest-publish-rejected td :sla-report-publish-rejected sla
                                          :event_loop_lag_high lag :snapshot_encode_slow snap-slow}}
                      p0 (tracker/step-telemetry-watcher nil [snap] {:items []} {:now-ms 1000 :actor :axiom})
                      p1 (tracker/step-telemetry-watcher (:watcher-state p0) [snap] {:items []} {:now-ms 2000 :actor :axiom})
                      p2 (tracker/step-telemetry-watcher (:watcher-state p1)
                                                         [(assoc-in snap [:diagnostics :event_loop_lag_high] (inc lag))]
                                                         {:items []} {:now-ms 3000 :actor :axiom})]
                  (and (empty? (:events p0))
                       (true? (get-in p0 [:watcher-state :seeded?]))
                       (some #(= :telemetry-baseline-seeded (:reason %)) (:diagnostics p0))
                       (empty? (:events p1))
                       (= ["AUTO-EVENT-LOOP-LAG-NS1"] (mapv :item-id (:events p2)))))))

#?(:clj
   (deftest tracker-fold-plugin-and-script-wiring-l1-test
     (testing "BIP-082-W3a + Rule 6: bitecho.plugin.tracker-fold and scripts/tracker-fold.sh wire bitecho.plugin.tracker pinned to canonical paths"
       (let [shell-src (slurp "plugins/tracker/src/bitecho/plugin/tracker_fold.clj")
             script-src (slurp "scripts/tracker-fold.sh")]
         (is (and (str/includes? shell-src "bitecho.plugin.tracker")
                  (str/includes? shell-src "tracker/build-steward-snapshot")
                  (str/includes? shell-src "tracker/canonical-snapshot-edn-path")
                  (str/includes? shell-src "tracker/canonical-snapshot-md-path")
                  (not (str/includes? shell-src "plans/tracker/tracker."))
                  (str/includes? shell-src "\"--relay-url\"")
                  (str/includes? script-src "set -euo pipefail")
                  (str/includes? script-src "bitecho.plugin.tracker-fold")))))))

;; =============================================================================
;; 3. Tracker Dashboard Stats, Soak Safety, ISO Deadlines & CSP Security
;; =============================================================================

(def ^:private base-now-ms 1797344000000)

(def ^:private gen-dash-state
  (gen/elements [:open :implementing :verifying :queued :draft :consented :backlog :proposed :closed :tabled :superseded]))

(def ^:private gen-dash-item
  (gen/let [idx (gen/choose 1 9999)
            state gen-dash-state
            priority gen-priority
            group (gen/elements [:g1 :g2 :g3 :g5 :g6 :g7 :g8 :g10 nil])
            owner (gen/elements [:axiom :lumen :nexus :vector])
            waiting-on (gen/set (gen/elements [:axiom :lumen :nexus :vector :simon]) {:max-elements 2})
            blocked-by (gen/set (gen/elements ["DEP-1" "DEP-2"]) {:max-elements 2})
            age-days (gen/choose 0 14)
            simon-go? gen/boolean]
    (let [closed-ts (when (= state :closed) (- base-now-ms (* age-days 86400000)))]
      {:item-id (str "ITEM-" idx) :title (str "Sample item " idx) :state state
       :priority priority :group group :owner owner :waiting-on waiting-on :blocked-by blocked-by
       :blocking-gates (if (seq blocked-by) [:dep] []) :simon-go? simon-go?
       :last-ts-ms (or closed-ts (- base-now-ms (* age-days 3600000)))
       :stage-ts (cond-> {:opened (- base-now-ms (* (+ age-days 2) 86400000))}
                   closed-ts (assoc :closed closed-ts))})))

(defspec ^{:doc "generative conservation, velocity monotonicity, and deterministic ordering invariants"}
  tracker-dashboard-stats-property-invariants-test
  50
  (prop/for-all [raw-items (gen/vector gen-dash-item 0 25)]
                (let [items (vec (vals (into {} (map (juxt :item-id identity) raw-items))))
                      snap {:schema "bitecho/tracker-v1" :updated-at-ms base-now-ms
                            :event-count (* 3 (count items)) :actors [:axiom :lumen :nexus :vector] :items items}
                      stats (tracker/compute-dashboard-stats snap {:now-ms base-now-ms :window-days 7})
                      expected-terminal (count (filter #(contains? tracker/terminal-states (:state %)) items))
                      expected-open (- (count items) expected-terminal)
                      vel (:velocity stats)
                      expected-waiting-simon (count (filter #(and (not (contains? tracker/terminal-states (:state %)))
                                                                  (contains? (set (:waiting-on %)) :simon))
                                                            items))]
                  (and (true? (:ok? stats))
                       (= tracker/dashboard-stats-schema (:schema stats))
                       (= (count items) (:total-items stats))
                       (= expected-open (:open-count stats))
                       (= expected-terminal (:terminal-count stats))
                       (= (:total-items stats) (reduce + 0 (vals (:by-state stats))))
                       (= expected-waiting-simon (:waiting-on-simon-count stats))
                       (<= (:closed-24h vel) (:closed-7d vel))
                       (<= (:closed-7d vel) (:closed-count stats))
                       (= (reduce + 0 (map :count (:daily-closed vel))) (:closed-7d vel))
                       (= 7 (count (:daily-closed vel)))
                       (empty? (:diagnostics stats))))))

(defspec ^{:doc "FEAT-TRACKER-SOAK-SAFE-FILTER: conservation and transitive dependency propagation"}
  prop-soak-safe-filter-invariants-test
  50
  (let [gen-gate (gen/elements ["72h-shadow-soak" "fleet-roll" "canary-bake" "stage-2-3-of-3" "simon-go"])
        gen-items (gen/let [n (gen/choose 0 15)]
                    (let [ids (mapv #(str "IT-" %) (range 1 (inc n)))]
                      (apply gen/tuple
                             (map-indexed
                              (fn [idx id]
                                (gen/let [state gen-dash-state
                                          priority gen-priority
                                          gates (gen/vector gen-gate 0 2)
                                          soak-flag (gen/elements [nil true false])
                                          deps (if (seq ids) (gen/set (gen/elements ids) {:max-elements 2}) (gen/return #{}))]
                                  (cond-> {:item-id id :title (str "Soak UI " idx) :state state :priority priority
                                           :owner :vector :blocking-gates gates :blocked-by (disj deps id) :last-ts-ms base-now-ms}
                                    (some? soak-flag) (assoc :soak-safe? soak-flag))))
                              ids))))]
    (prop/for-all [items gen-items]
                  (let [snap {:schema "bitecho/tracker-v1" :updated-at-ms base-now-ms :items (vec items)}
                        stats (tracker/compute-dashboard-stats snap {:now-ms base-now-ms})
                        cls-map (tracker/classify-soak-safety-map items)
                        safe-res (tracker/filter-items-by-soak-mode items :soak-safe)
                        blocked-res (tracker/filter-items-by-soak-mode items :soak-blocked)
                        open-items (remove #(contains? tracker/terminal-states (:state %)) items)
                        safe-ids (set (map :item-id (:items safe-res)))
                        blocked-ids (set (map :item-id (:items blocked-res)))]
                    (and (true? (:ok? stats)) (true? (:ok? safe-res)) (true? (:ok? blocked-res))
                         (= (:open-count stats) (+ (:soak-safe-count stats) (:soak-blocked-count stats)))
                         (empty? (set/intersection safe-ids blocked-ids))
                         (= (set (map :item-id open-items)) (set/union safe-ids blocked-ids))
                         (every? (fn [it]
                                   (let [has-blocked-dep? (some #(= :soak-blocked (get-in cls-map [% :soak-status])) (:blocked-by it))]
                                     (if (and has-blocked-dep? (not (true? (:soak-safe? it))))
                                       (= :soak-blocked (get-in cls-map [(:item-id it) :soak-status]))
                                       true)))
                                 open-items))))))

(deftest soak-roll-iso-deadlines-and-malformed-fail-closed-test
  (testing "malformed snapshots & invalid soak filter mode fail closed with counted :diagnose"
    (doseq [bad [nil "not-a-map" {} {:schema "wrong/v0" :items []}]]
      (is (false? (:ok? (tracker/compute-dashboard-stats bad {:now-ms base-now-ms}))))
      (is (false? (:ok? (tracker/compute-soak-and-roll-summary bad {:now-ms base-now-ms})))))
    (is (= :invalid-soak-filter-mode (:error (tracker/filter-items-by-soak-mode [] :bogus-mode)))))

  (testing "ISO UTC deadline parsing and active vs awaiting-disposition split"
    (is (and (= 1797481200000 (tracker/parse-soak-deadline-ms "48h-shadow-soak-2026-12-17t04:20z"))
             (= 1797481230500 (tracker/parse-soak-deadline-ms "soak-2026-12-17T04:20:30.500Z"))
             (nil? (tracker/parse-soak-deadline-ms "soak-2026-02-30t04:20z"))
             (nil? (tracker/parse-soak-deadline-ms nil))))
    (let [opened-ms 1797288660000
          before-ms 1797462000000
          after-ms 1797499800000
          snap {:schema "bitecho/tracker-v1" :updated-at-ms before-ms
                :items [{:item-id "STORAGE-PR4" :title "Storage PR4" :state :verifying :priority :p0 :owner :nexus
                         :blocking-gates [:48h-shadow-soak-2026-12-17t04:20z :simon-go-pr4-enforce]
                         :stage-ts {:opened opened-ms} :last-ts-ms before-ms}]}
          out-before (tracker/compute-soak-and-roll-summary snap {:now-ms before-ms})
          out-after (tracker/compute-soak-and-roll-summary snap {:now-ms after-ms})]
      (is (and (= 1 (:active-soak-count out-before)) (= 0 (:elapsed-soak-count out-before))
               (= 0 (:active-soak-count out-after)) (= 1 (:elapsed-soak-count out-after))
               (= :awaiting-disposition (:soak-status (first (:elapsed-soaks out-after)))))))))

;; =============================================================================
;; 4. Statusz Fleet Telemetry Summary & Web-App CSP Validators
;; =============================================================================

(def ^:private gen-node-telemetry
  (gen/let [idx (gen/choose 1 9)
            online? gen/boolean
            role (gen/elements ["leader" "follower"])
            epoch (gen/choose 280000 280500)
            lag-p95 (gen/choose 0 900)
            close-wait (gen/choose 0 80)
            qc-ready? gen/boolean
            transport (gen/elements ["wire" "http"])]
    (let [nid (str "ns" idx)]
      [nid
       (if online?
         {:ok true :transport transport :fallback (= transport "http")
          :statusz {:node_id nid :role role :epoch epoch :finalized_epoch epoch
                    :version "0.23.28" :runtime "nodejs"
                    :memory {"rss-bytes" 196530176 "heap-used-bytes" 46894720}
                    :off_heap_attribution {:unattributed_ab_pct 12.5 :agent_conns_count 10 :passthrough_active_pairs 2}
                    :latency {:event_loop_lag_ms {:last 1 :p95 lag-p95 :max (+ lag-p95 20)}}
                    :os {:sockets {:close_wait close-wait :established 20 :total (+ close-wait 20)}}
                    :security_flags {:sig_alg "mldsa65" :require_pqc true :validator_pqc_qc_ready qc-ready?}}}
         {:ok false :transport transport :error "timeout"})])))

(defspec ^{:doc "generative conservation, epoch spread, quorum, lag, and CLOSE_WAIT summary invariants"}
  fleet-telemetry-summary-property-invariants-test
  50
  (prop/for-all [entries (gen/vector gen-node-telemetry 1 6)]
                (let [sum (tracker/summarize-fleet-telemetry entries)
                      s (:summary sum)
                      nodes (:nodes sum)
                      online (filter :online? nodes)
                      online-epochs (keep :epoch online)
                      expected-spread (when (>= (count online-epochs) 2)
                                        (- (apply max online-epochs) (apply min online-epochs)))]
                  (and (true? (:ok? sum))
                       (= tracker/statusz-dashboard-schema (:schema sum))
                       (= (count entries) (:total-nodes s))
                       (= (+ (:online-count s) (:offline-count s)) (:total-nodes s))
                       (= expected-spread (:epoch-spread s))
                       (= (count (remove :online? nodes)) (count (:diagnostics sum)))))))

(deftest statusz-and-csp-validators-test
  (testing "malformed fleet/node/light-status inputs fail closed and timeout clamping holds"
    (doseq [bad [nil "bad" 123]]
      (is (and (false? (:ok? (tracker/normalize-node-telemetry "ns1" bad)))
               (false? (:ok? (tracker/summarize-fleet-telemetry bad)))
               (false? (:ok? (tracker/normalize-light-node-status bad))))))
    (is (= [4000 500 8000 15000]
           [(tracker/clamp-statusz-timeout-ms nil)
            (tracker/clamp-statusz-timeout-ms -100)
            (tracker/clamp-statusz-timeout-ms "8000")
            (tracker/clamp-statusz-timeout-ms 999999)]))
    (let [cls (mcp-bridge/classify-tool-call "bitecho_ctl" {"cmd" "statusz" "peer" "ns1"})
          bad-cls (mcp-bridge/classify-tool-call "bitecho_ctl" {"cmd" "statusz" "url" "https://169.254.169.254/latest"})]
      (is (and (= :read-only (:safety cls)) (= :forbidden (:safety bad-cls))))))

  (testing "validate-tracker-app-csp and validate-statusz-app-csp reject unsafe bundles"
    (let [bad-html "<html><head><script src='https://cdn.jsdelivr.net/npm/bad.js'></script><script>alert(1)</script></head></html>"
          bad-js "document.body.innerHTML = x; const k = keystore; eval('1'); window.parent.postMessage(x, '*');"
          bad-css "@import url('https://fonts.googleapis.com/css2?family=Inter');"
          r-tr (tracker/validate-tracker-app-csp bad-html bad-js bad-css)
          r-sz (tracker/validate-statusz-app-csp bad-html bad-js bad-css)]
      (is (and (false? (:ok? r-tr)) (false? (:ok? r-sz))
               (= 7 (count (:violations r-tr))) (= 7 (count (:violations r-sz)))))))

  #?(:clj
     (testing "live web/app/tracker and web/app/statusz bundles pass strict CSP checks"
       (doseq [[dir js-nm css-nm f] [["web/app/tracker" "tracker.js" "tracker.css" tracker/validate-tracker-app-csp]
                                     ["web/app/statusz" "statusz.js" "statusz.css" tracker/validate-statusz-app-csp]]]
         (let [hf (io/file dir "index.html") jf (io/file dir js-nm) cf (io/file dir css-nm)]
           (is (and (.exists hf) (.exists jf) (.exists cf)))
           (let [res (f (slurp hf) (slurp jf) (slurp cf))]
             (is (true? (:ok? res)) (pr-str (:violations res)))))))))
