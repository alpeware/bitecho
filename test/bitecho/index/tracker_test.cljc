(ns bitecho.index.tracker-test
  "Strict-TDD generative & unit tests for `bitecho.index.tracker`
   (TRACKER-DATALOG-MODULE: per-actor transition fold, strict :closed invariant,
    clj-datalog projection/query, deterministic Markdown renderer, and
    telemetry-to-issue auto-filer).

   Rules enforced:
   - Rule 1 (Strict TDD): Generative `clojure.test.check` invariants written first.
   - Rule 2 (Pure Sans-IO): Zero IO or side effects in `bitecho.index.tracker`.
   - Rule 5 (Zero Silent Failures): Rejected :closed transitions, unknown states,
     and deduped telemetry alerts emit counted `:diagnose` maps."
  (:require [bitecho.index.tracker :as tracker]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-actor
  (gen/elements [:nexus :vector :lumen :axiom]))

(def ^:private gen-kind
  (gen/elements [:bip :issue :gap :followup :wave]))

(def ^:private gen-open-state
  (gen/elements [:backlog :draft :drafting :consented :implementing :merged :verifying]))

(def ^:private gen-terminal-state
  (gen/elements [:closed :tabled :superseded]))

(def ^:private gen-priority
  (gen/elements [:p0 :p1 :p2]))

(def ^:private gen-item-id
  (gen/elements ["BIP-030" "BIP-041" "BIP-042" "BIP-DNS-CLEANUP" "MEALY-BIP-002"
                 "GAP-CHUNKED-PUT" "TRACKER-DATALOG-MODULE"]))

;; =============================================================================
;; 1. Generative Fold Determinism & Permutation Invariance
;; =============================================================================

(deftest fold-actor-logs-permutation-invariance-test
  (testing "folding actor logs in any permutation produces the exact same canonical snapshot"
    (let [gen-ev (gen/let [actor gen-actor
                           ts (gen/choose 1000 5000)
                           n (gen/choose 1 99)
                           item-id gen-item-id
                           kind gen-kind
                           st gen-open-state
                           prio gen-priority
                           go? gen/boolean]
                   {:actor actor
                    :event {:event-id (str (name actor) "-" n)
                            :ts-ms ts
                            :op :upsert
                            :item-id item-id
                            :fields {:kind kind
                                     :title (str "Title " item-id)
                                     :state st
                                     :priority prio
                                     :owner actor
                                     :simon-go? go?
                                     :blocked-by #{}
                                     :blocking-gates []
                                     :evidence {:note "ok"}}}})
          res (tc/quick-check
               60
               (prop/for-all [pairs (gen/vector gen-ev 1 18)]
                             (let [by-actor (group-by :actor pairs)
                                   logs (mapv (fn [[a ps]]
                                                {:schema "bitecho/tracker-actor-log-v1"
                                                 :actor a
                                                 :events (mapv :event ps)})
                                              by-actor)
                                   rev-logs (mapv (fn [l] (update l :events (comp vec reverse)))
                                                  (reverse logs))
                                   r1 (tracker/fold-actor-logs logs)
                                   r2 (tracker/fold-actor-logs rev-logs)]
                               (= (:snapshot r1) (:snapshot r2)))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Strict `:closed` Invariant + Zero Silent Failures (Rule 5)
;; =============================================================================

(deftest strict-closed-invariant-generative-test
  (testing "closing an item requires non-empty :evidence AND empty :blocking-gates; violations emit :diagnose"
    (let [res (tc/quick-check
               100
               (prop/for-all [has-evidence? gen/boolean
                              gates (gen/elements [[] [:simon-sign-off] [:soak :wiring]])]
                             (let [log {:schema "bitecho/tracker-actor-log-v1"
                                        :actor :vector
                                        :events [{:event-id "v-1"
                                                  :ts-ms 1000
                                                  :op :upsert
                                                  :item-id "BIP-042"
                                                  :fields {:kind :bip
                                                           :title "BIP-042"
                                                           :state :verifying
                                                           :priority :p1
                                                           :owner :nexus
                                                           :simon-go? false
                                                           :blocking-gates [:soak]
                                                           :evidence {:merge "abc"}}}
                                                 {:event-id "v-2"
                                                  :ts-ms 2000
                                                  :op :upsert
                                                  :item-id "BIP-042"
                                                  :fields {:kind :bip
                                                           :title "BIP-042"
                                                           :state :closed
                                                           :priority :p1
                                                           :owner :nexus
                                                           :simon-go? true
                                                           :blocking-gates gates
                                                           :evidence (if has-evidence? {:merge "abc"} {})}}]}
                                   {:keys [snapshot diagnostics]} (tracker/fold-actor-logs [log])
                                   item (first (:items snapshot))
                                   valid-close? (and has-evidence? (empty? gates))]
                               (if valid-close?
                                 (and (= :closed (:state item))
                                      (empty? diagnostics))
                                 (and (= :verifying (:state item))
                                      (= 1 (count diagnostics))
                                      (= :diagnose (:effect (first diagnostics)))
                                      (= :invalid-closed-transition (:reason (first diagnostics))))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 3. Real `clj-datalog` Projection & "All Open BIPs" Acceptance Query
;; =============================================================================

(deftest datalog-open-bips-acceptance-test
  (testing "real clj-datalog query over folded snapshot returns all open BIPs (incl. :draft and :drafting) and excludes :closed/:tabled/:superseded"
    (let [res (tc/quick-check
               60
               (prop/for-all [st-open gen-open-state
                              st-term gen-terminal-state]
                             (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                                          :actor :nexus
                                          :events [{:event-id "n-1" :ts-ms 1 :op :upsert :item-id "BIP-DNS-CLEANUP"
                                                    :fields {:kind :bip :title "DNS Cleanup" :state st-open
                                                             :priority :p1 :owner :nexus :simon-go? false
                                                             :blocking-gates [] :evidence {}}}
                                                   {:event-id "n-2" :ts-ms 2 :op :upsert :item-id "BIP-DONE"
                                                    :fields {:kind :bip :title "Done BIP" :state st-term
                                                             :priority :p1 :owner :nexus :simon-go? true
                                                             :blocking-gates [] :evidence {:commit "969367a"}}}
                                                   {:event-id "n-3" :ts-ms 3 :op :upsert :item-id "GAP-CHUNKED-PUT"
                                                    :fields {:kind :gap :title "Chunked Put" :state :backlog
                                                             :priority :p1 :owner :nexus :simon-go? false
                                                             :blocking-gates [] :evidence {}}}]}]
                                   {:keys [snapshot]} (tracker/fold-actor-logs logs)
                                   open-res (tracker/open-bips snapshot)
                                   open-ids (set (map first open-res))]
                               (and (= #{"BIP-DNS-CLEANUP"} open-ids)
                                    (not (contains? open-ids "BIP-DONE"))
                                    (not (contains? open-ids "GAP-CHUNKED-PUT"))))))]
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
          qres (tracker/query-tracker snapshot '[:find ?id ?gate
                                                 :where
                                                 [?e :tracker/id ?id]
                                                 [?e :tracker/blocking-gate ?gate]])]
      (is (true? (:ok? qres)))
      (is (= #{["BIP-041" :f4-doc]} (set (:results qres))))
      (let [unowned-q (tracker/query-tracker snapshot '[:find ?id
                                                        :where
                                                        [?e :tracker/owner :unowned]
                                                        [?e :tracker/id ?id]])]
        (is (= #{["BIP-HOME"]} (set (:results unowned-q))))))))

;; =============================================================================
;; 4. Deterministic Actionable Queue & Markdown Renderer
;; =============================================================================

(deftest actionable-queue-and-markdown-test
  (testing "actionable-queue prioritizes :p0 > :p1 > :p2, urgency, and excludes items with unclosed :blocked-by"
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
      (is (= ["BIP-030" "BIP-043-W1"] (mapv :item-id (:actionable q))))
      (is (= ["BIP-043-W2"] (mapv :item-id (:blocked q))))
      (is (= ["BIP-HOME"] (mapv :item-id (:awaiting-simon-go q))))
      (is (= md (tracker/render-markdown snapshot)) "Markdown rendering must be deterministic")
      (is (str/includes? md "## Open BIPs"))
      (is (str/includes? md "BIP-030"))
      (is (str/includes? md "BIP-HOME"))))

  (testing "L3: keyword :blocked-by entries normalize to string IDs matching closed items; L2: open-bips-result preserves ok? & diagnostics"
    (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                 :actor :vector
                 :events [{:event-id "v-1" :ts-ms 1 :op :upsert :item-id "BIP-043-W1"
                           :fields {:kind :wave :title "W1" :state :closed :priority :p1
                                    :owner :lumen :simon-go? true :blocked-by #{} :blocking-gates [] :evidence {:commit "abc"}}}
                          {:event-id "v-2" :ts-ms 2 :op :upsert :item-id "BIP-043-W2"
                           :fields {:kind :wave :title "W2" :state :consented :priority :p1
                                    :owner :lumen :simon-go? true :blocked-by #{:BIP-043-W1} :blocking-gates [] :evidence {}}}]}]
          {:keys [snapshot]} (tracker/fold-actor-logs logs)
          q (tracker/actionable-queue snapshot)
          ob-res (tracker/open-bips-result snapshot)]
      (is (= ["BIP-043-W2"] (mapv :item-id (:actionable q)))
          "keyword :BIP-043-W1 must match closed string ID \"BIP-043-W1\"")
      (is (empty? (:blocked q)))
      (is (true? (:ok? ob-res)))
      (is (empty? (:diagnostics ob-res))))))

;; =============================================================================
;; 5. Step 4 Telemetry -> Auto-File Evaluator & Deduplication (M1 Delta + Sustained)
;; =============================================================================

(deftest evaluate-telemetry-alerts-test
  (testing "M1: frozen cumulative counters emit ZERO stale alerts; positive deltas fire AUTO-* including lag & snapshot-slow"
    (let [frozen-snap {:node-id "ns1"
                       :sync {:stalled false :stall_duration_ms 0}
                       :off_heap_attribution {:unattributed_ab_pct 12.0}
                       :diagnostics {:telemetry-digest-publish-rejected 7
                                     :sla-report-publish-rejected 7
                                     :event_loop_lag_high 3
                                     :snapshot_encode_slow 2}}
          ;; Baseline matches frozen historical counts -> delta = 0, AB% only 1 poll (< 3)
          prev-ctrs {"ns1" {:publish-rejected 14
                            :event-loop-lag-high 3
                            :snapshot-encode-slow 2
                            :fetch-bundle-blob-failed 0}}
          r-frozen (tracker/evaluate-telemetry-alerts [frozen-snap] {:items []}
                                                      {:now-ms 1000000 :actor :axiom :prev-counters prev-ctrs})]
      (is (empty? (:events r-frozen)) "frozen cumulative counters + 1-poll AB warn must NOT fire stale alerts")
      (is (= {:warn-polls 1 :crit-polls 0} (get-in r-frozen [:next-ab-streak "ns1"])))
      ;; Poll 2: still 12.0% -> warn-polls 2 (< 3), still no AB warn
      (let [r-p2 (tracker/evaluate-telemetry-alerts [frozen-snap] {:items []}
                                                    {:now-ms 1060000 :actor :axiom
                                                     :prev-counters (:next-counters r-frozen)
                                                     :ab-streak (:next-ab-streak r-frozen)})]
        (is (empty? (:events r-p2)))
        ;; Poll 3: 12.0% sustained 3 polls -> fires AUTO-AB-WARN-NS1 (p2), plus new deltas on lag & snapshot-slow & publish-rejected
        (let [spiked-snap {:node-id "ns1"
                           :sync {:stalled true :stall_duration_ms 240000}
                           :off_heap_attribution {:unattributed_ab_pct 12.0}
                           :diagnostics {:telemetry-digest-publish-rejected 8
                                         :sla-report-publish-rejected 7
                                         :event_loop_lag_high 4
                                         :snapshot_encode_slow 3}}
              r-p3 (tracker/evaluate-telemetry-alerts [spiked-snap] {:items []}
                                                      {:now-ms 1120000 :actor :axiom
                                                       :prev-counters (:next-counters r-p2)
                                                       :ab-streak (:next-ab-streak r-p2)})
              ids3 (set (map :item-id (:events r-p3)))]
          (is (contains? ids3 "AUTO-STALLED-EPOCH-NS1"))
          (is (contains? ids3 "AUTO-AB-WARN-NS1"))
          (is (contains? ids3 "AUTO-RUNTIME-PUBLISH-REJECTED-NS1"))
          (is (contains? ids3 "AUTO-EVENT-LOOP-LAG-NS1"))
          (is (contains? ids3 "AUTO-SNAPSHOT-ENCODE-SLOW-NS1"))
          ;; Immediate repeat within rate-limit window -> all deduped with counted :diagnose
          (let [{:keys [snapshot]} (tracker/fold-actor-logs [{:schema "bitecho/tracker-actor-log-v1"
                                                              :actor :axiom
                                                              :events (:events r-p3)}])
                r-dup (tracker/evaluate-telemetry-alerts [spiked-snap] snapshot
                                                         {:now-ms 1180000 :actor :axiom
                                                          :prev-counters (:next-counters r-p2)
                                                          :ab-streak (:next-ab-streak r-p2)})]
            (is (empty? (:events r-dup)) "already-open alerts within rate-limit window must be suppressed")
            (is (= (count ids3) (count (:diagnostics r-dup))) "every suppressed alert must emit a counted :diagnose")
            (is (every? #(= :telemetry-alert-deduped (:reason %)) (:diagnostics r-dup))))))))

  (testing "M1: AB% >= 25% sustained 3 polls fires :p1 AUTO-AB-LEAK-<NODE> (not single-poll blip)"
    (let [crit-snap {:node-id "ns2" :off_heap_attribution {:unattributed_ab_pct 30.0}}
          p1 (tracker/evaluate-telemetry-alerts [crit-snap] {:items []} {:now-ms 1000 :actor :axiom})
          p2 (tracker/evaluate-telemetry-alerts [crit-snap] {:items []} {:now-ms 2000 :actor :axiom :ab-streak (:next-ab-streak p1)})
          p3 (tracker/evaluate-telemetry-alerts [crit-snap] {:items []} {:now-ms 3000 :actor :axiom :ab-streak (:next-ab-streak p2)})]
      (is (empty? (:events p1)))
      (is (empty? (:events p2)))
      (is (= ["AUTO-AB-LEAK-NS2"] (mapv :item-id (:events p3))))
      (is (= :p1 (get-in (first (:events p3)) [:fields :priority]))))))
