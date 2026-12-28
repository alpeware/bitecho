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
                                      (= :fx/diagnose (:fx/type (first diagnostics)))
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

;; =============================================================================
;; 6. Fold Retirement: Canonical Paths, L4/L6 Renderer, L5 Poll-0 Baseline & L1 Wiring
;; =============================================================================

(deftest canonical-steward-snapshot-and-markdown-l4-l6-test
  (testing "canonical paths pin strictly to plans/tracker.{edn,md} (never nested plans/tracker/tracker.*)"
    (is (= "plans/tracker.edn" tracker/canonical-snapshot-edn-path))
    (is (= "plans/tracker.md" tracker/canonical-snapshot-md-path))
    (is (= #{"axiom" "lumen" "nexus" "prism" "vector"} (set (keys tracker/canonical-actor-paths))))
    (is (= "plans/tracker/actors/prism.edn" (get tracker/canonical-actor-paths "prism")))
    (is (= #{"prism"} tracker/optional-actor-paths))
    (is (not (str/includes? tracker/canonical-snapshot-edn-path "plans/tracker/tracker"))))

  (testing "L4: build-steward-snapshot & render-markdown include full counts, gates, evidence, and All Items table"
    (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                 :actor :nexus
                 :events [{:event-id "n-1" :ts-ms 10 :op :upsert :item-id "BIP-041"
                           :fields {:kind :bip :title "BIP-041 Quorum" :state :verifying :priority :p1
                                    :owner :nexus :simon-go? true :blocking-gates [:f4-doc] :evidence {:seq 5}}}]}
                {:schema "bitecho/tracker-actor-log-v1"
                 :actor :vector
                 :events [{:event-id "v-1" :ts-ms 20 :op :upsert :item-id "MEALY-BIP-002"
                           :fields {:kind :bip :title "MEALY-BIP-002" :state :closed :priority :p1
                                    :owner :vector :simon-go? true :blocking-gates [] :evidence {:commit "a150403"}}}]}]
          built (tracker/build-steward-snapshot logs {:nexus "cid-n" :vector "cid-v"} {:steward :axiom :now-ms 99999})
          snap (:snapshot built)
          md (:markdown built)]
      (is (= "bitecho/tracker-v1" (:schema snap)))
      (is (= :axiom (:steward snap)))
      (is (= {:nexus "cid-n" :vector "cid-v"} (:actor-log-cids snap)))
      (is (= ["BIP-041"] (get-in snap [:next-queue :actionable])))
      (is (true? (get-in built [:open-bips-result :ok?])))
      (is (str/includes? md "## All Items"))
      (is (str/includes? md "f4-doc"))
      (is (str/includes? md "By kind:"))
      (is (str/includes? md "MEALY-BIP-002"))))

  (testing "L6: open-bips-result failure branch preserves :diagnose and render-markdown surfaces failure loudly"
    (let [bad-res (tracker/open-bips-result {:items []} {:query-override []})
          md-fail (tracker/render-markdown {:items [] :counts {:by-state {} :by-kind {}}}
                                           {:open-bips-result bad-res})]
      (is (false? (:ok? bad-res)))
      (is (empty? (:results bad-res)))
      (is (= 1 (count (:diagnostics bad-res))))
      (is (= :invalid-tracker-query (:reason (first (:diagnostics bad-res)))))
      (is (str/includes? md-fail "Datalog query failed"))
      (is (not (str/includes? md-fail "## Open BIPs\n\n_None._"))))))

(deftest telemetry-watcher-poll0-baseline-l5-test
  (testing "L5 generative: Poll 0 with unseeded watcher-state NEVER fires cumulative counter alerts, seeds baseline + emits :telemetry-baseline-seeded"
    (let [res (tc/quick-check
               50
               (prop/for-all [td (gen/choose 0 50)
                              sla (gen/choose 0 50)
                              lag (gen/choose 0 20)
                              snap-slow (gen/choose 0 20)]
                             (let [snap {:node-id "ns1"
                                         :sync {:stalled false :stall_duration_ms 0}
                                         :off_heap_attribution {:unattributed_ab_pct 2.0}
                                         :diagnostics {:telemetry-digest-publish-rejected td
                                                       :sla-report-publish-rejected sla
                                                       :event_loop_lag_high lag
                                                       :snapshot_encode_slow snap-slow}}
                                   p0 (tracker/step-telemetry-watcher nil [snap] {:items []} {:now-ms 1000 :actor :axiom})
                                   p1 (tracker/step-telemetry-watcher (:watcher-state p0) [snap] {:items []} {:now-ms 2000 :actor :axiom})
                                   spiked (assoc-in snap [:diagnostics :event_loop_lag_high] (inc lag))
                                   p2 (tracker/step-telemetry-watcher (:watcher-state p1) [spiked] {:items []} {:now-ms 3000 :actor :axiom})]
                               (and (empty? (:events p0))
                                    (true? (get-in p0 [:watcher-state :seeded?]))
                                    (some #(= :telemetry-baseline-seeded (:reason %)) (:diagnostics p0))
                                    (empty? (:events p1))
                                    (= ["AUTO-EVENT-LOOP-LAG-NS1"] (mapv :item-id (:events p2)))))))]
      (is (:pass? res) (pr-str res)))))

#?(:clj
   (deftest tracker-fold-shell-and-script-wiring-l1-test
     (testing "L1 + Rule 6: bitecho.shell.tracker-fold and scripts/tracker-fold.sh wire bitecho.index.tracker pinned to canonical paths"
       (let [shell-src (slurp "src/bitecho/shell/tracker_fold.clj")
             script-src (slurp "scripts/tracker-fold.sh")]
         (is (str/includes? shell-src "bitecho.index.tracker"))
         (is (str/includes? shell-src "tracker/build-steward-snapshot"))
         (is (str/includes? shell-src "tracker/canonical-snapshot-edn-path"))
         (is (str/includes? shell-src "tracker/canonical-snapshot-md-path"))
         (is (not (str/includes? shell-src "plans/tracker/tracker.")))
         (is (str/includes? shell-src "\"--relay-url\""))
         (is (str/includes? script-src "set -euo pipefail"))
         (is (str/includes? script-src "bitecho.shell.tracker-fold"))))))

(deftest priority-p3-and-sweep-counter-r2-test
  (testing "M1: normalize-priority preserves :p3 (never downgrades to :p2), projects :p3 to Datalog, and ranks :p3 after :p2"
    (is (= :p3 (tracker/normalize-priority :p3)))
    (is (= :p3 (tracker/normalize-priority "p3")))
    (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                 :actor :axiom
                 :events [{:event-id "a-1" :ts-ms 10 :op :upsert :item-id "AVAILABILITY-TRACKER"
                           :fields {:kind :gap :title "Availability tracker" :state :implementing
                                    :priority :p3 :owner :axiom :simon-go? true :blocking-gates []}}
                          {:event-id "a-2" :ts-ms 20 :op :upsert :item-id "BIP-030-PHASE-2"
                           :fields {:kind :bip :title "BIP-030 Phase 2" :state :implementing
                                    :priority :p2 :owner :nexus :simon-go? true :blocking-gates []}}]}]
          {:keys [snapshot]} (tracker/fold-actor-logs logs)
          q (tracker/actionable-queue snapshot)
          qres (tracker/query-tracker snapshot
                                      '[:find ?id ?prio
                                        :where [?e :tracker/id ?id]
                                        [?e :tracker/priority ?prio]])]
      (is (= ["BIP-030-PHASE-2" "AVAILABILITY-TRACKER"] (mapv :item-id (:actionable q))))
      (is (= :p3 (:priority (some #(when (= "AVAILABILITY-TRACKER" (:item-id %)) %) (:items snapshot)))))
      (is (contains? (set (:results qres)) ["AVAILABILITY-TRACKER" :p3]))))

  (testing "M2: build-steward-snapshot extracts :sweep-counter from BIP-037-SWEEP-COUNTER and render-markdown renders the 43/50 section"
    (let [logs [{:schema "bitecho/tracker-actor-log-v1"
                 :actor :lumen
                 :events [{:event-id "l-1" :ts-ms 10 :op :upsert :item-id "BIP-037-SWEEP-COUNTER"
                           :fields {:kind :wave :title "BIP-037 Sweep Counter" :state :verifying
                                    :priority :p1 :owner :lumen :simon-go? true
                                    :blocking-gates [:sweep-threshold-50]
                                    :evidence {:baseline-ledger-cid "9dbc7ff986e74fb8bc112149bc33f39d56fdb4511ed6318d5ce09195c81886f6"
                                               :counts-since-wave6 {:bitecho [109 24]
                                                                    :clj-datachannel [0 0]
                                                                    :clj-datalog [0 0]
                                                                    :clj-einsum [3 1]
                                                                    :clj-web [0 0]
                                                                    :hive [40 15]
                                                                    :mealy [14 3]}}}}]}]
          built (tracker/build-steward-snapshot logs {:lumen "cid-l"} {:steward :axiom :now-ms 1000})
          sc (get-in built [:snapshot :sweep-counter])
          md (:markdown built)]
      (is (= 43 (:feature-commits sc)))
      (is (= 166 (:total-commits sc)))
      (is (= 50 (:threshold sc)))
      (is (= "9dbc7ff986e74fb8bc112149bc33f39d56fdb4511ed6318d5ce09195c81886f6" (:baseline-ledger-cid sc)))
      (is (str/includes? md "## Sweep counter (BIP-037, threshold 50 feature commits): **43/50** feature commits (166 total) across 7 repos")))))

(deftest fold-parity-states-and-partial-upsert-test
  (testing "open/queued/in-progress/review states fold; partial upsert defaults"
    (let [logs [{:actor :axiom
                 :events [{:event-id "a-1" :ts-ms 1 :op :upsert :item-id "A"
                           :fields {:state :open :simon-go? true}}
                          {:event-id "a-2" :ts-ms 2 :op :upsert :item-id "B"
                           :fields {:state :queued}}
                          {:event-id "a-3" :ts-ms 3 :op :upsert :item-id "C"
                           :fields {:state :in-progress}}
                          {:event-id "a-4" :ts-ms 4 :op :upsert :item-id "D"
                           :fields {:state :in-review}}
                          {:event-id "a-5" :ts-ms 5 :op :upsert :item-id "E"
                           :fields {:state :review}}
                          {:event-id "a-6" :ts-ms 6 :op :upsert :item-id "F"
                           :fields {:title "partial, no state"}}
                          {:event-id "a-7" :ts-ms 7 :op :upsert :item-id "A"
                           :fields {:priority :p0}}]}]
          {:keys [snapshot diagnostics]} (tracker/fold-actor-logs logs)
          by-id (into {} (map (juxt :item-id identity)) (:items snapshot))]
      (is (empty? diagnostics))
      (is (= 6 (count by-id)))
      (is (= :open (:state (by-id "F"))))
      (is (= :open (:state (by-id "A"))))
      (is (= :p0 (:priority (by-id "A"))))
      (is (every? #(tracker/open-state? (:state %)) (vals by-id))))))

(deftest unknown-state-kept-as-open-test
  (let [{:keys [snapshot diagnostics]}
        (tracker/fold-actor-logs
         [{:actor :axiom :events [{:event-id "u-1" :ts-ms 1 :op :upsert
                                   :item-id "U" :fields {:state :future-state}}]}])
        item (first (:items snapshot))]
    (is (= :future-state (:state item)))
    (is (tracker/open-state? (:state item)))
    (is (= [:unknown-tracker-state] (mapv :reason diagnostics)))))

(deftest waiting-on-and-stage-ts-phase1-test
  (testing ":waiting-on/:stage-ts preserved+merged through fold, rendered queues+latency"
    (let [logs [{:actor :axiom
                 :events [{:event-id "w-1" :ts-ms 1000 :op :upsert :item-id "GO-ITEM"
                           :fields {:state :in-review :priority :p0 :owner :nexus
                                    :title "Needs Simon" :simon-go? false
                                    :waiting-on #{:simon}
                                    :stage-ts {:opened 1000 :patch-r1 3000 :approved-3-3 6000
                                               :go-requested 7000}}}
                          {:event-id "w-2" :ts-ms 2000 :op :upsert :item-id "GO-ITEM"
                           :fields {:stage-ts {:go-granted 9000}}}
                          {:event-id "w-3" :ts-ms 3000 :op :upsert :item-id "NEXT-ITEM"
                           :fields {:state :implementing :priority :p1 :owner :vector
                                    :title "Actionable" :simon-go? true
                                    :waiting-on [:vector "lumen"]
                                    :stage-ts {:opened 0 :consented 10000}}}]}]
          {:keys [snapshot diagnostics]} (tracker/fold-actor-logs logs)
          by-id (into {} (map (juxt :item-id identity)) (:items snapshot))
          md (tracker/render-markdown snapshot)]
      (is (empty? diagnostics))
      (is (= #{:simon} (:waiting-on (by-id "GO-ITEM"))))
      (is (= #{:vector :lumen} (:waiting-on (by-id "NEXT-ITEM"))))
      (is (= 1000 (get-in (by-id "GO-ITEM") [:stage-ts :opened])))
      (is (= 9000 (get-in (by-id "GO-ITEM") [:stage-ts :go-granted]))
          "partial :stage-ts merges per-stage, does not clobber earlier stages")
      (is (str/includes? md "## Waiting on Simon"))
      (is (str/includes? md "GO-ITEM"))
      (is (str/includes? md "## Top Priority Next"))
      (is (str/includes? md "## Loop latency"))
      (is (str/includes? md "go-requested → go-granted"))
      (is (= ["GO-ITEM"] (mapv :item-id (tracker/waiting-on-simon snapshot))))
      (is (seq (tracker/loop-latency-summary snapshot))))))

(deftest silent-drop-open-maps-and-kind-vocabulary-test
  (testing "unknown fields/kinds preserved with warning, ech-cost/group projected"
    (let [logs [{:actor :axiom
                 :events [{:event-id "s-1" :ts-ms 1 :op :upsert :item-id "BUG-1"
                           :fields {:kind :bug :state :open :title "Bug" :simon-go? false
                                    :group :g10 :parent-bip "GENERALIZED-BOUNTY-PRIMITIVE"
                                    :ech-cost {:burn-ech 100 :total-ech 250
                                               :trace-cids ["cid-a"]}
                                    :future-field {:nested [1 2]}}}
                          {:event-id "s-2" :ts-ms 2 :op :upsert :item-id "BUG-1"
                           :fields {:ech-cost {:bounty-ech 150}}}
                          {:event-id "s-3" :ts-ms 3 :op :upsert :item-id "LEGACY"
                           :fields {:kind "defect" :state :open :simon-go? false}}]}]
          {:keys [snapshot diagnostics]} (tracker/fold-actor-logs logs)
          by-id (into {} (map (juxt :item-id identity)) (:items snapshot))
          bug (by-id "BUG-1")
          q (tracker/query-tracker
             snapshot
             '[:find ?id ?kind ?group ?parent ?total
               :where [?e :tracker/id ?id] [?e :tracker/kind ?kind]
               [?e :tracker/group ?group] [?e :tracker/parent-bip ?parent]
               [?e :tracker/ech-cost-total ?total]])]
      (is (= :bug (:kind bug)) "unknown kind not coerced to :gap")
      (is (= :defect (:kind (by-id "LEGACY"))))
      (is (= [:unknown-tracker-kind :unknown-tracker-kind] (mapv :reason diagnostics)))
      (is (every? #(= :warning (:severity %)) diagnostics))
      (is (= :g10 (:group bug)))
      (is (= "GENERALIZED-BOUNTY-PRIMITIVE" (:parent-bip bug)))
      (is (= {:burn-ech 100 :total-ech 250 :bounty-ech 150 :trace-cids ["cid-a"]}
             (:ech-cost bug)) "partial ech-cost merges, does not clobber")
      (is (= {:nested [1 2]} (:future-field bug)) "unknown future fields preserved")
      (is (= [["BUG-1" :bug :g10 "GENERALIZED-BOUNTY-PRIMITIVE" 250]]
             (:results q))))))

(deftest waiting-on-partial-backfill-safety-test
  (testing "partial waiting-on backfill does not hide legacy Simon items"
    (let [logs [{:actor :axiom
                 :events [{:event-id "p-1" :ts-ms 1 :op :upsert :item-id "EXPLICIT-SIMON"
                           :fields {:state :open :simon-go? false :waiting-on #{:simon}}}
                          {:event-id "p-2" :ts-ms 2 :op :upsert :item-id "LEGACY-SIMON"
                           :fields {:state :open :simon-go? false}}
                          {:event-id "p-3" :ts-ms 3 :op :upsert :item-id "EXPLICIT-VECTOR"
                           :fields {:state :open :simon-go? false :waiting-on #{:vector}}}
                          {:event-id "p-4" :ts-ms 4 :op :upsert :item-id "ACTIONABLE"
                           :fields {:state :open :simon-go? true}}]}]
          {:keys [snapshot]} (tracker/fold-actor-logs logs)]
      (is (= #{"EXPLICIT-SIMON" "LEGACY-SIMON"}
             (into #{} (map :item-id) (tracker/waiting-on-simon snapshot)))))))
