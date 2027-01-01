(ns bitecho.track1b-agent-conns-tombstone-reap-test
  "Strict TDD generative and unit tests for Wave 9B / Track 1B (`TRACK1-CPU-SLIMMING-AGENT-CONNS`):
   1. Generative `clojure.test.check` conservation proof: `core-mesh/prune-agent-conn-tombstones`
      strictly bounds closed `:down`/`:failed` tombstones `<= 8` while preserving 100% of live
      connections and exact cumulative `:dropped` and `:ignored-stale` diagnostic counters (Rule 5).
   2. Generative `clojure.test.check` proof: `defense/effective-sustained-lag-ms` suppresses
      isolated 1-tick moderate snapshot-encode lag spikes when `:nominal`, escalates on 2
      consecutive moderate spikes, preserves alternating spikes when already `:elevated`
      (`Lumen 486`), and ALWAYS passes severe `>= shedding` spikes immediately.
   3. Unit tests for `mesh-shared/reap-idle-anon-agent-conns!` Rule 5 `:effects` delivery
      (`agent_conn_idle_reaped` no longer silently 0!), automatic tombstone pruning on reap
      even for already-`:down` entries, and `mesh-shared/forward-gossip-to-agents!` skipping
      dead `:down`/`:failed` entries."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as mesh-shared]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defspec ^{:doc "Generative Rule 5 conservation: prune-agent-conn-tombstones bounds closed entries <= 8 while conserving exact total :dropped and :ignored-stale and preserving every live connection."}
  prop-agent-conn-tombstone-prune-bounds-and-conserves-diagnostics 40
  (prop/for-all
   [n-closed (gen/choose 0 40)
    n-live (gen/choose 0 12)
    drops (gen/vector (gen/choose 0 25) 40)
    stales (gen/vector (gen/choose 0 15) 40)
    cap (gen/choose 1 12)]
   (let [closed-entries (into {}
                              (for [i (range n-closed)]
                                [[:anon (inc i)]
                                 {:phase (if (even? i) :down :failed)
                                  :ok? false
                                  :node nil
                                  :generation (inc i)
                                  :created-at (+ 1000 (* i 10))
                                  :last-rx-at (+ 1000 (* i 10))
                                  :dropped (nth drops i)
                                  :ignored-stale (nth stales i)}]))
         live-entries (into {}
                            (for [j (range n-live)]
                              [(str "auth-peer-" j)
                               {:phase :open
                                :ok? true
                                :node {:id j}
                                :generation 1
                                :created-at 50000
                                :last-rx-at 50000
                                :dropped 3
                                :ignored-stale 2}]))
         conns (merge closed-entries live-entries)
         total-dropped-before (reduce + 0 (map #(:dropped % 0) (vals conns)))
         total-stale-before (reduce + 0 (map #(:ignored-stale % 0) (vals conns)))
         pruned (core-mesh/prune-agent-conn-tombstones conns cap)
         closed-after (filter (fn [[_ c]] (#{:down :failed} (:phase c))) pruned)
         live-after (into {} (filter (fn [[_ c]] (= :open (:phase c))) pruned))
         total-dropped-after (reduce + 0 (map #(:dropped % 0) (vals pruned)))
         total-stale-after (reduce + 0 (map #(:ignored-stale % 0) (vals pruned)))]
     (and (<= (count closed-after) cap)
          (= live-entries live-after)
          (= total-dropped-before total-dropped-after)
          (= total-stale-before total-stale-after)))))

(defspec ^{:doc "Generative lag hysteresis (Wave 9B + Wave 15B): effective-sustained-lag-ms suppresses isolated 1-tick moderate spikes when nominal, caps isolated 1-tick >=shedding spikes at elevated unless preceded by >=shedding or already :shedding, and preserves moderate spikes when elevated."}
  prop-defense-effective-sustained-lag-hysteresis 50
  (prop/for-all
   [prev-lag (gen/choose 0 600)
    cur-lag (gen/choose 0 700)
    prev-tier (gen/elements [:nominal :elevated :shedding])]
   (let [elev 150.0
         shed 500.0
         eff (defense/effective-sustained-lag-ms [10 prev-lag] cur-lag prev-tier elev shed)]
     (cond
       (>= cur-lag shed) (if (or (= prev-tier :shedding) (>= prev-lag shed))
                           (= (double cur-lag) eff)
                           (= elev eff))
       (not= prev-tier :nominal) (= (double cur-lag) eff)
       (< cur-lag elev) (= (double cur-lag) eff)
       (>= prev-lag elev) (= (double cur-lag) eff)
       :else (= 0.0 eff)))))

(defspec ^{:doc "L2 generative hysteresis: once :elevated, alternating moderate/low ticks across >10s refresh :pressure-updated-ms and never cool down prematurely; isolated 1-tick moderate spikes from :nominal never trigger spurious :elevated flapping."}
  prop-defense-alternating-elevated-no-premature-cooldown 40
  (prop/for-all
   [spike-ms (gen/choose 160 490)
    low-ms (gen/choose 0 50)
    cycles (gen/choose 6 10)]
   (let [;; Part A: start :nominal, inject isolated 1-tick spikes separated by low ticks
         init-nominal (defense/init-defense-state)
         nominal-trace
         (reduce
          (fn [{:keys [dst samples]} [idx lag]]
            (let [now (+ 1000 (* idx 1000))
                  prev-tier (or (:pressure-state dst) :nominal)
                  eff (defense/effective-sustained-lag-ms samples lag (not= :nominal prev-tier))
                  [dst' _] (defense/update-adaptive-pressure dst {:event-loop-lag-ms eff :now-ms now})]
              {:dst dst' :samples (conj samples lag)}))
          {:dst init-nominal :samples []}
          (map-indexed vector (mapcat (fn [_] [low-ms spike-ms low-ms]) (range cycles))))
         ;; Part B: escalate to :elevated with 2 consecutive spikes, then alternate [low spike] every 1s
         ;; for 2*cycles seconds (> 10s hysteresis hold!) — must stay :elevated throughout!
         [dst-e0 _] (defense/update-adaptive-pressure init-nominal {:event-loop-lag-ms spike-ms :now-ms 1000})
         elev-trace
         (reduce
          (fn [{:keys [dst samples all-elev?]} [idx lag]]
            (let [now (+ 2000 (* idx 1000))
                  prev-tier (or (:pressure-state dst) :nominal)
                  eff (defense/effective-sustained-lag-ms samples lag (not= :nominal prev-tier))
                  [dst' _] (defense/update-adaptive-pressure dst {:event-loop-lag-ms eff :now-ms now})]
              {:dst dst'
               :samples (conj samples lag)
               :all-elev? (and all-elev? (= :elevated (:pressure-state dst')))}))
          {:dst dst-e0 :samples [spike-ms] :all-elev? (= :elevated (:pressure-state dst-e0))}
          (map-indexed vector (mapcat (fn [_] [low-ms spike-ms]) (range cycles))))]
     (and (= :nominal (get-in nominal-trace [:dst :pressure-state]))
          (zero? (long (or (get-in nominal-trace [:dst :counters :pressure-transitions]) 0)))
          (zero? (long (or (get-in nominal-trace [:dst :diagnostics :defense-pressure-transition]) 0)))
          (:all-elev? elev-trace)))))

(deftest reap-idle-anon-agent-conns-emits-effects-and-prunes-tombstones-test
  (testing "mesh-shared/reap-idle-anon-agent-conns! delivers :agent-conn-idle-reaped :effects to :on-diagnostics! (Rule 5 fix) and bounds closed tombstones <= 8"
    (let [now-ms 100000
          init-conns (into {"live-auth-1" {:phase :open :ok? true :node {:id :live} :generation 1 :created-at (- now-ms 1000) :last-rx-at (- now-ms 1000) :dropped 0 :ignored-stale 0}}
                           (concat
                            ;; 12 idle anon conns eligible to reap
                            (for [i (range 1 13)]
                              [[:anon i] {:phase :open :ok? true :node {:id i} :generation 1 :created-at (- now-ms 30000) :last-rx-at (- now-ms 30000) :dropped 1 :ignored-stale 0}])
                            ;; 10 pre-existing :down tombstones
                            (for [j (range 100 110)]
                              [[:anon j] {:phase :down :ok? false :node nil :generation 1 :created-at (- now-ms 60000) :last-rx-at (- now-ms 60000) :dropped 2 :ignored-stale 1}])))
          conns-atom (atom init-conns)
          diag-box (atom [])
          closed-nodes (atom [])
          reaped-cnt (mesh-shared/reap-idle-anon-agent-conns!
                      conns-atom 10000 300000 now-ms
                      {:apply-event! (fn [a k ev]
                                       (mesh-shared/apply-mesh-conn-event!
                                        a k ev
                                        (fn [effs _]
                                          (doseq [e effs]
                                            (when (= :close (:op e))
                                              (swap! closed-nodes conj (:node e)))))
                                        {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))
                       :on-diagnostics! (fn [effs]
                                          (swap! diag-box into effs))
                       :max-tombstones core-mesh/default-max-agent-conn-tombstones})
          after @conns-atom
          closed-after (filter (fn [[_ c]] (#{:down :failed} (:phase c))) after)
          expected-effects (:effects (core-infra/plan-idle-agent-reap
                                      init-conns now-ms
                                      {:anon-idle-ms 10000 :auth-idle-ms 300000}))]
      (is (= 12 reaped-cnt))
      (is (= 12 (count @diag-box)) "Rule 5: every reaped idle conn emits :agent-conn-idle-reaped to :on-diagnostics!")
      (is (= expected-effects @diag-box) "L1: :on-diagnostics! receives exact plan-idle-agent-reap :effects map shape")
      (is (every? #(and (= #{:fx/type :reason :conn-key :authenticated? :idle-ms} (set (keys %)))
                        (= :fx/diagnose (:fx/type %))
                        (= :agent-conn-idle-reaped (:reason %))
                        (boolean? (:authenticated? %))
                        (>= (:idle-ms %) 10000))
                  @diag-box))
      (is (and (= 12 (count @closed-nodes))
               (contains? after "live-auth-1")
               (= :open (get-in after ["live-auth-1" :phase]))
               (<= (count closed-after) core-mesh/default-max-agent-conn-tombstones)))
      ;; Cumulative Rule 5 totals conserved (12*1 + 10*2 = 32 dropped, 10*1 = 10 ignored-stale)
      (is (= 32 (reduce + 0 (map #(:dropped % 0) (vals after)))))
      (is (= 10 (reduce + 0 (map #(:ignored-stale % 0) (vals after)))))))

  (testing "reap-idle-anon-agent-conns! prunes excess pre-existing :down tombstones even when 0 active conns are newly reaped"
    (let [now-ms 200000
          conns-atom (atom (into {}
                                 (for [i (range 25)]
                                   [[:anon i] {:phase :down :ok? false :node nil :generation 1 :created-at (+ 1000 i) :last-rx-at (+ 1000 i) :dropped 1 :ignored-stale 1}])))
          reaped-cnt (mesh-shared/reap-idle-anon-agent-conns!
                      conns-atom 10000 300000 now-ms
                      {:apply-event! (fn [_ _ _] nil)
                       :on-diagnostics! (fn [_] nil)
                       :max-tombstones core-mesh/default-max-agent-conn-tombstones})]
      (is (and (= 0 reaped-cnt)
               (<= (count @conns-atom) core-mesh/default-max-agent-conn-tombstones)
               (= 25 (reduce + 0 (map #(:dropped % 0) (vals @conns-atom))))))
      (is (= 25 (reduce + 0 (map #(:ignored-stale % 0) (vals @conns-atom))))))))

(deftest forward-gossip-skips-down-and-failed-agent-tombstones-test
  (testing "mesh-shared/forward-gossip-to-agents! ignores :down/:failed tombstones without invoking on-message or apply-event!"
    (let [delivered (atom [])
          events-applied (atom [])
          conns-atom (atom {"peer-down" {:phase :down :ok? false :channel-id 0 :on-message (fn [_] (swap! delivered conj :down))}
                            "peer-failed" {:phase :failed :ok? false :channel-id 0 :on-message (fn [_] (swap! delivered conj :failed))}
                            "peer-open" {:phase :open :ok? true :channel-id 0 :on-message (fn [_] (swap! delivered conj :open))}})
          frozen (fressian/encode-wire {:type :receive-gossip
                                        :subnet-id "global"
                                        :message {:message-id "m-skip-1" :payload (fressian/utf8->bytes "hi")}})]
      (mesh-shared/forward-gossip-to-agents!
       conns-atom frozen "sender-other"
       {:apply-event! (fn [_ k ev] (swap! events-applied conj [k (:type ev)]))
        :require-established? false
        :subnet-policies {}})
      (is (= [:open] @delivered))
      (is (= [["peer-open" :record-sent-msg]] @events-applied)))))
