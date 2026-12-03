(ns bitecho.d69-datachannel-keepalive-and-live-count-test
  "Strict-TDD regression & generative property suite for:
   1. Authenticated DataChannel `:query-chain-state` / `:artifact-blob-chunk-req` keepalive
      `:last-rx-at` refresh so BIP-027 S6.4 idle reaper does not kill live heartbeating
      authenticated browser/agent connections after 300s (while genuinely silent authenticated
      connections still reap at >= 300s and anonymous one-shot RPCs remain isolated).
   2. Rule 4 stale-generation gate (`should-serve-agent-rpc?`) preventing superseded
      authenticated `agent-node` instances from serving RPC responses.
   3. Unified `live-agent-conns-count` excluding `:down`/`:failed` tombstones so 64 retained
      tombstones never inflate `defense/defense-status-summary` `:relay-legs-active` into
      `:elevated` pressure."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.defense.core :as defense]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-phase
  (gen/elements [:connecting :open :down :failed]))

(def ^:private gen-conn-key
  (gen/one-of
   [(gen/fmap (fn [n] [:anon n]) (gen/choose 1 500))
    (gen/fmap (fn [n] (str "302a300506032b6570032100" (apply str (repeat 64 (nth "0123456789abcdef" (mod n 16))))))
              (gen/choose 0 50))]))

(defspec ^{:doc "Generative invariant: `live-agent-conns-count` excludes all `:down` and `:failed` tombstones."}
  live-agent-conns-count-excludes-tombstones-prop 50
  (prop/for-all [entries (gen/vector (gen/tuple gen-conn-key gen-phase) 0 120)]
                (let [conns (into {} (map (fn [[k ph]] [k {:phase ph :generation 1 :created-at 1000 :last-rx-at 1000}])) entries)
                      expected (count (filter (fn [[_ c]] (not (#{:down :failed} (:phase c)))) conns))
                      actual (core-mesh/live-agent-conns-count conns)]
                  (= expected actual))))

(deftest tombstones-do-not-inflate-defense-pressure-state-test
  (testing "64 closed tombstones + 2 live agent connections report relay-legs-active=2 and :nominal pressure"
    (let [tombstones (into {}
                           (map (fn [i]
                                  [[:anon i] {:phase (if (even? i) :down :failed)
                                              :generation 1
                                              :created-at (+ 1000 i)
                                              :last-rx-at (+ 1000 i)}]))
                           (range 1 80))
          live {"pk-live-1" {:phase :open :generation 1 :created-at 5000 :last-rx-at 5000}
                "pk-live-2" {:phase :connecting :generation 1 :created-at 5000 :last-rx-at 5000}}
          pruned (core-mesh/prune-closed-conn-tombstones (merge tombstones live))
          total-cnt (count pruned)
          live-cnt (core-mesh/live-agent-conns-count pruned)
          summary (defense/defense-status-summary
                    (defense/init-defense-state)
                    {:relay-legs-active live-cnt
                     :now-ms 10000})]
      ;; 64 tombstones retained + 2 live = 66 total entries in map
      (is (= 66 total-cnt))
      ;; Live count excludes all 64 tombstones
      (is (= 2 live-cnt))
      (is (= 2 (:relay-legs-active summary)))
      (is (= :nominal (:pressure-state summary))))))

(defspec ^{:doc "Generative invariant: authenticated connections refresh `:last-rx-at` on ephemeral RPCs while anonymous connections do not."}
  auth-ephemeral-rpc-touches-conn-while-anon-does-not-prop 50
  (prop/for-all [ephemeral-type (gen/elements [:query-chain-state :artifact-blob-chunk-req])
                 regular-type (gen/elements [:receive-gossip :register-home-set :submit-vouchers])
                 anon-id (gen/choose 1 1000)]
                (let [anon-k [:anon anon-id]
                      auth-k "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
                  (and (false? (core-mesh/should-touch-agent-conn-on-message? anon-k ephemeral-type))
                       (true? (core-mesh/should-touch-agent-conn-on-message? auth-k ephemeral-type))
                       (true? (core-mesh/should-touch-agent-conn-on-message? anon-k regular-type))
                       (true? (core-mesh/should-touch-agent-conn-on-message? auth-k regular-type))))))

(deftest authenticated-query-chain-state-keepalive-survives-past-300s-test
  (testing "Authenticated browser DataChannel sending :query-chain-state every 5s survives >600s without reaping"
    (let [pk "302a300506032b657003210023f2014ffc18439ebf8731ba7906f03628c336b22327f91f1ec8739d8e570c3d"
          node-a {:id :node-a}
          t0 1000000
          [c0 _] (core-mesh/transition-mesh-conn nil {:type :accept-started :generation 1 :node node-a :channel-id 0 :now-ms t0})
          [c1 _] (core-mesh/transition-mesh-conn c0 {:type :on-open :generation 1 :node node-a :channel-id 0 :now-ms t0})
          conns0 {pk c1}
          ;; Simulate 120 ticks x 5s = 600s (2x default-auth-agent-idle-ms of 300s)
          final-conns
          (reduce
           (fn [conns step]
             (let [now-ms (+ t0 (* (inc step) 5000))
                   ;; Authenticated :query-chain-state triggers :on-message
                   conns' (if (core-mesh/should-touch-agent-conn-on-message? pk :query-chain-state)
                            (let [[updated _] (core-mesh/transition-mesh-conn
                                               (get conns pk)
                                               {:type :on-message :generation 1 :node node-a :channel-id 0 :now-ms now-ms})]
                              (assoc conns pk updated))
                            conns)
                   reap-plan (core-infra/plan-idle-agent-reap conns' now-ms)]
               (is (empty? (:reap-keys reap-plan))
                   (str "Live heartbeating authenticated conn was wrongly reaped at step " step))
               conns'))
           conns0
           (range 120))]
      (is (= :open (get-in final-conns [pk :phase])))
      (is (= (+ t0 (* 120 5000)) (get-in final-conns [pk :last-rx-at])))
      ;; Genuinely silent authenticated conn IS still reaped once idle >= 300s
      (let [silent-reap (core-infra/plan-idle-agent-reap final-conns (+ t0 (* 120 5000) 301000))]
        (is (= [pk] (:reap-keys silent-reap)))))))

(deftest rule4-stale-generation-cannot-serve-authenticated-rpc-test
  (testing "Superseded authenticated agent-node is blocked from serving :query-chain-state / :artifact-blob-chunk-req"
    (let [pk "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          stale-node {:id :old-gen-1}
          live-node {:id :new-gen-2}
          updated-conn {:phase :open :generation 2 :node live-node}]
      ;; Stale authenticated node MUST be rejected
      (is (false? (core-mesh/should-serve-agent-rpc? true pk :query-chain-state updated-conn stale-node)))
      (is (false? (core-mesh/should-serve-agent-rpc? true pk :artifact-blob-chunk-req updated-conn stale-node)))
      ;; Current authenticated node MUST be allowed
      (is (true? (core-mesh/should-serve-agent-rpc? true pk :query-chain-state updated-conn live-node)))
      ;; Anonymous one-shot RPC on a LIVE matching [:anon 42] slot MUST be allowed (BIP-033 Item 11)
      (is (true? (core-mesh/should-serve-agent-rpc? true [:anon 42] :query-chain-state {:phase :open :node stale-node} stale-node)))
      (is (true? (core-mesh/should-serve-agent-rpc? true [:anon 42] :artifact-blob-chunk-req {:phase :open :node stale-node} stale-node)))
      ;; Non-ephemeral regular event on stale node MUST be rejected
      (is (false? (core-mesh/should-serve-agent-rpc? true pk :receive-gossip updated-conn stale-node))))))
