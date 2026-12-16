(ns bitecho.node-mesh-open-peers-test
  "Strict TDD tests for FOLLOWUP-NODE-MESH-OPEN-PEERS:
   - Pure `status-core/derive-node-mesh-summary` derives accurate `mesh_open_peers` for
     direct P2P/ingress peers and connected validator/HTTP-relay peers (matching browser schema).
   - `status-core/render-status` never leaks sticky `connection_error` when `phase == :open`
     or `connected == true`, while preserving historical `diagnostics.last_error` (Rule 5).
   - `node_main.cljs` wires `derive-node-mesh-summary` cleanly in `sync-conn-diagnostics!`
     and `:build-runtime-ctx`."
  (:require [bitecho.light-node.conn :as conn]
            [bitecho.status.core :as status-core]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.string :as str])))

(def ^:private gen-peer-id
  (gen/elements ["peer-alpha" "peer-beta" "peer-gamma" "peer-delta" "node1" "node2"]))

(def ^:private gen-validator-id
  (gen/elements [:ns1 :ns2 :http-relay "node1" "node2" nil]))

(def ^:private gen-error-str
  (gen/elements ["listener-disabled" "connection-closed" "send-failed" "relay-timeout" "ws-reset"]))

(def ^:private gen-peer-map
  (gen/let [ks (gen/vector-distinct gen-peer-id {:min-elements 0 :max-elements 4})
            use-sorted? gen/boolean]
    (let [entries (map (fn [k] [k {:transport "https" :generation 1}]) ks)]
      (if use-sorted?
        (into (sorted-map) entries)
        (into {} entries)))))

(defspec ^{:doc "Pure `derive-node-mesh-summary` derives accurate deduplicated `open-peers` and `mesh_open_peers` across validator, HTTP-relay, P2P, and ingress peers (including string-keyed sorted-maps)."}
  derive-node-mesh-summary-counts-and-dedup-prop 60
  (prop/for-all [phase (gen/elements [:open :connected :dialing :down :failed :degraded])
                 vid gen-validator-id
                 p2p-peers gen-peer-map
                 ingress-peers gen-peer-map
                 gen-num (gen/choose 0 50)]
                (let [conn-open? (boolean (#{:open :connected} phase))
                      conn-map {:phase phase
                                :ok? conn-open?
                                :generation gen-num
                                :validator-id vid
                                :transport (when (= vid :http-relay) :http-relay)
                                :error (when (#{:down :failed} phase) "dial-failed")
                                :last-error "hist-err"
                                :dropped 1
                                :ignored-stale 2}
                      summary (status-core/derive-node-mesh-summary
                               {:conn conn-map
                                :p2p-peers p2p-peers
                                :ingress-peers ingress-peers})
                      expected-conn-peer (when conn-open?
                                           (cond
                                             (keyword? vid) (name vid)
                                             (string? vid) vid
                                             :else "validator"))
                      expected-open (vec (distinct (concat (when expected-conn-peer [expected-conn-peer])
                                                           (keys p2p-peers)
                                                           (keys ingress-peers))))
                      rendered (status-core/render-status
                                {:pubkey "pk-node-test"
                                 :subnet-id "devnet.bitecho.org"
                                 :petnames (sorted-map "alice" "pk-alice")}
                                {:runtime :nodejs
                                 :now-ms 1796320000000
                                 :conn conn-map
                                 :mesh-summary summary})]
                  (and (= expected-open (:open-peers summary))
                       (= (count expected-open) (get rendered "mesh_open_peers"))
                       (= (count expected-open) (get-in rendered ["peers" "open_count"]))
                       (= (count expected-open) (get-in rendered ["peers" "p2p_open_count"]))
                       (= expected-open (get-in rendered ["peers" "open"]))
                       (= (boolean (and conn-open? (= vid :http-relay)))
                          (:relay-fallback-active? summary))
                       (if conn-open?
                         (and (>= (get rendered "mesh_open_peers") 1)
                              (true? (get rendered "connected"))
                              (nil? (get rendered "connection_error")))
                         true)))))

(defspec ^{:doc "Connection lifecycle recovery via `conn/transition-conn` (`:dial-failed`/`:on-close` -> `:dial-started` -> `:dial-ok` + stale-gen callbacks) clears top-level `connection_error`, reports `mesh_open_peers >= 1`, and preserves `diagnostics.last_error`."}
  render-status-non-sticky-connection-error-after-dial-ok-prop 60
  (prop/for-all [fail-type (gen/elements [:dial-failed :on-close :send-failed])
                 err-str gen-error-str
                 vid (gen/elements [:ns1 :ns2 :http-relay "node1"])
                 extra-p2p gen-peer-map
                 stale-ev-type (gen/elements [:on-close :dial-failed :send-failed])]
                (let [c0 (conn/init-conn-state)
                      [c1 _] (conn/transition-conn c0 {:type :dial-started})
                      [c2 _] (conn/transition-conn c1 {:type fail-type :generation (:generation c1) :error err-str})
                      failed-summary (status-core/derive-node-mesh-summary {:conn c2})
                      failed-status (status-core/render-status
                                     {:pubkey "pk-node-test" :subnet-id "devnet.bitecho.org"}
                                     {:runtime :nodejs :conn c2 :mesh-summary failed-summary})
                      [c3 _] (conn/transition-conn c2 {:type :dial-started})
                      [c4 _] (conn/transition-conn c3 {:type :dial-ok
                                                       :generation (:generation c3)
                                                       :validator-id vid
                                                       :channel-id "ch-1"
                                                       :send-fn (fn [_] true)})
                      ;; Stale-generation callback after recovery must not corrupt phase or connection_error
                      [c5 _] (conn/transition-conn c4 {:type stale-ev-type
                                                       :generation (dec (:generation c4))
                                                       :error "stale-gen-error"})
                      ok-summary (status-core/derive-node-mesh-summary
                                  {:conn c5 :p2p-peers extra-p2p})
                      ok-status (status-core/render-status
                                 {:pubkey "pk-node-test" :subnet-id "devnet.bitecho.org"}
                                 {:runtime :nodejs :conn c5 :mesh-summary ok-summary})]
                  (and (false? (get failed-status "connected"))
                       (= "failed" (get failed-status "phase"))
                       (= 0 (get failed-status "mesh_open_peers"))
                       (= err-str (get failed-status "connection_error"))
                       (= err-str (get-in failed-status ["diagnostics" "last_error"]))
                       ;; After :dial-ok recovery + stale-generation callback:
                       (true? (get ok-status "connected"))
                       (= "open" (get ok-status "phase"))
                       (>= (get ok-status "mesh_open_peers") 1)
                       (= (inc (count (disj (set (keys extra-p2p)) (if (keyword? vid) (name vid) (str vid)))))
                          (get ok-status "mesh_open_peers"))
                       (nil? (get ok-status "connection_error"))
                       (= err-str (get-in ok-status ["diagnostics" "last_error"]))
                       (true? (get ok-status "transport_healthy"))))))

(deftest test-node-mesh-open-peers-direct-validator-and-p2p
  (testing "Direct validator + P2P + ingress peers are deduplicated and match browser status schema"
    (let [c {:phase :open
             :ok? true
             :generation 4
             :validator-id "node1"
             :error nil
             :last-error "prior-disconnect"
             :dropped 2
             :ignored-stale 1}
          summary (status-core/derive-node-mesh-summary
                   {:conn c
                    :p2p-peers {"peer-a" {:transport "https"} "peer-b" {:transport "tcp"}}
                    :ingress-peers {"peer-b" {:transport "tcp"} "peer-c" {:transport "udp"}}})
          rendered (status-core/render-status
                    {:pubkey "pk-local" :subnet-id "devnet.bitecho.org"}
                    {:runtime :nodejs :conn c :mesh-summary summary})]
      (is (= ["node1" "peer-a" "peer-b" "peer-c"] (:open-peers summary)))
      (is (= 4 (get rendered "mesh_open_peers")))
      (is (= 4 (get-in rendered ["peers" "open_count"])))
      (is (= 4 (get-in rendered ["peers" "p2p_open_count"])))
      (is (= ["node1" "peer-a" "peer-b" "peer-c"] (get-in rendered ["peers" "open"])))
      (is (false? (get rendered "relay_fallback_active")))
      (is (nil? (get rendered "connection_error")))
      (is (= "prior-disconnect" (get-in rendered ["diagnostics" "last_error"])))
      (is (true? (get rendered "connected")))
      (is (true? (get rendered "transport_healthy"))))))

(deftest test-node-mesh-open-peers-http-relay-and-recovery
  (testing "HTTP relay open connection reports mesh_open_peers=1, relay_fallback_active=true, and nil connection_error"
    (let [c {:phase :open
             :ok? true
             :generation 2
             :validator-id :http-relay
             :transport :http-relay
             :error nil
             :last-error "listener-disabled"}
          summary (status-core/derive-node-mesh-summary {:conn c})
          rendered (status-core/render-status
                    {:pubkey "pk-local" :subnet-id "devnet.bitecho.org"}
                    {:runtime :nodejs :conn c :mesh-summary summary})]
      (is (= ["http-relay"] (:open-peers summary)))
      (is (= 1 (get rendered "mesh_open_peers")))
      (is (= 1 (get-in rendered ["peers" "open_count"])))
      (is (true? (get rendered "relay_fallback_active")))
      (is (true? (get-in rendered ["peers" "relay_fallback_active"])))
      (is (nil? (get rendered "connection_error")))
      (is (= "listener-disabled" (get-in rendered ["diagnostics" "last_error"])))
      (is (true? (get rendered "connected")))
      (is (true? (get rendered "transport_healthy"))))))

(deftest test-render-status-auto-derives-node-mesh-summary-from-conn
  (testing "render-status for :nodejs derives mesh_open_peers and clears sticky connection_error even if :mesh-summary is omitted"
    (let [c {:phase :open
             :ok? true
             :generation 3
             :validator-id :ns1
             :error nil
             :last-error "old-transient-error"}
          rendered (status-core/render-status
                    {:pubkey "pk-local" :subnet-id "devnet.bitecho.org"}
                    {:runtime :nodejs :conn c})]
      (is (= 1 (get rendered "mesh_open_peers")))
      (is (= ["ns1"] (get-in rendered ["peers" "open"])))
      (is (nil? (get rendered "connection_error")))
      (is (= "old-transient-error" (get-in rendered ["diagnostics" "last_error"])))
      (is (true? (get rendered "connected")))
      (is (true? (get rendered "transport_healthy"))))))

#?(:clj
   (deftest test-node-main-status-builder-wiring
     (testing "node_main.cljs wires status-core/derive-node-mesh-summary in sync-conn-diagnostics! and :build-runtime-ctx"
       (let [src (slurp "src/bitecho/node_main.cljs")]
         (is (str/includes? src "status-core/derive-node-mesh-summary")
             "node_main.cljs must wire pure status-core/derive-node-mesh-summary")
         (is (str/includes? src ":mesh-summary mesh-summary")
             "node_main.cljs must populate :mesh-summary in runtime-ctx")))))
