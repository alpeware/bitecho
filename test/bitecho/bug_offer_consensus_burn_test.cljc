(ns bitecho.bug-offer-consensus-burn-test
  "Strict TDD generative and end-to-end tests for BUG-OFFER-CONSENSUS-BURN:
   Ensures HTTP relay infra-nodes without a local `:validator-node` never silently drop
   `:forward-to-validators` effects (such as session-offer gossip burns `>= 100 ECH`,
   transfers, or escrows), and instead forward signed `:wire-bytes` to configured
   upstream validator `/relay/v1/send` endpoints or emit a counted `:diagnose` effect
   when unconfigured (Rules 1, 2, 5)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            #?(:clj [bitecho.shell.http :as shell-http])
            [bitecho.state-machine :as sm]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest prop-plan-upstream-validator-forwards-invariants-test
  (testing "local-validator? always routes locally"
    (let [plan (relay/plan-upstream-validator-forwards
                {:relay {:validator-urls ["https://node1.bitecho.org"]}}
                {:effect :forward-to-validators :wire-bytes (fressian/utf8->bytes "wire") :envelope-id "env-1"}
                {:local-validator? true})]
      (is (= :local-validator (:mode plan)))
      (is (nil? (:diagnose plan)))))

  (testing "infra-node normalizes, deduplicates, and never duplicates /relay/v1/send"
    (let [gen-host (gen/elements ["https://node1.bitecho.org"
                                  "https://node2.bitecho.org"
                                  "https://node3.bitecho.org"])
          gen-suffix (gen/elements ["" "/" "/relay/v1" "/relay/v1/"])
          gen-key-path (gen/elements [[:relay :validator-urls]
                                      [:cluster :validator-urls]
                                      [:faucet :validator-urls]
                                      [:validator-urls]])
          res (tc/quick-check
               50
               (prop/for-all [hosts (gen/vector (gen/tuple gen-host gen-suffix) 1 5)
                              kpath gen-key-path]
                             (let [raw-urls (mapv (fn [[h s]] (str h s)) hosts)
                                   cfg (assoc-in {} kpath (conj raw-urls "" "   " nil))
                                   wb (fressian/utf8->bytes "signed-wire")
                                   plan (relay/plan-upstream-validator-forwards
                                         cfg
                                         {:effect :forward-to-validators :wire-bytes wb :envelope-id "e1"}
                                         {:local-validator? false})
                                   urls (:urls plan)]
                               (and (= :upstream-http (:mode plan))
                                    (= (count urls) (count (distinct urls)))
                                    (pos? (count urls))
                                    (every? #(and (str/ends-with? % "/relay/v1/send")
                                                  (not (str/includes? % "/relay/v1/relay/v1")))
                                            urls)))))]
      (is (:pass? res) (pr-str res))))

  (testing "infra-node with no upstream validator URLs fails loudly with counted :diagnose (Rule 5)"
    (let [plan (relay/plan-upstream-validator-forwards
                {}
                {:effect :forward-to-validators :wire-bytes (fressian/utf8->bytes "wire") :envelope-id "env-2"}
                {:local-validator? false})]
      (is (= :unconfigured (:mode plan)))
      (is (= :fx/diagnose (get-in plan [:diagnose :fx/type])))
      (is (= :relay-validator-forward-unconfigured (get-in plan [:diagnose :reason])))))

  (testing "resolves validator URLs from [:validator :cluster :validators] maps and :validator-bootstrap-urls (M1)"
    (let [plan (relay/plan-upstream-validator-forwards
                {:validator {:cluster {:validators {:node1 {:http-url "https://node1.bitecho.org"}
                                                    :node2 {:relay-url "https://node2.bitecho.org/relay/v1"}}}}}
                {:effect :forward-to-validators :wire-bytes (fressian/utf8->bytes "wire") :envelope-id "env-4"}
                {:local-validator? false})]
      (is (= :upstream-http (:mode plan)))
      (is (= #{"https://node1.bitecho.org/relay/v1/send" "https://node2.bitecho.org/relay/v1/send"}
             (set (:urls plan))))))

  (testing "duplicate envelope-id in reduce-relay prevents forwarding loops without trusting client headers (Axiom M1)"
    (let [dave-kp (crypto/generate-keypair)
          dave-pk (basalt/bytes->hex (:public dave-kp))
          dave-sk (:private dave-kp)
          nexus-pk (basalt/bytes->hex (:public (crypto/generate-keypair)))
          ln-st0 (-> (hub-pers/init-light-state {:pubkey dave-pk} {:subnet-id "bitecho.org/welcome-01"})
                     (assoc :account {:balance 1500 :spendable 1500 :seq 0 :deps [] :finalized-epoch 10}
                            :epoch 10))
          offer-res (hub-dispatch/handle-command
                     ln-st0
                     {"cmd" "offer" "callee" nexus-pk "burn" 100 "subnet_id" "bitecho.org/welcome-01"}
                     dave-sk)
          gossip-env (env2-h/upgrade-env
                      (first (filter #(= :receive-gossip (get-in % [:event :type])) (:net-envelopes offer-res)))
                      dave-sk)
          wire-bytes (fressian/encode-wire gossip-env)
          st0 (relay/init-relay-state {:min-signaling-burn 100})
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope wire-bytes :now-ms 1000})
          r2 (relay/reduce-relay (:state r1) {:type :relay-submit :envelope wire-bytes :now-ms 1001})]
      (is (some #(= :forward-to-validators (:effect %)) (:effects r1)))
      (is (true? (:duplicate? r2)))
      (is (empty? (filter #(= :forward-to-validators (:effect %)) (:effects r2)))))))

(deftest offer-burn-via-relay-debits-validator-consensus-balance-test
  (testing "session offer burn (>=100 ECH) routed through infra-node relay forwards to validator and debits consensus spendable balance"
    (let [dave-kp (crypto/generate-keypair)
          dave-pk (basalt/bytes->hex (:public dave-kp))
          dave-sk (:private dave-kp)
          nexus-kp (crypto/generate-keypair)
          nexus-pk (basalt/bytes->hex (:public nexus-kp))
          val-kp (crypto/generate-keypair)
          val-pk (basalt/bytes->hex (:public val-kp))
          ;; 1. Dave light-node issues offer with burn=100
          ln-st0 (-> (hub-pers/init-light-state {:pubkey dave-pk} {:subnet-id "bitecho.org/welcome-01"})
                     (assoc :account {:balance 1500 :spendable 1500 :seq 0 :deps [] :finalized-epoch 10}
                            :epoch 10))
          offer-res (hub-dispatch/handle-command
                     ln-st0
                     {"cmd" "offer" "callee" nexus-pk "burn" 100 "subnet_id" "bitecho.org/welcome-01"}
                     dave-sk)
          _ (is (true? (get-in offer-res [:response "ok"])) (pr-str (:response offer-res)))
          gossip-env (env2-h/upgrade-env
                      (first (filter #(= :receive-gossip (get-in % [:event :type])) (:net-envelopes offer-res)))
                      dave-sk)
          _ (is (some? gossip-env) "offer must emit :receive-gossip envelope")
          ;; 2. Infra-node relay accepts gossip-env and emits :forward-to-validators
          relay-st0 (relay/init-relay-state {:min-signaling-burn 100})
          wire-bytes (fressian/encode-wire gossip-env)
          r-out (relay/reduce-relay relay-st0 {:type :relay-submit :envelope wire-bytes :now-ms 1000000})
          _ (is (true? (:ok? r-out)) (pr-str r-out))
          fwd-eff (first (filter #(= :forward-to-validators (:effect %)) (:effects r-out)))
          _ (is (some? fwd-eff) "relay must emit :forward-to-validators for offer burn >= 100")
          ;; 3. Infra-node (no local validator) plans upstream HTTP forward to node1..node3
          plan (relay/plan-upstream-validator-forwards
                {:relay {:validator-urls ["https://node1.bitecho.org/relay/v1" "https://node2.bitecho.org"]}}
                fwd-eff
                {:local-validator? false})
          _ (is (= :upstream-http (:mode plan)))
          _ (is (= ["https://node1.bitecho.org/relay/v1/send" "https://node2.bitecho.org/relay/v1/send"]
                   (:urls plan)))
          ;; 4. Upstream validator receives forwarded wire-bytes, stages consensus :burn receipt, debits spendable balance
          decoded-env (fressian/decode-wire (:wire-bytes plan))
          gossip-msg (or (get-in decoded-env [:body :body]) (get-in decoded-env [:event :message]))
          val-st0 (-> (sm/init-state []
                                     val-pk
                                     (merge config/default-config
                                            {:network-uri "devnet.bitecho.org"
                                             :economy-enabled? true
                                             :burn-floor 100
                                             :consensus-mode? true
                                             :validator-keys {:node1 val-pk}
                                             :genesis-ledger {dave-pk {:balance 1500 :seq 0 :deps #{}}}}))
                      (assoc :epoch 10 :peers-map {:node1 val-pk}))
          val-res (sm/handle-event val-st0 {:type :receive-gossip
                                            :subnet-id (or (get-in decoded-env [:event :subnet-id]) "global")
                                            :message gossip-msg
                                            :sender dave-pk
                                            :rng (crypto/make-random)})
          val-st1 (:state val-res)
          burn-receipts (filter #(= :burn (:type %)) (:pending-receipts val-st1))]
      (is (= 1 (count burn-receipts)) "validator must stage consensus :burn receipt for offer gossip")
      (is (= 100 (:amount (first burn-receipts))))
      (is (= dave-pk (:sender (first burn-receipts))))
      (is (= 1400 (sm/spendable-balance val-st1 dave-pk))
          "projected validator spendable balance must immediately reflect -100 ECH offer burn"))))

#?(:clj
   (deftest live-http-upstream-validator-forward-test
     (testing "forward-upstream-validator-http! POSTs raw wire bytes with X-Bitecho-Relay-Upstream: true and counts >=400 failures (L1/L2)"
       (let [received (atom [])
             srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress srv))
             relay-atom (atom {:diagnostics {}})]
         (try
           (.createContext
            srv "/relay/v1/send"
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (let [hdr (.getFirst (.getRequestHeaders ex) "X-Bitecho-Relay-Upstream")
                      body (.readAllBytes (.getRequestBody ex))]
                  (swap! received conj {:upstream-hdr hdr :len (alength body)})
                  (.sendResponseHeaders ex 200 0)
                  (.close (.getResponseBody ex))))))
           (.createContext
            srv "/fail/relay/v1/send"
            (reify com.sun.net.httpserver.HttpHandler
              (handle [_ ex]
                (.sendResponseHeaders ex 503 0)
                (.close (.getResponseBody ex)))))
           (.start srv)
           (shell-http/forward-upstream-validator-http!
            [(str "http://127.0.0.1:" port "/relay/v1/send")
             (str "http://127.0.0.1:" port "/fail/relay/v1/send")]
            (fressian/utf8->bytes "signed-offer-wire")
            relay-atom)
           (is (= 1 (count @received)))
           (is (= "true" (:upstream-hdr (first @received))))
           (is (= 17 (:len (first @received))))
           (is (= 1 (get-in @relay-atom [:diagnostics :peer-relay-validator-forward-failed])))
           (finally
             (.stop srv 0)))))))
