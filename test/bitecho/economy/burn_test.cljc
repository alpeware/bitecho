(ns bitecho.economy.burn-test
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.config :as config]
               [bitecho.core.protocol.relay :as relay]
               [bitecho.crypto :as crypto]
               [bitecho.economy.account :as account]
               [bitecho.economy.burn :as burn]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.persistence :as hub-pers]
               #?(:clj [bitecho.shell.http :as shell-http])
               [bitecho.state-machine :as sm]
               [bitecho.test-envelope-helpers :as env2-h]
               [clojure.string :as str]
               #?(:clj [clojure.test :refer [deftest is testing]]
                  :cljs [cljs.test :refer-macros [deftest is testing]])
               [clojure.test.check :as tc]
               #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
                  :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop]))

(deftest constants-test
  (testing "Burn constants match 42B-scale fee parameters"
    (is (and (= 100 burn/min-signaling-burn)
             (= 50 burn/default-settlement-take-bps)
             (= 0 burn/min-settlement-take-bps)
             (= 200 burn/max-settlement-take-bps)))
    (is (= burn/min-signaling-burn burn/routing-fee)
        "routing-fee is an alias for min-signaling-burn for backward compatibility")))

(deftest deduct-signaling-burn-account-state-test
  (testing "Deducts default min-signaling-burn from account state"
    (let [acct (account/map->AccountState {:balance 300 :seq 1 :deps []})
          res (burn/deduct-signaling-burn acct)]
      (is (and (some? res)
               (= 100 (:burn-amount res))
               (= 200 (:balance res))
               (= 200 (:balance (:account-state res)))))
      (is (= 1 (:seq (:account-state res))))))

  (testing "Deducts custom signaling burn from account state"
    (let [acct (account/map->AccountState {:balance 500 :seq 2 :deps []})
          res (burn/deduct-signaling-burn acct 250)]
      (is (and (some? res)
               (= 250 (:burn-amount res))
               (= 250 (:balance res))))
      (is (= 250 (:balance (:account-state res))))))

  (testing "Rejects burn below min-signaling-burn"
    (let [acct (account/map->AccountState {:balance 500 :seq 1 :deps []})]
      (is (and (nil? (burn/deduct-signaling-burn acct 99))
               (nil? (burn/deduct-signaling-burn acct 0))
               (nil? (burn/deduct-signaling-burn acct -10))))))

  (testing "Rejects burn exceeding account balance"
    (let [acct (account/map->AccountState {:balance 90 :seq 1 :deps []})]
      (is (and (nil? (burn/deduct-signaling-burn acct))
               (nil? (burn/deduct-signaling-burn acct 100))
               (nil? (burn/deduct-signaling-burn acct 150)))))))

(deftest deduct-signaling-burn-ledger-test
  (testing "Deducts default burn from ledger sender"
    (let [sender "pubkey1"
          ledger {sender (account/map->AccountState {:balance 300 :seq 1 :deps []})}
          res (burn/deduct-signaling-burn ledger sender)]
      (is (and (some? res)
               (= 100 (:burn-amount res))
               (= 200 (:balance res))))
      (is (= 200 (:balance (get-in res [:ledger sender]))))))

  (testing "Deducts custom burn from ledger sender"
    (let [sender "pubkey1"
          ledger {sender (account/map->AccountState {:balance 1000 :seq 1 :deps []})}
          res (burn/deduct-signaling-burn ledger sender 400)]
      (is (and (some? res)
               (= 400 (:burn-amount res))
               (= 600 (:balance res))))
      (is (= 600 (:balance (get-in res [:ledger sender]))))))

  (testing "Returns nil when sender not found in ledger"
    (let [ledger {"known" (account/map->AccountState {:balance 500 :seq 1 :deps []})}]
      (is (nil? (burn/deduct-signaling-burn ledger "unknown")))
      (is (nil? (burn/deduct-signaling-burn ledger "unknown" 200)))))

  (testing "Returns nil when sender has insufficient funds in ledger"
    (let [sender "poor"
          ledger {sender (account/map->AccountState {:balance 50 :seq 1 :deps []})}]
      (is (nil? (burn/deduct-signaling-burn ledger sender)))
      (is (nil? (burn/deduct-signaling-burn ledger sender 100))))))

(deftest calculate-settlement-take-test
  (testing "Calculates settlement take with default 50 bps"
    (is (and (= 50 (burn/calculate-settlement-take 10000))
             (= 5 (burn/calculate-settlement-take 1000))
             (= 0 (burn/calculate-settlement-take 100))
             (= 0 (burn/calculate-settlement-take 0))))
    (is (= 0 (burn/calculate-settlement-take -1000))))

  (testing "Calculates settlement take with custom bps within [0, 200]"
    (is (and (= 0 (burn/calculate-settlement-take 10000 0))
             (= 100 (burn/calculate-settlement-take 10000 100))
             (= 200 (burn/calculate-settlement-take 10000 200)))))

  (testing "Clamps bps below 0 to 0 and above 200 to 200"
    (is (= 0 (burn/calculate-settlement-take 10000 -50)))
    (is (= 200 (burn/calculate-settlement-take 10000 350)))))

(deftest deduct-routing-fee-test
  (testing "Deducts fee from sender's balance in the ledger"
    (let [sender "pubkey1"
          initial-ledger {sender (account/map->AccountState {:balance 100 :seq 1 :deps []})}
          transfer {:sender sender :receiver "pubkey2" :amount 10}
          updated-ledger (burn/deduct-routing-fee initial-ledger transfer)]
      (is (= (- 100 burn/routing-fee) (:balance (get updated-ledger sender))))))

  (testing "Does not deduct if insufficient balance for fee"
    (let [sender "pubkey1"
          initial-ledger {sender (account/map->AccountState {:balance 0 :seq 1 :deps []})}
          transfer {:sender sender :receiver "pubkey2" :amount 10}
          updated-ledger (burn/deduct-routing-fee initial-ledger transfer)]
      (is (= 0 (:balance (get updated-ledger sender))))
      (is (= initial-ledger updated-ledger)))))

(defspec ^{:doc "Property: Deduct signaling burn satisfies balance conservation and boundary invariants."}
  prop-signaling-burn-invariants 50
  (prop/for-all [initial-bal (gen/choose 0 5000)
                 burn-amt (gen/choose -50 5000)]
                (let [acct (account/map->AccountState {:balance initial-bal :seq 1 :deps []})
                      res (burn/deduct-signaling-burn acct burn-amt)]
                  (if (or (< burn-amt burn/min-signaling-burn)
                          (< initial-bal burn-amt))
                    (nil? res)
                    (and (some? res)
                         (= burn-amt (:burn-amount res))
                         (= (- initial-bal burn-amt) (:balance res))
                         (= (- initial-bal burn-amt) (:balance (:account-state res)))
                         (= (+ (:balance (:account-state res)) (:burn-amount res)) initial-bal)
                         (= 1 (:seq (:account-state res))))))))

(defspec ^{:doc "Property: Settlement take calculation satisfies clamping and truncation invariants."}
  prop-settlement-take-invariants 50
  (prop/for-all [amount (gen/choose -500 500000)
                 bps (gen/choose -100 500)]
                (let [take (burn/calculate-settlement-take amount bps)
                      effective-bps (max burn/min-settlement-take-bps
                                         (min burn/max-settlement-take-bps bps))
                      expected (quot (* (max 0 amount) effective-bps) 10000)]
                  (and (integer? take)
                       (>= take 0)
                       (= take expected)
                       (<= take (max 0 amount))))))

;; Graduated from test/bitecho/bug_offer_consensus_burn_test.cljc (Wave 9B)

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
      (is (and (= :unconfigured (:mode plan))
               (= :fx/diagnose (get-in plan [:diagnose :fx/type]))
               (= :relay-validator-forward-unconfigured (get-in plan [:diagnose :reason]))))))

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
                      (first (filter #(= :receive-gossip (get-in % [:event :type])) (hub-common/fx-envelopes offer-res)))
                      dave-sk)
          wire-bytes (fressian/encode-wire gossip-env)
          st0 (relay/init-relay-state {:min-signaling-burn 100})
          r1 (relay/reduce-relay st0 {:type :relay-submit :envelope wire-bytes :now-ms 1000})
          r2 (relay/reduce-relay (:state r1) {:type :relay-submit :envelope wire-bytes :now-ms 1001})]
      (is (and (some #(= :validators (:to %)) (:effects r1))
               (true? (:duplicate? r2))
               (empty? (filter #(= :validators (:to %)) (:effects r2))))))))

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
          _ (is (true? (hub-common/fx-reply offer-res "ok")) (pr-str (hub-common/fx-reply offer-res)))
          gossip-env (env2-h/upgrade-env
                      (first (filter #(= :receive-gossip (get-in % [:event :type])) (hub-common/fx-envelopes offer-res)))
                      dave-sk)
          _ (is (some? gossip-env) "offer must emit :receive-gossip envelope")
          ;; 2. Infra-node relay accepts gossip-env and emits :forward-to-validators
          relay-st0 (relay/init-relay-state {:min-signaling-burn 100})
          wire-bytes (fressian/encode-wire gossip-env)
          r-out (relay/reduce-relay relay-st0 {:type :relay-submit :envelope wire-bytes :now-ms 1000000})
          _ (is (true? (:ok? r-out)) (pr-str r-out))
          fwd-eff (first (filter #(= :validators (:to %)) (:effects r-out)))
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
           (is (and (= 1 (count @received))
                    (= "true" (:upstream-hdr (first @received)))
                    (= 17 (:len (first @received)))
                    (= 1 (get-in @relay-atom [:diagnostics :peer-relay-validator-forward-failed]))))
           (finally
             (.stop srv 0)))))))
