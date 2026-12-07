(ns bitecho.d32-mcp-surface-and-standalone-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for extending the
   `bitecho-mcp` server surface (`BIP-005` / `BIP-006`) and standalone execution parity:
   1. `bitecho_escrow` exposes `spend` (`spend-dac-spend`), `spend_dac_issue`,
      `spend_dac_list`, `spend_dac_revoke`, and `vault_status` with schema properties.
   2. `bitecho_connect` exposes `subscribe` and `unsubscribe` (`subscribe-subnets` /
      `unsubscribe-subnets`) for joining/leaving subnets without `bitecho_ctl`.
   3. `bitecho_identity` `register_home_set` schema exposes `burn`, `home_nodes`,
      and `price_max` cleanly.
   4. `ln-shared/execute-mcp-command-async!` syncs account state before `transfer`/
      `lock`/`account --sync`, triggers cold artifact read-through, and fails closed
      (never optimistic `ok: true`) when HTTP relay submission fails."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-core]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  [seed & [{:keys [balance] :or {balance 0}}]]
  (let [kp (crypto/generate-keypair seed)
        pk (str/lower-case (fressian/bytes->hex (:public kp)))]
    {:pubkey pk
     :privkey (:private kp)
     :state (-> (light-core/init-light-state {:pubkey-hex pk}
                                             {:subnet-id "devnet.bitecho.org"
                                              :subscribed-subnets #{"devnet.bitecho.org" "chat/simon-nexus-axiom"}
                                              :bootstrap {:nodes {:node1 {:id :node1} :node2 {:id :node2} :node3 {:id :node3}}}
                                              :epoch 10})
                (assoc :account {:balance (long balance) :spendable (long balance) :seq 0 :nonce 0}))}))

(defn- find-tool [tool-name]
  (some #(when (= tool-name (get % "name")) %) mcp/curated-mcp-tools))

(deftest curated-mcp-tool-schemas-cover-online-transfer-and-spend-test
  (testing "curated tools remain 9 while exposing register_home_set, subscribe/unsubscribe, transfer, and spend"
    (is (= 9 (count mcp/curated-mcp-tools)))
    (let [t-id (find-tool "bitecho_identity")
          id-props (get-in t-id ["inputSchema" "properties"])
          t-conn (find-tool "bitecho_connect")
          conn-actions (set (get-in t-conn ["inputSchema" "properties" "action" "enum"]))
          conn-props (get-in t-conn ["inputSchema" "properties"])
          t-esc (find-tool "bitecho_escrow")
          esc-ops (set (get-in t-esc ["inputSchema" "properties" "op" "enum"]))
          esc-props (get-in t-esc ["inputSchema" "properties"])]
      (is (contains? (set (get-in id-props ["action" "enum"])) "register_home_set"))
      (is (contains? id-props "burn"))
      (is (contains? id-props "home_nodes"))
      (is (contains? id-props "price_max"))
      (is (contains? conn-actions "subscribe"))
      (is (contains? conn-actions "unsubscribe"))
      (is (contains? conn-props "subnet_id"))
      (is (contains? esc-ops "transfer"))
      (is (contains? esc-ops "spend"))
      (is (contains? esc-ops "spend_dac_issue"))
      (is (contains? esc-ops "spend_dac_list"))
      (is (contains? esc-ops "spend_dac_revoke"))
      (is (contains? esc-ops "vault_status"))
      (doseq [k ["dac_id" "spend_dac" "vault_id" "purpose" "cap" "expires_epoch" "agent_pubkey" "nonce"]]
        (is (contains? esc-props k) (str "missing bitecho_escrow property: " k))))))

(defspec ^{:doc "Pure MCP translator maps bitecho_escrow spend/vault ops, bitecho_connect subscribe/unsubscribe, and bitecho_identity register_home_set deterministically."}
  prop-mcp-translator-extended-surface 40
  (prop/for-all
   [amt (gen/choose 1 10000)
    burn (gen/choose 0 500)
    sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/welcome-01" "bitecho.org/dev"])]
   (let [r-spend (mcp/tool-call->cmd-map "bitecho_escrow"
                                         {"op" "spend"
                                          "dac_id" "sdac-1"
                                          "vault_id" "vault-1"
                                          "to" "axiom"
                                          "amount" amt
                                          "purpose" "tool-fee"
                                          "burn" burn})
         r-list (mcp/tool-call->cmd-map "bitecho_escrow" {"op" "spend_dac_list"})
         r-vstat (mcp/tool-call->cmd-map "bitecho_escrow" {"op" "vault_status" "vault_id" "vault-1"})
         r-sub (mcp/tool-call->cmd-map "bitecho_connect" {"action" "subscribe" "subnet_id" sub})
         r-unsub (mcp/tool-call->cmd-map "bitecho_connect" {"action" "unsubscribe" "subnet_id" sub})
         r-home (mcp/tool-call->cmd-map "bitecho_identity" {"action" "register_home_set"
                                                            "nodes" ["node1" "node2"]
                                                            "price" 10
                                                            "price_max" 25
                                                            "burn" burn})]
     (and (true? (:ok? r-spend))
          (= "spend-dac-spend" (get-in r-spend [:cmd-map "cmd"]))
          (= "sdac-1" (get-in r-spend [:cmd-map "dac_id"]))
          (= "vault-1" (get-in r-spend [:cmd-map "vault_id"]))
          (= amt (get-in r-spend [:cmd-map "amount"]))
          (= "tool-fee" (get-in r-spend [:cmd-map "purpose"]))
          (= burn (get-in r-spend [:cmd-map "burn"]))
          (true? (:ok? r-list))
          (= "spend-dac-list" (get-in r-list [:cmd-map "cmd"]))
          (true? (:ok? r-vstat))
          (= "vault-status" (get-in r-vstat [:cmd-map "cmd"]))
          (true? (:ok? r-sub))
          (= "subscribe-subnets" (get-in r-sub [:cmd-map "cmd"]))
          (= sub (get-in r-sub [:cmd-map "subnet_id"]))
          (true? (:ok? r-unsub))
          (= "unsubscribe-subnets" (get-in r-unsub [:cmd-map "cmd"]))
          (= sub (get-in r-unsub [:cmd-map "subnet_id"]))
          (true? (:ok? r-home))
          (= "register-home-set" (get-in r-home [:cmd-map "cmd"]))
          (= 25 (get-in r-home [:cmd-map "price_max"]))
          (= burn (get-in r-home [:cmd-map "burn"]))))))

(deftest standalone-mcp-sync-readthrough-and-fail-closed-relay-test
  (testing "Standalone execute-mcp-command-async! syncs before transfer, hydrates cold artifacts, and fails closed on relay rejection"
    (let [n (make-node "standalone-mcp-node" {:balance 0})
          peer (make-node "standalone-mcp-peer")
          ident {:pubkey (:pubkey n) :privkey-bytes (:privkey n)}
          run-sync! (fn [sa cmd opts submit-res]
                      (let [state-box (atom @sa)
                            res-box (promise)
                            sync-calls (atom 0)
                            read-calls (atom 0)
                            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                                :enrich-artifact-cmd-map (fn [_ m] m)
                                :save-state-async! (fn [_ _] nil)
                                :sync-account! (fn [sa' _ _ _ _ cb]
                                                 (swap! sync-calls inc)
                                                 (swap! sa' assoc :account {:balance 50000 :spendable 50000 :seq 1 :nonce 1})
                                                 (cb {:ok? true :balance 50000}))
                                :hydrate-pointer-readthrough! (fn [sa' _verb _m _rurls on-done]
                                                                (swap! read-calls inc)
                                                                (on-done @sa'))
                                :submit-relay-envelopes-async! (fn [_rurl _envs cb] (cb submit-res))}]
                        (ln-shared/execute-mcp-command-async!
                         "/tmp/mcp-test-unused" state-box ident
                         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
                         cmd opts io #(deliver res-box %))
                        {:resp @res-box
                         :state @state-box
                         :sync-calls @sync-calls
                         :read-calls @read-calls}))]
      ;; 1. Transfer auto-syncs zero local balance to 50000 and succeeds only after relay ack
      (let [out (run-sync! (atom (:state n))
                           {"cmd" "transfer" "receiver" (:pubkey peer) "amount" 1000 "burn" 500}
                           {}
                           {:ok? true})]
        (is (= 1 (:sync-calls out)))
        (is (true? (get-in out [:resp "ok"])))
        (is (= 48500 (get-in out [:state :account :spendable])))
        (is (= 2 (get-in out [:state :account :seq]))))

      ;; 2. Relay rejection fails closed and rolls back state (never optimistic ok:true)
      (let [out-fail (run-sync! (atom (:state n))
                                {"cmd" "register-home-set" "home_nodes" ["node1" "node2"] "price" 10}
                                {}
                                {:ok? false :error "not-found"})]
        (is (false? (get-in out-fail [:resp "ok"])))
        (is (= "not-found" (get-in out-fail [:resp "error"])))
        (is (empty? (:home-set (:state out-fail)))))

      ;; 3. Cold artifact-list triggers read-through hydration in standalone MCP mode
      (let [out-art (run-sync! (atom (:state n))
                               {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev"}
                               {}
                               {:ok? true})]
        (is (= 1 (:read-calls out-art)))
        (is (true? (get-in out-art [:resp "ok"])))))))
