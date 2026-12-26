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
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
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
     :state (-> (hub-pers/init-light-state {:pubkey-hex pk}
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
                                :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!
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
                        (mcp/execute-mcp-command-async!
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

(defspec ^{:doc "Pure standalone MCP wait-poll planner always terminates monotonically and clamps timeouts."}
  prop-plan-mcp-wait-poll-invariants 100
  (prop/for-all
   [verb (gen/elements ["wait" "inbox" "status" "broadcast"])
    wait-key (gen/elements [nil "park" "timeout"])
    has-events gen/boolean
    has-poller gen/boolean
    peek-flag gen/boolean
    remaining-ms (gen/choose -500 60000)
    interval-ms (gen/choose 1 5000)]
   (let [resp (cond-> {"ok" true "events" (if has-events [{"event" "broadcast-received"}] [])}
                wait-key (assoc wait-key true))
         plan (light-rt/plan-mcp-wait-poll
               {:verb verb
                :resp resp
                :remaining-ms remaining-ms
                :poll-interval-ms interval-ms
                :has-poller? has-poller
                :peek? peek-flag})
         should-continue? (and (= verb "wait")
                               (some? wait-key)
                               (not has-events)
                               has-poller
                               (not peek-flag)
                               (pos? remaining-ms))]
     (and (= should-continue? (:continue? plan))
          (if (:continue? plan)
            (and (pos? (:delay-ms plan))
                 (<= (:delay-ms plan) (min interval-ms remaining-ms))
                 (= (:next-remaining-ms plan) (- remaining-ms (:delay-ms plan)))
                 (< (:next-remaining-ms plan) remaining-ms))
            (= 0 (:delay-ms plan)))))))

(defspec ^{:doc "Pure MCP poll-subnet merger always includes subscribed subnets plus any explicit cmd subnet_id."}
  prop-compute-mcp-poll-subnets-invariants 50
  (prop/for-all
   [subs (gen/vector (gen/elements ["devnet.bitecho.org" "bitecho.org/welcome-01" "chat/simon-nexus-axiom"]) 0 4)
    explicit (gen/one-of [(gen/return nil) (gen/return "") (gen/elements ["bitecho.org/welcome-01" "bitecho.org/dev"])])]
   (let [state {:subscribed-subnets (set subs) :subnet-id (first subs)}
         cmd (cond-> {"cmd" "inbox"} explicit (assoc "subnet_id" explicit))
         merged (light-rt/compute-mcp-poll-subnets state cmd)]
     (and (vector? merged)
          (= merged (vec (distinct (sort merged))))
          (every? #(contains? (set merged) %) subs)
          (if (and explicit (not (str/blank? explicit)))
            (contains? (set merged) explicit)
            true)))))

(deftest bitecho-wait-schema-and-translator-support-subnet-and-until-event-test
  (testing "bitecho_wait exposes optional subnet_id and until_event for targeted MCP waiting"
    (let [t-wait (find-tool "bitecho_wait")
          props (get-in t-wait ["inputSchema" "properties"])
          res (mcp/tool-call->cmd-map "bitecho_wait"
                                      {"subnet_id" "bitecho.org/welcome-01"
                                       "until_event" "broadcast-received"
                                       "timeout_ms" 5000})]
      (is (contains? props "subnet_id"))
      (is (contains? props "until_event"))
      (is (true? (:ok? res)))
      (is (= "wait" (get-in res [:cmd-map "cmd"])))
      (is (= "bitecho.org/welcome-01" (get-in res [:cmd-map "subnet_id"])))
      (is (= "broadcast-received" (get-in res [:cmd-map "until_event"]))))))

(deftest standalone-mcp-inbound-relay-polling-test
  (testing "Standalone execute-mcp-command-async! polls relay on inbox/wait, preserves peek semantics, forwards poll auto-envs, and loops boundedly on wait"
    (let [n (make-node "standalone-mcp-poll-node" {:balance 1000})
          ident {:pubkey (:pubkey n) :privkey-bytes (:privkey n)}
          make-bcast-ev (fn [seq-n text]
                          {:event "broadcast-received"
                           :event-id seq-n
                           :seq seq-n
                           :subnet-id "bitecho.org/welcome-01"
                           :msg-id (str "msg-" seq-n)
                           :text text})]
      ;; 1. Standalone `inbox` polls relay before reading and returns newly ingested broadcast + forwards auto-envs
      (let [state-box (atom (:state n))
            poll-calls (atom [])
            submit-calls (atom [])
            save-calls (atom 0)
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] (swap! save-calls inc))
                :poll-relay-once! (fn [rurl _id sa _sf popts cb]
                                    (swap! poll-calls conj {:relay-url rurl :opts popts})
                                    (swap! sa update :broadcast-inbox conj
                                           {:from "greeter" :subnet-id "bitecho.org/welcome-01"
                                            :seq 40 :msg-id "welcome-40" :text "Welcome to Bitecho!"})
                                    (cb [(byte-array [1 2 3])]))
                :submit-relay-envelopes-async! (fn [rurl envs cb]
                                                 (swap! submit-calls conj {:relay-url rurl :count (count envs)})
                                                 (cb {:ok? true}))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox" "subnet_id" "bitecho.org/welcome-01"} {}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (= 1 (count @poll-calls)))
          (is (false? (boolean (:peek? (:opts (first @poll-calls))))))
          (is (contains? (set (:subnets (:opts (first @poll-calls)))) "bitecho.org/welcome-01"))
          (is (true? (get resp "ok")))
          (is (= 1 (count (get resp "broadcasts"))))
          (is (= "Welcome to Bitecho!" (:text (first (get resp "broadcasts")))))
          (is (= 1 (count @submit-calls)))
          (is (= 1 (:count (first @submit-calls))))
          (is (pos? @save-calls))))

      ;; 2. Standalone `inbox` with `peek: true` passes `:peek? true`, does not drain inbox, does not save state
      (let [state-box (atom (:state n))
            poll-opts-seen (atom nil)
            save-calls (atom 0)
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] (swap! save-calls inc))
                :poll-relay-once! (fn [_rurl _id sa _sf popts cb]
                                    (reset! poll-opts-seen popts)
                                    (swap! sa update :broadcast-inbox conj
                                           {:from "greeter" :subnet-id "bitecho.org/welcome-01"
                                            :seq 41 :msg-id "welcome-41" :text "Peek reply"})
                                    (cb []))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox" "subnet_id" "bitecho.org/welcome-01" "peek" true} {}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (true? (:peek? @poll-opts-seen)))
          (is (= 1 (count (get resp "broadcasts"))))
          (is (= 1 (count (:broadcast-inbox @state-box))))
          (is (= 0 @save-calls))))

      ;; 3. Standalone `inbox` with `:no-poll? true` skips relay polling
      (let [state-box (atom (:state n))
            poll-calls (atom 0)
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :poll-relay-once! (fn [_ _ _ _ _ cb] (swap! poll-calls inc) (cb []))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox"} {:no-poll? true}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (is (= 0 @poll-calls))
        (is (true? (get @res-box "ok"))))

      ;; 4. Standalone `wait` polls boundedly until an inbound event arrives on the 3rd poll
      (let [state-box (atom (:state n))
            poll-calls (atom 0)
            delays (atom [])
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :delay! (fn [ms f] (swap! delays conj ms) (f))
                :poll-relay-once! (fn [_ _ sa _ _ cb]
                                    (let [k (swap! poll-calls inc)]
                                      (when (= k 3)
                                        (swap! sa update :event-queue conj (make-bcast-ev 99 "Arrived on poll 3")))
                                      (cb [])))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "wait" "timeout_ms" 5000 "subnet_id" "bitecho.org/welcome-01"}
         {:mcp-wait-poll-interval-ms 500}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (= 3 @poll-calls))
          (is (= [500 500] @delays))
          (is (true? (get resp "ok")))
          (is (= 1 (count (get resp "events"))))
          (is (= "Arrived on poll 3" (:text (first (get resp "events")))))))

      ;; 5. Standalone `wait` terminates cleanly when timeout_ms elapses with no events
      (let [state-box (atom (:state n))
            poll-calls (atom 0)
            delays (atom [])
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :delay! (fn [ms f] (swap! delays conj ms) (f))
                :poll-relay-once! (fn [_ _ _ _ _ cb] (swap! poll-calls inc) (cb []))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "wait" "timeout_ms" 1200}
         {:mcp-wait-poll-interval-ms 500}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (= 4 @poll-calls))
          (is (= [500 500 200] @delays))
          (is (true? (get resp "ok")))
          (is (true? (get resp "park")))
          (is (empty? (get resp "events")))))

      ;; 6. Zero silent failures: poll exception emits diagnose callback and still returns local inbox
      (let [state-box (atom (:state n))
            diags (atom [])
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :on-diagnose! (fn [d] (swap! diags conj d))
                :poll-relay-once! (fn [_ _ _ _ _ _cb] (throw (ex-info "relay-timeout" {:code 504})))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox"} {}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (is (= 1 (count @diags)))
        (is (= "mcp-standalone-poll-failed" (:reason (first @diags))))
        (is (true? (get @res-box "ok")))))))
