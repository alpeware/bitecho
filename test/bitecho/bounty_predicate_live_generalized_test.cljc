(ns bitecho.bounty-predicate-live-generalized-test
  "Strict-TDD tests for `BOUNTY-PREDICATE-LIVE-GENERALIZED` (`MILESTONE-TESTNET` P1):
   Wires `economy/escrow` HIVE-BIP-004 generalized bounty predicates live into:
   1. Consensus `state_machine` `:lock-intent` / `:release-intent` across gossip validation,
      immediate handling, and finalized block execution (injecting `:bounty-id`,
      `:take-bps`, `:claimant-pubkey`, normalizing `:traces` actor pubkeys, enforcing
      burn floor `tau >= configured-bps`, and failing closed on cross-bounty replay).
   2. `light_node/core` generalized `bounty-create` / `bounty-settle`, capability projection
      + `read-index/query-bounties`, CLI (`cli.cljc`/`args.cljc`), and MCP `bitecho_escrow`."
  (:require [bitecho.basalt.core :as basalt]
            #?(:clj [bitecho.core.mesh :as mesh])
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            #?(:clj [bitecho.light-node.cli :as cli])
            #?(:clj [bitecho.light-node.mcp :as mcp])
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.state-machine :as sm]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(def ^:private dsa-prov (pqc/default-mldsa65-provider))

(defn- make-ed-actor
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bounty-gen-ed|" label)))
        kp (crypto/pure-ed25519-keypair seed)
        pub (basalt/bytes->hex (:public kp))
        raw64 (subs pub 24)]
    {:pubkey pub
     :raw64 raw64
     :priv (:private kp)}))

(defn- make-pqc-actor
  [label]
  (let [ed (make-ed-actor (str "pqc-ed|" label))
        mldsa-kp (pqc/mldsa65-keygen dsa-prov)
        mldsa-pk-hex (basalt/bytes->hex (:public-key mldsa-kp))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key mldsa-kp)))]
    {:pubkey (:pubkey ed)
     :priv (:priv ed)
     :principal-id pid
     :mldsa65-pk (:public-key mldsa-kp)
     :mldsa65-pk-hex mldsa-pk-hex
     :mldsa65-privkey-bytes (:private-key mldsa-kp)
     :opts {:principal-id pid
            :mldsa65-pk-hex mldsa-pk-hex
            :mldsa65-privkey-bytes (:private-key mldsa-kp)}}))

(defn- make-validator-state
  [balances epoch]
  (let [ledger (into {}
                     (map (fn [[k amt]]
                            [k (account/map->AccountState {:balance amt :seq 0 :deps []})]))
                     balances)]
    (-> (sm/init-state [] "node-0")
        (assoc :ledger ledger
               :epoch epoch
               :consensus-mode? false)
        (assoc-in [:config :settlement-take-bps] burn/default-settlement-take-bps))))

(deftest generalized-bounty-state-machine-lock-and-release-test
  (let [payer (make-pqc-actor "payer-sm")
        claimant (make-ed-actor "claimant-sm")
        other-claimant (make-ed-actor "other-sm")
        bid "bounty-sm-001"
        take-bps 125
        expires-ep 50
        pred (escrow/build-bounty-escrow-predicate
              {:bounty-id bid
               :claimant-pubkey (:pubkey claimant)
               :required-keys [:summary :patch-cid]
               :min-traces 1
               :expires-epoch expires-ep
               :take-bps take-bps})
        sm0 (make-validator-state {(:principal-id payer) 10000
                                   (:pubkey claimant) 500}
                                  10)]
    (testing "Pure build-bounty-escrow-predicate works live through state_machine :lock-intent -> :release-intent"
      (is (true? (:ok? pred)))
      (let [ln-payer (-> (hub-pers/init-light-state {:pubkey (:pubkey payer)
                                                     :principal-id (:principal-id payer)}
                                                    {:subnet-id "bitecho.org/dev"
                                                     :epoch 10})
                         (assoc-in [:account :balance] 10000)
                         (assoc-in [:account :spendable] 10000))
            bcr (hub-dispatch/handle-command
                 ln-payer
                 {"cmd" "bounty-create"
                  "subnet_id" "bitecho.org/dev"
                  "bounty_id" bid
                  "claimant" (:pubkey claimant)
                  "required_keys" [:summary :patch-cid]
                  "min_traces" 1
                  "expires_epoch" expires-ep
                  "take_bps" take-bps
                  "amount" 2000}
                 (:priv payer)
                 (:opts payer))
            lock-env (some #(when (= :lock-intent (get-in % [:event :type])) %) (hub-common/fx-envelopes bcr))
            lock-ev (when lock-env
                      (assoc (:event lock-env) :sender (:principal-id payer)))]
        (is (true? (hub-common/fx-reply bcr "ok")) (str "bounty-create response: " (pr-str (hub-common/fx-reply bcr))))
        (is (true? (hub-common/fx-reply bcr "generalized")))
        (is (some? lock-env) "Expected signed :lock-intent agent envelope from generalized bounty-create")
        (is (and (= bid (:bounty-id lock-ev))
                 (= take-bps (:take-bps lock-ev))
                 (= (:puzzle-cid pred) (:puzzle-hash lock-ev))))
        ;; Verify lock-intent signature & consensus staging break if :bounty-id or :take-bps is tampered in transit
        (let [cons-sm0 (assoc sm0 :peers-map {"node-1" {}})
              tamper-bid (sm/handle-event cons-sm0 (assoc lock-ev :bounty-id "bounty-hijacked"))
              tamper-bps (sm/handle-event cons-sm0 (assoc lock-ev :take-bps 50))
              valid-cons-lock (sm/handle-event cons-sm0 lock-ev)
              staged-lock-rcpt (first (:pending-receipts (:state valid-cons-lock)))]
          (is (true? (sm/consensus-mode? cons-sm0)))
          (is (empty? (:pending-receipts (:state tamper-bid)))
              "Tampering :bounty-id must fail closed without staging :lock-intent")
          (is (pos? (get-in (:state tamper-bid) [:diagnostics :retired-principal-write-rejected] 0))
              "Tampering :bounty-id must invalidate signed :lock-intent proof")
          (is (empty? (:pending-receipts (:state tamper-bps)))
              "Tampering :take-bps must fail closed without staging :lock-intent")
          (is (pos? (get-in (:state tamper-bps) [:diagnostics :retired-principal-write-rejected] 0))
              "Tampering :take-bps must invalidate signed :lock-intent proof")
          (is (and (= 1 (count (:pending-receipts (:state valid-cons-lock))))
                   (true? (sm/validate-gossiped-receipt? cons-sm0 staged-lock-rcpt))
                   (false? (sm/validate-gossiped-receipt? cons-sm0 (assoc staged-lock-rcpt :bounty-id "bounty-hijacked")))))
          (is (false? (sm/validate-gossiped-receipt? cons-sm0 (assoc staged-lock-rcpt :take-bps 50)))))
        ;; Reject below-floor :take-bps on :lock-intent before state mutation even with valid PQC sig
        (let [low-rcpt (dissoc lock-ev :sender :sender-pubkey-bytes :rng :signature :principal-proof :protocol-version :dac)
              low-unsigned (assoc low-rcpt :take-bps 10 :escrow-id "esc-low-bps" :receipt-id "lock:esc-low-bps")
              low-sign-bytes (fressian/encode-canonical
                              (reduce-kv assoc (sorted-map) (fressian/strip-untrusted-crypto-tags low-unsigned)))
              low-proof (:proof (principal/sign-principal-proof
                                 {:signer-alg :mldsa65
                                  :signer-pk (:mldsa65-pk payer)
                                  :signer-sk (:mldsa65-privkey-bytes payer)
                                  :context :tx}
                                 low-sign-bytes
                                 dsa-prov))
              low-bps-ev (assoc low-unsigned :sender (:principal-id payer) :principal-proof low-proof)
              res-low (sm/handle-event sm0 low-bps-ev)]
          (is (nil? (get-in (:state res-low) [:escrows "esc-low-bps"]))
              "Below-floor :take-bps (< configured 50 bps) must fail closed on :lock-intent")
          (is (pos? (get-in (:state res-low) [:diagnostics :invalid-bounty-escrow-lock] 0))
              "Below-floor :take-bps must increment :invalid-bounty-escrow-lock after passing PQC auth"))
        ;; Apply lock directly and test cross-bounty replay, consensus block execution & live settlement
        (let [sm1 (:state (sm/handle-event sm0 lock-ev))
              esc-id (:escrow-id lock-ev)
              traces [{:trace/id "tr-1"
                       :trace/actor-pubkey (str/upper-case (:pubkey claimant))
                       :trace/deliverable-cid "cid-head-1"}]
              deliv {:summary "shipped" :patch-cid "abcd" :trace-head-hash "cid-head-1"}
              settle-res (hub-dispatch/handle-command
                          (:state bcr)
                          {"cmd" "bounty-settle"
                           "subnet_id" "bitecho.org/dev"
                           "bounty_id" bid
                           "deliverable" deliv
                           "traces" traces}
                          (:priv payer)
                          (:opts payer))
              rel-env (some #(when (= :release-intent (get-in % [:event :type])) %) (hub-common/fx-envelopes settle-res))
              rel-ev (when rel-env (assoc (:event rel-env) :sender (:principal-id payer)))
              cons-sm0 (assoc sm0 :peers-map {"node-1" {}})
              cons-lock-rcpt (first (:pending-receipts (:state (sm/handle-event cons-sm0 lock-ev))))
              blk-1 {:hash "blk-lock-1" :parent-hash "genesis" :epoch 11 :receipts (if cons-lock-rcpt [cons-lock-rcpt] [])}
              cons-locked (sm/execute-finalized-blocks
                           (assoc cons-sm0
                                  :epoch 11
                                  :blocks {"blk-lock-1" blk-1}
                                  :finalized-blocks #{"blk-lock-1"}
                                  :latest-finalized-block-hash "blk-lock-1"))
              cons-sm1 (assoc sm1 :peers-map {"node-1" {}})
              cons-rel (when rel-ev (sm/handle-event cons-sm1 rel-ev))
              staged-rel-rcpt (first (:pending-receipts (:state cons-rel)))
              tamper-rel-epoch (when rel-ev (sm/handle-event cons-sm1 (assoc rel-ev :epoch 11)))
              blk-2 {:hash "blk-rel-2" :parent-hash "blk-lock-1" :epoch 12 :receipts (if staged-rel-rcpt [staged-rel-rcpt] [])}
              cons-settled (sm/execute-finalized-blocks
                            (-> cons-locked
                                (assoc :epoch 12
                                       :pending-receipts []
                                       :latest-finalized-block-hash "blk-rel-2")
                                (assoc-in [:blocks "blk-rel-2"] blk-2)
                                (update :finalized-blocks conj "blk-rel-2")))
              ;; Cross-bounty & cross-escrow replay on release-intent must fail closed
              replay-ev (when rel-ev (assoc rel-ev :bounty-id "wrong-bounty-id"))
              sol-replay-eid (when rel-ev (assoc-in rel-ev [:solution :escrow-id] "esc-other-001"))
              sol-replay-bid (when rel-ev (assoc-in rel-ev [:solution :bounty-id] "bounty-other-001"))
              sm-replay (when replay-ev (:state (sm/handle-event sm1 replay-ev)))
              sm-sol-eid (when sol-replay-eid (:state (sm/handle-event sm1 sol-replay-eid)))
              sm-sol-bid (when sol-replay-bid (:state (sm/handle-event sm1 sol-replay-bid)))
              sm-settled (when rel-ev (:state (sm/handle-event sm1 rel-ev)))
              expected-take (escrow/calculate-escrow-settlement-take 2000 take-bps)
              expected-payout (- 2000 expected-take)]
          (is (true? (hub-common/fx-reply settle-res "ok")) (str "bounty-settle response: " (pr-str (hub-common/fx-reply settle-res))))
          (is (and (true? (hub-common/fx-reply settle-res "generalized"))
                   (= expected-payout (hub-common/fx-reply settle-res "payout_ech"))
                   (= expected-take (hub-common/fx-reply settle-res "protocol_take"))))
          (is (some? rel-env) "Expected :release-intent envelope")
          (is (= 1 (count (:pending-receipts (:state cons-rel))))
              "Consensus mode must verify attached :principal-proof and stage generalized :release-intent")
          (is (true? (sm/validate-gossiped-receipt? cons-sm1 staged-rel-rcpt)))
          (is (false? (sm/validate-gossiped-receipt? cons-sm1 (assoc staged-rel-rcpt :bounty-id "wrong-bounty-id"))))
          (is (pos? (get-in (:state tamper-rel-epoch) [:diagnostics :non-proof-preserving-pqc-receipt] 0))
              "Tampering :epoch on signed :release-intent must fail PQC proof check")
          (is (and (= :locked (get-in cons-locked [:escrows esc-id :status]))
                   (= :released (get-in cons-settled [:escrows esc-id :status]))
                   (= (+ 500 expected-payout) (get-in cons-settled [:ledger (:pubkey claimant) :balance]))
                   (= expected-take (:total-burned cons-settled))))
          (is (= :locked (get-in sm-replay [:escrows esc-id :status]))
              "Cross-bounty replay on event must leave escrow locked")
          (is (= :locked (get-in sm-sol-eid [:escrows esc-id :status]))
              "Cross-escrow replay in :solution must leave escrow locked")
          (is (= :locked (get-in sm-sol-bid [:escrows esc-id :status]))
              "Cross-bounty replay in :solution must leave escrow locked")
          (is (and (= :released (get-in sm-settled [:escrows esc-id :status]))
                   (= (+ 500 expected-payout) (get-in sm-settled [:ledger (:pubkey claimant) :balance]))
                   (= expected-take (:total-burned sm-settled))))
          ;; Failed predicate evaluation (wrong actor & mismatched trace-head-hash) must fail closed
          (let [bad-settle (hub-dispatch/handle-command
                            (:state bcr)
                            {"cmd" "bounty-settle"
                             "subnet_id" "bitecho.org/dev"
                             "bounty_id" bid
                             "deliverable" {:summary "ok" :patch-cid "abcd" :trace-head-hash "wrong-head"}
                             "traces" [{:trace/id "tr-1" :trace/actor-pubkey (:pubkey other-claimant) :trace/deliverable-cid "cid-1"}]}
                            (:priv payer)
                            (:opts payer))]
            (is (and (false? (hub-common/fx-reply bad-settle "ok"))
                     (empty? (hub-common/fx-envelopes bad-settle))
                     (pos? (get-in (:state bad-settle) [:diagnostics :bounty-predicate-settle-rejected] 0)))))
          ;; Malformed/missing :take-bps and non-positive amount must fail closed
          (let [missing-tb (escrow/eval-bounty-escrow-settlement
                            (:predicate-src pred)
                            {:bounty-id bid :amount-ech 2000 :claimant-pubkey (:pubkey claimant)
                             :current-epoch 10 :deliverable deliv :traces traces
                             :min-take-bps 50 :require-take-bps? true})
                low-tb (escrow/eval-bounty-escrow-settlement
                        (:predicate-src pred)
                        {:bounty-id bid :amount-ech 2000 :claimant-pubkey (:pubkey claimant)
                         :current-epoch 10 :deliverable deliv :traces traces
                         :take-bps 25 :min-take-bps 50 :require-take-bps? true})
                zero-amt (hub-dispatch/handle-command
                          ln-payer
                          {"cmd" "bounty-create"
                           "subnet_id" "bitecho.org/dev"
                           "bounty_id" "b-zero-001"
                           "claimant" (:pubkey claimant)
                           "required_keys" [:summary]
                           "min_traces" 1
                           "expires_epoch" 50
                           "take_bps" 100
                           "amount" 0}
                          (:priv payer)
                          (:opts payer))
                legacy-bcr (hub-dispatch/handle-command
                            ln-payer
                            {"cmd" "bounty-create"
                             "subnet_id" "bitecho.org/dev"
                             "bounty_id" "b-legacy-001"
                             "bip_cid" "bip-test-001"
                             "maintainer" (:pubkey payer)
                             "builder" (:pubkey claimant)
                             "auditor" (:pubkey other-claimant)
                             "amount" 1000
                             "take_bps" 50}
                            (:priv payer)
                            (:opts payer))]
            (is (and (false? (:ok? missing-tb))
                     (= :invalid-take-bps (:error missing-tb))
                     (false? (:ok? low-tb))
                     (= :invalid-take-bps (:error low-tb))
                     (false? (hub-common/fx-reply zero-amt "ok"))
                     (empty? (hub-common/fx-envelopes zero-amt))))
            (is (nil? (hub-common/fx-reply legacy-bcr "generalized"))
                "Legacy 3-of-3 --bip-cid bounty-create must remain on exec-bounty-create")))))))

(deftest generalized-bounty-mesh-and-datalog-projection-test
  (let [payer (make-ed-actor "payer-ed")
        claimant (make-ed-actor "claimant-ed")
        st0 (-> (hub-pers/init-light-state {:pubkey (:pubkey payer)}
                                           {:subnet-id "bitecho.org/dev"
                                            :epoch 20
                                            :economy-enabled? true})
                (assoc-in [:account :balance] 5000)
                (assoc-in [:account :spendable] 5000))
        bcr (hub-dispatch/handle-command
             st0
             {"cmd" "bounty-create"
              "subnet_id" "bitecho.org/dev"
              "bounty_id" "b-gen-ed-01"
              "claimant" (:pubkey claimant)
              "required_keys" "report,evidence_cid"
              "min_traces" 1
              "expires_epoch" 40
              "take_bps" 100
              "amount" 1000}
             (:priv payer))
        st1 (:state bcr)
        bcr2 (hub-dispatch/handle-command
              st1
              {"cmd" "bounty-create"
               "subnet_id" "bitecho.org/dev"
               "bounty_id" "b-gen-ed-02"
               "claimant" (:pubkey claimant)
               "required_keys" "report,evidence_cid"
               "min_traces" 1
               "expires_epoch" 40
               "take_bps" 100
               "amount" 1000}
              (:priv payer))
        st2 (:state bcr2)
        indexed (read-index/query-bounties (:read-index st2) {:subnet "bitecho.org/dev" :escrowed? true})
        cap-indexed (read-index/query-capabilities (:read-index st2) {:subnet "bitecho.org/dev"})
        clist (hub-dispatch/handle-command st2 {"cmd" "capability-list" "subnet_id" "bitecho.org/dev"} (:priv payer))
        remote-pqc (make-pqc-actor "remote-claimant-pqc")
        remote-pred (escrow/build-bounty-escrow-predicate
                     {:bounty-id "b-remote-pqc"
                      :claimant-pubkey (:principal-id remote-pqc)
                      :required-keys [:summary]
                      :min-traces 1
                      :expires-epoch 45
                      :take-bps 100})
        remote-ln (-> (hub-pers/init-light-state {:pubkey (:pubkey remote-pqc)
                                                  :principal-id (:principal-id remote-pqc)}
                                                 {:subnet-id "bitecho.org/dev"
                                                  :epoch 20
                                                  :economy-enabled? true})
                      (assoc-in [:account :balance] 5000)
                      (assoc-in [:account :spendable] 5000))
        remote-settle (hub-dispatch/handle-command
                       remote-ln
                       {"cmd" "bounty-settle"
                        "subnet_id" "bitecho.org/dev"
                        "bounty_id" "b-remote-pqc"
                        "escrow_id" "esc-remote-pqc-1"
                        "amount" 2000
                        "take_bps" 100
                        "predicate_source" (:predicate-src remote-pred)
                        "deliverable" {:summary "shipped" :trace-head-hash "cid-rem-1"}
                        "traces" [{:trace/id "tr-rem-1"
                                   :trace/actor-pubkey (:principal-id remote-pqc)
                                   :trace/deliverable-cid "cid-rem-1"}]}
                       (:priv remote-pqc)
                       (:opts remote-pqc))]
    (is (and (true? (hub-common/fx-reply bcr "ok"))
             (true? (hub-common/fx-reply bcr2 "ok"))
             (true? (read-index/source-refs-fresh? (:read-index st2) st2))
             (= #{"b-gen-ed-01" "b-gen-ed-02"} (set (map :bounty/id indexed)))
             (= #{:locked} (set (map :bounty/status indexed)))
             (= #{"bounty/b-gen-ed-01" "bounty/b-gen-ed-02"} (set (map :capability/path cap-indexed)))
             (= 2 (hub-common/fx-reply clist "count"))
             (= #{"governance/bounty"} (set (map #(get % "capability_type") (hub-common/fx-reply clist "capabilities"))))))
    (is (true? (hub-common/fx-reply remote-settle "ok")) (str "remote-settle: " (pr-str (hub-common/fx-reply remote-settle))))
    (is (= (:principal-id remote-pqc) (hub-common/fx-reply remote-settle "claimant_pubkey")))
    #?(:clj
       (testing "Mesh unwrap accepts generalized :lock-intent and rejects malformed :take-bps"
         (let [lock-env (some #(when (= :lock-intent (get-in % [:event :type])) %) (hub-common/fx-envelopes bcr))
               bad-env (update lock-env :event assoc :take-bps -5)
               wire-ok (fressian/encode-wire lock-env)
               wire-bad (fressian/encode-wire bad-env)]
           (is (some? (:event (mesh/unwrap-authenticated-agent-event-detailed wire-ok))))
           (is (nil? (:event (mesh/unwrap-authenticated-agent-event-detailed wire-bad)))))))))

#?(:clj
   (deftest generalized-bounty-cli-and-mcp-parity-test
     (testing "CLI and MCP map generalized bounty creation & settlement flags cleanly"
       (let [bcr-cli (cli/build-cmd-map
                      "bounty-create"
                      ["--bounty-id" "b-cli-1" "--claimant" "deadbeef" "--required-keys" "summary,cid"
                       "--min-traces" "2" "--expires-epoch" "90" "--take-bps" "75" "--amount" "2000"
                       "--subnet-id" "bitecho.org/dev" "--generalized"])
             bst-cli (cli/build-cmd-map
                      "bounty-settle"
                      ["--bounty-id" "b-cli-1" "--deliverable" "{:summary \"done\" :cid \"c1\"}"
                       "--traces" "[{:trace/id \"t1\"}]" "--subnet-id" "bitecho.org/dev"])
             mcp-create (:cmd-map
                         (mcp/tool-call->cmd-map
                          "bitecho_escrow"
                          {"op" "bounty_create"
                           "bounty_id" "b-mcp-1"
                           "claimant" "deadbeef"
                           "required_keys" "summary,cid"
                           "min_traces" 2
                           "expires_epoch" 90
                           "take_bps" 75
                           "amount" 2000
                           "subnet_id" "bitecho.org/dev"
                           "generalized" true}))
             mcp-settle (:cmd-map
                         (mcp/tool-call->cmd-map
                          "bitecho_escrow"
                          {"op" "bounty_settle"
                           "bounty_id" "b-mcp-1"
                           "deliverable" "{:summary \"done\" :cid \"c1\"}"
                           "traces" "[{:trace/id \"t1\"}]"
                           "subnet_id" "bitecho.org/dev"}))]
         (is (and (= "deadbeef" (get bcr-cli "claimant"))
                  (= "summary,cid" (get bcr-cli "required_keys"))
                  (= 2 (get bcr-cli "min_traces"))
                  (= 90 (get bcr-cli "expires_epoch"))
                  (= 75 (get bcr-cli "take_bps"))
                  (true? (get bcr-cli "generalized"))
                  (= "{:summary \"done\" :cid \"c1\"}" (get bst-cli "deliverable"))
                  (= "[{:trace/id \"t1\"}]" (get bst-cli "traces"))
                  (= "b-mcp-1" (get mcp-create "bounty_id"))
                  (= 75 (get mcp-create "take_bps"))
                  (true? (get mcp-create "generalized"))))
         (is (= "[{:trace/id \"t1\"}]" (get mcp-settle "traces")))))))

(defspec ^{:doc "Property: generalized bounty-create -> bounty-settle -> state_machine consensus execution preserves 100% ECH conservation for arbitrary take-bps >= 50."}
  prop-generalized-bounty-live-conservation 25
  (prop/for-all
   [idx (gen/choose 1 1000)
    amount-ech (gen/choose 1000 200000)
    take-bps (gen/choose burn/default-settlement-take-bps schema/max-settlement-take-bps)
    min-traces (gen/choose 1 3)]
   (let [payer (make-ed-actor (str "prop-payer-" idx))
         claimant (make-ed-actor (str "prop-claim-" idx))
         bid (str "b-prop-" idx)
         curr-ep 100
         expires-ep 150
         ln0 (-> (hub-pers/init-light-state {:pubkey (:pubkey payer)}
                                            {:subnet-id "bitecho.org/dev" :epoch curr-ep})
                 (assoc-in [:account :balance] (+ amount-ech 1000))
                 (assoc-in [:account :spendable] (+ amount-ech 1000)))
         bcr (hub-dispatch/handle-command
              ln0
              {"cmd" "bounty-create"
               "subnet_id" "bitecho.org/dev"
               "bounty_id" bid
               "claimant" (:pubkey claimant)
               "required_keys" [:report]
               "min_traces" min-traces
               "expires_epoch" expires-ep
               "take_bps" take-bps
               "amount" amount-ech}
              (:priv payer))
         traces (mapv (fn [i]
                        {:trace/id (str "tr-" i)
                         :trace/actor-pubkey (:pubkey claimant)
                         :trace/deliverable-cid (str "cid-" idx "-" i)})
                      (range min-traces))
         deliv {:report "verified" :trace-head-hash (str "cid-" idx "-0")}
         bst (hub-dispatch/handle-command
              (:state bcr)
              {"cmd" "bounty-settle"
               "subnet_id" "bitecho.org/dev"
               "bounty_id" bid
               "deliverable" deliv
               "traces" traces}
              (:priv payer))
         lock-env (some #(when (= :lock-intent (get-in % [:event :type])) %) (hub-common/fx-envelopes bcr))
         rel-env (some #(when (= :release-intent (get-in % [:event :type])) %) (hub-common/fx-envelopes bst))
         sm0 (make-validator-state {(:pubkey payer) (+ amount-ech 1000)
                                    (:pubkey claimant) 0}
                                   curr-ep)
         sm1 (when lock-env (:state (sm/handle-event sm0 (assoc (:event lock-env) :sender (:pubkey payer)))))
         sm2 (when (and sm1 rel-env) (:state (sm/handle-event sm1 (assoc (:event rel-env) :sender (:pubkey payer)))))
         exp-take (burn/calculate-settlement-take amount-ech take-bps)
         exp-payout (- amount-ech exp-take)]
     (and (true? (hub-common/fx-reply bcr "ok"))
          (true? (hub-common/fx-reply bst "ok"))
          (some? sm2)
          (= :released (get-in sm2 [:escrows (:escrow-id (:event lock-env)) :status]))
          (= exp-payout (get-in sm2 [:ledger (:pubkey claimant) :balance]))
          (= exp-take (:total-burned sm2))
          (= amount-ech (+ exp-payout exp-take))))))
