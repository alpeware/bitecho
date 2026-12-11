(ns bitecho.post-gate-matrix-pqc-unwrap-test
  "Strict TDD generative and unit tests for Lumen Matrix v3 findings (1), (2), and (4):
   1. `core/mesh` + `shell/mesh` `unwrap-authenticated-agent-event` accepts rotated v1 `echp1...`
      `:settle-intent` and `:lock-intent` events carrying valid ML-DSA-65 `:principal-proof`
      without overwriting `:payer` with `agent-pub-hex` or mutating signed `:created-epoch`.
   2. `attach-event-principal-proof` (`light_node/core.cljc`) and `payer-write-authorized?`
      (`state_machine.cljc`) use CLJS-safe `(reduce-kv assoc (sorted-map) ...)` and `dissoc`
      `:protocol-version` + `:dac`, enabling full end-to-end `unwrap` -> `state_machine/step`
      finality for `:settle-intent`, `:lock-intent`, `:release-intent`, and `:refund-intent`.
   3. `:query-chain-state` in `core/mesh` + `shell/mesh` accepts valid Bech32m `echp1...`
      principal IDs while rejecting malformed `echp1` strings fail-closed."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.light-node.core :as light-core]
            [bitecho.shell.mesh :as shell-mesh]
            [bitecho.state-machine :as sm]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private dsa-prov (pqc/default-mldsa65-provider))

(defn- make-rotated-identity
  [epoch]
  (let [ed-kp (crypto/generate-keypair)
        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
        mldsa-kp (pqc/mldsa65-keygen dsa-prov)
        mldsa-pk-hex (basalt/bytes->hex (:public-key mldsa-kp))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key mldsa-kp)))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id ed-pub-hex
                           :prev-signer {:signer-alg :ed25519
                                         :signer-pk (:public ed-kp)
                                         :signer-sk (:private ed-kp)}
                           :new-principal-id pid
                           :new-signer {:signer-alg :mldsa65
                                        :signer-pk (:public-key mldsa-kp)
                                        :signer-sk (:private-key mldsa-kp)}
                           :epoch epoch}
                          dsa-prov))]
    {:ed-kp ed-kp
     :ed-pub-hex ed-pub-hex
     :mldsa-kp mldsa-kp
     :mldsa-pk-hex mldsa-pk-hex
     :principal-id pid
     :rotation-record rot-rec}))

(defn- make-light-state
  [id epoch balance]
  (-> (light-core/init-light-state {:pubkey (:ed-pub-hex id)
                                    :principal-id (:principal-id id)
                                    :sig-alg :mldsa65}
                                   {:network-uri "devnet.bitecho.org"})
      (assoc :epoch epoch
             :chain-epoch epoch
             :account {:balance balance :spendable balance :seq 0 :deps []})))

(defn- make-mldsa-opts
  [id]
  {:principal-id (:principal-id id)
   :mldsa65-pk-hex (:mldsa-pk-hex id)
   :mldsa65-privkey-bytes (:private-key (:mldsa-kp id))
   :dsa-provider dsa-prov})

(defn- make-sm-state
  [payer-id receiver-id epoch payer-bal receiver-bal]
  (let [reg (-> (principal/init-rotation-registry)
                (principal/apply-rotation-binding (:rotation-record payer-id) dsa-prov)
                :registry
                (principal/apply-rotation-binding (:rotation-record receiver-id) dsa-prov)
                :registry)]
    {:epoch epoch
     :dsa-provider dsa-prov
     :rotation-registry reg
     :ledger {(:principal-id payer-id) (account/map->AccountState {:balance payer-bal :seq 0 :deps []})
              (:principal-id receiver-id) (account/map->AccountState {:balance receiver-bal :seq 0 :deps []})}
     :escrows {}
     :epoch-settlement-takes {}
     :diagnostics {}}))

(deftest pqc-settle-intent-unwrap-and-state-machine-roundtrip
  (testing "Rotated echp1 :settle-intent unwraps in core/mesh + shell/mesh and settles in state_machine"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          ln-st (make-light-state payer 120 10000)
          cmd-res (light-core/handle-command
                   ln-st
                   {"cmd" "settle-intent"
                    "receiver" (:principal-id receiver)
                    "amount" 500}
                   (:private (:ed-kp payer))
                   (make-mldsa-opts payer))
          env (first (:net-envelopes cmd-res))
          unwrapped-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
          unwrapped-shell (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
          sm0 (make-sm-state payer receiver 120 10000 1000)
          sm1 (:state (sm/handle-event sm0 unwrapped-core))
          sm1-shell (:state (sm/handle-event sm0 unwrapped-shell))]
      (is (true? (get-in cmd-res [:response "ok"])))
      (is (some? unwrapped-core))
      (is (some? unwrapped-shell))
      (is (= (:principal-id payer) (:payer unwrapped-core)))
      (is (= (:principal-id payer) (:payer unwrapped-shell)))
      (is (some? (:protocol-version unwrapped-core)))
      (is (= 9500 (get-in sm1 [:ledger (:principal-id payer) :balance])))
      (is (= 9500 (get-in sm1-shell [:ledger (:principal-id payer) :balance])))
      (is (> (get-in sm1 [:ledger (:principal-id receiver) :balance]) 1000))
      ;; Tampered amount after signing must be rejected by both core/mesh and shell/mesh unwrap
      (let [tampered-ev (assoc (:event env) :amount 999)
            tampered-env (#'light-core/wrap-agent-event tampered-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event tampered-env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event tampered-env {:current-epoch 120 :dsa-provider dsa-prov}))))
      ;; Missing principal-proof on echp1 payer must be rejected fail-closed
      (let [unsigned-ev (dissoc (:event env) :principal-proof)
            unsigned-env (#'light-core/wrap-agent-event unsigned-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event unsigned-env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event unsigned-env {:current-epoch 120 :dsa-provider dsa-prov})))))))

(deftest pqc-lock-release-refund-intent-unwrap-and-state-machine-roundtrip
  (testing "Rotated echp1 :lock-intent -> :release-intent and :lock-intent -> :refund-intent round-trip through unwrap + state_machine"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          ln-st (make-light-state payer 120 10000)
          opts (make-mldsa-opts payer)
          lock-res (light-core/handle-command
                    ln-st
                    {"cmd" "lock-intent"
                     "receiver" (:principal-id receiver)
                     "amount" 400
                     "deliverable" "secret-preimage-1"
                     "expires_epoch" 150}
                    (:private (:ed-kp payer))
                    opts)
          escrow-id (get-in lock-res [:response "escrow_id"])
          lock-env (first (:net-envelopes lock-res))
          u-lock-core (core-mesh/unwrap-authenticated-agent-event lock-env {:current-epoch 120 :dsa-provider dsa-prov})
          u-lock-shell (shell-mesh/unwrap-authenticated-agent-event lock-env {:current-epoch 120 :dsa-provider dsa-prov})
          sm0 (make-sm-state payer receiver 120 10000 1000)
          sm-locked (:state (sm/handle-event sm0 u-lock-core))
          sm-locked-shell (:state (sm/handle-event sm0 u-lock-shell))
          ;; Payer-authorized PQC release
          rel-res (light-core/handle-command
                   (:state lock-res)
                   {"cmd" "release-intent"
                    "escrow_id" escrow-id}
                   (:private (:ed-kp payer))
                   opts)
          rel-env (first (:net-envelopes rel-res))
          u-rel-core (core-mesh/unwrap-authenticated-agent-event rel-env {:current-epoch 125 :dsa-provider dsa-prov})
          u-rel-shell (shell-mesh/unwrap-authenticated-agent-event rel-env {:current-epoch 125 :dsa-provider dsa-prov})
          sm-released (:state (sm/handle-event (assoc sm-locked :epoch 125) u-rel-core))
          sm-released-shell (:state (sm/handle-event (assoc sm-locked-shell :epoch 125) u-rel-shell))
          ;; Timeout PQC refund after expires_epoch
          ref-res (light-core/handle-command
                   (assoc (:state lock-res) :epoch 155)
                   {"cmd" "refund-intent"
                    "escrow_id" escrow-id}
                   (:private (:ed-kp payer))
                   opts)
          ref-env (first (:net-envelopes ref-res))
          u-ref-core (core-mesh/unwrap-authenticated-agent-event ref-env {:current-epoch 155 :dsa-provider dsa-prov})
          u-ref-shell (shell-mesh/unwrap-authenticated-agent-event ref-env {:current-epoch 155 :dsa-provider dsa-prov})
          sm-refunded (:state (sm/handle-event (assoc sm-locked :epoch 155) u-ref-core))
          sm-refunded-shell (:state (sm/handle-event (assoc sm-locked-shell :epoch 155) u-ref-shell))]
      (is (true? (get-in lock-res [:response "ok"])))
      (is (= (:principal-id payer) (:payer u-lock-core)))
      (is (= (:principal-id payer) (:payer u-lock-shell)))
      (is (= 9600 (get-in sm-locked [:ledger (:principal-id payer) :balance])))
      (is (= 9600 (get-in sm-locked-shell [:ledger (:principal-id payer) :balance])))
      (is (= :locked (get-in sm-locked [:escrows escrow-id :status])))
      (is (= :released (get-in sm-released [:escrows escrow-id :status])))
      (is (= :released (get-in sm-released-shell [:escrows escrow-id :status])))
      (is (> (get-in sm-released [:ledger (:principal-id receiver) :balance]) 1000))
      (is (= :refunded (get-in sm-refunded [:escrows escrow-id :status])))
      (is (= :refunded (get-in sm-refunded-shell [:escrows escrow-id :status])))
      (is (= 10000 (get-in sm-refunded [:ledger (:principal-id payer) :balance]))))))

(deftest query-chain-state-accepts-valid-echp1-and-rejects-malformed
  (testing "core/mesh and shell/mesh :query-chain-state accept valid echp1... and reject malformed strings"
    (let [id (make-rotated-identity 100)
          valid-env (#'light-core/wrap-agent-event
                     {:type :query-chain-state :pubkey (:principal-id id)}
                     (:ed-pub-hex id)
                     (:private (:ed-kp id)))
          bad-env (#'light-core/wrap-agent-event
                   {:type :query-chain-state :pubkey "echp1invalidchecksum000000000"}
                   (:ed-pub-hex id)
                   (:private (:ed-kp id)))
          ed-env (#'light-core/wrap-agent-event
                  {:type :query-chain-state :pubkey (:ed-pub-hex id)}
                  (:ed-pub-hex id)
                  (:private (:ed-kp id)))
          u-valid-core (core-mesh/unwrap-authenticated-agent-event valid-env {:current-epoch 120})
          u-valid-shell (shell-mesh/unwrap-authenticated-agent-event valid-env {:current-epoch 120})
          u-ed-core (core-mesh/unwrap-authenticated-agent-event ed-env {:current-epoch 120})
          u-ed-shell (shell-mesh/unwrap-authenticated-agent-event ed-env {:current-epoch 120})]
      (is (= (:principal-id id) (:pubkey u-valid-core)))
      (is (= (:principal-id id) (:pubkey u-valid-shell)))
      (is (= (:ed-pub-hex id) (:pubkey u-ed-core)))
      (is (= (:ed-pub-hex id) (:pubkey u-ed-shell)))
      (is (nil? (core-mesh/unwrap-authenticated-agent-event bad-env {:current-epoch 120})))
      (is (nil? (shell-mesh/unwrap-authenticated-agent-event bad-env {:current-epoch 120}))))))

(deftest prop-pqc-intent-unwrap-and-authorize-invariants
  (testing "test.check: randomized PQC :settle-intent & :lock-intent round-trip with optional :dac & :protocol-version"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          opts (make-mldsa-opts payer)
          res (tc/quick-check
               15
               (prop/for-all
                [amt (gen/choose 10 5000)
                 ep (gen/choose 101 500)
                 ttl (gen/choose 1 100)
                 is-lock? gen/boolean]
                (let [ln-st (make-light-state payer ep 100000)
                      cmd (if is-lock?
                            {"cmd" "lock-intent"
                             "receiver" (:principal-id receiver)
                             "amount" amt
                             "deliverable" (str "d-" amt "-" ep)
                             "expires_epoch" (+ ep ttl)}
                            {"cmd" "settle-intent"
                             "receiver" (:principal-id receiver)
                             "amount" amt})
                      cmd-res (light-core/handle-command ln-st cmd (:private (:ed-kp payer)) opts)
                      env (first (:net-envelopes cmd-res))
                      u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch ep :dsa-provider dsa-prov})
                      u-shell (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch ep :dsa-provider dsa-prov})
                      sm0 (make-sm-state payer receiver ep 100000 0)
                      sm1-core (:state (sm/handle-event sm0 u-core))
                      sm1-shell (:state (sm/handle-event sm0 u-shell))]
                  (and (true? (get-in cmd-res [:response "ok"]))
                       (= (:principal-id payer) (:payer u-core) (:payer u-shell))
                       (= (- 100000 amt)
                          (get-in sm1-core [:ledger (:principal-id payer) :balance])
                          (get-in sm1-shell [:ledger (:principal-id payer) :balance]))))))]
      (is (true? (:result res)) (pr-str res)))))

(deftest self-settle-rejected-across-all-layers-and-no-ech-mint
  (let [payer (make-rotated-identity 100)
        other (make-rotated-identity 100)
        opts (make-mldsa-opts payer)
        ed-only-kp (crypto/generate-keypair)
        ed-only-hex (basalt/bytes->hex (:public ed-only-kp))
        sm-base (assoc (make-sm-state payer other 120 10000 10000)
                       :ledger {(:principal-id payer) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                                ed-only-hex (account/map->AccountState {:balance 10000 :seq 0 :deps []})})
        sm-consensus (assoc sm-base
                            :peers-map {ed-only-hex {:pubkey ed-only-hex}}
                            :pending-receipts []
                            :known-receipt-ids #{})]
    (testing "HIGH-1: echp1 self-settle rejected at exec, both unwraps, state_machine (both modes), and validate-gossiped-receipt?"
      (let [ln-st (make-light-state payer 120 10000)
            exec-res (light-core/handle-command
                      ln-st
                      {"cmd" "settle-intent" "receiver" (:principal-id payer) "amount" 500}
                      (:private (:ed-kp payer))
                      opts)
            signed-ev (#'light-core/attach-event-principal-proof
                       {:type :settle-intent
                        :payer (:principal-id payer)
                        :receiver (:principal-id payer)
                        :amount 500
                        :epoch 120
                        :receipt-id "self-echp1-1"}
                       opts)
            env (#'light-core/wrap-agent-event signed-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
            sm-nc (:state (sm/handle-event sm-base (assoc signed-ev :sender (:ed-pub-hex payer))))
            sm-c (:state (sm/handle-event sm-consensus (assoc signed-ev :sender (:ed-pub-hex payer))))
            rcpt {:receipt-id "self-echp1-1"
                  :type :settle-intent
                  :payer (:principal-id payer)
                  :receiver (:principal-id payer)
                  :amount 500
                  :epoch 120
                  :principal-proof (:principal-proof signed-ev)}]
        (is (false? (get-in exec-res [:response "ok"])))
        (is (= "cannot-settle-self" (get-in exec-res [:response "error"])))
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (= 10000 (get-in sm-nc [:ledger (:principal-id payer) :balance])))
        (is (empty? (:pending-receipts sm-c)))
        (is (false? (#'sm/validate-gossiped-receipt? sm-consensus rcpt)))
        (is (= 10000 (get-in (#'sm/projected-ledger (assoc sm-consensus :pending-receipts [rcpt]))
                             [(:principal-id payer) :balance])))))

    (testing "HIGH-1: unrotated Ed25519 self-settle rejected at exec, both unwraps, state_machine, and validate-gossiped-receipt?"
      (let [ln-ed (-> (light-core/init-light-state {:pubkey ed-only-hex} {:network-uri "devnet.bitecho.org"})
                      (assoc :epoch 120 :chain-epoch 120 :account {:balance 10000 :spendable 10000 :seq 0 :deps []}))
            exec-res (light-core/handle-command
                      ln-ed
                      {"cmd" "settle-intent" "receiver" ed-only-hex "amount" 500}
                      (:private ed-only-kp))
            ev {:type :settle-intent :payer ed-only-hex :receiver ed-only-hex :amount 500 :epoch 120 :receipt-id "self-ed-1"}
            env (#'light-core/wrap-agent-event ev ed-only-hex (:private ed-only-kp))
            sm-nc (:state (sm/handle-event sm-base (assoc ev :sender ed-only-hex)))
            sm-c (:state (sm/handle-event sm-consensus (assoc ev :sender ed-only-hex)))
            rcpt {:receipt-id "self-ed-1" :type :settle-intent :payer ed-only-hex :receiver ed-only-hex :amount 500}]
        (is (false? (get-in exec-res [:response "ok"])))
        (is (= "cannot-settle-self" (get-in exec-res [:response "error"])))
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch 120})))
        (is (= 10000 (get-in sm-nc [:ledger ed-only-hex :balance])))
        (is (empty? (:pending-receipts sm-c)))
        (is (false? (#'sm/validate-gossiped-receipt? sm-consensus rcpt)))))

    (testing "HIGH-1: retired-Ed-alias self-settle (payer=echp1, receiver=own retired Ed hex) rejected across all layers"
      (let [signed-ev (#'light-core/attach-event-principal-proof
                       {:type :settle-intent
                        :payer (:principal-id payer)
                        :receiver (:ed-pub-hex payer)
                        :amount 500
                        :epoch 120
                        :receipt-id "self-alias-1"}
                       opts)
            env (#'light-core/wrap-agent-event signed-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
            sm-nc (:state (sm/handle-event sm-base (assoc signed-ev :sender (:ed-pub-hex payer))))
            sm-c (:state (sm/handle-event sm-consensus (assoc signed-ev :sender (:ed-pub-hex payer))))
            rcpt {:receipt-id "self-alias-1"
                  :type :settle-intent
                  :payer (:principal-id payer)
                  :receiver (:ed-pub-hex payer)
                  :amount 500
                  :epoch 120
                  :principal-proof (:principal-proof signed-ev)}]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (= 10000 (get-in sm-nc [:ledger (:principal-id payer) :balance])))
        (is (empty? (:pending-receipts sm-c)))
        (is (false? (#'sm/validate-gossiped-receipt? sm-consensus rcpt)))))))

(deftest consensus-mode-proof-preserving-and-cross-principal-rewrap
  (let [payer (make-rotated-identity 100)
        receiver (make-rotated-identity 100)
        attacker (make-rotated-identity 100)
        opts (make-mldsa-opts payer)
        sm-c (assoc (make-sm-state payer receiver 120 10000 1000)
                    :peers-map {(:ed-pub-hex payer) {:pubkey (:ed-pub-hex payer)}}
                    :pending-receipts []
                    :known-receipt-ids #{})]
    (testing "LOW-1: consensus-mode PQC settle-intent stages a receipt that peer validate-gossiped-receipt? accepts"
      (let [ln-st (make-light-state payer 120 10000)
            cmd-res (light-core/handle-command
                     ln-st
                     {"cmd" "settle-intent" "receiver" (:principal-id receiver) "amount" 300}
                     (:private (:ed-kp payer))
                     opts)
            env (first (:net-envelopes cmd-res))
            u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
            res (sm/handle-event sm-c u-core)
            staged-rcpt (first (get-in res [:state :pending-receipts]))]
        (is (some? staged-rcpt))
        (is (true? (#'sm/validate-gossiped-receipt? sm-c staged-rcpt)))))

    (testing "LOW-1: cross-principal re-wrap (attacker wraps victim's valid PQC settle) rejected downstream"
      (let [ln-st (make-light-state payer 120 10000)
            cmd-res (light-core/handle-command
                     ln-st
                     {"cmd" "settle-intent" "receiver" (:principal-id receiver) "amount" 300}
                     (:private (:ed-kp payer))
                     opts)
            victim-ev (:event (first (:net-envelopes cmd-res)))
            rewrapped (#'light-core/wrap-agent-event victim-ev (:ed-pub-hex attacker) (:private (:ed-kp attacker)))
            u-rewrapped (core-mesh/unwrap-authenticated-agent-event rewrapped {:current-epoch 120 :dsa-provider dsa-prov})
            res (sm/handle-event sm-c u-rewrapped)]
        (is (empty? (get-in res [:state :pending-receipts])))
        (is (= 10000 (get-in res [:state :ledger (:principal-id payer) :balance])))))

    (testing "MED-1: non-exec v1 :lock-intent without :created-epoch rejected at both unwraps"
      (let [bad-lock (#'light-core/attach-event-principal-proof
                      {:type :lock-intent
                       :escrow-id "e-no-created"
                       :payer (:principal-id payer)
                       :receiver (:principal-id receiver)
                       :amount 200
                       :deliverable-hash (apply str (repeat 64 "a"))
                       :expires-epoch 140
                       :epoch 120
                       :receipt-id "lock:e-no-created"}
                      opts)
            env (#'light-core/wrap-agent-event bad-lock (:ed-pub-hex payer) (:private (:ed-kp payer)))]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))))

    (testing "MED-1: non-exec v1 :settle-intent with extra signed :memo field rejected in consensus mode with counted diagnose"
      (let [extra-ev (#'light-core/attach-event-principal-proof
                      {:type :settle-intent
                       :payer (:principal-id payer)
                       :receiver (:principal-id receiver)
                       :amount 200
                       :epoch 120
                       :memo "unexpected-extra-field"
                       :receipt-id "intent:extra-memo-1"}
                      opts)
            env (#'light-core/wrap-agent-event extra-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
            u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
            res (sm/handle-event sm-c u-core)]
        (is (empty? (get-in res [:state :pending-receipts])))
        (is (pos? (long (get-in res [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))))))
