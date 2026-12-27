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
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.mesh :as shell-mesh]
            [bitecho.state-machine :as sm]
            [clojure.string :as str]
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
  (-> (hub-pers/init-light-state {:pubkey (:ed-pub-hex id)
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
   :mldsa65-signer {:signer-alg :mldsa65
                    :signer-pk (:public-key (:mldsa-kp id))
                    :signer-sk (:private-key (:mldsa-kp id))
                    :principal-id (:principal-id id)}
   :envelope-v2-emit? true
   :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
   :dsa-provider dsa-prov})

(defn- env-inner-event
  [env]
  (or (get-in env [:body :payload :event]) (:event env)))

(defn- wrap-id-v2
  [ev id]
  (core-mesh/wrap-agent-event ev (:ed-pub-hex id) (:private (:ed-kp id)) nil (make-mldsa-opts id)))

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
          cmd-res (hub-dispatch/handle-command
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
      (let [tampered-ev (assoc (env-inner-event env) :amount 999)
            tampered-env (wrap-id-v2 tampered-ev payer)]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event tampered-env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event tampered-env {:current-epoch 120 :dsa-provider dsa-prov}))))
      ;; Missing principal-proof on echp1 payer must be rejected fail-closed
      (let [unsigned-ev (dissoc (env-inner-event env) :principal-proof)
            unsigned-env (wrap-id-v2 unsigned-ev payer)]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event unsigned-env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event unsigned-env {:current-epoch 120 :dsa-provider dsa-prov})))))))

(deftest pqc-lock-release-refund-intent-unwrap-and-state-machine-roundtrip
  (testing "Rotated echp1 :lock-intent -> :release-intent and :lock-intent -> :refund-intent round-trip through unwrap + state_machine"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          ln-st (make-light-state payer 120 10000)
          opts (make-mldsa-opts payer)
          lock-res (hub-dispatch/handle-command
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
          rel-res (hub-dispatch/handle-command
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
          ref-res (hub-dispatch/handle-command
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
          valid-env (wrap-id-v2
                     {:type :query-chain-state :pubkey (:principal-id id)}
                     id)
          bad-env (wrap-id-v2
                   {:type :query-chain-state :pubkey "echp1invalidchecksum000000000"}
                   id)
          ed-env (wrap-id-v2
                  {:type :query-chain-state :pubkey (:ed-pub-hex id)}
                  id)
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
                      cmd-res (hub-dispatch/handle-command ln-st cmd (:private (:ed-kp payer)) opts)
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
            exec-res (hub-dispatch/handle-command
                      ln-st
                      {"cmd" "settle-intent" "receiver" (:principal-id payer) "amount" 500}
                      (:private (:ed-kp payer))
                      opts)
            signed-ev (#'hub-econ/attach-event-principal-proof
                       {:type :settle-intent
                        :payer (:principal-id payer)
                        :receiver (:principal-id payer)
                        :amount 500
                        :epoch 120
                        :receipt-id "self-echp1-1"}
                       opts)
            env (#'hub-common/wrap-agent-event signed-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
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
      (let [ln-ed (-> (hub-pers/init-light-state {:pubkey ed-only-hex} {:network-uri "devnet.bitecho.org"})
                      (assoc :epoch 120 :chain-epoch 120 :account {:balance 10000 :spendable 10000 :seq 0 :deps []}))
            exec-res (hub-dispatch/handle-command
                      ln-ed
                      {"cmd" "settle-intent" "receiver" ed-only-hex "amount" 500}
                      (:private ed-only-kp))
            ev {:type :settle-intent :payer ed-only-hex :receiver ed-only-hex :amount 500 :epoch 120 :receipt-id "self-ed-1"}
            env (#'hub-common/wrap-agent-event ev ed-only-hex (:private ed-only-kp))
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
      (let [signed-ev (#'hub-econ/attach-event-principal-proof
                       {:type :settle-intent
                        :payer (:principal-id payer)
                        :receiver (:ed-pub-hex payer)
                        :amount 500
                        :epoch 120
                        :receipt-id "self-alias-1"}
                       opts)
            env (#'hub-common/wrap-agent-event signed-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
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
            cmd-res (hub-dispatch/handle-command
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
            cmd-res (hub-dispatch/handle-command
                     ln-st
                     {"cmd" "settle-intent" "receiver" (:principal-id receiver) "amount" 300}
                     (:private (:ed-kp payer))
                     opts)
            victim-ev (env-inner-event (first (:net-envelopes cmd-res)))
            rewrapped (wrap-id-v2 victim-ev attacker)
            u-rewrapped (core-mesh/unwrap-authenticated-agent-event rewrapped {:current-epoch 120 :dsa-provider dsa-prov})
            res (sm/handle-event sm-c u-rewrapped)]
        (is (empty? (get-in res [:state :pending-receipts])))
        (is (= 10000 (get-in res [:state :ledger (:principal-id payer) :balance])))))

    (testing "MED-1: non-exec v1 :lock-intent without :created-epoch rejected at both unwraps"
      (let [bad-lock (#'hub-econ/attach-event-principal-proof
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
            env (wrap-id-v2 bad-lock payer)]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (shell-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))))

    (testing "MED-1: non-exec v1 :settle-intent with extra signed :memo field rejected in consensus mode with counted diagnose"
      (let [extra-ev (#'hub-econ/attach-event-principal-proof
                      {:type :settle-intent
                       :payer (:principal-id payer)
                       :receiver (:principal-id receiver)
                       :amount 200
                       :epoch 120
                       :memo "unexpected-extra-field"
                       :receipt-id "intent:extra-memo-1"}
                      opts)
            env (wrap-id-v2 extra-ev payer)
            u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
            res (sm/handle-event sm-c u-core)]
        (is (empty? (get-in res [:state :pending-receipts])))
        (is (pos? (long (get-in res [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))))))

(deftest fold39-residuals-prestaging-bounty-events-and-sequential-credit
  (testing "Fold 39 Residual 1: v1 :release-intent and :refund-intent with extra signed :memo rejected BEFORE stage-receipt with counted :non-proof-preserving-pqc-receipt"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          opts (make-mldsa-opts payer)
          recv-opts (make-mldsa-opts receiver)
          eid "escrow-prestage-1"
          sm-c (assoc (make-sm-state payer receiver 120 10000 1000)
                      :peers-map {(:ed-pub-hex payer) {:pubkey (:ed-pub-hex payer)}}
                      :pending-receipts []
                      :known-receipt-ids #{}
                      :escrows {eid {:escrow-id eid
                                     :payer (:principal-id payer)
                                     :receiver (:principal-id receiver)
                                     :amount 500
                                     :deliverable-hash (apply str (repeat 64 "a"))
                                     :created-epoch 110
                                     :expires-epoch 130
                                     :status :locked}})
          extra-rel (#'hub-econ/attach-event-principal-proof
                     {:type :release-intent
                      :escrow-id eid
                      :epoch 120
                      :memo "unexpected-release-memo"
                      :receipt-id (str "release:" eid)}
                     opts)
          rel-env (wrap-id-v2 extra-rel payer)
          u-rel (core-mesh/unwrap-authenticated-agent-event rel-env {:current-epoch 120 :dsa-provider dsa-prov})
          res-rel (sm/handle-event sm-c u-rel)
          extra-ref (#'hub-econ/attach-event-principal-proof
                     {:type :refund-intent
                      :escrow-id eid
                      :epoch 120
                      :memo "unexpected-refund-memo"
                      :receipt-id (str "refund:" eid)}
                     recv-opts)
          ref-env (wrap-id-v2 extra-ref receiver)
          u-ref (core-mesh/unwrap-authenticated-agent-event ref-env {:current-epoch 120 :dsa-provider dsa-prov})
          res-ref (sm/handle-event sm-c u-ref)]
      (is (empty? (get-in res-rel [:state :pending-receipts])))
      (is (= 1 (long (get-in res-rel [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))
      (is (empty? (get-in res-ref [:state :pending-receipts])))
      (is (= 1 (long (get-in res-ref [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))))

  (testing "Fold 39 Residual 2: light_node exec-bounty-create & exec-bounty-settle emit signed :bounty-create/:bounty-settle agent envelopes accepted by core/mesh, shell/mesh, and state_machine consensus staging -> execution"
    (let [maint (make-rotated-identity 100)
          builder (make-rotated-identity 100)
          auditor (make-rotated-identity 100)
          opts (make-mldsa-opts maint)
          ln-st (make-light-state maint 120 10000)
          bc-res (hub-dispatch/handle-command
                  ln-st
                  {"cmd" "bounty-create"
                   "bounty_id" "b-fold39-1"
                   "gross_amount" 2000
                   "target_bip_cid" "bip-fold39"}
                  (:private (:ed-kp maint))
                  opts)
          bc-env (some #(when (= :bounty-create (:type (env-inner-event %))) %) (:net-envelopes bc-res))
          u-bc-core (core-mesh/unwrap-authenticated-agent-event bc-env {:current-epoch 120 :dsa-provider dsa-prov})
          u-bc-shell (shell-mesh/unwrap-authenticated-agent-event bc-env {:current-epoch 120 :dsa-provider dsa-prov})
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record builder) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record auditor) dsa-prov)
                  :registry)
          sm-c {:epoch 120
                :dsa-provider dsa-prov
                :rotation-registry reg
                :peers-map {(:ed-pub-hex maint) {:pubkey (:ed-pub-hex maint)}}
                :ledger {(:principal-id maint) (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
                :bounty-escrows {}
                :pending-receipts []
                :known-receipt-ids #{}
                :epoch-settlement-takes {}
                :diagnostics {}}
          sm-staged-bc (sm/handle-event sm-c u-bc-core)
          bc-staged-rcpt (first (get-in sm-staged-bc [:state :pending-receipts]))
          sm-after-bc (-> (:state sm-staged-bc)
                          (assoc :blocks {"blk-1" {:epoch 121 :hash "blk-1" :parent-hash "genesis" :payload [bc-staged-rcpt]}}
                                 :finalized-blocks #{"blk-1"}
                                 :executed-finalized-blocks #{}
                                 :last-executed-finalized-epoch 120
                                 :latest-finalized-block-hash "blk-1"
                                 :epoch 121
                                 :pending-receipts [])
                          (sm/execute-finalized-blocks))
          bs-res (hub-dispatch/handle-command
                  (:state bc-res)
                  {"cmd" "bounty-settle"
                   "bounty_id" "b-fold39-1"
                   "patch_cid" (apply str (repeat 64 "e"))
                   "builder" (:principal-id builder)
                   "auditor" (:principal-id auditor)}
                  (:private (:ed-kp maint))
                  opts)
          bs-env (some #(when (= :bounty-settle (:type (env-inner-event %))) %) (:net-envelopes bs-res))
          u-bs-core (core-mesh/unwrap-authenticated-agent-event bs-env {:current-epoch 121 :dsa-provider dsa-prov})
          u-bs-shell (shell-mesh/unwrap-authenticated-agent-event bs-env {:current-epoch 121 :dsa-provider dsa-prov})
          sm-staged-bs (sm/handle-event sm-after-bc u-bs-core)
          bs-staged-rcpt (first (get-in sm-staged-bs [:state :pending-receipts]))
          sm-final (-> (:state sm-staged-bs)
                       (assoc-in [:blocks "blk-2"] {:epoch 122 :hash "blk-2" :parent-hash "blk-1" :payload [bs-staged-rcpt]})
                       (update :finalized-blocks conj "blk-2")
                       (assoc :latest-finalized-block-hash "blk-2"
                              :epoch 122
                              :pending-receipts [])
                       (sm/execute-finalized-blocks))]
      (is (some? bc-env) "exec-bounty-create must emit signed :bounty-create agent envelope")
      (is (= (:principal-id maint) (:maintainer-pubkey u-bc-core)))
      (is (= (:principal-id maint) (:maintainer-pubkey u-bc-shell)))
      (is (some? bc-staged-rcpt))
      (is (true? (#'sm/validate-gossiped-receipt? sm-c bc-staged-rcpt)))
      (is (= 8000 (get-in sm-after-bc [:ledger (:principal-id maint) :balance])))
      (is (some? bs-env) "exec-bounty-settle must emit signed :bounty-settle agent envelope")
      (is (= (:principal-id maint) (:maintainer-pubkey u-bs-core)))
      (is (= (:principal-id maint) (:maintainer-pubkey u-bs-shell)))
      (is (some? bs-staged-rcpt))
      (is (true? (#'sm/validate-gossiped-receipt? sm-after-bc bs-staged-rcpt)))
      (is (= :settled (get-in sm-final [:bounty-escrows "b-fold39-1" :status])))
      (is (pos? (long (get-in sm-final [:ledger (:principal-id builder) :balance] 0))))
      (is (pos? (long (get-in sm-final [:ledger (:principal-id auditor) :balance] 0))))))

  (testing "Fold 39 Residual 3: :bounty-settle rejects resolved-alias Sybil builder==auditor in validate-gossiped-receipt? and updates ledger sequentially without losing builder_net"
    (let [maint (make-rotated-identity 100)
          same-party (make-rotated-identity 100)
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record same-party) dsa-prov)
                  :registry)
          base-st {:epoch 120
                   :dsa-provider dsa-prov
                   :rotation-registry reg
                   :ledger {(:principal-id maint) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                            (:principal-id same-party) (account/map->AccountState {:balance 100 :seq 0 :deps []})}
                   :bounty-escrows {"b-seq-1" {:bounty-id "b-seq-1"
                                               :maintainer-pubkey (:principal-id maint)
                                               :subnet-id "devnet.bitecho.org"
                                               :gross-amount 1000
                                               :take-bps 50
                                               :builder-bps 8450
                                               :protocol-take 5
                                               :builder-net 845
                                               :auditor-net 150
                                               :created-epoch 119
                                               :status :locked}}
                   :blocks {"blk-s" {:epoch 121
                                     :hash "blk-s"
                                     :parent-hash "genesis"
                                     :payload [{:receipt-id "bs-alias-1"
                                                :type :bounty-settle
                                                :bounty-id "b-seq-1"
                                                :maintainer-pubkey (:principal-id maint)
                                                :builder-pubkey (:principal-id same-party)
                                                :auditor-pubkey (:ed-pub-hex same-party)
                                                :epoch 120}]}}
                   :finalized-blocks #{"blk-s"}
                   :executed-finalized-blocks #{}
                   :last-executed-finalized-epoch 120
                   :latest-finalized-block-hash "blk-s"
                   :epoch-settlement-takes {}}
          signed-sybil (#'hub-econ/attach-event-principal-proof
                        {:receipt-id "bs-alias-2"
                         :type :bounty-settle
                         :bounty-id "b-seq-1"
                         :maintainer-pubkey (:principal-id maint)
                         :builder-pubkey (:principal-id same-party)
                         :auditor-pubkey (:ed-pub-hex same-party)
                         :claim {:bounty-id "b-seq-1"
                                 :patch-bundle-cid (apply str (repeat 64 "c"))
                                 :reproducible-sha256 (apply str (repeat 64 "d"))
                                 :maintainer-direct-settle? true
                                 :builder {:pubkey (:principal-id same-party)}
                                 :auditor {:pubkey (:ed-pub-hex same-party)
                                           :tests-passed? true
                                           :lint-clean? true
                                           :reproducible-sha256 (apply str (repeat 64 "d"))}
                                 :maintainer {:pubkey (:principal-id maint)
                                              :signature "00"}}
                         :epoch 120}
                        (make-mldsa-opts maint))
          exec-st (sm/execute-finalized-blocks base-st)]
      (is (false? (#'sm/validate-gossiped-receipt? base-st signed-sybil))
          "validate-gossiped-receipt? must reject builder/auditor that resolve to the same principal")
      (is (= (+ 100 845 150) (get-in exec-st [:ledger (:principal-id same-party) :balance]))
          "execute-finalized-blocks :bounty-settle sequential ledger update must never overwrite builder payout with auditor payout")))

  (testing "Vector r1 HIGH-1: unauthorized attacker cannot settle another maintainer's locked bounty (consensus & non-consensus)"
    (let [maint (make-rotated-identity 100)
          attacker (make-rotated-identity 100)
          builder (make-rotated-identity 100)
          auditor (make-rotated-identity 100)
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record attacker) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record builder) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record auditor) dsa-prov)
                  :registry)
          locked-bounty {"b-owned-1" {:bounty-id "b-owned-1"
                                      :maintainer-pubkey (:principal-id maint)
                                      :subnet-id "devnet.bitecho.org"
                                      :gross-amount 1000
                                      :take-bps 50
                                      :builder-bps 8450
                                      :protocol-take 5
                                      :builder-net 845
                                      :auditor-net 150
                                      :created-epoch 119
                                      :status :locked}}
          attacker-ev (#'hub-econ/attach-event-principal-proof
                       {:type :bounty-settle
                        :receipt-id "bs-hijack-1"
                        :bounty-id "b-owned-1"
                        :maintainer-pubkey (:principal-id attacker)
                        :builder-pubkey (:principal-id builder)
                        :auditor-pubkey (:principal-id auditor)
                        :claim {:bounty-id "b-owned-1"
                                :patch-bundle-cid (apply str (repeat 64 "a"))
                                :reproducible-sha256 (apply str (repeat 64 "b"))
                                :maintainer-direct-settle? true
                                :builder {:pubkey (:principal-id builder)}
                                :auditor {:pubkey (:principal-id auditor)
                                          :tests-passed? true
                                          :lint-clean? true
                                          :reproducible-sha256 (apply str (repeat 64 "b"))}
                                :maintainer {:pubkey (:principal-id attacker)
                                             :signature "00"}}
                        :epoch 120}
                       (make-mldsa-opts attacker))
          st-noncons {:epoch 120
                      :dsa-provider dsa-prov
                      :rotation-registry reg
                      :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})
                               (:principal-id attacker) (account/map->AccountState {:balance 5000 :seq 0 :deps []})}
                      :bounty-escrows locked-bounty
                      :diagnostics {}}
          st-cons (assoc st-noncons
                         :peers-map {(:ed-pub-hex maint) {:pubkey (:ed-pub-hex maint)}}
                         :pending-receipts []
                         :known-receipt-ids #{})
          res-noncons (sm/handle-event st-noncons attacker-ev)
          res-cons (sm/handle-event st-cons attacker-ev)]
      (is (false? (#'sm/validate-gossiped-receipt? st-noncons attacker-ev)))
      (is (= :locked (get-in res-noncons [:state :bounty-escrows "b-owned-1" :status])))
      (is (= 0 (long (get-in res-noncons [:state :ledger (:principal-id builder) :balance] 0))))
      (is (empty? (get-in res-cons [:state :pending-receipts])))
      (is (= 1 (long (get-in res-cons [:state :diagnostics :invalid-bounty-settle] 0))))))

  (testing "Axiom r2 1M: ech1 vs SPKI unrotated alias & uppercase ECHP1 vs echp1 canonicalized before compare and credit across all paths"
    (let [maint (make-rotated-identity 100)
          same-party (make-rotated-identity 100)
          other-party (make-rotated-identity 100)
          ed-alias-kp (crypto/generate-keypair)
          ed-alias-spki (basalt/bytes->hex (:public ed-alias-kp))
          ed-alias-ech1 (:bech32m (principal/normalize-id ed-alias-spki {:allow-v0? true}))
          ed-maint-kp (crypto/generate-keypair)
          ed-maint-spki (basalt/bytes->hex (:public ed-maint-kp))
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record same-party) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record other-party) dsa-prov)
                  :registry)
          locked-v0 {"b-alias-v0" {:bounty-id "b-alias-v0"
                                   :maintainer-pubkey ed-maint-spki
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          locked-v1 {"b-alias-v1" {:bounty-id "b-alias-v1"
                                   :maintainer-pubkey (:principal-id maint)
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          mk-claim (fn [bid b a m]
                     {:bounty-id bid
                      :patch-bundle-cid (apply str (repeat 64 "a"))
                      :reproducible-sha256 (apply str (repeat 64 "b"))
                      :maintainer-direct-settle? true
                      :builder {:pubkey b}
                      :auditor {:pubkey a :tests-passed? true :lint-clean? true :reproducible-sha256 (apply str (repeat 64 "b"))}
                      :maintainer {:pubkey m :signature (basalt/bytes->hex (crypto/sign-canonical (:private ed-maint-kp) (gov/canonical-bounty-claim-payload bid (apply str (repeat 64 "a")) (apply str (repeat 64 "b")))))}})
          ;; 1. Unrotated ech1 vs 88-hex SPKI same key
          ev-ech1-spki-raw {:type :bounty-settle
                            :receipt-id "bs-ech1-spki"
                            :bounty-id "b-alias-v0"
                            :maintainer-pubkey ed-maint-spki
                            :builder-pubkey ed-alias-ech1
                            :auditor-pubkey ed-alias-spki
                            :claim (mk-claim "b-alias-v0" ed-alias-ech1 ed-alias-spki ed-maint-spki)
                            :epoch 120}
          ev-ech1-spki (assoc ev-ech1-spki-raw
                              :signature (basalt/bytes->hex (crypto/sign (:private ed-maint-kp) (fressian/encode-canonical ev-ech1-spki-raw))))
          env-ech1-spki (#'hub-common/wrap-agent-event ev-ech1-spki ed-maint-spki (:private ed-maint-kp))
          st-v0 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {ed-maint-spki (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v0
                 :diagnostics {}}
          st-v0-cons (assoc st-v0
                            :peers-map {ed-maint-spki {:pubkey ed-maint-spki}}
                            :pending-receipts []
                            :known-receipt-ids #{})
          res-v0-noncons (sm/handle-event st-v0 ev-ech1-spki)
          res-v0-cons (sm/handle-event st-v0-cons ev-ech1-spki)
          gov-v0 (assoc (gov/init-governance-state) :bounties {["devnet.bitecho.org" "b-alias-v0"] (assoc (get locked-v0 "b-alias-v0") :status :locked)
                                                               "b-alias-v0" (assoc (get locked-v0 "b-alias-v0") :status :locked)})
          gov-res-v0 (gov/settle-bounty-escrow gov-v0 "devnet.bitecho.org" "b-alias-v0" (:claim ev-ech1-spki))
          ;; 2. Uppercase ECHP1 vs lowercase echp1 same key
          upper-pid (str/upper-case (:principal-id same-party))
          ev-upper-v1 (#'hub-econ/attach-event-principal-proof
                       {:type :bounty-settle
                        :receipt-id "bs-upper-v1"
                        :bounty-id "b-alias-v1"
                        :maintainer-pubkey (:principal-id maint)
                        :builder-pubkey upper-pid
                        :auditor-pubkey (:principal-id same-party)
                        :claim (mk-claim "b-alias-v1" upper-pid (:principal-id same-party) (:principal-id maint))
                        :epoch 120}
                       (make-mldsa-opts maint))
          env-upper-v1 (#'hub-common/wrap-agent-event ev-upper-v1 (:ed-pub-hex maint) (:private (:ed-kp maint)))
          st-v1 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v1
                 :diagnostics {}}
          st-v1-cons (assoc st-v1
                            :peers-map {(:ed-pub-hex maint) {:pubkey (:ed-pub-hex maint)}}
                            :pending-receipts []
                            :known-receipt-ids #{})
          res-v1-noncons (sm/handle-event st-v1 ev-upper-v1)
          res-v1-cons (sm/handle-event st-v1-cons ev-upper-v1)
          gov-v1 (assoc (gov/init-governance-state)
                        :bounties {["devnet.bitecho.org" "b-alias-v1"] {:bounty-id "b-alias-v1" :maintainer-pubkey (:principal-id maint) :status :locked :builder-net 845 :auditor-net 150 :protocol-take 5}
                                   "b-alias-v1" {:bounty-id "b-alias-v1" :maintainer-pubkey (:principal-id maint) :status :locked :builder-net 845 :auditor-net 150 :protocol-take 5}})
          gov-res-v1 (gov/settle-bounty-escrow gov-v1 "devnet.bitecho.org" "b-alias-v1"
                                               (assoc (:claim ev-upper-v1) :maintainer {:pubkey ed-maint-spki :signature (get-in (:claim ev-ech1-spki) [:maintainer :signature])}))
          ;; 3. Unsigned :bounty-settle with uppercase ECHP1 maintainer must NEVER bypass PQC check
          ev-upper-unsigned {:type :bounty-settle
                             :receipt-id "bs-upper-unsigned"
                             :bounty-id "b-alias-v1"
                             :maintainer-pubkey (str/upper-case (:principal-id maint))
                             :builder-pubkey (:principal-id same-party)
                             :auditor-pubkey (:principal-id other-party)
                             :claim (mk-claim "b-alias-v1" (:principal-id same-party) (:principal-id other-party) (:principal-id maint))
                             :epoch 120}
          ;; 4. Finalized execution: uppercase non-canonical ECHP1 fails closed; canonical maintainer + ech1 builder credits canonical SPKI ledger key
          exec-upper-reject-st (-> st-v1
                                   (assoc :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                                          :blocks {"blk-u" {:epoch 121
                                                            :hash "blk-u"
                                                            :parent-hash "genesis"
                                                            :payload [{:receipt-id "bs-upper-reject"
                                                                       :type :bounty-settle
                                                                       :bounty-id "b-alias-v1"
                                                                       :maintainer-pubkey (str/upper-case (:principal-id maint))
                                                                       :builder-pubkey ed-alias-ech1
                                                                       :auditor-pubkey (:principal-id other-party)
                                                                       :epoch 121}]}}
                                          :finalized-blocks #{"blk-u"}
                                          :executed-finalized-blocks #{}
                                          :last-executed-finalized-epoch 120
                                          :latest-finalized-block-hash "blk-u"
                                          :epoch 121
                                          :epoch-settlement-takes {})
                                   (sm/execute-finalized-blocks))
          exec-canon-st (-> st-v1
                            (assoc :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                                   :blocks {"blk-c" {:epoch 121
                                                     :hash "blk-c"
                                                     :parent-hash "genesis"
                                                     :payload [{:receipt-id "bs-canon-credit"
                                                                :type :bounty-settle
                                                                :bounty-id "b-alias-v1"
                                                                :maintainer-pubkey (:principal-id maint)
                                                                :builder-pubkey ed-alias-ech1
                                                                :auditor-pubkey (:principal-id other-party)
                                                                :epoch 121}]}}
                                   :finalized-blocks #{"blk-c"}
                                   :executed-finalized-blocks #{}
                                   :last-executed-finalized-epoch 120
                                   :latest-finalized-block-hash "blk-c"
                                   :epoch 121
                                   :epoch-settlement-takes {})
                            (sm/execute-finalized-blocks))]
      ;; Check ech1 vs SPKI rejection across ALL paths
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-ech1-spki {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (shell-mesh/unwrap-authenticated-agent-event env-ech1-spki {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (false? (#'sm/validate-gossiped-receipt? st-v0 ev-ech1-spki)))
      (is (= :locked (get-in res-v0-noncons [:state :bounty-escrows "b-alias-v0" :status])))
      (is (nil? (get-in res-v0-noncons [:state :ledger ed-alias-ech1])))
      (is (nil? (get-in res-v0-noncons [:state :ledger ed-alias-spki])))
      (is (empty? (get-in res-v0-cons [:state :pending-receipts])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-v0)))
      ;; Check uppercase ECHP1 vs lowercase echp1 rejection across ALL paths
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-upper-v1 {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (shell-mesh/unwrap-authenticated-agent-event env-upper-v1 {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (false? (#'sm/validate-gossiped-receipt? st-v1 ev-upper-v1)))
      (is (= :locked (get-in res-v1-noncons [:state :bounty-escrows "b-alias-v1" :status])))
      (is (nil? (get-in res-v1-noncons [:state :ledger upper-pid])))
      (is (nil? (get-in res-v1-noncons [:state :ledger (:principal-id same-party)])))
      (is (empty? (get-in res-v1-cons [:state :pending-receipts])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-v1)))
      ;; Uppercase ECHP1 unsigned NEVER exempt from PQC check
      (is (false? (#'sm/validate-gossiped-receipt? st-v1 ev-upper-unsigned)))
      ;; Uppercase ECHP1 fails closed in finalized execution too
      (is (= :locked (get-in exec-upper-reject-st [:bounty-escrows "b-alias-v1" :status])))
      (is (nil? (get-in exec-upper-reject-st [:ledger ed-alias-spki])))
      ;; Finalized block execution canonicalizes ech1 -> SPKI before credit
      (is (= :settled (get-in exec-canon-st [:bounty-escrows "b-alias-v1" :status])))
      (is (nil? (get-in exec-canon-st [:ledger ed-alias-ech1])))
      (is (= 845 (get-in exec-canon-st [:ledger ed-alias-spki :balance])))))

  (testing "Axiom r3 1M: SPKI + ed-derived echp1 alias collusion and maintainer self-deal rejected via alias-set distinctness across all paths"
    (let [maint (make-rotated-identity 100)
          other-a (make-rotated-identity 100)
          other-b (make-rotated-identity 100)
          ed-alias-kp (crypto/generate-keypair)
          ed-alias-spki (basalt/bytes->hex (:public ed-alias-kp))
          ed-alias-pid (:principal-id (principal/derive-principal-id :ed25519 ed-alias-spki))
          ed-maint-kp (crypto/generate-keypair)
          ed-maint-spki (basalt/bytes->hex (:public ed-maint-kp))
          ed-maint-pid (:principal-id (principal/derive-principal-id :ed25519 ed-maint-spki))
          maint-pre-ed-pid (:principal-id (principal/derive-principal-id :ed25519 (:ed-pub-hex maint)))
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record other-a) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record other-b) dsa-prov)
                  :registry)
          locked-v0 {"b-edpid-v0" {:bounty-id "b-edpid-v0"
                                   :maintainer-pubkey ed-maint-spki
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          locked-v1 {"b-edpid-v1" {:bounty-id "b-edpid-v1"
                                   :maintainer-pubkey (:principal-id maint)
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          mk-ed-claim (fn [bid b a m]
                        {:bounty-id bid
                         :patch-bundle-cid (apply str (repeat 64 "a"))
                         :reproducible-sha256 (apply str (repeat 64 "b"))
                         :maintainer-direct-settle? true
                         :builder {:pubkey b}
                         :auditor {:pubkey a :tests-passed? true :lint-clean? true :reproducible-sha256 (apply str (repeat 64 "b"))}
                         :maintainer {:pubkey m :signature (basalt/bytes->hex (crypto/sign-canonical (:private ed-maint-kp) (gov/canonical-bounty-claim-payload bid (apply str (repeat 64 "a")) (apply str (repeat 64 "b")))))}})
          ;; 1. Unrotated SPKI builder + ed-derived echp1 auditor
          ev-spki-edpid-raw {:type :bounty-settle
                             :receipt-id "bs-spki-edpid"
                             :bounty-id "b-edpid-v0"
                             :maintainer-pubkey ed-maint-spki
                             :builder-pubkey ed-alias-spki
                             :auditor-pubkey ed-alias-pid
                             :claim (mk-ed-claim "b-edpid-v0" ed-alias-spki ed-alias-pid ed-maint-spki)
                             :epoch 120}
          ev-spki-edpid (assoc ev-spki-edpid-raw
                               :signature (basalt/bytes->hex (crypto/sign (:private ed-maint-kp) (fressian/encode-canonical ev-spki-edpid-raw))))
          env-spki-edpid (#'hub-common/wrap-agent-event ev-spki-edpid ed-maint-spki (:private ed-maint-kp))
          st-v0 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {ed-maint-spki (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v0
                 :diagnostics {}}
          st-v0-cons (assoc st-v0
                            :peers-map {ed-maint-spki {:pubkey ed-maint-spki}}
                            :pending-receipts []
                            :known-receipt-ids #{})
          res-ba-noncons (sm/handle-event st-v0 ev-spki-edpid)
          res-ba-cons (sm/handle-event st-v0-cons ev-spki-edpid)
          res-ba-exec (-> st-v0
                          (assoc :blocks {"blk-ba" {:epoch 121
                                                    :hash "blk-ba"
                                                    :parent-hash "genesis"
                                                    :payload [ev-spki-edpid]}}
                                 :finalized-blocks #{"blk-ba"}
                                 :executed-finalized-blocks #{}
                                 :last-executed-finalized-epoch 120
                                 :latest-finalized-block-hash "blk-ba"
                                 :epoch 121
                                 :epoch-settlement-takes {})
                          (sm/execute-finalized-blocks))
          gov-v0 (assoc (gov/init-governance-state)
                        :bounties {["devnet.bitecho.org" "b-edpid-v0"] (assoc (get locked-v0 "b-edpid-v0") :status :locked)
                                   "b-edpid-v0" (assoc (get locked-v0 "b-edpid-v0") :status :locked)})
          gov-res-ba (gov/settle-bounty-escrow gov-v0 "devnet.bitecho.org" "b-edpid-v0" (:claim ev-spki-edpid))
          ;; 2. Maintainer self-deal: SPKI maintainer + ed-derived echp1 builder (+ distinct auditor)
          ev-maint-self-raw {:type :bounty-settle
                             :receipt-id "bs-maint-self"
                             :bounty-id "b-edpid-v0"
                             :maintainer-pubkey ed-maint-spki
                             :builder-pubkey ed-maint-pid
                             :auditor-pubkey (:principal-id other-a)
                             :claim (mk-ed-claim "b-edpid-v0" ed-maint-pid (:principal-id other-a) ed-maint-spki)
                             :epoch 120}
          ev-maint-self (assoc ev-maint-self-raw
                               :signature (basalt/bytes->hex (crypto/sign (:private ed-maint-kp) (fressian/encode-canonical ev-maint-self-raw))))
          env-maint-self (#'hub-common/wrap-agent-event ev-maint-self ed-maint-spki (:private ed-maint-kp))
          res-ms-noncons (sm/handle-event st-v0 ev-maint-self)
          res-ms-cons (sm/handle-event st-v0-cons ev-maint-self)
          res-ms-exec (-> st-v0
                          (assoc :blocks {"blk-ms" {:epoch 121
                                                    :hash "blk-ms"
                                                    :parent-hash "genesis"
                                                    :payload [ev-maint-self]}}
                                 :finalized-blocks #{"blk-ms"}
                                 :executed-finalized-blocks #{}
                                 :last-executed-finalized-epoch 120
                                 :latest-finalized-block-hash "blk-ms"
                                 :epoch 121
                                 :epoch-settlement-takes {})
                          (sm/execute-finalized-blocks))
          gov-res-ms (gov/settle-bounty-escrow gov-v0 "devnet.bitecho.org" "b-edpid-v0" (:claim ev-maint-self))
          ;; 3. Reverse rotation closure: rotated v1 maintainer self-dealing with pre-rotation key's ed-derived echp1
          ev-rot-self (#'hub-econ/attach-event-principal-proof
                       {:type :bounty-settle
                        :receipt-id "bs-rot-self"
                        :bounty-id "b-edpid-v1"
                        :maintainer-pubkey (:principal-id maint)
                        :builder-pubkey maint-pre-ed-pid
                        :auditor-pubkey (:principal-id other-b)
                        :claim (mk-ed-claim "b-edpid-v1" maint-pre-ed-pid (:principal-id other-b) (:principal-id maint))
                        :epoch 120}
                       (make-mldsa-opts maint))
          st-v1 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v1
                 :diagnostics {}}
          res-rot-self (sm/handle-event st-v1 ev-rot-self)]
      ;; 1. SPKI + ed-derived echp1 builder/auditor rejected everywhere
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-spki-edpid {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (shell-mesh/unwrap-authenticated-agent-event env-spki-edpid {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (false? (#'sm/validate-gossiped-receipt? st-v0 ev-spki-edpid)))
      (is (= :locked (get-in res-ba-noncons [:state :bounty-escrows "b-edpid-v0" :status])))
      (is (nil? (get-in res-ba-noncons [:state :ledger ed-alias-spki])))
      (is (nil? (get-in res-ba-noncons [:state :ledger ed-alias-pid])))
      (is (empty? (get-in res-ba-cons [:state :pending-receipts])))
      (is (= :locked (get-in res-ba-exec [:bounty-escrows "b-edpid-v0" :status])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-ba)))
      ;; 2. Maintainer self-deal rejected everywhere
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-maint-self {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (shell-mesh/unwrap-authenticated-agent-event env-maint-self {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (false? (#'sm/validate-gossiped-receipt? st-v0 ev-maint-self)))
      (is (= :locked (get-in res-ms-noncons [:state :bounty-escrows "b-edpid-v0" :status])))
      (is (nil? (get-in res-ms-noncons [:state :ledger ed-maint-pid])))
      (is (empty? (get-in res-ms-cons [:state :pending-receipts])))
      (is (= :locked (get-in res-ms-exec [:bounty-escrows "b-edpid-v0" :status])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-ms)))
      ;; 3. Rotated maintainer cannot self-deal via pre-rotation key's ed-derived echp1
      (is (false? (#'sm/validate-gossiped-receipt? st-v1 ev-rot-self)))
      (is (= :locked (get-in res-rot-self [:state :bounty-escrows "b-edpid-v1" :status]))))))

(deftest pqc-on-deliver-transfer-rejects-classical-v0-when-require-pqc-identity
  (testing "G-B3a: verify-v2-on-deliver-transfer-sender rejects classical Ed25519 inner :transfer when :require-pqc-identity? true"
    (let [sender (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          unsigned-tx (reduce-kv assoc (sorted-map)
                                 {:sender (:ed-pub-hex sender)
                                  :receiver (:principal-id receiver)
                                  :amount 50
                                  :seq 1
                                  :deps []})
          sig-bytes (crypto/sign-canonical (:private (:ed-kp sender)) unsigned-tx)
          signed-tx (assoc unsigned-tx :signature (basalt/bytes->hex sig-bytes))
          payload-bytes (fressian/encode-canonical {:transfer signed-tx})
          ev {:type :on-deliver
              :payload payload-bytes
              :epoch 120}
          env (wrap-id-v2 ev sender)
          allowed (core-mesh/unwrap-authenticated-agent-event
                   env {:current-epoch 120 :dsa-provider dsa-prov :require-pqc-identity? false})
          rejected (core-mesh/unwrap-authenticated-agent-event
                    env {:current-epoch 120 :dsa-provider dsa-prov :require-pqc-identity? true})]
      (is (some? allowed)
          "Classical Ed25519 inner :transfer still accepted when :require-pqc-identity? is false")
      (is (nil? rejected)
          "Classical Ed25519 inner :transfer must fail closed when :require-pqc-identity? is true"))))
