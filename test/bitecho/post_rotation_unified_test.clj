(ns bitecho.post-rotation-unified-test
  "Strict TDD generative and unit tests for the unified post-Window-1 fix:
   1. Pure idempotent ledger migration (`migrate-rotated-ledger-accounts`) in
      `apply-principal-rotation` and `rebind-restored-state` (`core/mesh` + `shell/mesh`).
   2. Canonical ledger resolution across state-machine verbs and `build-validator-chain-state-snapshot`.
   3. Light-node ML-DSA-65 `:principal-proof` signing in `exec-transfer` (without storing private keys in state).
   4. No orphan signaling burn when gossip carries a rejected `:transfer`.
   5. Fail-closed DTLS fingerprint pinning in `connect-validators!` + truthful `:transport` in `build-serve-ready-event`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.shell.agent-sim :as agent-sim]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.mesh :as shell-mesh]
            [bitecho.state-machine :as sm]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private stub-dsa (pqc/default-mldsa65-provider))

(defn- make-rotated-identity
  "Creates an Ed25519 + ML-DSA-65 identity and signed §2.4 rotation-continuity record."
  [_seed-str epoch]
  (let [ed-kp (crypto/generate-keypair)
        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
        mldsa-kp (pqc/mldsa65-keygen stub-dsa)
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
                          stub-dsa))]
    {:ed-kp ed-kp
     :ed-pub-hex ed-pub-hex
     :mldsa-kp mldsa-kp
     :mldsa-pk-hex mldsa-pk-hex
     :principal-id pid
     :rotation-record rot-rec}))

;; =============================================================================
;; Part 1: Pure Idempotent Ledger Migration (`INV-C1` Δ=0)
;; =============================================================================

(deftest migrate-rotated-ledger-accounts-generative-invariants
  (testing "test.check: idempotent, INV-C1 supply-conserving, removes prev-ids, preserves max seq & winning deps"
    (let [res (tc/quick-check
               25
               (prop/for-all
                [prev-bal (gen/choose 0 500000)
                 new-bal (gen/choose 0 500000)
                 other-bal (gen/choose 0 500000)
                 prev-seq (gen/choose 0 50)
                 new-seq (gen/choose 0 50)
                 has-existing-new? gen/boolean]
                (let [id (make-rotated-identity (str "rot-" prev-bal "-" prev-seq) 100)
                      other-pk (basalt/bytes->hex (:public (crypto/generate-keypair)))
                      prev-deps (if (pos? prev-seq) [(str "prev-tx-" prev-seq)] [])
                      new-deps (if (pos? new-seq) [(str "new-tx-" new-seq)] [])
                      base-ledger (cond-> {(:ed-pub-hex id) (account/map->AccountState {:balance prev-bal :seq prev-seq :deps prev-deps})
                                           other-pk (account/map->AccountState {:balance other-bal :seq 1 :deps ["other-tx"]})}
                                    has-existing-new?
                                    (assoc (:principal-id id) (account/map->AccountState {:balance new-bal :seq new-seq :deps new-deps})))
                      expected-total (+ prev-bal (if has-existing-new? new-bal 0) other-bal)
                      reg (:registry (principal/apply-rotation-binding
                                      (principal/init-rotation-registry)
                                      (:rotation-record id)
                                      stub-dsa))
                      st0 {:ledger base-ledger :rotation-registry reg}
                      st1 (sm/migrate-rotated-ledger-accounts st0)
                      st2 (sm/migrate-rotated-ledger-accounts st1)
                      total-after (reduce + 0 (map (comp :balance val) (:ledger st1)))
                      migrated-acct (get-in st1 [:ledger (:principal-id id)])
                      expected-seq (if has-existing-new? (max prev-seq new-seq) prev-seq)]
                  (and (= st1 st2)
                       (= expected-total total-after)
                       (not (contains? (:ledger st1) (:ed-pub-hex id)))
                       (= (+ prev-bal (if has-existing-new? new-bal 0)) (:balance migrated-acct))
                       (= expected-seq (:seq migrated-acct))
                       (= other-bal (get-in st1 [:ledger other-pk :balance]))))))]
      (is (:pass? res) (pr-str res)))))

(deftest apply-principal-rotation-and-rebind-migrate-ledger
  (let [id (make-rotated-identity "rot-rebind-1" 241251)
        custody-kp (crypto/generate-keypair)
        custody-pk (basalt/bytes->hex (:public custody-kp))
        node-kp (crypto/generate-keypair)
        node-pk (basalt/bytes->hex (:public node-kp))
        base-state (-> (sm/init-state [] node-pk (merge (config/devnet-6-config) {:network-uri "devnet.bitecho.org"}))
                       (assoc :ledger {(:ed-pub-hex id) (account/map->AccountState {:balance 100000 :seq 3 :deps ["h3"]})
                                       custody-pk (account/map->AccountState {:balance 900000 :seq 0 :deps []})}
                              :custody-pubkey custody-pk))]
    (testing "apply-principal-rotation migrates [:ledger prev] -> [:ledger new] atomically"
      (let [rot-res (sm/apply-principal-rotation base-state (:rotation-record id) stub-dsa)
            st1 (:state rot-res)]
        (is (:ok? rot-res))
        (is (not (contains? (:ledger st1) (:ed-pub-hex id))))
        (is (= 100000 (get-in st1 [:ledger (:principal-id id) :balance])))
        (is (= 3 (get-in st1 [:ledger (:principal-id id) :seq])))
        (is (= ["h3"] (get-in st1 [:ledger (:principal-id id) :deps])))))

    (testing "rebind-restored-state (core/mesh & shell/mesh) migrates pre-fix snapshots without double-funding from genesis-ledger"
      (let [reg (:registry (principal/apply-rotation-binding
                            (principal/init-rotation-registry)
                            (:rotation-record id)
                            stub-dsa))
            pre-fix-snap (assoc base-state :rotation-registry reg)
            cfg {:cluster {:node-id :node1
                           :custody-pubkey custody-pk
                           :genesis-ledger {(:ed-pub-hex id) {:balance 100000 :seq 0 :deps []}}}}
            ident {:pubkey-hex node-pk :keypair node-kp}
            rebound-core-1 (core-mesh/rebind-restored-state pre-fix-snap cfg ident)
            rebound-core-2 (core-mesh/rebind-restored-state rebound-core-1 cfg ident)
            rebound-shell-1 (shell-mesh/rebind-restored-state pre-fix-snap cfg ident)
            rebound-shell-2 (shell-mesh/rebind-restored-state rebound-shell-1 cfg ident)]
        (doseq [st [rebound-core-1 rebound-core-2 rebound-shell-1 rebound-shell-2]]
          (is (not (contains? (:ledger st) (:ed-pub-hex id))))
          (is (= 100000 (get-in st [:ledger (:principal-id id) :balance])))
          (is (= 900000 (get-in st [:ledger custody-pk :balance]))))))))

;; =============================================================================
;; Part 2: Canonical Ledger Resolution Across Verbs & Chain-State Snapshots
;; =============================================================================

(deftest canonical-resolution-for-snapshot-spendable-transfer-and-burn
  (let [alice (make-rotated-identity "alice-canon" 10)
        bob (make-rotated-identity "bob-canon" 10)
        val-kp (crypto/generate-keypair)
        val-pk (basalt/bytes->hex (:public val-kp))
        val-ident {:pubkey-hex val-pk :keypair val-kp}
        st0 (-> (sm/init-state [] val-pk (merge (config/devnet-6-config) {:network-uri "devnet.bitecho.org"}))
                (assoc :ledger {(:ed-pub-hex alice) (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                                (:ed-pub-hex bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})})
                (sm/apply-principal-rotation (:rotation-record alice) stub-dsa)
                :state
                (sm/apply-principal-rotation (:rotation-record bob) stub-dsa)
                :state)]
    (testing "spendable-balance resolves both legacy prev-id and authoritative echp1..."
      (is (= 50000 (sm/spendable-balance st0 (:ed-pub-hex alice))))
      (is (= 50000 (sm/spendable-balance st0 (:principal-id alice)))))

    (testing "build-validator-chain-state-snapshot resolves rotated account when queried by legacy Ed25519 pubkey"
      (let [snap-core (core-mesh/build-validator-chain-state-snapshot st0 val-ident (:ed-pub-hex alice) "n1")
            snap-shell (shell-mesh/build-validator-chain-state-snapshot st0 val-ident (:ed-pub-hex alice) "n1")]
        (doseq [snap [snap-core snap-shell]]
          (is (some? snap))
          (is (= (:ed-pub-hex alice) (:pubkey snap)))
          (is (= 50000 (:balance snap)))
          (is (= 50000 (:spendable snap))))))

    (testing "retired Ed25519 transfer sender is REJECTED; ML-DSA-65 transfer to bob's legacy pubkey credits bob's echp1..."
      (let [opts (assoc (sm/transfer-validation-opts st0) :dsa-provider stub-dsa)
            retired-tx (account/create-transfer
                        (:private (:ed-kp alice))
                        {:sender (:ed-pub-hex alice)
                         :receiver (:ed-pub-hex bob)
                         :amount 1000
                         :seq 1
                         :deps []
                         :network-uri "devnet.bitecho.org"})
            pqc-tx (account/create-pqc-transfer
                    (:principal-id alice)
                    (:mldsa-pk-hex alice)
                    (:private-key (:mldsa-kp alice))
                    {:receiver (:ed-pub-hex bob)
                     :amount 1000
                     :seq 1
                     :deps []
                     :network-uri "devnet.bitecho.org"}
                    stub-dsa)
            after-retired (account/apply-transfer (:ledger st0) retired-tx opts)
            after-pqc (account/apply-transfer (:ledger st0) pqc-tx opts)]
        (is (= (:ledger st0) after-retired) "retired Ed25519 sender must not mutate ledger")
        (is (= 49000 (get-in after-pqc [(:principal-id alice) :balance])))
        (is (= 11000 (get-in after-pqc [(:principal-id bob) :balance])))
        (is (not (contains? after-pqc (:ed-pub-hex bob))) "credit to legacy bob pubkey must resolve to echp1...")))))

;; =============================================================================
;; Part 3: Light-Node ML-DSA-65 `:principal-proof` Signing in `exec-transfer`
;; =============================================================================

(deftest light-node-exec-transfer-signs-pqc-proof-without-storing-secret
  (let [alice (make-rotated-identity "alice-ln" 10)
        bob-kp (crypto/generate-keypair)
        bob-pk (basalt/bytes->hex (:public bob-kp))
        ln-state (-> (hub-pers/init-light-state
                      {:pubkey (:ed-pub-hex alice)
                       :principal-id (:principal-id alice)
                       :sig-alg :mldsa65}
                      {:network-uri "devnet.bitecho.org"})
                     (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps []}))]
    (testing "rotated light-node missing ML-DSA-65 keypair fails closed with counted diagnose"
      (let [res (hub-dispatch/handle-command
                 ln-state
                 {"cmd" "transfer" "receiver" bob-pk "amount" 1000 "burn" 500}
                 (:private (:ed-kp alice)))]
        (is (false? (get-in res [:response "ok"])))
        (is (= "missing-mldsa65-keypair" (get-in res [:response "error"])))
        (is (empty? (:net-envelopes res)))
        (is (= 1 (get-in res [:state :diagnostics :transfer-missing-mldsa65-keypair])))))

    (testing "rotated light-node with ML-DSA-65 keypair in opts produces valid PQC transfer and never stores secret in state"
      (let [res (hub-dispatch/handle-command
                 ln-state
                 {"cmd" "transfer" "receiver" bob-pk "amount" 1000 "burn" 500}
                 (:private (:ed-kp alice))
                 {:mldsa65-pk-hex (:mldsa-pk-hex alice)
                  :mldsa65-privkey-bytes (:private-key (:mldsa-kp alice))
                  :dsa-provider stub-dsa})
            env (first (:net-envelopes res))
            payload-bytes (get-in env [:event :message :payload])
            thawed (fressian/decode payload-bytes)
            tx (account/map->Transfer (:transfer thawed))
            reg (:registry (principal/apply-rotation-binding
                            (principal/init-rotation-registry)
                            (:rotation-record alice)
                            stub-dsa))
            sender-acct (account/map->AccountState {:balance 50000 :seq 0 :deps []})]
        (is (true? (get-in res [:response "ok"])))
        (is (nil? (:mldsa65-privkey-bytes (:state res))) "private key must NEVER be stored in light-node state")
        (is (= (:principal-id alice) (:sender tx)))
        (is (map? (:principal-proof tx)))
        (is (true? (account/validate-transfer sender-acct tx {:network-uri "devnet.bitecho.org"
                                                              :rotation-registry reg
                                                              :dsa-provider stub-dsa})))))))

;; =============================================================================
;; Part 4: No Orphan Signaling Burn on Rejected Transfer Gossip
;; =============================================================================

(deftest rejected-transfer-gossip-does-not-burn-signaling-fee
  (let [alice (make-rotated-identity "alice-noburn" 10)
        bob-kp (crypto/generate-keypair)
        bob-pk (basalt/bytes->hex (:public bob-kp))
        val-kp (crypto/generate-keypair)
        val-pk (basalt/bytes->hex (:public val-kp))
        st0 (-> (sm/init-state [] val-pk (merge (config/devnet-6-config)
                                                {:network-uri "devnet.bitecho.org"
                                                 :economy-enabled? true
                                                 :burn-floor 100}))
                (assoc :peers-map {"p1" {:pubkey val-pk}}
                       :ledger {(:ed-pub-hex alice) (account/map->AccountState {:balance 50000 :seq 0 :deps []})})
                (sm/apply-principal-rotation (:rotation-record alice) stub-dsa)
                :state)
        gossip-env (:envelope (agent-sim/build-transfer-gossip-envelope
                               (:ed-pub-hex alice)
                               (:private (:ed-kp alice))
                               {:receiver bob-pk
                                :amount 1000
                                :seq 1
                                :deps []
                                :network-uri "devnet.bitecho.org"}
                               500))
        gossip-msg (:message (core-mesh/unwrap-authenticated-agent-event gossip-env))
        res (sm/handle-event st0 {:type :receive-gossip
                                  :message gossip-msg
                                  :sender (:ed-pub-hex alice)
                                  :rng (java.util.Random. 42)})]
    (is (empty? (:pending-receipts (:state res))) "must not stage :burn receipt for rejected transfer")
    (is (= 50000 (get-in res [:state :ledger (:principal-id alice) :balance])) "balance must remain untouched")
    (is (= 1 (get-in res [:state :diagnostics :invalid-transfer-gossip-rejected])))
    (is (some #(= :invalid-transfer-gossip-rejected (:reason %)) (:commands res)))))

;; =============================================================================
;; Part 5: Finding #2 Fail-Closed DTLS Fingerprint Pinning + Truthful `ready`
;; =============================================================================

(deftest connect-validators-fails-closed-on-bad-fingerprint-even-with-relay-url
  (let [desc {:relay-url "https://ns1.bitecho.org"
              :nodes {:ns1 {:node-id :ns1 :ip "1.2.3.4" :port 5010 :fingerprint "AA:BB"}}}
        result (atom nil)]
    (ln-shared/connect-validators!
     {:pubkey-hex "00"}
     desc
     {:auto-relay-fallback? true}
     {:validate-node-fingerprints (constantly nil)
      :ordered-validator-candidates (fn [d _ _] (vals (:nodes d)))
      :dial-single-node! (fn [_ _ _ cb] (cb {:ok? false :error "bad-fingerprint"}))
      :make-relay-send-fn (fn [_ _] (throw (ex-info "must-not-fall-back-to-relay" {})))}
     #(reset! result %))
    (is (false? (:ok? @result)))
    (is (= "bad-fingerprint" (:error @result)))))

(deftest build-serve-ready-event-reports-actual-conn-res-transport
  (let [ev-fallback (light-rt/build-serve-ready-event
                     {:ok? true :transport :http-relay}
                     {:transport :udp :relay-url nil})
        ev-udp (light-rt/build-serve-ready-event
                {:ok? true :transport :udp}
                {:transport :udp :relay-url nil})]
    (is (= "http-relay" (get ev-fallback "transport")))
    (is (= "udp" (get ev-udp "transport")))))

;; =============================================================================
;; Part 6: Lumen/Axiom Gate — Retired Ed25519 Cannot Drain echp1 via Non-Transfer Verbs
;; =============================================================================

(deftest retired-ed25519-blocked-and-mldsa65-authorized-on-non-transfer-verbs
  (let [alice (make-rotated-identity "alice-nontx" 10)
        bob (make-rotated-identity "bob-nontx" 10)
        val-kp (crypto/generate-keypair)
        val-pk (basalt/bytes->hex (:public val-kp))
        st0 (-> (sm/init-state [] val-pk (merge (config/devnet-6-config) {:network-uri "devnet.bitecho.org"}))
                (assoc :dsa-provider stub-dsa
                       :ledger {(:ed-pub-hex alice) (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                                (:ed-pub-hex bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})})
                (sm/apply-principal-rotation (:rotation-record alice) stub-dsa)
                :state
                (sm/apply-principal-rotation (:rotation-record bob) stub-dsa)
                :state)
        ln-state (-> (hub-pers/init-light-state
                      {:pubkey (:ed-pub-hex alice)
                       :principal-id (:principal-id alice)
                       :sig-alg :mldsa65}
                      {:network-uri "devnet.bitecho.org"})
                     (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps []}))]
    (testing "retired Ed25519 :settle-intent & :lock-intent are rejected with counted diagnose"
      (let [res-settle (sm/handle-event st0 {:type :settle-intent
                                             :sender (:ed-pub-hex alice)
                                             :payer (:ed-pub-hex alice)
                                             :receiver (:ed-pub-hex bob)
                                             :amount 1000
                                             :epoch 10})
            res-lock (sm/handle-event st0 {:type :lock-intent
                                           :sender (:ed-pub-hex alice)
                                           :payer (:ed-pub-hex alice)
                                           :receiver (:ed-pub-hex bob)
                                           :amount 1000
                                           :deliverable-hash (apply str (repeat 64 "a"))
                                           :created-epoch 10
                                           :expires-epoch 20
                                           :epoch 10})
            bounty-rcpt {:receipt-id "bounty-1"
                         :type :bounty-create
                         :bounty-id "b1"
                         :maintainer-pubkey (:ed-pub-hex alice)
                         :gross-amount 500
                         :epoch 10}]
        (is (= 50000 (get-in res-settle [:state :ledger (:principal-id alice) :balance])))
        (is (= 1 (get-in res-settle [:state :diagnostics :retired-principal-write-rejected])))
        (is (= 50000 (get-in res-lock [:state :ledger (:principal-id alice) :balance])))
        (is (= 1 (get-in res-lock [:state :diagnostics :retired-principal-write-rejected])))
        (is (false? (sm/validate-gossiped-receipt? st0 bounty-rcpt)))))

    (testing "rotated light-node :settle-intent & :lock-intent with ML-DSA-65 proof succeed end-to-end"
      (let [pqc-opts {:mldsa65-pk-hex (:mldsa-pk-hex alice)
                      :mldsa65-privkey-bytes (:private-key (:mldsa-kp alice))
                      :dsa-provider stub-dsa}
            ln-settle (hub-dispatch/handle-command
                       ln-state
                       {"cmd" "settle-intent" "receiver" (:ed-pub-hex bob) "amount" 1000}
                       (:private (:ed-kp alice))
                       pqc-opts)
            settle-ev (assoc (:event (first (:net-envelopes ln-settle)))
                             :sender (:ed-pub-hex alice))
            res-settle (sm/handle-event st0 settle-ev)
            ln-lock (hub-dispatch/handle-command
                     ln-state
                     {"cmd" "lock-intent"
                      "receiver" (:ed-pub-hex bob)
                      "amount" 2000
                      "deliverable_hash" (apply str (repeat 64 "b"))
                      "expires_epoch" 20}
                     (:private (:ed-kp alice))
                     pqc-opts)
            lock-ev (assoc (:event (first (:net-envelopes ln-lock)))
                           :sender (:ed-pub-hex alice))
            res-lock (sm/handle-event (:state res-settle) lock-ev)]
        (is (true? (get-in ln-settle [:response "ok"])))
        (is (= 49000 (get-in res-settle [:state :ledger (:principal-id alice) :balance])))
        (is (> (get-in res-settle [:state :ledger (:principal-id bob) :balance]) 10000))
        (is (true? (get-in ln-lock [:response "ok"])))
        (is (= 47000 (get-in res-lock [:state :ledger (:principal-id alice) :balance])))))

    (testing "HIGH-1 & HIGH-2: gossip-burn: prefix spoofing and unsigned echp1 receipts are rejected; consensus-mode PQC receipts validate on peer"
      (let [spoof-settle {:receipt-id "gossip-burn:evil-settle"
                          :type :settle-intent
                          :payer (:principal-id alice)
                          :receiver (:principal-id bob)
                          :amount 1000
                          :epoch 10}
            spoof-lock {:receipt-id "gossip-burn:evil-lock"
                        :type :lock-intent
                        :escrow-id "esc-spoof"
                        :payer (:principal-id alice)
                        :receiver (:principal-id bob)
                        :amount 1000
                        :deliverable-hash (apply str (repeat 64 "c"))
                        :created-epoch 10
                        :expires-epoch 20
                        :epoch 10}
            unsigned-echp1-settle {:receipt-id "intent:unsigned-echp1"
                                   :type :settle-intent
                                   :payer (:principal-id alice)
                                   :receiver (:principal-id bob)
                                   :amount 1000
                                   :epoch 10}
            unsigned-echp1-bounty {:receipt-id "bounty:unsigned-echp1"
                                   :type :bounty-create
                                   :bounty-id "b-unsigned"
                                   :maintainer-pubkey (:principal-id alice)
                                   :gross-amount 500
                                   :epoch 10}
            cons-st (assoc st0 :peers-map {"p1" {:pubkey val-pk}})
            pqc-opts {:mldsa65-pk-hex (:mldsa-pk-hex alice)
                      :mldsa65-privkey-bytes (:private-key (:mldsa-kp alice))
                      :dsa-provider stub-dsa}
            ln-settle (hub-dispatch/handle-command
                       ln-state
                       {"cmd" "settle-intent" "receiver" (:ed-pub-hex bob) "amount" 1000}
                       (:private (:ed-kp alice))
                       pqc-opts)
            settle-ev (assoc (:event (first (:net-envelopes ln-settle))) :sender (:ed-pub-hex alice))
            staged-settle (sm/handle-event cons-st settle-ev)
            rcpt-settle (first (:pending-receipts (:state staged-settle)))
            ln-lock (hub-dispatch/handle-command
                     ln-state
                     {"cmd" "lock-intent"
                      "receiver" (:ed-pub-hex bob)
                      "amount" 2000
                      "deliverable_hash" (apply str (repeat 64 "d"))
                      "expires_epoch" 20}
                     (:private (:ed-kp alice))
                     pqc-opts)
            lock-ev (assoc (:event (first (:net-envelopes ln-lock))) :sender (:ed-pub-hex alice))
            staged-lock (sm/handle-event cons-st lock-ev)
            rcpt-lock (first (:pending-receipts (:state staged-lock)))]
        (is (false? (sm/validate-gossiped-receipt? cons-st spoof-settle)))
        (is (false? (sm/validate-gossiped-receipt? cons-st spoof-lock)))
        (is (false? (sm/validate-gossiped-receipt? cons-st unsigned-echp1-settle)))
        (is (false? (sm/validate-gossiped-receipt? cons-st unsigned-echp1-bounty)))
        (is (some? rcpt-settle))
        (is (map? (:principal-proof rcpt-settle)))
        (is (true? (sm/validate-gossiped-receipt? cons-st rcpt-settle)))
        (is (some? rcpt-lock))
        (is (map? (:principal-proof rcpt-lock)))
        (is (true? (sm/validate-gossiped-receipt? cons-st rcpt-lock)))))

    (testing "r3 Lumen HIGH-1 & HIGH-2: register-home-set, release-intent, refund-intent, bounty-create/settle, and live rotate-principal atom"
      (let [pqc-opts {:mldsa65-pk-hex (:mldsa-pk-hex alice)
                      :mldsa65-privkey-bytes (:private-key (:mldsa-kp alice))
                      :dsa-provider stub-dsa}
            bob-pqc-opts {:mldsa65-pk-hex (:mldsa-pk-hex bob)
                          :mldsa65-privkey-bytes (:private-key (:mldsa-kp bob))
                          :dsa-provider stub-dsa}
            cons-st (assoc st0 :peers-map {"p1" {:pubkey val-pk}})
            ;; 1. register-home-set (non-debiting rendezvous) remains valid for rotated principal
            rhs-rcpt (let [base {:type :register-home-set
                                 :receipt-id "rhs-rotated-1"
                                 :callee (:ed-pub-hex alice)
                                 :epoch 10
                                 :price 0
                                 :candidates ["udp://1.2.3.4:5011"]}
                           sig (basalt/bytes->hex (crypto/sign (:private (:ed-kp alice)) (sm/receipt-signing-bytes base)))]
                       (assoc base :signature sig))
            ;; 2. lock-intent -> release-intent (payer-authorized ML-DSA-65 proof) in consensus mode
            ln-lock1 (hub-dispatch/handle-command
                      ln-state
                      {"cmd" "lock-intent"
                       "receiver" (:ed-pub-hex bob)
                       "amount" 1500
                       "deliverable_hash" (apply str (repeat 64 "e"))
                       "expires_epoch" 20}
                      (:private (:ed-kp alice))
                      pqc-opts)
            eid1 (get-in ln-lock1 [:response "escrow_id"])
            st-locked1 (:state (sm/handle-event st0 (assoc (:event (first (:net-envelopes ln-lock1))) :sender (:ed-pub-hex alice))))
            cons-locked1 (assoc st-locked1 :peers-map {"p1" {:pubkey val-pk}})
            ln-rel1 (hub-dispatch/handle-command
                     (:state ln-lock1)
                     {"cmd" "release-intent" "escrow_id" eid1}
                     (:private (:ed-kp alice))
                     pqc-opts)
            rel-ev1 (assoc (:event (first (:net-envelopes ln-rel1))) :sender (:ed-pub-hex alice))
            staged-rel1 (sm/handle-event cons-locked1 rel-ev1)
            rcpt-rel1 (first (:pending-receipts (:state staged-rel1)))
            ;; 3. lock-intent -> refund-intent (receiver voluntary ML-DSA-65 proof) in consensus mode
            bob-ln (hub-pers/init-light-state
                    {:pubkey (:ed-pub-hex bob)
                     :principal-id (:principal-id bob)
                     :sig-alg :mldsa65}
                    {:network-uri "devnet.bitecho.org"})
            ln-ref1 (hub-dispatch/handle-command
                     bob-ln
                     {"cmd" "refund-intent" "escrow_id" eid1}
                     (:private (:ed-kp bob))
                     bob-pqc-opts)
            ref-ev1 (assoc (:event (first (:net-envelopes ln-ref1))) :sender (:ed-pub-hex bob))
            staged-ref1 (sm/handle-event cons-locked1 ref-ev1)
            rcpt-ref1 (first (:pending-receipts (:state staged-ref1)))
            ;; 4. bounty-create & bounty-settle with ML-DSA-65 :principal-proof
            ln-bc (hub-dispatch/handle-command
                   ln-state
                   {"cmd" "bounty-create"
                    "bounty_id" "b-pqc-1"
                    "gross_amount" 1000
                    "target_bip_cid" "bip-test"}
                   (:private (:ed-kp alice))
                   pqc-opts)
            bc-rcpt (some #(when (= :bounty-create (get-in % [:event :type])) (:event %)) (:net-envelopes ln-bc))
            auditor-kp (crypto/generate-keypair)
            auditor-pk (basalt/bytes->hex (:public auditor-kp))
            ln-bs (hub-dispatch/handle-command
                   (:state ln-bc)
                   {"cmd" "bounty-settle"
                    "bounty_id" "b-pqc-1"
                    "patch_cid" (apply str (repeat 64 "f"))
                    "builder" (:ed-pub-hex bob)
                    "auditor" auditor-pk}
                   (:private (:ed-kp alice))
                   pqc-opts)
            bs-rcpt (some #(when (= :bounty-settle (get-in % [:event :type])) (:event %)) (:net-envelopes ln-bs))
            cons-with-bounty (assoc-in cons-st [:bounty-escrows "b-pqc-1"]
                                       {:bounty-id "b-pqc-1"
                                        :maintainer-pubkey (:principal-id alice)
                                        :status :locked})
            ;; 5. live :live-mldsa65-atom refresh (HIGH-2)
            live-atom (atom nil)
            ident-live {:pubkey-hex (:ed-pub-hex alice) :live-mldsa65-atom live-atom}
            before-rot (ln-shared/identity->pqc-cmd-opts ident-live)
            _ (reset! live-atom {:principal-id (:principal-id alice)
                                 :mldsa65-pk-hex (:mldsa-pk-hex alice)
                                 :mldsa65-privkey-bytes (:private-key (:mldsa-kp alice))})
            after-rot (ln-shared/identity->pqc-cmd-opts ident-live)]
        (is (true? (sm/validate-gossiped-receipt? cons-st rhs-rcpt)))
        (is (true? (get-in ln-rel1 [:response "ok"])))
        (is (some? rcpt-rel1))
        (is (map? (:principal-proof rcpt-rel1)))
        (is (true? (sm/validate-gossiped-receipt? cons-locked1 rcpt-rel1)))
        (is (true? (get-in ln-ref1 [:response "ok"])))
        (is (some? rcpt-ref1))
        (is (map? (:principal-proof rcpt-ref1)))
        (is (true? (sm/validate-gossiped-receipt? cons-locked1 rcpt-ref1)))
        (is (true? (get-in ln-bc [:response "ok"])))
        (is (some? bc-rcpt))
        (is (= (:principal-id alice) (:maintainer-pubkey bc-rcpt)))
        (is (map? (:principal-proof bc-rcpt)))
        (is (true? (sm/validate-gossiped-receipt? cons-st bc-rcpt)))
        (is (true? (get-in ln-bs [:response "ok"])))
        (is (some? bs-rcpt))
        (is (= (:principal-id alice) (:maintainer-pubkey bs-rcpt)))
        (is (map? (:principal-proof bs-rcpt)))
        (is (true? (sm/validate-gossiped-receipt? cons-with-bounty bs-rcpt)))
        (is (nil? (:principal-id before-rot)))
        (is (= (:principal-id alice) (:principal-id after-rot)))
        (is (= (:mldsa-pk-hex alice) (:mldsa65-pk-hex after-rot)))))

    (testing "r3 Axiom seq 2039 HIGH: unsigned gossip-burn cap & strict validator membership reject zero-key drain"
      (let [cons-st (assoc st0
                           :validators [val-pk]
                           :peers-map {val-pk (:public val-kp)})
            drain-rcpt {:receipt-id "gossip-burn:drain-100k"
                        :type :burn
                        :sender (:principal-id alice)
                        :amount 50000
                        :epoch 10}
            small-rcpt {:receipt-id "gossip-burn:nonval-500"
                        :type :burn
                        :sender (:principal-id alice)
                        :amount 500
                        :epoch 10}
            res-nonval (sm/handle-event cons-st {:type :receive-receipt
                                                 :sender "not-a-validator"
                                                 :receipt small-rcpt})
            res-nil-sender (sm/handle-event cons-st {:type :receive-receipt
                                                     :receipt small-rcpt})
            res-val-small (sm/handle-event cons-st {:type :receive-receipt
                                                    :sender val-pk
                                                    :receipt small-rcpt})]
        (is (false? (sm/validate-gossiped-receipt? cons-st drain-rcpt)) "oversized gossip-burn must be rejected")
        (is (empty? (:pending-receipts (:state res-nonval))) "non-validator sender must be rejected")
        (is (= 1 (get-in res-nonval [:state :diagnostics :unverified-gossip-receipt-rejected])))
        (is (empty? (:pending-receipts (:state res-nil-sender))) "nil sender on gossip-burn must be rejected")
        (is (= 1 (count (:pending-receipts (:state res-val-small)))) "valid validator small gossip-burn succeeds")))

    (testing "CLJS Transfer record serialization: exec-transfer :on-deliver payload round-trips via canonical Fressian with :principal-proof bytes intact"
      (let [ln-st (-> (hub-pers/init-light-state
                       {:pubkey (:ed-pub-hex alice)
                        :principal-id (:principal-id alice)
                        :sig-alg :mldsa65}
                       {:network-uri "devnet.bitecho.org"})
                      (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps []}))
            ln-res (hub-dispatch/handle-command
                    ln-st
                    {"cmd" "transfer" "receiver" (:ed-pub-hex bob) "amount" 10 "burn" 100}
                    (:private (:ed-kp alice))
                    {:principal-id (:principal-id alice)
                     :mldsa65-pk-hex (:mldsa-pk-hex alice)
                     :mldsa65-privkey-bytes (:private-key (:mldsa-kp alice))
                     :dsa-provider stub-dsa})
            deliver-env (first (filter #(= :on-deliver (get-in % [:event :type])) (:net-envelopes ln-res)))
            decoded (when deliver-env
                      (fressian/decode (byte-array (map unchecked-byte (get-in deliver-env [:event :payload])))))]
        (is (true? (get-in ln-res [:response "ok"])))
        (is (some? deliver-env))
        (is (= (:principal-id alice) (get-in decoded [:transfer :sender])))
        (is (= :mldsa65 (get-in decoded [:transfer :principal-proof :signer-alg])))
        (is (fressian/bytes? (get-in decoded [:transfer :principal-proof :sig])))
        (let [alice-signer {:signer-alg :mldsa65
                            :signer-pk (:public-key (:mldsa-kp alice))
                            :signer-sk (:private-key (:mldsa-kp alice))
                            :principal-id (:principal-id alice)}
              unwrapped (core-mesh/unwrap-authenticated-agent-event
                         (fressian/encode
                          (core-mesh/wrap-agent-event
                           (:event deliver-env)
                           (:ed-pub-hex alice)
                           (:private (:ed-kp alice))
                           nil
                           {:mldsa65-signer alice-signer
                            :dsa-provider stub-dsa}))
                         {:dsa-provider stub-dsa})
              tampered-bytes (fressian/encode-canonical
                              {:transfer (assoc (:transfer decoded) :amount 99999)})
              tampered-env (core-mesh/wrap-agent-event
                            {:type :on-deliver
                             :payload (mapv long tampered-bytes)
                             :message-id "tampered-pqc-tx"}
                            (:ed-pub-hex alice)
                            (:private (:ed-kp alice))
                            nil
                            {:mldsa65-signer alice-signer
                             :dsa-provider stub-dsa})
              unwrapped-tampered (core-mesh/unwrap-authenticated-agent-event
                                  (fressian/encode tampered-env)
                                  {:dsa-provider stub-dsa})]
          (is (some? unwrapped) "core-mesh/unwrap-authenticated-agent-event must accept valid ML-DSA-65 :on-deliver transfer")
          (is (= :on-deliver (:type unwrapped)))
          (is (nil? unwrapped-tampered) "tampered ML-DSA-65 :on-deliver transfer must be rejected fail-closed"))))))
