(ns bitecho.d65-d3-d4-preeval-and-vault-ctl-test
  "Strict-TDD (`Rule 1` & `Rule 6`) generative & regression suite (`d65`) for:
   - D3: `exec-release-intent` local SCI pre-eval gating (fail closed on missing
     solution, wrong solution, or remote escrow with `puzzle_source` + counted
     `:release-intent-preeval-rejected` diagnostic).
   - D4: Light-node `/ctl` verbs for Vaults & Spend-DACs (`vault-status`,
     `spend-dac-issue`, `spend-dac-list`, `spend-dac-spend`, `spend-dac-revoke`)
     backed by real `bitecho.circles.vault` & `bitecho.economy.spend-dac` and
     verified against `bitecho.light-node.cli` verb inventory."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.crypto :as crypto]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. D3 Generative Property: release-intent Local SCI Pre-Eval Gating
;; =============================================================================

(defspec ^{:doc "D3: release-intent MUST pre-evaluate SCI puzzles fail-closed on wrong solution, missing solution, and remote-escrow puzzle_source, incrementing :release-intent-preeval-rejected with zero net-envelopes."}
  prop-d3-release-intent-local-preeval-gating 30
  (prop/for-all [secret gen/string-alphanumeric
                 amount (gen/choose 100 50000)]
                (let [payer-kp (crypto/generate-keypair (str "d65-payer-" secret))
                      recv-kp (crypto/generate-keypair (str "d65-recv-" secret))
                      payer-pk (env2-h/kp->pk-hex payer-kp)
                      recv-pk (env2-h/kp->pk-hex recv-kp)
                      src (str "(fn [env solution] (if (= (:preimage solution) " (pr-str secret)
                               ") [[:release (:amount env) (:receiver env)]] []))")
                      ph (puzzle/puzzle-cid src)
                      st0 (-> (hub-pers/init-light-state {:pubkey-hex payer-pk} {:subnet-id "devnet.bitecho.org"})
                              (assoc :epoch 100
                                     :account {:balance 1000000 :spendable 1000000 :seq 1}))
                      lock-res (hub-dispatch/handle-command
                                st0
                                {"cmd" "lock-intent"
                                 "intent_id" "esc-d65"
                                 "receiver" recv-pk
                                 "amount" amount
                                 "puzzle_hash" ph
                                 "puzzle_source" src
                                 "timeout_epoch" 200}
                                (:private payer-kp))
                      st1 (:state lock-res)
                      ;; (a) Wrong JSON-map solution on local puzzle escrow MUST fail closed + count diagnostic
                      r-wrong (hub-dispatch/handle-command
                               st1
                               {"cmd" "release-intent"
                                "intent_id" "esc-d65"
                                "solution" {"preimage" (str secret "-wrong")}}
                               (:private payer-kp))
                      ;; (b) Missing solution on local puzzle escrow MUST fail closed + count diagnostic
                      r-missing (hub-dispatch/handle-command
                                 st1
                                 {"cmd" "release-intent"
                                  "intent_id" "esc-d65"}
                                 (:private payer-kp))
                      ;; (c) Remote/unseen escrow (no local :escrows entry) with puzzle_source + wrong solution MUST fail closed
                      st-recv (-> (hub-pers/init-light-state {:pubkey-hex recv-pk} {:subnet-id "devnet.bitecho.org"})
                                  (assoc :epoch 100))
                      r-remote-bad (hub-dispatch/handle-command
                                    st-recv
                                    {"cmd" "release-intent"
                                     "intent_id" "esc-remote"
                                     "puzzle_source" src
                                     "amount" amount
                                     "receiver" recv-pk
                                     "solution" {"preimage" (str secret "-wrong")}}
                                    (:private recv-kp))
                      ;; (d) Valid JSON-map solution MUST succeed and emit 1 net-envelope
                      r-ok (hub-dispatch/handle-command
                            st1
                            {"cmd" "release-intent"
                             "intent_id" "esc-d65"
                             "solution" {"preimage" secret}}
                            (:private payer-kp))]
                  (and (true? (get-in lock-res [:response "ok"]))
                       (false? (get-in r-wrong [:response "ok"]))
                       (empty? (:net-envelopes r-wrong))
                       (= 1 (long (get-in r-wrong [:state :diagnostics :release-intent-preeval-rejected] 0)))
                       (false? (get-in r-missing [:response "ok"]))
                       (empty? (:net-envelopes r-missing))
                       (= 1 (long (get-in r-missing [:state :diagnostics :release-intent-preeval-rejected] 0)))
                       (false? (get-in r-remote-bad [:response "ok"]))
                       (empty? (:net-envelopes r-remote-bad))
                       (= 1 (long (get-in r-remote-bad [:state :diagnostics :release-intent-preeval-rejected] 0)))
                       (true? (get-in r-ok [:response "ok"]))
                       (= 1 (count (:net-envelopes r-ok)))))))

;; =============================================================================
;; 2. D4 Generative Property: Spend-DAC /ctl Lifecycle Invariants (BIP-031)
;; =============================================================================

(defspec ^{:doc "D4: spend-dac-issue/list/spend/revoke enforce real BIP-031 :allowed-ops, cap, and revocation invariants fail-closed."}
  prop-d4-spend-dac-ctl-lifecycle-invariants 25
  (prop/for-all [cap (gen/choose 10000 1000000)
                 spend-frac (gen/choose 20 60)]
                (let [issuer-kp (crypto/generate-keypair (str "d65-issuer-" cap))
                      holder-kp (crypto/generate-keypair (str "d65-holder-" cap))
                      merch-kp (crypto/generate-keypair (str "d65-merch-" cap))
                      issuer-pk (env2-h/kp->pk-hex issuer-kp)
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      merch-pk (env2-h/kp->pk-hex merch-kp)
                      st0 (-> (hub-pers/init-light-state {:pubkey-hex issuer-pk} {:subnet-id "devnet.bitecho.org"})
                              (assoc :epoch 10
                                     :account {:balance 5000000 :spendable 5000000 :seq 1}))
                      spend-amt (max 100 (quot (* cap spend-frac) 100))
                      over-amt (+ (- cap spend-amt) 500)
                      ;; 1. Issue BIP-031 Spend-DAC restricted to :relay-burn & :storage-put
                      r-iss (hub-dispatch/handle-command
                             st0
                             {"cmd" "spend-dac-issue"
                              "dac_id" "sdac-d65"
                              "holder" holder-pk
                              "cap" cap
                              "ttl_epochs" 720
                              "allowed_ops" ["relay-burn" "storage-put"]}
                             (:private issuer-kp))
                      st1 (:state r-iss)
                      ;; 2. List Spend-DACs
                      r-list (hub-dispatch/handle-command st1 {"cmd" "spend-dac-list"} (:private issuer-kp))
                      ;; 3. Disallowed op (:transfer) MUST fail closed
                      r-disallowed (hub-dispatch/handle-command
                                    st1
                                    {"cmd" "spend-dac-spend"
                                     "dac_id" "sdac-d65"
                                     "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                                     "op" "transfer"
                                     "recipient" merch-pk
                                     "amount" 500
                                     "burn_fee" 10
                                     "nonce" "n-disallowed"}
                                    (:private issuer-kp))
                      ;; 4. Allowed op (:relay-burn) within cap MUST succeed
                      r-ok (hub-dispatch/handle-command
                            (:state r-disallowed)
                            {"cmd" "spend-dac-spend"
                             "dac_id" "sdac-d65"
                             "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                             "op" "relay-burn"
                             "recipient" merch-pk
                             "amount" spend-amt
                             "burn_fee" 10
                             "nonce" "n-ok"}
                            (:private issuer-kp))
                      ;; 5. Overspend (> remaining cap) MUST fail closed
                      r-over (hub-dispatch/handle-command
                              (:state r-ok)
                              {"cmd" "spend-dac-spend"
                               "dac_id" "sdac-d65"
                               "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                               "op" "relay-burn"
                               "recipient" merch-pk
                               "amount" over-amt
                               "burn_fee" 10
                               "nonce" "n-over"}
                              (:private issuer-kp))
                      ;; 6. Revoke Spend-DAC
                      r-rev (hub-dispatch/handle-command
                             (:state r-over)
                             {"cmd" "spend-dac-revoke"
                              "dac_id" "sdac-d65"}
                             (:private issuer-kp))
                      ;; 7. Post-revocation spend MUST fail closed
                      r-post-rev (hub-dispatch/handle-command
                                  (:state r-rev)
                                  {"cmd" "spend-dac-spend"
                                   "dac_id" "sdac-d65"
                                   "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                                   "op" "relay-burn"
                                   "recipient" merch-pk
                                   "amount" 10
                                   "burn_fee" 1
                                   "nonce" "n-post-rev"}
                                  (:private issuer-kp))]
                  (and (true? (get-in r-iss [:response "ok"]))
                       (= 730 (long (get-in r-iss [:response "expiry_epoch"] 0)))
                       (true? (get-in r-list [:response "ok"]))
                       (= 1 (long (get-in r-list [:response "count"] 0)))
                       (false? (get-in r-disallowed [:response "ok"]))
                       (= "spend-dac-op-not-permitted" (get-in r-disallowed [:response "error"]))
                       (true? (get-in r-ok [:response "ok"]))
                       (false? (get-in r-over [:response "ok"]))
                       (= "allowance-cap-exceeded" (get-in r-over [:response "error"]))
                       (true? (get-in r-rev [:response "ok"]))
                       (false? (get-in r-post-rev [:response "ok"]))
                       (= "allowance-revoked" (get-in r-post-rev [:response "error"]))))))

;; =============================================================================
;; 3. D4 Unit Tests: vault-status + Faucet Defaults (1M ECH / 720 Epochs) + CLI Inventory
;; =============================================================================

(deftest d4-vault-status-and-faucet-defaults-test
  (testing "vault-status inspects real bitecho.circles.vault state and verifies 7-bucket conservation"
    (let [root-kp (crypto/generate-keypair "d65-vault-root")
          root-pk (env2-h/kp->pk-hex root-kp)
          root-ms {:threshold 1 :pubkeys [root-pk]}
          p-hash (puzzle/puzzle-cid (vault/canonical-multisig-treasury-puzzle-source 1 [root-pk]))
          vst0 (assoc (vault/init-vaults-state {:network-uri "devnet.bitecho.org"
                                                :network-genesis-cid "gen-d65"
                                                :genesis-custody-supply 42000000000
                                                :root-unallocated 42000000000
                                                :chartered-vaults #{"vault:root/ecosystem"}})
                      :root-owner-multisig root-ms)
          sig-raw (crypto/sign (:private root-kp)
                               (fressian/encode-canonical
                                (vault/vault-create-signing-tuple
                                 {:network-uri "devnet.bitecho.org"
                                  :network-genesis-cid "gen-d65"
                                  :vault-id "vault:root/ecosystem"
                                  :entity-uri "devnet.bitecho.org/root/ecosystem"
                                  :custody-bucket :ecosystem
                                  :puzzle-hash p-hash
                                  :payer nil
                                  :balance 4200000000
                                  :created-epoch 0})))
          sig-hex (if (string? sig-raw) sig-raw (basalt/bytes->hex sig-raw))
          r-v (vault/create-vault vst0 {:vault-id "vault:root/ecosystem"
                                        :entity-uri "devnet.bitecho.org/root/ecosystem"
                                        :custody-bucket :ecosystem
                                        :puzzle-hash p-hash
                                        :balance 4200000000
                                        :created-epoch 0
                                        :funding-source :root-unallocated
                                        :root-signatures {root-pk sig-hex}})
          st (-> (hub-pers/init-light-state {:pubkey-hex root-pk} {:subnet-id "devnet.bitecho.org"})
                 (assoc :epoch 5 :vault-state (:state r-v)))
          res (hub-dispatch/handle-command st {"cmd" "vault-status"} (:private root-kp))
          resp (:response res)]
      (is (true? (get resp "ok")))
      (is (= 1 (get resp "vaults_count")))
      (is (true? (get resp "conservation_ok")))
      (is (= 37800000000 (get resp "root_unallocated")))
      (is (= 4200000000 (get-in resp ["vaults" "vault:root/ecosystem" "balance"])))))

  (testing "spend-dac-issue defaults to Simon's decided 1,000,000 ECH cap and 720-epoch (30-day) expiry"
    (let [issuer-kp (crypto/generate-keypair "d65-def-issuer")
          holder-kp (crypto/generate-keypair "d65-def-holder")
          st (-> (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex issuer-kp)} {:subnet-id "devnet.bitecho.org"})
                 (assoc :epoch 100))
          res (hub-dispatch/handle-command st
                                           {"cmd" "spend-dac-issue"
                                            "dac_id" "sdac-default"
                                            "holder" (env2-h/kp->pk-hex holder-kp)}
                                           (:private issuer-kp))
          resp (:response res)]
      (is (true? (get resp "ok")))
      (is (= 1000000 (get resp "cap")))
      (is (= 820 (get resp "expiry_epoch"))))))

(deftest d4-cli-verb-inventory-and-desugar-test
  (testing "Rule 6: All 5 D4 verbs are registered in supported-cli-verbs, desugar cleanly, and parse via parse-cli-command"
    (doseq [v ["spend-dac-issue" "spend-dac-list" "spend-dac-revoke" "spend-dac-spend" "vault-status"]]
      (is (contains? cli/supported-cli-verbs-set v) (str "Missing verb in supported-cli-verbs: " v))
      (is (contains? cli/legacy-verb-desugar-table v) (str "Missing verb in legacy-verb-desugar-table: " v))
      (let [parsed (cli/parse-cli-command [v])]
        (is (true? (:ok? parsed)) (pr-str parsed))
        (is (= v (:verb parsed)))))))
