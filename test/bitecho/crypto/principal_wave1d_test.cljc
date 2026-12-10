(ns bitecho.crypto.principal-wave1d-test
  "Wave 1D Strict-TDD tests:
   - Closes Axiom Wave 1C M1 (`:rotation-registry` live plumbing in `state_machine` + `:principal-rotate`),
     M2 + Lumen L1 (live `streamlet/verify-vote-signature` `:validator-keys` path + Spec §4 MTU budget gate
     + `normalize-validator-hex` nil on bad-checksum `echp1...`),
     Axiom L1 + Lumen L3 (`http/valid-pubkey-or-principal?` case-insensitive + `0x04` deploy audit test),
     Axiom L2 (`data/valid-principal-or-spki?` wired in `data/normalize-spki-hex`),
     Lumen L2 (`subnet.cljc:1166` + `circle/valid-spki-pubkey?`).
   - Verifies Wave 1D `light_node/core` `echp1...` acceptance & `:require-pqc-identity?` fail-closed gate."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as light-core]
            #?(:clj [bitecho.shell.http :as http])
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(defn- corrupt-bech32m-checksum
  [s]
  (let [last-ch (last s)
        flip (if (= \q last-ch) \p \q)]
    (str (subs s 0 (dec (count s))) flip)))

(deftest wave1d-axiom-m1-state-machine-rotation-registry-live-test
  (testing "Axiom M1: state_machine plumbs :rotation-registry into transfer-validation-opts and rejects retired v0 transfers live"
    (let [prov (pqc/default-mldsa65-provider)
          ed (crypto/generate-keypair)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          v0-id (fressian/bytes->hex (:public ed))
          v1-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          rot-rec (:record (principal/sign-rotation-record
                            {:prev-principal-id v0-id
                             :prev-signer {:signer-alg :ed25519 :signer-pk (:public ed) :signer-sk (:private ed)}
                             :new-principal-id v1-id
                             :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa) :signer-sk (:private-key dsa)}
                             :epoch 240300}
                            prov))
          st0 {:ledger {v0-id (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                        v1-id (account/map->AccountState {:balance 50000 :seq 0 :deps []})}
               :rotation-registry (principal/init-rotation-registry)
               :network-uri "devnet.bitecho.org"}
          ;; Apply :principal-rotate through live state_machine/handle-event
          step-res (sm/handle-event st0 {:type :principal-rotate :record rot-rec :dsa-provider prov})
          st1 (:state step-res)
          opts (sm/transfer-validation-opts st1)
          tx-v0-unsigned {:sender v0-id :receiver v1-id :amount 100 :seq 1 :deps []}
          tx-v0 (assoc tx-v0-unsigned :signature (crypto/sign-canonical (:private ed) (into (sorted-map) tx-v0-unsigned)))]
      (is (empty? (:commands step-res)))
      (is (= v1-id (principal/resolve-authoritative-id (:rotation-registry st1) v0-id)))
      (is (some? (:rotation-registry opts)))
      ;; Retired v0 transfer rejected via live transfer-validation-opts!
      (is (false? (account/validate-transfer (get-in st1 [:ledger v0-id]) tx-v0 opts)))
      ;; Lumen H1: :require-pqc-identity? true MUST reject legacy v0 :signature transfers in account/validate-transfer & apply-transfer!
      (let [strict-opts (sm/transfer-validation-opts (assoc st0 :require-pqc-identity? true))
            n1-opts (sm/transfer-validation-opts (assoc st0 :require-pqc-identity? false))]
        (is (true? (account/validate-transfer (get-in st0 [:ledger v0-id]) tx-v0 n1-opts)))
        (is (false? (account/validate-transfer (get-in st0 [:ledger v0-id]) tx-v0 strict-opts)))
        (is (= (:ledger st0) (account/apply-transfer (:ledger st0) tx-v0 strict-opts)))))))

(deftest wave1d-axiom-m2-streamlet-live-vote-and-mtu-budget-test
  (testing "Axiom M2 + Lumen L1: verify-vote-signature dispatches to verify-vote-principal via :validator-keys & pure ML-DSA-65 committee stays within 64 KiB budget"
    (let [prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          val-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          bad-pid (corrupt-bech32m-checksum val-pid)
          b-hash "block-hash-wave1d-0001"
          signed (streamlet/sign-vote-principal val-pid {:alg :mldsa65 :sk-bytes (:private-key dsa)}
                                                (fressian/utf8->bytes b-hash) prov)
          vote {:voter val-pid
                :block-hash b-hash
                :voter-signature (basalt/bytes->hex (:sig signed))}
          kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa)}
          ;; Direct dispatch through verify-vote-signature with epoch :validator-keys descriptor
          ok-direct? (streamlet/verify-vote-signature vote kdesc {:dsa-provider prov})
          ok-via-opts? (streamlet/verify-vote-signature vote nil {:validator-keys {val-pid kdesc} :dsa-provider prov})
          bad-tamper? (streamlet/verify-vote-signature (assoc vote :block-hash "tampered") kdesc {:dsa-provider prov})
          ;; Spec §4 MTU budget gate: 6-validator pure ML-DSA-65 vote QC (no inline 1,952 B pks << 64 KiB!)
          mtu-budget (pqc/phase2-mtu-budget {:quorum-sigs 6
                                             :payload-bytes (* 6 (count val-pid))
                                             :include-pubkeys? false})
          mtu-check (pqc/check-phase2-frame-budget mtu-budget {:transport-class :authenticated})
          ;; Lumen M1: live streamlet/accumulate-vote via state :validator-keys
          st-vote {:blocks {b-hash {:epoch 1}}
                   :validator-keys {val-pid kdesc}
                   :block-votes {}
                   :notarized-blocks #{}}
          st-after (streamlet/accumulate-vote st-vote vote kdesc 1)]
      ;; Bad-checksum echp1... returns nil from normalize-validator-hex
      (is (nil? (streamlet/normalize-validator-hex bad-pid)))
      (is (= val-pid (streamlet/normalize-validator-hex val-pid)))
      (is (true? ok-direct?))
      (is (true? ok-via-opts?))
      (is (false? bad-tamper?))
      (is (true? (:ok? mtu-check)))
      (is (contains? (:notarized-blocks st-after) b-hash)))))

(deftest wave1d-lows-and-light-node-require-pqc-gate-test
  (testing "Axiom L1/L2 + Lumen L2/L3 + Wave 1D light-node echp1 & :require-pqc-identity? gate"
    (let [prov (pqc/default-mldsa65-provider)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          dsa3 (pqc/mldsa65-keygen prov)
          _ (do (is (true? (:ok? dsa1))) (is (true? (:ok? dsa2))) (is (true? (:ok? dsa3))))
          pid1 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
          bad-pid (corrupt-bech32m-checksum pid1)
          ed (crypto/generate-keypair)
          v0-spki (fressian/bytes->hex (:public ed))
          ;; 0x04 2-of-3 ML-DSA-65 multisig deploy audit record (Lumen L3)
          ms-built (principal/build-mldsa65-multisig-descriptor 2 [(:public-key dsa1) (:public-key dsa2) (:public-key dsa3)])
          ms-pid (:principal-id ms-built)
          base-rec (deploy/make-audit-record {:seq 1
                                              :prev-hash deploy/genesis-prev-hash
                                              :epoch 240301
                                              :timestamp-ms 2403010000
                                              :event-type :code-switch
                                              :payload {:node-id "ns1" :stage :fleet}
                                              :signer ms-pid})
          canon-bytes (fressian/encode-canonical (deploy/canonical-audit-record-payload base-rec))
          p1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :pointer} canon-bytes prov))
          p2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa2) :signer-sk (:private-key dsa2) :context :pointer} canon-bytes prov))
          ms-rec (assoc base-rec
                        :signature "principal-proof"
                        :principal-proof {:principal-id ms-pid
                                          :signer-alg :multisig-mldsa65
                                          :multisig-descriptor (:descriptor ms-built)
                                          :member-proofs [p1 p2]})]
      ;; Lumen L3: 0x04 2-of-3 multisig deploy audit record passes
      (is (true? (:valid? (deploy/verify-audit-record ms-rec deploy/genesis-prev-hash))))
      ;; Lumen L2: circle/valid-spki-pubkey? accepts checksum-verified echp1... & rejects bad checksum
      (is (true? (circle/valid-spki-pubkey? pid1)))
      (is (false? (circle/valid-spki-pubkey? bad-pid)))
      ;; Axiom L2: data/valid-principal-or-spki? wired in data/normalize-spki-hex
      (is (true? (data/valid-principal-or-spki? pid1)))
      (is (false? (data/valid-principal-or-spki? bad-pid)))
      ;; Lumen L2: subnet directory normalizer accepts echp1... & rejects bad checksum
      (is (= pid1 (subnet/normalize-principal-or-pubkey pid1)))
      (is (nil? (subnet/normalize-principal-or-pubkey bad-pid)))
      ;; Wave 1D: light_node/core accepts echp1... & rejects bad checksum
      (is (true? (light-core/valid-pubkey-hex? pid1)))
      (is (false? (light-core/valid-pubkey-hex? bad-pid)))
      (is (= pid1 (light-core/normalize-pubkey-hex (str/upper-case pid1))))
      ;; Wave 1D: :require-pqc-identity? policy gate in state_machine/transfer-validation-opts
      (let [strict-opts (sm/transfer-validation-opts {:network-uri "devnet.bitecho.org" :require-pqc-identity? true})
            n1-opts (sm/transfer-validation-opts {:network-uri "devnet.bitecho.org" :require-pqc-identity? false})]
        (is (false? (:allow-v0? strict-opts)))
        (is (true? (:allow-v0? n1-opts)))
        (is (false? (:ok? (principal/normalize-id v0-spki {:allow-v0? (:allow-v0? strict-opts)})))))
      ;; Axiom L1 + Lumen L3: JVM HTTP helper accepts lowercase + uppercase echp1... & rejects bad checksum
      #?(:clj
         (do
           (is (true? (http/valid-pubkey-or-principal? pid1)))
           (is (true? (http/valid-pubkey-or-principal? (str/upper-case pid1))))
           (is (false? (http/valid-pubkey-or-principal? bad-pid))))))))
