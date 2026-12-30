(ns bitecho.core.genesis-and-schema-test
  "Canonical domain test suite: genesis reset, light genesis cache clearing, schema digest & fee controller, core protocol extensions, and delivery telemetry."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.bip043 :as bip043]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as light-cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.schema :as schema]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.sync.core :as sync-core]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])))

;; =============================================================================
;; Section: option_b_genesis_reset
;; =============================================================================

(defn- det-cid64
  [label]
  (basalt/bytes->hex (env2-h/det-bytes-32 label)))

(defn- make-mldsa65-signer
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "ob4-signer-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(defn- make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair label)]
    {:label label
     :pubkey (basalt/bytes->hex (:public kp))
     :privkey (:private kp)}))

(defn- make-w4-ms
  [threshold signers]
  (let [res (principal/build-mldsa65-multisig-descriptor threshold (mapv :pk signers))]
    {:threshold threshold
     :signers signers
     :descriptor (:descriptor res)
     :principal-id (:principal-id res)}))

;; Deterministic test fixture keys (cached once per runtime so defspec runs fast in JVM & CLJS)
(def ^:private fx-s1 (make-mldsa65-signer "s1"))
(def ^:private fx-s2 (make-mldsa65-signer "s2"))
(def ^:private fx-s3 (make-mldsa65-signer "s3"))
(def ^:private fx-outsider (make-mldsa65-signer "outsider"))
(def ^:private fx-ms-2of3 (make-w4-ms 2 [fx-s1 fx-s2 fx-s3]))
(def ^:private fx-ms-1of3 (make-w4-ms 1 [fx-s1 fx-s2 fx-s3]))
(def ^:private fx-ms-untrusted (make-w4-ms 2 [fx-s1 fx-s2 fx-outsider]))

(defn- make-dirty-gen1-state
  [trusted-auths pre-ledger {:keys [escrow-amt bounty-amt vault-amt rollup-cap htlc-amt]
                             :or {escrow-amt 50000
                                  bounty-amt 25000
                                  vault-amt 75000
                                  rollup-cap 40000
                                  htlc-amt 15000}}]
  (let [alice (det-cid64 "alice-pk")
        bob (det-cid64 "bob-pk")
        hl (det-cid64 "htlc-hashlock-1")
        pcid (det-cid64 "puzzle-cid-1")
        htlc0 (htlc/init-htlc-ledger {[alice :ECHO] (+ htlc-amt 5000)})
        htlc1 (:ledger (htlc/lock-htlc htlc0 {:htlc-id "htlc-gen1-1"
                                              :sender alice
                                              :receiver bob
                                              :asset-id :ECHO
                                              :amount htlc-amt
                                              :hashlock hl
                                              :timelock-epoch 500
                                              :current-epoch 10}))
        sh0 (cell-shadow/init-shadow-state {:network-uri "devnet.bitecho.org"
                                            :network-genesis-cid (det-cid64 "gen1-cid")
                                            :mode :shadow-read-only})
        [sh1 _] (cell-shadow/apply-shadow-op sh0 {:op :lock
                                                  :origin-kind :escrow
                                                  :origin-id "esc-gen1-1"
                                                  :owner alice
                                                  :amount escrow-amt
                                                  :asset-id :ECHO
                                                  :puzzle-cid pcid
                                                  :epoch 10})]
    {:epoch 420
     :last-executed-finalized-epoch 419
     :network-generation 1
     :network-genesis-cid (det-cid64 "gen1-cid")
     :config {:network :devnet
              :network-uri "devnet.bitecho.org"
              :network-genesis-cid (det-cid64 "gen1-cid")}
     :trusted-deploy-authorities (set trusted-auths)
     :validators (vec trusted-auths)
     :ledger pre-ledger
     ;; Preserved storage / pointers / audit records
     :audit-log [{:seq 1 :event :gen1-boot}]
     :audit-trail [(deploy/make-audit-record {:seq 1 :epoch 1 :event-type :bip-ratified :payload {:id "bip-059"}})]
     :subnet-pointers {"devnet.bitecho.org" {:seq 10 :cid (det-cid64 "subnet-ptr")}}
     :storage {(det-cid64 "blob-1") {:bytes [1 2 3] :pinned? true}}
     ;; Dirty Gen-1 locked ledgers & cell maps
     :escrows {"esc-gen1-1" {:status :locked :amount escrow-amt :payer alice :receiver bob}}
     :bounty-escrows {"bnt-gen1-1" {:status :open :gross-amount bounty-amt :payer alice}}
     :vaults {"vault-gen1-1" {:balance vault-amt :owner alice}}
     :vault-spend-dacs {"dac-gen1-1" {:vault-id "vault-gen1-1" :cap 1000 :spent 200}}
     :chartered-vaults #{"vault-gen1-1"}
     :rollup-ledger {:escrows {"rlp-gen1-1" {:asset-id :ECHO :cap rollup-cap :spent 100 :refunded? false}}
                     :channels {"ch-gen1-1" {:settled-seq 7 :settled-amt 900}}}
     :settled-escrow-ids #{"esc-settled-old"}
     :cells {"cell-gen1-1" {:amount 999 :owner alice}}
     :cell-nullifiers {"null-gen1-1" 418}
     :rev-by-origin {[:escrow "esc-gen1-1"] 2}
     :durable {:bridge/htlc htlc1
               :custom-preserved {:keep true}}
     :cell-shadow sh1
     ;; Dirty Gen-1 BFT consensus caches
     :blocks {"blk-419" {:epoch 419 :hash "blk-419"}}
     :notarized-blocks #{"blk-419"}
     :finalized-blocks #{"blk-419"}
     :executed-finalized-blocks #{"blk-419"}
     :executed-finalized-blocks-order ["blk-419"]
     :settled-escrow-order ["esc-settled-old"]
     :block-vote-proofs {"blk-419" {:qc true}}
     :future-votes {421 #{"v1"}}
     :latest-checkpoint {:epoch 419 :state-root (det-cid64 "old-root")}
     :latest-finalized-block-hash "blk-419"
     :latest-finalized-block {:epoch 419 :hash "blk-419"}
     :validator-set-history {0 {:committee (vec trusted-auths) :quorum-threshold 2}}
     ;; Dirty Gen-1 treasury / mint / fee-controller & epoch-keyed trackers (H1 r2)
     :last-pruned-mint-epoch 371400
     :treasury {:last-fee-controller-epoch 371400 :fee-scale-bps 25000 :last-k-bps 8500}
     :fee-scale-bps 25000
     :minted-epochs #{371399}
     :total-minted 999999
     :total-burned 55555
     :mint-dust 12
     :unclaimed-mint 34
     :sunset-custody-burned 77
     :root-unallocated 88
     :epoch-burns {371400 100}
     :epoch-settlement-takes {371400 50}
     :epoch-mint-dust {371400 3}
     :epoch-unclaimed-mint {371400 4}
     :skipped-custody-allocations [{:epoch 371400 :bucket :team}]
     :block-votes {"b1" #{"v1"}}
     :voted-epochs #{371400}
     :epoch-voters {371400 #{"v1"}}
     :block-depths {"b1" 419}
     :executed-root-depths {"b1" 419}
     :known-receipt-ids #{"r1"}
     :known-receipt-order ["r1"]
     :executed-receipt-ids #{"r1"}
     :executed-receipt-order ["r1"]
     :receipt-epochs {"r1" 371400}
     :executed-receipts-by-epoch {371400 #{"r1"}}
     :receipt-seq 999
     :pruned-notarized-count 500
     :pruned-finalized-count 400
     :voucher-seqs {"v1" 10}
     :pending-vouchers [{:epoch 371400}]
     :settled-voucher-tuples #{["v1" 10]}
     :failed-vouchers [{:epoch 371400}]
     :epoch-participation {371400 #{"v1"}}
     :attested-participation {371400 #{"v1"}}
     :settled-transcript-pairs #{["a" "b"]}
     :frozen-epoch-messages {371400 #{"m1"}}
     :frozen-epoch-message-roles {371400 {:echo #{"m1"}}}
     :peer-frozen-logs {"v1" {371400 []}}
     :messages {"m1" {:epoch 371400}}
     :message-epochs {"m1" 371400}
     :epoch-to-messages {371400 #{"m1"}}
     :epoch-to-message-roles {371400 {:echo #{"m1"}}}
     :pending-receipts [{:receipt-id "old-rcpt"}]
     :mempool [{:tx-id "old-tx"}]
     :head-hash "blk-419"}))

;; =============================================================================
;; OB-4: W4_MS 0x04 :principal-proof Quorum Unit & Adversarial Tests
;; =============================================================================

(deftest ob4-w4-ms-genesis-reset-quorum-and-adversarial-test
  (let [alice (det-cid64 "ob4-alice")
        bob (det-cid64 "ob4-bob")
        pre-ledger {alice (account/map->AccountState {:balance 2000000 :seq 12 :deps ["tx-12"]})
                    bob (account/map->AccountState {:balance 3500000 :seq 7 :deps ["tx-7"]})}
        preserved-blob (deploy/make-preserved-accounts-blob pre-ledger)
        gen2-cid (det-cid64 "gen2-network-genesis-cid")
        base-spec {:network "devnet"
                   :seq 1
                   :from-generation 1
                   :to-generation 2
                   :preserved-accounts-cid (:cid preserved-blob)
                   :network-genesis-cid (str/upper-case gen2-cid)
                   :policy-theta config/ratified-theta-star
                   :ratified-bip-cid (det-cid64 "bip-059-ratified")}
        st-base (make-dirty-gen1-state #{(:principal-id fx-ms-2of3)
                                         (:principal-id fx-ms-1of3)
                                         (:principal-id fx-s1)
                                         (:principal-id fx-s2)}
                                       pre-ledger
                                       {})]
    (testing "OB-4 PASS: 2-of-3 W4_MS 0x04 :principal-proof succeeds and sets :signer = ms-pid in audit record"
      (let [signed (deploy/sign-genesis-reset-pointer-w4-ms
                    (:descriptor fx-ms-2of3) [fx-s1 fx-s2] base-spec)
            _ (is (true? (:ok? signed)))
            ptr (:pointer signed)
            res (deploy/execute-balance-preserving-genesis-reset st-base ptr preserved-blob)
            st' (:state res)
            audit-rec (peek (:audit-trail st'))]
        (is (true? (:ok? res)))
        (is (= 2 (:network-generation res)))
        (is (= 2 (:network-generation st')))
        (is (= 0 (:epoch st')))
        (is (= (:principal-id fx-ms-2of3) (:signer audit-rec)))
        (is (= :genesis-reset-executed (:event-type audit-rec)))
        (is (true? (:valid? (deploy/verify-audit-record audit-rec (:record-hash (peek (:audit-trail st-base)))))))
        (is (= gen2-cid (:network-genesis-cid st')))
        (is (= gen2-cid (get-in st' [:config :network-genesis-cid])))))

    (testing "OB-4 PASS/FAIL: :principal-proofs map with 2 distinct trusted 0x03 ML-DSA-65 signers passes, 1 fails closed"
      (let [payload-bytes (crypto/canonical-signing-bytes (deploy/canonical-genesis-reset-payload base-spec))
            pf1 (:proof (principal/sign-principal-proof
                         {:signer-alg :mldsa65 :signer-pk (:pk fx-s1) :signer-sk (:sk fx-s1) :context :pointer}
                         payload-bytes (pqc/default-mldsa65-provider)))
            pf2 (:proof (principal/sign-principal-proof
                         {:signer-alg :mldsa65 :signer-pk (:pk fx-s2) :signer-sk (:sk fx-s2) :context :pointer}
                         payload-bytes (pqc/default-mldsa65-provider)))
            ptr-2 (assoc base-spec :principal-proofs {(:principal-id fx-s1) pf1 (:principal-id fx-s2) pf2})
            ptr-1 (assoc base-spec :principal-proofs {(:principal-id fx-s1) pf1})
            r2 (deploy/execute-balance-preserving-genesis-reset st-base ptr-2 preserved-blob)
            r1 (deploy/execute-balance-preserving-genesis-reset st-base ptr-1 preserved-blob)]
        (is (true? (:ok? r2)))
        (is (false? (:ok? r1)))
        (is (= :insufficient-reset-quorum (:cause r1)))))

    (testing "OB-4 FAIL CLOSED: 1-of-3 member proof on 2-of-3 descriptor fails closed"
      (let [signed (deploy/sign-genesis-reset-pointer-w4-ms
                    (:descriptor fx-ms-2of3) [fx-s1] base-spec)
            res (deploy/execute-balance-preserving-genesis-reset st-base (:pointer signed) preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= 1 (get-in (:state res) [:diagnostics :genesis-reset-rejected])))
        (is (= :fx/diagnose (:fx/type (first (:effects res)))))))

    (testing "OB-4 FAIL CLOSED: 1-of-3 W4_MS descriptor (threshold 1) fails closed even if trusted"
      (let [signed (deploy/sign-genesis-reset-pointer-w4-ms
                    (:descriptor fx-ms-1of3) [fx-s1] base-spec)
            res (deploy/execute-balance-preserving-genesis-reset st-base (:pointer signed) preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= :insufficient-reset-quorum (:cause res)))
        (is (= 1 (get-in (:state res) [:diagnostics :genesis-reset-rejected])))))

    (testing "OB-4 FAIL CLOSED: single 0x03 ML-DSA-65 proof fails closed (below 2-of-N quorum)"
      (let [spec (assoc base-spec :author-pubkey (:principal-id fx-s1))
            payload-bytes (crypto/canonical-signing-bytes (deploy/canonical-genesis-reset-payload spec))
            pf (:proof (principal/sign-principal-proof
                        {:signer-alg :mldsa65 :signer-pk (:pk fx-s1) :signer-sk (:sk fx-s1) :context :pointer}
                        payload-bytes
                        (pqc/default-mldsa65-provider)))
            ptr (assoc spec :principal-proof pf)
            res (deploy/execute-balance-preserving-genesis-reset st-base ptr preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= :insufficient-reset-quorum (:cause res)))))

    (testing "OB-4 FAIL CLOSED: revoked member in W4_MS :member-proofs is rejected"
      (let [signed (deploy/sign-genesis-reset-pointer-w4-ms
                    (:descriptor fx-ms-2of3) [fx-s1 fx-s2] base-spec)
            st-revoked (assoc st-base :revoked-deploy-authorities #{(:principal-id fx-s2)})
            res (deploy/execute-balance-preserving-genesis-reset st-revoked (:pointer signed) preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= :revoked-deploy-authority (:cause res)))))

    (testing "OB-4 FAIL CLOSED: revoked W4_MS author principal itself is rejected"
      (let [signed (deploy/sign-genesis-reset-pointer-w4-ms
                    (:descriptor fx-ms-2of3) [fx-s1 fx-s2] base-spec)
            st-revoked (assoc-in st-base [:config :revoked-deploy-authorities] #{(:principal-id fx-ms-2of3)})
            res (deploy/execute-balance-preserving-genesis-reset st-revoked (:pointer signed) preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= :revoked-deploy-authority (:cause res)))))

    (testing "OB-4 FAIL CLOSED: untrusted W4_MS author is rejected"
      (let [signed (deploy/sign-genesis-reset-pointer-w4-ms
                    (:descriptor fx-ms-untrusted) [fx-s1 fx-s2] base-spec)
            res (deploy/execute-balance-preserving-genesis-reset st-base (:pointer signed) preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= :unauthorized-reset-authority (:cause res)))))

    (testing "OB-4 FAIL CLOSED: invalid :principal-proof NEVER falls back to valid legacy Ed25519 :signatures"
      (let [ed1 (make-ed25519-signer "ob4-ed1")
            ed2 (make-ed25519-signer "ob4-ed2")
            ed3 (make-ed25519-signer "ob4-ed3")
            st-mixed (assoc st-base
                            :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)
                                                          (:pubkey ed1) (:pubkey ed2) (:pubkey ed3)}
                            :validators [(:pubkey ed1) (:pubkey ed2) (:pubkey ed3)])
            legacy-ptr (deploy/build-signed-genesis-reset-pointer [ed1 ed2 ed3] base-spec)
            ;; G-B3a: pure legacy Ed25519 reset pointer fails closed unconditionally (:pqc-reset-proof-required)
            res-legacy (deploy/execute-balance-preserving-genesis-reset st-mixed legacy-ptr preserved-blob)
            _ (is (false? (:ok? res-legacy)))
            _ (is (= :pqc-reset-proof-required (:cause res-legacy)))
            ;; Attach an invalid 1-of-3 W4_MS proof alongside valid Ed25519 :signatures
            bad-pqc (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                               (:descriptor fx-ms-2of3) [fx-s1] base-spec))
            hybrid-bad (assoc legacy-ptr
                              :author-pubkey (:principal-id fx-ms-2of3)
                              :principal-proof (:principal-proof bad-pqc))
            res-bad (deploy/execute-balance-preserving-genesis-reset st-mixed hybrid-bad preserved-blob)
            ;; Also malformed non-map :principal-proof alongside valid Ed25519 :signatures
            res-malformed (deploy/execute-balance-preserving-genesis-reset
                           st-mixed (assoc legacy-ptr :principal-proof "not-a-proof") preserved-blob)]
        (is (false? (:ok? res-bad)))
        (is (= :genesis-reset-rejected (:error res-bad)))
        (is (false? (:ok? res-malformed)))
        (is (= :genesis-reset-rejected (:error res-malformed)))))

    (testing "OB-4 FAIL CLOSED: tampered :preserved-accounts-cid, :network-genesis-cid, or :to-generation <= cur-gen"
      (let [signed (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                              (:descriptor fx-ms-2of3) [fx-s1 fx-s3] base-spec))
            res-tamper-cid (deploy/execute-balance-preserving-genesis-reset
                            st-base (assoc signed :preserved-accounts-cid (det-cid64 "tampered-cid")) preserved-blob)
            res-tamper-ngc (deploy/execute-balance-preserving-genesis-reset
                            st-base (assoc signed :network-genesis-cid (det-cid64 "tampered-ngc")) preserved-blob)
            res-bad-blob (deploy/execute-balance-preserving-genesis-reset
                          st-base signed (assoc preserved-blob :bytes (fressian/utf8->bytes "corrupted")))
            same-gen-ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                                    (:descriptor fx-ms-2of3) [fx-s1 fx-s2]
                                    (assoc base-spec :to-generation 1)))
            res-same-gen (deploy/execute-balance-preserving-genesis-reset st-base same-gen-ptr preserved-blob)
            bad-ngc-ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                                   (:descriptor fx-ms-2of3) [fx-s1 fx-s2]
                                   (assoc base-spec :network-genesis-cid "not-a-64-hex-cid")))
            res-bad-ngc (deploy/execute-balance-preserving-genesis-reset st-base bad-ngc-ptr preserved-blob)]
        (is (false? (:ok? res-tamper-cid)))
        (is (false? (:ok? res-tamper-ngc)))
        (is (false? (:ok? res-bad-blob)))
        (is (= :preserved-accounts-cid-mismatch (:cause res-bad-blob)))
        (is (false? (:ok? res-same-gen)))
        (is (= :invalid-network-generation (:cause res-same-gen)))
        (is (false? (:ok? res-bad-ngc)))
        (is (= :invalid-network-genesis-cid (:cause res-bad-ngc)))))

    (testing "OB-4 FAIL CLOSED: :require-pqc-identity? true rejects legacy Ed25519 :signatures-only pointer"
      (let [ed1 (make-ed25519-signer "pqc-req-ed1")
            ed2 (make-ed25519-signer "pqc-req-ed2")
            st-pqc (assoc st-base
                          :require-pqc-identity? true
                          :trusted-deploy-authorities #{(:pubkey ed1) (:pubkey ed2)})
            legacy-ptr (deploy/build-signed-genesis-reset-pointer [ed1 ed2] base-spec)
            res (deploy/execute-balance-preserving-genesis-reset st-pqc legacy-ptr preserved-blob)]
        (is (false? (:ok? res)))
        (is (= :genesis-reset-rejected (:error res)))
        (is (= :pqc-reset-proof-required (:cause res)))))))

;; =============================================================================
;; OB-5: Clean Gen-1 5-Ledger + bridge/htlc + :cell-shadow + Consensus Reset
;; =============================================================================

(deftest ob5-clean-gen1-ledgers-htlc-shadow-and-preservation-test
  (testing "OB-5: execute-balance-preserving-genesis-reset cleanly zeroes ALL gen-1 locked ledgers, bridge/htlc, cell-shadow, and BFT caches while preserving storage/pointers/audit/authorities"
    (let [alice (det-cid64 "ob5-alice")
          bob (det-cid64 "ob5-bob")
          pre-ledger {alice (account/map->AccountState {:balance 1500000000000000 :seq 55 :deps ["tx-55"]})
                      bob   (account/map->AccountState {:balance 2700000000000000 :seq 18 :deps ["tx-18"]})}
          expected-supply 4200000000000000
          preserved-blob (deploy/make-preserved-accounts-blob pre-ledger)
          gen2-cid (det-cid64 "ob5-gen2-cid")
          st0 (make-dirty-gen1-state #{(:principal-id fx-ms-2of3)} pre-ledger {})
          ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                         (:descriptor fx-ms-2of3) [fx-s2 fx-s3]
                         {:network "devnet"
                          :seq 2
                          :from-generation 1
                          :to-generation 2
                          :preserved-accounts-cid (:cid preserved-blob)
                          :network-genesis-cid gen2-cid
                          :policy-theta config/ratified-theta-star
                          :ratified-bip-cid (det-cid64 "ob5-bip")}))
          res (deploy/execute-balance-preserving-genesis-reset st0 ptr preserved-blob)
          st1 (:state res)
          st2 (deploy/reserve-genesis-v2-cell-state st1 {:network-genesis-cid (str " " (str/upper-case gen2-cid) " ")})
          cons-check (vault/verify-8-bucket-conservation
                      (assoc st2 :genesis-custody-supply expected-supply :total-minted 0 :total-burned 0 :sunset-custody-burned 0 :root-unallocated 0)
                      {:hard-cap expected-supply})]
      (is (true? (:ok? res)))
      ;; All 5 locked ledgers + cell maps + bridge/htlc + cell-shadow cleanly zeroed
      (is (= {} (:escrows st1)))
      (is (= {} (:bounty-escrows st1)))
      (is (= {} (:vaults st1)))
      (is (= {} (:vault-spend-dacs st1)))
      (is (= #{} (:chartered-vaults st1)))
      (is (= {:escrows {} :channels {}} (:rollup-ledger st1)))
      (is (= #{} (:settled-escrow-ids st1)))
      (is (= {} (:cells st1)))
      (is (= {} (:cell-nullifiers st1)))
      (is (= {} (:rev-by-origin st1)))
      (is (= (htlc/init-htlc-ledger) (get-in st1 [:durable :bridge/htlc])))
      (is (nil? (:cell-shadow st1)))
      ;; All Gen-1 BFT consensus caches & epoch/FIFO trackers cleanly zeroed (H1 r2)
      (is (= {} (:blocks st1)))
      (is (= #{} (:notarized-blocks st1)))
      (is (= #{} (:finalized-blocks st1)))
      (is (= #{} (:executed-finalized-blocks st1)))
      (is (= [] (:executed-finalized-blocks-order st1)))
      (is (= [] (:settled-escrow-order st1)))
      (is (= {} (:block-vote-proofs st1)))
      (is (= {} (:future-votes st1)))
      (is (nil? (:latest-checkpoint st1)))
      (is (nil? (:latest-finalized-block-hash st1)))
      (is (nil? (:latest-finalized-block st1)))
      (is (= {} (:validator-set-history st1)))
      (is (= {} (:block-votes st1)))
      (is (= #{} (:voted-epochs st1)))
      (is (= {} (:epoch-voters st1)))
      (is (= {} (:block-depths st1)))
      (is (= {} (:executed-root-depths st1)))
      (is (= #{} (:known-receipt-ids st1)))
      (is (= [] (:known-receipt-order st1)))
      (is (= #{} (:executed-receipt-ids st1)))
      (is (= [] (:executed-receipt-order st1)))
      (is (= {} (:receipt-epochs st1)))
      (is (= {} (:executed-receipts-by-epoch st1)))
      (is (= 0 (:receipt-seq st1)))
      (is (= 0 (:pruned-notarized-count st1)))
      (is (= 0 (:pruned-finalized-count st1)))
      ;; All Gen-1 treasury / mint / fee-controller & voucher/gossip epoch windows cleanly reset (H1 r2)
      (is (= -1 (:last-pruned-mint-epoch st1)))
      (is (= {} (:treasury st1)))
      (is (not (contains? st1 :fee-scale-bps)))
      (is (= #{} (:minted-epochs st1)))
      (is (= 0 (:total-minted st1)))
      (is (= 0 (:total-burned st1)))
      (is (= 0 (:mint-dust st1)))
      (is (= 0 (:unclaimed-mint st1)))
      (is (= 0 (:sunset-custody-burned st1)))
      (is (= 0 (:root-unallocated st1)))
      (is (= {} (:epoch-burns st1)))
      (is (= {} (:epoch-settlement-takes st1)))
      (is (= {} (:epoch-mint-dust st1)))
      (is (= {} (:epoch-unclaimed-mint st1)))
      (is (= [] (:skipped-custody-allocations st1)))
      (is (= {} (:voucher-seqs st1)))
      (is (= [] (:pending-vouchers st1)))
      (is (= #{} (:settled-voucher-tuples st1)))
      (is (= [] (:failed-vouchers st1)))
      (is (= {} (:epoch-participation st1)))
      (is (= {} (:attested-participation st1)))
      (is (= #{} (:settled-transcript-pairs st1)))
      (is (= {} (:frozen-epoch-messages st1)))
      (is (= {} (:frozen-epoch-message-roles st1)))
      (is (= {} (:peer-frozen-logs st1)))
      (is (= {} (:messages st1)))
      (is (= {} (:message-epochs st1)))
      (is (= {} (:epoch-to-messages st1)))
      (is (= {} (:epoch-to-message-roles st1)))
      ;; :network-genesis-cid stamped at BOTH top-level and :config
      (is (= gen2-cid (:network-genesis-cid st1)))
      (is (= gen2-cid (get-in st1 [:config :network-genesis-cid])))
      ;; 100% preserved storage, pointers, audit-log, audit-trail, authorities, validators, other :durable keys
      (is (= (:storage st0) (:storage st1)))
      (is (= (:subnet-pointers st0) (:subnet-pointers st1)))
      (is (= (:audit-log st0) (:audit-log st1)))
      (is (= (inc (count (:audit-trail st0))) (count (:audit-trail st1))))
      (is (= (:trusted-deploy-authorities st0) (:trusted-deploy-authorities st1)))
      (is (= (:validators st0) (:validators st1)))
      (is (= {:keep true} (get-in st1 [:durable :custom-preserved])))
      ;; Exact 4.2e15 supply conservation with 0 gen-1 lock leakage
      (is (= expected-supply (reduce + 0 (map (comp :balance val) (:ledger st1)))))
      (is (true? (:ok? cons-check)))
      (is (= expected-supply (get-in cons-check [:buckets :liquid])))
      (is (zero? (get-in cons-check [:buckets :escrows])))
      (is (zero? (get-in cons-check [:buckets :bounties])))
      (is (zero? (get-in cons-check [:buckets :vaults])))
      (is (zero? (get-in cons-check [:buckets :rollup-escrows])))
      ;; reserve-genesis-v2-cell-state initializes missing [:durable :bridge/htlc], stamps valid 64-hex, and ignores invalid CID (L2 r2)
      (let [bare (deploy/reserve-genesis-v2-cell-state {:config {}} {:network-genesis-cid (str/upper-case gen2-cid)})
            bad-cid (deploy/reserve-genesis-v2-cell-state {:config {}} {:network-genesis-cid "not-a-valid-64-hex-cid"})]
        (is (= (htlc/init-htlc-ledger) (get-in bare [:durable :bridge/htlc])))
        (is (= gen2-cid (:network-genesis-cid bare)))
        (is (= gen2-cid (get-in bare [:config :network-genesis-cid])))
        (is (nil? (:network-genesis-cid bad-cid)))
        (is (nil? (get-in bad-cid [:config :network-genesis-cid]))))))

  (testing "H1 r2: Gen-2 epoch-1 apply-epoch-treasury-boundary executes minting AND fee-controller stepping cleanly (not frozen by Gen-1 epoch 371400)"
    (let [v0-kp (crypto/generate-keypair "ob5-r2-v0")
          cust-kp (crypto/generate-keypair "ob5-r2-custody")
          tr-kp (crypto/generate-keypair "ob5-r2-treasury")
          v0 (basalt/bytes->hex (:public v0-kp))
          cust (basalt/bytes->hex (:public cust-kp))
          tr-pub (basalt/bytes->hex (:public tr-kp))
          pre-ledger {cust (account/map->AccountState {:balance 10000000000 :seq 3 :deps ["d0"]})
                      v0   (account/map->AccountState {:balance 4500000000 :seq 8 :deps ["d1"]})}
          blob (deploy/make-preserved-accounts-blob pre-ledger)
          gen2-cid (det-cid64 "ob5-r2-gen2-cid")
          optb-theta (merge config/ratified-theta-star
                            config/bip058-testnet-genesis-defaults
                            {:custody-pubkeys #{cust}
                             :emission-mode :burn-and-recycle
                             :fee-controller-enabled? true
                             :fee-scale-bps 10000
                             :sub-units-per-ech 1
                             :hard-cap-atomic treasury/hard-cap
                             :treasury-trailing-epochs 1
                             :treasury-pubkey tr-pub})
          st0 (-> (make-dirty-gen1-state #{(:principal-id fx-ms-2of3)} pre-ledger {})
                  (assoc :validators [v0]
                         :epoch 371400))
          ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                         (:descriptor fx-ms-2of3) [fx-s1 fx-s2]
                         {:network "devnet"
                          :seq 3
                          :from-generation 1
                          :to-generation 2
                          :preserved-accounts-cid (:cid blob)
                          :network-genesis-cid gen2-cid
                          :policy-theta optb-theta}))
          reset-res (deploy/execute-balance-preserving-genesis-reset st0 ptr blob)
          st-reset (:state reset-res)
          ;; Seed fresh Gen-2 epoch-0 burn + active-duty validator work and advance to Gen-2 epoch 1
          st-gen2 (-> st-reset
                      (assoc :epoch-burns {0 10000000}
                             :validator-attested-work {v0 10}
                             :mesh-nodes [{:pubkey v0 :weight 1}]
                             :mesh-attested-work {v0 10}))
          st-ep1 (sm/apply-epoch-treasury-boundary st-gen2 1)]
      (is (true? (:ok? reset-res)))
      (is (= -1 (:last-pruned-mint-epoch st-reset)))
      (is (= {} (:treasury st-reset)))
      (is (= 10000 (:fee-scale-bps st-reset)))
      ;; Fee controller stepped cleanly at Gen-2 epoch 1 (NOT frozen at Gen-1 371400!)
      (is (= 1 (get-in st-ep1 [:treasury :last-fee-controller-epoch])))
      (is (some? (get-in st-ep1 [:treasury :fee-controller])))
      (is (< (:fee-scale-bps st-ep1) 10000))
      (is (= 7450 (get-in st-ep1 [:treasury :last-k-bps])))
      ;; Epoch-1 treasury minting executed cleanly (NOT frozen by :last-pruned-mint-epoch 371400!)
      (is (contains? (:minted-epochs st-ep1) 1))
      (is (pos? (:total-minted st-ep1))))))

;; =============================================================================
;; Generative test.check Properties (Rule 1: Strict TDD)
;; =============================================================================

(defspec ^{:doc "OB-4 property: any 2-of-3 W4_MS signer subset authorizes genesis reset for strictly increasing generations, while any 1-of-3 subset or non-increasing generation fails closed."}
  prop-ob4-w4-ms-quorum-and-generation-monotonicity 15
  (prop/for-all [subset-idx (gen/elements [[0 1] [0 2] [1 2] [0 1 2]])
                 single-idx (gen/choose 0 2)
                 cur-gen (gen/choose 1 20)
                 delta-gen (gen/choose 1 5)
                 bal-a (gen/choose 0 1000000000)
                 bal-b (gen/choose 0 1000000000)]
                (let [signers [fx-s1 fx-s2 fx-s3]
                      chosen (mapv #(nth signers %) subset-idx)
                      single [(nth signers single-idx)]
                      alice (det-cid64 "prop-ob4-alice")
                      bob (det-cid64 "prop-ob4-bob")
                      ledger {alice (account/map->AccountState {:balance bal-a :seq 3 :deps ["d1"]})
                              bob   (account/map->AccountState {:balance bal-b :seq 4 :deps ["d2"]})}
                      blob (deploy/make-preserved-accounts-blob ledger)
                      st0 (assoc (make-dirty-gen1-state #{(:principal-id fx-ms-2of3)} ledger {})
                                 :network-generation cur-gen)
                      spec {:network "devnet"
                            :seq cur-gen
                            :from-generation cur-gen
                            :to-generation (+ cur-gen delta-gen)
                            :preserved-accounts-cid (:cid blob)
                            :network-genesis-cid (det-cid64 (str "gen-" (+ cur-gen delta-gen)))}
                      ok-ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms (:descriptor fx-ms-2of3) chosen spec))
                      bad-1-ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms (:descriptor fx-ms-2of3) single spec))
                      bad-gen-ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                                             (:descriptor fx-ms-2of3) chosen (assoc spec :to-generation cur-gen)))
                      r-ok (deploy/execute-balance-preserving-genesis-reset st0 ok-ptr blob)
                      r-bad-1 (deploy/execute-balance-preserving-genesis-reset st0 bad-1-ptr blob)
                      r-bad-gen (deploy/execute-balance-preserving-genesis-reset st0 bad-gen-ptr blob)]
                  (and (true? (:ok? r-ok))
                       (= (+ cur-gen delta-gen) (:network-generation (:state r-ok)))
                       (= (:principal-id fx-ms-2of3) (:signer (peek (:audit-trail (:state r-ok)))))
                       (false? (:ok? r-bad-1))
                       (false? (:ok? r-bad-gen))
                       (= :invalid-network-generation (:cause r-bad-gen))))))

(defspec ^{:doc "OB-5 property: across arbitrary pre-reset balances and gen-1 locked ledger balances (escrow, bounty, vault, rollup, bridge/htlc, cell-shadow, blocks), genesis reset + v2 cell reservation zeroes all gen-1 locks & caches with exact supply conservation and preserves storage/pointers/authorities."}
  prop-ob5-clean-gen1-reset-and-supply-conservation 15
  (prop/for-all [bal-a (gen/choose 0 2100000000000000)
                 bal-b (gen/choose 0 2100000000000000)
                 escrow-amt (gen/choose 1 1000000)
                 bounty-amt (gen/choose 1 1000000)
                 vault-amt (gen/choose 1 1000000)
                 rollup-cap (gen/choose 1000 1000000)
                 htlc-amt (gen/choose 1 1000000)
                 gen-tag (gen/choose 1 1000)]
                (let [alice (det-cid64 "prop-ob5-alice")
                      bob (det-cid64 "prop-ob5-bob")
                      ledger {alice (account/map->AccountState {:balance bal-a :seq 9 :deps ["x"]})
                              bob   (account/map->AccountState {:balance bal-b :seq 2 :deps ["y"]})}
                      total-supply (+ bal-a bal-b)
                      blob (deploy/make-preserved-accounts-blob ledger)
                      gen2-cid (det-cid64 (str "prop-ob5-gen2-" gen-tag))
                      st0 (make-dirty-gen1-state #{(:principal-id fx-ms-2of3)}
                                                 ledger
                                                 {:escrow-amt escrow-amt
                                                  :bounty-amt bounty-amt
                                                  :vault-amt vault-amt
                                                  :rollup-cap rollup-cap
                                                  :htlc-amt htlc-amt})
                      ptr (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
                                     (:descriptor fx-ms-2of3) [fx-s1 fx-s2]
                                     {:network "devnet"
                                      :seq gen-tag
                                      :from-generation 1
                                      :to-generation 2
                                      :preserved-accounts-cid (:cid blob)
                                      :network-genesis-cid gen2-cid}))
                      res (deploy/execute-balance-preserving-genesis-reset st0 ptr blob)
                      st1 (:state res)
                      st2 (deploy/reserve-genesis-v2-cell-state st1 {:network-genesis-cid gen2-cid})
                      restored-sum (reduce + 0 (map (comp :balance val) (:ledger st2)))]
                  (and (true? (:ok? res))
                       (= total-supply restored-sum)
                       (= 0 (get-in st2 [:ledger alice :seq]))
                       (= 0 (get-in st2 [:ledger bob :seq]))
                       (= {} (:escrows st2))
                       (= {} (:bounty-escrows st2))
                       (= {} (:vaults st2))
                       (= {} (:vault-spend-dacs st2))
                       (= #{} (:chartered-vaults st2))
                       (= {:escrows {} :channels {}} (:rollup-ledger st2))
                       (= #{} (:settled-escrow-ids st2))
                       (= {} (:cells st2))
                       (= {} (:cell-nullifiers st2))
                       (= {} (:rev-by-origin st2))
                       (= (htlc/init-htlc-ledger) (get-in st2 [:durable :bridge/htlc]))
                       (nil? (:cell-shadow st2))
                       (= {} (:blocks st2))
                       (= #{} (:notarized-blocks st2))
                       (= #{} (:finalized-blocks st2))
                       (= #{} (:executed-finalized-blocks st2))
                       (= {} (:block-vote-proofs st2))
                       (= {} (:future-votes st2))
                       (nil? (:latest-checkpoint st2))
                       (nil? (:latest-finalized-block-hash st2))
                       (= {} (:validator-set-history st2))
                       (= -1 (:last-pruned-mint-epoch st2))
                       (= {} (:treasury st2))
                       (not (contains? st2 :fee-scale-bps))
                       (= #{} (:minted-epochs st2))
                       (= 0 (:total-minted st2))
                       (= 0 (:total-burned st2))
                       (= {} (:epoch-burns st2))
                       (= {} (:block-votes st2))
                       (= #{} (:voted-epochs st2))
                       (= #{} (:known-receipt-ids st2))
                       (= [] (:known-receipt-order st2))
                       (= {} (:receipt-epochs st2))
                       (= 0 (:receipt-seq st2))
                       (= [] (:pending-vouchers st2))
                       (= {} (:messages st2))
                       (= gen2-cid (:network-genesis-cid st2))
                       (= gen2-cid (get-in st2 [:config :network-genesis-cid]))
                       (= (:storage st0) (:storage st2))
                       (= (:subnet-pointers st0) (:subnet-pointers st2))
                       (= (:audit-log st0) (:audit-log st2))
                       (= (:trusted-deploy-authorities st0) (:trusted-deploy-authorities st2))
                       (= (:validators st0) (:validators st2))))))

;; =============================================================================
;; Section: option_b_light_genesis_cache_clear
;; =============================================================================

(def ^:private hex-chars
  (vec "0123456789abcdef"))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-chars) 64)))

(def ^:private gen-distinct-cid-pair
  (gen/such-that (fn [[a b]] (not= a b))
                 (gen/tuple gen-cid64 gen-cid64)
                 50))

(def ^:private gen-invalid-cid
  (gen/elements [nil "" "   " "abcd" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"
                 12345 :not-a-cid]))

(defn- make-rich-persisted-state
  [stored-cid fin-ep]
  (let [pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        peer-pk "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        val-pk "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        sid "1111111111111111111111111111111111111111111111111111111111111111"
        ptr-cid "2222222222222222222222222222222222222222222222222222222222222222"]
    (cond-> {:pubkey pk
             :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
             :ice-creds {:ufrag "u123" :pwd "p456"}
             :principal-id "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
             :sig-alg :mldsa65
             :kem-keys {:kem-alg :x25519-mlkem768 :kem-seq 3 :x25519-pub "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
             :kem-member-keys {:x25519-priv "priv-ref"}
             :keystore-security-tier :file-encrypted
             :require-pqc-identity? true
             :require-pqc? true
             :petnames (sorted-map "alice" peer-pk "bob" val-pk)
             :subnet-keys {"bitecho.org/dev" {:key-epoch 7 :key "k-7"}}
             :keybox-keyring {:subnets {"bitecho.org/dev" {7 {:epoch-key "ek-7"}}}}
             :keybox-known-epochs {"bitecho.org/dev" {:key-epoch 7 :min-key-epoch 1}}
             :subnet-id "bitecho.org/dev"
             :subscribed-subnets #{"bitecho.org/dev" "bitecho.org/team"}
             :subscriptions #{"bitecho.org/dev" "bitecho.org/team"}
             :sessions {sid {:state "open" :peer peer-pk :tx-seq 4 :outbox {1 {:text "hi"}}}}
             :inbox [{:type :direct :from peer-pk :text "hello"}]
             :outbox {1 {:text "queued-msg"}}
             :broadcast-inbox [{:subnet-id "bitecho.org/dev" :seq 9 :text "hi"}]
             :env2-peer-pins {peer-pk {:principal-id "echp1pin"}}
             :pointers {"bitecho.org/dev/notes/1" {:pointer/target ptr-cid :pointer/seq 5}}
             :mode-b-floors {:release-generation 2 :known-head-floors {}}
             ;; Stale chain/consensus cache fields from old genesis
             :epoch fin-ep
             :finalized-epoch fin-ep
             :epoch-initialized? true
             :account {:balance 50000 :spendable 49000 :seq 12 :deps ["tx-old"] :finalized-epoch fin-ep}
             :escrows {"esc-old-gen1" {:escrow-id "esc-old-gen1" :status :locked :amount 100 :created-epoch fin-ep}}
             :chain-state-snapshots {val-pk {:validator-pubkey val-pk :finalized-epoch fin-ep :balance 50000}}
             :validator-set-history {0 {:committee [val-pk]} fin-ep {:committee [val-pk]}}
             :validator-set-mirror {:epoch-effective fin-ep :committee [val-pk]}
             :chain-state-qc {:epoch fin-ep :signatures {val-pk "sig"}}
             :last-verified-chain-state-qc {:epoch fin-ep :signatures {val-pk "sig"}}
             :auto-sync-stall-tracker {:last-finalized-epoch fin-ep :last-advanced-ms 1000 :stalled? false}
             :transfer-seq 12
             :last-transfer-hash "tx-old"
             :pending-transfer-seq 13
             :pending-transfer-epoch fin-ep
             :latest-finalized-block-hash "9999999999999999999999999999999999999999999999999999999999999999"
             :state-root "8888888888888888888888888888888888888888888888888888888888888888"
             :checkpoints {fin-ep {:hash "cp-old"}}
             :snapshots [{:epoch fin-ep}]
             :headers [{:epoch fin-ep}]
             :block-headers [{:epoch fin-ep}]
             :sync-cursor {:epoch fin-ep}
             :verified-snapshots {val-pk {:epoch fin-ep}}
             :chain-state {:epoch fin-ep}
             :diagnostics {:env2-rx-count 4}}
      (some? stored-cid) (assoc :network-genesis-cid stored-cid))))

(def ^:private preserved-user-keys
  [:pubkey :fingerprint :ice-creds :principal-id :sig-alg :kem-keys :kem-member-keys
   :keystore-security-tier :require-pqc-identity? :require-pqc? :petnames
   :subnet-keys :keybox-keyring :keybox-known-epochs :subnet-id
   :subscribed-subnets :subscriptions :sessions :inbox :outbox :broadcast-inbox
   :env2-peer-pins :pointers :mode-b-floors])

;; =============================================================================
;; Rule 1: Generative Property Tests (clojure.test.check)
;; =============================================================================

(defspec ^{:fast true
           :doc "Identical stored & observed :network-genesis-cid (case-insensitive) is a strict no-op."}
  prop-identical-genesis-cid-is-noop 40
  (prop/for-all [cid gen-cid64
                 fin-ep (gen/choose 1 500000)
                 upper? gen/boolean]
                (let [st (make-rich-persisted-state cid fin-ep)
                      obs (if upper? (str "  " (str/upper-case cid) " ") cid)
                      res (hub-pers/reconcile-network-genesis-cid st obs)]
                  (and (false? (:cleared? res))
                       (false? (:recorded? res))
                       (= st (:state res))
                       (empty? (:effects res))
                       (empty? (:stdout-events res))
                       (nil? (get-in res [:state :diagnostics :genesis-cid-cache-cleared]))))))

(defspec ^{:fast true
           :doc "nil stored :network-genesis-cid records observed CID with zero cache wipe (pre-Option-B compat)."}
  prop-nil-stored-genesis-records-without-wipe 40
  (prop/for-all [new-cid gen-cid64
                 fin-ep (gen/choose 1 500000)]
                (let [st (make-rich-persisted-state nil fin-ep)
                      res (hub-pers/reconcile-network-genesis-cid st new-cid)
                      st' (:state res)]
                  (and (false? (:cleared? res))
                       (true? (:recorded? res))
                       (= new-cid (:network-genesis-cid st'))
                       (nil? (:prev-network-genesis-cid st'))
                       (= fin-ep (:epoch st'))
                       (= fin-ep (:finalized-epoch st'))
                       (= (:account st) (:account st'))
                       (= (:chain-state-snapshots st) (:chain-state-snapshots st'))
                       (= (:validator-set-history st) (:validator-set-history st'))
                       (= (select-keys st preserved-user-keys)
                          (select-keys st' preserved-user-keys))
                       (empty? (:effects res))
                       (empty? (:stdout-events res))))))

(defspec ^{:fast true
           :doc "Absent/nil/malformed observed :network-genesis-cid is a strict no-op (live devnet safe)."}
  prop-absent-or-invalid-observed-genesis-is-noop 30
  (prop/for-all [stored-cid (gen/one-of [(gen/return nil) gen-cid64])
                 bad-obs gen-invalid-cid
                 fin-ep (gen/choose 1 500000)]
                (let [st (make-rich-persisted-state stored-cid fin-ep)
                      res (hub-pers/reconcile-network-genesis-cid st bad-obs)]
                  (and (false? (:cleared? res))
                       (false? (:recorded? res))
                       (= st (:state res))
                       (empty? (:effects res))
                       (empty? (:stdout-events res))))))

(defspec ^{:fast true
           :doc "Changed 64-hex genesis CID clears ONLY chain/consensus cache, strictly preserves user/E2EE state, and emits counted Rule 5 :diagnose."}
  prop-changed-genesis-clears-chain-cache-and-preserves-user-state 50
  (prop/for-all [[old-cid new-cid] gen-distinct-cid-pair
                 fin-ep (gen/choose 1 500000)]
                (let [st (make-rich-persisted-state old-cid fin-ep)
                      res (hub-pers/reconcile-network-genesis-cid st new-cid)
                      st' (:state res)
                      diag (first (:effects res))
                      status (status-core/render-status st' {:runtime :jvm :now-ms 1000})]
                  (and (true? (:cleared? res))
                       (false? (:recorded? res))
                       (= new-cid (:network-genesis-cid st'))
                       (= old-cid (:prev-network-genesis-cid st'))
                       ;; All chain/consensus cache cleared
                       (= 0 (:epoch st'))
                       (= 0 (:finalized-epoch st'))
                       (false? (:epoch-initialized? st'))
                       (nil? (:account st'))
                       (= {} (:escrows st'))
                       (= {} (:chain-state-snapshots st'))
                       (= {} (:validator-set-history st'))
                       (nil? (:validator-set-mirror st'))
                       (nil? (:chain-state-qc st'))
                       (nil? (:last-verified-chain-state-qc st'))
                       (nil? (:auto-sync-stall-tracker st'))
                       (= 0 (:transfer-seq st'))
                       (nil? (:last-transfer-hash st'))
                       (nil? (:pending-transfer-seq st'))
                       (nil? (:pending-transfer-epoch st'))
                       (nil? (:latest-finalized-block-hash st'))
                       (nil? (:state-root st'))
                       (nil? (:checkpoints st'))
                       (nil? (:snapshots st'))
                       (nil? (:headers st'))
                       (nil? (:block-headers st'))
                       (nil? (:sync-cursor st'))
                       (nil? (:verified-snapshots st'))
                       (nil? (:chain-state st'))
                       ;; All user/identity/petnames/E2EE keyboxes/subscriptions/sessions/inbox/outbox/pins strictly preserved
                       (= (select-keys st preserved-user-keys)
                          (select-keys st' preserved-user-keys))
                       (= 4 (get-in st' [:diagnostics :env2-rx-count]))
                       ;; Rule 5 counted :diagnose effect + status diagnostics surfacing
                       (= 1 (count (:effects res)))
                       (= :fx/diagnose (:fx/type diag))
                       (= :fx/diagnose (:fx/type diag))
                       (= :genesis-cid-cache-cleared (:reason diag))
                       (= old-cid (:prev-genesis-cid diag))
                       (= new-cid (:new-genesis-cid diag))
                       (= fin-ep (:prev-finalized-epoch diag))
                       (= 1 (get-in st' [:diagnostics :genesis-cid-cache-cleared]))
                       (= 1 (get-in status ["diagnostics" "genesis_cid_cache_cleared"]))
                       (= "genesis-cid-cache-cleared" (get (first (:stdout-events res)) "event"))))))

(defspec ^{:fast true
           :doc "Repeated calls with the same new genesis CID are strictly idempotent (zero double-count)."}
  prop-reconcile-network-genesis-cid-idempotent 40
  (prop/for-all [[old-cid new-cid] gen-distinct-cid-pair
                 fin-ep (gen/choose 1 500000)]
                (let [st0 (make-rich-persisted-state old-cid fin-ep)
                      r1 (hub-pers/reconcile-network-genesis-cid st0 new-cid)
                      r2 (hub-pers/reconcile-network-genesis-cid (:state r1) new-cid)]
                  (and (true? (:cleared? r1))
                       (false? (:cleared? r2))
                       (false? (:recorded? r2))
                       (= (:state r1) (:state r2))
                       (empty? (:effects r2))
                       (empty? (:stdout-events r2))
                       (= 1 (get-in r2 [:state :diagnostics :genesis-cid-cache-cleared]))))))

(defspec ^{:fast true
           :doc "Browser allowed-persistence-keys preserves :network-genesis-cid, :prev-network-genesis-cid, and :genesis-cid-cache-cleared across IndexedDB sanitization."}
  prop-browser-persistence-roundtrip-preserves-genesis-fields 30
  (prop/for-all [[old-cid new-cid] gen-distinct-cid-pair
                 fin-ep (gen/choose 1 500000)]
                (let [st0 (make-rich-persisted-state old-cid fin-ep)
                      r1 (hub-pers/reconcile-network-genesis-cid st0 new-cid)
                      sanitized (browser/sanitize-state-for-persistence {:light-state (:state r1)})
                      ls (:light-state sanitized)]
                  (and (= new-cid (:network-genesis-cid ls))
                       (= old-cid (:prev-network-genesis-cid ls))
                       (= 1 (get-in ls [:diagnostics :genesis-cid-cache-cleared]))
                       (= (:petnames st0) (:petnames ls))
                       (= (:keybox-known-epochs st0) (:keybox-known-epochs ls))
                       (= (:subscribed-subnets st0) (:subscribed-subnets ls))
                       (= 0 (:epoch ls))
                       (= 0 (:finalized-epoch ls))
                       (nil? (:account ls))))))

;; =============================================================================
;; Integration Tests: Startup Hydration, Bootstrap Codec, Browser, Resync & CLI
;; =============================================================================

(deftest ^:fast test-hydrate-startup-state-reconciles-genesis-cid
  (let [old-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        new-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        id {:pubkey-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
            :ice-creds {:ufrag "u1" :pwd "p1"}}
        loaded (make-rich-persisted-state old-cid 371500)]
    (testing "Live devnet without :network-genesis-cid in bootstrap/opts does NOT clear cache"
      (let [hyd (light-rt/hydrate-startup-state loaded id {:network :devnet :nodes {}} {})]
        (is (true? (:ok? hyd)))
        (is (= 371500 (get-in hyd [:state :epoch])))
        (is (= 371500 (get-in hyd [:state :account :finalized-epoch])))
        (is (= old-cid (get-in hyd [:state :network-genesis-cid])))
        (is (nil? (get-in hyd [:state :diagnostics :genesis-cid-cache-cleared])))))

    (testing "Updated bootstrap :network-genesis-cid triggers Option B cache clear + :needs-save? true"
      (let [hyd (light-rt/hydrate-startup-state
                 loaded id {:network :devnet :network-genesis-cid new-cid :nodes {}} {})]
        (is (true? (:ok? hyd)))
        (is (true? (:needs-save? hyd)))
        (is (= new-cid (get-in hyd [:state :network-genesis-cid])))
        (is (= old-cid (get-in hyd [:state :prev-network-genesis-cid])))
        (is (= 0 (get-in hyd [:state :epoch])))
        (is (= 0 (get-in hyd [:state :finalized-epoch])))
        (is (nil? (get-in hyd [:state :account])))
        (is (= {} (get-in hyd [:state :chain-state-snapshots])))
        (is (= {} (get-in hyd [:state :validator-set-history])))
        (is (= (:petnames loaded) (get-in hyd [:state :petnames])))
        (is (= (:keybox-known-epochs loaded) (get-in hyd [:state :keybox-known-epochs])))
        (is (= (:sessions loaded) (get-in hyd [:state :sessions])))
        (is (= 1 (get-in hyd [:state :diagnostics :genesis-cid-cache-cleared])))
        (is (some #(= "genesis-cid-cache-cleared" (get % "event")) (:stdout-events hyd)))
        (is (some #(= :genesis-cid-cache-cleared (:reason %)) (:effects hyd)))))

    (testing "Fressian persistence roundtrip preserves reconciled :network-genesis-cid & diagnostics"
      (let [hyd (light-rt/hydrate-startup-state
                 loaded id {:network :devnet :network-genesis-cid new-cid :nodes {}} {})
            encoded (hub-pers/encode-light-state (:state hyd))
            decoded (hub-pers/decode-light-state encoded)]
        (is (= new-cid (:network-genesis-cid decoded)))
        (is (= old-cid (:prev-network-genesis-cid decoded)))
        (is (= 1 (get-in decoded [:diagnostics :genesis-cid-cache-cleared])))
        (is (= 0 (:epoch decoded)))
        (is (= (:petnames loaded) (:petnames decoded)))))))

(deftest ^:fast test-bootstrap-codec-preserves-optional-network-genesis-cid
  (let [gen-cid "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        pk "1111111111111111111111111111111111111111111111111111111111111111"
        fp "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
        edn-map {:network :devnet
                 :treasury-pubkey pk
                 :custody-pubkey pk
                 :network-genesis-cid (str/upper-case gen-cid)
                 :nodes {:node1 {:ip "127.0.0.1" :port 5000 :agent-port 5010
                                 :pubkey pk :fingerprint fp :ice-ufrag "u1" :ice-pwd "p1"}}}
        txt-str (str "Network: devnet\n"
                     "Network Genesis CID: " (str/upper-case gen-cid) "\n"
                     "Treasury Public Key: " pk "\n"
                     "Custody Public Key: " pk "\n"
                     "Node: node1\n"
                     "Cluster Address: 127.0.0.1:5000\n"
                     "Agent Ingress: 127.0.0.1:5010\n"
                     "Ed25519 Pubkey: " pk "\n"
                     "DTLS Fingerprint: " fp "\n"
                     "ICE Credentials: ufrag=u1 pwd=p1\n")]
    (is (= gen-cid (:network-genesis-cid (boot-codec/parse-bootstrap-edn edn-map))))
    (is (= gen-cid (:network-genesis-cid (boot-codec/parse-bootstrap-txt txt-str))))
    (is (nil? (:network-genesis-cid (boot-codec/parse-bootstrap-edn (dissoc edn-map :network-genesis-cid)))))))

(deftest ^:fast test-browser-normalize-restored-light-state-reconciles-genesis-cid
  (let [old-cid "1111111111111111111111111111111111111111111111111111111111111111"
        new-cid "2222222222222222222222222222222222222222222222222222222222222222"
        restored-stale (make-rich-persisted-state old-cid 371999)
        norm-same (browser/normalize-restored-light-state restored-stale #{"devnet.bitecho.org"} old-cid)
        norm-nil (browser/normalize-restored-light-state restored-stale #{"devnet.bitecho.org"} nil)
        norm-reset (browser/normalize-restored-light-state restored-stale #{"devnet.bitecho.org"} new-cid)]
    (testing "Unchanged or nil observed genesis preserves restored epoch"
      (is (= 371999 (:epoch norm-same)))
      (is (= 371999 (:epoch norm-nil)))
      (is (nil? (get-in norm-nil [:diagnostics :genesis-cid-cache-cleared]))))
    (testing "Changed genesis clears stale epoch/snapshots BEFORE best-ep calculation and preserves petnames/keyboxes"
      (is (= 0 (:epoch norm-reset)))
      (is (= 0 (:finalized-epoch norm-reset)))
      (is (false? (:epoch-initialized? norm-reset)))
      (is (nil? (:account norm-reset)))
      (is (= {} (:chain-state-snapshots norm-reset)))
      (is (= {} (:validator-set-history norm-reset)))
      (is (= new-cid (:network-genesis-cid norm-reset)))
      (is (= old-cid (:prev-network-genesis-cid norm-reset)))
      (is (= 1 (get-in norm-reset [:diagnostics :genesis-cid-cache-cleared])))
      (is (= (:petnames restored-stale) (:petnames norm-reset)))
      (is (= (:keybox-known-epochs restored-stale) (:keybox-known-epochs norm-reset)))
      (is (contains? (:subscribed-subnets norm-reset) "devnet.bitecho.org")))))

(deftest ^:fast test-post-clear-epoch-1-chain-state-resync-succeeds
  (let [old-cid "3333333333333333333333333333333333333333333333333333333333333333"
        new-cid "4444444444444444444444444444444444444444444444444444444444444444"
        user-kp (crypto/generate-keypair)
        user-pk (fressian/bytes->hex (:public-key user-kp))
        v1 (crypto/generate-keypair)
        v2 (crypto/generate-keypair)
        v1-pk (fressian/bytes->hex (:public-key v1))
        v2-pk (fressian/bytes->hex (:public-key v2))
        st-stale (-> (make-rich-persisted-state old-cid 371234)
                     (assoc :pubkey user-pk
                            :bootstrap {:nodes {:n1 {:pubkey v1-pk} :n2 {:pubkey v2-pk}}}))
        snap-ep1-v1 (hub-sync/sign-chain-state-snapshot
                     {:validator-pubkey v1-pk :pubkey user-pk :finalized-epoch 1
                      :balance 75000 :spendable 75000 :seq 1 :deps ["tx-1"] :escrows [] :nonce "n1"}
                     (:private-key v1))
        snap-ep1-v2 (hub-sync/sign-chain-state-snapshot
                     {:validator-pubkey v2-pk :pubkey user-pk :finalized-epoch 1
                      :balance 75000 :spendable 75000 :seq 1 :deps ["tx-1"] :escrows [] :nonce "n1"}
                     (:private-key v2))]
    (testing "Before cache clear, epoch 1 snapshot is rejected as stale-finalized-epoch"
      (let [q-before (hub-sync/verify-chain-state-quorum
                      [snap-ep1-v1 snap-ep1-v2]
                      {:expected-pubkey user-pk
                       :trusted-validators #{v1-pk v2-pk}
                       :min-finalized-epoch (get-in st-stale [:account :finalized-epoch] 0)})]
        (is (false? (:ok? q-before)))
        (is (= "stale-finalized-epoch" (:error q-before)))))
    (testing "After genesis-CID cache clear, epoch 1 snapshot passes quorum and updates account cleanly"
      (let [cleared-st (:state (hub-pers/reconcile-network-genesis-cid st-stale new-cid))
            q-after (hub-sync/verify-chain-state-quorum
                     [snap-ep1-v1 snap-ep1-v2]
                     {:expected-pubkey user-pk
                      :trusted-validators (hub-sync/trusted-validators-for-epoch cleared-st 1)
                      :min-finalized-epoch (get-in cleared-st [:account :finalized-epoch] 0)})
            synced (hub-sync/apply-verified-chain-state-snapshot cleared-st (:snapshot q-after))]
        (is (true? (:ok? q-after)))
        (is (= 1 (:epoch synced)))
        (is (= 1 (get-in synced [:account :finalized-epoch])))
        (is (= 75000 (get-in synced [:account :balance])))
        (is (= (:petnames st-stale) (:petnames synced)))
        (is (= new-cid (:network-genesis-cid synced)))))))

(deftest ^:fast test-cli-network-genesis-cid-flag-inventory-and-parsing
  (let [cid "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]
    (is (contains? (set light-cli/known-command-flags) "--network-genesis-cid"))
    (is (contains? schema/value-taking-cli-flags "--network-genesis-cid"))
    (let [parsed (light-args/parse-light-node-args ["serve" "--network-genesis-cid" cid] {})
          omitted (light-args/parse-light-node-args ["serve"] {})]
      (is (= cid (:network-genesis-cid parsed)))
      (is (not (contains? omitted :network-genesis-cid))))))

;; =============================================================================
;; Vector Addendum OB-1, OB-2, OB-3: Generative & Adversarial Invariants
;; =============================================================================

(defspec ^{:fast true
           :doc "OB-1: evaluate-relay-chain-state-freshness accepts snap-gen > local-gen even when snap-ep < local-ep, and fails closed on snap-gen < local-gen."}
  prop-ob1-relay-freshness-network-generation-invariants 50
  (prop/for-all [local-gen (gen/choose 1 10)
                 gen-delta (gen/choose 1 5)
                 local-ep (gen/choose 100 500000)
                 post-reset-ep (gen/choose 0 50)
                 prev-unchanged (gen/choose 0 5)]
                (let [;; Newer generation after Option B reset: MUST be fresh even when post-reset-ep < local-ep
                      r-up (rpc/evaluate-relay-chain-state-freshness
                            {:snap-finalized-epoch post-reset-ep
                             :local-finalized-epoch local-ep
                             :snap-network-generation (+ local-gen gen-delta)
                             :local-network-generation local-gen
                             :consecutive-unchanged prev-unchanged})
                      ;; Older generation rollback attempt: MUST fail closed even when snap-ep > local-ep
                      r-down (rpc/evaluate-relay-chain-state-freshness
                              {:snap-finalized-epoch (+ local-ep 1000)
                               :local-finalized-epoch post-reset-ep
                               :snap-network-generation local-gen
                               :local-network-generation (+ local-gen gen-delta)
                               :consecutive-unchanged 0})
                      ;; Same generation epoch regression: MUST still fail closed with :epoch-regression
                      r-same-reg (rpc/evaluate-relay-chain-state-freshness
                                  {:snap-finalized-epoch post-reset-ep
                                   :local-finalized-epoch local-ep
                                   :snap-network-generation local-gen
                                   :local-network-generation local-gen
                                   :consecutive-unchanged 0})]
                  (and (true? (:fresh? r-up))
                       (= 0 (:next-unchanged r-up))
                       (nil? (:diagnose r-up))
                       (false? (:fresh? r-down))
                       (= :relay-chain-state-stale-quorum (:reason r-down))
                       (= :network-generation-regression (:detail r-down))
                       (= :fx/diagnose (get-in r-down [:diagnose :fx/type]))
                       (false? (:fresh? r-same-reg))
                       (= :epoch-regression (:detail r-same-reg))))))

(defspec ^{:fast true
           :doc "OB-2: apply-verified-chain-state-snapshot on snap-gen > curr-gen resets epoch/finalized-epoch, replaces stale escrows, clears latest-checkpoint & auto-sync-stall-tracker, evicts future-issued spend/faucet vouchers, preserves identity/petnames/sessions/keyboxes/env2, and rejects snap-gen < curr-gen."}
  prop-ob2-apply-snapshot-gen-increment-clears-stale-caches-and-preserves-user-state 40
  (prop/for-all [stale-ep (gen/choose 10000 500000)
                 new-ep (gen/choose 0 20)
                 curr-gen (gen/choose 1 5)
                 gen-delta (gen/choose 1 3)
                 [old-cid new-cid] gen-distinct-cid-pair]
                (let [next-gen (+ curr-gen gen-delta)
                      base (assoc (make-rich-persisted-state old-cid stale-ep)
                                  :network-generation curr-gen
                                  :latest-checkpoint {:epoch stale-ep :hash "old-cp"}
                                  :env2-state {:peer-pins {"p1" {:id "echp1"}}}
                                  :escrows {"esc-stale-gen1" {:escrow-id "esc-stale-gen1" :status :locked :amount 999 :created-epoch stale-ep}}
                                  :spend-dacs {"sdac-future" {:dac-id "sdac-future" :type :spend-dac :issued-epoch stale-ep :expiry-epoch (+ stale-ep 100)}
                                               "sdac-future-str" {:dac-id "sdac-future-str" :type :spend-dac "issued_epoch" (str stale-ep) :expiry-epoch (+ stale-ep 100)}
                                               "sdac-fresh" {:dac-id "sdac-fresh" :type :spend-dac :issued-epoch new-ep :expiry-epoch (+ new-ep 100)}}
                                  :faucet-spend-dacs {"fdac-future" {:dac-id "fdac-future" :spend-dac {:dac-id "fdac-future" :issued-epoch stale-ep :expiry-epoch (+ stale-ep 100)}}
                                                      "fdac-future-str" {:dac-id "fdac-future-str" :spend-dac {"dac_id" "fdac-future-str" "issued_epoch" (str stale-ep)}}
                                                      "fdac-fresh" {:dac-id "fdac-fresh" :spend-dac {:dac-id "fdac-fresh" :issued-epoch new-ep :expiry-epoch (+ new-ep 100)}}})
                      snap-up {:validator-pubkey "val1"
                               :pubkey (:pubkey base)
                               :finalized-epoch new-ep
                               :network-generation next-gen
                               :network-genesis-cid new-cid
                               :balance 80000
                               :spendable 80000
                               :seq 2
                               :deps ["tx-gen2"]
                               :escrows [{:escrow-id "esc-gen2" :payer "a" :receiver "b" :amount 100 :deliverable-hash "h" :created-epoch new-ep :expires-epoch (+ new-ep 50) :status :locked}]}
                      st-up (hub-sync/apply-verified-chain-state-snapshot base snap-up)
                      ;; Adversarial rollback attempt from gen-2 back to gen-1 with high epoch
                      snap-rollback {:validator-pubkey "val1"
                                     :pubkey (:pubkey base)
                                     :finalized-epoch stale-ep
                                     :network-generation curr-gen
                                     :balance 1
                                     :spendable 1
                                     :seq 99
                                     :deps []
                                     :escrows []}
                      st-after-rollback (hub-sync/apply-verified-chain-state-snapshot st-up snap-rollback)]
                  (and (= next-gen (:network-generation st-up))
                       (= new-ep (:epoch st-up))
                       (= new-ep (:finalized-epoch st-up))
                       (= new-ep (get-in st-up [:account :finalized-epoch]))
                       ;; Stale gen-1 escrows replaced (NOT merged)
                       (= #{"esc-gen2"} (set (keys (:escrows st-up))))
                       ;; M2 parity: validator-set-history, validator-set-mirror & chain-state-snapshots cleared
                       (= {} (:validator-set-history st-up))
                       (nil? (:validator-set-mirror st-up))
                       (= {} (:chain-state-snapshots st-up))
                       ;; Stall tracker & latest-checkpoint cleared
                       (nil? (:latest-checkpoint st-up))
                       (nil? (:auto-sync-stall-tracker st-up))
                       ;; Future-issued gen-1 vouchers (numeric AND string-encoded L1) evicted, gen-2 preserved
                       (not (contains? (:spend-dacs st-up) "sdac-future"))
                       (not (contains? (:spend-dacs st-up) "sdac-future-str"))
                       (contains? (:spend-dacs st-up) "sdac-fresh")
                       (not (contains? (:faucet-spend-dacs st-up) "fdac-future"))
                       (not (contains? (:faucet-spend-dacs st-up) "fdac-future-str"))
                       (contains? (:faucet-spend-dacs st-up) "fdac-fresh")
                       ;; Genesis CID updated & counted diagnostics bumped
                       (= new-cid (:network-genesis-cid st-up))
                       (= old-cid (:prev-network-genesis-cid st-up))
                       (= 1 (get-in st-up [:diagnostics :network-generation-cache-cleared]))
                       (= 1 (get-in st-up [:diagnostics :genesis-cid-cache-cleared]))
                       ;; Identity/petnames/sessions/keyboxes/env2 strictly preserved
                       (= (select-keys base preserved-user-keys)
                          (select-keys st-up preserved-user-keys))
                       (= (:env2-state base) (:env2-state st-up))
                       ;; Gen rollback MUST be a strict no-op
                       (= st-up st-after-rollback)))))

(deftest ^:fast test-ob3-quorum-rejects-mixed-network-generation-snapshots
  (let [user-kp (crypto/generate-keypair)
        user-pk (fressian/bytes->hex (:public-key user-kp))
        v1 (crypto/generate-keypair)
        v2 (crypto/generate-keypair)
        v3 (crypto/generate-keypair)
        v1-pk (fressian/bytes->hex (:public-key v1))
        v2-pk (fressian/bytes->hex (:public-key v2))
        v3-pk (fressian/bytes->hex (:public-key v3))
        mk-snap (fn [kp vpk gen-n]
                  (hub-sync/sign-chain-state-snapshot
                   {:validator-pubkey vpk :pubkey user-pk :finalized-epoch 5
                    :network-generation gen-n :balance 50000 :spendable 50000
                    :seq 3 :deps ["tx-a"] :escrows [] :nonce "mix-1"}
                   (:private-key kp)))]
    (testing "OB-3: 1 gen-1 + 1 gen-2 snapshot with identical balance/seq/deps/escrows CANNOT form 2/3 quorum"
      (let [s1-g1 (mk-snap v1 v1-pk 1)
            s2-g2 (mk-snap v2 v2-pk 2)
            res (hub-sync/verify-chain-state-quorum
                 [s1-g1 s2-g2]
                 {:expected-pubkey user-pk
                  :trusted-validators #{v1-pk v2-pk v3-pk}
                  :min-finalized-epoch 0})]
        (is (false? (:ok? res)))
        (is (= "validator-state-disagreement" (:error res)))))
    (testing "OB-3: 2 gen-2 + 1 gen-1 snapshots forms clean gen-2 quorum (never poisoned by gen-1)"
      (let [s1-g1 (mk-snap v1 v1-pk 1)
            s2-g2 (mk-snap v2 v2-pk 2)
            s3-g2 (mk-snap v3 v3-pk 2)
            res (hub-sync/verify-chain-state-quorum
                 [s1-g1 s2-g2 s3-g2]
                 {:expected-pubkey user-pk
                  :trusted-validators #{v1-pk v2-pk v3-pk}
                  :min-finalized-epoch 0})]
        (is (true? (:ok? res)))
        (is (= 2 (get-in res [:snapshot :network-generation])))
        (is (= 2 (:quorum-count res)))
        (is (= (sort [v2-pk v3-pk]) (:validators res)))))
    (testing "OB-1/OB-3: verify-chain-state-snapshot rejects snap-gen < min-network-generation fail-closed"
      (let [s1-g1 (mk-snap v1 v1-pk 1)
            res (hub-sync/verify-chain-state-snapshot
                 s1-g1
                 {:expected-pubkey user-pk
                  :trusted-validators #{v1-pk}
                  :min-network-generation 2
                  :min-finalized-epoch 0})]
        (is (false? (:ok? res)))
        (is (= "stale-network-generation" (:error res)))))))

(deftest ^:fast test-ob1-shell-verify-and-apply-relay-snapshots-gen-increment
  (let [user-kp (crypto/generate-keypair)
        user-pk (fressian/bytes->hex (:public-key user-kp))
        v1 (crypto/generate-keypair)
        v2 (crypto/generate-keypair)
        v1-pk (fressian/bytes->hex (:public-key v1))
        v2-pk (fressian/bytes->hex (:public-key v2))
        bootstrap {:nodes {:n1 {:pubkey v1-pk} :n2 {:pubkey v2-pk}}}
        st-atom (atom (-> (make-rich-persisted-state "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" 371170)
                          (assoc :pubkey user-pk
                                 :network-generation 1
                                 :bootstrap bootstrap
                                 :validator-set-history {0 {:committee [v1-pk v2-pk]} 371170 {:committee [v1-pk v2-pk]}}
                                 :validator-set-mirror {:epoch-effective 371170 :committee [v1-pk v2-pk]}
                                 :chain-state-snapshots {v1-pk {:validator-pubkey v1-pk :finalized-epoch 371170}}
                                 :latest-checkpoint {:epoch 371170}
                                 :escrows {"esc-old" {:escrow-id "esc-old" :status :locked :amount 50 :created-epoch 371170}}
                                 :spend-dacs {"sdac-old" {:dac-id "sdac-old" :type :spend-dac :issued-epoch 371170}
                                              "sdac-old-str" {:dac-id "sdac-old-str" :type :spend-dac "issued_epoch" "371170"}})))
        mk-snap (fn [kp vpk ep gen-n nonce]
                  (hub-sync/sign-chain-state-snapshot
                   {:validator-pubkey vpk :pubkey user-pk :finalized-epoch ep
                    :network-generation gen-n :balance 90000 :spendable 90000
                    :seq 1 :deps ["tx-g2"] :escrows [] :nonce nonce}
                   (:private-key kp)))
        g2-resp {"ok" true
                 "snapshots" [(mk-snap v1 v1-pk 2 2 "n-g2")
                              (mk-snap v2 v2-pk 2 2 "n-g2")]}
        run-sync (fn [nonce resp]
                   (let [out (atom nil)]
                     (ln-shared/maybe-sync-account-state!
                      st-atom bootstrap user-pk (:private-key user-kp)
                      {:relay-only? true :periodic-auto-sync? true :relay-url "https://ns1.bitecho.org"}
                      {:gen-nonce! (fn [] nonce)
                       :fetch-relay-chain-state! (fn [_ _ cb] (cb resp))}
                      #(reset! out %))
                     @out))
        res-up (run-sync "n-g2" g2-resp)]
    (testing "OB-1+OB-2+M2: --relay-only daemon with enforce-freshness? accepts gen-2 ep 2 over local gen-1 ep 371170 and clears all stale caches"
      (is (true? (:ok? res-up)))
      (is (= 2 (:network-generation @st-atom)))
      (is (= 2 (:epoch @st-atom)))
      (is (= 2 (:finalized-epoch @st-atom)))
      (is (= {} (:escrows @st-atom)))
      (is (= {} (:validator-set-history @st-atom)))
      (is (nil? (:validator-set-mirror @st-atom)))
      (is (= {} (:chain-state-snapshots @st-atom)))
      (is (nil? (:latest-checkpoint @st-atom)))
      (is (nil? (:auto-sync-stall-tracker @st-atom)))
      (is (empty? (:spend-dacs @st-atom))))
    (testing "OB-1: stale gen-1 ep 371170 relay snapshot is rejected fail-closed once on gen-2"
      (let [g1-resp {"ok" true
                     "snapshots" [(mk-snap v1 v1-pk 371170 1 "n-g1")
                                  (mk-snap v2 v2-pk 371170 1 "n-g1")]}
            res-down (run-sync "n-g1" g1-resp)]
        (is (false? (:ok? res-down)))
        (is (= 2 (:network-generation @st-atom)))
        (is (= 2 (:epoch @st-atom)))))))

;; =============================================================================
;; Lumen r2 Review Hardening: H1 (Signed gen+gcid), M1 (nil-gen=1), L2 (Server->Relay->Client)
;; =============================================================================

(defspec ^{:fast true
           :doc "H1: Relay MITM injecting/altering/stripping :network-generation (>1) or :network-genesis-cid breaks snapshot signature verification; gen-1 without gcid remains N/N-1 byte-identical."}
  prop-h1-signed-network-generation-and-genesis-cid-tamper-fail-closed 30
  (prop/for-all [gen-n (gen/choose 2 50)
                 [gcid1 gcid2] gen-distinct-cid-pair]
                (let [v-kp (crypto/generate-keypair)
                      v-pk (fressian/bytes->hex (:public-key v-kp))
                      u-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      base-g1 {:validator-pubkey v-pk :pubkey u-pk :finalized-epoch 371000
                               :balance 1000 :spendable 1000 :seq 1 :deps ["tx1"] :escrows [] :nonce "h1"}
                      signed-g1 (hub-sync/sign-chain-state-snapshot base-g1 (:private-key v-kp))
                      signed-g2 (hub-sync/sign-chain-state-snapshot
                                 (assoc base-g1 :finalized-epoch 1 :network-generation gen-n :network-genesis-cid gcid1)
                                 (:private-key v-kp))
                      v-opts {:expected-pubkey u-pk :trusted-validators #{v-pk} :min-finalized-epoch 0}
                      ;; 1. Gen-1 without gcid MUST NOT carry |gen: or |gcid: (N/N-1 byte-identical)
                      g1-str (hub-sync/canonical-chain-state-snapshot-str signed-g1)
                      g1-relay-str (relay/canonical-chain-state-snapshot-str signed-g1)
                      ;; 2. Gen-2 + gcid MUST match identically between hub/sync and relay
                      g2-str (hub-sync/canonical-chain-state-snapshot-str signed-g2)
                      g2-relay-str (relay/canonical-chain-state-snapshot-str signed-g2)
                      ;; 3. MITM attacks on signed snapshots MUST ALL fail signature verification
                      mitm-inject-gen (hub-sync/verify-chain-state-snapshot (assoc signed-g1 :network-generation 99) v-opts)
                      mitm-inject-gcid (hub-sync/verify-chain-state-snapshot (assoc signed-g1 :network-genesis-cid gcid1) v-opts)
                      mitm-alter-gen (hub-sync/verify-chain-state-snapshot (assoc signed-g2 :network-generation (inc gen-n)) v-opts)
                      mitm-strip-gen (hub-sync/verify-chain-state-snapshot (dissoc signed-g2 :network-generation) v-opts)
                      mitm-alter-gcid (hub-sync/verify-chain-state-snapshot (assoc signed-g2 :network-genesis-cid gcid2) v-opts)
                      mitm-strip-gcid (hub-sync/verify-chain-state-snapshot (dissoc signed-g2 :network-genesis-cid) v-opts)]
                  (and (= g1-str g1-relay-str)
                       (not (str/includes? g1-str "|gen:"))
                       (not (str/includes? g1-str "|gcid:"))
                       (= g2-str g2-relay-str)
                       (str/includes? g2-str (str "|gen:" gen-n))
                       (str/includes? g2-str (str "|gcid:" gcid1))
                       (true? (:ok? (hub-sync/verify-chain-state-snapshot signed-g1 v-opts)))
                       (true? (:ok? (hub-sync/verify-chain-state-snapshot signed-g2 v-opts)))
                       (false? (:ok? mitm-inject-gen))
                       (= "invalid-snapshot-signature" (:error mitm-inject-gen))
                       (false? (:ok? mitm-inject-gcid))
                       (= "invalid-snapshot-signature" (:error mitm-inject-gcid))
                       (false? (:ok? mitm-alter-gen))
                       (= "invalid-snapshot-signature" (:error mitm-alter-gen))
                       (false? (:ok? mitm-strip-gen))
                       (= "invalid-snapshot-signature" (:error mitm-strip-gen))
                       (false? (:ok? mitm-alter-gcid))
                       (= "invalid-snapshot-signature" (:error mitm-alter-gcid))
                       (false? (:ok? mitm-strip-gcid))
                       (= "invalid-snapshot-signature" (:error mitm-strip-gcid))))))

(deftest ^:fast test-m1-nil-network-generation-defaults-to-1-and-rejects-gen2-rollback
  (let [v-kp (crypto/generate-keypair)
        v-pk (fressian/bytes->hex (:public-key v-kp))
        u-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ;; Snapshot with nil/omitted :network-generation (gen-1 legacy format)
        nil-gen-snap (hub-sync/sign-chain-state-snapshot
                      {:validator-pubkey v-pk :pubkey u-pk :finalized-epoch 371170
                       :balance 500 :spendable 500 :seq 9 :deps ["tx-old"] :escrows [] :nonce "m1"}
                      (:private-key v-kp))
        gen2-state (assoc (make-rich-persisted-state "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" 5)
                          :pubkey u-pk
                          :network-generation 2)]
    (testing "M1: verify-chain-state-snapshot rejects nil-gen snapshot when :min-network-generation is 2"
      (let [v-res (hub-sync/verify-chain-state-snapshot
                   nil-gen-snap
                   {:expected-pubkey u-pk
                    :trusted-validators #{v-pk}
                    :min-network-generation 2
                    :min-finalized-epoch 0})]
        (is (false? (:ok? v-res)))
        (is (= "stale-network-generation" (:error v-res)))))
    (testing "M1: apply-verified-chain-state-snapshot ignores nil-gen snapshot when local state is already gen-2"
      (let [st' (hub-sync/apply-verified-chain-state-snapshot gen2-state nil-gen-snap)]
        (is (= gen2-state st'))
        (is (= 2 (:network-generation st')))
        (is (= 5 (:epoch st')))))))

(deftest ^:fast test-l2-server-validator-to-relay-to-client-gen2-snapshot-roundtrip
  (let [v-kp (crypto/generate-keypair)
        v-pk (fressian/bytes->hex (:public-key v-kp))
        u-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        gcid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        base-val-st {:node-pubkey v-pk
                     :node-private-key (:private-key v-kp)
                     :last-executed-finalized-epoch 2
                     :ledger {u-pk {:balance 42000 :seq 3 :deps ["tx-g2"]}}
                     :escrows {}
                     :network-genesis-cid gcid}
        ;; Gen-1 validator snapshot must remain byte-identical without |gen: / |gcid:
        g1-snap (core-mesh/build-validator-chain-state-snapshot (assoc base-val-st :network-generation 1) nil u-pk "n-g1")
        g1-relay (relay/normalize-verified-chain-state-snapshot g1-snap)
        ;; Gen-2 validator snapshot carries signed :network-generation 2 and :network-genesis-cid
        g2-snap (core-mesh/build-validator-chain-state-snapshot (assoc base-val-st :network-generation 2) nil u-pk "n-g2")
        g2-relay (relay/normalize-verified-chain-state-snapshot g2-snap)
        g2-relay-tampered (relay/normalize-verified-chain-state-snapshot (assoc g2-snap :network-generation 99))
        g2-verified (hub-sync/verify-chain-state-snapshot
                     g2-relay
                     {:expected-pubkey u-pk :trusted-validators #{v-pk} :expected-nonce "n-g2" :min-network-generation 1 :min-finalized-epoch 0})]
    (is (some? g1-snap))
    (is (nil? (:network-generation g1-snap)))
    (is (nil? (:network-genesis-cid g1-snap)))
    (is (some? g1-relay))
    (is (= 2 (:network-generation g2-snap)))
    (is (= gcid (:network-genesis-cid g2-snap)))
    (is (some? g2-relay))
    (is (nil? g2-relay-tampered))
    (is (= 2 (:network-generation g2-relay)))
    (is (= gcid (:network-genesis-cid g2-relay)))
    (is (true? (:ok? g2-verified)))
    (is (= 2 (get-in g2-verified [:snapshot :network-generation])))
    (is (= gcid (get-in g2-verified [:snapshot :network-genesis-cid])))))

;; =============================================================================
;; Gen-2 Light-Node & /statusz Telemetry Polish (Strict TDD)
;; =============================================================================

(defspec ^{:fast true
           :doc "OB-2 auto-sync stall latch resets cleanly when network-generation increments from Gen-1 high epoch to Gen-2 low epoch."}
  prop-gen2-auto-sync-resets-stall-latch-on-generation-increment 40
  (prop/for-all [gen1-ep (gen/choose 1000 500000)
                 gen2-ep (gen/choose 0 50)
                 gcid gen-cid64]
                (let [t0 1000000
                      t-stall (+ t0 300000)
                      t-gen2 (+ t-stall 60000)
                      [s1 _] (sync-core/step-auto-sync
                              (sync-core/init-sync-state {:generation 1 :stall-threshold-ms 180000})
                              {:type :fetch-ok :generation 1 :network-generation 1
                               :now-ms t0 :finalized-epoch gen1-ep :balance 100 :spendable 100})
                      [s1-stalled _] (sync-core/step-auto-sync
                                      s1
                                      {:type :fetch-ok :generation 1 :network-generation 1
                                       :now-ms t-stall :finalized-epoch gen1-ep :balance 100 :spendable 100})
                      gen1-state {:pubkey "pk-gen2-prop" :epoch gen1-ep :finalized-epoch gen1-ep
                                  :network-generation 1 :auto-sync-last-error "auto-sync-stalled"
                                  :account {:balance 100 :spendable 100 :seq 1 :deps [] :finalized-epoch gen1-ep}}
                      gen2-state (hub-sync/apply-verified-chain-state-snapshot
                                  gen1-state
                                  {:pubkey "pk-gen2-prop" :network-generation 2
                                   :network-genesis-cid gcid :finalized-epoch gen2-ep
                                   :balance 100 :spendable 100 :seq 1 :deps [] :escrows []})
                      {:keys [sync-state state]} (light-rt/apply-auto-sync-fetch-ok
                                                  s1-stalled gen2-state {:ok? true} 1 t-gen2)]
                  (and (true? (:stalled? s1-stalled))
                       (false? (:stalled? sync-state))
                       (= 2 (:network-generation sync-state))
                       (= gen2-ep (:last-finalized-epoch sync-state))
                       (= t-gen2 (:last-advanced-ms sync-state))
                       (nil? (:last-error sync-state))
                       (nil? (:auto-sync-last-error state))))))

(deftest ^:fast test-gen2-auto-sync-resets-stall-latch-372462-to-5
  (let [gcid "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        t0 1000000
        t-stall 1300000
        t-gen2 1400000
        t-gen2-next 1415000
        t-gen2-stall 1700000
        s0 (sync-core/init-sync-state {:generation 1 :stall-threshold-ms 180000})
        [s1 _] (sync-core/step-auto-sync s0 {:type :fetch-ok :generation 1 :network-generation 1
                                             :now-ms t0 :finalized-epoch 372462 :balance 500 :spendable 500})
        [s1-stalled _] (sync-core/step-auto-sync s1 {:type :fetch-ok :generation 1 :network-generation 1
                                                     :now-ms t-stall :finalized-epoch 372462 :balance 500 :spendable 500})
        gen1-state {:pubkey "pk-lumen" :epoch 372462 :finalized-epoch 372462
                    :network-generation 1 :auto-sync-last-error "auto-sync-stalled"
                    :account {:balance 500 :spendable 500 :seq 9 :deps [] :finalized-epoch 372462}}
        gen2-state (hub-sync/apply-verified-chain-state-snapshot
                    gen1-state
                    {:pubkey "pk-lumen" :network-generation 2 :network-genesis-cid gcid
                     :finalized-epoch 5 :balance 500 :spendable 500 :seq 9 :deps [] :escrows []})]
    (is (true? (:stalled? s1-stalled)))
    (testing "status-core/render-status clears stale gen-1 sync tracker even before next auto-sync tick"
      (let [pre-tick (status-core/render-status gen2-state {:runtime :nodejs-light :sync-state s1-stalled})]
        (is (false? (get pre-tick "stalled")))
        (is (= 5 (get pre-tick "finalized_epoch")))
        (is (false? (get-in pre-tick ["sync" "stalled"])))
        (is (= 5 (get-in pre-tick ["sync" "finalized_epoch"])))))
    (testing "apply-auto-sync-fetch-ok resets stalled? & last-finalized-epoch on Gen-1 372462 -> Gen-2 5"
      (let [{:keys [sync-state state]} (light-rt/apply-auto-sync-fetch-ok s1-stalled gen2-state {:ok? true} 1 t-gen2)
            st-wire (status-core/render-status state {:runtime :nodejs-light :sync-state sync-state})]
        (is (false? (:stalled? sync-state)))
        (is (= 5 (:last-finalized-epoch sync-state)))
        (is (= t-gen2 (:last-advanced-ms sync-state)))
        (is (= 2 (:network-generation sync-state)))
        (is (nil? (:last-error sync-state)))
        (is (false? (get st-wire "stalled")))
        (is (= 5 (get st-wire "finalized_epoch")))
        (is (= 5 (get-in st-wire ["sync" "finalized_epoch"])))
        (is (= t-gen2 (get-in st-wire ["sync" "last_advanced_ms"])))
        (testing "subsequent Gen-2 epoch advance stays healthy, and real Gen-2 stall still triggers"
          (let [[s2-adv _] (sync-core/step-auto-sync sync-state {:type :fetch-ok :generation 1 :network-generation 2
                                                                 :now-ms t-gen2-next :finalized-epoch 6})
                [s2-stalled effs] (sync-core/step-auto-sync s2-adv {:type :fetch-ok :generation 1 :network-generation 2
                                                                    :now-ms t-gen2-stall :finalized-epoch 6})]
            (is (false? (:stalled? s2-adv)))
            (is (= 6 (:last-finalized-epoch s2-adv)))
            (is (true? (:stalled? s2-stalled)))
            (is (some #(= :auto-sync-stalled (:reason %)) effs))))))))

(deftest ^:fast test-statusz-and-ctl-status-expose-network-generation-and-genesis-cid
  (let [gcid "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]
    (testing "Full-node /statusz JSON (keyword & string keyed) exposes network_generation and network_genesis_cid"
      (let [kw-sz (status-core/merge-full-node-statusz-contract
                   {:ok true :node_id "ns1" :finalized_epoch 5}
                   {:network-generation 2 :network-genesis-cid (str/upper-case gcid)})
            str-sz (status-core/merge-full-node-statusz-contract
                    {"role" "leader" "epoch" 5}
                    {:network-generation 2 :network-genesis-cid gcid})
            default-sz (status-core/merge-full-node-statusz-contract {:ok true :node_id "ns1"} {})]
        (is (= 2 (:network_generation kw-sz)))
        (is (= gcid (:network_genesis_cid kw-sz)))
        (is (= 2 (get str-sz "network_generation")))
        (is (= gcid (get str-sz "network_genesis_cid")))
        (is (= 1 (:network_generation default-sz)))
        (is (nil? (:network_genesis_cid default-sz)))))
    (testing "Light-node ctl status & browser projection expose network_generation and network_genesis_cid"
      (let [st {:pubkey "pk-status" :epoch 5 :finalized-epoch 5
                :network-generation 2 :network-genesis-cid gcid}
            rendered (status-core/render-status st {:runtime :nodejs-light})
            projected (status-core/project-browser-status rendered {})
            gen1-rendered (status-core/render-status {:pubkey "pk-g1" :epoch 10} {:runtime :jvm-light})]
        (is (= 2 (get rendered "network_generation")))
        (is (= gcid (get rendered "network_genesis_cid")))
        (is (= 2 (get projected "network_generation")))
        (is (= gcid (get projected "network_genesis_cid")))
        (is (= 1 (get gen1-rendered "network_generation")))
        (is (nil? (get gen1-rendered "network_genesis_cid")))))))

(deftest ^:fast test-ob2-evicting-stale-spend-dacs-bumps-counted-diagnostic
  (let [old-cid "1111111111111111111111111111111111111111111111111111111111111111"
        new-cid "2222222222222222222222222222222222222222222222222222222222222222"
        base-st {:pubkey "pk-sdac" :epoch 372462 :finalized-epoch 372462
                 :network-generation 1 :network-genesis-cid old-cid
                 :spend-dacs {"sdac-old-1" {:dac-id "sdac-old-1" :issued-epoch 372400}
                              "sdac-fresh" {:dac-id "sdac-fresh" :issued-epoch 5}}
                 :faucet-spend-dacs {"fdac-old-1" {:spend-dac {:dac-id "fdac-old-1" :issued-epoch 372410}}}}]
    (testing "OB-2 snapshot reset counts evicted stale Spend-DACs in diagnostics & ctl status"
      (let [st' (hub-sync/apply-verified-chain-state-snapshot
                 base-st
                 {:pubkey "pk-sdac" :network-generation 2 :network-genesis-cid new-cid
                  :finalized-epoch 5 :balance 100 :spendable 100 :seq 1 :deps [] :escrows []})
            status-wire (status-core/render-status st' {:runtime :nodejs-light})]
        (is (= 2 (get-in st' [:diagnostics :spend-dacs-cleared-on-generation-reset])))
        (is (= 2 (get-in status-wire ["diagnostics" "spend_dacs_cleared_on_generation_reset"])))
        (is (contains? (:spend-dacs st') "sdac-fresh"))
        (is (not (contains? (:spend-dacs st') "sdac-old-1")))
        (is (empty? (:faucet-spend-dacs st')))))
    (testing "OB-1 genesis-cid reset emits counted :diagnose when stale Spend-DACs are evicted"
      (let [res (hub-pers/reconcile-network-genesis-cid base-st new-cid)
            sd-diag (first (filter #(= :spend-dacs-cleared-on-generation-reset (:reason %)) (:effects res)))]
        (is (= 2 (get-in res [:state :diagnostics :spend-dacs-cleared-on-generation-reset])))
        (is (some? sd-diag))
        (is (= :fx/diagnose (:fx/type sd-diag)))
        (is (= 2 (:cleared-count sd-diag)))))
    (testing "No stale Spend-DACs evicted -> counter is not bumped and no extra diagnose emitted"
      (let [clean-st (assoc base-st :spend-dacs {"sdac-fresh" {:dac-id "sdac-fresh" :issued-epoch 5}}
                            :faucet-spend-dacs {})
            res (hub-pers/reconcile-network-genesis-cid clean-st new-cid)]
        (is (nil? (get-in res [:state :diagnostics :spend-dacs-cleared-on-generation-reset])))
        (is (not-any? #(= :spend-dacs-cleared-on-generation-reset (:reason %)) (:effects res)))))
    (testing "Browser persistence sanitizer preserves spend-dacs-cleared-on-generation-reset diagnostic"
      (let [san (browser/sanitize-state-for-persistence
                 {:diagnostics {:spend-dacs-cleared-on-generation-reset 2}})]
        (is (= 2 (get-in san [:diagnostics :spend-dacs-cleared-on-generation-reset])))))))

;; =============================================================================
;; Section: phase2_schema_v2_digest_and_fee_controller
;; =============================================================================

(defn- hex64 [seed]
  (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str seed)))))

(defn- make-validator-fixture
  [label]
  (let [kp (crypto/generate-keypair label)
        pub (basalt/bytes->hex (:public kp))
        priv (:private kp)
        b (streamlet/->Block 12 "gen" [] pub 12)
        bh (streamlet/hash-block b)
        base (-> (sm/init-state [] pub (assoc config/default-config :validators [pub]))
                 (assoc :epoch 12
                        :last-executed-finalized-epoch 12
                        :latest-finalized-block-hash bh
                        :blocks {bh b}
                        :block-depths {bh 12}
                        :ledger {pub (account/map->AccountState {:balance 5000000000 :seq 1 :deps []})}
                        :bounty-escrows {"b1" {:status :open :gross-amount 50}}
                        :vault-spend-dacs {"vd1" {:dac-id "vd1" :vault-id "v1" :revoked? true}}
                        :rollup-ledger {:escrows {"r1" {:asset-id :ECHO :cap 100 :spent 20 :refunded? false}}
                                        :channels {}}
                        :settled-escrow-ids #{"old-e1"}))]
    {:kp kp :pub pub :priv priv :block b :block-hash bh :base base}))

(defn- make-sample-htlc-durable
  [n-extra amt-delta]
  (let [alice (hex64 "htlc-alice")
        bob (hex64 "htlc-bob")
        cid (hex64 "subnet-usdc-cid")
        hl1 (hex64 (str "preimage-1-" n-extra))
        hl2 (hex64 (str "preimage-2-" n-extra))
        amt1 (+ 1000 (long amt-delta))
        amt2 (+ 2500 (long amt-delta))]
    {:htlcs {"h1" {:entity/type :bridge/htlc
                   :htlc-id "h1"
                   :sender alice
                   :receiver bob
                   :asset-id :ECHO
                   :amount amt1
                   :hashlock hl1
                   :timelock-epoch 50
                   :pair-role :initiator
                   :status :locked
                   :created-epoch 10}
             "h2" {:entity/type :bridge/htlc
                   :htlc-id "h2"
                   :sender bob
                   :receiver alice
                   :asset-id [cid :USDC]
                   :amount amt2
                   :hashlock hl2
                   :timelock-epoch 70
                   :pair-role :responder
                   :status :locked
                   :created-epoch 11}}
     :balances {[alice :ECHO] (+ 5000 (long n-extra))
                [bob [cid :USDC]] (+ 9000 (long n-extra))}
     :used-hashlocks #{hl1 hl2}
     :used-hashlock-expiries {hl1 50 hl2 70}}))

(defn- make-sample-cell-state
  [seed-n amt-delta]
  (let [cid-a (hex64 (str "cell-a-" seed-n))
        cid-b (hex64 (str "cell-b-" seed-n))
        puz (hex64 "puzzle-1")
        nf1 (hex64 (str "nf-1-" seed-n))
        nf2 (hex64 (str "nf-2-" seed-n))]
    {:cells {cid-a {:entity/type :economy/cell
                    :cell-id cid-a
                    :origin-kind :vault
                    :origin-id "v1"
                    :owner (hex64 "owner-a")
                    :amount (+ 4000 (long amt-delta))
                    :asset-id :ECHO
                    :puzzle-cid puz
                    :custody-bucket nil
                    :seq 2
                    :shadow-rev 1
                    :epoch 10
                    :expires-epoch 200
                    :status :live
                    :nullifier nil
                    :spent-epoch nil
                    :chartered? false
                    :meta {:tag "alpha" :tier 2 :nested {:z 9 :a 1 :deep {:k2 "y" :k1 "x"}}}}
             cid-b {:entity/type :economy/cell
                    :cell-id cid-b
                    :origin-kind :htlc
                    :origin-id "h1"
                    :owner (hex64 "owner-b")
                    :amount (+ 1000 (long amt-delta))
                    :asset-id [(hex64 "subnet-usdc-cid") :USDC]
                    :puzzle-cid puz
                    :custody-bucket nil
                    :seq 1
                    :shadow-rev 0
                    :epoch 11
                    :expires-epoch 50
                    :status :live
                    :nullifier nil
                    :spent-epoch nil
                    :chartered? false
                    :meta {:pair :initiator :nested {:b 2 :a 1}}}}
     :cell-nullifiers {nf1 9 nf2 11}
     :rev-by-origin {[:vault "v1"] 1 [:htlc "h1"] 0}}))

;; ---------------------------------------------------------------------------
;; 1. Schema v1 Frozen Digest Invariant (N/N-1 Compatibility)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Schema v1 (nil or 1) digest & snapshot are 100% invariant under [:durable :bridge/htlc], :cells, :cell-nullifiers, :rev-by-origin, and fee-controller mutations."}
  prop-schema-v1-digest-invariant-under-htlc-cell-and-fee-mutations 40
  (prop/for-all [seed-n (gen/choose 0 500)
                 amt-delta (gen/choose 1 10000)
                 fee-scale (gen/choose 100 100000)
                 explicit-v1? gen/boolean]
                (let [{:keys [base]} (make-validator-fixture "v1-inv")
                      st0 (if explicit-v1?
                            (assoc-in base [:config :snapshot-schema-version] 1)
                            base)
                      cell-part (make-sample-cell-state seed-n amt-delta)
                      htlc-part (make-sample-htlc-durable seed-n amt-delta)
                      st-mut (-> st0
                                 (assoc-in [:durable :bridge/htlc] htlc-part)
                                 (merge cell-part)
                                 (assoc :fee-scale-bps fee-scale
                                        :treasury {:fee-scale-bps fee-scale
                                                   :fee-controller {:direction :down :direction-flips 2}}))
                      snap0 (sm/build-checkpoint-snapshot st0)
                      snap-mut (sm/build-checkpoint-snapshot st-mut)]
                  (and (= (sm/compute-checkpoint-state-digest st0)
                          (sm/compute-checkpoint-state-digest st-mut))
                       (= (sm/compute-checkpoint-state-digest snap0)
                          (sm/compute-checkpoint-state-digest snap-mut))
                       (= (:state-digest snap0) (:state-digest snap-mut))
                       (not (contains? snap-mut :snapshot-schema-version))
                       (not (contains? snap-mut :durable))
                       (not (contains? snap-mut :cells))
                       (not (contains? snap-mut :cell-nullifiers))
                       (not (contains? snap-mut :rev-by-origin))
                       (not (contains? snap-mut :fee-scale-bps))))))

;; ---------------------------------------------------------------------------
;; 2. Schema v2 Strict Sensitivity to ANY HTLC / Cell / Fee-Controller Mutation
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Schema v2 digest & verify-checkpoint-qc? strictly detect ANY mutation in [:durable :bridge/htlc], :cells (including nested :meta), :cell-nullifiers, :rev-by-origin, or fee-scale state."}
  prop-schema-v2-digest-detects-any-htlc-or-cell-mutation 40
  (prop/for-all [seed-n (gen/choose 1 500)
                 amt-delta (gen/choose 1 50000)
                 bump (gen/choose 1 999)]
                (let [{:keys [pub priv block-hash base]} (make-validator-fixture "v2-sens")
                      cell-part (make-sample-cell-state seed-n amt-delta)
                      htlc-part (make-sample-htlc-durable seed-n amt-delta)
                      st-v2 (-> base
                                (assoc-in [:config :snapshot-schema-version] 2)
                                (assoc-in [:config :min-snapshot-schema-version] 2)
                                (assoc-in [:durable :bridge/htlc] htlc-part)
                                (merge cell-part)
                                (assoc :fee-scale-bps 8750
                                       :treasury {:fee-scale-bps 8750
                                                  :last-k-bps 7450
                                                  :last-fee-controller-epoch 12
                                                  :fee-controller {:fee-scale-bps 8750
                                                                   :action :lower
                                                                   :direction :down
                                                                   :direction-flips 1}}))
                      snap (sm/build-checkpoint-snapshot st-v2)
                      d0 (:state-digest snap)
                      att (sm/sign-checkpoint-attestation priv pub 12 block-hash d0)
                      cp (assoc snap :checkpoint-qc [att])
                      cid-a (first (sort (keys (:cells cell-part))))
                      nf1 (first (sort (keys (:cell-nullifiers cell-part))))
                      hl1 (first (sort (:used-hashlocks htlc-part)))
                      bal-k (first (keys (:balances htlc-part)))
                      mutations
                      [(update-in cp [:durable :bridge/htlc :htlcs "h1" :amount] + bump)
                       (assoc-in cp [:durable :bridge/htlc :htlcs "h1" :status] :claimed)
                       (update-in cp [:durable :bridge/htlc :htlcs] dissoc "h2")
                       (update-in cp [:durable :bridge/htlc :balances bal-k] + bump)
                       (update-in cp [:durable :bridge/htlc :used-hashlocks] conj (hex64 (str "extra-hl-" bump)))
                       (update-in cp [:durable :bridge/htlc :used-hashlock-expiries hl1] + bump)
                       (update-in cp [:cells cid-a :amount] + bump)
                       (assoc-in cp [:cells cid-a :meta :nested :deep :k1] (str "tampered-" bump))
                       (update cp :cells dissoc cid-a)
                       (update-in cp [:cell-nullifiers nf1] + bump)
                       (assoc-in cp [:cell-nullifiers (hex64 (str "extra-nf-" bump))] 12)
                       (update-in cp [:rev-by-origin [:vault "v1"]] + bump)
                       (assoc cp :fee-scale-bps (+ 8750 bump))
                       (assoc-in cp [:treasury :fee-scale-bps] (+ 8750 bump))
                       (assoc-in cp [:treasury :last-fee-controller-epoch] (+ 12 bump))
                       (assoc-in cp [:treasury :last-k-bps] (+ 7450 bump))
                       (assoc-in cp [:treasury :fee-controller :fee-scale-bps] (+ 8750 bump))
                       (assoc-in cp [:treasury :fee-controller :action] :raise)
                       (assoc-in cp [:treasury :fee-controller :direction] :up)
                       (assoc-in cp [:treasury :fee-controller :direction-flips] (+ 1 bump))]]
                  (and (= d0 (sm/compute-checkpoint-state-digest st-v2))
                       (true? (sm/verify-checkpoint-qc? st-v2 cp))
                       (every? (fn [m]
                                 (and (not= d0 (sm/compute-checkpoint-state-digest m))
                                      (false? (sm/verify-checkpoint-qc? st-v2 m))))
                               mutations)))))

;; ---------------------------------------------------------------------------
;; 3. Recursive Nested Map / Set Insertion-Order Determinism (Lumen seq 825)
;; ---------------------------------------------------------------------------

(defn- build-array-map-from-pairs
  [pairs]
  (apply array-map (mapcat identity pairs)))

(defspec ^{:doc "Schema v2 digest is 100% invariant to map & set insertion order at ALL nesting depths across :cells, nested :meta, and [:durable :bridge/htlc] (JVM & CLJS)."}
  prop-schema-v2-nested-map-insertion-order-deterministic 50
  (prop/for-all [k-order (gen/shuffle [:k1 :k2 :k3 :k4])
                 deep-order (gen/shuffle [:z :m :a :b])
                 amt1 (gen/choose 10 100000)
                 amt2 (gen/choose 10 100000)]
                (let [{:keys [base]} (make-validator-fixture "v2-order")
                      alice (hex64 "ord-alice")
                      bob (hex64 "ord-bob")
                      cid (hex64 "ord-subnet")
                      hl1 (hex64 "ord-hl-1")
                      hl2 (hex64 "ord-hl-2")
                      hl3 (hex64 "ord-hl-3")
                      c1 (hex64 "ord-cell-1")
                      c2 (hex64 "ord-cell-2")
                      nf1 (hex64 "ord-nf-1")
                      nf2 (hex64 "ord-nf-2")
                      make-deep (fn [ks]
                                  (build-array-map-from-pairs
                                   (mapv (fn [k] [k (str "val-" (name k))]) ks)))
                      make-meta (fn [outer-ks inner-ks]
                                  (build-array-map-from-pairs
                                   (mapv (fn [k]
                                           [k (if (= k :k2)
                                                (make-deep inner-ks)
                                                (str "m-" (name k)))])
                                         outer-ks)))
                      cell-a-fwd (build-array-map-from-pairs
                                  [[:cell-id c1] [:origin-kind :vault] [:origin-id "v1"]
                                   [:amount amt1] [:asset-id :ECHO]
                                   [:meta (assoc (make-meta k-order deep-order)
                                                 :items (list (make-deep deep-order)))]])
                      cell-a-rev (build-array-map-from-pairs
                                  (reverse [[:cell-id c1] [:origin-kind :vault] [:origin-id "v1"]
                                            [:amount amt1] [:asset-id :ECHO]
                                            [:meta (assoc (make-meta (reverse k-order) (reverse deep-order))
                                                          :items [(make-deep (reverse deep-order))])]]))
                      cell-b-fwd {:cell-id c2 :origin-kind :htlc :origin-id "h1" :amount amt2 :asset-id [cid :USDC]
                                  :meta (make-meta deep-order k-order)}
                      cell-b-rev (build-array-map-from-pairs
                                  [[:meta (make-meta (reverse deep-order) (reverse k-order))]
                                   [:asset-id [cid :USDC]] [:amount amt2] [:origin-id "h1"]
                                   [:origin-kind :htlc] [:cell-id c2]])
                      htlc-1-fwd (build-array-map-from-pairs
                                  [[:htlc-id "h1"] [:sender alice] [:receiver bob]
                                   [:asset-id :ECHO] [:amount amt1] [:hashlock hl1]
                                   [:timelock-epoch 50] [:status :locked]
                                   [:meta (make-meta k-order deep-order)]])
                      htlc-1-rev (build-array-map-from-pairs
                                  (reverse [[:htlc-id "h1"] [:sender alice] [:receiver bob]
                                            [:asset-id :ECHO] [:amount amt1] [:hashlock hl1]
                                            [:timelock-epoch 50] [:status :locked]
                                            [:meta (make-meta (reverse k-order) (reverse deep-order))]]))
                      htlc-2 {:htlc-id "h2" :sender bob :receiver alice :asset-id [cid :USDC]
                              :amount amt2 :hashlock hl2 :timelock-epoch 60 :status :locked}
                      st-fwd (-> base
                                 (assoc :snapshot-schema-version 2
                                        :cells (build-array-map-from-pairs [[c1 cell-a-fwd] [c2 cell-b-fwd]])
                                        :cell-nullifiers (build-array-map-from-pairs [[nf1 5] [nf2 8]])
                                        :rev-by-origin (build-array-map-from-pairs [[[:vault "v1"] 2] [[:htlc "h1"] 1]]))
                                 (assoc-in [:durable :bridge/htlc]
                                           {:htlcs (build-array-map-from-pairs [["h1" htlc-1-fwd] ["h2" htlc-2]])
                                            :balances (build-array-map-from-pairs [[[alice :ECHO] amt1] [[bob [cid :USDC]] amt2]])
                                            :used-hashlocks (set [hl1 hl2 hl3])
                                            :used-hashlock-expiries (build-array-map-from-pairs [[hl1 50] [hl2 60]])}))
                      st-rev (-> base
                                 (assoc :snapshot-schema-version 2
                                        :cells (build-array-map-from-pairs [[c2 cell-b-rev] [c1 cell-a-rev]])
                                        :cell-nullifiers (build-array-map-from-pairs [[nf2 8] [nf1 5]])
                                        :rev-by-origin (build-array-map-from-pairs [[[:htlc "h1"] 1] [[:vault "v1"] 2]]))
                                 (assoc-in [:durable :bridge/htlc]
                                           {:htlcs (build-array-map-from-pairs [["h2" htlc-2] ["h1" htlc-1-rev]])
                                            :balances (build-array-map-from-pairs [[[bob [cid :USDC]] amt2] [[alice :ECHO] amt1]])
                                            :used-hashlocks (set [hl3 hl2 hl1])
                                            :used-hashlock-expiries (build-array-map-from-pairs [[hl2 60] [hl1 50]])}))]
                  (= (sm/compute-checkpoint-state-digest st-fwd)
                     (sm/compute-checkpoint-state-digest st-rev)))))

;; ---------------------------------------------------------------------------
;; 4. Schema v2 Checkpoint Roundtrip (build -> verify -> restore -> live HTLC claim)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Schema v2 build-checkpoint-snapshot -> verify-checkpoint-qc? -> handle-receive-checkpoint roundtrips [:durable :bridge/htlc], active Cells, and fee-controller state cleanly."}
  prop-schema-v2-checkpoint-roundtrip-preserves-htlc-cells-and-fee-controller 30
  (prop/for-all [lock-amt (gen/choose 100 50000)
                 fee-scale (gen/choose 500 25000)
                 flips (gen/choose 0 5)]
                (let [{:keys [pub priv block-hash base]} (make-validator-fixture "v2-rt")
                      alice-kp (crypto/generate-keypair "rt-alice")
                      bob-kp (crypto/generate-keypair "rt-bob")
                      alice (basalt/bytes->hex (:public alice-kp))
                      bob (basalt/bytes->hex (:public bob-kp))
                      preimage (crypto/sha256 (fressian/utf8->bytes (str "rt-pre-" lock-amt)))
                      hl (basalt/bytes->hex (crypto/sha256 preimage))
                      ;; Lock a real consensus HTLC via bridge/htlc adapter
                      st-seeded (-> base
                                    (assoc-in [:config :snapshot-schema-version] 2)
                                    (assoc-in [:config :min-snapshot-schema-version] 2)
                                    (assoc-in [:ledger alice] (account/map->AccountState {:balance (+ lock-amt 5000) :seq 1 :deps []}))
                                    (assoc-in [:ledger bob] (account/map->AccountState {:balance 1000 :seq 0 :deps []})))
                      lock-res (htlc/apply-consensus-htlc-lock
                                st-seeded
                                {:htlc-id "htlc-rt-1"
                                 :sender alice
                                 :receiver bob
                                 :asset-id :ECHO
                                 :amount lock-amt
                                 :hashlock hl
                                 :timelock-epoch 40
                                 :current-epoch 12})
                      ;; Populate active Cells via cell-shadow genesis lift
                      sh0 (cell-shadow/init-shadow-state {:mode :shadow-read-only
                                                          :network-uri "testnet.bitecho.org"
                                                          :network-genesis-cid (hex64 "old-gen")})
                      [sh1 _] (cell-shadow/apply-shadow-op sh0 {:op :lock :origin-kind :vault :origin-id "v-rt"
                                                                :owner alice :amount 9000 :asset-id :ECHO
                                                                :puzzle-cid (hex64 "puz-rt") :epoch 10})
                      [sh2 _] (cell-shadow/apply-shadow-op sh1 {:op :relock :origin-kind :vault :origin-id "v-rt"
                                                                :spend-kind :dac-spend :new-amount 8500
                                                                :released-net 495 :burn-amount 5 :seq 2 :epoch 11})
                      lifted (cell-shadow/lift-shadow-to-genesis-cells sh2 {:network-uri "testnet.bitecho.org"
                                                                            :network-genesis-cid (hex64 "new-gen")})
                      st-v2 (-> (:state lock-res)
                                (update :cells merge (:cells lifted))
                                (update :cell-nullifiers merge (:nullifiers lifted))
                                (update :rev-by-origin merge (:rev-by-origin lifted))
                                (assoc :fee-scale-bps fee-scale
                                       :treasury {:fee-scale-bps fee-scale
                                                  :last-k-bps 7450
                                                  :last-fee-controller-epoch 12
                                                  :fee-controller {:fee-scale-bps fee-scale
                                                                   :direction :down
                                                                   :direction-flips flips}}))
                      snap (sm/build-checkpoint-snapshot st-v2)
                      d-orig (:state-digest snap)
                      att (sm/sign-checkpoint-attestation priv pub 12 block-hash d-orig)
                      cp (assoc snap :checkpoint-qc [att])
                      ;; Fresh v2 node with stale local fee-scale-bps catches up via handle-receive-checkpoint
                      fresh-v2 (-> (sm/init-state [] pub (assoc config/default-config
                                                                :validators [pub]
                                                                :snapshot-schema-version 2
                                                                :min-snapshot-schema-version 2))
                                   (assoc :epoch 0
                                          :last-executed-finalized-epoch 0
                                          :fee-scale-bps 99999))
                      restored (:state (sm/handle-receive-checkpoint fresh-v2 cp))
                      ;; Verify restored HTLC can be claimed cleanly!
                      claim-res (htlc/apply-consensus-htlc-claim
                                 restored
                                 {:htlc-id "htlc-rt-1"
                                  :caller bob
                                  :preimage preimage
                                  :current-epoch 13})]
                  (and (true? (:ok? lock-res))
                       (true? (:ok? lifted))
                       (true? (sm/verify-checkpoint-qc? fresh-v2 cp))
                       (= (get-in st-v2 [:durable :bridge/htlc])
                          (get-in restored [:durable :bridge/htlc]))
                       (= (:cells st-v2) (:cells restored))
                       (= (:cell-nullifiers st-v2) (:cell-nullifiers restored))
                       (= (:rev-by-origin st-v2) (:rev-by-origin restored))
                       (= fee-scale (:fee-scale-bps restored))
                       (= (:treasury st-v2) (:treasury restored))
                       (= d-orig (sm/compute-checkpoint-state-digest restored))
                       (true? (:ok? claim-res))
                       (nil? (cell-shadow/get-htlc (:state claim-res) "htlc-rt-1"))
                       (= (+ 1000 lock-amt) (get-in (:state claim-res) [:ledger bob :balance]))))))

;; ---------------------------------------------------------------------------
;; 5. V2-OPTB-FEE-CONTROLLER-WIRING (Default OFF + Option B End-to-End Wiring)
;; ---------------------------------------------------------------------------

(deftest bip058-fee-controller-default-off-and-optb-state-machine-wiring-test
  (let [v0-kp (crypto/generate-keypair "optb-v0")
        cust-kp (crypto/generate-keypair "optb-custody")
        v0 (basalt/bytes->hex (:public v0-kp))
        cust (basalt/bytes->hex (:public cust-kp))
        base-ledger {cust (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                     v0 (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})}]
    (testing "Pre-Option-B default keeps :fee-controller-enabled? FALSE and state 100% untouched"
      (let [st0 (-> (sm/init-state [] v0 (assoc config/default-config
                                                :validators [v0]
                                                :treasury-trailing-epochs 1))
                    (assoc :ledger base-ledger
                           :epoch-burns {1 10000000}))
            st1 (sm/apply-epoch-treasury-boundary st0 2)]
        (is (nil? (:fee-scale-bps st1)))
        (is (nil? (get-in st1 [:treasury :fee-controller])))
        (is (= 100 (burn/effective-signaling-burn-floor st1)))))

    (testing "Option B opt-in wires fee-controller through apply-epoch-treasury-boundary, burn floor, hysteresis, idempotency, and /statusz (whole-ECH & 4.2e15 atomic scale)"
      (let [optb-cfg (merge config/default-config
                            config/bip058-testnet-genesis-defaults
                            {:validators [v0]
                             :custody-pubkeys #{cust}
                             :emission-mode :burn-and-recycle
                             :fee-controller-enabled? true
                             :fee-scale-bps 10000
                             :sub-units-per-ech 1
                             :hard-cap-atomic treasury/hard-cap
                             :treasury-trailing-epochs 1})
            ;; High burn relative to 1-epoch 5%/yr target -> controller lowers :fee-scale-bps
            st0 (-> (sm/init-state [] v0 optb-cfg)
                    (assoc :ledger base-ledger
                           :epoch-burns {1 10000000}))
            st1 (sm/apply-epoch-treasury-boundary st0 2)
            ;; Calling again for the same epoch 2 MUST be strictly idempotent (no double step!)
            st1-dup (sm/apply-epoch-treasury-boundary st1 2)
            ;; Next epoch with 0 burn -> controller raises :fee-scale-bps & increments :direction-flips!
            st2 (-> st1
                    (assoc :epoch-burns {2 0})
                    (sm/apply-epoch-treasury-boundary 3))
            summary1 (deploy/statusz-config-pointer-summary st1)]
        (is (= :lower (get-in st1 [:treasury :fee-controller :action])))
        (is (= :down (get-in st1 [:treasury :fee-controller :direction])))
        (is (= 0 (get-in st1 [:treasury :fee-controller :direction-flips])))
        (is (< (:fee-scale-bps st1) 10000))
        (is (= (:fee-scale-bps st1) (get-in st1 [:treasury :fee-scale-bps])))
        ;; S_circ = 4.5B -> recycle-floor-k-bps = 7450 recorded in [:treasury :last-k-bps]
        (is (= 7450 (get-in st1 [:treasury :last-k-bps])))
        ;; Live :fee-scale-bps overrides initial genesis [:config :fee-scale-bps] 10000 in burn floor!
        (is (= (:fee-scale-bps st1) (burn/resolve-fee-scale-bps st1)))
        (is (< (burn/effective-signaling-burn-floor st1) 100))
        (is (>= (burn/effective-signaling-burn-floor st1) 1))
        ;; Statusz projection surfaces live stepped :fee-scale-bps and :k-bps
        (is (= (:fee-scale-bps st1) (:fee-scale-bps summary1)))
        (is (= 7450 (:k-bps summary1)))
        ;; Idempotency on duplicate epoch 2 call
        (is (= (:fee-scale-bps st1) (:fee-scale-bps st1-dup)))
        (is (= (:treasury st1) (:treasury st1-dup)))
        ;; Stale epoch replay (< last-fee-controller-epoch) MUST NOT overwrite :last-k-bps or :fee-scale-bps (L1)
        (let [st-stale (-> st1
                           (assoc-in [:ledger v0 :balance] 3000000000)
                           (sm/apply-epoch-treasury-boundary 1))]
          (is (= 7450 (get-in st-stale [:treasury :last-k-bps])))
          (is (= (:fee-scale-bps st1) (:fee-scale-bps st-stale))))
        ;; Hysteresis carried into epoch 3: :down -> :up increments :direction-flips to 1!
        (is (= :raise (get-in st2 [:treasury :fee-controller :action])))
        (is (= :up (get-in st2 [:treasury :fee-controller :direction])))
        (is (= 1 (get-in st2 [:treasury :fee-controller :direction-flips])))
        (is (> (:fee-scale-bps st2) (:fee-scale-bps st1)))))

    (testing "total-supply-ech accounts for all locked non-chartered ECHO buckets and active-cutover :cells without double-counting (M2)"
      (let [st-buckets {:ledger {v0 (account/map->AccountState {:balance 1000 :seq 0 :deps []})}
                        :escrows {"e1" {:status :locked :amount 200}
                                  "e2" {:status :released :amount 999}}
                        :bounty-escrows {"b1" {:status :open :gross-amount 300}
                                         "b2" {:status :settled :gross-amount 999}}
                        :vaults {"v1" {:balance 400 :status :active}
                                 "v-chart" {:balance 888 :status :active :chartered? true}
                                 "v-chart-set" {:balance 777 :status :active}
                                 "v-dissolved" {:balance 666 :status :dissolved}}
                        :chartered-vaults #{"v-chart-set"}
                        :rollup-ledger {:escrows {"r1" {:asset-id :ECHO :cap 600 :spent 100 :refunded? false}
                                                  "r2" {:asset-id :ECHO :cap 600 :spent 100 :refunded? true}
                                                  "r3" {:asset-id [(hex64 "cid") :USDC] :cap 999 :spent 0 :refunded? false}}}
                        :durable {:bridge/htlc {:htlcs {"h1" {:status :locked :asset-id :ECHO :amount 600}
                                                        "h2" {:status :claimed :asset-id :ECHO :amount 999}
                                                        "h3" {:status :locked :asset-id [(hex64 "cid") :USDC] :amount 999}}}}
                        :root-unallocated 700
                        ;; Shadow cells present while NOT in :active-cutover MUST NOT be double-counted!
                        :cells {"c-ignored" {:status :live :asset-id :ECHO :amount 5555 :chartered? false}}}
            st-active-cells {:config {:cell-shadow-mode :active-cutover}
                             :ledger {v0 (account/map->AccountState {:balance 1000 :seq 0 :deps []})}
                             ;; Legacy ledgers present alongside :active-cutover MUST NOT be double-counted!
                             :escrows {"e1" {:status :locked :amount 200}}
                             :vaults {"v1" {:balance 400 :status :active}}
                             :cells {"c1" {:status :live :asset-id :ECHO :amount 2000 :chartered? false}
                                     "c2" {:status :live :asset-id :ECHO :amount 999 :chartered? true}
                                     "c3" {:status :spent :asset-id :ECHO :amount 999 :chartered? false}
                                     "c4" {:status :live :asset-id [(hex64 "cid") :USDC] :amount 999 :chartered? false}}
                             :root-unallocated 700}
            st-active-post-g2b (dissoc st-active-cells :escrows :vaults)]
        ;; Unconditional single-authority :cells mode: 1000 + 5555 + 700 = 7255 (ignores legacy ledgers)
        (is (= 7255 (treasury/total-supply-ech st-buckets)))
        ;; Active-cutover mode: 1000 + 2000 + 700 = 3700 (excludes legacy ledgers, chartered/spent/non-ECHO cells)
        (is (= 3700 (treasury/total-supply-ech st-active-cells)))
        ;; G-C2b survival: deleting legacy ledgers preserves exact total-supply-ech
        (is (= 3700 (treasury/total-supply-ech st-active-post-g2b)))))

    (testing "BIP-058 Option B 4.2e15 atomic sub-unit scale (:sub-units-per-ech 100000, :hard-cap-atomic 4.2e15) (M3)"
      (let [t-kp (crypto/generate-keypair "optb-atomic-treasury")
            t-pub (basalt/bytes->hex (:public t-kp))
            atomic-cfg (merge config/default-config
                              config/bip058-testnet-genesis-defaults
                              {:validators [v0]
                               :mesh-nodes [v0]
                               :custody-pubkeys #{cust}
                               :treasury-pubkey t-pub
                               :emission-mode :burn-and-recycle
                               :fee-controller-enabled? true
                               :active-duty-only? false
                               :treasury-trailing-epochs 1})
            ;; Custody = 18.9B ECH (1.89e15 atomic), Circulating = 4.5B ECH (4.5e14 atomic) -> total = 2.34e15 atomic!
            ;; Way above whole-ECH 4.2e10, well below atomic hard-cap 4.2e15!
            atomic-ledger {cust (account/map->AccountState {:balance 1890000000000000 :seq 0 :deps []})
                           v0 (account/map->AccountState {:balance 450000000000000 :seq 0 :deps []})}
            st-atom0 (-> (sm/init-state [] v0 atomic-cfg)
                         (assoc :ledger atomic-ledger
                                :epoch-burns {1 1000000000000}))
            st-atom1 (sm/apply-epoch-treasury-boundary st-atom0 2)
            ;; Near-cap atomic test: total = 4.2e15 - 500 across ledger + locked vault -> mint capped at <= 500!
            st-near-cap (-> (sm/init-state [] v0 atomic-cfg)
                            (assoc :ledger {cust (account/map->AccountState {:balance 1890000000000000 :seq 0 :deps []})
                                            v0 (account/map->AccountState {:balance 2309999999999000 :seq 0 :deps []})}
                                   :cells {"c-v-lock" {:cell-id "c-v-lock" :origin-kind :vault :origin-id "v-lock"
                                                       :status :live :asset-id :ECHO :amount 500}}
                                   :epoch-burns {1 10000000}))
            st-near-cap1 (sm/apply-epoch-treasury-boundary st-near-cap 2)]
        (is (= 4200000000000000 (treasury/effective-hard-cap atomic-cfg)))
        (is (= 42000000000 (treasury/effective-hard-cap {})))
        ;; At S_circ = 4.5e14 (4.5B ECH in atomic units), recycle-floor-k-bps MUST equal 7450 bps!
        (is (= 7450 (treasury/recycle-floor-k-bps 450000000000000 atomic-cfg)))
        (is (= 5000 (treasury/recycle-floor-k-bps 600000000000000 atomic-cfg)))
        (is (= 9900 (treasury/recycle-floor-k-bps 300000000000000 atomic-cfg)))
        ;; Epoch boundary minting succeeds at 2.34e15 atomic supply (NOT frozen at 4.2e10!)
        (is (= 7450 (get-in st-atom1 [:treasury :last-k-bps])))
        (is (= 745000000000 (:total-minted st-atom1)))
        (is (= :lower (get-in st-atom1 [:treasury :fee-controller :action])))
        (is (< (:fee-scale-bps st-atom1) 10000))
        ;; Near-cap mint respects locked vault & never exceeds 4.2e15 hard-cap-atomic!
        (is (<= (:total-minted st-near-cap1) 500))
        (is (<= (treasury/total-supply-ech st-near-cap1) 4200000000000000))))))

(defspec ^{:doc "Property: Option B fee-controller stepping via apply-epoch-treasury-boundary always stays within [min-fee-scale-bps, max-fee-scale-bps], keeps burn floor >= 1, and is strictly idempotent per epoch."}
  prop-optb-fee-controller-bounds-and-idempotency 40
  (prop/for-all [burn-amt (gen/choose 0 50000000)
                 init-scale (gen/choose burn/min-fee-scale-bps burn/max-fee-scale-bps)
                 enabled? gen/boolean]
                (let [v0 (hex64 "prop-v0")
                      cust (hex64 "prop-cust")
                      cfg (merge config/default-config
                                 config/bip058-testnet-genesis-defaults
                                 {:validators [v0]
                                  :custody-pubkeys #{cust}
                                  :emission-mode :burn-and-recycle
                                  :fee-controller-enabled? enabled?
                                  :treasury-trailing-epochs 1})
                      st0 (-> (sm/init-state [] v0 cfg)
                              (assoc :ledger {cust (account/map->AccountState {:balance 10000000000 :seq 0 :deps []})
                                              v0 (account/map->AccountState {:balance 4500000000 :seq 0 :deps []})}
                                     :epoch-burns {4 burn-amt})
                              (cond-> enabled? (assoc :fee-scale-bps init-scale)))
                      st1 (sm/apply-epoch-treasury-boundary st0 5)
                      st1-again (sm/apply-epoch-treasury-boundary st1 5)
                      floor1 (burn/effective-signaling-burn-floor st1)]
                  (if-not enabled?
                    (and (nil? (:fee-scale-bps st1))
                         (nil? (get-in st1 [:treasury :fee-controller]))
                         (= 100 floor1))
                    (let [sc (:fee-scale-bps st1)
                          fc (get-in st1 [:treasury :fee-controller])]
                      (and (map? fc)
                           (= 5 (get-in st1 [:treasury :last-fee-controller-epoch]))
                           (integer? sc)
                           (>= sc treasury/min-fee-scale-bps)
                           (<= sc treasury/max-fee-scale-bps)
                           (>= floor1 1)
                           (= sc (burn/resolve-fee-scale-bps st1))
                           (= sc (:fee-scale-bps st1-again))
                           (= (:treasury st1) (:treasury st1-again))))))))

;; =============================================================================
;; Section: bip043
;; =============================================================================

(defn- make-signer
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)]
    {:pubkey (basalt/bytes->hex (:public-key kp))
     :privkey (:private-key kp)}))

(defn- make-blob-entry
  [content-str]
  (let [bs (fressian/utf8->bytes content-str)
        cid (data/compute-cid bs)]
    {:cid cid :bytes bs}))

(defn- base-git-v2-manifest
  [{:keys [repo ref commit-sha bundle-cid base-bundle-cid tarball-cid manifest-cid signers]}]
  (let [unsigned (cond-> {:manifest/version 1
                          :storage-format :git-bundle-v2
                          :repo (or repo "bitecho")
                          :ref (or ref "refs/heads/main")
                          :tag "verified"
                          :commit-sha (or commit-sha "03b5bbf7020890c0e82306cb3f02e91d616076cf")
                          :bundle-cid bundle-cid
                          :tarball-cid tarball-cid
                          :manifest-cid manifest-cid}
                   base-bundle-cid (assoc :base-bundle-cid base-bundle-cid))]
    (reduce (fn [m s] (bip043/sign-repo-manifest m (:privkey s) (:pubkey s)))
            unsigned
            signers)))

(deftest test-validate-repo-manifest-schema-and-reserved-keys
  (let [s1 (make-signer "bip043-s1")
        s2 (make-signer "bip043-s2")
        b1 (make-blob-entry "bundle-bytes-v1")
        t1 (make-blob-entry "tarball-bytes-v1")
        g1 (bip043/build-glep74-manifest {"src/a.clj" (fressian/utf8->bytes "(ns a)")
                                          "deps.edn" (fressian/utf8->bytes "{}")})
        m-cid (:manifest-cid g1)
        valid-v2 (-> (base-git-v2-manifest {:bundle-cid (:cid b1)
                                            :tarball-cid (:cid t1)
                                            :manifest-cid m-cid
                                            :signers [s1 s2]})
                     (assoc :deps-manifest-cid (data/compute-cid (fressian/utf8->bytes "deps"))
                            :future/custom-ext {:experimental true}))
        fake-root-tree (data/compute-cid (fressian/utf8->bytes "root-tree-v1"))
        valid-bitecho-git (-> {:manifest/version 1
                               :storage-format :bitecho-git-v1
                               :repo "bitecho"
                               :ref "refs/heads/main"
                               :commit-sha "03b5bbf7020890c0e82306cb3f02e91d616076cf"
                               :root-tree-cid fake-root-tree
                               :manifest-cid m-cid
                               :deps-manifest-cid (data/compute-cid (fressian/utf8->bytes "deps"))}
                              (bip043/sign-repo-manifest (:privkey s1) (:pubkey s1))
                              (bip043/sign-repo-manifest (:privkey s2) (:pubkey s2)))]

    (testing "Valid :git-bundle-v2 and :bitecho-git-v1 manifests pass and preserve reserved keys"
      (let [r-v2 (bip043/validate-repo-manifest valid-v2)
            r-bg (bip043/validate-repo-manifest valid-bitecho-git)]
        (is (true? (:ok? r-v2)))
        (is (= {:experimental true} (get-in r-v2 [:manifest :future/custom-ext])))
        (is (some? (get-in r-v2 [:manifest :deps-manifest-cid])))
        (is (true? (:ok? r-bg)))
        (is (= :bitecho-git-v1 (get-in r-bg [:manifest :storage-format])))))

    (testing "Fail-closed rejection of unknown formats, missing fields, bad CIDs, and invalid sigs"
      (let [r-fmt (bip043/validate-repo-manifest (assoc valid-v2 :storage-format :svn-legacy))
            r-no-ver (bip043/validate-repo-manifest (dissoc valid-v2 :manifest/version))
            r-no-bundle (bip043/validate-repo-manifest (dissoc valid-v2 :bundle-cid))
            r-no-tree (bip043/validate-repo-manifest (dissoc valid-bitecho-git :root-tree-cid))
            r-bad-cid (bip043/validate-repo-manifest (assoc valid-v2 :manifest-cid "deadbeef"))
            r-bad-sha (bip043/validate-repo-manifest (assoc valid-v2 :commit-sha "not-a-sha"))
            r-empty-sig (bip043/validate-repo-manifest (assoc valid-v2 :sigs []))
            r-nil-mcid (bip043/validate-repo-manifest (assoc valid-v2 :manifest-cid nil))
            r-nil-bundle (bip043/validate-repo-manifest (assoc valid-v2 :bundle-cid nil))
            r-nil-tree (bip043/validate-repo-manifest (assoc valid-bitecho-git :root-tree-cid nil))
            r-nil-opt (bip043/validate-repo-manifest (assoc valid-v2
                                                            :base-bundle-cid nil
                                                            :base-manifest-cid nil
                                                            :tarball-cid nil
                                                            :deps-manifest-cid nil))]
        (is (false? (:ok? r-fmt)))
        (is (= :unsupported-storage-format (:error r-fmt)))
        (is (= :fx/diagnose (get-in r-fmt [:diagnose :fx/type])))
        (is (false? (:ok? r-no-ver)))
        (is (= :missing-required-field (:error r-no-ver)))
        (is (false? (:ok? r-no-bundle)))
        (is (= :missing-bundle-cid (:error r-no-bundle)))
        (is (false? (:ok? r-no-tree)))
        (is (= :missing-root-tree-cid (:error r-no-tree)))
        (is (false? (:ok? r-bad-cid)))
        (is (= :invalid-cid (:error r-bad-cid)))
        (is (false? (:ok? r-bad-sha)))
        (is (= :invalid-commit-sha (:error r-bad-sha)))
        (is (false? (:ok? r-empty-sig)))
        (is (= :invalid-signatures (:error r-empty-sig)))
        (is (false? (:ok? r-nil-mcid)))
        (is (false? (:ok? r-nil-bundle)))
        (is (false? (:ok? r-nil-tree)))
        (is (true? (:ok? r-nil-opt)))))))

(deftest test-repo-manifest-quorum-and-tamper-rejection
  (let [s1 (make-signer "bip043-q1")
        s2 (make-signer "bip043-q2")
        s3 (make-signer "bip043-q3")
        rogue (make-signer "bip043-rogue")
        trusted #{(:pubkey s1) (:pubkey s2) (:pubkey s3)}
        b1 (make-blob-entry "b1")
        t1 (make-blob-entry "t1")
        g1 (bip043/build-glep74-manifest {"a.txt" (fressian/utf8->bytes "hello")})
        signed-2 (base-git-v2-manifest {:bundle-cid (:cid b1)
                                        :tarball-cid (:cid t1)
                                        :manifest-cid (:manifest-cid g1)
                                        :signers [s1 s2]})
        signed-dup (-> (base-git-v2-manifest {:bundle-cid (:cid b1)
                                              :tarball-cid (:cid t1)
                                              :manifest-cid (:manifest-cid g1)
                                              :signers [s1]})
                       (update :sigs (fn [ss] [(first ss) (first ss)])))
        signed-rogue (base-git-v2-manifest {:bundle-cid (:cid b1)
                                            :tarball-cid (:cid t1)
                                            :manifest-cid (:manifest-cid g1)
                                            :signers [s1 rogue]})]
    (testing "2-of-3 quorum verification succeeds on distinct trusted signers and rejects tamper/duplicates/rogues"
      (is (true? (:ok? (bip043/verify-repo-manifest-quorum signed-2 trusted 2))))
      (let [tampered (assoc signed-2 :commit-sha "ffffffffffffffffffffffffffffffffffffffff")
            r-tamper (bip043/verify-repo-manifest-quorum tampered trusted 2)
            r-dup (bip043/verify-repo-manifest-quorum signed-dup trusted 2)
            r-rogue (bip043/verify-repo-manifest-quorum signed-rogue trusted 2)]
        (is (false? (:ok? r-tamper)))
        (is (= :quorum-not-met (:error r-tamper)))
        (is (false? (:ok? r-dup)))
        (is (= :quorum-not-met (:error r-dup)))
        (is (false? (:ok? r-rogue)))
        (is (= :quorum-not-met (:error r-rogue)))))))

(deftest test-full-chain-repo-fetch-and-bitecho-git-v1-dispatch
  (let [s1 (make-signer "bip043-c1")
        s2 (make-signer "bip043-c2")
        trusted #{(:pubkey s1) (:pubkey s2)}
        root-bundle (make-blob-entry "root-pack-bytes")
        mid-bundle (make-blob-entry "mid-pack-bytes")
        tip-bundle (make-blob-entry "tip-pack-bytes")
        t-root (make-blob-entry "tar-root")
        t-mid (make-blob-entry "tar-mid")
        t-tip (make-blob-entry "tar-tip")
        g1 (bip043/build-glep74-manifest {"README.md" (fressian/utf8->bytes "hi")})
        m-root (base-git-v2-manifest {:commit-sha "1111111111111111111111111111111111111111"
                                      :bundle-cid (:cid root-bundle)
                                      :tarball-cid (:cid t-root)
                                      :manifest-cid (:manifest-cid g1)
                                      :signers [s1 s2]})
        m-mid (base-git-v2-manifest {:commit-sha "2222222222222222222222222222222222222222"
                                     :bundle-cid (:cid mid-bundle)
                                     :base-bundle-cid (:cid root-bundle)
                                     :tarball-cid (:cid t-mid)
                                     :manifest-cid (:manifest-cid g1)
                                     :signers [s1 s2]})
        m-tip (base-git-v2-manifest {:commit-sha "3333333333333333333333333333333333333333"
                                     :bundle-cid (:cid tip-bundle)
                                     :base-bundle-cid (:cid mid-bundle)
                                     :tarball-cid (:cid t-tip)
                                     :manifest-cid (:manifest-cid g1)
                                     :signers [s1 s2]})
        manifests-by-bundle-cid {(:cid root-bundle) m-root
                                 (:cid mid-bundle) m-mid
                                 (:cid tip-bundle) m-tip}
        blobs-by-cid {(:cid root-bundle) (:bytes root-bundle)
                      (:cid mid-bundle) (:bytes mid-bundle)
                      (:cid tip-bundle) (:bytes tip-bundle)
                      (:manifest-cid g1) (:bytes g1)}]

    (testing "3-hop :base-bundle-cid chain resolves in topological root -> mid -> tip order with full CID check"
      (let [res (bip043/resolve-repo-fetch-plan
                 m-tip
                 {:trusted-owners trusted
                  :quorum-threshold 2
                  :manifest-by-bundle-cid manifests-by-bundle-cid
                  :blob-bytes-by-cid blobs-by-cid})]
        (is (true? (:ok? res)))
        (is (= :root-to-tip (:apply-order res)))
        (is (= [(:cid root-bundle) (:cid mid-bundle) (:cid tip-bundle)]
               (mapv :bundle-cid (:bundle-chain res))))
        (is (= (:manifest-cid g1) (:manifest-cid res)))))

    (testing "Tampered intermediate root bundle fails closed with :cid-mismatch"
      (let [corrupt-blobs (assoc blobs-by-cid (:cid root-bundle) (fressian/utf8->bytes "corrupt"))
            res (bip043/resolve-repo-fetch-plan
                 m-tip
                 {:trusted-owners trusted
                  :quorum-threshold 2
                  :manifest-by-bundle-cid manifests-by-bundle-cid
                  :blob-bytes-by-cid corrupt-blobs})]
        (is (false? (:ok? res)))
        (is (= :cid-mismatch (:error res)))
        (is (= (:cid root-bundle) (:cid res)))))

    (testing "Missing ancestor bundle or cycle in :base-bundle-cid fails closed"
      (let [missing-res (bip043/resolve-repo-fetch-plan
                         m-tip
                         {:trusted-owners trusted
                          :quorum-threshold 2
                          :manifest-by-bundle-cid (dissoc manifests-by-bundle-cid (:cid root-bundle))
                          :blob-bytes-by-cid blobs-by-cid})
            cyc-root (-> (base-git-v2-manifest {:commit-sha "1111111111111111111111111111111111111111"
                                                :bundle-cid (:cid root-bundle)
                                                :base-bundle-cid (:cid tip-bundle)
                                                :tarball-cid (:cid t-root)
                                                :manifest-cid (:manifest-cid g1)
                                                :signers [s1 s2]}))
            cyc-res (bip043/resolve-repo-fetch-plan
                     m-tip
                     {:trusted-owners trusted
                      :quorum-threshold 2
                      :manifest-by-bundle-cid (assoc manifests-by-bundle-cid (:cid root-bundle) cyc-root)
                      :blob-bytes-by-cid blobs-by-cid})]
        (is (false? (:ok? missing-res)))
        (is (= :missing-base-bundle (:error missing-res)))
        (is (false? (:ok? cyc-res)))
        (is (= :bundle-chain-cycle (:error cyc-res)))))

    (testing "Compulsory Control (§3.2): synthetic :bitecho-git-v1 routes cleanly and returns :unsupported-storage-format-backend at extraction"
      (let [fake-tree-cid (data/compute-cid (fressian/utf8->bytes "cas-tree-root"))
            bg-manifest (-> {:manifest/version 1
                             :storage-format :bitecho-git-v1
                             :repo "bitecho"
                             :ref "refs/heads/main"
                             :commit-sha "4444444444444444444444444444444444444444"
                             :root-tree-cid fake-tree-cid
                             :manifest-cid (:manifest-cid g1)
                             :deps-manifest-cid (data/compute-cid (fressian/utf8->bytes "deps"))}
                            (bip043/sign-repo-manifest (:privkey s1) (:pubkey s1))
                            (bip043/sign-repo-manifest (:privkey s2) (:pubkey s2)))
            res (bip043/resolve-repo-fetch-plan
                 bg-manifest
                 {:trusted-owners trusted
                  :quorum-threshold 2
                  :manifest-by-bundle-cid {}
                  :blob-bytes-by-cid blobs-by-cid})]
        (is (false? (:ok? res)))
        (is (= :unsupported-storage-format-backend (:error res)))
        (is (= :bitecho-git-v1 (:storage-format res)))
        (is (true? (:verified-quorum? res)))
        (is (= :fx/diagnose (get-in res [:diagnose :fx/type])))))))

(deftest test-glep74-manifest-and-option-a-layout
  (let [files-a {"deps.edn" (fressian/utf8->bytes "{:paths [\"src\"]}")
                 "src/core.cljc" (fressian/utf8->bytes "(ns core)")
                 "README.md" (fressian/utf8->bytes "hello")}
        glep (bip043/build-glep74-manifest files-a)
        text (:text glep)
        parsed (bip043/parse-glep74-manifest text)]
    (testing "GLEP 74 deterministic build/parse/verify + tree equivalence bridge (§7.3)"
      (is (true? (:ok? parsed)))
      (is (= ["README.md" "deps.edn" "src/core.cljc"] (mapv :path (:entries parsed))))
      (is (str/starts-with? (first (str/split-lines text)) "DATA README.md "))
      (is (true? (:ok? (bip043/verify-glep74-manifest parsed files-a))))
      (is (true? (:ok? (bip043/tree-equivalent? files-a files-a))))
      (let [tampered (assoc files-a "src/core.cljc" (fressian/utf8->bytes "(ns hacked)"))
            v-fail (bip043/verify-glep74-manifest parsed tampered)]
        (is (false? (:ok? v-fail)))
        (is (= :manifest-tree-mismatch (:error v-fail)))))

    (testing "Option A monorepo layout & monotonic .lkg rollback planner (§3.1)"
      (let [layout-ok (bip043/validate-option-a-layout
                       {:monorepo-projects #{"projects/bitecho" "projects/mealy" "projects/hive"}
                        :library-repos #{"clj-fressian" "clj-datachannel" "clj-datalog" "clj-einsum"}})
            layout-bad (bip043/validate-option-a-layout
                        {:monorepo-projects #{"projects/bitecho"}
                         :library-repos #{"clj-fressian"}})
            lkg-cid (data/compute-cid (fressian/utf8->bytes "lkg-manifest"))
            rb (bip043/plan-option-a-rollback "bitecho" 42 lkg-cid)]
        (is (true? (:ok? layout-ok)))
        (is (false? (:ok? layout-bad)))
        (is (= :invalid-option-a-layout (:error layout-bad)))
        (is (true? (:ok? rb)))
        (is (= 43 (:next-seq rb)))
        (is (= "repo/bitecho/verified" (:pointer-path rb)))
        (is (= lkg-cid (:target-cid rb)))))))

(defspec ^{:doc "Property: GLEP 74 manifest serialization and CID are invariant to file entry insertion order."}
  prop-glep74-order-invariant-manifest 30
  (prop/for-all [entries (gen/not-empty (gen/map (gen/fmap #(str "dir/" % ".txt") (gen/not-empty gen/string-alphanumeric))
                                                 (gen/fmap fressian/utf8->bytes gen/string-ascii)
                                                 {:min-elements 1 :max-elements 8}))]
                (let [rev-entries (into {} (reverse (seq entries)))
                      m1 (bip043/build-glep74-manifest entries)
                      m2 (bip043/build-glep74-manifest rev-entries)]
                  (and (= (:text m1) (:text m2))
                       (= (:manifest-cid m1) (:manifest-cid m2))
                       (true? (:ok? (bip043/verify-glep74-manifest (bip043/parse-glep74-manifest (:text m1)) entries)))))))

;; =============================================================================
;; Section: d47_bip020_delivery_telemetry
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- make-test-identity
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :privkey-bytes (:private-key kp)}))

(defn- make-open-session-state
  "Returns {:alice-state :bob-state :alice-id :bob-id :session-id} with an open sealed session."
  [seed-prefix]
  (let [alice (make-test-identity (str seed-prefix "-alice"))
        bob (make-test-identity (str seed-prefix "-bob"))
        sid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str seed-prefix "-sid"))))
        tx-key (crypto/sha256 (fressian/utf8->bytes (str seed-prefix "-tx")))
        rx-key (crypto/sha256 (fressian/utf8->bytes (str seed-prefix "-rx")))
        st-a (-> (hub-pers/init-light-state (:identity alice)
                                            {:epoch 85690
                                             :subnet-id "bitecho.org/dev"
                                             :subscribed-subnets #{"bitecho.org/dev"}})
                 (assoc :account {:balance 100000 :spendable 100000 :finalized-epoch 85690})
                 (assoc-in [:sessions sid]
                           {:session-id sid
                            :peer (:pubkey-hex bob)
                            :role :caller
                            :state "open"
                            :epoch 85690
                            :tx-seq 0
                            :rx-high-seq 0
                            :acked-seq 0
                            :tx-key tx-key
                            :rx-key rx-key
                            :outbox {}
                            :outbox-order []}))
        st-b (-> (hub-pers/init-light-state (:identity bob)
                                            {:epoch 85690
                                             :subnet-id "bitecho.org/dev"
                                             :subscribed-subnets #{"bitecho.org/dev"}})
                 (assoc :account {:balance 100000 :spendable 100000 :finalized-epoch 85690})
                 (assoc-in [:sessions sid]
                           {:session-id sid
                            :peer (:pubkey-hex alice)
                            :role :callee
                            :state "open"
                            :epoch 85690
                            :tx-seq 0
                            :rx-high-seq 0
                            :acked-seq 0
                            :tx-key rx-key
                            :rx-key tx-key
                            :outbox {}
                            :outbox-order []}))]
    {:alice-state st-a
     :bob-state st-b
     :alice-id alice
     :bob-id bob
     :session-id sid}))

(defn- make-relay-poll-event
  [id-map opts]
  (let [ts-ms (long (or (:now-ms opts) 1795000000000))
        nonce (or (:nonce opts) (str "n-" ts-ms "-" (rand-int 1000000)))
        since-seq (long (or (:since-seq opts) 0))
        since-bseq (long (or (:since-broadcast-seq opts) 0))
        pub-hex (:pubkey-hex id-map)
        ep (long (or (:poll-epoch opts) 100))
        sig (relay/sign-poll-request-v2 (:privkey-bytes id-map)
                                        {:pubkey pub-hex
                                         :since-seq since-seq
                                         :poll-epoch ep
                                         :nonce nonce})]
    (cond-> {:type :relay-poll
             :pubkey pub-hex
             :since-seq since-seq
             :since-broadcast-seq since-bseq
             :poll-epoch ep
             :current-epoch ep
             :timestamp-ms ts-ms
             :nonce nonce
             :signature sig
             :now-ms ts-ms}
      (:subnets opts) (assoc :subnets (:subnets opts)))))

;; =============================================================================
;; CATCH 1: Two-Phase Send/Broadcast, Wall-Clock now-ms, Evictions, & Status
;; =============================================================================

(defspec ^{:doc "Two-phase prepare-send/prepare-broadcast + commit-delivery-outcome matches injected shell outcomes 1:1 and enforces ring bounds."}
  prop-two-phase-delivery-matches-shell-outcomes-and-bounds 30
  (prop/for-all
   [ops (gen/vector
         (gen/hash-map
          :kind (gen/elements [:broadcast :send])
          :mesh-ok? gen/boolean
          :p2p-ok? gen/boolean
          :mesh-peers (gen/choose 0 6)
          :p2p-peers (gen/choose 0 4)
          :text (gen/not-empty gen/string-alphanumeric))
         1 40)]
   (let [{:keys [alice-state alice-id session-id]} (make-open-session-state "bip020-two-phase")
         base-now 1795000000000
         final
         (reduce
          (fn [{:keys [state idx ok-acc]} op]
            (let [now-ms (+ base-now (* idx 1000))
                  prep (if (= :broadcast (:kind op))
                         (hub-dispatch/prepare-broadcast-compat
                          state
                          {"subnet_id" "bitecho.org/dev"
                           "text" (:text op)
                           "now_ms" now-ms}
                          (:privkey-bytes alice-id))
                         (hub-dispatch/prepare-send-compat
                          state
                          {"session_id" session-id
                           "text" (:text op)
                           "now_ms" now-ms}
                          (:privkey-bytes alice-id)))
                  intent (hub-common/fx-fanout-intent (:effects prep))
                  ;; Pre-commit MUST NOT claim ok:true or mesh_submitted:true
                  prep-honest? (and (false? (get-in prep [:response "ok"]))
                                    (false? (get-in prep [:response "mesh_submitted"]))
                                    (true? (get-in prep [:response "pending"]))
                                    (map? intent)
                                    (= 1 (count (:net-envelopes prep))))
                  outcome {:mesh-submitted? (:mesh-ok? op)
                           :p2p-direct? (:p2p-ok? op)
                           :mesh-peers-targeted (if (:mesh-ok? op) (max 1 (:mesh-peers op)) 0)
                           :p2p-peers-targeted (if (:p2p-ok? op) (max 1 (:p2p-peers op)) 0)
                           :now-ms (+ now-ms 50)
                           :error (when-not (or (:mesh-ok? op) (:p2p-ok? op)) "all-transports-down")}
                  committed (hub-dispatch/commit-delivery-outcome (:state prep) intent outcome)
                  expected-ok? (or (:mesh-ok? op) (:p2p-ok? op))
                  expected-peers (+ (:mesh-peers-targeted outcome) (:p2p-peers-targeted outcome))
                  commit-honest? (and (= expected-ok? (get-in committed [:response "ok"]))
                                      (= (:mesh-ok? op) (get-in committed [:response "mesh_submitted"]))
                                      (= (:p2p-ok? op) (get-in committed [:response "p2p_direct"]))
                                      (= expected-peers (get-in committed [:response "peers_targeted"]))
                                      (if expected-ok?
                                        true
                                        (some #(= "mesh-submit-failed" (get % "reason"))
                                              (:stdout-events committed))))
                  ring (get-in (:state committed) [:delivery-telemetry :ring-buffer] [])
                  ring-bounded? (and (<= (count ring) 256)
                                     (every? #(<= (fressian/count-bytes (fressian/utf8->bytes (pr-str %))) 1024)
                                             ring))]
              {:state (:state committed)
               :idx (inc idx)
               :ok-acc (and ok-acc prep-honest? commit-honest? ring-bounded?)}))
          {:state alice-state :idx 0 :ok-acc true}
          ops)]
     (:ok-acc final))))

(defspec ^{:doc "Wall-clock now_ms never falls back to :epoch, never triggers false unacked_aged, and pauses retries while disconnected."}
  prop-wall-clock-now-ms-no-false-aging-and-disconnect-pause 30
  (prop/for-all
   [base-now (gen/choose 1790000000000 1800000000000)
    delta-ms (gen/choose 1000 59000)
    disconnect-steps (gen/choose 1 10)]
   (let [{:keys [alice-state alice-id session-id]} (make-open-session-state "bip020-wall-clock")
         prep (hub-dispatch/prepare-send-compat
               alice-state
               {"session_id" session-id "text" "hello-wall-clock" "now_ms" base-now}
               (:privkey-bytes alice-id))
         st1 (:state prep)
         entry (get-in st1 [:sessions session-id :outbox 1])
         ;; 1. created-ms and last-sent-ms MUST be wall-clock base-now, NEVER :epoch (85690)
         stamped-wall-clock? (and (= base-now (:created-ms entry))
                                  (= base-now (:last-sent-ms entry)))
         ;; 2. Within < 60s threshold, unacked_aged MUST be 0
         aged-before (hub-ops/compute-unacked-aged-count st1 (+ base-now delta-ms))
         ;; 3. At >= 60s threshold, unacked_aged MUST be 1
         aged-after (hub-ops/compute-unacked-aged-count st1 (+ base-now 60000))
         ;; 4. When disconnected (:connected? false and P2P closed), retransmit pauses retry burns
         st-disc (assoc st1 :connected? false)
         st-after-disc (reduce
                        (fn [st step]
                          (:state (hub-dispatch/retransmit-unacked-outbox
                                   st session-id (+ base-now (* (inc step) 60000)) 30000 (:privkey-bytes alice-id))))
                        st-disc
                        (range disconnect-steps))
         retries-after-disc (get-in st-after-disc [:sessions session-id :outbox 1 :retries] -1)]
     (and stamped-wall-clock?
          (zero? aged-before)
          (= 1 aged-after)
          (zero? retries-after-disc)))))

(deftest test-delivery-ring-cap-and-all-six-eviction-reasons
  (testing "Ring buffer caps at 256 entries and <= 1024 bytes per entry"
    (let [{:keys [alice-state]} (make-open-session-state "bip020-ring-cap")
          huge-str (apply str (repeat 2000 "X"))
          st-filled (reduce
                     (fn [st i]
                       (hub-msg/append-delivery-ring-entry
                        st
                        {:msg-id (str "m-" i)
                         :kind :broadcast
                         :state :submitted
                         :route :mesh
                         :error huge-str
                         :ts-ms (+ 1795000000000 i)}))
                     alice-state
                     (range 300))
          ring (get-in st-filled [:delivery-telemetry :ring-buffer])]
      (is (= 256 (count ring)))
      (is (= "m-44" (:msg-id (first ring))))
      (is (= "m-299" (:msg-id (last ring))))
      (is (every? #(<= (fressian/count-bytes (fressian/utf8->bytes (pr-str %))) 1024) ring))))

  (testing "All 6 evicted_by_reason categories are tracked cleanly in delivery_telemetry and exec-status"
    (let [{:keys [alice-state]} (make-open-session-state "bip020-evict-reasons")
          reasons [:retries-exhausted :epoch-skew :session-not-open
                   :mesh-disconnected :capacity-overflow :expired]
          st-evicted (reduce (fn [st r]
                               (hub-session/record-eviction st r {:msg-id (name r) :ts-ms 1795000000000}))
                             alice-state
                             reasons)
          st-with-conn (assoc st-evicted
                              :conn-diagnostics {:phase :open :generation 3 :dropped 1}
                              :diagnostics (assoc (:diagnostics st-evicted) :subnet-mismatch-dropped 2))
          resp (:payload (first (second (hub-ops/exec-status st-with-conn))))
          ev-map (get-in resp ["delivery_telemetry" "evicted_by_reason"])]
      (is (= 1 (get ev-map "retries_exhausted")))
      (is (= 1 (get ev-map "epoch_skew")))
      (is (= 1 (get ev-map "session_not_open")))
      (is (= 1 (get ev-map "mesh_disconnected")))
      (is (= 1 (get ev-map "capacity_overflow")))
      (is (= 1 (get ev-map "expired")))
      ;; exec-status merges core :diagnostics AND :conn-diagnostics
      (is (= 2 (get-in resp ["diagnostics" :subnet-mismatch-dropped])))
      (is (= :open (get-in resp ["diagnostics" :phase])))
      (is (= 6 (get-in resp ["diagnostics" :outbox-evicted]))))))

(defspec ^{:doc "Browser persistence allowlist preserves Pillar 1-3 delivery telemetry while stripping Rule 4 runtime liveness keys."}
  prop-browser-persistence-keeps-telemetry-strips-liveness 20
  (prop/for-all
   [sent-cnt (gen/choose 0 500)
    acked-cnt (gen/choose 0 500)]
   (let [raw-state {:pubkey "aabbcc"
                    :connected? true
                    :connection-error "transient-err"
                    :conn {:phase :open :generation 5}
                    :active-channels {"node1" :live-dc}
                    :p2p-channels {"peer1" :live-p2p}
                    :delivery-telemetry {:sent sent-cnt
                                         :acked acked-cnt
                                         :evicted-by-reason {:retries-exhausted 1
                                                             :epoch-skew 0
                                                             :session-not-open 0
                                                             :mesh-disconnected 0
                                                             :capacity-overflow 2
                                                             :expired 0}
                                         :received-but-not-emitted {:foreign-unicast 3
                                                                    :subnet-mismatch 1}
                                         :fanout {:mesh-submitted sent-cnt
                                                  :p2p-direct 1
                                                  :peers-targeted 4
                                                  :mesh-submit-failed 0}
                                         :ring-buffer [{:msg-id "m1" :kind :broadcast :state :fanned-out :route :mesh+p2p :ts-ms 1795000000000}]}}
         sanitized (browser/sanitize-state-for-persistence raw-state)]
     (and (= sent-cnt (get-in sanitized [:delivery-telemetry :sent]))
          (= acked-cnt (get-in sanitized [:delivery-telemetry :acked]))
          (= 2 (get-in sanitized [:delivery-telemetry :evicted-by-reason :capacity-overflow]))
          (= 3 (get-in sanitized [:delivery-telemetry :received-but-not-emitted :foreign-unicast]))
          (= 1 (count (get-in sanitized [:delivery-telemetry :ring-buffer])))
          (not (contains? sanitized :connected?))
          (not (contains? sanitized :connection-error))
          (not (contains? sanitized :conn))
          (not (contains? sanitized :active-channels))
          (not (contains? sanitized :p2p-channels))))))

;; =============================================================================
;; CATCH 2: N-1 Wire Compat, Inner Subnet Poll Filter, & e2-micro Bounds
;; =============================================================================

(defspec ^{:doc "N-1 wire compatibility: zero route metadata inside signed wire bytes, canonical-broadcast-str valid, and relay dedup intact."}
  prop-n1-wire-compatibility-and-cross-transport-dedup 25
  (prop/for-all
   [text (gen/not-empty gen/string-alphanumeric)
    burn (gen/elements [0 50 100])]
   (let [{:keys [alice-state bob-state alice-id bob-id]} (make-open-session-state "bip020-n1-wire")
         prep (hub-dispatch/prepare-broadcast-compat
               alice-state
               {"subnet_id" "bitecho.org/dev"
                "text" text
                "burn" burn
                "now_ms" 1795000000000}
               (:privkey-bytes alice-id))
         env (first (:net-envelopes prep))
         v2-env (env2-h/upgrade-env env (:privkey-bytes alice-id))
         wire-bytes (fressian/encode-wire v2-env)
         inner (hub-pers/thaw-payload (get-in env [:event :message :payload]))
         ;; Route metadata MUST NEVER appear inside signed wire payload
         no-route-meta? (and (not (contains? inner :mesh-submitted))
                             (not (contains? inner :p2p-direct))
                             (not (contains? inner :peers-targeted))
                             (not (contains? inner :fanout)))
         ;; N-1 dual-verify: canonical emission + legacy pipe reception
         sig-str (hub-msg/canonical-broadcast-str
                  (:subnet-id inner) (:sender inner) (:seq inner)
                  (:msg-id inner) (:text inner) (:epoch inner) nil)
         canon-pm {:subnet-id (:subnet-id inner) :sender (:sender inner) :seq (:seq inner)
                   :msg-id (:msg-id inner) :text (:text inner) :epoch (:epoch inner) :dac-id ""}
         sig-ok? (= :canonical (:wire-format (principal/verify-dual-wire (:sender inner) sig-str "bitecho-broadcast-v1" canon-pm (:signature inner))))
         ;; Relay dedup across P2P + mesh legs with identical wire bytes
         r0 (relay/init-relay-state {:relay-id "ns1"
                                     :rotation-registry (env2-h/rot-reg-for alice-id bob-id)
                                     :subnet-policies {"bitecho.org/dev" {:speak-policy :allowlist
                                                                          :allowlist #{(:pubkey-hex alice-id)}}}})
         sub1 (relay/reduce-relay r0 {:type :relay-submit :wire-bytes wire-bytes :now-ms 1795000001000})
         sub2 (relay/reduce-relay (:state sub1) {:type :relay-submit :wire-bytes wire-bytes :now-ms 1795000001100})
         ;; Bob receives broadcast in :broadcast-inbox and emits broadcast_seq
         rx-bob (hub-dispatch/handle-wire-payload bob-state v2-env (:privkey-bytes bob-id))
         bob-evt (first (:stdout-events rx-bob))
         bob-inbox-item (first (:broadcast-inbox (:state rx-bob)))]
     (and no-route-meta?
          sig-ok?
          (:ok? sub1)
          (false? (:duplicate? sub1))
          (:ok? sub2)
          (true? (:duplicate? sub2))
          (= (:envelope-id sub1) (:envelope-id sub2))
          (= "broadcast-received" (get bob-evt "event"))
          (= (:seq inner) (get bob-evt "broadcast_seq"))
          (= :broadcast (:type bob-inbox-item))
          (empty? (:inbox (:state rx-bob)))))))

(deftest test-relay-poll-filters-inner-subnet-when-burn-positive
  (testing "burn > 0 wraps outer subnet-id as '*', relay poll still filters on inner :subnet-id"
    (let [{:keys [alice-state alice-id bob-id]} (make-open-session-state "bip020-burn-sub")
          prep-dev (hub-dispatch/prepare-broadcast-compat
                    alice-state
                    {"subnet_id" "bitecho.org/dev" "text" "dev-msg" "burn" 100 "now_ms" 1795000000000}
                    (:privkey-bytes alice-id))
          prep-cafe (hub-dispatch/prepare-broadcast-compat
                     (:state prep-dev)
                     {"subnet_id" "homebrew-cafe" "text" "cafe-msg" "burn" 100 "now_ms" 1795000001000}
                     (:privkey-bytes alice-id))
          env-dev (first (:net-envelopes prep-dev))
          env-cafe (first (:net-envelopes prep-cafe))
          _ (is (= "*" (:subnet-id env-dev)))
          _ (is (= "*" (:subnet-id env-cafe)))
          r0 (relay/init-relay-state {:relay-id "ns1"
                                      :rotation-registry (env2-h/rot-reg-for alice-id bob-id)
                                      :subnet-policies {"bitecho.org/dev" {:speak-policy :allowlist
                                                                           :read-policy :allowlist
                                                                           :allowlist #{(:pubkey-hex alice-id)
                                                                                        (:pubkey-hex bob-id)}}}})
          r1 (:state (relay/reduce-relay r0 {:type :relay-submit :wire-bytes (fressian/encode-wire (env2-h/upgrade-env env-dev (:privkey-bytes alice-id))) :now-ms 1795000002000}))
          r2 (:state (relay/reduce-relay r1 {:type :relay-submit :wire-bytes (fressian/encode-wire (env2-h/upgrade-env env-cafe (:privkey-bytes alice-id))) :now-ms 1795000003000}))
          poll-dev (relay/reduce-relay r2 (make-relay-poll-event bob-id {:subnets ["bitecho.org/dev"] :now-ms 1795000004000}))
          bcasts (get-in poll-dev [:response "broadcasts"])]
      (is (:ok? poll-dev))
      (is (= 1 (count bcasts)))
      (is (= "bitecho.org/dev" (:subnet-id (first bcasts))))
      (is (= 1 (get-in poll-dev [:response "min_available_broadcast_seq"])))
      (is (= "ns1" (get-in poll-dev [:response "relay_id"]))))))

(deftest test-broadcast-seen-bounded-1024-entries
  (testing ":broadcast-seen is capped at 1024 entries (e2-micro bound)"
    (let [{:keys [alice-state]} (make-open-session-state "bip020-bseen")
          st-final (reduce (fn [st i]
                             (hub-msg/record-broadcast-seen st ["sender-a" i (str "mid-" i)]))
                           alice-state
                           (range 1150))]
      (is (= 1024 (count (:broadcast-seen st-final))))
      (is (= 1024 (count (:broadcast-seen-order st-final))))
      (is (not (contains? (:broadcast-seen st-final) ["sender-a" 0 "mid-0"])))
      (is (contains? (:broadcast-seen st-final) ["sender-a" 1149 "mid-1149"])))))

(defspec ^{:doc "Bounded auto-redial reducer enforces <= 2 concurrent dials, <= 5 attempts/outage, and 2s..30s backoff across 6-peer outages."}
  prop-browser-redial-bounds-concurrency-and-attempts 25
  (prop/for-all
   [tick-count (gen/choose 1 25)]
   (let [peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
         r0 (browser/initial-redial-state {:peers peers})
         ;; Trigger outage on all 6 peers simultaneously
         [r1 _] (reduce (fn [[st effs] pid]
                          (let [[st' e'] (browser/transition-redial st {:type :peer-down :peer-id pid :now-ms 1000})]
                            [st' (into effs e')]))
                        [r0 []]
                        peers)
         ;; Step time forward and fail every dial attempt
         result
         (reduce
          (fn [{:keys [st max-concurrent max-attempts backoff-ok?]} step]
            (let [now (+ 1000 (* (inc step) 4000))
                  [st1 effs1] (browser/transition-redial st {:type :tick :now-ms now})
                  dial-effs (filterv #(= :start-dial (:type %)) effs1)
                  in-flight (count (:in-flight st1))
                  ;; Fail each started dial
                  [st2 _] (reduce (fn [[s _] de]
                                    (browser/transition-redial
                                     s {:type :dial-failed
                                        :peer-id (:peer-id de)
                                        :generation (:generation de)
                                        :now-ms (+ now 100)}))
                                  [st1 []]
                                  dial-effs)
                  peer-attempts (mapv #(long (or (:attempts %) 0)) (vals (:peers st2)))
                  peer-backoffs (mapv #(long (or (:backoff-ms %) 2000)) (vals (:peers st2)))]
              {:st st2
               :max-concurrent (max max-concurrent in-flight (count dial-effs))
               :max-attempts (max max-attempts (apply max 0 peer-attempts))
               :backoff-ok? (and backoff-ok?
                                 (every? #(and (>= % 2000) (<= % 30000)) peer-backoffs))}))
          {:st r1 :max-concurrent 0 :max-attempts 0 :backoff-ok? true}
          (range tick-count))]
     (and (<= (:max-concurrent result) 2)
          (<= (:max-attempts result) 5)
          (:backoff-ok? result)))))

;; =============================================================================
;; CATCH 3: Browser Liveness Honesty & Populated sorted-map Safe Lookup
;; =============================================================================

(defspec ^{:doc "Browser 6-peer ICE cascade transitions peers out of :open before DataChannel.onclose and counts stale-generation callbacks."}
  prop-browser-ice-cascade-honest-liveness-and-stale-gen 25
  (prop/for-all
   [fail-states (gen/vector (gen/elements ["disconnected" "failed" "closed"]) 6 6)]
   (let [peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
         ;; Open all 6 peers at generation 1
         mesh-open (reduce (fn [m pid]
                             (let [[m1 _] (browser/transition-mesh-peer m pid {:type :dial :generation 1 :timestamp-ms 1000})
                                   [m2 _] (browser/transition-mesh-peer m1 pid {:type :open :generation 1 :channel :dc :transport :webrtc :timestamp-ms 1100})]
                               m2))
                           (browser/initial-mesh-conns-state)
                           peers)
         open-summary (browser/summarize-mesh-diagnostics mesh-open)
         ;; Cascade ICE failure across all 6 peers BEFORE DataChannel.onclose fires
         mesh-failed (reduce (fn [m [pid ice-st]]
                               (let [[m1 _] (browser/transition-mesh-peer m pid {:type :ice-state-change :generation 1 :ice-state ice-st :timestamp-ms 2000})]
                                 m1))
                             mesh-open
                             (map vector peers fail-states))
         failed-summary (browser/summarize-mesh-diagnostics mesh-failed)
         ;; Dial gen 2 on node1, then inject stale gen 1 :open callback
         [mesh-g2 _] (browser/transition-mesh-peer mesh-failed "node1" {:type :dial :generation 2 :timestamp-ms 3000})
         [mesh-stale stale-effs] (browser/transition-mesh-peer mesh-g2 "node1" {:type :open :generation 1 :channel :stale-dc :timestamp-ms 3100})]
     (and (= 6 (count (:open-peers open-summary)))
          (empty? (:open-peers failed-summary))
          (not= :open (:phase failed-summary))
          (some #(= :ignored-stale (:kind %)) stale-effs)
          (= 1 (get-in mesh-stale [:peers "node1" :diagnostics :ignored-stale]))))))

(defspec ^{:doc "Populated string-keyed sorted-map probed with keyword keys via safe-map-get never throws CompareError."}
  prop-populated-sorted-map-safe-get-never-throws 30
  (prop/for-all
   [k-str (gen/not-empty gen/string-alphanumeric)
    probe-str (gen/not-empty gen/string-alphanumeric)]
   (let [sm (sorted-map "alice" "aa01" "bob" "bb02" k-str "cc03")
         kw-probe (keyword probe-str)
         str-res (schema/safe-map-get sm k-str)
         kw-res (schema/safe-map-get sm kw-probe)]
     (and (= "cc03" str-res)
          (nil? kw-res)))))

;; =============================================================================
;; CATCH 4: Relay Gap Detection, Unified Filter, Non-Destructive Wait, Foreign Unicast
;; =============================================================================

(defspec ^{:doc "Relay ring-buffer eviction exposes min_available_broadcast_seq and relay_id, firing counted :broadcast-gap-detected."}
  prop-relay-ring-eviction-exposes-min-seq-and-detects-gap 20
  (prop/for-all
   [extra-count (gen/choose 1 12)]
   (let [{:keys [alice-state alice-id bob-id]} (make-open-session-state "bip020-relay-gap")
         r0 (relay/init-relay-state {:relay-id "ns2"
                                     :max-broadcast-size 4
                                     :rotation-registry (env2-h/rot-reg-for alice-id bob-id)
                                     :subnet-policies {"bitecho.org/dev" {:speak-policy :allowlist
                                                                          :allowlist #{(:pubkey-hex alice-id)}}}})
         total (+ 4 extra-count)
         [_ r-final]
         (reduce
          (fn [[st r] i]
            (let [prep (hub-dispatch/prepare-broadcast-compat
                        st
                        {"subnet_id" "bitecho.org/dev" "text" (str "msg-" i) "now_ms" (+ 1795000000000 i)}
                        (:privkey-bytes alice-id))
                  sub (relay/reduce-relay r {:type :relay-submit
                                             :wire-bytes (fressian/encode-wire (env2-h/upgrade-env (first (:net-envelopes prep)) (:privkey-bytes alice-id)))
                                             :now-ms (+ 1795000000000 i)})]
              [(:state prep) (:state sub)]))
          [alice-state r0]
          (range total))
         poll-res (relay/reduce-relay r-final (make-relay-poll-event bob-id {:since-broadcast-seq 1 :now-ms 1795000010000}))
         min-avail (get-in poll-res [:response "min_available_broadcast_seq"])
         relay-id (get-in poll-res [:response "relay_id"])
         gap-res (hub-dispatch/detect-relay-broadcast-gap
                  alice-state
                  {:relay-id relay-id
                   :local-cursor 1
                   :min-available-broadcast-seq min-avail
                   :last-broadcast-seq (get-in poll-res [:response "last_broadcast_seq"])})]
     (and (= (inc extra-count) min-avail)
          (= "ns2" relay-id)
          (true? (:gap-detected? gap-res))
          (= 1 (get-in (:state gap-res) [:diagnostics :broadcast-gap-detected]))
          (some #(= "broadcast-gap-detected" (get % "reason")) (:stdout-events gap-res))))))

(deftest test-unified-wait-filter-non-destructive-cursor-and-foreign-unicast
  (testing "Unified event-matches-wait-filter? supports broadcast_seq and equivalent-subnet-id?"
    (let [evt {"event" "broadcast-received"
               "subnet_id" "global"
               "seq" 42
               "broadcast_seq" 42
               "timestamp_ms" 1795000005000}]
      (is (true? (hub-ops/event-matches-wait-filter?
                  evt {:subnet-id "devnet.bitecho.org"
                       :network-uri "devnet.bitecho.org"
                       :min-broadcast-seq 42})))
      (is (false? (hub-ops/event-matches-wait-filter?
                   evt {:subnet-id "bitecho.org/dev"
                        :network-uri "devnet.bitecho.org"
                        :min-broadcast-seq 42})))
      (is (false? (hub-ops/event-matches-wait-filter?
                   evt {:min-broadcast-seq 43})))))

  (testing "Non-destructive cursor exec-wait separates event_id from seq and counts received_but_not_emitted"
    (let [{:keys [alice-state]} (make-open-session-state "bip020-wait-cursor")
          st1 (hub-common/enqueue-actionable-events
               alice-state
               [{"event" "broadcast-received" "subnet_id" "bitecho.org/dev" "seq" 10 "broadcast_seq" 10 "text" "b1"}
                {"event" "broadcast-received" "subnet_id" "other-sub" "seq" 11 "broadcast_seq" 11 "text" "b2"}
                {"event" "broadcast-received" "subnet_id" "bitecho.org/dev" "seq" 12 "broadcast_seq" 12 "text" "b3"}])
          ;; Watcher 1 reads with cursor 0 and subnet_id "bitecho.org/dev"
          [w1-st w1-fx] (hub-ops/exec-wait st1 {"cursor" 0 "subnet_id" "bitecho.org/dev"})
          w1-resp (:payload (first w1-fx))
          ;; Watcher 2 reads concurrently from cursor 0 without losing events
          [_w2-st w2-fx] (hub-ops/exec-wait w1-st {"cursor" 0 "subnet_id" "other-sub"})
          w2-resp (:payload (first w2-fx))]
      (is (= 2 (count (get w1-resp "events"))))
      (is (= [1 3] (mapv #(get % "event_id") (get w1-resp "events"))))
      (is (= 3 (get w1-resp "cursor")))
      ;; Event queue preserved non-destructively for Watcher 2
      (is (= 1 (count (get w2-resp "events"))))
      (is (= [2] (mapv #(get % "event_id") (get w2-resp "events"))))
      ;; Suppressed events counted in received_but_not_emitted
      (is (= 1 (get-in w1-st [:delivery-telemetry :received-but-not-emitted :subnet-mismatch])))))

  (testing "Foreign unicast drop in handle-wire-payload increments received_but_not_emitted :foreign-unicast"
    (let [{:keys [alice-state bob-id]} (make-open-session-state "bip020-foreign-unicast")
          carol (make-test-identity "bip020-carol")
          foreign-msg {:protocol-version 1
                       :wire-format "fressian-v1"
                       :subnet-id "bitecho.org/dev"
                       :bitecho/type :sealed-message
                       :session-id "sess-foreign"
                       :sender (:pubkey-hex bob-id)
                       :recipient (:pubkey-hex carol)
                       :epoch 85690
                       :seq 1}
          res (hub-dispatch/handle-wire-payload alice-state foreign-msg nil)]
      (is (= 1 (get-in (:state res) [:delivery-telemetry :received-but-not-emitted :foreign-unicast])))
      (is (= 1 (get-in (:state res) [:diagnostics :foreign-unicast-dropped]))))))

;; =============================================================================
;; STAGE 4 REMEDIATION: BIP-020-STAGE4-F1 & BIP-020-STAGE4-F2 (Strict TDD)
;; =============================================================================

(deftest test-f1-cross-relay-broadcast-replication-no-loop
  (testing "BIP-020-STAGE4-F1: subnet broadcasts replicate ns1 -> ns3 without loops and carol receives 100%"
    (let [{:keys [alice-state alice-id bob-id]} (make-open-session-state "bip020-f1-xrelay")
          carol (make-test-identity "bip020-f1-carol")
          prep (hub-dispatch/prepare-broadcast-compat
                alice-state
                {"subnet_id" "bitecho.org/welcome-01" "text" "soak-broadcast-1" "burn" 0 "now_ms" 1795000000000}
                (:privkey-bytes alice-id))
          wire-bytes (fressian/encode-wire (env2-h/upgrade-env (first (:net-envelopes prep)) (:privkey-bytes alice-id)))
          ns1-0 (relay/init-relay-state {:relay-id "ns1" :rotation-registry (env2-h/rot-reg-for alice-id)})
          ns3-0 (relay/init-relay-state {:relay-id "ns3" :rotation-registry (env2-h/rot-reg-for alice-id)})
          ;; 1. Client submits zero-burn subnet broadcast to ns1 /relay/v1/send
          ns1-sub (relay/reduce-relay ns1-0 {:type :relay-submit :wire-bytes wire-bytes :now-ms 1795000001000})
          ;; Must replicate to peer relays (both direct HTTP and validator-bridge origin)
          _ (is (true? (relay/should-replicate-to-peers? ns1-sub {:replicated? false :from-validator? false})))
          _ (is (true? (relay/should-replicate-to-peers? ns1-sub {:replicated? false :from-validator? true})))
          ;; 2. ns3 receives replicated broadcast (X-Bitecho-Relay-Replicated: true)
          ns3-sub (relay/reduce-relay ns3-0 {:type :relay-submit :wire-bytes wire-bytes :now-ms 1795000001050})
          ;; Receiving peer MUST NOT re-replicate (prevents infinite broadcast storm)
          _ (is (false? (relay/should-replicate-to-peers? ns3-sub {:replicated? true :from-validator? false})))
          ;; Duplicate arrival on ns3 MUST NOT re-replicate even if not marked replicated
          ns3-dup (relay/reduce-relay (:state ns3-sub) {:type :relay-submit :wire-bytes wire-bytes :now-ms 1795000001100})
          _ (is (true? (:duplicate? ns3-dup)))
          _ (is (false? (relay/should-replicate-to-peers? ns3-dup {:replicated? false :from-validator? true})))
          ;; 3. Mesh-only subscriber carol polling ns3 receives the subnet broadcast
          poll-carol (relay/reduce-relay (:state ns3-sub)
                                         (make-relay-poll-event carol {:subnets ["bitecho.org/welcome-01"]
                                                                       :now-ms 1795000002000}))
          bcasts (get-in poll-carol [:response "broadcasts"])]
      (is (:ok? poll-carol))
      (is (= 1 (count bcasts)))
      (is (= "bitecho.org/welcome-01" (:subnet-id (first bcasts))))
      (is (some? bob-id)))))

(deftest test-f2-http-relay-send-and-broadcast-commit-delivery-telemetry
  (testing "BIP-020-STAGE4-F2: http-relay direct send and broadcast commit delivery_telemetry.sent and fanout counters"
    (let [{:keys [alice-state alice-id session-id]} (make-open-session-state "bip020-f2-telemetry")
          ;; 1. Broadcast via handle-command -> has :fanout-intent -> shell commits http-relay + P2P outcome
          b-res (hub-dispatch/handle-command alice-state
                                             {"cmd" "broadcast"
                                              "subnet_id" "bip020.test/soak"
                                              "text" "hello-soak"
                                              "now_ms" 1795000000000}
                                             (:privkey-bytes alice-id))
          _ (is (map? (:fanout-intent b-res)))
          b-committed (hub-dispatch/commit-delivery-outcome
                       (:state b-res)
                       (:fanout-intent b-res)
                       {:mesh-submitted? true
                        :p2p-direct? true
                        :mesh-peers-targeted 1
                        :p2p-peers-targeted 1
                        :now-ms 1795000000050})
          ;; 2. Direct DM via handle-command -> has :fanout-intent -> shell commits http-relay mesh outcome
          s-res (hub-dispatch/handle-command (:state b-committed)
                                             {"cmd" "send"
                                              "session_id" session-id
                                              "text" "hello-carol"
                                              "now_ms" 1795000001000}
                                             (:privkey-bytes alice-id))
          _ (is (map? (:fanout-intent s-res)))
          s-committed (hub-dispatch/commit-delivery-outcome
                       (:state s-res)
                       (:fanout-intent s-res)
                       {:mesh-submitted? true
                        :p2p-direct? false
                        :mesh-peers-targeted 1
                        :p2p-peers-targeted 0
                        :now-ms 1795000001050})
          dt (get (:payload (first (second (hub-ops/exec-status (:state s-committed) 1795000002000)))) "delivery_telemetry")]
      (is (true? (get-in b-committed [:response "ok"])))
      (is (true? (get-in b-committed [:response "mesh_submitted"])))
      (is (true? (get-in b-committed [:response "p2p_direct"])))
      (is (nil? (get-in b-committed [:response "pending_delivery"])))
      (is (= 2 (get dt "sent")))
      (is (= 2 (get-in dt ["fanout" "mesh_submitted"])))
      (is (= 1 (get-in dt ["fanout" "p2p_direct"])))
      (is (= 3 (get-in dt ["fanout" "peers_targeted"]))))))
