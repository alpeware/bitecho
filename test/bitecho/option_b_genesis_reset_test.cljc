(ns bitecho.option-b-genesis-reset-test
  "Strict TDD generative & adversarial tests for Phase 2 Track 4 Option B (`OB-4` + `OB-5`):
   - `OB-4`: `W4_MS` (`0x04` `:multisig-mldsa65`) `:principal-proof` quorum support in
     `deploy/execute-balance-preserving-genesis-reset` & `deploy/sign-genesis-reset-pointer-w4-ms`
     (2-of-3 pass, 1-of-3 fail closed, revoked member/author fail closed, untrusted author fail closed,
     invalid `:principal-proof` with valid `:signatures` fail closed with no fallback, tampered CID /
     `:network-genesis-cid` / non-increasing generation fail closed, legacy Ed25519 backward compat).
   - `OB-5`: Clean Gen-1 5-ledger + `[:durable :bridge/htlc]` + `:cell-shadow` + BFT consensus cache
     reset & `:network-genesis-cid` stamping with exact supply conservation and preservation of
     storage/pointers/audit-log/authorities/validators."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as bridge-htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- det-bytes-32
  [label]
  (crypto/sha256 (fressian/utf8->bytes label)))

(defn- det-cid64
  [label]
  (str/lower-case (basalt/bytes->hex (det-bytes-32 label))))

(defn- make-mldsa65-signer
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (det-bytes-32 (str "ob4-signer-" label)))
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
     :pubkey (str/lower-case (basalt/bytes->hex (:public kp)))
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
        htlc0 (bridge-htlc/init-htlc-ledger {[alice :ECHO] (+ htlc-amt 5000)})
        htlc1 (:ledger (bridge-htlc/lock-htlc htlc0 {:htlc-id "htlc-gen1-1"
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
                   :policy-theta deploy/ratified-theta-star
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
                          :policy-theta deploy/ratified-theta-star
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
      (is (= (bridge-htlc/init-htlc-ledger) (get-in st1 [:durable :bridge/htlc])))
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
        (is (= (bridge-htlc/init-htlc-ledger) (get-in bare [:durable :bridge/htlc])))
        (is (= gen2-cid (:network-genesis-cid bare)))
        (is (= gen2-cid (get-in bare [:config :network-genesis-cid])))
        (is (nil? (:network-genesis-cid bad-cid)))
        (is (nil? (get-in bad-cid [:config :network-genesis-cid]))))))

  (testing "H1 r2: Gen-2 epoch-1 apply-epoch-treasury-boundary executes minting AND fee-controller stepping cleanly (not frozen by Gen-1 epoch 371400)"
    (let [v0-kp (crypto/generate-keypair "ob5-r2-v0")
          cust-kp (crypto/generate-keypair "ob5-r2-custody")
          tr-kp (crypto/generate-keypair "ob5-r2-treasury")
          v0 (str/lower-case (basalt/bytes->hex (:public v0-kp)))
          cust (str/lower-case (basalt/bytes->hex (:public cust-kp)))
          tr-pub (str/lower-case (basalt/bytes->hex (:public tr-kp)))
          pre-ledger {cust (account/map->AccountState {:balance 10000000000 :seq 3 :deps ["d0"]})
                      v0   (account/map->AccountState {:balance 4500000000 :seq 8 :deps ["d1"]})}
          blob (deploy/make-preserved-accounts-blob pre-ledger)
          gen2-cid (det-cid64 "ob5-r2-gen2-cid")
          optb-theta (merge deploy/ratified-theta-star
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
                       (= (bridge-htlc/init-htlc-ledger) (get-in st2 [:durable :bridge/htlc]))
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
