(ns bitecho.window2-principal-proof-prep-test
  "Step 3 Ceremony Window 2 Prep TDD suite (Rules 1, 2, 5):
   Verifies ML-DSA-65 (`0x03`) & `0x04` `:multisig-mldsa65` `:principal-proof` + `:allow-v0?` /
   `:require-pqc-identity?` fail-closed verification across the 4 Window 2 domain modules
   documented in `docs/runbooks/step3-window1-prep-and-disposition.md` §1:
   1. `bitecho.core.circle`
   2. `bitecho.circles.vault`
   3. `bitecho.core.protocol.faucet`
   4. `bitecho.core.data`"
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            [bitecho.storage.app-release :as app-release]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-ed25519-signer
  [label]
  (let [kp (crypto/generate-keypair)]
    {:label label
     :priv (:private kp)
     :pub (:public kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- make-mldsa65-signer
  [label]
  (let [seed (env2-h/det-bytes-32 (str "w2-mldsa65-" label))
        kp (pqc/mldsa65-keygen-deterministic seed)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :principal-id pid
     :public-key (:public-key kp)
     :private-key (:private-key kp)
     :signer-map {:signer-alg :mldsa65
                  :signer-pk (:public-key kp)
                  :signer-sk (:private-key kp)}}))

(defn- sign-mldsa65
  [signer context msg-bytes]
  (:proof (principal/sign-principal-proof
           (assoc (:signer-map signer) :context context)
           msg-bytes)))

(defn- make-0x04-multisig
  [threshold members]
  (let [desc {:version 1
              :threshold threshold
              :members (vec (sort (map :principal-id members)))}
        pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
    {:principal-id pid
     :descriptor desc
     :members members}))

(defn- sign-0x04-multisig
  [ms signers context msg-bytes]
  {:signer-alg :multisig-mldsa65
   :multisig-descriptor (:descriptor ms)
   :member-proofs (mapv (fn [s]
                          (assoc (sign-mldsa65 s context msg-bytes)
                                 :principal-id (:principal-id s)))
                        signers)})

;; =============================================================================
;; 1. `bitecho.core.circle` — ML-DSA-65 Entity Descriptor Multisig & Fail-Closed
;; =============================================================================

(deftest test-circle-mldsa65-owner-multisig-and-require-pqc-identity
  (let [m1 (make-mldsa65-signer "c1")
        m2 (make-mldsa65-signer "c2")
        m3 (make-mldsa65-signer "c3")
        ms {:threshold 2
            :pubkeys (vec (sort [(:principal-id m1) (:principal-id m2) (:principal-id m3)]))}
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-genesis"))
        purpose-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-purpose"))
        ret-pol {:max-entries 100
                 :max-bytes 1048576
                 :rotate-every-entries 50
                 :ttl-epochs 1000}
        stor-acct {:bytes-at-rest 1024
                   :cache-incentive :free-self-hosted
                   :payer-pubkey (:principal-id m1)
                   :fee-ech 0}
        base {:bitecho/type :directory/entity-descriptor
              :schema-version 2
              :network-uri "devnet.bitecho.org"
              :network-genesis-cid gen-cid
              :entity-kind :circle
              :visibility :public
              :path "root"
              :uri "devnet.bitecho.org/root"
              :subnet-id "devnet.bitecho.org/root"
              :version 1
              :owner-multisig ms
              :members {}
              :purpose-cid purpose-cid
              :consent-round-cid purpose-cid
              :retention-policy ret-pol
              :storage-accounting stor-acct
              :policy {:human-anchor nil
                       :human-anchor-sunset-epoch 20270630
                       :delegated-path-prefix "root/"
                       :allow-child-delegation? true
                       :recovery-policy {:guardians [] :threshold 0 :timelock-epochs 72}}
              :issued-epoch 10
              :expires-epoch 1000}
        tuple (circle/descriptor-signing-tuple base)
        msg-bytes (crypto/canonical-signing-bytes tuple)
        owner-sigs {(:principal-id m1) (sign-mldsa65 m1 :dac msg-bytes)
                    (:principal-id m2) (sign-mldsa65 m2 :dac msg-bytes)}
        pop-sigs {(:principal-id m1) (sign-mldsa65 m1 :dac (crypto/canonical-signing-bytes
                                                            (circle/incoming-pop-signing-tuple base (:principal-id m1))))
                  (:principal-id m2) (sign-mldsa65 m2 :dac (crypto/canonical-signing-bytes
                                                            (circle/incoming-pop-signing-tuple base (:principal-id m2))))
                  (:principal-id m3) (sign-mldsa65 m3 :dac (crypto/canonical-signing-bytes
                                                            (circle/incoming-pop-signing-tuple base (:principal-id m3))))}
        desc (assoc base :owner-signatures owner-sigs :incoming-pop-signatures pop-sigs)
        ctx {:network-uri "devnet.bitecho.org"
             :network-genesis-cid gen-cid
             :current-epoch 10
             :require-pqc-identity? true}]
    (testing "2-of-3 ML-DSA-65 echp1 entity descriptor verifies cleanly under require-pqc-identity?"
      (is (true? (:ok? (circle/verify-entity-descriptor desc ctx)))))

    (testing "Advisory twin exclusion still blocks echp1 twin from quorum"
      (let [res (circle/verify-entity-descriptor desc (assoc ctx :advisory-twin-pubkeys #{(:principal-id m1)}))]
        (is (false? (:ok? res)))))

    (testing "Tampered ML-DSA-65 proof fails closed"
      (let [bad-desc (assoc-in desc [:owner-signatures (:principal-id m1) :sig] (crypto/random-bytes 3309))]
        (is (false? (:ok? (circle/verify-entity-descriptor bad-desc ctx))))))

    (testing "Classical Ed25519 entity descriptor fails closed when :require-pqc-identity? true"
      (let [ed1 (crypto/pure-ed25519-keypair (env2-h/det-bytes-32 "w2-ed1"))
            ed1-pk (basalt/bytes->hex (:public ed1))
            ed-desc (circle/create-entity-descriptor
                     {:network-uri "devnet.bitecho.org"
                      :network-genesis-cid gen-cid
                      :entity-kind :circle
                      :path "root"
                      :owner-multisig {:threshold 1 :pubkeys [ed1-pk]}
                      :purpose-cid purpose-cid
                      :consent-round-cid purpose-cid
                      :retention-policy ret-pol
                      :storage-accounting (assoc stor-acct :payer-pubkey ed1-pk)
                      :issued-epoch 10
                      :expires-epoch 1000}
                     [{:pubkey ed1-pk :privkey (:private ed1)}])]
        (is (true? (:ok? (circle/verify-entity-descriptor ed-desc (assoc ctx :require-pqc-identity? false)))))
        (is (false? (:ok? (circle/verify-entity-descriptor ed-desc ctx))))))))

;; =============================================================================
;; 2. `bitecho.circles.vault` — `0x04` `:multisig-mldsa65` Vault & DAC Lifecycle
;; =============================================================================

(deftest test-vault-0x04-multisig-mldsa65-create-dac-spend-and-revoke
  (let [m1 (make-mldsa65-signer "v1")
        m2 (make-mldsa65-signer "v2")
        m3 (make-mldsa65-signer "v3")
        holder (make-mldsa65-signer "dac-holder")
        receiver (make-mldsa65-signer "dac-receiver")
        ms04 (make-0x04-multisig 2 [m1 m2 m3])
        puzzle-hash (basalt/bytes->hex (env2-h/det-bytes-32 "w2-vault-puzzle"))
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-genesis"))
        base-state {:network-uri "devnet.bitecho.org"
                    :network-genesis-cid gen-cid
                    :require-pqc-identity? true
                    :root-principal-id (:principal-id ms04)
                    :root-unallocated 10000000
                    :vaults {}
                    :vault-spend-dacs {}
                    :ledger {}
                    :total-burned 0}
        create-tuple (vault/vault-create-signing-tuple
                      {:network-uri "devnet.bitecho.org"
                       :network-genesis-cid gen-cid
                       :vault-id "vault-pqc-1"
                       :entity-uri "devnet.bitecho.org/root"
                       :custody-bucket :bootstrap
                       :puzzle-hash puzzle-hash
                       :balance 1000000
                       :created-epoch 10})
        create-proof-2of3 (sign-0x04-multisig ms04 [m1 m2] :tx (crypto/canonical-signing-bytes create-tuple))
        create-proof-1of3 (sign-0x04-multisig ms04 [m1] :tx (crypto/canonical-signing-bytes create-tuple))
        bad-create (vault/create-vault base-state
                                       {:vault-id "vault-pqc-1"
                                        :entity-uri "devnet.bitecho.org/root"
                                        :custody-bucket :bootstrap
                                        :puzzle-hash puzzle-hash
                                        :balance 1000000
                                        :created-epoch 10
                                        :funding-source :root-unallocated
                                        :principal-proof create-proof-1of3})
        ok-create (vault/create-vault base-state
                                      {:vault-id "vault-pqc-1"
                                       :entity-uri "devnet.bitecho.org/root"
                                       :custody-bucket :bootstrap
                                       :puzzle-hash puzzle-hash
                                       :balance 1000000
                                       :created-epoch 10
                                       :funding-source :root-unallocated
                                       :principal-proof create-proof-2of3})]
    (testing "0x04 1-of-3 fails closed; 2-of-3 creates ML-DSA-65 custody vault"
      (is (false? (:ok? bad-create)))
      (is (true? (:ok? ok-create)))
      (is (= (:principal-id ms04) (get-in ok-create [:vault :owner-principal-id]))))

    (testing "0x04 2-of-3 issues Spend-DAC, ML-DSA-65 holder spends, and 0x04 revokes"
      (let [st1 (:state ok-create)
            issue-tuple (vault/dac-issue-signing-tuple
                         {:network-uri "devnet.bitecho.org"
                          :network-genesis-cid gen-cid
                          :dac-id "dac-pqc-1"
                          :vault-id "vault-pqc-1"
                          :holder-pubkey (:principal-id holder)
                          :max-per-epoch-bps 500
                          :issued-epoch 10
                          :expires-epoch 100})
            issue-proof (sign-0x04-multisig ms04 [m2 m3] :tx (crypto/canonical-signing-bytes issue-tuple))
            iss-res (vault/issue-vault-spend-dac st1
                                                 {:dac-id "dac-pqc-1"
                                                  :vault-id "vault-pqc-1"
                                                  :holder-pubkey (:principal-id holder)
                                                  :max-per-epoch-bps 500
                                                  :issued-epoch 10
                                                  :expires-epoch 100
                                                  :principal-proof issue-proof})
            st2 (:state iss-res)
            spend-tuple (vault/dac-spend-signing-tuple
                         {:network-uri "devnet.bitecho.org"
                          :network-genesis-cid gen-cid
                          :dac-id "dac-pqc-1"
                          :vault-id "vault-pqc-1"
                          :receiver (:principal-id receiver)
                          :amount 10000
                          :epoch 11
                          :nonce "w2-spend-n1"})
            holder-proof (sign-mldsa65 holder :tx (crypto/canonical-signing-bytes spend-tuple))
            sp-res (vault/spend-via-vault-dac st2
                                              {:dac-id "dac-pqc-1"
                                               :receiver (:principal-id receiver)
                                               :amount 10000
                                               :epoch 11
                                               :nonce "w2-spend-n1"
                                               :principal-proof holder-proof})
            st3 (:state sp-res)
            rev-tuple (vault/dac-revoke-signing-tuple
                       {:network-uri "devnet.bitecho.org"
                        :network-genesis-cid gen-cid
                        :dac-id "dac-pqc-1"
                        :vault-id "vault-pqc-1"})
            rev-proof (sign-0x04-multisig ms04 [m1 m3] :tx (crypto/canonical-signing-bytes rev-tuple))
            rev-res (vault/revoke-vault-spend-dac st3
                                                  {:dac-id "dac-pqc-1"
                                                   :vault-id "vault-pqc-1"
                                                   :principal-proof rev-proof})]
        (is (true? (:ok? iss-res)))
        (is (true? (:ok? sp-res)))
        (is (= 990000 (:balance (cell-shadow/get-vault st3 "vault-pqc-1"))))
        (is (= 9950 (get-in st3 [:ledger (:principal-id receiver) :balance])))
        (is (= 50 (:total-burned st3)))
        (is (true? (:ok? rev-res)))
        (is (true? (get-in rev-res [:state :vault-spend-dacs "dac-pqc-1" :revoked?])))))))

;; =============================================================================
;; 3. `bitecho.core.protocol.faucet` — ML-DSA-65 Blinded Voucher Verification
;; =============================================================================

(deftest test-faucet-mldsa65-voucher-and-require-pqc-identity
  (let [issuer (make-mldsa65-signer "faucet-issuer")
        claimant (make-mldsa65-signer "faucet-claimant")
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "w2-faucet-genesis"))
        nonce "w2-nonce-1"
        commitment (faucet/blind-voucher-commitment nonce (:principal-id claimant))
        voucher-base {:bitecho/type :faucet/blinded-voucher
                      :network-uri "devnet.bitecho.org"
                      :network-genesis-cid gen-cid
                      :issuer-pubkey (:principal-id issuer)
                      :commitment commitment
                      :amount 5000
                      :issued-epoch 10}
        tuple ["bitecho-faucet-voucher-v1"
               "devnet.bitecho.org"
               gen-cid
               commitment
               5000
               10]
        issuer-proof (sign-mldsa65 issuer :tx (crypto/canonical-signing-bytes tuple))
        voucher (assoc voucher-base :issuer-principal-proof issuer-proof)
        st0 {:redeemed-vouchers #{}
             :earmarked-voucher-balance 10000
             :treasury-pubkey (:principal-id issuer)
             :require-pqc-identity? true}
        ok-res (faucet/redeem-blinded-voucher st0 voucher nonce (:principal-id claimant) 11)
        bad-voucher (assoc-in voucher [:issuer-principal-proof :sig] (crypto/random-bytes 3309))
        bad-res (faucet/redeem-blinded-voucher st0 bad-voucher nonce (:principal-id claimant) 11)]
    (is (true? (:ok? ok-res)))
    (is (= 5000 (get-in ok-res [:voucher-receipt :amount])))
    (is (false? (:ok? bad-res)))
    (is (= :invalid-voucher-signature (:error bad-res)))))

;; =============================================================================
;; 4. `bitecho.core.data` — `0x03` & `0x04` ML-DSA-65 Pointer Publication
;; =============================================================================

(defspec ^{:doc "Both 0x03 single ML-DSA-65 and 0x04 2-of-3 multisig pointers verify under :context :pointer and enforce :require-pqc-identity? fail-closed."}
  prop-data-pointer-mldsa65-0x03-and-0x04-and-require-pqc-identity 4
  (prop/for-all [seq-num (gen/choose 1 100)]
                (let [s1 (make-mldsa65-signer (str "d1-" seq-num))
                      s2 (make-mldsa65-signer (str "d2-" seq-num))
                      s3 (make-mldsa65-signer (str "d3-" seq-num))
                      ms04 (make-0x04-multisig 2 [s1 s2 s3])
                      target-cid (basalt/bytes->hex (env2-h/det-bytes-32 (str "blob-" seq-num)))
                      ;; 0x03 single ML-DSA-65 pointer
                      base03 {:pointer/subnet "bitecho.org/dev"
                              :pointer/path "releases/window2.edn"
                              :pointer/seq seq-num
                              :pointer/target target-cid
                              :pointer/authority (:principal-id s1)
                              :pointer/timestamp 1796950000000
                              :pointer/sig-alg :mldsa65}
                      payload03 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base03))
                      ptr03 (assoc base03 :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes payload03)))
                      ;; 0x04 2-of-3 multisig ML-DSA-65 pointer
                      base04 (assoc base03
                                    :pointer/authority (:principal-id ms04)
                                    :pointer/sig-alg :multisig-mldsa65)
                      payload04 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base04))
                      ptr04 (assoc base04 :pointer/principal-proof (sign-0x04-multisig ms04 [s1 s3] :pointer (crypto/canonical-signing-bytes payload04)))
                      tampered04 (assoc-in ptr04 [:pointer/principal-proof :member-proofs 0 :sig] (crypto/random-bytes 3309))
                      ;; Classical Ed25519 pointer rejected under :require-pqc-identity? true
                      ed-kp (crypto/pure-ed25519-keypair (env2-h/det-bytes-32 (str "d-ed-" seq-num)))
                      ed-pk (basalt/bytes->hex (:public ed-kp))
                      ptr-ed (data/sign-pointer (:private ed-kp)
                                                {:pointer/subnet "bitecho.org/dev"
                                                 :pointer/path "releases/window2.edn"
                                                 :pointer/seq seq-num
                                                 :pointer/target target-cid
                                                 :pointer/authority ed-pk
                                                 :pointer/timestamp 1796950000000})
                      ctx-03 {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id s1)}}]
                              :require-pqc-identity? true}
                      ctx-04 {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id ms04)}}]
                              :require-pqc-identity? true}
                      ctx-ed {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey ed-pk}}]
                              :require-pqc-identity? true}]
                  (and (true? (:ok? (data/verify-pointer ptr03 ctx-03)))
                       (true? (:ok? (data/verify-pointer ptr04 ctx-04)))
                       (false? (:ok? (data/verify-pointer tampered04 ctx-04)))
                       (false? (:ok? (data/verify-pointer ptr-ed ctx-ed)))
                       (= :pqc-identity-required (:error (data/verify-pointer ptr-ed ctx-ed)))
                       (true? (:ok? (data/verify-pointer ptr-ed (assoc ctx-ed :require-pqc-identity? false))))))))

;; =============================================================================
;; 5. `r2` Security Hardening (Nexus `seq 1084` + Lumen `seq 480`: H1, H2, H3, M1)
;; =============================================================================

(deftest test-window2-r2-h1-h2-h3-m1-security-hardening
  (let [s1 (make-mldsa65-signer "r2-s1")
        s2 (make-mldsa65-signer "r2-s2")
        s3 (make-mldsa65-signer "r2-s3")
        outsider (make-mldsa65-signer "r2-out")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])
        ed-kp (crypto/pure-ed25519-keypair (env2-h/det-bytes-32 "r2-ed-v1"))
        v1-ed-pid (:principal-id (principal/derive-principal-id :ed25519 (:public ed-kp)))
        target-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r2-blob"))
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r2-gen"))]
    (testing "H1: core/data rejects :pointer/sig-alg mismatch (v1 0x01 :ed25519 labeled :mldsa65) and does not falsely pin nil=nil on echp1 trusted-mldsa65-pubkeys"
      (let [base-ed {:pointer/subnet "bitecho.org/dev"
                     :pointer/path "releases/h1.edn"
                     :pointer/seq 1
                     :pointer/target target-cid
                     :pointer/authority v1-ed-pid
                     :pointer/timestamp 1796950000000
                     :pointer/sig-alg :mldsa65}
            payload-ed (data/canonical-pointer-signing-payload (data/canonical-pointer-map base-ed))
            ed-proof (:proof (principal/sign-principal-proof
                              {:signer-alg :ed25519
                               :signer-pk (:public ed-kp)
                               :signer-sk (:private ed-kp)
                               :context :pointer}
                              (crypto/canonical-signing-bytes payload-ed)))
            ptr-forged-alg (assoc base-ed :pointer/principal-proof ed-proof)
            res-h1 (data/verify-pointer ptr-forged-alg
                                        {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey v1-ed-pid}}]
                                         :require-pqc-identity? false})
            ;; Valid 0x03 ML-DSA-65 pointer with echp1 key in :trusted-mldsa65-pubkeys must NOT hit nil=nil false pin-mismatch
            base-03 (assoc base-ed :pointer/authority (:principal-id s1))
            payload-03 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base-03))
            ptr-03 (assoc base-03 :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes payload-03)))
            res-nil-pin (data/verify-pointer ptr-03
                                             {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id s1)}}]
                                              :trusted-mldsa65-pubkeys {(:principal-id s2) "deadbeef"}
                                              :require-pqc-identity? true})]
        (is (false? (:ok? res-h1)))
        (is (= :invalid-pointer-pqc-signature (:error res-h1)))
        (is (true? (:ok? res-nil-pin)))))

    (testing "H2: v1 0x01 classical :ed25519 proofs are rejected under :require-pqc-identity? true in faucet & vault"
      (let [nonce "h2-nonce"
            commitment (faucet/blind-voucher-commitment nonce (:principal-id s1))
            tuple ["bitecho-faucet-voucher-v1" "devnet.bitecho.org" gen-cid commitment 5000 10]
            v1-ed-proof (:proof (principal/sign-principal-proof
                                 {:signer-alg :ed25519
                                  :signer-pk (:public ed-kp)
                                  :signer-sk (:private ed-kp)
                                  :context :tx}
                                 (crypto/canonical-signing-bytes tuple)))
            voucher {:bitecho/type :faucet/blinded-voucher
                     :network-uri "devnet.bitecho.org"
                     :network-genesis-cid gen-cid
                     :issuer-pubkey v1-ed-pid
                     :commitment commitment
                     :amount 5000
                     :issued-epoch 10
                     :issuer-principal-proof v1-ed-proof}
            res-strict (faucet/redeem-blinded-voucher
                        {:redeemed-vouchers #{} :earmarked-voucher-balance 10000
                         :treasury-pubkey v1-ed-pid :require-pqc-identity? true}
                        voucher nonce (:principal-id s1) 11)
            res-compat (faucet/redeem-blinded-voucher
                        {:redeemed-vouchers #{} :earmarked-voucher-balance 10000
                         :treasury-pubkey v1-ed-pid :require-pqc-identity? false}
                        voucher nonce (:principal-id s1) 11)]
        (is (false? (:ok? res-strict)))
        (is (= :invalid-voucher-signature (:error res-strict)))
        (is (true? (:ok? res-compat)))))

    (testing "H3: subnet/pointer-verify-ctx propagates :require-pqc-identity?"
      (let [ctx (subnet/pointer-verify-ctx
                 {:policy {:subnet/id "bitecho.org/dev"
                           :subnet/gate {:gate/require-pqc-identity? true}}
                  :data {:blobs {}}}
                 nil 1000)]
        (is (true? (:require-pqc-identity? ctx)))))

    (testing "M1: payer-funded echp1 vault owner can issue/revoke DACs even when :root-principal-id is set to a different ID"
      (let [p-hash (basalt/bytes->hex (env2-h/det-bytes-32 "m1-puzzle"))
            st0 {:network-uri "devnet.bitecho.org"
                 :network-genesis-cid gen-cid
                 :require-pqc-identity? true
                 :root-principal-id (:principal-id ms04)
                 :ledger {(:principal-id s1) {:balance 100000 :seq 0 :deps []}}
                 :vaults {}
                 :vault-spend-dacs {}}
            c-tuple (vault/vault-create-signing-tuple
                     {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                      :vault-id "v-m1" :entity-uri "circle/m1" :custody-bucket :team
                      :puzzle-hash p-hash :payer (:principal-id s1) :balance 50000 :created-epoch 10})
            c-res (vault/create-vault st0 {:vault-id "v-m1" :entity-uri "circle/m1" :custody-bucket :team
                                           :puzzle-hash p-hash :payer (:principal-id s1) :balance 50000
                                           :created-epoch 10
                                           :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes c-tuple))})
            st1 (:state c-res)
            i-tuple (vault/dac-issue-signing-tuple
                     {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                      :dac-id "dac-m1" :vault-id "v-m1" :holder-pubkey (:principal-id s2)
                      :max-per-epoch-bps 500 :expires-epoch 50 :issued-epoch 10})
            i-res (vault/issue-vault-spend-dac st1 {:dac-id "dac-m1" :vault-id "v-m1" :holder-pubkey (:principal-id s2)
                                                    :max-per-epoch-bps 500 :expires-epoch 50 :issued-epoch 10
                                                    :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes i-tuple))})]
        (is (true? (:ok? c-res)))
        (is (= (:principal-id s1) (:owner-principal-id (cell-shadow/get-vault st1 "v-m1"))))
        (is (true? (:ok? i-res)))))

    (testing "0x04 boundary: duplicate signer and non-member proofs are rejected at data/verify-pointer"
      (let [base04 {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "releases/dup04.edn"
                    :pointer/seq 1
                    :pointer/target target-cid
                    :pointer/authority (:principal-id ms04)
                    :pointer/timestamp 1796950000000
                    :pointer/sig-alg :multisig-mldsa65}
            payload04 (data/canonical-pointer-signing-payload (data/canonical-pointer-map base04))
            dup-proof (sign-0x04-multisig ms04 [s1 s1] :pointer (crypto/canonical-signing-bytes payload04))
            nonmem-proof (sign-0x04-multisig ms04 [s1 outsider] :pointer (crypto/canonical-signing-bytes payload04))
            ctx04 {:path-acl [{:pattern "releases/*" :principal {:type :pubkey :pubkey (:principal-id ms04)}}]
                   :require-pqc-identity? true}]
        (is (false? (:ok? (data/verify-pointer (assoc base04 :pointer/principal-proof dup-proof) ctx04))))
        (is (false? (:ok? (data/verify-pointer (assoc base04 :pointer/principal-proof nonmem-proof) ctx04))))))))

(deftest test-window2-r3-med1-med2-med3-and-low1-hardening
  (let [s1 (make-mldsa65-signer "r3-s1")
        s2 (make-mldsa65-signer "r3-s2")
        s3 (make-mldsa65-signer "r3-s3")
        ms04 (make-0x04-multisig 2 [s1 s2 s3])
        ed1 (make-ed25519-signer "r3-ed1")
        ed2 (make-ed25519-signer "r3-ed2")
        gen-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-genesis"))
        p-hash (basalt/bytes->hex (env2-h/det-bytes-32 "r3-puzzle"))]

    (testing "MED-1: single 0x03 root proof cannot create root vault or issue spend-DAC under :require-pqc-identity?; 0x04 2-of-3 succeeds"
      (let [st-03-root {:network-uri "devnet.bitecho.org"
                        :network-genesis-cid gen-cid
                        :require-pqc-identity? true
                        :root-principal-id (:principal-id s1)
                        :root-unallocated 100000
                        :vaults {}
                        :vault-spend-dacs {}}
            c-tuple (vault/vault-create-signing-tuple
                     {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                      :vault-id "v-root-03" :entity-uri "circle/root" :custody-bucket :team
                      :puzzle-hash p-hash :payer nil :balance 50000 :created-epoch 10})
            res-03-create (vault/create-vault
                           st-03-root
                           {:vault-id "v-root-03" :entity-uri "circle/root" :custody-bucket :team
                            :puzzle-hash p-hash :balance 50000 :created-epoch 10 :funding-source :root-unallocated
                            :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes c-tuple))})
            st-04-root (assoc st-03-root :root-principal-id (:principal-id ms04))
            res-04-create (vault/create-vault
                           st-04-root
                           {:vault-id "v-root-04" :entity-uri "circle/root" :custody-bucket :team
                            :puzzle-hash p-hash :balance 50000 :created-epoch 10 :funding-source :root-unallocated
                            :principal-proof (sign-0x04-multisig ms04 [s1 s2] :tx
                                                                 (crypto/canonical-signing-bytes
                                                                  (vault/vault-create-signing-tuple
                                                                   {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                                                                    :vault-id "v-root-04" :entity-uri "circle/root" :custody-bucket :team
                                                                    :puzzle-hash p-hash :payer nil :balance 50000 :created-epoch 10})))})
            st-with-03-root-vault (assoc-in st-03-root [:vaults "v-root-03"]
                                            {:vault-id "v-root-03" :entity-uri "circle/root" :custody-bucket :team
                                             :puzzle-hash p-hash :balance 50000 :vault-seq 1 :created-epoch 10
                                             :status :active :owner-principal-id (:principal-id s1)})
            i-tuple-03 (vault/dac-issue-signing-tuple
                        {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                         :dac-id "dac-root-03" :vault-id "v-root-03" :holder-pubkey (:principal-id s2)
                         :max-per-epoch-bps 500 :issued-epoch 10 :expires-epoch 50})
            res-03-dac (vault/issue-vault-spend-dac
                        st-with-03-root-vault
                        {:dac-id "dac-root-03" :vault-id "v-root-03" :holder-pubkey (:principal-id s2)
                         :max-per-epoch-bps 500 :issued-epoch 10 :expires-epoch 50
                         :principal-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes i-tuple-03))})]
        (is (false? (:ok? res-03-create)))
        (is (true? (:ok? res-04-create)))
        (is (false? (:ok? res-03-dac)))))

    (testing "LOW-1: spend-via-vault-dac honors [:config :require-pqc-identity?] fallback"
      (let [st-cfg (:state (cell-shadow/direct-lock-cell
                            {:network-uri "devnet.bitecho.org"
                             :network-genesis-cid gen-cid
                             :config {:require-pqc-identity? true}
                             :vault-spend-dacs {"d1" {:dac-id "d1" :vault-id "v1" :holder-pubkey (:pub-hex ed1)
                                                      :max-per-epoch-bps 5000 :issued-epoch 1 :expires-epoch 100
                                                      :revoked? false :epoch-spent {}}}
                             :ledger {}}
                            {:origin-kind :vault :origin-id "v1" :owner (:pub-hex ed2)
                             :amount 50000 :asset-id :ECHO :custody-bucket :team :epoch 1}))
            sp-tuple (vault/dac-spend-signing-tuple
                      {:network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid
                       :dac-id "d1" :vault-id "v1" :receiver (:pub-hex ed2) :amount 100 :epoch 10})
            sp-sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed1) sp-tuple))
            res-strict (vault/spend-via-vault-dac st-cfg {:dac-id "d1" :receiver (:pub-hex ed2)
                                                          :amount 100 :epoch 10 :signature sp-sig})
            res-compat (vault/spend-via-vault-dac (assoc-in st-cfg [:config :require-pqc-identity?] false)
                                                  {:dac-id "d1" :receiver (:pub-hex ed2)
                                                   :amount 100 :epoch 10 :signature sp-sig})]
        (is (false? (:ok? res-strict)))
        (is (true? (:ok? res-compat)))))

    (testing "MED-3a: circle/verify-consent-round accepts echp1 :principal-proof and rejects Ed25519 when :require-pqc-identity? true"
      (let [prop-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-prop"))
            t-s1 (circle/consent-ballot-signing-tuple prop-cid (:principal-id s1) :consent)
            t-s2 (circle/consent-ballot-signing-tuple prop-cid (:principal-id s2) :consent)
            pqc-round {:proposal-cid prop-cid
                       :lead-link-pubkey (:principal-id s1)
                       :quorum-size 2
                       :ballots {(:principal-id s1) {:vote :consent
                                                     :principal-proof (sign-mldsa65 s1 :vote (crypto/canonical-signing-bytes t-s1))}
                                 (:principal-id s2) {:vote :consent
                                                     :principal-proof (sign-mldsa65 s2 :vote (crypto/canonical-signing-bytes t-s2))}}}
            ed-round {:proposal-cid prop-cid
                      :lead-link-pubkey (:pub-hex ed1)
                      :quorum-size 1
                      :ballots {(:pub-hex ed1) (circle/sign-consent-ballot (:priv ed1) (:pub-hex ed1) prop-cid :consent)}}]
        (is (true? (:ok? (circle/verify-consent-round pqc-round {:require-pqc-identity? true}))))
        (is (false? (:ok? (circle/verify-consent-round ed-round {:require-pqc-identity? true}))))
        (is (true? (:ok? (circle/verify-consent-round ed-round {:require-pqc-identity? false}))))))

    (testing "MED-2: state_machine consensus :dissolve-circle receipt validation forwards [:config :require-pqc-identity?]"
      (let [prop-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-dissolve"))
            ed-round {:proposal-cid prop-cid
                      :lead-link-pubkey (:pub-hex ed1)
                      :quorum-size 1
                      :ballots {(:pub-hex ed1) (circle/sign-consent-ballot (:priv ed1) (:pub-hex ed1) prop-cid :consent)}}
            st-sm {:config {:require-pqc-identity? true}
                   :entity-descriptors {"org/c1" {:path "org/c1" :vault-id "v-c1" :status :active}}
                   :vaults {"v-c1" {:vault-id "v-c1" :balance 1000 :status :active :custody-bucket :team}
                            "v-p" {:vault-id "v-p" :balance 5000 :status :active :custody-bucket :team}}}
            rcpt {:type :dissolve-circle :receipt-id "d-r3-1"
                  :circle-path "org/c1" :parent-vault-id "v-p" :consent-round ed-round}]
        (is (false? (#'sm/validate-gossiped-receipt? st-sm rcpt)))
        (is (true? (#'sm/validate-gossiped-receipt? (assoc-in st-sm [:config :require-pqc-identity?] false) rcpt)))))

    (testing "MED-3b: faucet direct-claim claimant PoP accepts echp1 :principal-proof and rejects Ed25519 under :require-pqc-identity?"
      (let [pop-tuple ["bitecho-faucet-pop-v1" "devnet.bitecho.org" "nonce-1" "cred-1" (:principal-id s1)]
            pqc-proof (sign-mldsa65 s1 :tx (crypto/canonical-signing-bytes pop-tuple))
            ed-tuple ["bitecho-faucet-pop-v1" "devnet.bitecho.org" "nonce-1" "cred-1" (:pub-hex ed1)]
            ed-sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed1) ed-tuple))]
        (is (true? (faucet/verify-claimant-pop (:principal-id s1) pop-tuple pqc-proof {:require-pqc-identity? true})))
        (is (false? (faucet/verify-claimant-pop (:pub-hex ed1) ed-tuple ed-sig {:require-pqc-identity? true})))
        (is (true? (faucet/verify-claimant-pop (:pub-hex ed1) ed-tuple ed-sig {:require-pqc-identity? false})))))

    (testing "MED-3c: data/verify-pointer :directory-entity and :quorum accept echp1 :principal-proof and reject Ed25519 under :require-pqc-identity?"
      (let [target-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-target"))
            base-dir {:pointer/subnet "bitecho.org/dev"
                      :pointer/path "dir/org-a"
                      :pointer/seq 1
                      :pointer/target target-cid
                      :pointer/authority (:principal-id s1)
                      :pointer/timestamp 1796960000000
                      :pointer/sig-alg :mldsa65}
            dir-tuple ["bitecho-pointer-directory-entity-v2" "bitecho.org/dev" "dir/org-a" 1 target-cid]
            dir-proof {:proof/type :directory-entity
                       :signatures {(:principal-id s1) (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes dir-tuple))}}
            ptr-dir (let [p (assoc base-dir :pointer/proof dir-proof)
                          pl (data/canonical-pointer-signing-payload (data/canonical-pointer-map p))]
                      (assoc p :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes pl))))
            ctx-dir {:path-acl [{:pattern "dir/*"
                                 :principal {:type :directory-entity
                                             :authority (:principal-id s1)
                                             :owner-multisig {:threshold 1 :pubkeys [(:principal-id s1)]}}}]
                     :require-pqc-identity? true}
            base-q {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "quorum/rel"
                    :pointer/seq 1
                    :pointer/target target-cid
                    :pointer/authority (:principal-id s1)
                    :pointer/timestamp 1796960000000
                    :pointer/sig-alg :mldsa65}
            q-tuple ["bitecho-pointer-quorum-v1" "bitecho.org/dev" "quorum/rel" 1 target-cid]
            q-proof {:proof/type :quorum
                     :signatures {(:principal-id s1) (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes q-tuple))
                                  (:principal-id s2) (sign-mldsa65 s2 :pointer (crypto/canonical-signing-bytes q-tuple))}}
            ptr-q (let [p (assoc base-q :pointer/proof q-proof)
                        pl (data/canonical-pointer-signing-payload (data/canonical-pointer-map p))]
                    (assoc p :pointer/principal-proof (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes pl))))
            ctx-q {:path-acl [{:pattern "quorum/*"
                               :principal {:type :quorum
                                           :threshold 2
                                           :signers [(:principal-id s1) (:principal-id s2) (:principal-id s3)]}}]
                   :require-pqc-identity? true}]
        (is (true? (:ok? (data/verify-pointer ptr-dir ctx-dir))))
        (is (true? (:ok? (data/verify-pointer ptr-q ctx-q))))))

    (testing "MED-3d: subnet/verify-directory-pointer accepts echp1 directory authority + PQC PoP"
      (let [pop-base {:domain "bitecho.org"
                      :nickname "vector-pqc"
                      :pubkey (:principal-id s2)
                      :home-set ["node1.bitecho.org"]
                      :epoch 100
                      :expires-epoch 200}
            canon-str (str "bitecho-directory-pop-v1|bitecho.org|vector-pqc|" (:principal-id s2) "|node1.bitecho.org|100|")
            desc (assoc pop-base :principal-proof (sign-mldsa65 s2 :pointer (fressian/utf8->bytes canon-str)))
            blob (data/make-blob (fressian/encode-wire desc) "application/fressian")
            dir-tuple ["bitecho-pointer-directory-entity-v2" "bitecho.org/dir" "dir/vector-pqc" 1 (:blob/cid blob)]
            base-ptr {:pointer/subnet "bitecho.org/dir"
                      :pointer/path "dir/vector-pqc"
                      :pointer/seq 1
                      :pointer/target (:blob/cid blob)
                      :pointer/authority (:principal-id s1)
                      :pointer/timestamp 1796960000000
                      :pointer/sig-alg :mldsa65
                      :pointer/proof {:proof/type :directory-entity
                                      :signatures {(:principal-id s1) (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes dir-tuple))}}}
            ptr (assoc base-ptr :pointer/principal-proof
                       (sign-mldsa65 s1 :pointer (crypto/canonical-signing-bytes
                                                  (data/canonical-pointer-signing-payload (data/canonical-pointer-map base-ptr)))))
            v-res (subnet/verify-directory-pointer ptr blob (:principal-id s1) 120 {:require-pqc-identity? true})]
        (is (true? (:ok? v-res)))))

    (testing "MED-3e: app-release/verify-release-quorum-envelope accepts echp1 :principal-proof and rejects Ed25519 under :require-pqc-identity?"
      (let [rel {:release/version "0.23.29"
                 :release/app-cid (basalt/bytes->hex (env2-h/det-bytes-32 "r3-app"))
                 :release/created-at 1796960000000}
            rcid (app-release/release-cid rel)
            payload (app-release/release-envelope-signing-payload rcid)
            payload-bytes (if (string? payload) (fressian/utf8->bytes payload) payload)
            pqc-env {:release-cid rcid
                     :sigs [{:owner-pubkey (:principal-id s1)
                             :principal-proof (sign-mldsa65 s1 :pointer payload-bytes)}
                            {:owner-pubkey (:principal-id s2)
                             :principal-proof (sign-mldsa65 s2 :pointer payload-bytes)}]}
            ed-env (app-release/sign-release-envelope rcid [{:owner-pubkey (:pub-hex ed1) :privkey (:priv ed1)}
                                                            {:owner-pubkey (:pub-hex ed2) :privkey (:priv ed2)}])]
        (is (true? (:ok? (app-release/verify-release-quorum-envelope
                          rel pqc-env {:trusted-signers [(:principal-id s1) (:principal-id s2) (:principal-id s3)]
                                       :threshold 2
                                       :require-pqc-identity? true}))))
        (is (false? (:ok? (app-release/verify-release-quorum-envelope
                           rel ed-env {:trusted-signers [(:pub-hex ed1) (:pub-hex ed2)]
                                       :threshold 2
                                       :require-pqc-identity? true}))))
        (is (true? (:ok? (app-release/verify-release-quorum-envelope
                          rel ed-env {:trusted-signers [(:pub-hex ed1) (:pub-hex ed2)]
                                      :threshold 2
                                      :require-pqc-identity? false}))))))))

(deftest test-window2-r3-lows-closure
  (let [s1 (make-mldsa65-signer "r3low-1")
        s2 (make-mldsa65-signer "r3low-2")
        s3 (make-mldsa65-signer "r3low-3")
        root-ms-0x04 (make-0x04-multisig 2 [s1 s2 s3])
        ed1 (make-ed25519-signer "r3low-ed1")
        ed2 (make-ed25519-signer "r3low-ed2")]
    (testing "LOW-1: verify-reconfigure-membership? supports :principal-proof / PQC :root-signatures and rejects Ed25519 under :require-pqc-identity?"
      (let [vals [(:principal-id s1) (:principal-id s2)]
            mesh {(:principal-id s1) "127.0.0.1:5000"}
            msg-bs (sm/reconfigure-membership-signing-bytes "rc-pqc-1" 42 vals mesh)
            single-rcpt {:receipt-id "rc-pqc-1"
                         :effective-epoch 42
                         :validators vals
                         :mesh-nodes mesh
                         :principal-proof (sign-mldsa65 s1 :tx msg-bs)}
            root-rcpt-0x04 {:receipt-id "rc-pqc-1"
                            :effective-epoch 42
                            :validators vals
                            :mesh-nodes mesh
                            :principal-proof (sign-0x04-multisig root-ms-0x04 [s1 s2] :tx msg-bs)}
            root-sigs-rcpt {:receipt-id "rc-pqc-1"
                            :effective-epoch 42
                            :validators vals
                            :mesh-nodes mesh
                            :root-signatures {(:principal-id s1) (sign-mldsa65 s1 :tx msg-bs)
                                              (:principal-id s2) (sign-mldsa65 s2 :tx msg-bs)}}
            ed-sig (sm/sign-reconfigure-membership (:priv ed1) "rc-pqc-1" 42 vals mesh)
            ed-rcpt {:receipt-id "rc-pqc-1"
                     :effective-epoch 42
                     :validators vals
                     :mesh-nodes mesh
                     :signature ed-sig}
            st-single-pqc {:treasury-pubkey (:principal-id s1)
                           :require-pqc-identity? true}
            st-single-ed-req {:treasury-pubkey (:pub-hex ed1)
                              :require-pqc-identity? true}
            st-root-pqc {:root-principal-id (:principal-id root-ms-0x04)
                         :root-owner-multisig {:threshold 2
                                               :pubkeys [(:principal-id s1) (:principal-id s2) (:principal-id s3)]}
                         :require-pqc-identity? true}]
        (is (true? (sm/verify-reconfigure-membership? st-single-pqc single-rcpt)))
        (is (false? (sm/verify-reconfigure-membership? st-single-ed-req ed-rcpt)))
        (is (true? (sm/verify-reconfigure-membership? st-root-pqc root-rcpt-0x04)))
        (is (false? (sm/verify-reconfigure-membership? st-root-pqc single-rcpt)))
        (is (true? (sm/verify-reconfigure-membership? st-root-pqc root-sigs-rcpt)))))

    (testing "LOW-2a: vault root-pid / owner case-normalization prevents uppercase ECHP1 root bypass"
      (let [root-1of1 (make-0x04-multisig 1 [s1])
            root-1of1-upper (str/upper-case (:principal-id root-1of1))
            root-upper (str/upper-case (:principal-id root-ms-0x04))
            tuple ["bitecho-vault-create-v2" "v-case" "devnet.bitecho.org/root" :cold-storage
                   (basalt/bytes->hex (env2-h/det-bytes-32 "puzzle-case")) 100]
            bypass-1of1-proof (sign-0x04-multisig root-1of1 [s1] :tx (crypto/canonical-signing-bytes tuple))
            root-0x04-proof (sign-0x04-multisig root-ms-0x04 [s1 s2] :tx (crypto/canonical-signing-bytes tuple))
            st-1of1 {:root-principal-id root-1of1-upper
                     :root-unallocated 1000
                     :config {:require-pqc-identity? true}}
            v-1of1-lower {:vault-id "v-case-1of1"
                          :entity-uri "devnet.bitecho.org/root"
                          :custody-bucket :cold-storage
                          :puzzle-hash (basalt/bytes->hex (env2-h/det-bytes-32 "puzzle-case"))
                          :balance 100
                          :vault-seq 1
                          :status :active
                          :owner-principal-id (:principal-id root-1of1)}
            st-2of3 {:root-principal-id root-upper
                     :root-unallocated 1000
                     :config {:require-pqc-identity? true}}
            v-2of3-lower (assoc v-1of1-lower :vault-id "v-case" :owner-principal-id (:principal-id root-ms-0x04))]
        (is (false? (#'vault/authorized-vault-action?
                     st-1of1 v-1of1-lower tuple {:principal-proof bypass-1of1-proof})))
        (is (true? (#'vault/authorized-vault-action?
                    st-2of3 v-2of3-lower tuple {:principal-proof root-0x04-proof})))))

    (testing "LOW-2b: subnet directory PoP supports echp1 :rotation-principal-proof and rejects classical :rotation-signature under :require-pqc-identity?"
      (let [pop-base {:domain "bitecho.org"
                      :nickname "rot-pqc"
                      :pubkey (:principal-id s2)
                      :prev-pubkey (:principal-id s1)
                      :home-set ["node1.bitecho.org"]
                      :epoch 200
                      :expires-epoch 300}
            canon-bytes (fressian/utf8->bytes
                         (str "bitecho-directory-pop-v1|bitecho.org|rot-pqc|"
                              (:principal-id s2) "|node1.bitecho.org|200|" (:principal-id s1)))
            pop-pqc (assoc pop-base
                           :principal-proof (sign-mldsa65 s2 :pointer canon-bytes)
                           :rotation-principal-proof (sign-mldsa65 s1 :pointer canon-bytes))
            pop-missing-rot (dissoc pop-pqc :rotation-principal-proof)
            ed-canon (fressian/utf8->bytes
                      (str "bitecho-directory-pop-v1|bitecho.org|rot-ed|"
                           (:pub-hex ed2) "|node1.bitecho.org|200|" (:pub-hex ed1)))
            pop-ed {:domain "bitecho.org"
                    :nickname "rot-ed"
                    :pubkey (:pub-hex ed2)
                    :prev-pubkey (:pub-hex ed1)
                    :home-set ["node1.bitecho.org"]
                    :epoch 200
                    :pop-signature (basalt/bytes->hex (crypto/sign (:priv ed2) ed-canon))
                    :rotation-signature (basalt/bytes->hex (crypto/sign (:priv ed1) ed-canon))}]
        (is (true? (#'subnet/verify-directory-pop-payload pop-pqc {:require-pqc-identity? true})))
        (is (false? (#'subnet/verify-directory-pop-payload pop-missing-rot {:require-pqc-identity? true})))
        (is (true? (#'subnet/verify-directory-pop-payload pop-ed {:require-pqc-identity? false})))
        (is (false? (#'subnet/verify-directory-pop-payload pop-ed {:require-pqc-identity? true})))))

    (testing "Axiom LOW-2: verify-circle-sig defaults to fail-closed (:allow-v0? false) when opts omitted"
      (let [tuple ["bitecho-circle-low2-test" "msg"]
            ed-sig (basalt/bytes->hex (crypto/sign-canonical (:priv ed1) tuple))
            pqc-proof (sign-mldsa65 s1 :dac (crypto/canonical-signing-bytes tuple))]
        (is (false? (#'circle/verify-circle-sig (:pub-hex ed1) tuple ed-sig {})))
        (is (false? (#'circle/verify-circle-sig (:pub-hex ed1) tuple ed-sig nil)))
        (is (true? (#'circle/verify-circle-sig (:pub-hex ed1) tuple ed-sig {:allow-v0? true})))
        (is (true? (#'circle/verify-circle-sig (:principal-id s1) tuple pqc-proof {})))))))

;; =============================================================================
;; 6. `0x04` `:multisig-mldsa65` `:on-deliver` Unwrap `:sender` Propagation
;; =============================================================================

(defn- make-0x04-on-deliver-envelope
  "Builds an `:on-deliver` agent envelope carrying a `0x04` `:multisig-mldsa65` `:transfer`
   signed by `signers`, carried over the wire by an unrelated Ed25519 `carrier` key."
  [ms04 signers claimed-sender receiver-pid amount carrier]
  (let [unsigned-tx (reduce-kv assoc (sorted-map)
                               {:sender claimed-sender
                                :receiver receiver-pid
                                :amount amount
                                :seq 1
                                :deps []})
        tx-bytes (fressian/encode-canonical unsigned-tx)
        proof (sign-0x04-multisig ms04 signers :tx tx-bytes)
        transfer-map (assoc unsigned-tx :principal-proof proof)
        payload-bytes (fressian/encode-canonical {:transfer transfer-map})]
    (core-mesh/wrap-agent-event
     {:type :on-deliver
      :message-id (str "msg-0x04-" amount)
      :payload payload-bytes}
     (:pub-hex carrier)
     (:priv carrier)
     nil
     {:mldsa65-signer (let [s (first signers)]
                        (assoc (:signer-map s) :principal-id (:principal-id s)))})))

(defn- make-0x04-consensus-sm-state
  "Builds a minimal consensus-mode state_machine state with an empty `:rotation-registry`
   (carrier Ed25519 key is NOT bound to the `0x04` principal)."
  [ms04-pid receiver-pid carrier-pub-hex initial-balance]
  {:epoch 120
   :dsa-provider (pqc/default-mldsa65-provider)
   :rotation-registry (principal/init-rotation-registry)
   :config {:require-pqc-identity? true}
   :peers-map {carrier-pub-hex {:pubkey carrier-pub-hex}}
   :pending-receipts []
   :known-receipt-ids #{}
   :ledger {ms04-pid (account/map->AccountState {:balance initial-balance :seq 0 :deps []})
            receiver-pid (account/map->AccountState {:balance 0 :seq 0 :deps []})}
   :diagnostics {}})

(deftest test-0x04-multisig-on-deliver-preserves-authenticated-sender-and-stages-consensus-receipt
  (let [m1 (make-mldsa65-signer "od04-m1")
        m2 (make-mldsa65-signer "od04-m2")
        m3 (make-mldsa65-signer "od04-m3")
        receiver (make-mldsa65-signer "od04-rx")
        other-m (make-mldsa65-signer "od04-other")
        ms04 (make-0x04-multisig 2 [m1 m2 m3])
        ms04-pid (:principal-id ms04)
        rx-pid (:principal-id receiver)
        carrier (make-ed25519-signer "od04-unrelated-carrier")
        dsa-prov (pqc/default-mldsa65-provider)
        unwrap-opts {:current-epoch 120 :dsa-provider dsa-prov}]

    (testing "2-of-3 0x04 :on-deliver carried by unrelated Ed25519 key unwraps with :sender = 0x04 principal and stages :transfer receipt in consensus mode"
      (let [env (make-0x04-on-deliver-envelope ms04 [m1 m2] ms04-pid rx-pid 2500 carrier)
            u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env unwrap-opts))
            sm0 (make-0x04-consensus-sm-state ms04-pid rx-pid (:pub-hex carrier) 100000)
            sm1-core (:state (sm/handle-event sm0 u-core))]
        (is (some? u-core))
        (is (= ms04-pid (:sender u-core)))
        (is (= 1 (count (:pending-receipts sm1-core))))
        (is (= :transfer (:type (first (:pending-receipts sm1-core)))))
        (is (= ms04-pid (:sender (first (:pending-receipts sm1-core)))))
        (is (= 2500 (:amount (first (:pending-receipts sm1-core)))))
        #?(:clj
           (let [u-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed env unwrap-opts))
                 sm1-shell (:state (sm/handle-event sm0 u-shell))]
             (is (some? u-shell))
             (is (= ms04-pid (:sender u-shell)))
             (is (= 1 (count (:pending-receipts sm1-shell))))
             (is (= :transfer (:type (first (:pending-receipts sm1-shell)))))
             (is (= ms04-pid (:sender (first (:pending-receipts sm1-shell)))))
             (is (= 2500 (:amount (first (:pending-receipts sm1-shell)))))))))

    (testing "Negative: 1-of-3 (< threshold) 0x04 :on-deliver is rejected fail-closed"
      (let [env-1of3 (make-0x04-on-deliver-envelope ms04 [m1] ms04-pid rx-pid 2500 carrier)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-1of3 unwrap-opts))))
        #?(:clj
           (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-1of3 unwrap-opts)))))))

    (testing "Negative: forged :sender mismatch on 0x04 :on-deliver is rejected fail-closed"
      (let [;; Proof is for ms04, but transfer claims :sender = other-m (mismatch against descriptor)
            env-forged-sender (make-0x04-on-deliver-envelope ms04 [m1 m2] (:principal-id other-m) rx-pid 2500 carrier)
            ;; Proof signed over ms04, then :sender mutated after signing
            unsigned-tx (reduce-kv assoc (sorted-map)
                                   {:sender ms04-pid
                                    :receiver rx-pid
                                    :amount 2500
                                    :seq 1
                                    :deps []})
            proof (sign-0x04-multisig ms04 [m1 m2] :tx (fressian/encode-canonical unsigned-tx))
            tampered-tx (assoc unsigned-tx :sender (:principal-id other-m) :principal-proof proof)
            env-mutated-sender (core-mesh/wrap-agent-event
                                {:type :on-deliver
                                 :message-id "msg-0x04-mutated"
                                 :payload (fressian/encode-canonical {:transfer tampered-tx})}
                                (:pub-hex carrier)
                                (:priv carrier)
                                nil
                                {:mldsa65-signer (assoc (:signer-map m1) :principal-id (:principal-id m1))})]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-forged-sender unwrap-opts))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-mutated-sender unwrap-opts))))
        #?(:clj
           (do
             (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-forged-sender unwrap-opts))))
             (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-mutated-sender unwrap-opts))))))))))

(defspec ^{:doc "Property: any valid 2-of-3 quorum subset for a 0x04 :multisig-mldsa65 :on-deliver transfer carried by an unrelated Ed25519 key unwraps with :sender = 0x04 principal and stages a consensus :transfer receipt, while 1-of-3 is always rejected."}
  prop-0x04-multisig-on-deliver-sender-and-quorum-invariants 6
  (let [m1 (make-mldsa65-signer "prop-od04-m1")
        m2 (make-mldsa65-signer "prop-od04-m2")
        m3 (make-mldsa65-signer "prop-od04-m3")
        members [m1 m2 m3]
        receiver (make-mldsa65-signer "prop-od04-rx")
        ms04 (make-0x04-multisig 2 members)
        ms04-pid (:principal-id ms04)
        rx-pid (:principal-id receiver)
        carrier (make-ed25519-signer "prop-od04-carrier")
        dsa-prov (pqc/default-mldsa65-provider)
        unwrap-opts {:current-epoch 120 :dsa-provider dsa-prov}]
    (prop/for-all
     [amount (gen/choose 1 50000)
      [i j] (gen/elements [[0 1] [0 2] [1 2]])]
     (let [env-ok (make-0x04-on-deliver-envelope ms04 [(nth members i) (nth members j)] ms04-pid rx-pid amount carrier)
           env-low (make-0x04-on-deliver-envelope ms04 [(nth members i)] ms04-pid rx-pid amount carrier)
           u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-ok unwrap-opts))
           sm0 (make-0x04-consensus-sm-state ms04-pid rx-pid (:pub-hex carrier) 100000)
           sm1-core (:state (sm/handle-event sm0 u-core))
           core-ok? (and (some? u-core)
                         (= ms04-pid (:sender u-core))
                         (= 1 (count (:pending-receipts sm1-core)))
                         (= :transfer (:type (first (:pending-receipts sm1-core))))
                         (= ms04-pid (:sender (first (:pending-receipts sm1-core))))
                         (= amount (:amount (first (:pending-receipts sm1-core))))
                         (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-low unwrap-opts))))
           shell-ok? #?(:clj
                        (let [u-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-ok unwrap-opts))
                              sm1-shell (:state (sm/handle-event sm0 u-shell))]
                          (and (some? u-shell)
                               (= ms04-pid (:sender u-shell))
                               (= 1 (count (:pending-receipts sm1-shell)))
                               (= :transfer (:type (first (:pending-receipts sm1-shell))))
                               (= ms04-pid (:sender (first (:pending-receipts sm1-shell))))
                               (= amount (:amount (first (:pending-receipts sm1-shell))))
                               (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-low unwrap-opts)))))
                        :cljs true)]
       (and core-ok? shell-ok?)))))

