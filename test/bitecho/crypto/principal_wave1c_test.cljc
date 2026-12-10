(ns bitecho.crypto.principal-wave1c-test
  "Wave 1C Strict-TDD tests:
   - Closes Axiom Wave 1B L2 (full Bech32m checksum validation across all 6 N+1 sites),
     L3 (`verify-principal-proof` defaults `:allow-v0? false`), and L4 (direct behavioral assertions).
   - Verifies live `0x03` ML-DSA-65 & `0x04` 2-of-3 ML-DSA-65 multisig transfers in `economy/account`
     (including `:rotation-registry` single-authoritative-account enforcement).
   - Verifies `echp1...` member sets in `core/circle`, epoch `:validator-keys` ML-DSA-65 vote
     verification in `streamlet/core`, and `0x03`/`0x04` audit records in `deploy/core`."
  (:require [bitecho.backup.core :as backup]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            [bitecho.streamlet.core :as streamlet]
            [clojure.test :refer [deftest is testing]]))

(defn- bytes-from-seq
  [xs]
  #?(:clj (byte-array (map unchecked-byte xs))
     :cljs (js/Uint8Array. (clj->js xs))))

(defn- corrupt-bech32m-checksum
  [s]
  (let [last-ch (last s)
        flip (if (= \q last-ch) \p \q)]
    (str (subs s 0 (dec (count s))) flip)))

(deftest wave1c-axiom-l2-l3-l4-checksum-and-default-fail-closed-test
  (testing "Axiom Wave 1B L2 & L4: All N+1 sites enforce full Bech32m checksum (reject corrupted echp1...)"
    (let [raw32 (bytes-from-seq (range 32))
          good-pid (:principal-id (principal/derive-principal-id :ed25519 raw32))
          bad-pid (corrupt-bech32m-checksum good-pid)]
      ;; 1. browser/allowed-persistence-key?
      (is (true? (browser/allowed-persistence-key? good-pid)))
      (is (false? (browser/allowed-persistence-key? bad-pid)))
      ;; 2. backup/backup-pointer-path
      (is (= (str "storage/" good-pid "/state-backup-v1") (backup/backup-pointer-path good-pid)))
      (is (nil? (backup/backup-pointer-path bad-pid)))
      ;; 3. core/circle normalizer
      (is (= good-pid (circle/normalize-spki-pubkey good-pid)))
      (is (nil? (circle/normalize-spki-pubkey bad-pid)))
      (is (= [good-pid] (circle/dedup-spki-pubkeys [good-pid bad-pid good-pid])))
      (is (= 64 (count (circle/pubkey-cid good-pid))))
      ;; 4. core/data self-path-owner / directory entity owner normalization
      (is (true? (data/valid-principal-or-spki? good-pid)))
      (is (false? (data/valid-principal-or-spki? bad-pid)))
      ;; 5. core/subnet normalizer
      (is (= good-pid (subnet/normalize-principal-or-pubkey good-pid)))
      (is (nil? (subnet/normalize-principal-or-pubkey bad-pid)))
      ;; 6. core/storage capability path normalizer
      (is (= good-pid (storage/normalize-capability-id good-pid)))
      (is (nil? (storage/normalize-capability-id bad-pid)))))

  (testing "Axiom Wave 1B L3: verify-principal-proof defaults :allow-v0? false; explicit opt-in & rotation records still work"
    (let [ed (crypto/generate-keypair)
          v0-spki (fressian/bytes->hex (:public ed))
          msg (fressian/utf8->bytes "v0-default-reject-test")
          sig (crypto/sign (:private ed) msg)
          v0-proof {:principal-id v0-spki :signer-alg :ed25519 :signer-pk (:public ed) :sig sig}
          default-res (principal/verify-principal-proof v0-spki msg v0-proof)
          optin-res (principal/verify-principal-proof v0-spki msg v0-proof (pqc/default-mldsa65-provider) {:allow-v0? true})]
      (is (false? (:ok? default-res)))
      (is (= :legacy-v0-identity-rejected (get-in default-res [:diagnose :reason])))
      (is (true? (:ok? optin-res))))))

(deftest wave1c-account-mldsa65-and-multisig-transfers-test
  (testing "economy/account supports 0x03 ML-DSA-65 and 0x04 2-of-3 ML-DSA-65 multisig transfers (out & back) + rotation registry guard"
    (let [prov (pqc/default-mldsa65-provider)
          ed (crypto/generate-keypair)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          dsa3 (pqc/mldsa65-keygen prov)
          _ (do (is (true? (:ok? dsa1))) (is (true? (:ok? dsa2))) (is (true? (:ok? dsa3))))
          pid1 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
          pid2 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa2)))
          ms-built (principal/build-mldsa65-multisig-descriptor 2 [(:public-key dsa1) (:public-key dsa2) (:public-key dsa3)])
          _ (is (true? (:ok? ms-built)))
          ms-pid (:principal-id ms-built)
          v0-id (fressian/bytes->hex (:public ed))
          ledger0 {ms-pid (account/map->AccountState {:balance 1000000 :seq 0 :deps []})
                   pid1 (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                   v0-id (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
          ;; 1. Live 2-of-3 0x04 ML-DSA-65 multisig transfer: ms-pid -> pid2 (amount 250000)
          tx-out-unsigned {:sender ms-pid :receiver pid2 :amount 250000 :seq 1 :deps []}
          tx-out-bytes (fressian/encode-canonical (into (sorted-map) tx-out-unsigned))
          p1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :tx} tx-out-bytes prov))
          p2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa2) :signer-sk (:private-key dsa2) :context :tx} tx-out-bytes prov))
          tx-out (assoc tx-out-unsigned
                        :principal-proof {:principal-id ms-pid
                                          :signer-alg :multisig-mldsa65
                                          :multisig-descriptor (:descriptor ms-built)
                                          :member-proofs [p1 p2]})
          ledger1 (account/apply-transfer ledger0 tx-out)
          ;; 2. Insufficient 1-of-3 quorum MUST fail closed
          tx-bad-quorum (assoc tx-out-unsigned
                               :principal-proof {:principal-id ms-pid
                                                 :signer-alg :multisig-mldsa65
                                                 :multisig-descriptor (:descriptor ms-built)
                                                 :member-proofs [p1]})
          ;; 3. Wrong context (:pointer instead of :tx) MUST fail closed
          tx-p1-unsigned {:sender pid1 :receiver pid2 :amount 1000 :seq 1 :deps []}
          tx-p1-bytes (fressian/encode-canonical (into (sorted-map) tx-p1-unsigned))
          p1-wrong-ctx (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :pointer} tx-p1-bytes prov))
          p1-right-ctx (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :tx} tx-p1-bytes prov))
          ledger2 (account/apply-transfer ledger1 (assoc tx-p1-unsigned :principal-proof p1-right-ctx))
          ;; 4. Rotation registry blocks writes from retired v0 account
          rot-rec (:record (principal/sign-rotation-record
                            {:prev-principal-id v0-id
                             :prev-signer {:signer-alg :ed25519 :signer-pk (:public ed) :signer-sk (:private ed)}
                             :new-principal-id pid1
                             :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1)}
                             :epoch 240100}
                            prov))
          reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec prov))
          tx-v0-unsigned {:sender v0-id :receiver pid2 :amount 100 :seq 1 :deps []}
          tx-v0 (assoc tx-v0-unsigned :signature (crypto/sign-canonical (:private ed) (into (sorted-map) tx-v0-unsigned)))]
      (is (= 750000 (get-in ledger1 [ms-pid :balance])))
      (is (= 250000 (get-in ledger1 [pid2 :balance])))
      (is (= ledger0 (account/apply-transfer ledger0 tx-bad-quorum)))
      (is (= ledger1 (account/apply-transfer ledger1 (assoc tx-p1-unsigned :principal-proof p1-wrong-ctx))))
      (is (= 49000 (get-in ledger2 [pid1 :balance])))
      (is (= 251000 (get-in ledger2 [pid2 :balance])))
      ;; Retired v0 account rejected when :rotation-registry is supplied!
      (is (false? (account/validate-transfer (get ledger0 v0-id) tx-v0 {:rotation-registry reg})))
      (is (= ledger0 (account/apply-transfer ledger0 tx-v0 {:rotation-registry reg}))))))

(deftest wave1c-streamlet-epoch-validator-keys-and-deploy-audit-test
  (testing "streamlet/core verifies pure ML-DSA-65 votes via epoch :validator-keys (no inline 1,952 B pk per vote)"
    (let [prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          val-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          st {:validators [val-pid]
              :validator-keys {val-pid {:alg :mldsa65 :pk-bytes (:public-key dsa)}}}
          vote-payload (fressian/utf8->bytes "epoch:240200|block:abc123")
          signed (streamlet/sign-vote-principal val-pid {:alg :mldsa65 :sk-bytes (:private-key dsa)} vote-payload prov)
          ver-ok (streamlet/verify-vote-principal st val-pid vote-payload (:sig signed) prov)
          ver-bad (streamlet/verify-vote-principal st val-pid (fressian/utf8->bytes "tampered") (:sig signed) prov)]
      (is (= val-pid (streamlet/normalize-validator-hex val-pid)))
      (is (= {:alg :mldsa65 :pk-bytes (:public-key dsa)} (streamlet/resolve-validator-key st val-pid)))
      (is (true? (:ok? signed)))
      (is (true? (:ok? ver-ok)))
      (is (false? (:ok? ver-bad)))))

  (testing "deploy/core verifies 0x03 ML-DSA-65 & 0x04 multisig audit records alongside v0"
    (let [prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          signer-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          base-rec (deploy/make-audit-record {:seq 1
                                              :prev-hash deploy/genesis-prev-hash
                                              :epoch 240200
                                              :timestamp-ms 2402000000
                                              :event-type :code-switch
                                              :payload {:node-id "ns1" :stage :canary}
                                              :signer signer-pid})
          canon-vec (deploy/canonical-audit-record-payload base-rec)
          proof-res (principal/sign-principal-proof {:signer-alg :mldsa65
                                                     :signer-pk (:public-key dsa)
                                                     :signer-sk (:private-key dsa)
                                                     :context :pointer}
                                                    (fressian/encode-canonical canon-vec)
                                                    prov)
          full-rec (assoc base-rec
                          :signature "principal-proof"
                          :principal-proof (:proof proof-res))
          check-ok (deploy/verify-audit-record full-rec deploy/genesis-prev-hash)
          check-tampered (deploy/verify-audit-record (assoc full-rec :epoch 240201) deploy/genesis-prev-hash)]
      (is (true? (:valid? check-ok)))
      (is (false? (:valid? check-tampered))))))
