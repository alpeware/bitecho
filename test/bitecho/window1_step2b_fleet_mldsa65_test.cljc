(ns bitecho.window1-step2b-fleet-mldsa65-test
  "Step 3 Ceremony Window 1 Step 2b TDD suite (Rules 1, 2, 5, 6):
   1. Pure idempotent `kp/provision-keystore-mldsa65` preserving DTLS/ICE metadata & fail-closed on corrupt seed/wrong passphrase.
   2. 6-node (`quorum=4`) rolling-upgrade dual verification (Ed25519 + ML-DSA-65 `:principal-proof` mid-roll, zero committee stall)
      and post-roll strict `--require-pqc-validator-qc` fail-closed rejection of classical-only votes, blocks, and checkpoint QCs.
   3. Hex `:validator-keys` normalization, `core-mesh/build-initial-node-state` / `rebind-restored-state` wiring,
      and `strip-unserializable-state` private-key scrubbing.
   4. Rule 6 flag inventory & `/statusz` `security_flags` (`require_pqc_validator_qc`, `validator_pqc_qc_ready`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-deterministic-bytes-32
  [seed-str]
  (crypto/sha256 (fressian/utf8->bytes seed-str)))

(defn- make-test-validator
  [idx]
  (let [ed-seed (make-deterministic-bytes-32 (str "step2b-ed-" idx))
        ed-kp (crypto/pure-ed25519-keypair ed-seed)
        ed-pub-bytes (:public ed-kp)
        ed-priv-bytes (:private ed-kp)
        ed-pub-hex (str/lower-case (basalt/bytes->hex ed-pub-bytes))
        dsa-seed (make-deterministic-bytes-32 (str "step2b-mldsa65-" idx))
        dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))]
    {:idx idx
     :ed-seed ed-seed
     :ed-kp ed-kp
     :pubkey-hex ed-pub-hex
     :pubkey-bytes ed-pub-bytes
     :privkey-bytes ed-priv-bytes
     :mldsa65-seed dsa-seed
     :mldsa65-keypair {:public-key (:public-key dsa-kp)
                       :private-key (:private-key dsa-kp)
                       :pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
                       :principal-id pid}
     :principal-id pid
     :kdesc {:alg :mldsa65
             :principal-id pid
             :pk-bytes (:public-key dsa-kp)}}))

;; =============================================================================
;; 1. Idempotent ML-DSA-65 Provisioning into Encrypted Keystore
;; =============================================================================

(defspec ^{:doc "Provisioning ML-DSA-65 into an encrypted keystore is idempotent, preserves DTLS/ICE metadata, and never derives from Ed25519."}
  prop-provision-keystore-mldsa65-idempotent-and-preserves-metadata 6
  (prop/for-all [label (gen/not-empty gen/string-alphanumeric)
                 ufrag (gen/not-empty gen/string-alphanumeric)
                 pwd (gen/not-empty gen/string-alphanumeric)]
                (let [ed-seed (make-deterministic-bytes-32 (str "ks-ed-" label))
                      dsa-seed (make-deterministic-bytes-32 (str "ks-dsa-" label))
                      ed-kp (crypto/pure-ed25519-keypair ed-seed)
                      pk-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
                      passphrase (str "pw-" label)
                      orig-meta {:cert-pem (str "CERT-" label)
                                 :key-pem (str "KEY-" label)
                                 :fingerprint (str "AA:BB:" label)
                                 :ice-creds {:ufrag ufrag :pwd pwd}}
                      ks0 (kp/seal-keystore-edn {:pubkey pk-hex
                                                 :seed-bytes ed-seed
                                                 :passphrase passphrase
                                                 :created-ms 1700000000000
                                                 :metadata orig-meta})
                      r1 (kp/provision-keystore-mldsa65 {:keystore-map ks0
                                                         :passphrase passphrase
                                                         :mldsa65-seed-bytes dsa-seed
                                                         :now-ms 1700000001000})
                      r2 (kp/provision-keystore-mldsa65 {:keystore-map (:keystore-map r1)
                                                         :passphrase passphrase
                                                         :now-ms 1700000002000})
                      opened (kp/open-keystore-edn (:keystore-map r1) passphrase)
                      dsa-open (kp/open-keystore-mldsa65 opened)]
                  (and (:ok? r1)
                       (true? (:modified? r1))
                       (false? (:already-provisioned? r1))
                       (= "mldsa65" (:sig-alg r1))
                       (str/starts-with? (str (:principal-id r1)) "echp1")
                       (= (* 2 pqc/mldsa65-pk-bytes) (count (:mldsa65-pubkey-hex r1)))
                       ;; Second call is a strict no-op
                       (:ok? r2)
                       (false? (:modified? r2))
                       (true? (:already-provisioned? r2))
                       (= (:principal-id r1) (:principal-id r2))
                       (= (:mldsa65-pubkey-hex r1) (:mldsa65-pubkey-hex r2))
                       (= (:keystore-map r1) (:keystore-map r2))
                       ;; Metadata preserved + round-trip verified
                       (:ok? opened)
                       (= (:cert-pem orig-meta) (get-in opened [:metadata :cert-pem]))
                       (= (:key-pem orig-meta) (get-in opened [:metadata :key-pem]))
                       (= (:fingerprint orig-meta) (get-in opened [:metadata :fingerprint]))
                       (= (:ice-creds orig-meta) (get-in opened [:metadata :ice-creds]))
                       (:ok? dsa-open)
                       (:present? dsa-open)
                       (= (:principal-id r1) (:principal-id dsa-open))))))

(deftest test-provision-keystore-mldsa65-fail-closed-guards
  (testing "wrong passphrase and corrupt existing mldsa65 seed fail closed without overwriting"
    (let [ed-seed (make-deterministic-bytes-32 "fail-closed-ed")
          ed-kp (crypto/pure-ed25519-keypair ed-seed)
          pk-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
          ks-good (kp/seal-keystore-edn {:pubkey pk-hex
                                         :seed-bytes ed-seed
                                         :passphrase "correct-pw"
                                         :created-ms 1700000000000})
          bad-pw (kp/provision-keystore-mldsa65 {:keystore-map ks-good
                                                 :passphrase "wrong-pw"})
          ks-corrupt (kp/seal-keystore-edn {:pubkey pk-hex
                                            :seed-bytes ed-seed
                                            :passphrase "correct-pw"
                                            :created-ms 1700000000000
                                            :metadata {:mldsa65-seed-hex "deadbeef"}})
          corrupt-res (kp/provision-keystore-mldsa65 {:keystore-map ks-corrupt
                                                      :passphrase "correct-pw"})]
      (is (false? (:ok? bad-pw)))
      (is (= :invalid-passphrase-or-corrupt (:error bad-pw)))
      (is (map? (:diagnose bad-pw)))
      (is (false? (:ok? corrupt-res)))
      (is (= :invalid-mldsa65-seed (:error corrupt-res)))
      (is (map? (:diagnose corrupt-res))))))

;; =============================================================================
;; 2. 6-Node Rolling-Upgrade Dual Signing/Verification + Strict PQC-QC Gate
;; =============================================================================

(deftest test-6-node-rolling-upgrade-and-strict-pqc-validator-qc
  (let [vals6 (mapv make-test-validator (range 6))
        val-pks (mapv :pubkey-hex vals6)
        peers-map (into {} (map (fn [v] [(:pubkey-hex v) (:pubkey-bytes v)]) vals6))
        ;; Config-style hex validator-keys (simulating config.edn paste from provision-mldsa65)
        hex-validator-keys (into {}
                                 (map (fn [v]
                                        [(:pubkey-hex v)
                                         {:alg :mldsa65
                                          :principal-id (:principal-id v)
                                          :pk-hex (get-in v [:mldsa65-keypair :pk-hex])}]))
                                 vals6)
        norm-validator-keys (sm/normalize-validator-keys hex-validator-keys)
        v0 (nth vals6 0)
        v1 (nth vals6 1)]
    (testing "normalize-validator-keys converts hex :pk-hex into byte-array :pk-bytes"
      (is (= 6 (count norm-validator-keys)))
      (is (fressian/bytes? (get-in norm-validator-keys [(:pubkey-hex v0) :pk-bytes])))
      (is (= pqc/mldsa65-pk-bytes (fressian/count-bytes (get-in norm-validator-keys [(:pubkey-hex v0) :pk-bytes])))))

    (testing "Rolling-upgrade proposals & votes: upgraded node emits Ed25519 + ML-DSA-65 :principal-proof"
      (let [upgraded-state {:node-pubkey (:pubkey-hex v0)
                            :head-hash "genesis"
                            :mempool []
                            :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
                            :mldsa65-keypair (:mldsa65-keypair v0)
                            :validator-keys norm-validator-keys
                            :notarized-blocks #{}
                            :blocks {}
                            :block-depths {"genesis" 0}
                            :voted-epochs #{}}
            legacy-state {:node-pubkey (:pubkey-hex v1)
                          :head-hash "genesis"
                          :mempool []
                          :keypair {:public (:pubkey-bytes v1) :private (:privkey-bytes v1)}
                          :notarized-blocks #{}
                          :blocks {}
                          :block-depths {"genesis" 0}
                          :voted-epochs #{}}
            pqc-block (streamlet/propose-block upgraded-state 1)
            legacy-block (streamlet/propose-block legacy-state 1)
            pqc-vote (streamlet/cast-vote upgraded-state pqc-block)
            legacy-vote (streamlet/cast-vote legacy-state pqc-block)]
        (is (map? (:principal-proof pqc-block)) "upgraded proposer attaches ML-DSA-65 :principal-proof")
        (is (nil? (:principal-proof legacy-block)) "legacy proposer emits classical-only block")
        (is (map? (:principal-proof pqc-vote)) "upgraded voter attaches ML-DSA-65 :principal-proof")
        (is (nil? (:principal-proof legacy-vote)) "legacy voter emits classical-only vote")

        ;; Mid-roll (rolling upgrade, require-pqc-validator-qc? false):
        ;; Un-upgraded verifier (no validator-keys) accepts upgraded block & vote via Ed25519
        (is (true? (streamlet/verify-block-signature pqc-block (:pubkey-bytes v0) nil)))
        (is (true? (streamlet/verify-vote-signature pqc-vote (:pubkey-bytes v0) nil)))
        ;; Upgraded verifier (with validator-keys, non-strict) accepts BOTH upgraded & legacy
        (is (true? (streamlet/verify-block-signature pqc-block (:pubkey-bytes v0)
                                                     {:validator-keys norm-validator-keys})))
        (is (true? (streamlet/verify-block-signature legacy-block (:pubkey-bytes v1)
                                                     {:validator-keys norm-validator-keys})))
        (is (true? (streamlet/verify-vote-signature pqc-vote (:pubkey-bytes v0)
                                                    {:validator-keys norm-validator-keys})))
        (is (true? (streamlet/verify-vote-signature legacy-vote (:pubkey-bytes v1)
                                                    {:validator-keys norm-validator-keys})))

        ;; Tampered :principal-proof MUST fail closed even in non-strict rolling mode!
        (let [tampered-vote (assoc-in pqc-vote [:principal-proof :sig] (crypto/random-bytes 3309))
              tampered-block (assoc-in pqc-block [:principal-proof :sig] (crypto/random-bytes 3309))]
          (is (false? (streamlet/verify-vote-signature tampered-vote (:pubkey-bytes v0)
                                                       {:validator-keys norm-validator-keys})))
          (is (false? (streamlet/verify-block-signature tampered-block (:pubkey-bytes v0)
                                                        {:validator-keys norm-validator-keys}))))

        ;; Post-roll strict enforcement (:require-pqc-validator-qc? true):
        (let [strict-opts {:validator-keys norm-validator-keys
                           :require-pqc-validator-qc? true}]
          (is (true? (streamlet/verify-block-signature pqc-block (:pubkey-bytes v0) strict-opts)))
          (is (true? (streamlet/verify-vote-signature pqc-vote (:pubkey-bytes v0) strict-opts)))
          (is (false? (streamlet/verify-block-signature legacy-block (:pubkey-bytes v1) strict-opts))
              "Strict PQC validator QC must reject classical-only block")
          (is (false? (streamlet/verify-vote-signature legacy-vote (:pubkey-bytes v1) strict-opts))
              "Strict PQC validator QC must reject classical-only vote"))))

    (testing "Checkpoint QC: 6-node rolling mix passes non-strict; strict requires >=4 ML-DSA-65 :principal-proofs"
      (let [sorted-pks (vec (sort val-pks))
            leader-for (fn [ep]
                         (let [lpk (nth sorted-pks (mod ep (count sorted-pks)))]
                           (first (filter #(= lpk (:pubkey-hex %)) vals6))))
            l10 (leader-for 10)
            proposer-state {:node-pubkey (:pubkey-hex l10)
                            :head-hash "genesis"
                            :mempool []
                            :keypair {:public (:pubkey-bytes l10) :private (:privkey-bytes l10)}
                            :mldsa65-keypair (:mldsa65-keypair l10)}
            fin-block (streamlet/propose-block proposer-state 10)
            b-hash (streamlet/hash-block fin-block)
            base-state (-> (sm/init-state [] (:pubkey-hex v0)
                                          (merge config/default-config
                                                 {:validators val-pks
                                                  :validator-keys hex-validator-keys}))
                           (assoc :validators val-pks
                                  :peers-map peers-map
                                  :node-private-key (:privkey-bytes v0)
                                  :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
                                  :mldsa65-keypair (:mldsa65-keypair v0)
                                  :last-executed-finalized-epoch 10
                                  :latest-finalized-block-hash b-hash
                                  :blocks {b-hash fin-block}
                                  :block-depths {b-hash 10}))
            snap0 (sm/build-checkpoint-snapshot base-state)
            digest (:state-digest snap0)
            ;; Build 4 upgraded attestations (v0..v3) and 4 legacy-only attestations (v0..v3)
            pqc-atts (mapv (fn [v]
                             (sm/sign-checkpoint-attestation-principal
                              (:privkey-bytes v) (:pubkey-hex v) (:mldsa65-keypair v) 10 b-hash digest))
                           (take 4 vals6))
            legacy-atts (mapv (fn [v]
                                (sm/sign-checkpoint-attestation
                                 (:privkey-bytes v) (:pubkey-hex v) 10 b-hash digest))
                              (take 4 vals6))
            mixed-atts (into (vec (take 2 pqc-atts)) (drop 2 legacy-atts))
            ;; H1 regression: non-empty :notarization-proofs (both dual-signed PQC and legacy Ed25519 votes)
            ;; under populated Ed25519-keyed :validator-keys
            pqc-vote-proofs (mapv (fn [v]
                                    (let [vst {:node-pubkey (:pubkey-hex v)
                                               :head-hash "genesis"
                                               :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                               :mldsa65-keypair (:mldsa65-keypair v)
                                               :notarized-blocks #{}
                                               :blocks {}
                                               :block-depths {"genesis" 0}
                                               :voted-epochs #{}}]
                                      (assoc (streamlet/cast-vote vst fin-block) :voter (:pubkey-hex v))))
                                  (take 4 vals6))
            legacy-vote-proofs (mapv (fn [v]
                                       (let [vst {:node-pubkey (:pubkey-hex v)
                                                  :head-hash "genesis"
                                                  :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                                  :notarized-blocks #{}
                                                  :blocks {}
                                                  :block-depths {"genesis" 0}
                                                  :voted-epochs #{}}]
                                         (assoc (streamlet/cast-vote vst fin-block) :voter (:pubkey-hex v))))
                                     (take 4 vals6))
            snap-pqc (assoc snap0 :checkpoint-qc pqc-atts :notarization-proofs pqc-vote-proofs)
            snap-mixed (assoc snap0 :checkpoint-qc mixed-atts :notarization-proofs legacy-vote-proofs)
            snap-legacy (assoc snap0 :checkpoint-qc legacy-atts :notarization-proofs legacy-vote-proofs)
            snap-pqc-qc-with-legacy-proofs (assoc snap0 :checkpoint-qc pqc-atts :notarization-proofs legacy-vote-proofs)
            strict-state (assoc base-state :require-pqc-validator-qc? true)]
        ;; build-checkpoint-snapshot automatically attached v0's :principal-proof
        (is (= 1 (count (:checkpoint-qc snap0))))
        (is (map? (:principal-proof (first (:checkpoint-qc snap0)))))
        ;; Non-strict rolling mode accepts pqc, mixed, and legacy 4-of-6 QCs WITH non-empty :notarization-proofs
        (is (true? (sm/verify-checkpoint-qc? base-state snap-pqc)))
        (is (true? (sm/verify-checkpoint-qc? base-state snap-mixed)))
        (is (true? (sm/verify-checkpoint-qc? base-state snap-legacy)))
        ;; Strict mode accepts 4-of-6 ML-DSA-65 QC + PQC :notarization-proofs, rejects mixed, legacy, and legacy :notarization-proofs
        (is (true? (sm/verify-checkpoint-qc? strict-state snap-pqc)))
        (is (false? (sm/verify-checkpoint-qc? strict-state snap-mixed)))
        (is (false? (sm/verify-checkpoint-qc? strict-state snap-legacy)))
        (is (false? (sm/verify-checkpoint-qc? strict-state snap-pqc-qc-with-legacy-proofs))
            "Strict PQC validator QC must also enforce ML-DSA-65 :principal-proof on :notarization-proofs")

        ;; H1 regression: ancestor-quorum & F-EPOCH-1 out-of-horizon ancestor-sync under populated Ed25519-keyed :validator-keys
        (let [pqc-votes-map (into {} (map (fn [v] [(:voter v) v]) pqc-vote-proofs))
              leg-votes-map (into {} (map (fn [v] [(:voter v) v]) legacy-vote-proofs))
              st-rolling (assoc base-state :epoch 1)
              st-strict (assoc strict-state :epoch 1)
              ;; 1. verify-ancestor-quorum (in-horizon)
              q-pqc-roll (streamlet/verify-ancestor-quorum st-rolling {:block fin-block :votes pqc-votes-map})
              q-leg-roll (streamlet/verify-ancestor-quorum st-rolling {:block fin-block :votes leg-votes-map})
              q-pqc-strict (streamlet/verify-ancestor-quorum st-strict {:block fin-block :votes pqc-votes-map})
              q-leg-strict (streamlet/verify-ancestor-quorum st-strict {:block fin-block :votes leg-votes-map})
              ;; 2. F-EPOCH-1 valid-quorum-ancestor-epoch via out-of-horizon :receive-propose
              l200 (leader-for 200)
              far-proposer-state {:node-pubkey (:pubkey-hex l200)
                                  :head-hash "genesis"
                                  :mempool []
                                  :keypair {:public (:pubkey-bytes l200) :private (:privkey-bytes l200)}
                                  :mldsa65-keypair (:mldsa65-keypair l200)}
              far-block (streamlet/propose-block far-proposer-state 200)
              far-pqc-votes (mapv (fn [v]
                                    (let [vst {:node-pubkey (:pubkey-hex v)
                                               :head-hash "genesis"
                                               :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                               :mldsa65-keypair (:mldsa65-keypair v)
                                               :notarized-blocks #{}
                                               :blocks {}
                                               :block-depths {"genesis" 0}
                                               :voted-epochs #{}}]
                                      (assoc (streamlet/cast-vote vst far-block) :voter (:pubkey-hex v))))
                                  (take 4 vals6))
              far-leg-votes (mapv (fn [v]
                                    (let [vst {:node-pubkey (:pubkey-hex v)
                                               :head-hash "genesis"
                                               :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                               :notarized-blocks #{}
                                               :blocks {}
                                               :block-depths {"genesis" 0}
                                               :voted-epochs #{}}]
                                      (assoc (streamlet/cast-vote vst far-block) :voter (:pubkey-hex v))))
                                  (take 4 vals6))
              ev-far-pqc {:type :receive-propose
                          :sender (:pubkey-hex l200)
                          :block far-block
                          :ancestors [{:block far-block :votes far-pqc-votes}]}
              ev-far-leg {:type :receive-propose
                          :sender (:pubkey-hex l200)
                          :block far-block
                          :ancestors [{:block far-block :votes far-leg-votes}]}
              res-pqc-roll (streamlet/handle-streamlet-event st-rolling ev-far-pqc)
              res-leg-roll (streamlet/handle-streamlet-event st-rolling ev-far-leg)
              res-pqc-strict (streamlet/handle-streamlet-event st-strict ev-far-pqc)
              res-leg-strict (streamlet/handle-streamlet-event st-strict ev-far-leg)]
          (is (true? (:valid? q-pqc-roll)))
          (is (true? (:valid? q-leg-roll)))
          (is (true? (:valid? q-pqc-strict)))
          (is (false? (:valid? q-leg-strict)))
          (is (= 200 (get-in res-pqc-roll [:state :epoch]))
              "F-EPOCH-1 rolling ancestor-sync must accept PQC dual-signed quorum votes under populated :validator-keys")
          (is (= 200 (get-in res-leg-roll [:state :epoch]))
              "F-EPOCH-1 rolling ancestor-sync must accept legacy Ed25519 quorum votes under populated :validator-keys")
          (is (= 200 (get-in res-pqc-strict [:state :epoch]))
              "F-EPOCH-1 strict ancestor-sync must accept PQC dual-signed quorum votes")
          (is (= 1 (get-in res-leg-strict [:state :epoch]))
              "F-EPOCH-1 strict ancestor-sync must reject classical-only quorum votes"))))))

;; =============================================================================
;; 3. Core Mesh State Wiring & Snapshot Private-Key Scrubbing
;; =============================================================================

(deftest test-core-mesh-mldsa65-wiring-and-snapshot-scrub
  (let [v0 (make-test-validator 0)
        cfg {:node/id :node1
             :network :devnet
             :require-pqc-validator-qc? true
             :validator-keys {(:pubkey-hex v0)
                              {:alg :mldsa65
                               :principal-id (:principal-id v0)
                               :pk-hex (get-in v0 [:mldsa65-keypair :pk-hex])}}
             :cluster {:nodes {:node1 {:pubkey (:pubkey-hex v0) :ip "127.0.0.1" :port 9001}}}}
        ident {:node-id :node1
               :pubkey-hex (:pubkey-hex v0)
               :pubkey-bytes (:pubkey-bytes v0)
               :privkey-bytes (:privkey-bytes v0)
               :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
               :mldsa65-keypair (:mldsa65-keypair v0)
               :principal-id (:principal-id v0)
               :sig-alg "mldsa65"}
        st0 (core-mesh/build-initial-node-state cfg ident)
        stripped (core-mesh/strip-unserializable-state st0)
        rebound (core-mesh/rebind-restored-state stripped cfg ident)
        ;; M2 regression: Wave B -> Wave A rollback (flag removed on restart from Wave B snapshot)
        rollback-cfg (dissoc cfg :require-pqc-validator-qc?)
        rolled-back (core-mesh/rebind-restored-state stripped rollback-cfg ident)
        ;; M1 regression: standalone validator render-statusz surfaces Step 2b readiness fields
        statusz-line (core-mesh/render-statusz rebound 5 6)
        statusz-parsed (core-mesh/parse-statusz-line statusz-line)]
    (is (= (:principal-id v0) (:principal-id st0)))
    (is (= "mldsa65" (:sig-alg st0)))
    (is (some? (:mldsa65-keypair st0)))
    (is (true? (:require-pqc-validator-qc? st0)))
    (is (fressian/bytes? (get-in st0 [:validator-keys (:pubkey-hex v0) :pk-bytes])))
    ;; Snapshot sanitizer MUST strip :mldsa65-keypair (private key material)
    (is (nil? (:mldsa65-keypair stripped))
        "strip-unserializable-state must NEVER persist :mldsa65-keypair to disk")
    ;; Rebind restores :mldsa65-keypair and :require-pqc-validator-qc?
    (is (some? (:mldsa65-keypair rebound)))
    (is (= (:principal-id v0) (:principal-id rebound)))
    (is (true? (:require-pqc-validator-qc? rebound)))
    ;; M2: Rollback overrides persisted :require-pqc-validator-qc? true -> false
    (is (false? (:require-pqc-validator-qc? rolled-back))
        "Wave B -> Wave A rollback must override persisted :require-pqc-validator-qc? true")
    (is (false? (get-in rolled-back [:config :require-pqc-validator-qc?])))
    ;; M1: Standalone render-statusz includes principal_id, sig_alg, require_pqc_validator_qc, validator_pqc_qc_ready
    (is (= (:principal-id v0) (:principal_id statusz-parsed)))
    (is (= "mldsa65" (:sig_alg statusz-parsed)))
    (is (= "true" (:require_pqc_validator_qc statusz-parsed)))
    (is (= "true" (:validator_pqc_qc_ready statusz-parsed)))))

;; =============================================================================
;; 4. Rule 6 Flag Registry & `/statusz` `security_flags` Observability
;; =============================================================================

(deftest test-step2b-flag-inventory-and-statusz-security-flags
  (testing "--require-pqc-validator-qc is registered in flag-registry and known-command-flags"
    (is (some #(= "--require-pqc-validator-qc" (:flag %)) flags/flag-registry))
    (is (contains? (set cli/known-command-flags) "--require-pqc-validator-qc")))

  (testing "build-security-flags-echo & security-flags->wire surface validator PQC-QC fields"
    (let [echo (flags/build-security-flags-echo
                {:subnet-id "devnet.bitecho.org"
                 :keystore-security-tier :encrypted-keystore-0600
                 :principal-id "echp1test"
                 :sig-alg "mldsa65"
                 :require-pqc-identity? false
                 :require-pqc? true
                 :require-pqc-validator-qc? true
                 :validator-pqc-qc-ready? true})
          wire (flags/security-flags->wire echo)]
      (is (true? (:require-pqc-validator-qc? echo)))
      (is (true? (:validator-pqc-qc-ready? echo)))
      (is (true? (get wire "require_pqc_validator_qc")))
      (is (true? (get wire "validator_pqc_qc_ready")))
      (is (true? (get wire "env2_read")))
      (is (true? (get wire "env2_emit")))
      (is (true? (get wire "env2_pin_enforce")))
      (is (= "enforcing" (get wire "env2_pin_status"))))))

;; =============================================================================
;; 5. Step 2b-Hotfix: Compact Proof + Quorum-Capped Ancestors + 224 KiB Budget
;; =============================================================================

(deftest test-step2b-hotfix-compact-proof-wire-budget-and-lag6-catchup
  (let [vals6 (mapv make-test-validator (range 6))
        val-pks (vec (sort (mapv :pubkey-hex vals6)))
        val-by-pk (into {} (map (fn [v] [(:pubkey-hex v) v]) vals6))
        peers-map (into {} (map (fn [v] [(:pubkey-hex v) (:pubkey-bytes v)]) vals6))
        hex-vks (into {}
                      (map (fn [v]
                             [(:pubkey-hex v)
                              {:alg :mldsa65
                               :principal-id (:principal-id v)
                               :pk-hex (get-in v [:mldsa65-keypair :pk-hex])}]))
                      vals6)
        norm-vks (sm/normalize-validator-keys hex-vks)
        leader-for (fn [ep] (get val-by-pk (nth val-pks (mod ep (count val-pks)))))]

    (testing "Compact validator proof omits 1,952 B :signer-pk at signing time; verifier accepts both compact and full proofs"
      (let [v0 (leader-for 1)
            st0 {:node-pubkey (:pubkey-hex v0)
                 :head-hash "genesis"
                 :mempool []
                 :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}
                 :mldsa65-keypair (:mldsa65-keypair v0)
                 :notarized-blocks #{}
                 :blocks {}
                 :block-depths {"genesis" 0}
                 :voted-epochs #{}}
            blk (streamlet/propose-block st0 1)
            vt (streamlet/cast-vote st0 blk)
            full-proof-blk (assoc-in blk [:principal-proof :signer-pk] (get-in v0 [:mldsa65-keypair :public-key]))
            wrong-pk-blk (assoc-in blk [:principal-proof :signer-pk] (get-in (leader-for 2) [:mldsa65-keypair :public-key]))
            strict-opts {:validator-keys norm-vks :require-pqc-validator-qc? true}]
        (is (nil? (get-in blk [:principal-proof :signer-pk]))
            "propose-block must emit compact :principal-proof omitting 1,952 B :signer-pk")
        (is (nil? (get-in vt [:principal-proof :signer-pk]))
            "cast-vote must emit compact :principal-proof omitting 1,952 B :signer-pk")
        (is (true? (streamlet/verify-block-signature blk (:pubkey-bytes v0) strict-opts)))
        (is (true? (streamlet/verify-vote-signature vt (:pubkey-bytes v0) strict-opts)))
        (is (true? (streamlet/verify-block-signature full-proof-blk (:pubkey-bytes v0) strict-opts))
            "Backward-compat: verifier must also accept full :principal-proof carrying matching :signer-pk")
        (is (false? (streamlet/verify-block-signature wrong-pk-blk (:pubkey-bytes v0) strict-opts))
            "Mismatched :signer-pk in full :principal-proof must fail closed")))

    (testing "6-node rolling restart lag-6 catchup: bundles >=6 compact ML-DSA-65 ancestors within 224 KiB budget (< 256 KiB SCTP)"
      (let [;; Build a 6-epoch notarized chain (epochs 1..6) where ALL 6 validators voted with ML-DSA-65
            built (reduce
                   (fn [{:keys [parent-hash blocks notarized depths vote-proofs]} ep]
                     (let [ldr (leader-for ep)
                           pst {:node-pubkey (:pubkey-hex ldr)
                                :head-hash parent-hash
                                :mempool []
                                :keypair {:public (:pubkey-bytes ldr) :private (:privkey-bytes ldr)}
                                :mldsa65-keypair (:mldsa65-keypair ldr)}
                           b (streamlet/propose-block pst ep)
                           bh (streamlet/hash-block b)
                           votes-map (into {}
                                           (map (fn [v]
                                                  (let [vst {:node-pubkey (:pubkey-hex v)
                                                             :head-hash parent-hash
                                                             :keypair {:public (:pubkey-bytes v) :private (:privkey-bytes v)}
                                                             :mldsa65-keypair (:mldsa65-keypair v)
                                                             :notarized-blocks notarized
                                                             :blocks blocks
                                                             :block-depths depths
                                                             :voted-epochs #{}}
                                                        vt (streamlet/cast-vote vst b)]
                                                    [(:pubkey-hex v) (assoc vt :voter (:pubkey-hex v))])))
                                           vals6)]
                       {:parent-hash bh
                        :blocks (assoc blocks bh b)
                        :notarized (conj notarized bh)
                        :depths (assoc depths bh ep)
                        :vote-proofs (assoc vote-proofs bh votes-map)}))
                   {:parent-hash "genesis"
                    :blocks {}
                    :notarized #{}
                    :depths {"genesis" 0}
                    :vote-proofs {}}
                   (range 1 7))
            ldr7 (leader-for 7)
            ldr7-state (-> (sm/init-state [] (:pubkey-hex ldr7)
                                          (merge config/default-config
                                                 {:validators val-pks
                                                  :validator-keys hex-vks
                                                  :require-pqc-validator-qc? true}))
                           (assoc :validators val-pks
                                  :peers-map peers-map
                                  :node-private-key (:privkey-bytes ldr7)
                                  :keypair {:public (:pubkey-bytes ldr7) :private (:privkey-bytes ldr7)}
                                  :mldsa65-keypair (:mldsa65-keypair ldr7)
                                  :epoch 6
                                  :head-hash (:parent-hash built)
                                  :blocks (:blocks built)
                                  :notarized-blocks (:notarized built)
                                  :block-depths (:depths built)
                                  :block-vote-proofs (:vote-proofs built)))
            ;; Tick leader 7 -> proposes epoch 7 with bundled ancestors 6..1
            tick-res (streamlet/handle-streamlet-event ldr7-state {:type :tick :now-ms 100000})
            propose-cmd (first (filter #(= :send-propose (:type %)) (:commands tick-res)))
            ancestors (:ancestors propose-cmd)
            wire-bytes (fressian/count-bytes (fressian/encode-canonical propose-cmd))
            ;; Lagging validator at epoch 1 (strict PQC mode, zero blocks yet) receives epoch 7 proposal + ancestors
            lag-v (leader-for 2)
            lag-state (-> (sm/init-state [] (:pubkey-hex lag-v)
                                         (merge config/default-config
                                                {:validators val-pks
                                                 :validator-keys hex-vks
                                                 :require-pqc-validator-qc? true}))
                          (assoc :validators val-pks
                                 :peers-map peers-map
                                 :node-private-key (:privkey-bytes lag-v)
                                 :keypair {:public (:pubkey-bytes lag-v) :private (:privkey-bytes lag-v)}
                                 :mldsa65-keypair (:mldsa65-keypair lag-v)
                                 :epoch 1))
            catchup-res (streamlet/handle-streamlet-event
                         lag-state
                         {:type :receive-propose
                          :sender (:pubkey-hex ldr7)
                          :block (:block propose-cmd)
                          :ancestors ancestors
                          :now-ms 100000})
            vote-cmd (first (filter #(= :send-vote (:type %)) (:commands catchup-res)))]
        (is (= 229376 streamlet/default-max-propose-wire-bytes))
        (is (= 229376 (:max-propose-wire-bytes config/default-config)))
        (is (= 6 (count ancestors))
            "All 6 compact ML-DSA-65 ancestors must fit within 224 KiB default-max-propose-wire-bytes")
        (is (every? #(= 4 (count (:votes %))) ancestors)
            "Each bundled ancestor must cap votes to quorum-threshold (4 of 6)")
        (is (<= wire-bytes streamlet/default-max-propose-wire-bytes)
            "Encoded :send-propose must stay <= 224 KiB default budget")
        (is (< wire-bytes pqc/default-sctp-max-message-size)
            "Encoded :send-propose must preserve headroom below 256 KiB SCTP max-message-size")
        (is (= 7 (get-in catchup-res [:state :epoch]))
            "Lagging validator at epoch 1 must catch up to epoch 7 via bundled ML-DSA-65 ancestors")
        (is (some? vote-cmd)
            "Lagging validator must cast a valid ML-DSA-65 vote after catching up")))

    (testing "rebind-restored-state upgrades stale persisted 32768 wire budget to 229376 unless explicitly overridden"
      (let [v0 (leader-for 0)
            base-cfg {:node/id :node1
                      :network :devnet
                      :cluster {:nodes {:node1 {:pubkey (:pubkey-hex v0) :ip "127.0.0.1" :port 9001}}}}
            ident {:node-id :node1
                   :pubkey-hex (:pubkey-hex v0)
                   :pubkey-bytes (:pubkey-bytes v0)
                   :privkey-bytes (:privkey-bytes v0)
                   :keypair {:public (:pubkey-bytes v0) :private (:privkey-bytes v0)}}
            stale-snap {:config {:max-propose-wire-bytes 32768}
                        :epoch 241624
                        :validators [(:pubkey-hex v0)]}
            rebound-upgraded (core-mesh/rebind-restored-state stale-snap base-cfg ident)
            explicit-cfg (assoc-in base-cfg [:cluster :protocol :max-propose-wire-bytes] 32768)
            rebound-explicit (core-mesh/rebind-restored-state stale-snap explicit-cfg ident)]
        (is (= 229376 (get-in rebound-upgraded [:config :max-propose-wire-bytes]))
            "Stale persisted 32768 budget must upgrade to 229376 on snapshot restore")
        (is (= 32768 (get-in rebound-explicit [:config :max-propose-wire-bytes]))
            "Explicit config override 32768 must still be respected")))))
