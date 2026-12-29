(ns bitecho.window1-step2-mldsa65-shell-test
  "Strict TDD generative and unit tests for Step 3 Ceremony Window 1 Step 2
   (Shell ML-DSA-65 Keypair, Keystore Rotation, `rotate-principal` CLI verb,
    and Axiom seq 1990 M2 `:validator-keys` top-level config passthrough)."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.light-node.cli :as cli]
            [bitecho.state-machine :as sm]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Independent ML-DSA-65 Keypair in Encrypted keystore.enc.edn + Rotation PoP
;; =============================================================================

(defspec ^{:doc "Step 2 Invariant: Independent ML-DSA-65 rotation bundle seals into keystore.enc.edn, re-opens identically, verifies dual-PoP, and applies cleanly in state_machine."}
  prop-mldsa65-keystore-rotation-roundtrip-and-pop 5
  (prop/for-all [epoch (gen/choose 1 500000)
                 passphrase (gen/not-empty gen/string-alphanumeric)]
                (let [ed-kp (crypto/generate-keypair)
                      ed-pub-hex (fressian/bytes->hex (:public ed-kp))
                      ed-seed (kp/extract-ed25519-seed (:private ed-kp))
                      dsa-seed (crypto/random-bytes 32)
                      prov (pqc/default-mldsa65-provider)
                      bundle (kp/build-v0-to-mldsa65-rotation-bundle
                              {:ed25519-pubkey-hex ed-pub-hex
                               :ed25519-privkey-bytes (:private ed-kp)
                               :mldsa65-seed-bytes dsa-seed
                               :epoch epoch}
                              prov)
                      sealed (kp/seal-keystore-edn
                              {:pubkey ed-pub-hex
                               :seed-bytes ed-seed
                               :passphrase passphrase
                               :iterations kp/min-kdf-iterations
                               :created-ms 1796940000000
                               :metadata (:metadata-patch bundle)})
                      opened (kp/open-keystore-edn sealed passphrase)
                      mldsa (kp/open-keystore-mldsa65 opened prov)
                      st0 (sm/init-state [ed-pub-hex] ed-pub-hex {:basalt-max-view-size 4})
                      rot-res (sm/apply-principal-rotation st0 (:record bundle) prov)]
                  (and (true? (:ok? bundle))
                       (true? (:ok? opened))
                       (true? (:ok? mldsa))
                       (= (:principal-id bundle) (:principal-id mldsa))
                       (= "mldsa65" (:sig-alg mldsa))
                       (true? (:ok? (principal/verify-rotation-record (:record bundle) prov)))
                       (true? (:ok? rot-res))
                       (= (:principal-id bundle) (:new-principal-id rot-res))))))

(deftest test-open-keystore-mldsa65-fails-closed-on-principal-mismatch
  (testing "Tampered :principal-id in keystore metadata fails closed"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          ed-seed (kp/extract-ed25519-seed (:private ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          bundle (kp/build-v0-to-mldsa65-rotation-bundle
                  {:ed25519-pubkey-hex ed-pub-hex
                   :ed25519-privkey-bytes (:private ed-kp)
                   :mldsa65-seed-bytes dsa-seed
                   :epoch 240500}
                  prov)
          tampered-meta (assoc (:metadata-patch bundle)
                               :principal-id "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5")
          sealed (kp/seal-keystore-edn {:pubkey ed-pub-hex
                                        :seed-bytes ed-seed
                                        :passphrase "test-pass-123"
                                        :iterations kp/min-kdf-iterations
                                        :created-ms 1796940000000
                                        :metadata tampered-meta})
          opened (kp/open-keystore-edn sealed "test-pass-123")
          mldsa (kp/open-keystore-mldsa65 opened prov)]
      (is (true? (:ok? opened)))
      (is (false? (:ok? mldsa)))
      (is (= :mldsa65-principal-mismatch (:error mldsa))))))

;; =============================================================================
;; 2. Axiom seq 1990 M2: Top-Level :validator-keys Passthrough in core/mesh
;; =============================================================================

(deftest test-mesh-extract-top-level-validator-keys-m2
  (testing "Axiom seq 1990 M2: core-mesh/extract-top-level-overrides passes :validator-keys through from top-level cfg"
    (let [prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa)}
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          ov (core-mesh/extract-top-level-overrides {:validator-keys {pid kdesc}} {})]
      (is (= {pid kdesc} (:validator-keys ov))))))

;; =============================================================================
;; 3. Rule 6: `rotate-principal` CLI Verb Registration
;; =============================================================================

(deftest test-rotate-principal-cli-verb-registered
  (testing "rotate-principal is recognized in cli/all-recognized-cli-verbs-set and desugars to ctl"
    (is (contains? cli/all-recognized-cli-verbs-set "rotate-principal"))
    (let [desugared (cli/desugar-cli-cmd-map {"cmd" "rotate-principal"})]
      (is (= "ctl" (get desugared "canonical_cmd")))
      (is (= "rotate-principal" (get desugared "cmd"))))))

;; =============================================================================
;; 4. Nexus H1: :principal-rotate Admission in mesh & relay -> state_machine
;; =============================================================================

(deftest test-principal-rotate-admitted-by-mesh-and-relay-h1
  (testing "Nexus H1: build-principal-rotate-envelope is admitted by core-mesh/unwrap-authenticated-agent-event, relay/reduce-relay, and sm/handle-event"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          bundle (kp/build-v0-to-mldsa65-rotation-bundle
                  {:ed25519-pubkey-hex ed-pub-hex
                   :ed25519-privkey-bytes (:private ed-kp)
                   :mldsa65-seed-bytes dsa-seed
                   :epoch 240700}
                  prov)
          env-res (hub-dispatch/build-principal-rotate-envelope
                   ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle)
                   {:mldsa65-signer {:signer-alg :mldsa65
                                     :signer-pk (:public-key bundle)
                                     :signer-sk (:private-key bundle)
                                     :principal-id (:principal-id bundle)}})
          env (:envelope env-res)
          unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))
          relay-st (relay/init-relay-state {})
          relay-res (relay/reduce-relay relay-st {:type :relay-submit :envelope env :now-ms 1796942000000})
          st0 (sm/init-state [ed-pub-hex] ed-pub-hex {:basalt-max-view-size 4})
          sm-res (sm/handle-event st0 (assoc unwrapped :dsa-provider prov))]
      (is (true? (:ok? env-res)))
      (is (contains? core-mesh/allowed-agent-events :principal-rotate))
      (is (contains? core-mesh/allowed-network-events :principal-rotate))
      (is (some? unwrapped))
      (is (= :principal-rotate (:type unwrapped)))
      (is (true? (:ok? relay-res)))
      (is (some #(= :forward-to-validators (:op %)) (:effects relay-res)))
      (is (= (:principal-id bundle)
             (:v1-id (get-in sm-res [:state :rotation-registry :prev->new (get-in bundle [:record :prev-principal-id])]))))))

  (testing "Lumen H2: in Streamlet consensus mode, :principal-rotate stages a receipt, emits :send-receipt gossip, and validates on peer validators"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          bundle (kp/build-v0-to-mldsa65-rotation-bundle
                  {:ed25519-pubkey-hex ed-pub-hex
                   :ed25519-privkey-bytes (:private ed-kp)
                   :mldsa65-seed-bytes dsa-seed
                   :epoch 240701}
                  prov)
          st-cons (-> (sm/init-state ["v1" "v2" "v3"] "v1" {:basalt-max-view-size 4 :validators ["v1" "v2" "v3"]})
                      (assoc :validators ["v1" "v2" "v3"]
                             :peers-map {"v1" "v1" "v2" "v2" "v3" "v3"}))
          res (sm/handle-event st-cons {:type :principal-rotate :record (:record bundle) :dsa-provider prov})
          staged-rcpt (first (get-in res [:state :pending-receipts]))
          gossip-cmds (filter #(= :send-receipt (:type %)) (:commands res))
          st-peer (-> (sm/init-state ["v1" "v2" "v3"] "v2" {:basalt-max-view-size 4 :validators ["v1" "v2" "v3"]})
                      (assoc :validators ["v1" "v2" "v3"]
                             :peers-map {"v1" "v1" "v2" "v2" "v3" "v3"}))
          peer-res (sm/handle-receive-receipt st-peer {:sender "v1" :receipt staged-rcpt})]
      (is (= :principal-rotate (:type staged-rcpt)))
      (is (pos? (count gossip-cmds)))
      (is (= 1 (count (get-in peer-res [:state :pending-receipts])))))))

(deftest test-idempotent-rotation-resubmit-from-keystore-m1
  (testing "Axiom seq 1997 M1 + L3: rebuild-v0-to-mldsa65-rotation-bundle-from-keystore deterministically rebuilds a valid rotation record from stored seed and fails closed on corrupt seed"
    (let [ed-kp (crypto/generate-keypair)
          ed-pub-hex (fressian/bytes->hex (:public ed-kp))
          ed-seed (kp/extract-ed25519-seed (:private ed-kp))
          dsa-seed (crypto/random-bytes 32)
          prov (pqc/default-mldsa65-provider)
          orig (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex
                 :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes dsa-seed
                 :epoch 240710}
                prov)
          sealed-ks (kp/seal-keystore-edn {:pubkey ed-pub-hex
                                           :seed-bytes ed-seed
                                           :passphrase "test-pass"
                                           :created-ms 1796944000000
                                           :metadata (:metadata-patch orig)})
          opened (kp/open-keystore-edn sealed-ks "test-pass")
          rebuilt (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                   opened
                   {:ed25519-pubkey-hex ed-pub-hex
                    :ed25519-privkey-bytes (:private ed-kp)
                    :epoch 240712}
                   prov)
          corrupt-opened (assoc-in opened [:metadata :mldsa65-seed-hex] "deadbeef")
          corrupt-res (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                       corrupt-opened
                       {:ed25519-pubkey-hex ed-pub-hex
                        :ed25519-privkey-bytes (:private ed-kp)
                        :epoch 240712}
                       prov)]
      (is (true? (:ok? rebuilt)))
      (is (= (:principal-id orig) (:principal-id rebuilt)))
      (is (= (:prev-principal-id orig) (:prev-principal-id rebuilt)))
      (is (true? (:ok? (principal/verify-rotation-record (:record rebuilt) prov))))
      (is (false? (:ok? corrupt-res)))
      (is (= :invalid-mldsa65-seed (:error corrupt-res))))))
