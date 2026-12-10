(ns bitecho.bip047-phase2c-bft-hybrid-qc-test
  "BIP-047 Phase 2C Strict-TDD test suite:
   1. Live Streamlet hybrid Ed25519 + ML-DSA-65 block signing & verification (with N+1 v1 compat)
   2. Live Streamlet hybrid Ed25519 + ML-DSA-65 vote signing & verification (with N+1 v1 compat)
   3. Live state-machine checkpoint QC hybrid attestations + hybrid notarization proofs + live
      defense/check-hybrid-bft-frame-budget enforcement
   4. Classical MITM key-substitution, pinned CRQC key-substitution, and pinned v1 downgrade
      rejection on blocks, votes, and checkpoint QCs."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-hybrid-validator
  []
  (let [ed (crypto/generate-keypair)
        seed (kp/extract-ed25519-seed (:private ed))
        prov (kp/make-hybrid-software-key-provider seed)
        raw-pub-hex (kp/public-key prov)
        pub-hex (kp/pubkey-hex->spki-hex raw-pub-hex)
        dsa-pk-hex (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key prov)))]
    {:ed ed
     :provider prov
     :raw-pub-hex raw-pub-hex
     :pub-hex pub-hex
     :pub-bytes (:public ed)
     :dsa-pk-hex dsa-pk-hex}))

(defspec ^{:doc "Hybrid Streamlet block signing verifies unpinned/pinned and fails closed on tamper or pinned downgrade."}
  prop-hybrid-streamlet-block-sign-verify-and-fail-closed
  8
  (prop/for-all [epoch (gen/choose 1 10000)
                 payload-str gen/string-alphanumeric]
                (let [v (make-hybrid-validator)
                      raw-block (streamlet/->Block epoch "genesis" [payload-str] (:pub-hex v))
                      v1-block (streamlet/sign-block raw-block (get-in v [:ed :private]))
                      hyb-block (streamlet/sign-block-hybrid raw-block (:provider v))
                      pin-opts {:trusted-mldsa65-pubkeys {(:pub-hex v) (:dsa-pk-hex v)}}
                      bad-dsa-sig (assoc hyb-block :mldsa65-sig
                                         (str (if (= \0 (first (:mldsa65-sig hyb-block))) "1" "0")
                                              (subs (:mldsa65-sig hyb-block) 1)))
                      bad-ed-sig (assoc hyb-block :signature
                                        (str (if (= \0 (first (:signature hyb-block))) "1" "0")
                                             (subs (:signature hyb-block) 1)))
                      bad-alg (assoc hyb-block :sig-alg :unknown-pqc-alg)]
                  (and
       ;; N+1 legacy v1 verifies unpinned
                   (true? (streamlet/verify-block-signature v1-block (:pub-bytes v)))
       ;; Hybrid verifies unpinned and pinned
                   (= :hybrid-ed25519-mldsa65 (:sig-alg hyb-block))
                   (true? (streamlet/verify-block-signature hyb-block (:pub-bytes v)))
                   (true? (streamlet/verify-block-signature hyb-block (:pub-bytes v) pin-opts))
       ;; Tampered ML-DSA-65 or Ed25519 or unknown alg fails closed
                   (false? (streamlet/verify-block-signature bad-dsa-sig (:pub-bytes v)))
                   (false? (streamlet/verify-block-signature bad-ed-sig (:pub-bytes v)))
                   (false? (streamlet/verify-block-signature bad-alg (:pub-bytes v)))
       ;; Pinned v1 downgrade fails closed
                   (false? (streamlet/verify-block-signature v1-block (:pub-bytes v) pin-opts))))))

(defspec ^{:doc "Hybrid Streamlet vote signing verifies unpinned/pinned and fails closed on tamper or pinned downgrade."}
  prop-hybrid-streamlet-vote-sign-verify-and-fail-closed
  8
  (prop/for-all [epoch (gen/choose 1 10000)
                 payload-str gen/string-alphanumeric]
                (let [v (make-hybrid-validator)
                      block (streamlet/sign-block-hybrid
                             (streamlet/->Block epoch "genesis" [payload-str] (:pub-hex v))
                             (:provider v))
                      state {:keypair (:ed v)
                             :voted-epochs #{}
                             :notarized-blocks #{}
                             :blocks {}}
                      v1-vote (streamlet/cast-vote state block)
                      hyb-vote (streamlet/cast-vote-hybrid state block (:provider v))
                      pin-opts {:trusted-mldsa65-pubkeys {(:pub-hex v) (:dsa-pk-hex v)}}
                      bad-dsa-sig (assoc hyb-vote :mldsa65-sig
                                         (str (if (= \0 (first (:mldsa65-sig hyb-vote))) "1" "0")
                                              (subs (:mldsa65-sig hyb-vote) 1)))
                      bad-ed-sig (assoc hyb-vote :voter-signature
                                        (str (if (= \0 (first (:voter-signature hyb-vote))) "1" "0")
                                             (subs (:voter-signature hyb-vote) 1)))]
                  (and
                   (true? (streamlet/verify-vote-signature v1-vote (:pub-bytes v)))
                   (= :hybrid-ed25519-mldsa65 (:sig-alg hyb-vote))
                   (true? (streamlet/verify-vote-signature hyb-vote (:pub-bytes v)))
                   (true? (streamlet/verify-vote-signature hyb-vote (:pub-bytes v) pin-opts))
                   (false? (streamlet/verify-vote-signature bad-dsa-sig (:pub-bytes v)))
                   (false? (streamlet/verify-vote-signature bad-ed-sig (:pub-bytes v)))
                   (false? (streamlet/verify-vote-signature v1-vote (:pub-bytes v) pin-opts))))))

(deftest h1-bft-key-substitution-and-pinned-anti-downgrade-test
  (testing "Classical MITM and pinned CRQC key-substitution fail closed on Streamlet blocks and votes"
    (let [alice (make-hybrid-validator)
          eve (make-hybrid-validator)
          raw-block (streamlet/->Block 42 "genesis" ["tx-1"] (:pub-hex alice))
          alice-v1-block (streamlet/sign-block raw-block (get-in alice [:ed :private]))
          block-bytes (streamlet/block-signing-bytes raw-block)
          eve-blk-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) block-bytes))
          eve-bind-sig (kp/sign (:provider eve) (pqc/mldsa65-pk-binding-bytes (:raw-pub-hex alice) (:dsa-pk-hex eve)))
          mitm-block (assoc alice-v1-block
                            :sig-alg :hybrid-ed25519-mldsa65
                            :mldsa65-pk (:dsa-pk-hex eve)
                            :mldsa65-sig (basalt/bytes->hex eve-blk-sig)
                            :mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig))
          crqc-bind-sig (kp/sign (:provider alice) (pqc/mldsa65-pk-binding-bytes (:raw-pub-hex alice) (:dsa-pk-hex eve)))
          crqc-block (assoc mitm-block :mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))
          b-hash (streamlet/hash-block alice-v1-block)
          alice-v1-vote (streamlet/->Vote b-hash 42 (basalt/bytes->hex (crypto/sign (get-in alice [:ed :private])
                                                                                    (fressian/utf8->bytes b-hash))))
          eve-vote-sig (:mldsa65-sig (kp/sign-hybrid (:provider eve) (fressian/utf8->bytes b-hash)))
          mitm-vote (assoc alice-v1-vote
                           :sig-alg :hybrid-ed25519-mldsa65
                           :mldsa65-pk (:dsa-pk-hex eve)
                           :mldsa65-sig (basalt/bytes->hex eve-vote-sig)
                           :mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig))
          crqc-vote (assoc mitm-vote :mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))
          pin-opts {:trusted-mldsa65-pubkeys {(:pub-hex alice) (:dsa-pk-hex alice)}}]
      ;; Classical MITM fails even unpinned
      (is (false? (streamlet/verify-block-signature mitm-block (:pub-bytes alice))))
      (is (false? (streamlet/verify-vote-signature mitm-vote (:pub-bytes alice))))
      ;; CRQC substitution fails when pinned
      (is (false? (streamlet/verify-block-signature crqc-block (:pub-bytes alice) pin-opts)))
      (is (false? (streamlet/verify-vote-signature crqc-vote (:pub-bytes alice) pin-opts)))
      ;; v1 downgrade fails when pinned
      (is (false? (streamlet/verify-block-signature alice-v1-block (:pub-bytes alice) pin-opts)))
      (is (false? (streamlet/verify-vote-signature alice-v1-vote (:pub-bytes alice) pin-opts))))))

(deftest hybrid-checkpoint-qc-and-defense-frame-budget-test
  (testing "state_machine/verify-checkpoint-qc? supports mixed v1+v2 QCs, enforces pinning anti-downgrade, and runs defense/check-hybrid-bft-frame-budget"
    (let [v1 (make-hybrid-validator)
          v2 (make-hybrid-validator)
          v3 (make-hybrid-validator)
          vals-vec [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
          block (streamlet/sign-block-hybrid
                 (streamlet/->Block 7 "genesis" [] (:pub-hex v1))
                 (:provider v1))
          b-hash (streamlet/hash-block block)
          base-snap {:finalized-epoch 7
                     :latest-finalized-block-hash b-hash
                     :latest-finalized-block (into {} block)
                     :depth 7
                     :ledger {}
                     :escrows {}
                     :bounty-escrows {}
                     :vaults {}
                     :validator-set-history {}
                     :home-sets {}
                     :voucher-seqs {}
                     :settled-voucher-tuples #{}
                     :total-minted 0
                     :mint-dust 0
                     :unclaimed-mint 0
                     :total-burned 0
                     :sunset-custody-burned 0
                     :epoch-burns {}
                     :epoch-settlement-takes {}
                     :epoch-mint-dust {}
                     :epoch-unclaimed-mint {}
                     :minted-epochs #{}
                     :last-pruned-mint-epoch -1
                     :validators vals-vec
                     :mesh-nodes {}}
          digest (sm/compute-checkpoint-state-digest base-snap)
          att1-hyb (sm/sign-checkpoint-attestation-hybrid (:provider v1) (:pub-hex v1) 7 b-hash digest)
          att2-hyb (sm/sign-checkpoint-attestation-hybrid (:provider v2) (:pub-hex v2) 7 b-hash digest)
          att2-v1 (sm/sign-checkpoint-attestation (get-in v2 [:ed :private]) (:pub-hex v2) 7 b-hash digest)
          vote-state {:notarized-blocks #{} :voted-epochs #{} :blocks {}}
          vote1-hyb (assoc (streamlet/cast-vote-hybrid vote-state block (:provider v1)) :voter (:pub-hex v1))
          vote2-hyb (assoc (streamlet/cast-vote-hybrid vote-state block (:provider v2)) :voter (:pub-hex v2))
          vote2-v1 (assoc (streamlet/cast-vote (assoc vote-state :keypair (:ed v2)) block) :voter (:pub-hex v2))
          state {:validators vals-vec
                 :peers-map {(:pub-hex v1) (:pub-bytes v1)
                             (:pub-hex v2) (:pub-bytes v2)
                             (:pub-hex v3) (:pub-bytes v3)}}
          pinned-state (assoc state :trusted-mldsa65-pubkeys
                              {(:pub-hex v1) (:dsa-pk-hex v1)
                               (:pub-hex v2) (:dsa-pk-hex v2)})
          hyb-cp (assoc base-snap
                        :state-digest digest
                        :checkpoint-qc [att1-hyb att2-hyb]
                        :notarization-proofs [vote1-hyb vote2-hyb])
          mixed-cp (assoc base-snap
                          :state-digest digest
                          :checkpoint-qc [att1-hyb att2-v1]
                          :notarization-proofs [vote1-hyb vote2-v1])
          tampered-vote-cp (assoc-in hyb-cp [:notarization-proofs 0 :mldsa65-sig]
                                     (str (if (= \0 (first (:mldsa65-sig vote1-hyb))) "1" "0")
                                          (subs (:mldsa65-sig vote1-hyb) 1)))
          tampered-att-cp (assoc-in hyb-cp [:checkpoint-qc 0 :mldsa65-sig]
                                    (str (if (= \0 (first (:mldsa65-sig att1-hyb))) "1" "0")
                                         (subs (:mldsa65-sig att1-hyb) 1)))]
      ;; Pure hybrid QC verifies both unpinned and pinned
      (is (true? (sm/verify-checkpoint-qc? state hyb-cp)))
      (is (true? (sm/verify-checkpoint-qc? pinned-state hyb-cp)))
      ;; N+1 mixed v1+v2 QC verifies unpinned, but FAILS when v2 is pinned to ML-DSA-65!
      (is (true? (sm/verify-checkpoint-qc? state mixed-cp)))
      (is (false? (sm/verify-checkpoint-qc? pinned-state mixed-cp)))
      ;; Tampered ML-DSA-65 on either attestation OR vote proof MUST fail closed (no classical short-circuit!)
      (is (false? (sm/verify-checkpoint-qc? state tampered-att-cp)))
      (is (false? (sm/verify-checkpoint-qc? state tampered-vote-cp)))
      ;; Exceeding SCTP frame budget on hybrid QC fails closed via defense/check-hybrid-bft-frame-budget
      (is (false? (sm/verify-checkpoint-qc?
                   (assoc state :hybrid-bft-max-message-size 1024)
                   hyb-cp))))))
