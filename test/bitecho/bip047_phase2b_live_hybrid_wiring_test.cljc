(ns bitecho.bip047-phase2b-live-hybrid-wiring-test
  "Strict TDD tests for BIP-047 Phase 2B:
   1. Live BIP-043 hybrid Ed25519 + ML-DSA-65 repo-manifest signing (`sign-repo-manifest-hybrid`),
      N+1 mixed v1+v2 quorum verification, and fail-closed ML-DSA-65 / Ed25519 tampering.
   2. Live hybrid Pointer signing (`sign-pointer-hybrid`) & `verify-pointer` (N+1 v1 compat,
      both-required hybrid verification, fail-closed unknown `:pointer/sig-alg` & tampered PQC sig).
   3. Live BIP-030 `defense/check-hybrid-bft-frame-budget` wired to real `default-defense-policy`
      and `pqc/default-sctp-max-message-size` (262,144 B).
   4. Closure of all 4 Phase 2A LOW notes (Nexus seq 956 L1 raw bytes in verify-manifest-sig-entry,
      Lumen seq 373 L1 length checks in compute-account-id, Axiom seq 1878 L1/L2)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.bip043 :as bip043]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- flip-first-hex [hex]
  (str (if (= \0 (first hex)) "1" "0") (subs hex 1)))

(defn- sample-manifest []
  {:manifest/version 1
   :storage-format :git-bundle-v2
   :repo "alpeware/bitecho"
   :ref "refs/heads/main"
   :commit-sha "56daa30bd0d70db1ac085df0eb88c01ecbeced44"
   :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
   :bundle-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})

;; =============================================================================
;; 1. Live BIP-043 Hybrid Repo Manifest Quorum & N+1 Mixed Quorum
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 2B: BIP-043 repo-manifest accepts hybrid v2 sigs, mixed v1+v2 quorums, and fails closed on either sig tampered."}
  prop-bip043-hybrid-manifest-quorum-and-tamper-fail-closed
  8
  (prop/for-all
   [commit-prefix (gen/vector (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]) 40)]
   (let [sha40 (apply str commit-prefix)
         m0 (assoc (sample-manifest) :commit-sha sha40)
         k1 (crypto/generate-keypair)
         k2 (crypto/generate-keypair)
         p1 (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private k1)))
         p2-pub (basalt/bytes->hex (:public k2))
         ;; Sign with hybrid v2 (p1) + legacy v1 (k2) -> N+1 mixed quorum!
         m-hyb (bip043/sign-repo-manifest-hybrid m0 p1)
         m-mixed (bip043/sign-repo-manifest m-hyb (:private k2) p2-pub)
         trusted [(kp/public-key p1) p2-pub]
         q-hyb1 (bip043/verify-repo-manifest-quorum m-hyb trusted 1)
         q-mixed2 (bip043/verify-repo-manifest-quorum m-mixed trusted 2)
         ;; Tamper ML-DSA-65 sig on hybrid entry -> must fail quorum of 1!
         m-bad-dsa (update-in m-hyb [:sigs 0 :mldsa65-sig] flip-first-hex)
         q-bad-dsa (bip043/verify-repo-manifest-quorum m-bad-dsa trusted 1)
         ;; Tamper Ed25519 sig on hybrid entry -> must fail quorum of 1!
         m-bad-ed (update-in m-hyb [:sigs 0 :sig] flip-first-hex)
         q-bad-ed (bip043/verify-repo-manifest-quorum m-bad-ed trusted 1)
         ;; Unknown :sig-alg -> fails schema validation closed!
         m-bad-alg (assoc-in m-hyb [:sigs 0 :sig-alg] :unknown-sig-alg)
         q-bad-alg (bip043/verify-repo-manifest-quorum m-bad-alg trusted 1)]
     (and (true? (:ok? q-hyb1))
          (true? (:ok? q-mixed2))
          (= 2 (count (:verified-signers q-mixed2)))
          (false? (:ok? q-bad-dsa))
          (false? (:ok? q-bad-ed))
          (false? (:ok? q-bad-alg))))))

;; =============================================================================
;; 2. Live Hybrid Pointer Signing & Verification (N+1 Backward Compatible)
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 2B: core/data hybrid pointers verify both Ed25519 & ML-DSA-65, preserve N+1 v1 compat, and fail closed on tampering."}
  prop-hybrid-pointer-sign-verify-and-fail-closed
  8
  (prop/for-all
   [seq-num (gen/choose 1 1000)]
   (let [ed-kp (crypto/generate-keypair)
         prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private ed-kp)))
         base-ptr {:pointer/subnet "bitecho.org/dev"
                   :pointer/path "plans/pqc-phase2b-test.md"
                   :pointer/seq seq-num
                   :pointer/target "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                   :pointer/timestamp 1796875000000
                   :pointer/proof {:proof/type :self}}
         hyb-ptr (data/sign-pointer-hybrid base-ptr prov)
         ver-ok (data/verify-pointer hyb-ptr)
         ;; N+1 legacy verifier ignoring hybrid keys still validates classical Ed25519 :pointer/sig
         legacy-view (dissoc hyb-ptr :pointer/sig-alg :pointer/mldsa65-sig :pointer/mldsa65-pk)
         ver-legacy (data/verify-pointer legacy-view)
         ;; Tampered ML-DSA-65 signature fails closed
         bad-dsa-ptr (update hyb-ptr :pointer/mldsa65-sig flip-first-hex)
         ver-bad-dsa (data/verify-pointer bad-dsa-ptr)
         ;; Tampered Ed25519 signature fails closed
         bad-ed-ptr (update hyb-ptr :pointer/sig flip-first-hex)
         ver-bad-ed (data/verify-pointer bad-ed-ptr)
         ;; Unknown :pointer/sig-alg fails closed
         bad-alg-ptr (assoc hyb-ptr :pointer/sig-alg :unknown-future-alg)
         ver-bad-alg (data/verify-pointer bad-alg-ptr)]
     (and (true? (:ok? ver-ok))
          (= :hybrid-ed25519-mldsa65 (get-in ver-ok [:pointer :pointer/sig-alg]))
          (true? (:ok? ver-legacy))
          (false? (:ok? ver-bad-dsa))
          (= :invalid-pointer-pqc-signature (:error ver-bad-dsa))
          (false? (:ok? ver-bad-ed))
          (= :invalid-pointer-signature (:error ver-bad-ed))
          (false? (:ok? ver-bad-alg))
          (= :unsupported-pointer-sig-alg (:error ver-bad-alg))))))

;; =============================================================================
;; 3. Defense Ceiling & Real SCTP max-message-size Budget Gate (Axiom L2)
;; =============================================================================

(deftest defense-hybrid-bft-frame-budget-test
  (testing "defense/check-hybrid-bft-frame-budget plumbs real default-defense-policy and 262,144 B SCTP max-message-size"
    (is (= 262144 pqc/default-sctp-max-message-size))
    (let [ok-4of6 (defense/check-hybrid-bft-frame-budget defense/default-defense-policy
                                                         {:quorum-sigs 4
                                                          :payload-bytes 2048
                                                          :transport-class :authenticated})
          fail-unanch (defense/check-hybrid-bft-frame-budget defense/default-defense-policy
                                                             {:quorum-sigs 4
                                                              :payload-bytes 4096
                                                              :transport-class :unanchored})
          fail-sctp (defense/check-hybrid-bft-frame-budget defense/default-defense-policy
                                                           {:quorum-sigs 4
                                                            :payload-bytes 2048
                                                            :transport-class :authenticated
                                                            :max-message-size 8192})]
      (is (true? (:ok? ok-4of6)))
      (is (= 65536 (:effective-cap-bytes ok-4of6)))
      (is (false? (:ok? fail-unanch)))
      (is (= :pqc-frame-exceeds-budget (:error fail-unanch)))
      (is (false? (:ok? fail-sctp)))
      (is (= 8192 (:effective-cap-bytes fail-sctp))))))

;; =============================================================================
;; 4. Phase 2A LOW Closures (Nexus seq 956 L1 & Lumen seq 373 L1)
;; =============================================================================

(deftest phase2a-low-closures-test
  (testing "Nexus seq 956 L1: verify-manifest-sig-entry accepts raw bytes in {:sig-alg :ed25519 :ed25519-sig <bytes>}"
    (let [ed-kp (crypto/generate-keypair)
          msg (fressian/utf8->bytes "raw-bytes-ed25519-sig-entry")
          sig-bytes (crypto/sign (:private ed-kp) msg)
          res (pqc/verify-manifest-sig-entry {:ed25519-pk (:public ed-kp)}
                                             msg
                                             {:sig-alg :ed25519 :ed25519-sig sig-bytes}
                                             crypto/verify)]
      (is (true? (:ok? res)))
      (is (= :ed25519 (:sig-alg res)))))

  (testing "Lumen seq 373 L1: compute-account-id rejects malformed Ed25519 or ML-DSA-65 key lengths"
    (let [ed-kp (crypto/generate-keypair)
          dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
          short-bytes (fressian/utf8->bytes "too-short")]
      (is (nil? (pqc/compute-account-id {:sig-alg :hybrid-ed25519-mldsa65
                                         :ed25519-pk short-bytes
                                         :mldsa65-pk (:public-key dsa-kp)}
                                        crypto/sha256)))
      (is (nil? (pqc/compute-account-id {:sig-alg :hybrid-ed25519-mldsa65
                                         :ed25519-pk (:public ed-kp)
                                         :mldsa65-pk short-bytes}
                                        crypto/sha256))))))
