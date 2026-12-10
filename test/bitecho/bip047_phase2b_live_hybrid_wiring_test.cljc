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
         legacy-view (dissoc hyb-ptr :pointer/sig-alg :pointer/mldsa65-sig :pointer/mldsa65-pk :pointer/mldsa65-pk-sig)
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

;; =============================================================================
;; 5. Nexus seq 958 H1 Regression: Key-Substitution & Pinned Anti-Downgrade
;; =============================================================================

(deftest h1-key-substitution-and-pinned-anti-downgrade-test
  (testing "H1: Classical MITM attaching eve-dsa-pk + eve-dsa-sig onto Alice's v1 pointer or manifest fails closed"
    (let [alice-ed (crypto/generate-keypair)
          eve-ed (crypto/generate-keypair)
          alice-prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private alice-ed)))
          eve-prov (kp/make-hybrid-software-key-provider (kp/extract-ed25519-seed (:private eve-ed)))
          alice-pub (kp/public-key alice-prov)
          alice-dsa-pk-hex (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key alice-prov)))
          eve-dsa-pk-hex (basalt/bytes->hex (:mldsa65-pk (kp/hybrid-public-key eve-prov)))
          ;; (a) Pointer: Alice signs v1; Eve attaches eve-dsa-pk + eve-dsa-sig + forged binding sig
          base-ptr {:pointer/subnet "bitecho.org/dev"
                    :pointer/path "plans/h1-test.md"
                    :pointer/seq 1
                    :pointer/target "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                    :pointer/timestamp 1796875000000
                    :pointer/proof {:proof/type :self}}
          alice-v1-ptr (data/sign-pointer (:private alice-ed)
                                          (assoc base-ptr :pointer/authority (kp/pubkey-hex->spki-hex alice-pub)))
          payload-bytes (crypto/canonical-signing-bytes (data/canonical-pointer-signing-payload alice-v1-ptr))
          eve-ptr-sig (:mldsa65-sig (kp/sign-hybrid eve-prov payload-bytes))
          eve-bind-sig (kp/sign eve-prov (pqc/mldsa65-pk-binding-bytes alice-pub eve-dsa-pk-hex))
          mitm-ptr (assoc alice-v1-ptr
                          :pointer/sig-alg :hybrid-ed25519-mldsa65
                          :pointer/mldsa65-pk eve-dsa-pk-hex
                          :pointer/mldsa65-sig (basalt/bytes->hex eve-ptr-sig)
                          :pointer/mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig))
          ;; (b) Manifest: Alice signs v1; Eve attaches eve-dsa-pk + eve-dsa-sig + forged binding sig
          m0 (sample-manifest)
          alice-v1-m (bip043/sign-repo-manifest m0 (:private alice-ed) alice-pub)
          m-bytes (fressian/utf8->bytes (bip043/canonical-repo-manifest-signing-str m0))
          eve-m-sig (:mldsa65-sig (kp/sign-hybrid eve-prov m-bytes))
          mitm-m (assoc-in alice-v1-m [:sigs 0]
                           (assoc (first (:sigs alice-v1-m))
                                  :sig-alg :hybrid-ed25519-mldsa65
                                  :mldsa65-pk eve-dsa-pk-hex
                                  :mldsa65-sig (basalt/bytes->hex eve-m-sig)
                                  :mldsa65-pk-sig (basalt/bytes->hex eve-bind-sig)))
          ;; (c) Pinned CRQC simulation: Alice's Ed25519 key is compromised, Eve signs valid binding sig for eve-dsa-pk!
          crqc-bind-sig (kp/sign alice-prov (pqc/mldsa65-pk-binding-bytes alice-pub eve-dsa-pk-hex))
          crqc-ptr (assoc mitm-ptr :pointer/mldsa65-pk-sig (basalt/bytes->hex crqc-bind-sig))
          crqc-m (assoc-in mitm-m [:sigs 0 :mldsa65-pk-sig] (basalt/bytes->hex crqc-bind-sig))
          alice-hyb-ptr (data/sign-pointer-hybrid base-ptr alice-prov)
          alice-hyb-m (bip043/sign-repo-manifest-hybrid m0 alice-prov)
          pin-ctx {:path-acl [{:pattern "plans/*" :principal {:type :allowlist :signers #{alice-pub}}}]
                   :trusted-mldsa65-pubkeys {alice-pub alice-dsa-pk-hex}}
          ;; (d) Fetch-plan forwarding: tip hybrid + parent v1 downgrade must be rejected when pinned
          parent-bytes (fressian/utf8->bytes "parent-bundle")
          parent-cid (data/compute-cid parent-bytes)
          tip-bytes (fressian/utf8->bytes "tip-bundle")
          tip-cid (data/compute-cid tip-bytes)
          parent-m0 (assoc m0 :bundle-cid parent-cid :base-bundle-cid nil)
          parent-hyb (bip043/sign-repo-manifest-hybrid parent-m0 alice-prov)
          parent-v1 (bip043/sign-repo-manifest parent-m0 (:private alice-ed) alice-pub)
          tip-m0 (assoc m0 :bundle-cid tip-cid :base-bundle-cid parent-cid)
          tip-hyb (bip043/sign-repo-manifest-hybrid tip-m0 alice-prov)]
      ;; Classical MITM rejected even without pinning
      (is (false? (:ok? (data/verify-pointer mitm-ptr))))
      (is (= :invalid-pointer-pqc-signature (:error (data/verify-pointer mitm-ptr))))
      (is (false? (:ok? (bip043/verify-repo-manifest-quorum mitm-m [alice-pub] 1))))
      ;; Pinned verification accepts genuine Alice hybrid pointer & manifest (and preserves :pointer/mldsa65-pk-sig)
      (let [ok-ptr (data/verify-pointer alice-hyb-ptr pin-ctx)]
        (is (true? (:ok? ok-ptr)))
        (is (= (:pointer/mldsa65-pk-sig alice-hyb-ptr)
               (get-in ok-ptr [:pointer :pointer/mldsa65-pk-sig]))))
      (is (true? (:ok? (bip043/verify-repo-manifest-quorum alice-hyb-m [alice-pub] 1 pin-ctx))))
      ;; Pinned verification rejects CRQC key-substitution (even with valid Ed25519 binding sig!)
      (is (false? (:ok? (data/verify-pointer crqc-ptr pin-ctx))))
      (is (= :pqc-mldsa65-pk-mismatch (:error (data/verify-pointer crqc-ptr pin-ctx))))
      (is (false? (:ok? (bip043/verify-repo-manifest-quorum crqc-m [alice-pub] 1 pin-ctx))))
      ;; Pinned verification rejects v1 classical downgrade!
      (is (false? (:ok? (data/verify-pointer alice-v1-ptr pin-ctx))))
      (is (= :pqc-downgrade-rejected (:error (data/verify-pointer alice-v1-ptr pin-ctx))))
      (is (false? (:ok? (bip043/verify-repo-manifest-quorum alice-v1-m [alice-pub] 1 pin-ctx))))
      ;; Fetch-plan forwards :trusted-mldsa65-pubkeys to BOTH tip and parent manifests
      (is (true? (:ok? (bip043/resolve-repo-fetch-plan
                        tip-hyb
                        {:trusted-owners [alice-pub]
                         :quorum-threshold 1
                         :trusted-mldsa65-pubkeys {alice-pub alice-dsa-pk-hex}
                         :manifest-by-bundle-cid {parent-cid parent-hyb}
                         :blob-bytes-by-cid {parent-cid parent-bytes tip-cid tip-bytes}}))))
      (is (false? (:ok? (bip043/resolve-repo-fetch-plan
                         tip-hyb
                         {:trusted-owners [alice-pub]
                          :quorum-threshold 1
                          :trusted-mldsa65-pubkeys {alice-pub alice-dsa-pk-hex}
                          :manifest-by-bundle-cid {parent-cid parent-v1}
                          :blob-bytes-by-cid {parent-cid parent-bytes tip-cid tip-bytes}})))))))
