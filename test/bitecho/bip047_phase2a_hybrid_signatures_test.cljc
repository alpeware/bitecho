(ns bitecho.bip047-phase2a-hybrid-signatures-test
  "Strict TDD tests for BIP-047 Phase 2A:
   1. Cross-runtime FIPS 204 ML-DSA-65 IPqcDsa providers (JDK 25+ native JCA, BouncyCastle 1.87
      JDK 21 fallback, and @noble/post-quantum 0.8.0 CLJS bridge).
   2. Deterministic NIST FIPS 204 ML-DSA-65 KAT vectors verified identically on JVM and CLJS.
   3. Pure hybrid Ed25519 + ML-DSA-65 signing/verification (both algorithms required; single-alg
      tampering fails closed with counted :diagnose) and fixed-width 64-hex account IDs.
   4. Algorithm-tagged IHybridKeyProvider (`make-hybrid-software-key-provider`) and BIP-043
      `verify-manifest-sig-entry` N+1 v1/v2 acceptance.
   5. Pure MTU, BFT QC, and BIP-030 defense/core.cljc frame ceiling budget checks."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Cross-Provider Deterministic FIPS 204 ML-DSA-65 Golden Vectors
;; (Self-generated deterministic seed/msg verified bit-for-bit identical across
;;  BouncyCastle 1.87 and @noble/post-quantum 0.8.0)
;; =============================================================================

(defn- byte->hex2 [n]
  #?(:clj (format "%02x" (long n))
     :cljs (.padStart (.toString n 16) 2 "0")))

(def ^:private kat-dsa-seed-hex
  (apply str (map byte->hex2 (range 32))))

(def ^:private kat-dsa-msg-str
  "bitecho-bip047-phase2a-fips204-kat")

(def ^:private kat-expected-pk-sha256
  "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9")

(def ^:private kat-expected-sk-sha256
  "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063")

(def ^:private kat-expected-sig-sha256
  "95a320223a31ba534a40a71b7350b31161f610156f048c6843c9808358de3d04")

(defn- bytes->sha256-hex [b]
  (basalt/bytes->hex (crypto/sha256 b)))

(defn- flip-first-byte [b]
  (let [hex (basalt/bytes->hex b)
        c0 (if (= \0 (first hex)) "1" "0")]
    (basalt/hex->bytes (str c0 (subs hex 1)))))

;; =============================================================================
;; 1. Cross-Runtime ML-DSA-65 Provider & Deterministic FIPS 204 KATs
;; =============================================================================

(deftest default-mldsa65-provider-roundtrip-test
  (testing "default-mldsa65-provider signs, verifies, and rejects tampered messages/sigs"
    (let [prov (pqc/default-mldsa65-provider)
          kpair (pqc/mldsa65-keygen prov)
          msg (fressian/utf8->bytes "bitecho-phase2a-roundtrip")]
      (is (true? (:ok? kpair)))
      (is (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key kpair)))
          "Keygen must emit raw 1,952-byte FIPS 204 public key")
      (is (fressian/bytes? (:private-key kpair))
          "Private key must be Fressian-serializable raw bytes")
      (let [sig-res (pqc/mldsa65-sign prov (:private-key kpair) msg)
            ver-ok (pqc/mldsa65-verify prov (:public-key kpair) msg (:signature sig-res))
            ver-bad-msg (pqc/mldsa65-verify prov (:public-key kpair) (fressian/utf8->bytes "tampered") (:signature sig-res))
            ver-bad-sig (pqc/mldsa65-verify prov (:public-key kpair) msg (flip-first-byte (:signature sig-res)))]
        (is (true? (:ok? sig-res)))
        (is (= pqc/mldsa65-sig-bytes (fressian/count-bytes (:signature sig-res))))
        (is (true? (:ok? ver-ok)))
        (is (false? (:ok? ver-bad-msg)))
        (is (= :pqc-dsa-verify-failed (:error ver-bad-msg)))
        (is (false? (:ok? ver-bad-sig)))
        (is (= :pqc-dsa-verify-failed (:error ver-bad-sig)))))))

(deftest fips204-mldsa65-deterministic-kat-test
  (testing "Deterministic FIPS 204 ML-DSA-65 KAT matches exact pk/sk/sig across JVM BC 1.87 and CLJS Noble 0.8.0"
    (let [seed (basalt/hex->bytes kat-dsa-seed-hex)
          msg (fressian/utf8->bytes kat-dsa-msg-str)
          kpair (pqc/mldsa65-keygen-deterministic seed)
          sig-res (pqc/mldsa65-sign-deterministic (:private-key kpair) msg)
          prov #?(:clj (pqc/make-bc-mldsa65-provider)
                  :cljs (pqc/make-noble-mldsa65-provider))
          ver (pqc/mldsa65-verify prov (:public-key kpair) msg (:signature sig-res))]
      (is (true? (:ok? kpair)))
      (is (true? (:ok? sig-res)))
      (is (true? (:ok? ver)))
      (is (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key kpair))))
      (is (= pqc/mldsa65-sk-bytes (fressian/count-bytes (:private-key kpair))))
      (is (= pqc/mldsa65-sig-bytes (fressian/count-bytes (:signature sig-res))))
      (is (= kat-expected-pk-sha256 (bytes->sha256-hex (:public-key kpair))))
      (is (= kat-expected-sk-sha256 (bytes->sha256-hex (:private-key kpair))))
      (is (= kat-expected-sig-sha256 (bytes->sha256-hex (:signature sig-res)))))))

#?(:clj
   (deftest jvm-jdk-and-bc-mldsa65-cross-provider-interop-test
     (testing "BouncyCastle JDK 21 fallback and JDK 25+ native JCA ML-DSA-65 verify each other's signatures"
       (let [bc (pqc/make-bc-mldsa65-provider)
             bc-kp (pqc/mldsa65-keygen bc)
             msg (fressian/utf8->bytes "cross-provider-mldsa65")]
         (is (true? (pqc/bc-mldsa65-available?)))
         (is (true? (:ok? bc-kp)))
         (when (pqc/jdk-mldsa65-available?)
           (let [jdk (pqc/make-jdk-mldsa65-provider)
                 jdk-kp (pqc/mldsa65-keygen jdk)
                 sig-bc (pqc/mldsa65-sign bc (:private-key bc-kp) msg)
                 sig-jdk (pqc/mldsa65-sign jdk (:private-key jdk-kp) msg)
                 ver-jdk-on-bc (pqc/mldsa65-verify jdk (:public-key bc-kp) msg (:signature sig-bc))
                 ver-bc-on-jdk (pqc/mldsa65-verify bc (:public-key jdk-kp) msg (:signature sig-jdk))]
             (is (true? (:ok? jdk-kp)))
             (is (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key jdk-kp))))
             (is (true? (:ok? sig-bc)))
             (is (true? (:ok? sig-jdk)))
             (is (true? (:ok? ver-jdk-on-bc)))
             (is (true? (:ok? ver-bc-on-jdk)))))))))

;; =============================================================================
;; 2. Hybrid Ed25519 + ML-DSA-65 Signatures & Fixed-Width Account IDs
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 2A: Hybrid Ed25519+ML-DSA-65 sign/verify requires BOTH valid signatures; tampering either fails closed."}
  prop-hybrid-ed25519-mldsa65-both-required
  10
  (prop/for-all
   [msg-str (gen/not-empty gen/string-ascii)]
   (let [ed-kp (crypto/generate-keypair)
         dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
         msg (fressian/utf8->bytes msg-str)
         hyb-pk {:sig-alg :hybrid-ed25519-mldsa65
                 :ed25519-pk (:public ed-kp)
                 :mldsa65-pk (:public-key dsa-kp)}
         hyb-sk {:sig-alg :hybrid-ed25519-mldsa65
                 :ed25519-sk (:private ed-kp)
                 :mldsa65-sk (:private-key dsa-kp)}
         sig (pqc/hybrid-sign hyb-sk msg crypto/sign)
         ver-ok (pqc/hybrid-verify hyb-pk msg sig crypto/verify)
         ver-bad-ed (pqc/hybrid-verify hyb-pk msg (update sig :ed25519-sig flip-first-byte) crypto/verify)
         ver-bad-dsa (pqc/hybrid-verify hyb-pk msg (update sig :mldsa65-sig flip-first-byte) crypto/verify)
         acct-id (pqc/compute-account-id hyb-pk crypto/sha256)]
     (and (true? (:ok? sig))
          (= :hybrid-ed25519-mldsa65 (:sig-alg sig))
          (true? (:ok? ver-ok))
          (false? (:ok? ver-bad-ed))
          (= :fx/diagnose (get-in ver-bad-ed [:diagnose :fx/type]))
          (false? (:ok? ver-bad-dsa))
          (= :fx/diagnose (get-in ver-bad-dsa [:diagnose :fx/type]))
          (string? acct-id)
          (= 64 (count acct-id))))))

;; =============================================================================
;; 3. Algorithm-Tagged IHybridKeyProvider & BIP-043 Manifest Sig Widening
;; =============================================================================

(deftest hybrid-key-provider-and-manifest-sigs-test
  (testing "make-hybrid-software-key-provider satisfies both IKeyProvider (N+1) and IHybridKeyProvider"
    (let [ed-kp (crypto/generate-keypair)
          seed32 (kp/extract-ed25519-seed (:private ed-kp))
          prov (kp/make-hybrid-software-key-provider seed32)
          msg (fressian/utf8->bytes "bip043-repo-manifest-digest")
          legacy-sig (kp/sign prov msg)
          hyb-sig (kp/sign-hybrid prov msg)
          hyb-pk (kp/hybrid-public-key prov)
          acct-id (kp/account-id prov)]
      (is (= :hybrid-ed25519-mldsa65 (kp/sig-alg prov)))
      (is (= 64 (count (kp/public-key prov))))
      (is (= 64 (count acct-id)))
      (is (= 64 (fressian/count-bytes legacy-sig)))
      (is (true? (:ok? hyb-sig)))
      ;; BIP-043 manifest sig widening: accepts BOTH legacy v1 hex and hybrid v2 map
      (let [v1-ok (pqc/verify-manifest-sig-entry {:ed25519-pk (kp/public-key-bytes prov)}
                                                 msg
                                                 (basalt/bytes->hex legacy-sig)
                                                 crypto/verify)
            v2-ok (pqc/verify-manifest-sig-entry hyb-pk
                                                 msg
                                                 {:sig-alg :hybrid-ed25519-mldsa65
                                                  :ed25519-sig (basalt/bytes->hex (:ed25519-sig hyb-sig))
                                                  :mldsa65-sig (basalt/bytes->hex (:mldsa65-sig hyb-sig))}
                                                 crypto/verify)
            bad-alg (pqc/verify-manifest-sig-entry hyb-pk
                                                   msg
                                                   {:sig-alg :unknown-future-alg
                                                    :ed25519-sig (basalt/bytes->hex (:ed25519-sig hyb-sig))}
                                                   crypto/verify)]
        (is (true? (:ok? v1-ok)))
        (is (= :ed25519 (:sig-alg v1-ok)))
        (is (true? (:ok? v2-ok)))
        (is (= :hybrid-ed25519-mldsa65 (:sig-alg v2-ok)))
        (is (false? (:ok? bad-alg)))
        (is (= :pqc-unsupported-sig-alg (:error bad-alg)))))))

;; =============================================================================
;; 4. Phase 2 MTU, BFT QC & BIP-030 Defense Ceiling Budget
;; =============================================================================

(deftest phase2-mtu-and-defense-ceiling-budget-test
  (testing "Pure Phase 2 MTU budget computes exact hybrid QC sizes against defense/core.cljc ceilings"
    (let [unanchored-cap (:max-frame-bytes-unanchored defense/default-defense-policy)
          auth-cap (:max-frame-bytes-authenticated defense/default-defense-policy)
          qc3 (pqc/phase2-mtu-budget {:quorum-sigs 3 :payload-bytes 1024})
          qc4 (pqc/phase2-mtu-budget {:quorum-sigs 4 :payload-bytes 1024})
          qc4-large (pqc/phase2-mtu-budget {:quorum-sigs 4 :payload-bytes 4096})
          chk-auth (pqc/check-phase2-frame-budget qc4 {:max-frame-bytes-unanchored unanchored-cap
                                                       :max-frame-bytes-authenticated auth-cap
                                                       :transport-class :authenticated})
          chk-unanch-over (pqc/check-phase2-frame-budget qc4-large {:max-frame-bytes-unanchored unanchored-cap
                                                                    :max-frame-bytes-authenticated auth-cap
                                                                    :transport-class :unanchored})]
      (is (= 3373 (:hybrid-sig-bytes qc3)))
      (is (= 1984 (:hybrid-pk-bytes qc3)))
      (is (= 10119 (:qc-sigs-bytes qc3)))
      (is (= 13492 (:qc-sigs-bytes qc4)))
      (is (true? (:ok? chk-auth)))
      (is (<= (:total-bytes qc4) auth-cap))
      (is (false? (:ok? chk-unanch-over)))
      (is (= :pqc-frame-exceeds-budget (:error chk-unanch-over)))
      (is (= :fx/diagnose (get-in chk-unanch-over [:diagnose :fx/type]))))))
