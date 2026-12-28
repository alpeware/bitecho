(ns bitecho.bip047-pqc-crypto-agility-test
  "BIP-047 Phase 1: Post-Quantum Cryptography (PQC) & Crypto-Agility Strict-TDD Tests (Rules 1, 2, 5).
   Verifies:
   1. Sealed & signature crypto-suite registries and fail-closed unknown-suite rejection with `:diagnose`.
   2. Hybrid `suite-v2-x25519-mlkem768-*` negotiation and N+1 fallback to `suite-v1-*`.
   3. Pure HKDF-SHA256 hybrid combiner non-degeneracy and invalid-input fail-closed `:diagnose`.
   4. Hybrid `derive-hybrid-session-keys` + `seal-message` / `open-message` round-trip and anti-downgrade.
   5. Additive envelope `:suite-id` tagging/validation (default `:ed25519`, fail-closed unknown `:suite-id`).
   6. Live native JDK 25+ FIPS 203 `ML-KEM-768` `IPqcKem` keygen/encapsulate/decapsulate end-to-end handshake."
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- gen-non-zero-32b
  []
  (gen/fmap (fn [bs]
              (let [arr #?(:clj (byte-array bs)
                           :cljs (js/Uint8Array. (clj->js bs)))]
                ;; Guarantee at least one non-zero byte
                #?(:clj (when (every? zero? bs)
                          (aset arr 0 (byte 1)))
                   :cljs (when (every? zero? bs)
                           (aset arr 0 1)))
                arr))
            (gen/vector (gen/choose 0 255) 32)))

(defn- bytes=
  [a b]
  (and (some? a)
       (some? b)
       (= (fressian/bytes->hex a) (fressian/bytes->hex b))))

;; =============================================================================
;; 1. Suite Registry & Fail-Closed Unknown Suite Rejection (Rules 1 & 5)
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 1: Registered sealed & signature suites resolve deterministically; arbitrary unknown suites fail closed with counted :diagnose."}
  prop-bip047-suite-registry-and-unknown-suite-fail-closed 40
  (prop/for-all
   [bad-suffix (gen/not-empty gen/string-alphanumeric)]
   (let [unknown-sealed (str "suite-v99-unknown-" bad-suffix)
         unknown-sig (keyword (str "sig-unknown-" bad-suffix))
         r-v1 (pqc/resolve-sealed-suite sealed/suite-v1-aes256gcm)
         r-v2 (pqc/resolve-sealed-suite sealed/suite-v2-x25519-mlkem768-aes256gcm)
         r-bad-sealed (pqc/resolve-sealed-suite unknown-sealed)
         r-nil-sealed (pqc/resolve-sealed-suite nil)
         r-ed (crypto/resolve-signature-suite :ed25519)
         r-hyb (crypto/resolve-signature-suite :hybrid-ed25519-mldsa65)
         r-bad-sig (crypto/resolve-signature-suite unknown-sig)]
     (and (true? (:ok? r-v1))
          (false? (get-in r-v1 [:suite :pqc?]))
          (true? (:ok? r-v2))
          (true? (get-in r-v2 [:suite :pqc?]))
          (= :ml-kem-768 (get-in r-v2 [:suite :kem]))
          (false? (:ok? r-bad-sealed))
          (= :unknown-crypto-suite (:error r-bad-sealed))
          (= :fx/diagnose (get-in r-bad-sealed [:diagnose :fx/type]))
          (= :unknown-crypto-suite (get-in r-bad-sealed [:diagnose :reason]))
          (false? (:ok? r-nil-sealed))
          (true? (:ok? r-ed))
          (true? (:ok? r-hyb))
          (true? (get-in r-hyb [:suite :pqc?]))
          (false? (:ok? r-bad-sig))
          (= :unknown-signature-suite (:error r-bad-sig))
          (= :fx/diagnose (get-in r-bad-sig [:diagnose :fx/type]))))))

;; =============================================================================
;; 2. Hybrid Negotiation & N+1 Fallback Compatibility
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 1: Hybrid peers negotiate suite-v2-x25519-mlkem768-*; legacy v1 peers cleanly fall back to suite-v1-*."}
  prop-bip047-hybrid-negotiation-and-n-plus-1-fallback 30
  (prop/for-all
   [legacy-suite (gen/elements [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305])
    hybrid-suite (gen/elements [sealed/suite-v2-x25519-mlkem768-aes256gcm
                                sealed/suite-v2-x25519-mlkem768-chacha20poly1305])]
   (let [both-hybrid (sealed/negotiate-crypto-suite [hybrid-suite legacy-suite]
                                                    sealed/hybrid-default-crypto-suites)
         n-plus-1 (sealed/negotiate-crypto-suite [hybrid-suite legacy-suite]
                                                 [legacy-suite])
         unknown-only (sealed/negotiate-crypto-suite ["suite-v99-bogus"]
                                                     sealed/hybrid-default-crypto-suites)]
     (and (true? (:ok? both-hybrid))
          (= hybrid-suite (:selected-suite both-hybrid))
          (true? (sealed/hybrid-suite? (:selected-suite both-hybrid)))
          (true? (:ok? n-plus-1))
          (= legacy-suite (:selected-suite n-plus-1))
          (false? (sealed/hybrid-suite? (:selected-suite n-plus-1)))
          (false? (:ok? unknown-only))
          (= "no-mutually-supported-crypto-suite" (:error unknown-only))))))

;; =============================================================================
;; 3. Hybrid Combiner Non-Degeneracy & Fail-Closed Invalid Inputs
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 1: HKDF-SHA256 hybrid combiner depends on x25519_ss, mlkem768_ss, and session_id; invalid inputs fail closed with :diagnose."}
  prop-bip047-hybrid-combiner-non-degeneracy-and-fail-closed 30
  (prop/for-all
   [x-ss (gen-non-zero-32b)
    m-ss (gen-non-zero-32b)
    sid (gen/not-empty gen/string-alphanumeric)]
   (let [flip-first (fn [arr]
                      (let [copy #?(:clj (aclone ^bytes arr)
                                    :cljs (js/Uint8Array. arr))]
                        #?(:clj (aset copy 0 (unchecked-byte (bit-xor (aget copy 0) 1)))
                           :cljs (aset copy 0 (bit-xor (aget copy 0) 1)))
                        copy))
         r1 (pqc/combine-hybrid-shared-secret x-ss m-ss sid sealed/hkdf-sha256)
         r1-again (pqc/combine-hybrid-shared-secret x-ss m-ss sid sealed/hkdf-sha256)
         r-diff-x (pqc/combine-hybrid-shared-secret (flip-first x-ss) m-ss sid sealed/hkdf-sha256)
         r-diff-m (pqc/combine-hybrid-shared-secret x-ss (flip-first m-ss) sid sealed/hkdf-sha256)
         r-diff-sid (pqc/combine-hybrid-shared-secret x-ss m-ss (str sid "-alt") sealed/hkdf-sha256)
         short-bytes #?(:clj (byte-array 16) :cljs (js/Uint8Array. 16))
         zero-bytes #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))
         r-bad-len (pqc/combine-hybrid-shared-secret short-bytes m-ss sid sealed/hkdf-sha256)
         r-bad-zero (pqc/combine-hybrid-shared-secret x-ss zero-bytes sid sealed/hkdf-sha256)
         r-bad-nil-sid (pqc/combine-hybrid-shared-secret x-ss m-ss nil sealed/hkdf-sha256)
         r-bad-blank-sid (pqc/combine-hybrid-shared-secret x-ss m-ss "   " sealed/hkdf-sha256)]
     (and (true? (:ok? r1))
          (= 32 (fressian/count-bytes (:shared-secret r1)))
          (bytes= (:shared-secret r1) (:shared-secret r1-again))
          (not (bytes= (:shared-secret r1) (:shared-secret r-diff-x)))
          (not (bytes= (:shared-secret r1) (:shared-secret r-diff-m)))
          (not (bytes= (:shared-secret r1) (:shared-secret r-diff-sid)))
          (false? (:ok? r-bad-len))
          (= :pqc-combiner-invalid-input (:error r-bad-len))
          (= :fx/diagnose (get-in r-bad-len [:diagnose :fx/type]))
          (false? (:ok? r-bad-zero))
          (= :pqc-combiner-invalid-input (:error r-bad-zero))
          (false? (:ok? r-bad-nil-sid))
          (= :invalid-session-id (:detail r-bad-nil-sid))
          (false? (:ok? r-bad-blank-sid))
          (= :invalid-session-id (:detail r-bad-blank-sid))))))

;; =============================================================================
;; 4. Hybrid Sealed Session Keys + AEAD Round-Trip & Anti-Downgrade
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 1: Hybrid derive-hybrid-session-keys + seal-message/open-message round-trip under suite-v2-* and reject downgrade suite mismatch."}
  prop-bip047-hybrid-sealed-roundtrip-and-anti-downgrade 25
  (prop/for-all
   [mlkem-ss (gen-non-zero-32b)
    suite (gen/elements [sealed/suite-v2-x25519-mlkem768-aes256gcm
                         sealed/suite-v2-x25519-mlkem768-chacha20poly1305])
    msg-str (gen/not-empty gen/string-ascii)
    seq-n (gen/choose 1 1000)]
   (let [kp-a (sealed/generate-x25519-keypair)
         kp-b (sealed/generate-x25519-keypair)
         sid (str "sess-pqc-" seq-n)
         ka (sealed/derive-hybrid-session-keys (:private kp-a) (:public kp-b) mlkem-ss sid :caller)
         kb (sealed/derive-hybrid-session-keys (:private kp-b) (:public kp-a) mlkem-ss sid :callee)
         pt (fressian/utf8->bytes msg-str)
         aad (fressian/utf8->bytes sid)
         sealed-frame (sealed/seal-message (:tx-key ka) seq-n pt aad suite)
         opened (sealed/open-message (:rx-key kb) seq-n (:ciphertext sealed-frame) aad suite (:suite sealed-frame))
         downgraded (sealed/open-message (:rx-key kb) seq-n (:ciphertext sealed-frame) aad suite sealed/suite-v1-aes256gcm)]
     (and (true? (:ok? ka))
          (true? (:ok? kb))
          (= suite (:suite sealed-frame))
          (bytes= pt opened)
          (nil? downgraded)))))

;; =============================================================================
;; 5. Additive Envelope :suite-id Plumbing (N+1 Default & Fail-Closed Unknown)
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 1: Omitted :suite-id defaults to :ed25519 for N+1 compat; valid tags validate; unknown :suite-id fails closed with :diagnose."}
  prop-bip047-envelope-suite-id-plumbing 30
  (prop/for-all
   [bad-tag (gen/not-empty gen/string-alphanumeric)]
   (let [legacy-env {:type :gossip :payload "hello"}
         v-legacy (crypto/validate-envelope-suite legacy-env)
         tagged (crypto/tag-envelope-suite legacy-env :ed25519)
         v-tagged (crypto/validate-envelope-suite (:envelope tagged))
         bad-env (assoc legacy-env :suite-id (keyword (str "bogus-" bad-tag)))
         v-bad (crypto/validate-envelope-suite bad-env)
         bad-tag-res (crypto/tag-envelope-suite legacy-env (keyword (str "bogus-" bad-tag)))]
     (and (true? (:ok? v-legacy))
          (= :ed25519 (:suite-id v-legacy))
          (true? (:defaulted? v-legacy))
          (true? (:ok? tagged))
          (= :ed25519 (get-in tagged [:envelope :suite-id]))
          (true? (:ok? v-tagged))
          (false? (:defaulted? v-tagged))
          (false? (:ok? v-bad))
          (= :unknown-signature-suite (:error v-bad))
          (= :fx/diagnose (get-in v-bad [:diagnose :fx/type]))
          (false? (:ok? bad-tag-res))))))

;; =============================================================================
;; 6. FIPS 203 / 204 Size Constants & Live Native JDK 25+ ML-KEM-768 Handshake
;; =============================================================================

(deftest test-bip047-fips-size-constants-and-suite-predicates
  (testing "FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 byte-size constants match BIP-047 §2/§4"
    (is (= 1184 pqc/mlkem768-ek-bytes))
    (is (= 1206 pqc/mlkem768-spki-ek-bytes))
    (is (= 1088 pqc/mlkem768-ct-bytes))
    (is (= 32 pqc/mlkem768-ss-bytes))
    (is (= 1952 pqc/mldsa65-pk-bytes))
    (is (= 3309 pqc/mldsa65-sig-bytes))
    (is (true? (sealed/hybrid-suite? sealed/suite-v2-x25519-mlkem768-aes256gcm)))
    (is (false? (sealed/hybrid-suite? sealed/suite-v1-aes256gcm)))
    (is (= :ed25519 crypto/default-signature-suite))))

(deftest test-bip047-derive-hybrid-session-keys-x25519-fail-closed
  (testing "L1: Malformed X25519 key inputs fail closed with :pqc-x25519-failed + :diagnose instead of throwing"
    (let [mlkem-ss (fressian/hex->bytes "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
          res (sealed/derive-hybrid-session-keys "not-valid-hex" "also-bad" mlkem-ss "sess-x" :initiator)]
      (is (false? (:ok? res)))
      (is (= :pqc-x25519-failed (:error res)))
      (is (= :fx/diagnose (get-in res [:diagnose :fx/type]))))))

#?(:clj
   (deftest test-bip047-jdk25-mlkem768-provider-and-fail-closed
     (testing "Native JDK 25+ FIPS 203 ML-KEM-768 IPqcKem provider executes full hybrid handshake when available, or fails closed cleanly on JDK < 25"
       (let [prov (pqc/make-jdk-mlkem768-provider)]
         (if (pqc/jdk-mlkem768-available?)
           (let [kp-kem (pqc/mlkem768-keygen prov)
                 enc-res (pqc/mlkem768-encapsulate prov (:public-key kp-kem))
                 dec-res (pqc/mlkem768-decapsulate prov (:private-key kp-kem) (:ciphertext enc-res))
                 kp-a (sealed/generate-x25519-keypair)
                 kp-b (sealed/generate-x25519-keypair)
                 ka (sealed/derive-hybrid-session-keys (:private kp-a) (:public kp-b) (:shared-secret enc-res) "sess-jdk25-live" :caller)
                 kb (sealed/derive-hybrid-session-keys (:private kp-b) (:public kp-a) (:shared-secret dec-res) "sess-jdk25-live" :callee)
                 pt (fressian/utf8->bytes "post-quantum-hello")
                 frame (sealed/seal-message (:tx-key ka) 1 pt nil sealed/suite-v2-x25519-mlkem768-aes256gcm)
                 opened (sealed/open-message (:rx-key kb) 1 (:ciphertext frame) nil
                                             sealed/suite-v2-x25519-mlkem768-aes256gcm
                                             (:suite frame))
                 bad-ek (pqc/mlkem768-encapsulate prov (byte-array 32))
                 bad-ct (pqc/mlkem768-decapsulate prov (:private-key kp-kem) (byte-array 32))]
             (is (true? (:ok? kp-kem)))
             (is (true? (:ok? enc-res)))
             (is (= pqc/mlkem768-ct-bytes (alength ^bytes (:ciphertext enc-res))))
             (is (= pqc/mlkem768-ss-bytes (alength ^bytes (:shared-secret enc-res))))
             (is (true? (:ok? dec-res)))
             (is (bytes= (:shared-secret enc-res) (:shared-secret dec-res)))
             (is (bytes= pt opened))
             (is (false? (:ok? bad-ek)))
             (is (= :pqc-kem-invalid-key (:error bad-ek)))
             (is (= :fx/diagnose (get-in bad-ek [:diagnose :fx/type])))
             (is (false? (:ok? bad-ct)))
             (is (= :pqc-kem-invalid-ciphertext (:error bad-ct)))
             (is (= :fx/diagnose (get-in bad-ct [:diagnose :fx/type]))))
           (let [unavail (pqc/mlkem768-keygen prov)]
             (is (false? (:ok? unavail)))
             (is (= :pqc-provider-unavailable (:error unavail)))
             (is (= :fx/diagnose (get-in unavail [:diagnose :fx/type])))))))))
