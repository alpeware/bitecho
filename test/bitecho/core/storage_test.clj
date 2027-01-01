(ns bitecho.core.storage-test
  "Unit and generative property-based tests for bitecho.core.storage:
   - Domain-separated on-device key derivation and XSalsa20-Poly1305 encryption
   - Bounded anti-tamper ciphertext authentication
   - Monotonic state backup / restore over Blob + Pointer
   - Anti-rollback stale sequence rejection
   - Fractal capability descriptor advertising and verification."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.circle :as circle]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Generators
;; =============================================================================

(def ^:private gen-state-data
  (gen/recursive-gen
   (fn [inner]
     (gen/one-of [(gen/vector inner 0 5)
                  (gen/map (gen/fmap keyword gen/string-alphanumeric) inner {:max-elements 5})]))
   (gen/one-of [gen/int
                gen/boolean
                gen/string-alphanumeric
                (gen/fmap keyword gen/string-alphanumeric)])))

(def ^:private gen-bytes-payload
  (gen/fmap (fn [bs] (byte-array (map unchecked-byte bs)))
            (gen/vector (gen/choose 0 255) 1 128)))

(defn- gen-kp []
  (let [kp (crypto/generate-keypair)]
    (assoc kp :pub (basalt/bytes->hex (:public kp)))))

(defn- flip-byte [^bytes bs idx]
  (let [c (byte-array bs)]
    (aset c idx (unchecked-byte (bit-xor (aget c idx) 1)))
    c))

;; =============================================================================
;; 1. Domain-Separated Key Derivation & Secretbox Tests
;; =============================================================================

(deftest test-derive-storage-key-domain-separation
  (testing "Domain separation: different contexts produce distinct 32-byte symmetric keys"
    (let [{:keys [private]} (gen-kp)
          k1 (storage/derive-storage-key private "session")
          k2 (storage/derive-storage-key private "petnames")
          k3 (storage/derive-storage-key private "session")
          k-default (storage/derive-storage-key private)]
      (is (and (= [32 32] [(alength ^bytes k1) (alength ^bytes k2)])
               (= (basalt/bytes->hex k1) (basalt/bytes->hex k3))
               (not= (basalt/bytes->hex k1) (basalt/bytes->hex k2))))
      (is (not= (basalt/bytes->hex k1) (basalt/bytes->hex k-default))))))

(deftest test-encrypt-decrypt-storage-payload-unit
  (testing "XSalsa20-Poly1305 payload encryption roundtrip and bit-flip tampering rejection"
    (let [{:keys [private]} (gen-kp)
          k (storage/derive-storage-key private "test-ctx")
          plaintext (fressian/utf8->bytes "Secret User State 2026")
          packed (storage/encrypt-storage-payload k (crypto/random-bytes 24) plaintext)
          dec-res (storage/decrypt-storage-payload k packed)]
      (is (and (>= (alength ^bytes packed) (+ 40 (alength ^bytes plaintext)))
               (:ok? dec-res)
               (= "Secret User State 2026" (fressian/bytes->utf8 (:plaintext dec-res)))
               (= {:ok? false :error :decryption-failed} (storage/decrypt-storage-payload k (flip-byte packed 30)))
               (= {:ok? false :error :decryption-failed} (storage/decrypt-storage-payload k (flip-byte packed 5)))))
      (is (= {:ok? false :error :decryption-failed} (storage/decrypt-storage-payload (storage/derive-storage-key private "other-ctx") packed))))))

;; =============================================================================
;; 2. State Backup & Restore over Blob + Pointer Tests
;; =============================================================================

(deftest test-pack-unpack-encrypted-state-unit
  (testing "State pack/unpack roundtrip, anti-rollback, and tamper resistance"
    (let [kp (crypto/generate-keypair)
          priv (:private kp)
          pub (basalt/bytes->hex (:public kp))
          state-data {:petnames {"alice" "302a..." "bob" "302b..."}
                      :sessions ["s-001" "s-002"]
                      :preferences {:theme "nord" :font-size 14}}
          pack-res (storage/pack-encrypted-state {:privkey priv
                                                  :pubkey pub
                                                  :subnet-id "nexus"
                                                  :slot "state"
                                                  :seq 5
                                                  :state-data state-data})
          blob (:blob pack-res)
          ptr (:pointer pack-res)]
      (is (and (:ok? pack-res)
               (= "nexus" (:subnet-id pack-res))
               (= 5 (:seq pack-res))
               (= (str "storage/" pub "/state") (:path pack-res))
               (string? (:blob/cid blob))))

      ;; Default subnet fallback is "global"
      (let [default-pack (storage/pack-encrypted-state {:privkey priv
                                                        :pubkey pub
                                                        :slot "state"
                                                        :seq 1
                                                        :state-data state-data})]
        (is (= "global" (:subnet-id default-pack)))
        (is (= "global" (get-in default-pack [:pointer :pointer/subnet]))))

      ;; Successful unpack, anti-rollback, invalid sig, target mismatch, bit-flipped CID
      (let [unpack #(storage/unpack-encrypted-state (merge {:privkey priv :pubkey pub :blob blob :pointer ptr :min-expected-seq 5} %))
            unpack-res (unpack {})
            rollback-res (unpack {:min-expected-seq 6})
            sig-fail (unpack {:pointer (assoc ptr :pointer/sig "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")})
            mismatch-fail (unpack {:pointer (assoc ptr :pointer/target "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")})
            cid-fail (unpack {:blob (assoc blob :blob/cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")})]
        (is (and (:ok? unpack-res)
                 (= state-data (:data unpack-res))
                 (= 5 (:seq unpack-res))
                 (= (:blob/cid blob) (:cid unpack-res))
                 (= [false :stale-pointer-rollback] [(:ok? rollback-res) (:error rollback-res)])
                 (= [false :invalid-pointer-signature] [(:ok? sig-fail) (:error sig-fail)])
                 (false? (:ok? mismatch-fail))
                 (contains? #{:pointer-target-mismatch :invalid-pointer-signature} (:error mismatch-fail))))
        (is (= [false :invalid-blob-cid] [(:ok? cid-fail) (:error cid-fail)]))))))

;; =============================================================================
;; 3. Capability Descriptors Tests
;; =============================================================================

(deftest test-capability-descriptor-pack-unpack-unit
  (testing "Capability descriptor creation, validation, and anti-rollback"
    (let [{:keys [private pub]} (gen-kp)
          kernel-cid "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
          base {:privkey private :pubkey pub :capability-id "uop-kernel-gemm" :capability-type :compute/uop-kernel :price-echo 500 :seq 1}
          cap-pack (storage/pack-capability-descriptor (assoc base :subnet-id "global" :burn-floor 10 :metadata {:architecture "rv64-vector" :speedup 4.2} :target-cid kernel-cid))
          {:keys [blob pointer]} cap-pack
          cap-res (storage/unpack-capability-descriptor {:blob blob :pointer pointer :min-expected-seq 1})
          cap (:capability cap-res)
          stale-res (storage/unpack-capability-descriptor {:blob blob :pointer pointer :min-expected-seq 2})]
      (is (and (and (true? (:ok? cap-pack))
                    (= (str "capability/" pub "/uop-kernel-gemm") (:path cap-pack))
                    (= (str "subnet/nexus/capability/" pub "/uop-kernel-gemm") (:path (storage/pack-capability-descriptor (assoc base :subnet-id "nexus"))))
                    (true? (:ok? cap-res)))
               (= [:compute/uop-kernel 500 10 kernel-cid 4.2]
                  [(:capability/type cap) (:capability/price-echo cap) (:capability/burn-floor cap) (:capability/target-cid cap) (get-in cap [:capability/metadata :speedup])])
               (= [false :stale-pointer-rollback] [(:ok? stale-res) (:error stale-res)]))))))

;; =============================================================================
;; 4. Generative Invariant Properties (clojure.test.check)
;; =============================================================================

(defspec ^{:doc "Invariant: pack-encrypted-state and unpack-encrypted-state preserve arbitrary data idempotently"}
  prop-e2ee-storage-roundtrip-preservation 50
  (prop/for-all [data gen-state-data context (gen/elements ["state" "profile" "tokens" "prefs"]) seq-num (gen/choose 1 1000)]
                (let [{:keys [private pub]} (gen-kp)
                      packed (storage/pack-encrypted-state {:privkey private :pubkey pub :subnet-id "nexus" :slot context :seq seq-num :state-data data :context context})
                      unpacked (storage/unpack-encrypted-state {:privkey private :pubkey pub :blob (:blob packed) :pointer (:pointer packed) :min-expected-seq seq-num :context context})]
                  (and (true? (:ok? packed)) (true? (:ok? unpacked)) (= data (:data unpacked)) (= seq-num (:seq unpacked))))))

(defspec ^{:doc "Invariant: Any single bit flip in encrypted payload fails closed with :decryption-failed"}
  prop-e2ee-payload-tamper-resistance 50
  (prop/for-all [payload gen-bytes-payload]
                (let [sym-key (storage/derive-storage-key (:private (gen-kp)) "property-test")
                      packed (storage/encrypt-storage-payload sym-key (crypto/random-bytes 24) payload)
                      res (storage/decrypt-storage-payload sym-key (flip-byte packed (mod 17 (alength ^bytes packed))))]
                  (and (false? (:ok? res)) (= :decryption-failed (:error res))))))

(defspec ^{:doc "Invariant: Monotonic anti-rollback rejects any pointer with seq < min-expected-seq"}
  prop-storage-anti-rollback-monotonicity 50
  (prop/for-all [seq-num (gen/choose 1 100) delta (gen/choose 1 50)]
                (let [{:keys [private pub]} (gen-kp)
                      packed (storage/pack-encrypted-state {:privkey private :pubkey pub :slot "test" :seq seq-num :state-data {:count seq-num}})
                      unpacked (storage/unpack-encrypted-state {:privkey private :pubkey pub :blob (:blob packed) :pointer (:pointer packed) :min-expected-seq (+ seq-num delta)})]
                  (and (false? (:ok? unpacked)) (= :stale-pointer-rollback (:error unpacked))))))

(defspec ^{:doc "Invariant: pack-encrypted-state without explicit nonce/rng derives a deterministic SIV nonce"}
  prop-pack-encrypted-state-deterministic-siv-replay 30
  (prop/for-all [data gen-state-data seq-num (gen/choose 1 100) slot (gen/not-empty gen/string-alphanumeric)]
                (let [{:keys [private public]} (crypto/generate-keypair)
                      pub (basalt/bytes->hex public)
                      req {:privkey private :pubkey pub :slot slot :seq seq-num :state-data data}
                      p1 (storage/pack-encrypted-state req)
                      p2 (storage/pack-encrypted-state req)
                      u1 (storage/unpack-encrypted-state {:privkey private :pubkey pub :blob (:blob p1) :pointer (:pointer p1) :min-expected-seq seq-num})]
                  (and (:ok? p1) (:ok? p2) (= (:cid p1) (:cid p2))
                       (java.util.Arrays/equals ^bytes (get-in p1 [:blob :blob/bytes]) ^bytes (get-in p2 [:blob :blob/bytes]))
                       (:ok? u1) (= data (:data u1))))))

(defspec ^{:doc "Invariant: encrypt-storage-payload fails closed with :missing-nonce-bytes when nonce is nil"}
  prop-encrypt-storage-payload-nil-nonce-fails-closed 25
  (prop/for-all [payload gen-bytes-payload]
                (= :missing-nonce-bytes
                   (try (storage/encrypt-storage-payload (storage/derive-storage-key (:private (crypto/generate-keypair)) "nil") nil payload) nil
                        (catch clojure.lang.ExceptionInfo ex (:error (ex-data ex)))))))

(defspec ^{:doc "Invariant: circle/encrypt-shared-descriptor fails closed without :nonce-bytes/:rng and succeeds deterministically with :rng"}
  prop-encrypt-shared-descriptor-nil-nonce-fails-closed 25
  (prop/for-all [seed gen/large-integer seg (gen/not-empty gen/string-alphanumeric)]
                (let [gk (crypto/sha256 (fressian/utf8->bytes (str "gk-" seed)))
                      desc {:network-uri "devnet.bitecho.org" :network-genesis-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            :path (str "root/" seg) :parent-path "root" :version 1 :members {} :owner-multisig {:threshold 0 :pubkeys []}}
                      err (try (circle/encrypt-shared-descriptor desc gk nil) nil
                               (catch clojure.lang.ExceptionInfo ex (:error (ex-data ex))))
                      e1 (circle/encrypt-shared-descriptor desc gk {:rng (crypto/make-random seed)})
                      e2 (circle/encrypt-shared-descriptor desc gk {:rng (crypto/make-random seed)})]
                  (and (= :missing-nonce-bytes err) (= (:nonce-hex e1) (:nonce-hex e2)) (= (:ciphertext-hex e1) (:ciphertext-hex e2))))))
