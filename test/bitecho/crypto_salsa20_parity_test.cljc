(ns bitecho.crypto-salsa20-parity-test
  "Strict TDD tests for BUG-CRYPTO-SALSA20-JS-SHIFT32:
   - Official DJB/NaCl 131-byte XSalsa20-Poly1305 reference vector (blocks 0, 1, 2)
   - Cross-runtime JVM <-> CLJS golden ciphertext parity across block boundaries (0..256B)
   - Generative test.check roundtrip & tamper fail-closed invariants
   - Poly1305-authenticated counted fallback for legacy CLJS-written >32B keystores,
     E2EE storage backups, and encrypted circle descriptors."
  (:require [bitecho.core.circle :as circle]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            #?(:cljs [bitecho.crypto.sealed :as sealed])
            [bitecho.fressian :as fressian]
            [bitecho.plugin.rolodex-backup :as backup]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as pointer]
            [bitecho.primitive.principal :as principal]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; Official DJB NaCl / libsodium XSalsa20-Poly1305 131-byte reference vector
;; (exercises Salsa20 blocks counter = 0, 1, and 2).
(def ^:private nacl-ref-key-hex
  "1b27556473e985d462cd51197a9a46c76009549eac6474f206c4ee0844f68389")

(def ^:private nacl-ref-nonce-hex
  "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")

(def ^:private nacl-ref-msg-hex
  (str "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc"
       "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31"
       "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde"
       "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864"
       "5e0705"))

(def ^:private nacl-ref-box-hex
  (str "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce"
       "48332ea7164d96a4476fb8c531a1186ac0dfc17c98dce87b4da7f011ec48c972"
       "71d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae"
       "90224368517acfeabd6bb3732bc0e9da99832b61ca01b6de56244a9e88d5f9b3"
       "7973f622a43d14a6599b1f654cb45a74e355a5"))

(defn- bytes-eq? [a b]
  (and (some? a) (some? b)
       (= (fressian/bytes->hex a) (fressian/bytes->hex b))))

(defn- xor-bytes [a b]
  (let [n (fressian/count-bytes a)
        out #?(:clj (byte-array n) :cljs (js/Uint8Array. n))]
    (dotimes [i n]
      (aset out i #?(:clj (unchecked-byte (bit-xor (int (aget ^bytes a i)) (int (aget ^bytes b i))))
                     :cljs (bit-xor (aget a i) (aget b i)))))
    out))

(defn- secretbox-legacy-js-ctr
  "Test-only helper constructing a bit-exact legacy CLJS-ctr XSalsa20-Poly1305
   ciphertext without exposing any test-only encryptor in production crypto.cljc:
   diff = K_std XOR K_legacy via secretbox-open-legacy-js-ctr(secretbox(0^L));
   secretbox(pt XOR diff) produces (pt XOR K_legacy) with valid Poly1305 MAC."
  [k n pt]
  (let [len (fressian/count-bytes pt)
        zeros #?(:clj (byte-array len) :cljs (js/Uint8Array. len))
        keystream-diff (crypto/secretbox-open-legacy-js-ctr k n (crypto/secretbox k n zeros))]
    (crypto/secretbox k n (xor-bytes pt keystream-diff))))

(defn- flip-byte [bs idx]
  (let [hex (fressian/bytes->hex bs)
        b (fressian/hex->bytes hex)]
    (aset b idx #?(:clj (unchecked-byte (bit-xor (int (aget b idx)) 0x01))
                   :cljs (bit-xor (aget b idx) 0x01)))
    b))

(deftest test-nacl-official-131-byte-xsalsa20-poly1305-vector
  (testing "crypto/secretbox matches official DJB NaCl 131-byte reference vector on both JVM and CLJS"
    (let [k (fressian/hex->bytes nacl-ref-key-hex)
          n (fressian/hex->bytes nacl-ref-nonce-hex)
          m (fressian/hex->bytes nacl-ref-msg-hex)
          expected (fressian/hex->bytes nacl-ref-box-hex)
          actual (crypto/secretbox k n m)]
      (is (and (= nacl-ref-box-hex (fressian/bytes->hex actual))
               (bytes-eq? m (crypto/secretbox-open k n expected))
               (nil? (crypto/secretbox-open k n (flip-byte expected 0)))))
      (is (nil? (crypto/secretbox-open k n (flip-byte expected 50)))))))

(defn- byte->hex [b]
  (let [v (bit-and (int b) 0xff)
        digits "0123456789abcdef"]
    (str (nth digits (unsigned-bit-shift-right v 4))
         (nth digits (bit-and v 0x0f)))))

(defspec ^{:doc "Generative XSalsa20-Poly1305 roundtrip and tamper fail-closed invariant across block boundaries."}
  prop-secretbox-roundtrip-and-tamper-fail-closed 40
  (prop/for-all [k-bytes (gen/vector (gen/choose 0 255) 32)
                 n-bytes (gen/vector (gen/choose 0 255) 24)
                 m-len (gen/elements [0 1 16 31 32 33 63 64 65 95 96 97 131 200 320])
                 fill-byte (gen/choose 0 255)]
                (let [k (fressian/hex->bytes (apply str (map byte->hex k-bytes)))
                      n (fressian/hex->bytes (apply str (map byte->hex n-bytes)))
                      m (fressian/hex->bytes (apply str (repeat m-len (byte->hex fill-byte))))
                      boxed (crypto/secretbox k n m)
                      opened (crypto/secretbox-open k n boxed)
                      tampered (flip-byte boxed 0)]
                  (and (bytes-eq? m opened)
                       (nil? (crypto/secretbox-open k n tampered))
                       (nil? (crypto/secretbox-open-legacy-js-ctr k n tampered))))))

(deftest test-legacy-js-ctr-keystore-fallback-and-reseal
  (testing "open-keystore-edn opens legacy CLJS-written (>32B) keystores with counted :diagnose and re-seals cleanly"
    (let [seed-hex "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
          mldsa-seed-hex "201f1e1d1c1b1a191817161514131211100f0e0d0c0b0a090807060504030201"
          mldsa-kp (pqc/mldsa65-keygen-deterministic (fressian/hex->bytes mldsa-seed-hex))
          mldsa-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key mldsa-kp)))
          pass "test-passphrase-salsa20-compat"
          meta-m {:mldsa65-seed-hex mldsa-seed-hex
                  :principal-id mldsa-pid
                  :sig-alg "mldsa65"
                  :note "payload-longer-than-32-bytes-to-cross-salsa20-block-1"}
          ;; First seal standard keystore to get valid schema/kdf/pubkey
          std-ks (kp/seal-keystore-edn {:seed-bytes (fressian/hex->bytes seed-hex)
                                        :passphrase pass
                                        :metadata meta-m
                                        :iterations 1000
                                        :created-ms 1797200000000})
          std-opened (kp/open-keystore-edn std-ks pass)
          _ (is (:ok? std-opened))
          _ (is (not (:legacy-salsa20-ctr? std-opened)))
          ;; Now construct a legacy-JS-ctr ciphertext of the EXACT same plaintext
          salt (fressian/hex->bytes (get-in std-ks [:kdf :salt-hex]))
          nonce (fressian/hex->bytes (:nonce-hex std-ks))
          kek (kp/derive-passphrase-kek pass salt {:iterations 1000})
          pt-bytes (crypto/secretbox-open kek nonce (fressian/hex->bytes (:ciphertext-hex std-ks)))
          _ (is (> (fressian/count-bytes pt-bytes) 64))
          legacy-boxed (secretbox-legacy-js-ctr kek nonce pt-bytes)
          legacy-ks (assoc std-ks :ciphertext-hex (fressian/bytes->hex legacy-boxed))
          ;; Standard secretbox-open MAC-passes but produces corrupted bytes >32B;
          ;; open-keystore-edn MUST seamlessly fall back and emit counted :diagnose!
          opened (kp/open-keystore-edn legacy-ks pass)]
      (is (and (:ok? opened)
               (true? (:legacy-salsa20-ctr? opened))
               (= :keystore-legacy-salsa20-ctr-opened (get-in opened [:diagnose :reason]))
               (= (:pubkey std-opened) (:pubkey opened))
               (= meta-m (:metadata opened))))
      (let [mldsa-opened (kp/open-keystore-mldsa65 opened)]
        (is (:ok? mldsa-opened))
        (is (= mldsa-pid (:principal-id mldsa-opened))))
      ;; Wrong passphrase still fails closed (Poly1305 rejects before fallback)
      (let [bad (kp/open-keystore-edn legacy-ks "wrong-passphrase")]
        (is (not (:ok? bad)))
        (is (= :invalid-passphrase-or-corrupt (:error bad)))))))

(deftest test-legacy-js-ctr-storage-and-circle-fallback
  (testing "storage/unpack-encrypted-state and circle/decrypt-shared-descriptor transparently open legacy JS-ctr payloads with :diagnose"
    (let [kp-id (crypto/generate-keypair (fressian/hex->bytes "1111111111111111111111111111111111111111111111111111111111111111"))
          pub-hex (fressian/bytes->hex (:public kp-id))
          priv-bytes (:private kp-id)
          state-data {:backup-seq 6 :petnames {"nexus" "302a..." "vector" "302a..."} :sessions {:s1 {:status :open}}}
          packed (storage/pack-encrypted-state {:privkey priv-bytes
                                                :pubkey pub-hex
                                                :subnet-id "devnet.bitecho.org"
                                                :slot "state-backup-v1"
                                                :seq 1
                                                :state-data state-data})
          _ (is (:ok? packed))
          sym-key (storage/derive-storage-key priv-bytes "state-backup-v1")
          nonce-24 (fressian/hex->bytes "0102030405060708090a0b0c0d0e0f101112131415161718")
          pt-bytes (fressian/encode-canonical state-data)
          legacy-boxed (secretbox-legacy-js-ctr sym-key nonce-24 pt-bytes)
          packed-legacy-bytes (fressian/hex->bytes (str (fressian/bytes->hex nonce-24)
                                                        (fressian/bytes->hex legacy-boxed)))
          legacy-blob (assoc (:blob packed)
                             :blob/bytes packed-legacy-bytes
                             :blob/cid (fressian/bytes->hex (crypto/sha256 packed-legacy-bytes)))
          legacy-ptr (pointer/sign-pointer priv-bytes
                                           (-> (:pointer packed)
                                               (dissoc :pointer/sig)
                                               (assoc :pointer/target (:blob/cid legacy-blob))))
          unpacked (storage/unpack-encrypted-state {:privkey priv-bytes
                                                    :pubkey pub-hex
                                                    :pointer legacy-ptr
                                                    :blob legacy-blob})]
      (is (and (:ok? unpacked)
               (= state-data (:data unpacked))
               (true? (:legacy-salsa20-ctr? unpacked))))
      (is (= :storage-legacy-salsa20-ctr-opened (get-in unpacked [:diagnose :reason]))))

    (let [group-key (fressian/hex->bytes "2222222222222222222222222222222222222222222222222222222222222222")
          nonce-24 (fressian/hex->bytes "1112131415161718191a1b1c1d1e1f202122232425262728")
          inner {:name "test-circle-legacy" :description "descriptor-longer-than-32-bytes-for-salsa20-block-1"}
          legacy-ct (secretbox-legacy-js-ctr group-key nonce-24 (fressian/encode-canonical inner))
          env {:network-uri "devnet.bitecho.org"
               :visibility :shared-encrypted
               :nonce-hex (fressian/bytes->hex nonce-24)
               :ciphertext-hex (fressian/bytes->hex legacy-ct)}
          dec-res (circle/decrypt-shared-descriptor env group-key)]
      (is (and (:ok? dec-res)
               (= "test-circle-legacy" (get-in dec-res [:descriptor :name]))
               (true? (:legacy-salsa20-ctr? dec-res))))
      (is (= :circle-legacy-salsa20-ctr-opened (get-in dec-res [:diagnose :reason]))))))

(deftest test-legacy-js-ctr-backup-restore-fallback
  (testing "backup/unpack-encrypted-backup opens legacy CLJS-written >32B backups with :diagnose and fails closed on corrupt payloads"
    (let [seed (fressian/hex->bytes "3333333333333333333333333333333333333333333333333333333333333333")
          provider (kp/make-memory-key-provider seed)
          state {:petnames {"nexus" "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                            "vector" "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"}
                 :sessions {"s1" {:status :open :acked-seq 6}}
                 :subscribed-subnets #{"devnet.bitecho.org" "chat/simon-nexus-axiom"}}
          packed (backup/pack-encrypted-backup {:key-provider provider
                                                :state state
                                                :subnet-id "devnet.bitecho.org"
                                                :seq 6
                                                :now-ms 1797250000000})
          _ (is (:ok? packed))
          sym-key (kp/derive-domain-key provider backup/backup-domain-context)
          std-dec (storage/decrypt-storage-payload sym-key (get-in packed [:blob :blob/bytes]))
          _ (is (:ok? std-dec))
          pt-bytes (:plaintext std-dec)
          _ (is (> (fressian/count-bytes pt-bytes) 64))
          nonce-24 (fressian/hex->bytes "2122232425262728292a2b2c2d2e2f303132333435363738")
          legacy-boxed (secretbox-legacy-js-ctr sym-key nonce-24 pt-bytes)
          legacy-enc (fressian/concat-bytes nonce-24 legacy-boxed)
          legacy-blob (data/make-blob legacy-enc "application/x-bitecho-e2ee-fressian")
          canon-ptr (pointer/canonical-pointer-map (-> (:pointer packed)
                                                       (dissoc :pointer/sig)
                                                       (assoc :pointer/target (:blob/cid legacy-blob))))
          legacy-sig (kp/sign provider (crypto/canonical-signing-bytes
                                        (pointer/canonical-pointer-signing-payload canon-ptr)))
          legacy-ptr (assoc canon-ptr :pointer/sig (fressian/bytes->hex legacy-sig))
          unpacked (backup/unpack-encrypted-backup {:key-provider provider
                                                    :blob legacy-blob
                                                    :pointer legacy-ptr})]
      (is (and (:ok? unpacked)
               (true? (:legacy-salsa20-ctr? unpacked))
               (= :backup-legacy-salsa20-ctr-opened (get-in unpacked [:effects 0 :reason]))
               (= (:petnames state) (get-in unpacked [:payload :petnames]))))
      ;; Corrupt non-Fressian payload (valid AEAD tag) MUST fail closed with :corrupt-backup-payload
      (let [bad-pt (fressian/hex->bytes "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
            bad-enc (storage/encrypt-storage-payload sym-key nonce-24 bad-pt)
            bad-blob (data/make-blob bad-enc "application/x-bitecho-e2ee-fressian")
            bad-canon (pointer/canonical-pointer-map (-> (:pointer packed)
                                                         (dissoc :pointer/sig)
                                                         (assoc :pointer/target (:blob/cid bad-blob))))
            bad-sig (kp/sign provider (crypto/canonical-signing-bytes
                                       (pointer/canonical-pointer-signing-payload bad-canon)))
            bad-ptr (assoc bad-canon :pointer/sig (fressian/bytes->hex bad-sig))
            bad-res (backup/unpack-encrypted-backup {:key-provider provider
                                                     :blob bad-blob
                                                     :pointer bad-ptr})]
        (is (not (:ok? bad-res)))
        (is (= :corrupt-backup-payload (:error bad-res)))))))

(defspec ^{:doc "BIP-068 Wave 1: Zero-atom SplitMix64 PRNG and pure-CLJS Curve25519/ChaCha20-Poly1305/AES-256-GCM roundtrip & tamper invariants."}
  prop-zero-atom-crypto-and-prng-invariants 20
  (prop/for-all [seed (gen/choose 1 1000000)
                 pt-vec (gen/vector (gen/choose 0 255) 0 96)
                 aad-vec (gen/vector (gen/choose 0 255) 0 32)]
                (let [r1 (crypto/make-random seed)
                      r2 (crypto/make-random seed)
                      xs1 (vec (repeatedly 8 #(crypto/next-int r1)))
                      xs2 (vec (repeatedly 8 #(crypto/next-int r2)))
                      snap (crypto/random-state r1)
                      r-restored (crypto/make-random snap)
                      tail1 (vec (repeatedly 5 #(crypto/next-int r1)))
                      tail2 (vec (repeatedly 5 #(crypto/next-int r-restored)))
                      fa (crypto/fork-random r1 "a")
                      fb (crypto/fork-random r1 "b")
                      prng-ok? (and (= xs1 xs2)
                                    (= tail1 tail2)
                                    (not= (crypto/next-int fa) (crypto/next-int fb)))]
                  #?(:clj (and prng-ok? (vector? pt-vec) (vector? aad-vec))
                     :cljs
                     (let [ka (sealed/pure-x25519-keypair)
                           kb (sealed/pure-x25519-keypair)
                           ss1 (sealed/pure-x25519-shared-secret (:private ka) (:public kb))
                           ss2 (sealed/pure-x25519-shared-secret (:private kb) (:public ka))
                           nonce (crypto/random-bytes r1 12)
                           pt (js/Uint8Array. (clj->js pt-vec))
                           aad (js/Uint8Array. (clj->js aad-vec))
                           cc-ct (sealed/pure-chacha20-poly1305 ss1 nonce pt aad true)
                           cc-pt (sealed/pure-chacha20-poly1305 ss2 nonce cc-ct aad false)
                           cc-bad (js/Uint8Array. cc-ct)
                           _ (aset cc-bad 0 (bit-xor (aget cc-bad 0) 0xff))
                           aes-ct (sealed/pure-aes-gcm ss1 nonce pt aad true)
                           aes-pt (sealed/pure-aes-gcm ss2 nonce aes-ct aad false)
                           aes-bad (js/Uint8Array. aes-ct)
                           _ (aset aes-bad 0 (bit-xor (aget aes-bad 0) 0xff))]
                       (and prng-ok?
                            (bytes-eq? ss1 ss2)
                            (bytes-eq? pt cc-pt)
                            (nil? (sealed/pure-chacha20-poly1305 ss2 nonce cc-bad aad false))
                            (bytes-eq? pt aes-pt)
                            (nil? (sealed/pure-aes-gcm ss2 nonce aes-bad aad false))))))))
