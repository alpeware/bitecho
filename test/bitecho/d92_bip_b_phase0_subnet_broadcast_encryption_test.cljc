(ns bitecho.d92-bip-b-phase0-subnet-broadcast-encryption-test
  "BIP B Phase 0 (Lumen Draft 1 c46981b5..., Strict TDD Rules 1, 2, 5, 6):
   Pure Sans-IO encrypted subnet broadcast cipher, bucket padding, encrypt-then-sign envelope,
   confidentiality policy anti-downgrade, and hybrid X25519+ML-KEM-768 epoch keyboxes.
   Zero enforcement flip, zero fleet touch.
   Covers all 6 acceptance gates from BIP B §9 (`T-ENC-1` .. `T-ENC-6`):
   - `T-ENC-1`: Zero-knowledge wire confidentiality + tamper/AAD/wrong-key fail-closed (`U8`).
   - `T-ENC-2`: Strict Encrypt-Then-Sign ordering (forged sig rejects BEFORE key lookup/AEAD).
   - `T-ENC-3`: Confidentiality policy defaults & PQC anti-downgrade (`U12`).
   - `T-ENC-4`: Hybrid X25519+ML-KEM-768 epoch keyboxes & revocation cut-off (`U11`).
   - `T-ENC-5`: Deterministic cross-runtime vector parity & 192 KiB / 256 KiB MTU ceiling.
   - `T-ENC-6`: 256 B / 1 KiB bucket length padding & replay deduplication (`U15`)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-ed-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:pubkey-hex pk-hex
     :privkey-bytes (:private kp)
     :public-key (:public kp)}))

(defn- utf8 [s]
  (fressian/utf8->bytes s))

(defn- make-member-kem [seed]
  (let [ed (make-ed-id (str "ed-" seed))
        xkp (sealed/x25519-keypair-from-seed (crypto/sha256 (utf8 (str "x25519-" seed))))
        d (crypto/sha256 (utf8 (str "mlkem-d-" seed)))
        z (crypto/sha256 (utf8 (str "mlkem-z-" seed)))
        seed64 (basalt/hex->bytes (str (basalt/bytes->hex d) (basalt/bytes->hex z)))
        mkp (pqc/mlkem768-keygen-deterministic seed64)]
    {:member-id (:pubkey-hex ed)
     :ed ed
     :x25519-pub (:public xkp)
     :x25519-priv (:private xkp)
     :mlkem768-ek (:public-key mkp)
     :mlkem768-dk (:private-key mkp)}))

(defn- flip-first-hex-byte [hex-str]
  (let [b0 (subs hex-str 0 2)
        flipped (if (= b0 "ff") "00" "ff")]
    (str flipped (subs hex-str 2))))

;; =============================================================================
;; T-ENC-1: Zero-Knowledge Wire Confidentiality + Tamper/AAD/Wrong-Key Fail-Closed
;; =============================================================================

(deftest prop-t-enc-1-confidentiality-roundtrip-and-tamper-fail-closed
  (testing "Generative (Rule 1, T-ENC-1): both hybrid suites roundtrip cleanly, leak 0 plaintext, and fail closed on bit-flip/AAD/wrong-key"
    (let [alice (make-ed-id "t-enc-1-alice")
          res (tc/quick-check
               20
               (prop/for-all
                [suite (gen/elements [sb/mti-cipher-suite sb/secondary-cipher-suite])
                 sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "bitecho.org/dev"])
                 key-epoch (gen/choose 1 50)
                 sender-seq (gen/choose 1 1000)
                 secret-marker (gen/elements ["TOPSECRET-ALPHA-99" "LAUNCH-CODE-777" "PRIVATE-CIRCLE-NOTE"])]
                (let [master-key (crypto/sha256 (utf8 (str "mk-" sub "-" key-epoch)))
                      wrong-key (crypto/sha256 (utf8 (str "wrong-" sub "-" key-epoch)))
                      salt (subvec (vec (crypto/sha256 (utf8 (str "salt-" sender-seq "-" secret-marker)))) 0 16)
                      salt-bytes #?(:clj (byte-array salt)
                                    :cljs (js/Uint8Array. (clj->js salt)))
                      sealed-res (sb/seal-subnet-broadcast
                                  {:subnet-id sub
                                   :key-epoch key-epoch
                                   :suite-id suite
                                   :sender (:pubkey-hex alice)
                                   :privkey (:privkey-bytes alice)
                                   :seq sender-seq
                                   :text secret-marker
                                   :epoch 500
                                   :burn-amount 0
                                   :epoch-master-key master-key
                                   :msg-salt salt-bytes})
                      env (:envelope sealed-res)
                      open-ok (sb/open-subnet-broadcast env {:epoch-master-key master-key :min-key-epoch 1})
                      open-wrong-key (sb/open-subnet-broadcast env {:epoch-master-key wrong-key :min-key-epoch 1})
                      ;; Tamper ciphertext bit (re-signing outer so it reaches AEAD tag verification)
                      tampered-ct-env (let [bad-ct (flip-first-hex-byte (:ciphertext-hex env))
                                            sig (sb/sign-encrypted-broadcast-envelope
                                                 (:privkey-bytes alice)
                                                 (assoc env :ciphertext-hex bad-ct))]
                                        (assoc env :ciphertext-hex bad-ct :signature sig))
                      open-bad-ct (sb/open-subnet-broadcast tampered-ct-env {:epoch-master-key master-key :min-key-epoch 1})
                      ;; Swap AAD subnet-id (re-signed by sender) -> must fail AEAD AAD check!
                      swapped-sub-env (let [other-sub (if (= sub "bitecho.org/dev") "bitecho.org/ops" "bitecho.org/dev")
                                            sig (sb/sign-encrypted-broadcast-envelope
                                                 (:privkey-bytes alice)
                                                 (assoc env :subnet-id other-sub))]
                                        (assoc env :subnet-id other-sub :signature sig))
                      open-bad-aad (sb/open-subnet-broadcast swapped-sub-env {:epoch-master-key master-key :min-key-epoch 1})]
                  (and (true? (:ok? sealed-res))
                       (= :p2p-encrypted-broadcast (:bitecho/type env))
                       (not (str/includes? (pr-str env) secret-marker))
                       (true? (:ok? open-ok))
                       (= secret-marker (get-in open-ok [:inner :text]))
                       (= sub (get-in open-ok [:inner :subnet-id]))
                       (= (:pubkey-hex alice) (get-in open-ok [:inner :sender]))
                       (= sender-seq (get-in open-ok [:inner :seq]))
                       (false? (:ok? open-wrong-key))
                       (= :encrypted-broadcast-decrypt-failed (:error open-wrong-key))
                       (= :encrypted-broadcast-decrypt-failed (get-in open-wrong-key [:diagnose :reason]))
                       (false? (:ok? open-bad-ct))
                       (= :encrypted-broadcast-decrypt-failed (:error open-bad-ct))
                       (false? (:ok? open-bad-aad))
                       (= :encrypted-broadcast-decrypt-failed (:error open-bad-aad))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; T-ENC-2: Encrypt-Then-Sign Ordering (Signature Checked BEFORE Key Lookup)
;; =============================================================================

(deftest test-t-enc-2-encrypt-then-sign-ordering
  (testing "T-ENC-2: Forged outer signature rejects with :broadcast-sig-invalid BEFORE invoking key-resolver or AEAD"
    (let [alice (make-ed-id "t-enc-2-alice")
          master-key (crypto/sha256 (utf8 "t-enc-2-mk"))
          sealed-res (sb/seal-subnet-broadcast
                      {:subnet-id "chat/simon-nexus-axiom"
                       :key-epoch 1
                       :suite-id sb/mti-cipher-suite
                       :sender (:pubkey-hex alice)
                       :privkey (:privkey-bytes alice)
                       :seq 1
                       :text "secret"
                       :epoch 100
                       :burn-amount 0
                       :epoch-master-key master-key})
          forged-env (assoc (:envelope sealed-res) :signature (flip-first-hex-byte (:signature (:envelope sealed-res))))
          resolver-called? (atom false)
          res (sb/open-subnet-broadcast
               forged-env
               {:min-key-epoch 1
                :key-resolver (fn [_sub _ep]
                                (reset! resolver-called? true)
                                master-key)})]
      (is (false? (:ok? res)))
      (is (= :broadcast-sig-invalid (:error res)))
      (is (= :broadcast-sig-invalid (get-in res [:diagnose :reason])))
      (is (false? @resolver-called?) "Key lookup / AEAD MUST NOT run when outer signature is invalid"))))

;; =============================================================================
;; T-ENC-3: Confidentiality Policy & PQC Anti-Downgrade
;; =============================================================================

(deftest test-t-enc-3-confidentiality-policy-and-pqc-anti-downgrade
  (testing "T-ENC-3a: Private Circle subnets reject :public-cleartext and classical-only suites fail closed"
    (doseq [priv ["chat/simon-nexus-axiom" "bitecho.org/team" "bitecho.org/dev" "bitecho.org/ops" "bitecho.org/infra" "bitecho.org/observability"]]
      (let [r-clear (sb/validate-confidentiality-policy
                     priv {:confidentiality/mode :public-cleartext})
            r-classical (sb/validate-confidentiality-policy
                         priv {:confidentiality/mode :encrypted-members
                               :confidentiality/cipher "suite-v1-x25519-aes256gcm"
                               :confidentiality/min-key-epoch 1})
            r-ok (sb/validate-confidentiality-policy
                  priv {:confidentiality/mode :encrypted-members
                        :confidentiality/cipher sb/mti-cipher-suite
                        :confidentiality/min-key-epoch 1})]
        (is (false? (:ok? r-clear)) (str "Allowed cleartext on private subnet: " priv))
        (is (= :private-subnet-requires-encryption (:error r-clear)))
        (is (false? (:ok? r-classical)) (str "Allowed classical suite on encrypted subnet: " priv))
        (is (= :pqc-suite-required (:error r-classical)))
        (is (true? (:ok? r-ok))))))

  (testing "T-ENC-3b: Public lobby allows :public-cleartext; encrypted subnet with reject-cleartext? blocks cleartext"
    (is (true? (:ok? (sb/validate-confidentiality-policy
                      "bitecho.org/welcome-01" {:confidentiality/mode :public-cleartext}))))
    (let [r-rej (sb/check-broadcast-confidentiality
                 {:confidentiality/mode :encrypted-members
                  :confidentiality/min-key-epoch 3
                  :confidentiality/reject-cleartext? true}
                 {:bitecho/type :p2p-broadcast :subnet-id "chat/simon-nexus-axiom" :text "leaked"})
          r-stale (sb/check-broadcast-confidentiality
                   {:confidentiality/mode :encrypted-members
                    :confidentiality/min-key-epoch 3
                    :confidentiality/reject-cleartext? true}
                   {:bitecho/type :p2p-encrypted-broadcast :subnet-id "chat/simon-nexus-axiom" :key-epoch 2})]
      (is (false? (:ok? r-rej)))
      (is (= :cleartext-rejected-on-encrypted-subnet (:error r-rej)))
      (is (false? (:ok? r-stale)))
      (is (= :encrypted-broadcast-epoch-revoked (:error r-stale))))))

;; =============================================================================
;; T-ENC-4: Hybrid X25519 + ML-KEM-768 Epoch Keyboxes & Revocation Cut-Off
;; =============================================================================

(deftest test-t-enc-4-hybrid-kem-epoch-keyboxes-and-revocation-cutoff
  (testing "T-ENC-4: Admitted members decapsulate steward-authenticated epoch key via X25519+ML-KEM-768; unsigned/quorum-shortfall/revoked reject fail-closed"
    (let [alice (make-member-kem "t-enc-4-alice")
          bob (make-member-kem "t-enc-4-bob")
          stranger (make-member-kem "t-enc-4-stranger")
          s1 (make-ed-id "t-enc-4-steward-1")
          s2 (make-ed-id "t-enc-4-steward-2")
          s3 (make-ed-id "t-enc-4-steward-3")
          twin (make-ed-id "t-enc-4-advisory-twin")
          trusted-stewards [(:pubkey-hex s1) (:pubkey-hex s2) (:pubkey-hex s3)]
          stewards-quorum [{:signer-id (:pubkey-hex s1) :privkey (:privkey-bytes s1)}
                           {:signer-id (:pubkey-hex s2) :privkey (:privkey-bytes s2)}]
          sub "chat/simon-nexus-axiom"
          mk-e1 (crypto/sha256 (utf8 "epoch-master-1"))
          mk-e2 (crypto/sha256 (utf8 "epoch-master-2"))
          b1 (sb/seal-epoch-keybox-bundle
              {:subnet-id sub
               :key-epoch 1
               :min-key-epoch 1
               :reason :scheduled
               :epoch-master-key mk-e1
               :stewards stewards-quorum
               :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}
                         {:member-id (:member-id bob) :x25519-pub (:x25519-pub bob) :mlkem768-ek (:mlkem768-ek bob)}]})
          b1-cid (sb/keybox-bundle-cid (:bundle b1))
            ;; Revoke bob and rotate to key-epoch 2 (alice only), chained via prev-bundle-cid
          b2 (sb/seal-epoch-keybox-bundle
              {:subnet-id sub
               :key-epoch 2
               :min-key-epoch 2
               :reason :revocation
               :prev-bundle-cid b1-cid
               :epoch-master-key mk-e2
               :stewards stewards-quorum
               :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]})
          verify-opts {:subnet-id sub :trusted-stewards trusted-stewards :threshold 2 :advisory-twin-pubkeys #{(:pubkey-hex twin)}}
          open-a1 (sb/open-epoch-keybox-bundle (:bundle b1) alice verify-opts)
          open-b1 (sb/open-epoch-keybox-bundle (:bundle b1) bob verify-opts)
          open-s1 (sb/open-epoch-keybox-bundle (:bundle b1) stranger verify-opts)
          open-a2 (sb/open-epoch-keybox-bundle (:bundle b2) alice (assoc verify-opts :expected-prev-cid b1-cid))
          open-b2 (sb/open-epoch-keybox-bundle (:bundle b2) bob verify-opts)
            ;; Negative controls (Axiom M1): unsigned, 1-of-2 shortfall, 64-vs-88 duplicate inflation, advisory twin, tampered boxes
          open-no-opts (sb/open-epoch-keybox-bundle (:bundle b1) alice)
          unsigned-b1 (dissoc (:bundle b1) :steward-signatures)
          open-unsigned (sb/open-epoch-keybox-bundle unsigned-b1 alice verify-opts)
          shortfall-b1 (:bundle (sb/sign-epoch-keybox-bundle unsigned-b1 [{:signer-id (:pubkey-hex s1) :privkey (:privkey-bytes s1)}]))
          open-shortfall (sb/open-epoch-keybox-bundle shortfall-b1 alice verify-opts)
          s1-spki88 (sb/normalize-steward-id (:pubkey-hex s1))
          s1-raw64 (subs s1-spki88 24)
          dup-sig (get-in (:bundle b1) [:steward-signatures s1-spki88])
          dup-inflated (assoc unsigned-b1 :steward-signatures {s1-raw64 dup-sig
                                                               s1-spki88 dup-sig})
          open-dup-inflated (sb/open-epoch-keybox-bundle dup-inflated alice verify-opts)
          twin-b1 (:bundle (sb/sign-epoch-keybox-bundle
                            unsigned-b1
                            [{:signer-id (:pubkey-hex s1) :privkey (:privkey-bytes s1)}
                             {:signer-id (:pubkey-hex twin) :privkey (:privkey-bytes twin)}]))
          open-twin (sb/open-epoch-keybox-bundle twin-b1 alice (assoc verify-opts :trusted-stewards (conj trusted-stewards (:pubkey-hex twin))))
          tampered-b1 (assoc-in (:bundle b1) [:member-keyboxes "deadbeef"] {:wrapped-key-hex "00"})
          open-tampered (sb/open-epoch-keybox-bundle tampered-b1 alice verify-opts)]
      (is (true? (:ok? b1)) (pr-str b1))
      (is (true? (:ok? b2)) (pr-str b2))
      (is (true? (:ok? open-a1)) (pr-str open-a1))
      (is (true? (:ok? open-b1)) (pr-str open-b1))
      (is (= (basalt/bytes->hex mk-e1) (basalt/bytes->hex (:epoch-master-key open-a1))))
      (is (= (basalt/bytes->hex mk-e1) (basalt/bytes->hex (:epoch-master-key open-b1))))
      (is (false? (:ok? open-s1)))
      (is (= :keybox-member-not-found (:error open-s1)))
      (is (true? (:ok? open-a2)))
      (is (= (basalt/bytes->hex mk-e2) (basalt/bytes->hex (:epoch-master-key open-a2))))
      (is (false? (:ok? open-b2)) "Revoked member bob MUST NOT decapsulate key-epoch 2")
      (is (false? (:ok? open-no-opts)))
      (is (= :keybox-unauthenticated (:error open-no-opts)))
      (is (false? (:ok? open-unsigned)))
      (is (= :keybox-unauthenticated (:error open-unsigned)))
      (is (false? (:ok? open-shortfall)))
      (is (= :keybox-unauthenticated (:error open-shortfall)))
      (is (false? (:ok? open-dup-inflated)))
      (is (= :keybox-unauthenticated (:error open-dup-inflated)))
      (is (false? (:ok? open-twin)))
      (is (= :keybox-unauthenticated (:error open-twin)))
      (is (false? (:ok? open-tampered)))
      (is (= :keybox-unauthenticated (:error open-tampered)))
        ;; Stale key-epoch 1 message rejected when min-key-epoch = 2
      (let [stale-msg (sb/seal-subnet-broadcast
                       {:subnet-id sub :key-epoch 1 :suite-id sb/mti-cipher-suite
                        :sender (:member-id alice) :privkey (get-in alice [:ed :privkey-bytes])
                        :seq 7 :text "stale epoch 1" :epoch 200 :burn-amount 0
                        :epoch-master-key mk-e1})
            r-stale (sb/open-subnet-broadcast (:envelope stale-msg)
                                              {:epoch-master-key mk-e1 :min-key-epoch 2})]
        (is (false? (:ok? r-stale)))
        (is (= :encrypted-broadcast-epoch-revoked (:error r-stale)))))))

;; =============================================================================
;; T-ENC-5 & T-ENC-6: Bucket Padding, MTU Ceiling, & Replay Deduplication
;; =============================================================================

(deftest test-t-enc-5-and-6-bucket-padding-mtu-and-replay-dedup
  (let [alice (make-ed-id "t-enc-6-alice")
        master-key (crypto/sha256 (utf8 "t-enc-6-mk"))]
    (testing "T-ENC-6a: Distinct plaintexts within the same 256 B bucket emit identical ciphertext lengths"
      (let [r-short (sb/seal-subnet-broadcast
                     {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                      :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                      :seq 1 :text "hi" :epoch 10 :burn-amount 0 :epoch-master-key master-key})
            r-med (sb/seal-subnet-broadcast
                   {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                    :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                    :seq 2 :text (apply str (repeat 60 "a")) :epoch 10 :burn-amount 0 :epoch-master-key master-key})]
        (is (true? (:ok? r-short)))
        (is (true? (:ok? r-med)))
        (is (= (count (get-in r-short [:envelope :ciphertext-hex]))
               (count (get-in r-med [:envelope :ciphertext-hex])))
            "Messages in same 256B bucket must have identical ciphertext byte length")))

    (testing "T-ENC-5: Oversized plaintext exceeding 192 KiB padded ceiling fails closed"
      (let [r-big (sb/seal-subnet-broadcast
                   {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                    :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                    :seq 3 :text (apply str (repeat 200000 "z")) :epoch 10 :burn-amount 0 :epoch-master-key master-key})]
        (is (false? (:ok? r-big)))
        (is (= :encrypted-broadcast-too-large (:error r-big)))))

    (testing "T-ENC-6b: Duplicate [norm-sender seq sha256(ct)] replays drop idempotently with counted diagnostic"
      (let [env (:envelope (sb/seal-subnet-broadcast
                            {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                             :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                             :seq 9 :text "dedup-me" :epoch 10 :burn-amount 0 :epoch-master-key master-key}))
            d0 (sb/init-replay-dedup-state)
            r1 (sb/dedup-encrypted-broadcast d0 env)
            r2 (sb/dedup-encrypted-broadcast (:state r1) env)]
        (is (false? (:duplicate? r1)))
        (is (true? (:duplicate? r2)))
        (is (= 1 (get-in (:state r2) [:diagnostics :broadcast-duplicates-dropped])))
        (is (= :broadcast-duplicates-dropped (get-in r2 [:diagnose :reason])))))

    (testing "Axiom M2 & Vector L2: malformed non-integer fields never throw, oversized ciphertext-hex rejected pre-decode, bad msg-salt rejected"
      (let [r-malformed (sb/open-subnet-broadcast
                         {:bitecho/type :p2p-encrypted-broadcast
                          :subnet-id "bitecho.org/team"
                          :sender (:pubkey-hex alice)
                          :key-epoch "not-an-int"
                          :seq "bad"
                          :msg-salt-hex (apply str (repeat 32 "a"))
                          :ciphertext-hex "deadbeef"}
                         {:epoch-master-key master-key})
            r-huge-ct (sb/open-subnet-broadcast
                       {:bitecho/type :p2p-encrypted-broadcast
                        :subnet-id "bitecho.org/team"
                        :sender (:pubkey-hex alice)
                        :suite-id sb/mti-cipher-suite
                        :key-epoch 1
                        :seq 1
                        :msg-salt-hex (apply str (repeat 32 "a"))
                        :ciphertext-hex (apply str (repeat (+ sb/max-ciphertext-hex-chars 4) "a"))}
                       {:epoch-master-key master-key})
            r-bad-salt (sb/seal-subnet-broadcast
                        {:subnet-id "bitecho.org/team" :key-epoch 1 :suite-id sb/mti-cipher-suite
                         :sender (:pubkey-hex alice) :privkey (:privkey-bytes alice)
                         :seq 4 :text "hi" :epoch 10 :burn-amount 0
                         :epoch-master-key master-key
                         :msg-salt (utf8 "short")})]
        (is (false? (:ok? r-malformed)))
        (is (= :malformed-encrypted-broadcast (:error r-malformed)))
        (is (false? (:ok? r-huge-ct)))
        (is (= :encrypted-broadcast-too-large (:error r-huge-ct)))
        (is (false? (:ok? r-bad-salt)))
        (is (= :invalid-msg-salt (:error r-bad-salt)))))))

;; =============================================================================
;; BIP B Phase 1a: PQC Outer :sig-alg (--require-pqc), Keyring Purge, `:kem-keys`
;; =============================================================================

(defn- make-mldsa65-id [seed]
  (let [dsa-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (utf8 (str "mldsa-" seed))))
        pid-res (principal/derive-principal-id :mldsa65 (:public-key dsa-kp))]
    {:principal-id (:principal-id pid-res)
     :signer-alg :mldsa65
     :signer-pk (:public-key dsa-kp)
     :signer-sk (:private-key dsa-kp)}))

(deftest prop-phase1a-pqc-outer-sig-alg-and-anti-downgrade-test
  (testing "Generative (Rule 1, Vector L1, T-ENC-2/T-ENC-3): :hybrid-ed25519-mldsa65 and :mldsa65 roundtrip under :require-pqc? true, while classical downgrade and PQC tampers fail closed BEFORE :key-resolver"
    (let [ed-alice (make-ed-id "p1a-ed-alice")
          dsa-alice (make-mldsa65-id "p1a-dsa-alice")
          dsa-wrong (make-mldsa65-id "p1a-dsa-wrong")
          res (tc/quick-check
               12
               (prop/for-all
                [alg-mode (gen/elements [:hybrid-ed25519-mldsa65 :mldsa65])
                 suite (gen/elements [sb/mti-cipher-suite sb/secondary-cipher-suite])
                 key-ep (gen/choose 1 20)
                 seq-n (gen/choose 1 200)]
                (let [mk (crypto/sha256 (utf8 (str "p1a-mk-" key-ep)))
                      seal-res (if (= alg-mode :hybrid-ed25519-mldsa65)
                                 (sb/seal-subnet-broadcast
                                  {:subnet-id "chat/simon-nexus-axiom"
                                   :key-epoch key-ep
                                   :suite-id suite
                                   :sender (:pubkey-hex ed-alice)
                                   :privkey (:privkey-bytes ed-alice)
                                   :sig-alg :hybrid-ed25519-mldsa65
                                   :mldsa65-pk (:signer-pk dsa-alice)
                                   :mldsa65-sk (:signer-sk dsa-alice)
                                   :require-pqc? true
                                   :seq seq-n
                                   :text (str "pqc-msg-" seq-n)
                                   :epoch 77
                                   :burn-amount 0
                                   :epoch-master-key mk})
                                 (sb/seal-subnet-broadcast
                                  {:subnet-id "chat/simon-nexus-axiom"
                                   :key-epoch key-ep
                                   :suite-id suite
                                   :sender (:principal-id dsa-alice)
                                   :sig-alg :mldsa65
                                   :mldsa65-pk (:signer-pk dsa-alice)
                                   :mldsa65-sk (:signer-sk dsa-alice)
                                   :require-pqc? true
                                   :seq seq-n
                                   :text (str "pqc-msg-" seq-n)
                                   :epoch 77
                                   :burn-amount 0
                                   :epoch-master-key mk}))
                      env (:envelope seal-res)
                      resolver-called? (atom false)
                      open-ok (sb/open-subnet-broadcast env {:require-pqc? true
                                                             :pinned-mldsa65-pk (:signer-pk dsa-alice)
                                                             :epoch-master-key mk})
                      classical-env (:envelope (sb/seal-subnet-broadcast
                                                {:subnet-id "chat/simon-nexus-axiom"
                                                 :key-epoch key-ep
                                                 :suite-id suite
                                                 :sender (:pubkey-hex ed-alice)
                                                 :privkey (:privkey-bytes ed-alice)
                                                 :seq seq-n
                                                 :text "downgrade-attempt"
                                                 :epoch 77
                                                 :burn-amount 0
                                                 :epoch-master-key mk}))
                      r-downgrade (sb/open-subnet-broadcast
                                   classical-env
                                   {:require-pqc? true
                                    :key-resolver (fn [_ _] (reset! resolver-called? true) mk)})
                      tampered-env (if (= alg-mode :hybrid-ed25519-mldsa65)
                                     (assoc env :mldsa65-sig (flip-first-hex-byte (:mldsa65-sig env)))
                                     (assoc-in env [:principal-proof :sig]
                                               (flip-first-hex-byte (str/lower-case (basalt/bytes->hex (get-in env [:principal-proof :sig]))))))
                      r-tampered (sb/open-subnet-broadcast
                                  tampered-env
                                  {:require-pqc? true
                                   :key-resolver (fn [_ _] (reset! resolver-called? true) mk)})
                      r-pin-mismatch (sb/open-subnet-broadcast
                                      env
                                      {:require-pqc? true
                                       :pinned-mldsa65-pk (:signer-pk dsa-wrong)
                                       :key-resolver (fn [_ _] (reset! resolver-called? true) mk)})]
                  (and (true? (:ok? seal-res))
                       (= alg-mode (:sig-alg env))
                       (true? (:ok? open-ok))
                       (= (str "pqc-msg-" seq-n) (get-in open-ok [:inner :text]))
                       (false? (:ok? r-downgrade))
                       (= :pqc-sig-required (:error r-downgrade))
                       (false? (:ok? r-tampered))
                       (= :broadcast-sig-invalid (:error r-tampered))
                       (false? (:ok? r-pin-mismatch))
                       (= :pqc-mldsa65-pk-mismatch (:error r-pin-mismatch))
                       (false? @resolver-called?)))))]
      (is (:pass? res) (pr-str res)))

    (testing "Seal rejects classical :ed25519 when :require-pqc? true, and verifies :multisig-mldsa65 quorum"
      (let [ed-alice (make-ed-id "p1a-seal-ed")
            mk (crypto/sha256 (utf8 "p1a-ms-mk"))
            r-seal-deny (sb/seal-subnet-broadcast
                         {:subnet-id "bitecho.org/dev" :key-epoch 1 :sender (:pubkey-hex ed-alice)
                          :privkey (:privkey-bytes ed-alice) :require-pqc? true :seq 1
                          :text "nope" :epoch 10 :burn-amount 0 :epoch-master-key mk})
            m1 (make-mldsa65-id "p1a-ms-1")
            m2 (make-mldsa65-id "p1a-ms-2")
            m3 (make-mldsa65-id "p1a-ms-3")
            ms-desc (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk m1) (:signer-pk m2) (:signer-pk m3)])
            ms-pid (:principal-id ms-desc)
            pre-seal (sb/seal-subnet-broadcast
                      {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                       :sender ms-pid :sig-alg :multisig-mldsa65
                       :allow-unsigned-multisig-template? true
                       :principal-signer {:principal-proof {:principal-id ms-pid
                                                            :signer-alg :multisig-mldsa65
                                                            :multisig-descriptor (:descriptor ms-desc)
                                                            :member-proofs []}}
                       :seq 1 :text "quorum-msg" :epoch 10 :burn-amount 0 :epoch-master-key mk})
            canon-bytes (crypto/canonical-signing-bytes (sb/canonical-sig-tuple (:envelope pre-seal)))
            p1 (:proof (principal/sign-principal-proof (assoc m1 :context :tx) canon-bytes))
            p2 (:proof (principal/sign-principal-proof (assoc m2 :context :tx) canon-bytes))
            signed-ms-env (assoc-in (:envelope pre-seal) [:principal-proof :member-proofs] [p1 p2])
            short-ms-env (assoc-in (:envelope pre-seal) [:principal-proof :member-proofs] [p1])
            open-ok (sb/open-subnet-broadcast signed-ms-env {:require-pqc? true :epoch-master-key mk})
            open-short (sb/open-subnet-broadcast short-ms-env {:require-pqc? true :epoch-master-key mk})]
        (is (false? (:ok? r-seal-deny)))
        (is (= :pqc-sig-required (:error r-seal-deny)))
        (is (true? (:ok? open-ok)) (pr-str open-ok))
        (is (= "quorum-msg" (get-in open-ok [:inner :text])))
        (is (false? (:ok? open-short)))
        (is (= :broadcast-sig-invalid (:error open-short)))))))

(deftest test-phase1a-pqc-steward-quorum-and-revocation-purge
  (testing "Axiom M1 + Lumen seq 859 #4: ML-DSA-65 steward quorum, --require-pqc steward enforcement, and immediate grace-epoch purge on revocation"
    (let [alice (make-member-kem "p1a-ring-alice")
          s1 (make-mldsa65-id "p1a-steward-1")
          s2 (make-mldsa65-id "p1a-steward-2")
          s3 (make-mldsa65-id "p1a-steward-3")
          ed-steward (make-ed-id "p1a-ed-steward")
          sub "bitecho.org/team"
          trusted [(:principal-id s1) (:principal-id s2) (:principal-id s3)]
          pqc-signers [s1 s2]
          mk1 (crypto/sha256 (utf8 "ring-mk-1"))
          mk2 (crypto/sha256 (utf8 "ring-mk-2"))
          mk3 (crypto/sha256 (utf8 "ring-mk-3"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                        :epoch-master-key mk1 :stewards pqc-signers
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 2 :min-key-epoch 1 :reason :scheduled
                        :prev-bundle-cid b1-cid :epoch-master-key mk2 :stewards pqc-signers
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          b2-cid (sb/keybox-bundle-cid b2)
          b3 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 3 :min-key-epoch 3 :reason :revocation
                        :prev-bundle-cid b2-cid :epoch-master-key mk3 :stewards pqc-signers
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          verify-opts {:subnet-id sub :trusted-stewards trusted :threshold 2 :require-pqc? true}
          kr0 (sb/init-keybox-keyring-state {:grace-epochs 2})
          r1 (sb/apply-verified-keybox-bundle kr0 b1 alice verify-opts)
          r2 (sb/apply-verified-keybox-bundle (:state r1) b2 alice verify-opts)
          r3 (sb/apply-verified-keybox-bundle (:state r2) b3 alice verify-opts)
          kr3 (:state r3)
          ;; Classical steward rejected under :require-pqc? true
          ed-b1 (:bundle (sb/seal-epoch-keybox-bundle
                          {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                           :epoch-master-key mk1
                           :stewards [{:signer-id (:pubkey-hex ed-steward) :privkey (:privkey-bytes ed-steward)}]
                           :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-ed-pqc (sb/verify-epoch-keybox-bundle ed-b1 {:subnet-id sub :trusted-stewards [(:pubkey-hex ed-steward)] :threshold 1 :require-pqc? true})
          ;; Circle subnet rejects single :owner-pubkey without governance quorum
          owner-b1 (:bundle (sb/seal-epoch-keybox-bundle
                             {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                              :stewards-mode :owner-key :epoch-master-key mk1
                              :stewards [{:signer-id (:pubkey-hex ed-steward) :privkey (:privkey-bytes ed-steward)}]
                              :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-circle-owner (sb/verify-epoch-keybox-bundle owner-b1 {:subnet-id sub :owner-pubkey (:pubkey-hex ed-steward)})
          ;; Non-private room permits single :owner-pubkey
          room-b1 (:bundle (sb/seal-epoch-keybox-bundle
                            {:subnet-id "room/direct-test" :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                             :stewards-mode :owner-key :epoch-master-key mk1
                             :stewards [{:signer-id (:pubkey-hex ed-steward) :privkey (:privkey-bytes ed-steward)}]
                             :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-room-owner (sb/verify-epoch-keybox-bundle room-b1 {:subnet-id "room/direct-test" :owner-pubkey (:pubkey-hex ed-steward)})]
      (is (true? (:ok? r1)) (pr-str r1))
      (is (true? (:ok? r2)) (pr-str r2))
      (is (true? (:ok? (sb/resolve-decrypt-epoch-key (:state r2) sub 1))) "Grace epoch 1 retained during :scheduled rotation")
      (is (true? (:ok? r3)) (pr-str r3))
      (is (= 3 (:min-key-epoch r3)))
      (is (= 2 (:purged-count r3)) "Revocation at E=3 MUST immediately purge both scheduled grace epochs 1 and 2")
      (is (= 2 (get-in kr3 [:diagnostics :keybox-purged-on-revocation])))
      (is (= :encrypted-broadcast-epoch-revoked (:error (sb/resolve-decrypt-epoch-key kr3 sub 1))))
      (is (= :encrypted-broadcast-epoch-revoked (:error (sb/resolve-decrypt-epoch-key kr3 sub 2))))
      (is (true? (:ok? (sb/resolve-decrypt-epoch-key kr3 sub 3))))
      (is (false? (:ok? r-ed-pqc)))
      (is (= :pqc-sig-required (:error r-ed-pqc)))
      (is (false? (:ok? r-circle-owner)))
      (is (= :keybox-unauthenticated (:error r-circle-owner)))
      (is (true? (:ok? r-room-owner))))))

(deftest test-phase1a-static-kem-keys-fetch-guard-and-subnet-policy-hook
  (testing "BIP B §3 static :kem-keys SPKI/raw validation & monotonic :kem/seq (U11)"
    (let [m (make-member-kem "p1a-kem-u11")
          x-spki (:x25519-pub m)
          x-raw (:bytes (sb/strip-x25519-pub-spki x-spki))
          kem-spki (fressian/concat-bytes (fressian/hex->bytes "308204b2300b0609608648016503040402038204a100") (:mlkem768-ek m))
          k1 (sb/validate-kem-keys {:kem/seq 1
                                    :kem/alg sb/hybrid-kem-keys-alg
                                    :x25519-pub (basalt/bytes->hex x-spki)
                                    :mlkem768-ek (basalt/bytes->hex kem-spki)})
          k2 (sb/validate-kem-keys-transition 1 {:kem/seq 2
                                                 :kem/alg sb/hybrid-kem-keys-alg
                                                 :x25519-pub x-raw
                                                 :mlkem768-ek (:mlkem768-ek m)})
          k-stale (sb/validate-kem-keys-transition 2 {:kem/seq 2
                                                      :kem/alg sb/hybrid-kem-keys-alg
                                                      :x25519-pub x-spki
                                                      :mlkem768-ek (:mlkem768-ek m)})
          k-bad-alg (sb/validate-kem-keys {:kem/seq 1 :kem/alg "classical-x25519"
                                           :x25519-pub x-spki :mlkem768-ek (:mlkem768-ek m)})]
      (is (true? (:ok? k1)) (pr-str k1))
      (is (= 32 (fressian/count-bytes (get-in k1 [:kem-keys :x25519-pub-bytes]))))
      (is (= 1184 (fressian/count-bytes (get-in k1 [:kem-keys :mlkem768-ek-bytes]))))
      (is (true? (:ok? k2)) (pr-str k2))
      (is (= 2 (get-in k2 [:kem-keys :kem/seq])))
      (is (false? (:ok? k-stale)))
      (is (= :stale-kem-seq (:error k-stale)))
      (is (false? (:ok? k-bad-alg)))
      (is (= :pqc-suite-required (:error k-bad-alg)))))

  (testing "Lumen seq 859 #2 bounded future-epoch keybox fetch guard (T-ENC-2)"
    (let [kr0 (sb/init-keybox-keyring-state {:max-tracked-fetches 4 :fetch-window-ms 60000 :max-fetches-per-epoch 2})
          r-unverified (sb/admit-keybox-fetch kr0 "bitecho.org/dev" 99 false 1000)
          a1 (sb/admit-keybox-fetch kr0 "bitecho.org/dev" 99 true 1000)
          a2 (sb/admit-keybox-fetch (:state a1) "bitecho.org/dev" 99 true 2000)
          a3 (sb/admit-keybox-fetch (:state a2) "bitecho.org/dev" 99 true 3000)
          kr-lru (reduce (fn [st ep] (:state (sb/admit-keybox-fetch st "bitecho.org/dev" ep true (+ 5000 ep))))
                         kr0 (range 1 12))]
      (is (false? (:admitted? r-unverified)))
      (is (= :broadcast-sig-invalid (:error r-unverified)))
      (is (true? (:admitted? a1)))
      (is (true? (:admitted? a2)))
      (is (false? (:admitted? a3)))
      (is (= :keybox-fetch-rate-limited (:error a3)))
      (is (<= (count (:fetch-attempts kr-lru)) 4))
      (is (<= (count (:fetch-order kr-lru)) 4))))

  (testing "core/subnet/validate-subnet-policy validates optional :subnet/confidentiality fail-closed"
    (let [bad-pol {:subnet/id "acme.org/secret"
                   :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors #{"a"}}
                   :subnet/economy {:economy/mode :none}
                   :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}
                   :subnet/confidentiality {:confidentiality/mode :public-cleartext}}
          good-pol (assoc bad-pol :subnet/confidentiality {:confidentiality/mode :encrypted-members
                                                           :confidentiality/cipher sb/mti-cipher-suite
                                                           :confidentiality/min-key-epoch 1})
          legacy-pol (dissoc bad-pol :subnet/confidentiality)]
      (is (= :private-subnet-requires-encryption (:error (subnet/validate-subnet-policy bad-pol))))
      (is (true? (:ok? (subnet/validate-subnet-policy good-pol))))
      (is (true? (:ok? (subnet/validate-subnet-policy legacy-pol)))))))

(deftest test-phase1a-m1-m2-hardening-and-l1-l2
  (testing "Axiom M1: unsigned bundle fields & uncanonical representations rejected without CID chain DoS"
    (let [alice (make-member-kem "p1a-m1-alice")
          s1 (make-mldsa65-id "p1a-m1-steward-1")
          s2 (make-mldsa65-id "p1a-m1-steward-2")
          sub "bitecho.org/dev"
          trusted [(:principal-id s1) (:principal-id s2)]
          mk1 (crypto/sha256 (utf8 "m1-mk-1"))
          mk2 (crypto/sha256 (utf8 "m1-mk-2"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 1 :min-key-epoch 1 :reason :scheduled
                        :epoch-master-key mk1 :stewards [s1 s2]
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b1-extra (assoc b1 :evil-unsigned "poison")
          b1-str-reason (assoc b1 :reason "scheduled")
          b1-upper-sub (assoc b1 :subnet-id "Bitecho.Org/Dev")
          b1-nil-prev (assoc b1 :prev-bundle-cid nil)
          v-opts {:subnet-id sub :trusted-stewards trusted :threshold 2}
          kr0 (sb/init-keybox-keyring-state)
          r-poison (sb/apply-verified-keybox-bundle kr0 b1-extra alice v-opts)
          r-ok1 (sb/apply-verified-keybox-bundle kr0 b1 alice v-opts)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id sub :key-epoch 2 :min-key-epoch 1 :reason :scheduled
                        :prev-bundle-cid b1-cid :epoch-master-key mk2 :stewards [s1 s2]
                        :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]}))
          r-ok2 (sb/apply-verified-keybox-bundle (:state r-ok1) b2 alice v-opts)]
      (is (= b1-cid (sb/keybox-bundle-cid b1-extra)) "keybox-bundle-cid must ignore unknown unsigned fields")
      (is (false? (:ok? (sb/verify-epoch-keybox-bundle b1-extra v-opts))))
      (is (= :keybox-unauthenticated (:error (sb/verify-epoch-keybox-bundle b1-extra v-opts))))
      (is (false? (:ok? (sb/verify-epoch-keybox-bundle b1-str-reason v-opts))))
      (is (false? (:ok? (sb/verify-epoch-keybox-bundle b1-upper-sub v-opts))))
      (is (false? (:ok? (sb/verify-epoch-keybox-bundle b1-nil-prev v-opts))))
      (is (false? (:ok? r-poison)))
      (is (true? (:ok? r-ok1)))
      (is (true? (:ok? r-ok2)) (pr-str r-ok2))))

  (testing "Axiom M2: malformed strings, overflowing BigInts, non-maps, & string sorted-maps NEVER throw"
    (let [big-int #?(:clj 999999999999999999999999999N :cljs 9007199254740993)
          str-smap (sorted-map "a" 1)
          kr0 (sb/init-keybox-keyring-state)
          alice (make-member-kem "p1a-m2-alice")
          base-sub-pol {:subnet/id "bitecho.org/dev"
                        :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors #{"a"}}
                        :subnet/economy {:economy/mode :none}
                        :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}]
      (is (= :invalid-confidentiality-policy (:error (sb/validate-confidentiality-policy "bitecho.org/dev" "bad"))))
      (is (= :invalid-min-key-epoch (:error (sb/validate-confidentiality-policy "bitecho.org/dev" {:confidentiality/min-key-epoch "bad"}))))
      (is (= :invalid-min-key-epoch (:error (sb/validate-confidentiality-policy "bitecho.org/dev" {:confidentiality/min-key-epoch big-int}))))
      (is (= :invalid-min-key-epoch (:error (subnet/validate-subnet-policy (assoc base-sub-pol :subnet/confidentiality {:confidentiality/min-key-epoch "bad"})))))
      (is (= :invalid-min-key-epoch (:error (subnet/validate-subnet-policy (assoc base-sub-pol :subnet/confidentiality {:confidentiality/min-key-epoch big-int})))))
      (is (= :invalid-confidentiality-policy (:error (subnet/validate-subnet-policy (assoc base-sub-pol :subnet/confidentiality "garbage")))))
      (is (= :invalid-confidentiality-policy (:error (sb/check-broadcast-confidentiality "bad" {}))))
      (is (= :malformed-encrypted-broadcast (:error (sb/check-broadcast-confidentiality {:confidentiality/mode :encrypted-members} {:bitecho/type 123}))))
      (is (= :malformed-encrypted-broadcast (:error (sb/check-broadcast-confidentiality {:confidentiality/mode :encrypted-members} {:bitecho/type :p2p-encrypted-broadcast :key-epoch "bad"}))))
      (is (= :malformed-encrypted-broadcast (:error (sb/check-broadcast-confidentiality {:confidentiality/mode :encrypted-members} {:bitecho/type :p2p-encrypted-broadcast :key-epoch big-int}))))
      (is (vector? (sb/canonical-keybox-manifest-tuple {:key-epoch "bad" :reason 123 :stewards-mode 456})))
      (is (nil? (sb/keybox-bundle-cid str-smap)))
      (is (= :invalid-steward-signer (:error (sb/sign-epoch-keybox-bundle {} "not-coll" "bad-opts"))))
      (is (= :keybox-unauthenticated (:error (sb/verify-epoch-keybox-bundle str-smap "bad-opts"))))
      (is (= :keybox-seal-failed (:error (sb/seal-epoch-keybox-bundle "bad"))))
      (is (= :invalid-key-epoch (:error (sb/seal-epoch-keybox-bundle {:subnet-id "bitecho.org/dev" :key-epoch big-int}))))
      (is (= :keybox-open-failed (:error (sb/open-epoch-keybox-bundle {:subnet-id "bitecho.org/dev" :key-epoch "bad"} alice {:allow-unauthenticated-legacy? true}))))
      (is (= :keybox-open-failed (:error (sb/open-epoch-keybox-bundle {:subnet-id "bitecho.org/dev" :key-epoch big-int} alice {:allow-unauthenticated-legacy? true}))))
      (is (= :keybox-unauthenticated (:error (sb/apply-verified-keybox-bundle kr0 str-smap alice "bad-opts"))))
      (is (= :malformed-encrypted-broadcast (:error (sb/resolve-decrypt-epoch-key kr0 "bitecho.org/dev" "bad"))))
      (is (= :malformed-encrypted-broadcast (:error (sb/resolve-decrypt-epoch-key kr0 "bitecho.org/dev" big-int))))
      (is (= :malformed-encrypted-broadcast (:error (sb/admit-keybox-fetch kr0 "bitecho.org/dev" 1 true "bad-now" "bad-opts"))))
      (is (false? (:duplicate? (sb/dedup-encrypted-broadcast (sb/init-replay-dedup-state) {:seq "bad"}))))
      (is (= :invalid-key-epoch (:error (sb/seal-subnet-broadcast {:subnet-id "bitecho.org/dev" :sender (:member-id alice) :key-epoch big-int}))))
      (is (= :malformed-encrypted-broadcast (:error (sb/open-subnet-broadcast str-smap "bad-opts"))))))

  (testing "Axiom L1 & L2: global fetch budget survives LRU eviction, negative caps clamp, multisig seal rejects forged proof"
    (let [kr0 (sb/init-keybox-keyring-state {:max-tracked-fetches 2 :max-fetches-per-epoch 2 :max-global-fetches 4 :fetch-window-ms 60000})
          kr-neg (sb/admit-keybox-fetch kr0 "bitecho.org/dev" 1 true 1000 {:max-tracked-fetches -5 :fetch-window-ms -10 :max-fetches-per-epoch -2})
          after4 (reduce (fn [st ep] (sb/admit-keybox-fetch (:state st) "bitecho.org/dev" ep true (+ 1000 ep)))
                         {:state kr0} [1 2 3 4])
          denied5 (sb/admit-keybox-fetch (:state after4) "bitecho.org/dev" 5 true 1005)
          m1 (make-mldsa65-id "p1a-l2-ms-1")
          m2 (make-mldsa65-id "p1a-l2-ms-2")
          ms-desc (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk m1) (:signer-pk m2)])
          mk (crypto/sha256 (utf8 "p1a-l2-mk"))
          r-forged (sb/seal-subnet-broadcast
                    {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                     :sender (:principal-id ms-desc) :sig-alg :multisig-mldsa65
                     :principal-signer {:principal-proof {:principal-id (:principal-id ms-desc)
                                                          :signer-alg :multisig-mldsa65
                                                          :multisig-descriptor (:descriptor ms-desc)
                                                          :member-proofs [{:signer-pk (:signer-pk m1) :sig "00"}]}}
                     :seq 1 :text "forged-seal" :epoch 10 :burn-amount 0 :epoch-master-key mk})
          r-direct (sb/seal-subnet-broadcast
                    {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                     :sender (:principal-id ms-desc) :sig-alg :multisig-mldsa65
                     :principal-signer {:multisig-descriptor (:descriptor ms-desc)
                                        :member-signers [m1 m2]}
                     :seq 1 :text "signed-seal" :epoch 10 :burn-amount 0 :epoch-master-key mk})]
      (is (true? (:admitted? kr-neg)))
      (is (= 1 (count (get-in kr-neg [:state :fetch-attempts]))))
      (is (true? (:admitted? after4)))
      (is (false? (:admitted? denied5)))
      (is (= :keybox-fetch-rate-limited (:error denied5)))
      (is (= :global (get-in denied5 [:diagnose :scope])))
      (is (false? (:ok? r-forged)))
      (is (= :broadcast-sig-invalid (:error r-forged)))
      (is (true? (:ok? r-direct)) (pr-str r-direct))
      (is (= "signed-seal" (get-in (sb/open-subnet-broadcast (:envelope r-direct) {:require-pqc? true :epoch-master-key mk})
                                   [:inner :text]))))))

(deftest test-t-enc-5-golden-vector-parity
  (testing "Axiom L2 / T-ENC-5: Pinned deterministic encrypted broadcast & keybox CID golden vector (JVM == CLJS)"
    (let [kp (crypto/generate-keypair "t-enc-5-golden-alice")
          pk (str/lower-case (basalt/bytes->hex (:public kp)))
          mk (crypto/sha256 (utf8 "t-enc-5-golden-mk"))
          salt (basalt/hex->bytes "00112233445566778899aabbccddeeff")
          aad (sb/canonical-aad-bytes "bitecho.org/dev" 1 pk 7 "00112233445566778899aabbccddeeff" sb/mti-cipher-suite)
          res (sb/seal-subnet-broadcast
               {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                :sender pk :privkey (:private kp) :seq 7 :text "golden-vector-v1"
                :epoch 100 :burn-amount 0 :epoch-master-key mk :msg-salt salt})
          env (:envelope res)
          opened (sb/open-subnet-broadcast env {:epoch-master-key mk})
          bundle {:bitecho/type :subnet/epoch-key-bundle
                  :subnet-id "bitecho.org/dev" :key-epoch 1 :min-key-epoch 1
                  :reason :scheduled :revoked-before-epoch 0 :issued-epoch 100
                  :stewards-mode :governance-multisig
                  :member-keyboxes {(sb/blinded-keybox-member-index "bitecho.org/dev" 1 pk)
                                    {:eph-x25519-pub-hex "1111" :mlkem768-ct-hex "2222"
                                     :wrap-salt-hex "3333" :wrapped-key-hex "4444"}}}]
      (is (= "302a300506032b65700321004600ea610e124015afaf92d872ef1a5ecbbbecdfd9798942a3442e7b5b25e5a5" pk))
      (is (= "ebe3186269746563686f2d62636173742d656e632d6161642d7631e30f6269746563686f2e6f72672f64657601e350583330326133303035303630333262363537303033323130303436303065613631306531323430313561666166393264383732656631613565636262626563646664393739383934326133343432653762356232356535613507e3203030313132323333343435353636373738383939616162626363646465656666e32973756974652d76322d7832353531392d6d6c6b656d3736382d6368616368613230706f6c7931333035"
             (str/lower-case (basalt/bytes->hex aad))))
      (is (= 1056 (count (:ciphertext-hex env))))
      (is (= "dbab131f0cb98cba8d16ce9df0eb8170529ffbaf47e7ce6b4bd9eadff43b03ad"
             (str/lower-case (basalt/bytes->hex (crypto/sha256 (basalt/hex->bytes (:ciphertext-hex env)))))))
      (is (= "7a3a62fc0863c1f95f95bd5eae4fce6d910116052382cfcbb86eeec69f74357f2e5b42cd36632ccc7798ada5f4a2b6cb05acc3e1d7c1258e2baf3a412620ec06"
             (:signature env)))
      (is (= "23d37eb28e039a12326fa7ae350d8b4c9ce2cd94164fa1c5106105475334ef93"
             (sb/keybox-bundle-cid bundle)))
      (is (true? (:ok? opened)))
      (is (= "golden-vector-v1" (get-in opened [:inner :text]))))))

(deftest test-phase1b-prism-l1-and-l2-hardening
  (testing "Prism seq 8 L1 & L2: keybox-bundle-cid normalizes BigInt epochs to Long, and seal-subnet-broadcast rejects empty multisig :member-proofs by default"
    (let [kp (crypto/generate-keypair "t-enc-5-golden-alice")
          pk (str/lower-case (basalt/bytes->hex (:public kp)))
          long-bundle {:bitecho/type :subnet/epoch-key-bundle
                       :subnet-id "bitecho.org/dev" :key-epoch 1 :min-key-epoch 1
                       :reason :scheduled :revoked-before-epoch 0 :issued-epoch 100
                       :stewards-mode :governance-multisig
                       :member-keyboxes {(sb/blinded-keybox-member-index "bitecho.org/dev" 1 pk)
                                         {:eph-x25519-pub-hex "1111" :mlkem768-ct-hex "2222"
                                          :wrap-salt-hex "3333" :wrapped-key-hex "4444"}}}
          big-one #?(:clj 1N :cljs 1)
          big-zero #?(:clj 0N :cljs 0)
          big-hundred #?(:clj 100N :cljs 100)
          big-bundle (assoc long-bundle
                            :key-epoch big-one
                            :min-key-epoch big-one
                            :revoked-before-epoch big-zero
                            :issued-epoch big-hundred)
          m1 (make-mldsa65-id "prism-l2-ms-1")
          m2 (make-mldsa65-id "prism-l2-ms-2")
          ms-desc (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk m1) (:signer-pk m2)])
          ms-pid (:principal-id ms-desc)
          mk (crypto/sha256 (utf8 "prism-l2-mk"))
          r-empty (sb/seal-subnet-broadcast
                   {:subnet-id "bitecho.org/dev" :key-epoch 1 :suite-id sb/mti-cipher-suite
                    :sender ms-pid :sig-alg :multisig-mldsa65
                    :principal-signer {:principal-proof {:principal-id ms-pid
                                                         :signer-alg :multisig-mldsa65
                                                         :multisig-descriptor (:descriptor ms-desc)
                                                         :member-proofs []}}
                    :seq 1 :text "empty-ms" :epoch 10 :burn-amount 0 :epoch-master-key mk})]
      (is (= (sb/keybox-bundle-cid long-bundle)
             (sb/keybox-bundle-cid big-bundle))
          "L1: BigInt epoch fields must hash identically to Long")
      (is (false? (:ok? r-empty))
          "L2: Empty :member-proofs on pre-supplied :multisig-mldsa65 must fail closed by default")
      (is (= :broadcast-sig-invalid (:error r-empty))))))
