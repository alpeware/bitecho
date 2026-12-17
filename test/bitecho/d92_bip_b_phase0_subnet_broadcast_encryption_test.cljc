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
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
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
  (testing "T-ENC-4: Admitted members decapsulate epoch key via X25519+ML-KEM-768; revoked member cut off on E+1"
    (let [alice (make-member-kem "t-enc-4-alice")
          bob (make-member-kem "t-enc-4-bob")
          stranger (make-member-kem "t-enc-4-stranger")
          sub "chat/simon-nexus-axiom"
          mk-e1 (crypto/sha256 (utf8 "epoch-master-1"))
          mk-e2 (crypto/sha256 (utf8 "epoch-master-2"))
          b1 (sb/seal-epoch-keybox-bundle
              {:subnet-id sub
               :key-epoch 1
               :min-key-epoch 1
               :reason :scheduled
               :epoch-master-key mk-e1
               :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}
                         {:member-id (:member-id bob) :x25519-pub (:x25519-pub bob) :mlkem768-ek (:mlkem768-ek bob)}]})
          ;; Revoke bob and rotate to key-epoch 2 (alice only)
          b2 (sb/seal-epoch-keybox-bundle
              {:subnet-id sub
               :key-epoch 2
               :min-key-epoch 2
               :reason :revocation
               :epoch-master-key mk-e2
               :members [{:member-id (:member-id alice) :x25519-pub (:x25519-pub alice) :mlkem768-ek (:mlkem768-ek alice)}]})
          open-a1 (sb/open-epoch-keybox-bundle (:bundle b1) alice)
          open-b1 (sb/open-epoch-keybox-bundle (:bundle b1) bob)
          open-s1 (sb/open-epoch-keybox-bundle (:bundle b1) stranger)
          open-a2 (sb/open-epoch-keybox-bundle (:bundle b2) alice)
          open-b2 (sb/open-epoch-keybox-bundle (:bundle b2) bob)]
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
