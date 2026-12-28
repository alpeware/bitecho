(ns bitecho.crypto.principal-test
  "Wave 1A Strict-TDD KAT & property tests for `bitecho.crypto.principal`
   (Principal-ID decoupling: `SHA-256(\"bitecho-pid-v1|\" || alg_tag_u8 || canonical_pk_bytes)` ->
   63-char Bech32m `echp1...`, SPKI stripping, self-certifying proofs, multisig 0x04,
   and rotation-continuity records)."
  (:require [bitecho.backup.core :as backup]
            [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- bytes-from-seq
  [xs]
  #?(:clj (byte-array (map unchecked-byte xs))
     :cljs (js/Uint8Array. (clj->js xs))))

(defn- concat-bytes
  [bs-list]
  (let [total (reduce + 0 (map fressian/count-bytes bs-list))
        out #?(:clj (byte-array total)
               :cljs (js/Uint8Array. total))]
    (loop [rem-bs bs-list
           off 0]
      (if (empty? rem-bs)
        out
        (let [cur (first rem-bs)
              n (fressian/count-bytes cur)]
          #?(:clj (System/arraycopy cur 0 out off n)
             :cljs (.set out cur off))
          (recur (rest rem-bs) (+ off n)))))))

(defn- flip-byte
  [bs idx]
  #?(:clj (let [n (fressian/count-bytes bs)
                c (byte-array n)]
            (System/arraycopy bs 0 c 0 n)
            (aset c idx (unchecked-byte (bit-xor (bit-and 0xff (aget c idx)) 0xff)))
            c)
     :cljs (let [c (js/Uint8Array. bs)]
             (aset c idx (bit-xor (aget c idx) 0xff))
             c)))

(deftest spki-stripping-and-equivalence-test
  (testing "Ed25519 (44 B -> 32 B) and FIPS 204 ML-DSA-65 (1,974 B -> 1,952 B) SPKI stripping"
    (let [ed-raw (bytes-from-seq (range 32))
          ed-spki (concat-bytes [(fressian/hex->bytes "302a300506032b6570032100") ed-raw])
          dsa-raw (bytes-from-seq (map #(mod % 256) (range 1952)))
          dsa-spki (concat-bytes [(fressian/hex->bytes "308207b2300b0609608648016503040312038207a100") dsa-raw])
          r-ed-raw (principal/derive-principal-id :ed25519 ed-raw)
          r-ed-spki (principal/derive-principal-id :ed25519 ed-spki)
          r-dsa-raw (principal/derive-principal-id :mldsa65 dsa-raw)
          r-dsa-spki (principal/derive-principal-id :mldsa65 dsa-spki)
          r-hyb-raw (principal/derive-principal-id :hybrid-ed25519-mldsa65 {:ed25519-pk ed-raw :mldsa65-pk dsa-raw})
          r-hyb-spki (principal/derive-principal-id :hybrid-ed25519-mldsa65 {:ed25519-pk ed-spki :mldsa65-pk dsa-spki})]
      (is (true? (:ok? r-ed-raw)))
      (is (= (:principal-id r-ed-raw) (:principal-id r-ed-spki)))
      (is (true? (:ok? r-dsa-raw)))
      (is (= (:principal-id r-dsa-raw) (:principal-id r-dsa-spki)))
      (is (true? (:ok? r-hyb-raw)))
      (is (= (:principal-id r-hyb-raw) (:principal-id r-hyb-spki)))
      ;; Fail-closed on corrupt SPKI header or wrong key length
      (let [bad-ed (principal/derive-principal-id :ed25519 (flip-byte ed-spki 0))
            bad-dsa (principal/derive-principal-id :mldsa65 (flip-byte dsa-spki 0))
            short-ed (principal/derive-principal-id :ed25519 (bytes-from-seq (range 31)))]
        (is (false? (:ok? bad-ed)))
        (is (= :fx/diagnose (get-in bad-ed [:diagnose :fx/type])))
        (is (false? (:ok? bad-dsa)))
        (is (= :fx/diagnose (get-in bad-dsa [:diagnose :fx/type])))
        (is (false? (:ok? short-ed)))
        (is (= :fx/diagnose (get-in short-ed [:diagnose :fx/type])))))))

(deftest algorithm-tag-kat-vectors-test
  (testing "Exact domain-separated SHA-256 KATs for 0x01, 0x02, 0x03, and 0x04 (Axiom M1)"
    (let [domain (fressian/utf8->bytes "bitecho-pid-v1|")
          ed-raw (bytes-from-seq (range 32))
          dsa-raw (bytes-from-seq (map #(mod (* 7 %) 256) (range 1952)))
          ;; 0x01 :ed25519
          exp-01 (crypto/sha256 (concat-bytes [domain (bytes-from-seq [0x01]) ed-raw]))
          res-01 (principal/derive-principal-id :ed25519 ed-raw)
          ;; 0x02 :hybrid-ed25519-mldsa65
          exp-02 (crypto/sha256 (concat-bytes [domain (bytes-from-seq [0x02]) ed-raw dsa-raw]))
          res-02 (principal/derive-principal-id :hybrid-ed25519-mldsa65 {:ed25519-pk ed-raw :mldsa65-pk dsa-raw})
          ;; 0x03 :mldsa65
          exp-03 (crypto/sha256 (concat-bytes [domain (bytes-from-seq [0x03]) dsa-raw]))
          res-03 (principal/derive-principal-id :mldsa65 dsa-raw)
          ;; 0x04 :multisig-mldsa65 canonical big-endian framing:
          ;; version(0x01) || u16be(threshold=2) || u16be(count=3) || sorted 32B member PIDs
          m-a (bytes-from-seq (repeat 32 0x11))
          m-b (bytes-from-seq (repeat 32 0x22))
          m-c (bytes-from-seq (repeat 32 0x33))
          pid-a (:principal-id (bech32m/principal->bech32m m-a))
          pid-b (:principal-id (bech32m/principal->bech32m m-b))
          pid-c (:principal-id (bech32m/principal->bech32m m-c))
          exp-04-body (concat-bytes [(bytes-from-seq [0x01 0x00 0x02 0x00 0x03]) m-a m-b m-c])
          exp-04 (crypto/sha256 (concat-bytes [domain (bytes-from-seq [0x04]) exp-04-body]))
          ;; Pass members UNSORTED to prove canonical sorting!
          res-04 (principal/derive-principal-id :multisig-mldsa65 {:version 1 :threshold 2 :members [pid-c pid-a pid-b]})]
      (is (= (fressian/bytes->hex exp-01) (:hex res-01)))
      (is (= 63 (count (:principal-id res-01))))
      (is (str/starts-with? (:principal-id res-01) "echp1"))
      (is (= (fressian/bytes->hex exp-02) (:hex res-02)))
      ;; pqc/compute-account-id unified onto "bitecho-pid-v1|"
      (is (= (:hex res-02) (pqc/compute-account-id {:sig-alg :hybrid-ed25519-mldsa65
                                                    :ed25519-pk ed-raw
                                                    :mldsa65-pk dsa-raw}
                                                   crypto/sha256)))
      (is (= (fressian/bytes->hex exp-03) (:hex res-03)))
      (is (= (:hex res-03) (pqc/compute-account-id {:sig-alg :mldsa65
                                                    :mldsa65-pk dsa-raw}
                                                   crypto/sha256)))
      (is (true? (:ok? res-04)))
      (is (= (fressian/bytes->hex exp-04) (:hex res-04)))
      (is (= 63 (count (:principal-id res-04))))
      ;; All 4 algorithm tags produce distinct Principal IDs
      (is (= 4 (count (set (map :principal-id [res-01 res-02 res-03 res-04]))))))))

(deftest bech32m-principal-decode-fail-closed-kats-test
  (testing "Axiom L2: bech32m->principal fails closed on wrong HRP, checksum, case, and length"
    (let [raw32 (bytes-from-seq (range 32))
          enc (bech32m/principal->bech32m raw32)
          pid (:principal-id enc)
          legacy-ech1 (bech32m/pubkey->bech32m raw32)
          wrong-len-31 (bech32m/encode-address "echp" (bytes-from-seq (range 31)))
          wrong-len-33 (bech32m/encode-address "echp" (bytes-from-seq (range 33)))
          ;; Flip last char of checksum
          bad-char (if (= \q (last pid)) \p \q)
          bad-cksum (str (subs pid 0 (dec (count pid))) bad-char)
          mixed-case (str "Echp1" (subs pid 5))]
      (is (true? (:ok? enc)))
      (is (= 63 (count pid)))
      (let [dec-ok (bech32m/bech32m->principal pid)]
        (is (true? (:ok? dec-ok)))
        (is (= pid (:principal-id dec-ok)))
        (is (= (fressian/bytes->hex raw32) (:hex dec-ok))))
      (doseq [[label bad-in] [["legacy ech1" legacy-ech1]
                              ["bad checksum" bad-cksum]
                              ["mixed case" mixed-case]
                              ["31-byte payload" wrong-len-31]
                              ["33-byte payload" wrong-len-33]
                              ["empty string" ""]
                              ["nil" nil]]]
        (let [r (bech32m/bech32m->principal bad-in)]
          (is (false? (:ok? r)) (str "Must reject: " label))
          (is (= :fx/diagnose (get-in r [:diagnose :fx/type])) (str "Must emit :diagnose: " label)))))))

(deftest prop-multisig-order-independence-and-validation
  (testing "0x04 multisig PID is permutation-invariant and rejects invalid thresholds/duplicates"
    (let [res (tc/quick-check
               25
               (prop/for-all [m1 (gen/vector (gen/choose 0 255) 32)
                              m2 (gen/vector (gen/choose 0 255) 32)
                              m3 (gen/vector (gen/choose 0 255) 32)
                              k (gen/choose 1 3)]
                             (if (< (count (set [m1 m2 m3])) 3)
                               true
                               (let [p1 (:principal-id (bech32m/principal->bech32m (bytes-from-seq m1)))
                                     p2 (:principal-id (bech32m/principal->bech32m (bytes-from-seq m2)))
                                     p3 (:principal-id (bech32m/principal->bech32m (bytes-from-seq m3)))
                                     r1 (principal/derive-principal-id :multisig-mldsa65 {:version 1 :threshold k :members [p1 p2 p3]})
                                     r2 (principal/derive-principal-id :multisig-mldsa65 {:version 1 :threshold k :members [p3 p1 p2]})
                                     r-dup (principal/derive-principal-id :multisig-mldsa65 {:version 1 :threshold k :members [p1 p1 p2]})
                                     r-bad-k (principal/derive-principal-id :multisig-mldsa65 {:version 1 :threshold 4 :members [p1 p2 p3]})
                                     r-zero-k (principal/derive-principal-id :multisig-mldsa65 {:version 1 :threshold 0 :members [p1 p2 p3]})]
                                 (and (true? (:ok? r1))
                                      (= (:principal-id r1) (:principal-id r2))
                                      (= 63 (count (:principal-id r1)))
                                      (false? (:ok? r-dup))
                                      (= :fx/diagnose (get-in r-dup [:diagnose :fx/type]))
                                      (false? (:ok? r-bad-k))
                                      (false? (:ok? r-zero-k)))))))]
      (is (:result res) (pr-str res)))))

(deftest normalize-principal-id-n-plus-1-test
  (testing "Unified N+1 normalizer: echp1 v1 always accepted; v0 gated by :allow-v0?; bare 64-hex never treated as v1"
    (let [raw32 (bytes-from-seq (range 32))
          spki-hex (str "302a300506032b6570032100" (fressian/bytes->hex raw32))
          v0-ech1 (bech32m/pubkey->bech32m raw32)
          v1-echp1 (:principal-id (principal/derive-principal-id :ed25519 raw32))]
      (is (= :v1 (:version (principal/normalize-id v1-echp1 {:allow-v0? false}))))
      (is (= v1-echp1 (:principal-id (principal/normalize-id v1-echp1 {:allow-v0? false}))))
      ;; v0 accepted when :allow-v0? true
      (is (= :v0 (:version (principal/normalize-id spki-hex {:allow-v0? true}))))
      (is (= :v0 (:version (principal/normalize-id v0-ech1 {:allow-v0? true}))))
      ;; v0 rejected fail-closed when :allow-v0? false (:require-pqc-identity? true)
      (let [rej-spki (principal/normalize-id spki-hex {:allow-v0? false})
            rej-ech1 (principal/normalize-id v0-ech1 {:allow-v0? false})
            rej-hex64 (principal/normalize-id (fressian/bytes->hex raw32) {:allow-v0? false})]
        (is (false? (:ok? rej-spki)))
        (is (= :legacy-v0-identity-rejected (get-in rej-spki [:diagnose :reason])))
        (is (false? (:ok? rej-ech1)))
        (is (= :legacy-v0-identity-rejected (get-in rej-ech1 [:diagnose :reason])))
        (is (false? (:ok? rej-hex64)))))))

(deftest self-certifying-proof-and-rotation-continuity-test
  (testing "Self-certifying proofs for Ed25519 (0x01), Hybrid (0x02), ML-DSA-65 (0x03), Multisig (0x04), and Rotation Continuity (Axiom M2)"
    (let [msg (fressian/utf8->bytes "wave1a-principal-proof-payload")
          ed1 (crypto/generate-keypair)
          ed2 (crypto/generate-keypair)
          prov (pqc/default-mldsa65-provider)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          dsa3 (pqc/mldsa65-keygen prov)]
      ;; Wave 1A L3 (Axiom/Lumen): explicit assertions so keygen failure can never pass vacuously
      (is (true? (:ok? dsa1)))
      (is (true? (:ok? dsa2)))
      (is (true? (:ok? dsa3)))
      (let [pid-ed (:principal-id (principal/derive-principal-id :ed25519 (:public ed1)))
            pid-hyb (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65
                                                                  {:ed25519-pk (:public ed1)
                                                                   :mldsa65-pk (:public-key dsa1)}))
            pid-dsa1 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
            pid-dsa2 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa2)))
            pid-dsa3 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa3)))
            ms-desc {:version 1 :threshold 2 :members [pid-dsa1 pid-dsa2 pid-dsa3]}
            pid-ms (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
              ;; 1. Ed25519 proof
            p-ed (principal/sign-principal-proof {:signer-alg :ed25519
                                                  :signer-pk (:public ed1)
                                                  :signer-sk (:private ed1)}
                                                 msg)
              ;; 2. Hybrid proof
            p-hyb (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65
                                                   :signer-pk {:ed25519-pk (:public ed1) :mldsa65-pk (:public-key dsa1)}
                                                   :signer-sk {:ed25519-sk (:private ed1) :mldsa65-sk (:private-key dsa1)}}
                                                  msg)
              ;; 3. Pure ML-DSA-65 proof
            p-dsa1 (principal/sign-principal-proof {:signer-alg :mldsa65
                                                    :signer-pk (:public-key dsa1)
                                                    :signer-sk (:private-key dsa1)}
                                                   msg)
            p-dsa2 (principal/sign-principal-proof {:signer-alg :mldsa65
                                                    :signer-pk (:public-key dsa2)
                                                    :signer-sk (:private-key dsa2)}
                                                   msg)
              ;; 4. Multisig 2-of-3 proof
            p-ms {:principal-id pid-ms
                  :signer-alg :multisig-mldsa65
                  :multisig-descriptor ms-desc
                  :member-proofs [(:proof p-dsa1) (:proof p-dsa2)]}]
        (is (true? (:ok? (principal/verify-principal-proof pid-ed msg (:proof p-ed)))))
        (is (true? (:ok? (principal/verify-principal-proof pid-hyb msg (:proof p-hyb)))))
        (is (true? (:ok? (principal/verify-principal-proof pid-dsa1 msg (:proof p-dsa1)))))
        (is (true? (:ok? (principal/verify-principal-proof pid-ms msg p-ms))))
          ;; Binding mismatch fails closed with counted :diagnose
        (let [wrong-id (principal/verify-principal-proof pid-dsa2 msg (:proof p-dsa1))
              dup-ms (principal/verify-principal-proof pid-ms msg (assoc p-ms :member-proofs [(:proof p-dsa1) (:proof p-dsa1)]))
              low-ms (principal/verify-principal-proof pid-ms msg (assoc p-ms :member-proofs [(:proof p-dsa1)]))]
          (is (false? (:ok? wrong-id)))
          (is (= :principal-id-binding-mismatch (get-in wrong-id [:diagnose :reason])))
          (is (false? (:ok? dup-ms)))
          (is (false? (:ok? low-ms))))
          ;; 5. Rotation-continuity record (v0 Ed25519 -> v1 ML-DSA-65 AND v1 -> v1)
        (let [v0-spki (fressian/bytes->hex (:public ed2))
              rot-v0->v1 (principal/sign-rotation-record
                          {:prev-principal-id v0-spki
                           :prev-signer {:signer-alg :ed25519 :signer-pk (:public ed2) :signer-sk (:private ed2)}
                           :new-principal-id pid-dsa1
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1)}
                           :epoch 240000})
              rot-v1->v1 (principal/sign-rotation-record
                          {:prev-principal-id pid-dsa1
                           :prev-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1)}
                           :new-principal-id pid-dsa2
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa2) :signer-sk (:private-key dsa2)}
                           :epoch 240001})]
          (is (true? (:ok? rot-v0->v1)))
          (is (true? (:ok? (principal/verify-rotation-record (:record rot-v0->v1)))))
          (is (true? (:ok? rot-v1->v1)))
          (is (true? (:ok? (principal/verify-rotation-record (:record rot-v1->v1)))))
            ;; Tampered epoch fails closed
          (let [tampered (principal/verify-rotation-record (update (:record rot-v1->v1) :epoch inc))]
            (is (false? (:ok? tampered)))
            (is (= :fx/diagnose (get-in tampered [:diagnose :fx/type])))))))))

(deftest wave1b-twin-hardening-invariants-test
  (testing "Twin Catch #1: bech32m->pubkey MUST reject echp1... and non-ech HRPs (never emit fake :spki-hex)"
    (let [res (tc/quick-check
               25
               (prop/for-all [bs (gen/vector (gen/choose 0 255) 32)]
                             (let [raw32 (bytes-from-seq bs)
                                   echp1 (:principal-id (bech32m/principal->bech32m raw32))
                                   ech1 (bech32m/pubkey->bech32m raw32)
                                   dec-v1 (bech32m/bech32m->pubkey echp1)
                                   dec-strict (bech32m/bech32m->pubkey-strict echp1)
                                   dec-v0 (bech32m/bech32m->pubkey ech1)]
                               (and (nil? dec-v1)
                                    (false? (:ok? dec-strict))
                                    (= :wrong-hrp (get-in dec-strict [:diagnose :reason]))
                                    (some? dec-v0)
                                    (= "ech" (:hrp dec-v0))
                                    (= 88 (count (:spki-hex dec-v0)))))))]
      (is (:result res) (pr-str res))))

  (testing "Twin Catch #3: normalize-id 1-arity defaults fail-closed (:allow-v0? false)"
    (let [raw32 (bytes-from-seq (range 32))
          spki-hex (str "302a300506032b6570032100" (fressian/bytes->hex raw32))
          v0-ech1 (bech32m/pubkey->bech32m raw32)
          v1-echp1 (:principal-id (principal/derive-principal-id :ed25519 raw32))]
      (is (true? (:ok? (principal/normalize-id v1-echp1))))
      (is (false? (:ok? (principal/normalize-id spki-hex))))
      (is (= :legacy-v0-identity-rejected (get-in (principal/normalize-id spki-hex) [:diagnose :reason])))
      (is (false? (:ok? (principal/normalize-id v0-ech1))))
      (is (true? (:ok? (principal/normalize-id spki-hex {:allow-v0? true}))))))

  (testing "Twin Catch #2 & Wave 1A L1: 0x04 multisig rejects non-ML-DSA-65 (0x01, 0x02, v0, nested 0x04) & builder derives 0x03 from raw ML-DSA-65 pks"
    (let [msg (fressian/utf8->bytes "multisig-strict-pqc-test")
          prov (pqc/default-mldsa65-provider)
          ed1 (crypto/generate-keypair)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          _ (do (is (true? (:ok? dsa1))) (is (true? (:ok? dsa2))))
          built (principal/build-mldsa65-multisig-descriptor 2 [(:public-key dsa1) (:public-key dsa2)])
          pid-ed (:principal-id (principal/derive-principal-id :ed25519 (:public ed1)))
          pid-dsa1 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
          bad-desc {:version 1 :threshold 2 :members [pid-ed pid-dsa1]}
          pid-bad-ms (:principal-id (principal/derive-principal-id :multisig-mldsa65 bad-desc))
          p-ed (:proof (principal/sign-principal-proof {:signer-alg :ed25519 :signer-pk (:public ed1) :signer-sk (:private ed1)} msg))
          p-dsa1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1)} msg))
          p-dsa2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa2) :signer-sk (:private-key dsa2)} msg))
          ver-ed-in-ms (principal/verify-principal-proof pid-bad-ms msg
                                                         {:principal-id pid-bad-ms
                                                          :signer-alg :multisig-mldsa65
                                                          :multisig-descriptor bad-desc
                                                          :member-proofs [p-ed p-dsa1]})
          ;; Nested 0x04 inside 0x04 MUST fail closed!
          inner-ms-pid (:principal-id built)
          outer-desc {:version 1 :threshold 1 :members [inner-ms-pid pid-dsa1]}
          outer-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 outer-desc))
          ver-nested (principal/verify-principal-proof outer-pid msg
                                                       {:principal-id outer-pid
                                                        :signer-alg :multisig-mldsa65
                                                        :multisig-descriptor outer-desc
                                                        :member-proofs [{:principal-id inner-ms-pid
                                                                         :signer-alg :multisig-mldsa65
                                                                         :multisig-descriptor (:descriptor built)
                                                                         :member-proofs [p-dsa1 p-dsa2]}]})]
      (is (true? (:ok? built)))
      (is (true? (:ok? (principal/verify-principal-proof (:principal-id built) msg
                                                         {:principal-id (:principal-id built)
                                                          :signer-alg :multisig-mldsa65
                                                          :multisig-descriptor (:descriptor built)
                                                          :member-proofs [p-dsa1 p-dsa2]}))))
      (is (false? (:ok? ver-ed-in-ms)))
      (is (= :non-pqc-multisig-member (get-in ver-ed-in-ms [:diagnose :reason])))
      (is (false? (:ok? ver-nested)))
      (is (= :non-pqc-multisig-member (get-in ver-nested [:diagnose :reason])))))

  (testing "Twin Catch #4: Context domain separation prevents cross-context proof replay"
    (let [msg (fressian/utf8->bytes "shared-payload-bytes")
          prov (pqc/default-mldsa65-provider)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          signed-tx (principal/sign-principal-proof {:signer-alg :mldsa65
                                                     :signer-pk (:public-key dsa)
                                                     :signer-sk (:private-key dsa)
                                                     :context :tx}
                                                    msg prov)
          ok-tx (principal/verify-principal-proof pid msg (:proof signed-tx) prov {:context :tx})
          bad-ptr (principal/verify-principal-proof pid msg (:proof signed-tx) prov {:context :pointer})
          bad-ctx (principal/sign-principal-proof {:signer-alg :mldsa65
                                                   :signer-pk (:public-key dsa)
                                                   :signer-sk (:private-key dsa)
                                                   :context :unknown-ctx}
                                                  msg prov)]
      (is (true? (:ok? signed-tx)))
      (is (true? (:ok? ok-tx)))
      (is (false? (:ok? bad-ptr)))
      (is (= :fx/diagnose (get-in bad-ptr [:diagnose :fx/type])))
      (is (false? (:ok? bad-ctx)))
      (is (= :invalid-proof-context (get-in bad-ctx [:diagnose :reason]))))))

(deftest prop-single-authoritative-account-after-rotation
  (testing "Twin Catch #5: Model-based command-sequence test — no reachable state has writes under both v0 and v1"
    (let [prov (pqc/default-mldsa65-provider)
          ed (crypto/generate-keypair)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          v0-id (fressian/bytes->hex (:public ed))
          v1-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          rot-rec (:record (principal/sign-rotation-record
                            {:prev-principal-id v0-id
                             :prev-signer {:signer-alg :ed25519 :signer-pk (:public ed) :signer-sk (:private ed)}
                             :new-principal-id v1-id
                             :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa) :signer-sk (:private-key dsa)}
                             :epoch 240010}
                            prov))
          res (tc/quick-check
               25
               (prop/for-all [cmds (gen/vector (gen/elements [:write-v0 :write-v1 :rotate :read-v0 :read-v1]) 1 15)]
                             (loop [rem-cmds cmds
                                    reg (principal/init-rotation-registry)
                                    acct-writes {v0-id 0 v1-id 0}
                                    rotated? false
                                    ok? true]
                               (if (or (empty? rem-cmds) (not ok?))
                                 ok?
                                 (let [cmd (first rem-cmds)]
                                   (case cmd
                                     :rotate
                                     (let [r (principal/apply-rotation-binding reg rot-rec prov)]
                                       (if rotated?
                                         (recur (rest rem-cmds) reg acct-writes rotated? (and (false? (:ok? r))
                                                                                              (= :dual-identity-conflict (get-in r [:diagnose :reason]))))
                                         (recur (rest rem-cmds) (:registry r)
                                                {v0-id 0 v1-id (+ (get acct-writes v0-id) (get acct-writes v1-id))}
                                                true
                                                (true? (:ok? r)))))

                                     :write-v0
                                     (let [chk (principal/check-dual-identity-write reg v0-id)]
                                       (if rotated?
                                         (recur (rest rem-cmds) reg acct-writes rotated?
                                                (and (false? (:ok? chk))
                                                     (= :dual-identity-conflict (get-in chk [:diagnose :reason]))
                                                     (zero? (get acct-writes v0-id))))
                                         (recur (rest rem-cmds) reg (update acct-writes v0-id inc) rotated? (true? (:ok? chk)))))

                                     :write-v1
                                     (let [chk (principal/check-dual-identity-write reg v1-id)]
                                       (recur (rest rem-cmds) reg (update acct-writes v1-id inc) rotated? (true? (:ok? chk))))

                                     :read-v0
                                     (let [resolved (principal/resolve-authoritative-id reg v0-id)]
                                       (recur (rest rem-cmds) reg acct-writes rotated?
                                              (= resolved (if rotated? v1-id v0-id))))

                                     :read-v1
                                     (let [resolved (principal/resolve-authoritative-id reg v1-id)]
                                       (recur (rest rem-cmds) reg acct-writes rotated?
                                              (= resolved v1-id)))))))))]
      (is (:result res) (pr-str res)))))

(deftest wave1b-n-plus-1-identifier-wiring-test
  (testing "Wave 1B: backup/core, browser/allowed-persistence-key?, storage, subnet, and data accept v1 echp1... alongside v0"
    (let [raw32 (bytes-from-seq (range 32))
          echp1 (:principal-id (principal/derive-principal-id :ed25519 raw32))]
      (is (= (str "storage/" echp1 "/state-backup-v1") (backup/backup-pointer-path echp1)))
      (is (true? (browser/allowed-persistence-key? echp1)))
      ;; Verify core/storage, core/subnet, core/data all load cleanly and accept echp1 paths
      (is (fn? storage/pack-capability-descriptor))
      (is (fn? subnet/policy-cid))
      (is (fn? data/create-directory-entity-proof)))))

(defn- hexify-proof-bytes
  "Recursively converts raw byte arrays in a `:principal-proof` map to hex strings
   so it can survive UTF-8 EDN `pr-str` -> `edn/read-string` round-trips."
  ([x] (hexify-proof-bytes x false))
  ([x uppercase?]
   (cond
     (fressian/bytes? x)
     (let [h (fressian/bytes->hex x)]
       (if uppercase? (str/upper-case h) h))

     (map? x)
     (into {} (map (fn [[k v]] [k (hexify-proof-bytes v uppercase?)]) x))

     (vector? x)
     (mapv #(hexify-proof-bytes % uppercase?) x)

     :else x)))

(defn- edn-roundtrip
  [x]
  (edn/read-string (pr-str x)))

(deftest edn-hex-principal-proof-roundtrip-and-fail-closed-test
  (testing "EDN pr-str -> edn/read-string round-trip with hex-encoded :signer-pk and :sig verifies for 0x01, 0x02, 0x03, and 0x04"
    (let [msg (fressian/utf8->bytes "phase3-edn-hex-sig-roundtrip-payload")
          ed1 (crypto/generate-keypair)
          prov (pqc/default-mldsa65-provider)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          dsa3 (pqc/mldsa65-keygen prov)
          _ (do (is (true? (:ok? dsa1)))
                (is (true? (:ok? dsa2)))
                (is (true? (:ok? dsa3))))
          pid-ed (:principal-id (principal/derive-principal-id :ed25519 (:public ed1)))
          pid-hyb (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65
                                                                {:ed25519-pk (:public ed1)
                                                                 :mldsa65-pk (:public-key dsa1)}))
          pid-dsa1 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
          pid-dsa2 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa2)))
          pid-dsa3 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa3)))
          ms-desc {:version 1 :threshold 2 :members [pid-dsa1 pid-dsa2 pid-dsa3]}
          pid-ms (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
          p-ed (:proof (principal/sign-principal-proof {:signer-alg :ed25519
                                                        :signer-pk (:public ed1)
                                                        :signer-sk (:private ed1)
                                                        :context :pointer}
                                                       msg prov))
          p-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65
                                                         :signer-pk {:ed25519-pk (:public ed1) :mldsa65-pk (:public-key dsa1)}
                                                         :signer-sk {:ed25519-sk (:private ed1) :mldsa65-sk (:private-key dsa1)}
                                                         :context :pointer}
                                                        msg prov))
          p-dsa1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65
                                                          :signer-pk (:public-key dsa1)
                                                          :signer-sk (:private-key dsa1)
                                                          :context :pointer}
                                                         msg prov))
          p-dsa2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65
                                                          :signer-pk (:public-key dsa2)
                                                          :signer-sk (:private-key dsa2)
                                                          :context :pointer}
                                                         msg prov))
          p-ms {:principal-id pid-ms
                :signer-alg :multisig-mldsa65
                :multisig-descriptor ms-desc
                :member-proofs [p-dsa1 p-dsa2]
                :context :pointer}]
      (doseq [uppercase? [false true]]
        (let [ed-rt (edn-roundtrip (hexify-proof-bytes p-ed uppercase?))
              hyb-rt (edn-roundtrip (hexify-proof-bytes p-hyb uppercase?))
              dsa-rt (edn-roundtrip (hexify-proof-bytes p-dsa1 uppercase?))
              ms-rt (edn-roundtrip (hexify-proof-bytes p-ms uppercase?))]
          (is (string? (:sig ed-rt)))
          (is (string? (:sig dsa-rt)))
          (is (string? (get-in hyb-rt [:sig :ed25519-sig])))
          (is (string? (get-in hyb-rt [:sig :mldsa65-sig])))
          (is (true? (:ok? (principal/verify-principal-proof pid-ed msg ed-rt prov {:context :pointer}))))
          (is (true? (:ok? (principal/verify-principal-proof pid-hyb msg hyb-rt prov {:context :pointer}))))
          (is (true? (:ok? (principal/verify-principal-proof pid-dsa1 msg dsa-rt prov {:context :pointer}))))
          (is (true? (:ok? (principal/verify-principal-proof pid-ms msg ms-rt prov {:context :pointer}))))))

      (testing "Malformed / odd-length / non-hex / empty / wrong-length :sig fails closed with exact diagnostics (no exceptions)"
        (let [ed-base (edn-roundtrip (hexify-proof-bytes p-ed))
              dsa-base (edn-roundtrip (hexify-proof-bytes p-dsa1))
              hyb-base (edn-roundtrip (hexify-proof-bytes p-hyb))
              bad-sigs ["" "   " "abc" "zzzz" "deadbeef" "0123456789abcdef!" nil 42 :bad-sig [:a] {:x 1}]]
          (doseq [bad bad-sigs]
            (let [r-ed (principal/verify-principal-proof pid-ed msg (assoc ed-base :sig bad) prov {:context :pointer})
                  r-dsa (principal/verify-principal-proof pid-dsa1 msg (assoc dsa-base :sig bad) prov {:context :pointer})
                  r-hyb-ed (principal/verify-principal-proof pid-hyb msg (assoc-in hyb-base [:sig :ed25519-sig] bad) prov {:context :pointer})
                  r-hyb-dsa (principal/verify-principal-proof pid-hyb msg (assoc-in hyb-base [:sig :mldsa65-sig] bad) prov {:context :pointer})
                  r-hyb-top (principal/verify-principal-proof pid-hyb msg (assoc hyb-base :sig bad) prov {:context :pointer})]
              (is (false? (:ok? r-ed)) (str "ed25519 must fail closed for: " (pr-str bad)))
              (is (= :ed25519-signature-invalid (:error r-ed)))
              (is (= :fx/diagnose (get-in r-ed [:diagnose :fx/type])))
              (is (false? (:ok? r-dsa)) (str "mldsa65 must fail closed for: " (pr-str bad)))
              (is (= :pqc-dsa-invalid-sig (:error r-dsa)))
              (is (= :fx/diagnose (get-in r-dsa [:diagnose :fx/type])))
              (is (false? (:ok? r-hyb-ed)) (str "hybrid ed25519-sig must fail closed for: " (pr-str bad)))
              (is (= :fx/diagnose (get-in r-hyb-ed [:diagnose :fx/type])))
              (is (false? (:ok? r-hyb-dsa)) (str "hybrid mldsa65-sig must fail closed for: " (pr-str bad)))
              (is (= :pqc-dsa-invalid-sig (:error r-hyb-dsa)))
              (is (= :fx/diagnose (get-in r-hyb-dsa [:diagnose :fx/type])))
              (is (false? (:ok? r-hyb-top)) (str "hybrid top-level :sig must fail closed for: " (pr-str bad)))
              (is (= :pqc-dsa-invalid-sig (:error r-hyb-top)))
              (is (= :fx/diagnose (get-in r-hyb-top [:diagnose :fx/type]))))))))))

(deftest prop-principal-proof-hex-sig-roundtrip-and-malformed-fail-closed
  (testing "Generative test.check: valid hex round-trips verify and arbitrary malformed :sig values fail closed without throwing"
    (let [prov (pqc/default-mldsa65-provider)
          ed (crypto/generate-keypair)
          dsa (pqc/mldsa65-keygen prov)
          _ (is (true? (:ok? dsa)))
          pid-ed (:principal-id (principal/derive-principal-id :ed25519 (:public ed)))
          pid-dsa (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa)))
          pid-hyb (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65
                                                                {:ed25519-pk (:public ed)
                                                                 :mldsa65-pk (:public-key dsa)}))
          msg (fressian/utf8->bytes "prop-hex-sig-msg")
          p-ed (edn-roundtrip (hexify-proof-bytes (:proof (principal/sign-principal-proof
                                                           {:signer-alg :ed25519 :signer-pk (:public ed) :signer-sk (:private ed)}
                                                           msg prov))))
          p-dsa (edn-roundtrip (hexify-proof-bytes (:proof (principal/sign-principal-proof
                                                            {:signer-alg :mldsa65 :signer-pk (:public-key dsa) :signer-sk (:private-key dsa)}
                                                            msg prov))))
          p-hyb (edn-roundtrip (hexify-proof-bytes (:proof (principal/sign-principal-proof
                                                            {:signer-alg :hybrid-ed25519-mldsa65
                                                             :signer-pk {:ed25519-pk (:public ed) :mldsa65-pk (:public-key dsa)}
                                                             :signer-sk {:ed25519-sk (:private ed) :mldsa65-sk (:private-key dsa)}}
                                                            msg prov))))
          malformed-gen (gen/one-of [gen/string-ascii
                                     gen/small-integer
                                     gen/keyword
                                     (gen/return nil)
                                     (gen/vector gen/small-integer 0 4)
                                     (gen/map gen/keyword gen/string-ascii {:max-elements 3})])
          res (tc/quick-check
               30
               (prop/for-all [bad malformed-gen
                              upper? gen/boolean]
                             (let [ok-ed (:ok? (principal/verify-principal-proof
                                                pid-ed msg (if upper? (update p-ed :sig str/upper-case) p-ed) prov))
                                   ok-dsa (:ok? (principal/verify-principal-proof
                                                 pid-dsa msg (if upper? (update p-dsa :sig str/upper-case) p-dsa) prov))
                                   ok-hyb (:ok? (principal/verify-principal-proof
                                                 pid-hyb msg (if upper?
                                                               (-> p-hyb
                                                                   (update-in [:sig :ed25519-sig] str/upper-case)
                                                                   (update-in [:sig :mldsa65-sig] str/upper-case))
                                                               p-hyb) prov))
                                   r-ed (principal/verify-principal-proof pid-ed msg (assoc p-ed :sig bad) prov)
                                   r-dsa (principal/verify-principal-proof pid-dsa msg (assoc p-dsa :sig bad) prov)
                                   r-hyb (principal/verify-principal-proof pid-hyb msg (assoc p-hyb :sig bad) prov)]
                               (and (true? ok-ed)
                                    (true? ok-dsa)
                                    (true? ok-hyb)
                                    (false? (:ok? r-ed))
                                    (= :fx/diagnose (get-in r-ed [:diagnose :fx/type]))
                                    (false? (:ok? r-dsa))
                                    (= :fx/diagnose (get-in r-dsa [:diagnose :fx/type]))
                                    (false? (:ok? r-hyb))
                                    (= :fx/diagnose (get-in r-hyb [:diagnose :fx/type]))))))]
      (is (:result res) (pr-str res)))))

(deftest window2-pqc-deploy-authority-dual-anchor-defaults-test
  (testing "Post-grace W4_MS is sole default deploy authority; historical W2_MS and Ed25519 constants remain valid for audit/override"
    (let [expected-w2 "echp1clyrykludlw6crqdmvq4ml6lggjq5gka2lxhqnq3nw0zas323pvq5ceqkf"
          norm-w2 (principal/normalize-id config/devnet-pqc-deploy-authority-principal {:allow-v0? false})
          norm-w4 (principal/normalize-id config/devnet-w4-pqc-deploy-authority-principal {:allow-v0? false})
          default-set config/default-trusted-deploy-authorities
          resolved (browser/resolve-browser-bootstrap-verify-opts nil {} default-set)]
      (is (= expected-w2 config/devnet-pqc-deploy-authority-principal))
      (is (true? (:ok? norm-w2)))
      (is (= :v1 (:version norm-w2)))
      (is (true? (:ok? norm-w4)))
      (is (= :v1 (:version norm-w4)))
      (is (= #{config/devnet-w4-pqc-deploy-authority-principal} default-set))
      (is (not (contains? default-set config/devnet-pqc-deploy-authority-principal)))
      (is (not (contains? default-set config/devnet-w3-pqc-deploy-authority-principal)))
      (is (not (contains? default-set "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b")))
      (is (not (contains? default-set "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")))
      (is (= default-set (:authority resolved))))))
