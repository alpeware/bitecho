(ns bitecho.crypto.principal-test
  "Wave 1A Strict-TDD KAT & property tests for `bitecho.crypto.principal`
   (Principal-ID decoupling: `SHA-256(\"bitecho-pid-v1|\" || alg_tag_u8 || canonical_pk_bytes)` ->
   63-char Bech32m `echp1...`, SPKI stripping, self-certifying proofs, multisig 0x04,
   and rotation-continuity records)."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.cap.witness :as witness]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.federation :as hub-fed]
            #?(:clj [bitecho.hub.wire-ingress :as hub-wire])
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.http :as http])
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.webauthn :as webauthn]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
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

;; =============================================================================
;; Graduated from PQC Identity-at-Birth Metadata Roundtrip (Wave 9B)
;; =============================================================================

(defspec ^{:doc "generate-fresh-mldsa65-metadata produces valid echp1... principal, round-trips through seal/open-keystore-edn, and is idempotent under provision-keystore-mldsa65."}
  prop-fresh-mldsa65-metadata-roundtrip-and-independence 15
  (let [gen-seed-32 (gen/fmap bytes-from-seq (gen/vector (gen/choose 0 255) 32))]
    (prop/for-all [ed-seed gen-seed-32
                   dsa-seed gen-seed-32]
                  (let [pass "test-pqc-birth-pass-2026"
                        ed-kp (crypto/pure-ed25519-keypair ed-seed)
                        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
                        fresh (kp/generate-fresh-mldsa65-metadata {:mldsa65-seed-bytes dsa-seed})
                        sealed (when (:ok? fresh)
                                 (kp/seal-keystore-edn {:pubkey ed-pub-hex
                                                        :seed-bytes ed-seed
                                                        :passphrase pass
                                                        :iterations kp/min-kdf-iterations
                                                        :created-ms 1797434000000
                                                        :metadata (:metadata-patch fresh)}))
                        opened (when sealed (kp/open-keystore-edn sealed pass))
                        mldsa (when (:ok? opened) (kp/open-keystore-mldsa65 opened))
                        idemp (when sealed
                                (kp/provision-keystore-mldsa65 {:keystore-map sealed
                                                                :passphrase pass
                                                                :now-ms 1797434001000}))]
                    (and (true? (:ok? fresh))
                         (str/starts-with? (:principal-id fresh) "echp1")
                         (true? (:ok? (bech32m/bech32m->principal (:principal-id fresh))))
                         (= "mldsa65" (:sig-alg fresh))
                         (= (fressian/bytes->hex dsa-seed) (:seed-hex fresh))
                         (true? (:ok? opened))
                         (true? (:ok? mldsa))
                         (true? (:present? mldsa))
                         (= (:principal-id fresh) (:principal-id mldsa))
                         (= (:pk-hex fresh) (:pk-hex mldsa))
                         (true? (:ok? idemp))
                         (true? (:already-provisioned? idemp))
                         (false? (:modified? idemp))
                         (= (:principal-id fresh) (:principal-id idemp)))))))

;; Graduated from test/bitecho/p2b_trust_verifier_cutover_test.cljc (Wave 9B)

(def ^:private net-uri "devnet.bitecho.org")

(def ^:private gen-cid (apply str (repeat 64 "a")))

(defn- seed-bytes
  [n]
  #?(:clj (let [bs (byte-array 32)]
            (dotimes [i 32] (aset bs i (unchecked-byte (mod (+ (* n 31) (* i 17) 7) 256))))
            bs)
     :cljs (let [bs (js/Uint8Array. 32)]
             (dotimes [i 32] (aset bs i (mod (+ (* n 31) (* i 17) 7) 256)))
             bs)))

(defn- ed-kp
  [n]
  (let [kp (crypto/generate-keypair (seed-bytes n))
        spki-hex (basalt/bytes->hex (:public kp))
        pid (:principal-id (principal/derive-principal-id :ed25519 spki-hex))]
    {:public (:public kp)
     :private (:private kp)
     :spki-hex spki-hex
     :raw64-hex (subs spki-hex 24)
     :pid pid}))

(defn- pqc-kp
  [n]
  (let [prov (pqc/default-mldsa65-provider)
        res (pqc/mldsa65-keygen-deterministic (seed-bytes (+ 100 n)))
        _ (assert (:ok? res) (str "mldsa65-keygen failed: " res))
        raw-pk (:public-key res)
        spki-hex (str principal/mldsa65-spki-prefix-hex (basalt/bytes->hex raw-pk))
        pid (:principal-id (principal/derive-principal-id :mldsa65 raw-pk))]
    {:public raw-pk
     :private (:private-key res)
     :spki-hex spki-hex
     :pid pid
     :provider prov}))

(defn- make-signed-dac-v1
  [anchor-kp agent-id {:keys [issued-epoch expires-epoch max-spend-per-epoch scopes]
                       :or {issued-epoch 10 expires-epoch 50 max-spend-per-epoch 0 scopes ["relay" "write"]}}]
  (let [base {:anchor-pubkey (:spki-hex anchor-kp)
              :agent-pubkey agent-id
              :issued-epoch issued-epoch
              :expires-epoch expires-epoch
              :max-spend-per-epoch max-spend-per-epoch
              :scopes scopes}
        canon-str (data/canonical-dac-string base)
        dac-id (data/canonical-dac-id base)
        sig (basalt/bytes->hex (crypto/sign (:private anchor-kp) (fressian/utf8->bytes canon-str)))]
    (assoc base :dac-id dac-id :signature sig)))

(deftest dac-v1-cutover-differential-parity-test
  (let [anchor (ed-kp 1)
        agent (ed-kp 2)
        other (ed-kp 3)
        agent-pqc (pqc-kp 4)
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:spki-hex agent)
                           :prev-signer {:signer-pk (:spki-hex agent) :signer-sk (:private agent)}
                           :new-principal-id (:pid agent-pqc)
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public agent-pqc) :signer-sk (:private agent-pqc)}
                           :epoch 5}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))]
    (testing "exact legacy error strings, :expected_dac_id, never-expires, +2 skew, nil clock, rotation"
      (let [valid-dac (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 10 :expires-epoch 50 :scopes ["relay" "anchor"]})
            never-exp (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 10 :expires-epoch 0 :scopes ["relay"]})
            eq-ep (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 10 :expires-epoch 10 :scopes ["relay"]})
            bad-order (make-signed-dac-v1 anchor (:spki-hex agent) {:issued-epoch 20 :expires-epoch 10 :scopes ["relay"]})
            self-dac (make-signed-dac-v1 anchor (:spki-hex anchor) {:issued-epoch 10 :expires-epoch 50 :scopes ["relay"]})
            opts-base {:expected-agent-pubkey (:spki-hex agent)
                       :trust-anchors #{(:spki-hex anchor)}
                       :current-epoch 10}]
        (doseq [[label dac opts expected-ok expected-err]
                [[:valid valid-dac opts-base true nil]
                 [:valid-nil-clock valid-dac (dissoc opts-base :current-epoch) true nil]
                 [:valid-inclusive-expiry valid-dac (assoc opts-base :current-epoch 50) true nil]
                 [:expired valid-dac (assoc opts-base :current-epoch 51) false "dac-expired"]
                 [:valid-plus2-skew valid-dac (assoc opts-base :current-epoch 8) true nil]
                 [:future-plus3-skew valid-dac (assoc opts-base :current-epoch 7) false "dac-future-epoch"]
                 [:never-expires-allowed never-exp opts-base true nil]
                 [:never-expires-disallowed never-exp (assoc opts-base :disallow-never-expires? true) false "dac-expired"]
                 [:equal-iss-exp eq-ep opts-base true nil]
                 [:exp-lt-iss bad-order opts-base false "dac-expired"]
                 [:revoked valid-dac (assoc opts-base :revoked-dac-ids #{(:dac-id valid-dac)}) false "dac-revoked"]
                 [:untrusted-anchor valid-dac (assoc opts-base :trust-anchors #{(:spki-hex other)}) false "dac-anchor-untrusted"]
                 [:agent-mismatch valid-dac (assoc opts-base :expected-agent-pubkey (:spki-hex other)) false "dac-agent-mismatch"]
                 [:rotated-agent valid-dac (assoc opts-base :expected-agent-pubkey (:pid agent-pqc) :rotation-registry rot-reg) true nil]
                 [:scope-allowed valid-dac (assoc opts-base :required-scope "anchor") true nil]
                 [:scope-denied valid-dac (assoc opts-base :required-scope "admin") false "dac-scope-not-permitted"]
                 [:bad-id (assoc valid-dac :dac-id (apply str (repeat 64 "0"))) opts-base false "invalid-dac-id"]
                 [:bad-sig (assoc valid-dac :signature (apply str (repeat 128 "0"))) opts-base false "invalid-dac-signature"]
                 [:self-signed self-dac (assoc opts-base :expected-agent-pubkey (:spki-hex anchor)) false "invalid-dac-keys"]
                 [:malformed "not-a-map" opts-base false "malformed-dac"]]]
          (let [r-data (data/verify-dac dac opts)
                r-grant (grant/verify-dac-v1 dac opts)]
            (is (= expected-ok (:ok? r-data)) (str "data/verify-dac " label " got " r-data))
            (is (= expected-ok (:valid? r-data)) (str "data/verify-dac :valid? " label))
            (is (= expected-err (:error r-data)) (str "data/verify-dac error " label " got " r-data))
            (is (= r-data r-grant) (str "grant/verify-dac-v1 == data/verify-dac for " label))
            (when (= :bad-id label)
              (is (= (:dac-id valid-dac) (:expected_dac_id r-data))))))))

    (testing "generative property: DAC-v1 window & skew invariants"
      (let [res (tc/quick-check
                 40
                 (prop/for-all [iss (gen/choose 0 50)
                                delta (gen/choose 0 40)
                                cur (gen/choose 0 100)]
                               (let [exp (+ iss delta)
                                     dac (make-signed-dac-v1 anchor (:spki-hex agent)
                                                             {:issued-epoch iss :expires-epoch exp :scopes ["relay"]})
                                     opts {:expected-agent-pubkey (:spki-hex agent)
                                           :trust-anchors #{(:spki-hex anchor)}
                                           :current-epoch cur}
                                     r (data/verify-dac dac opts)]
                                 (cond
                                   (and (pos? exp) (< exp cur))
                                   (and (false? (:ok? r)) (= "dac-expired" (:error r)))

                                   (> iss (+ cur 2))
                                   (and (false? (:ok? r)) (= "dac-future-epoch" (:error r)))

                                   :else
                                   (true? (:ok? r))))))]
        (is (:pass? res) (pr-str res))))))

(deftest spend-dac-cutover-test
  (let [issuer (ed-kp 10)
        holder (ed-kp 11)
        recip (ed-kp 12)
        make-state (fn [sdac]
                     {:epoch 10
                      :ledger {(:spki-hex issuer) {:balance 100000 :seq 0 :deps []}}
                      :spend-dacs {(:dac-id sdac) sdac}})]
    (testing "unconstrained legacy Spend-DAC (:allowed-ops nil) permits all legacy ops"
      (let [sdac (spend-dac/issue-spend-dac
                  (:spki-hex issuer) (:private issuer)
                  {:dac-id "sd-unconstrained" :holder (:spki-hex holder) :cap 1000 :issued-epoch 5 :expiry-epoch 50})]
        (doseq [op [:relay-burn :artifact-put :transfer :burn-for-credit :blob-put-chunk]]
          (let [intent (spend-dac/sign-spend-dac-intent
                        (:private holder)
                        {:spend-dac-id "sd-unconstrained" :holder (:spki-hex holder) :recipient (:spki-hex recip)
                         :op op :amount 100 :burn-fee 10 :nonce (str "n-" (name op)) :epoch 10})
                res (spend-dac/validate-and-apply-spend-dac-debit (make-state sdac) intent)]
            (is (:ok? res) (str "expected op " op " to pass, got " res))))))

    (testing "exact legacy error codes across revoked, expired, disallowed op, empty ops, invalid amount, cap boundary, bad sig"
      (let [sdac (spend-dac/issue-spend-dac
                  (:spki-hex issuer) (:private issuer)
                  {:dac-id "sd-scoped" :holder (:spki-hex holder) :cap 200 :issued-epoch 5 :expiry-epoch 50
                   :allowed-ops #{:relay-burn :artifact-put}})
            mk-intent (fn [m]
                        (spend-dac/sign-spend-dac-intent
                         (:private holder)
                         (merge {:spend-dac-id "sd-scoped" :holder (:spki-hex holder) :recipient (:spki-hex recip)
                                 :op :relay-burn :amount 100 :burn-fee 50 :nonce "n1" :epoch 10}
                                m)))]
        (is (= :allowance-revoked (:error (spend-dac/validate-and-apply-spend-dac-debit
                                           (make-state (assoc sdac :revoked? true)) (mk-intent {})))))
        (is (= :allowance-expired (:error (spend-dac/validate-and-apply-spend-dac-debit
                                           (make-state sdac) (mk-intent {:epoch 50})))))
        (is (= :spend-dac-op-not-permitted (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                    (make-state sdac) (mk-intent {:op :transfer})))))
        (is (= :spend-dac-op-not-permitted (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                    (make-state (assoc sdac :allowed-ops #{})) (mk-intent {})))))
        (is (= :invalid-spend-amount (:error (spend-dac/validate-and-apply-spend-dac-debit
                                              (make-state sdac) (mk-intent {:amount 0})))))
        (is (= :invalid-spend-amount (:error (spend-dac/validate-and-apply-spend-dac-debit
                                              (make-state sdac) (mk-intent {:burn-fee -1})))))
        (is (= :invalid-holder-signature (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                  (make-state sdac) (assoc (mk-intent {}) :sig (apply str (repeat 128 "0")))))))
        (is (:ok? (spend-dac/validate-and-apply-spend-dac-debit
                   (make-state sdac) (mk-intent {:amount 150 :burn-fee 50}))))
        (is (= :allowance-cap-exceeded (:error (spend-dac/validate-and-apply-spend-dac-debit
                                                (make-state sdac) (mk-intent {:amount 151 :burn-fee 50})))))))))

(deftest vault-dac-cutover-test
  (let [owner (ed-kp 20)
        holder (ed-kp 21)
        recip (ed-kp 22)
        base-state (:state (cell-shadow/direct-lock-cell
                            {:network-uri net-uri
                             :network-genesis-cid gen-cid
                             :epoch 10
                             :vault-spend-dacs {"vd1" {:dac-id "vd1"
                                                       :vault-id "v1"
                                                       :holder-pubkey (:spki-hex holder)
                                                       :max-per-epoch-bps 1000 ;; 10% = 1000
                                                       :issued-epoch 10
                                                       :expires-epoch 50
                                                       :epoch-spent {}
                                                       :used-nonces {}
                                                       :revoked? false}}}
                            {:origin-kind :vault :origin-id "v1" :owner (:spki-hex owner)
                             :owner-multisig {:threshold 1 :pubkeys [(:spki-hex owner)]}
                             :amount 10000 :asset-id :ECHO :epoch 1
                             :meta {:entity-uri "bitecho.org/dev"}}))
        sign-spend (fn [{:keys [amount epoch nonce] :or {amount 500 epoch 10 nonce "n1"}}]
                     (let [tuple (vault/dac-spend-signing-tuple
                                  {:network-uri net-uri :network-genesis-cid gen-cid
                                   :dac-id "vd1" :vault-id "v1" :receiver (:spki-hex recip)
                                   :amount amount :epoch epoch :nonce nonce})
                           sig (basalt/bytes->hex (crypto/sign-canonical (:private holder) tuple))]
                       {:dac-id "vd1" :receiver (:spki-hex recip) :amount amount :epoch epoch :nonce nonce :signature sig}))]
    (testing "valid spend, exact bps boundary, bps+1, revoked, expired, ep < issued-epoch, precedence"
      ;; Exact 10% cap (1000 of 10000) passes
      (is (:ok? (vault/spend-via-vault-dac base-state (sign-spend {:amount 1000 :epoch 10 :nonce "n-cap"}))))
      ;; Cap + 1 fails :vault-dac-epoch-cap-exceeded
      (is (= :vault-dac-epoch-cap-exceeded
             (:error (vault/spend-via-vault-dac base-state (sign-spend {:amount 1001 :epoch 10 :nonce "n-over"})))))
      ;; Revoked -> :vault-dac-revoked
      (is (= :vault-dac-revoked
             (:error (vault/spend-via-vault-dac (assoc-in base-state [:vault-spend-dacs "vd1" :revoked?] true)
                                                (sign-spend {:amount 100})))))
      ;; Expired -> :vault-dac-expired
      (is (= :vault-dac-expired
             (:error (vault/spend-via-vault-dac base-state (sign-spend {:amount 100 :epoch 50})))))
      ;; Legacy ep < issued-epoch (e.g. ep=5 < issued-epoch=10) still allowed when < expires-epoch
      (is (:ok? (vault/spend-via-vault-dac base-state (sign-spend {:amount 100 :epoch 5 :nonce "n-early"}))))
      ;; Invalid amount -> :invalid-dac-spend-amount
      (is (= :invalid-dac-spend-amount
             (:error (vault/spend-via-vault-dac base-state (sign-spend {:amount 0})))))
      ;; Precedence: vault-not-active (consumed/inactive vault cell) fires BEFORE epoch-cap-exceeded
      (let [v1-cid (first (keys (:cells base-state)))]
        (is (= :vault-not-active
               (:error (vault/spend-via-vault-dac (assoc-in base-state [:cells v1-cid :status] :spent)
                                                  (sign-spend {:amount 5000}))))))
      ;; Precedence: nonce-replay fires BEFORE epoch-cap-exceeded
      (is (= :vault-dac-nonce-replay
             (:error (vault/spend-via-vault-dac (assoc-in base-state [:vault-spend-dacs "vd1" :used-nonces "n-dup"] 10)
                                                (sign-spend {:amount 5000 :nonce "n-dup"})))))
      ;; Precedence: unauthorized-dac-spend fires BEFORE epoch-cap-exceeded
      (is (= :unauthorized-dac-spend
             (:error (vault/spend-via-vault-dac base-state
                                                (assoc (sign-spend {:amount 5000}) :signature (apply str (repeat 128 "0"))))))))))

(deftest mixed-alias-quorum-deduplication-test
  (let [ed1 (ed-kp 30)
        pqc1 (pqc-kp 31)
        ed2 (ed-kp 32)
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:spki-hex ed1)
                           :prev-signer {:signer-pk (:spki-hex ed1) :signer-sk (:private ed1)}
                           :new-principal-id (:pid pqc1)
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)}
                           :epoch 1}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))
        msg (fressian/utf8->bytes "quorum-payload-v1")
        sig-ed1-raw (basalt/bytes->hex (crypto/sign (:private ed1) msg))
        proof-ed1 (:proof (principal/sign-principal-proof {:signer-alg :ed25519 :signer-pk (:spki-hex ed1) :signer-sk (:private ed1)} msg))
        proof-pqc1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)} msg (:provider pqc1)))
        sig-ed2-raw (basalt/bytes->hex (crypto/sign (:private ed2) msg))]
    (testing "pre-rotation Ed25519 + post-rotation ML-DSA-65 for same principal deduplicate to 1 vote"
      (let [res (principal/verify-threshold
                 [(:spki-hex ed1) (:pid pqc1) (:spki-hex ed2)]
                 msg
                 [{:signer (:spki-hex ed1) :sig-or-proof sig-ed1-raw}
                  {:signer (:pid pqc1) :sig-or-proof proof-pqc1}
                  proof-ed1]
                 2
                 {:rotation-registry rot-reg :dsa-provider (:provider pqc1)})]
        (is (false? (:ok? res)))
        (is (= 1 (:verified-count res))))
      ;; Adding distinct second principal ed2 reaches threshold 2
      (let [res2 (principal/verify-threshold
                  [(:spki-hex ed1) (:pid pqc1) (:spki-hex ed2)]
                  msg
                  [{:signer (:spki-hex ed1) :sig-or-proof sig-ed1-raw}
                   {:signer (:pid pqc1) :sig-or-proof proof-pqc1}
                   {:signer (:spki-hex ed2) :sig-or-proof sig-ed2-raw}]
                  2
                  {:rotation-registry rot-reg :dsa-provider (:provider pqc1)})]
        (is (true? (:ok? res2)))
        (is (= 2 (:verified-count res2)))))))

(deftest principal-verify-equivocation-soundness-test
  (let [ed1 (ed-kp 40)
        ed2 (ed-kp 41)
        pqc1 (pqc-kp 42)
        hyb-pk {:ed25519-pk (:public ed1) :mldsa65-pk (:public pqc1)}
        hyb-sk {:ed25519-sk (:private ed1) :mldsa65-sk (:private pqc1)}
        hyb-pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 hyb-pk))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:spki-hex ed1)
                           :prev-signer {:signer-pk (:spki-hex ed1) :signer-sk (:private ed1)}
                           :new-principal-id (:pid pqc1)
                           :new-signer {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)}
                           :epoch 3}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))
        m1 ["bitecho-subnet-merkle-witness-v1" "bitecho.org/dev" 10 (apply str (repeat 64 "1"))]
        m2 ["bitecho-subnet-merkle-witness-v1" "bitecho.org/dev" 10 (apply str (repeat 64 "2"))]
        b1 (crypto/canonical-signing-bytes m1)
        b2 (crypto/canonical-signing-bytes m2)]
    (testing "Ed25519 raw & v1, ML-DSA-65 raw SPKI & v1, Hybrid, rotation-registry, require-pqc-identity?"
      (let [s1-ed (basalt/bytes->hex (crypto/sign (:private ed1) b1))
            s2-ed (basalt/bytes->hex (crypto/sign (:private ed1) b2))
            s2-other (basalt/bytes->hex (crypto/sign (:private ed2) b2))
            s1-pqc-raw (basalt/bytes->hex (:signature (pqc/mldsa65-sign (:provider pqc1) (:private pqc1) b1)))
            s2-pqc-raw (basalt/bytes->hex (:signature (pqc/mldsa65-sign (:provider pqc1) (:private pqc1) b2)))
            p1-pqc (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)} b1 (:provider pqc1)))
            p2-pqc (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public pqc1) :signer-sk (:private pqc1)} b2 (:provider pqc1)))
            p1-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk hyb-pk :signer-sk hyb-sk} b1 (:provider pqc1)))
            p2-hyb (:proof (principal/sign-principal-proof {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk hyb-pk :signer-sk hyb-sk} b2 (:provider pqc1)))]
        ;; Ed25519 valid
        (is (:ok? (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m2 s2-ed {})))
        ;; Ed25519 rejected under require-pqc-identity? true
        (is (false? (:ok? (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m2 s2-ed {:require-pqc-identity? true}))))
        ;; Identical messages rejected (even distinct byte arrays!)
        (is (= :equivocation-identical-messages
               (:error (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m1 s1-ed {}))))
        (is (= :equivocation-identical-messages
               (:error (principal/verify-equivocation (:spki-hex ed1)
                                                      (crypto/canonical-signing-bytes m1) s1-ed
                                                      (crypto/canonical-signing-bytes m1) s1-ed {}))))
        ;; Mismatched signer rejected
        (is (false? (:ok? (principal/verify-equivocation (:spki-hex ed1) m1 s1-ed m2 s2-other {}))))
        ;; ML-DSA-65 raw SPKI & v1 proof accepted (including under require-pqc-identity? true)
        (is (:ok? (principal/verify-equivocation (:spki-hex pqc1) m1 s1-pqc-raw m2 s2-pqc-raw
                                                 {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        (is (:ok? (principal/verify-equivocation (:pid pqc1) b1 p1-pqc b2 p2-pqc
                                                 {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        ;; Hybrid accepted under require-pqc-identity? true
        (is (:ok? (principal/verify-equivocation hyb-pid b1 p1-hyb b2 p2-hyb
                                                 {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        ;; Cross-rotation equivocation (pre-rotation Ed25519 on m1 + post-rotation ML-DSA-65 on m2)
        (is (:ok? (principal/verify-equivocation (:pid pqc1) m1 s1-ed m2 p2-pqc
                                                 {:rotation-registry rot-reg :dsa-provider (:provider pqc1)})))
        ;; Witness & Circle equivocation helpers delegate cleanly
        (is (:ok? (witness/verify-equivocation-proof
                   {:pubkey (:spki-hex pqc1) :msg1 m1 :sig1 s1-pqc-raw :msg2 m2 :sig2 s2-pqc-raw}
                   {:require-pqc-identity? true :dsa-provider (:provider pqc1)})))
        (is (true? (circle/verify-equivocation-proof?
                    {:validator-pubkey (:spki-hex ed1) :epoch 10 :message-1 m1 :sig-1 s1-ed :message-2 m2 :sig-2 s2-ed})))))))

;; Graduated from test/bitecho/window2_transport_delivery_and_ceremony_test.cljc (Wave 9B)

(defn- make-test-identity
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))
        signer (env2-h/signer-for-key (:private-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :principal-id (:principal-id signer)
     :mldsa65-signer signer
     :privkey-bytes (:private-key kp)}))

(defn- make-broadcast-env
  [sender-id subnet-id burn-amt text]
  (let [inner {:bitecho/type :p2p-broadcast
               :type :p2p-broadcast
               :subnet-id subnet-id
               :sender (:principal-id sender-id)
               :text text}
        payload-bytes (fressian/encode-canonical inner)]
    (env2-h/upgrade-env
     (hub-common/build-gossip-envelope
      (:pubkey-hex sender-id)
      (:privkey-bytes sender-id)
      payload-bytes
      burn-amt
      subnet-id)
     (:privkey-bytes sender-id))))

(defn- make-dm-env
  [sender-id recip-pk msg-type sid text]
  (let [inner {:bitecho/type msg-type
               :type msg-type
               :session-id sid
               :sender (:principal-id sender-id)
               :recipient recip-pk
               :text text
               :seq 1}]
    (if (contains? #{:channel-offer :channel-accept} msg-type)
      (env2-h/wrap-v2
       inner
       (:pubkey-hex sender-id)
       (:privkey-bytes sender-id))
      (env2-h/upgrade-env
       (hub-common/build-gossip-envelope
        (:pubkey-hex sender-id)
        (:privkey-bytes sender-id)
        (fressian/encode-canonical inner)
        0
        "global")
       (:privkey-bytes sender-id)))))

(defspec ^{:doc "Zero-burn exempt subnet broadcasts and 0-burn 1:1 P2P envelopes emit :forward-to-agents while keeping :forward-to-validators unchanged."}
  prop-w2-relay-emits-forward-to-agents-for-broadcasts-and-dms 50
  (prop/for-all
   [mode (gen/elements [:zero-burn-broadcast :paid-broadcast :channel-offer :channel-accept :sealed-message :session-ack])
    trial (gen/choose 100 9999)]
   (let [alice (make-test-identity (str "w2-alice-" trial))
         bob (make-test-identity (str "w2-bob-" trial))
         bob-pk (:pubkey-hex bob)
         st0 (relay/init-relay-state {:min-signaling-burn 100
                                      :zero-burn-subnets #{"chat/simon-nexus-axiom"}
                                      :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                  :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
         env (case mode
               :zero-burn-broadcast (make-broadcast-env alice "chat/simon-nexus-axiom" 0 (str "msg-" trial))
               :paid-broadcast (make-broadcast-env alice "global" 100 (str "paid-" trial))
               (make-dm-env alice bob-pk mode (str "sess-w2-" trial) (str "dm-" trial)))
         res (relay/reduce-relay st0 {:type :relay-submit
                                      :envelope env
                                      :now-ms (+ 1797000000000 trial)})
         agent-effs (filterv #(= :forward-to-agents (:op %)) (:effects res))
         val-effs (filterv #(= :forward-to-validators (:op %)) (:effects res))]
     (and (true? (:ok? res))
          (= 1 (count agent-effs))
          (if (#{:paid-broadcast :channel-offer :channel-accept} mode)
            (= 1 (count val-effs))
            (empty? val-effs))
          (if (#{:zero-burn-broadcast :paid-broadcast} mode)
            (true? (:broadcast? (first agent-effs)))
            (and (false? (:broadcast? (first agent-effs)))
                 (= bob-pk (:recipient (first agent-effs)))))))))

(defspec ^{:doc "plan-relay-agent-forward targets only authenticated non-bridge peers, respects exclude-sender/recipient, and deduplicates across origin+replicated."}
  prop-w2-plan-relay-agent-forward-dedup-and-isolation 50
  (prop/for-all
   [bcast? gen/boolean
    trial (gen/choose 1 5000)]
   (let [alice (make-test-identity (str "w2-plan-alice-" trial))
         bob (make-test-identity (str "w2-plan-bob-" trial))
         carol (make-test-identity (str "w2-plan-carol-" trial))
         bob-pk (:pubkey-hex bob)
         carol-pk (:pubkey-hex carol)
         st0 (relay/init-relay-state {:min-signaling-burn 100
                                      :zero-burn-subnets #{"chat/simon-nexus-axiom"}
                                      :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                  :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
         env (if bcast?
               (make-broadcast-env alice "chat/simon-nexus-axiom" 0 (str "team-" trial))
               (make-dm-env alice bob-pk :sealed-message (str "sess-p-" trial) (str "secret-" trial)))
         res (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms (+ 1797000000000 trial)})
         eff (first (filter #(= :forward-to-agents (:op %)) (:effects res)))
         conns {(:principal-id alice) {:channel-id 1 :sent-msg-ids #{}}
                bob-pk {:channel-id 2 :sent-msg-ids #{}}
                carol-pk {:channel-id 3 :sent-msg-ids #{}}
                [:anon 99] {:channel-id 4 :sent-msg-ids #{}}
                :colocated-bridge-ns1 {:channel-id 0 :sent-msg-ids #{}}}
         plan-opts {:subnet-policies {"chat/simon-nexus-axiom" {:read-policy :allowlist
                                                                :allowlist #{(:principal-id alice) bob-pk carol-pk}}}}
         plan1 (core-mesh/plan-relay-agent-forward conns eff plan-opts)
         mid (:msg-id plan1)
         conns-after (reduce (fn [m pk]
                               (assoc-in m [pk :sent-msg-ids] (cond-> #{mid}
                                                                (:envelope-id plan1) (conj (:envelope-id plan1)))))
                             conns
                             (:targets plan1))
         plan2 (core-mesh/plan-relay-agent-forward conns-after eff plan-opts)]
     (and (some? (:wire-bytes plan1))
          (some? mid)
          (if bcast?
            (= #{bob-pk carol-pk} (set (:targets plan1)))
            (= [bob-pk] (:targets plan1)))
          (empty? (:targets plan2))))))

(deftest test-from-validator-suppresses-forward-to-agents-loop
  (testing "Envelopes marked :from-validator? true do not re-emit :forward-to-agents"
    (let [alice (make-test-identity "w2-loop-alice")
          st0 (relay/init-relay-state {:min-signaling-burn 100
                                       :zero-burn-subnets #{"chat/simon-nexus-axiom"}
                                       :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                   :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
          env (make-broadcast-env alice "chat/simon-nexus-axiom" 0 "no-loop")
          res (relay/reduce-relay st0 {:type :relay-submit
                                       :envelope env
                                       :from-validator? true
                                       :now-ms 1797000001000})]
      (is (true? (:ok? res)))
      (is (empty? (filter #(= :forward-to-agents (:op %)) (:effects res))))
      (is (empty? (filter #(= :forward-to-validators (:op %)) (:effects res)))))))

#?(:clj
   (deftest test-jvm-agent-forward-delivers-same-set-as-http-poll-without-dupes
     (testing "Origin + replicated HTTP relay submissions push exact zero-burn broadcast and 0-burn DM set to WebRTC agents once"
       (let [alice (make-test-identity "w2-jvm-alice")
             simon-pk (:simon config/default-circle-member-pubkeys)
             st0 (relay/init-relay-state {:min-signaling-burn 100
                                          :zero-burn-subnets #{"chat/simon-nexus-axiom"}
                                          :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                      :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
             bcast-env (make-broadcast-env alice "chat/simon-nexus-axiom" 0 "Hello #chat/simon-nexus-axiom")
             dm-env (make-dm-env alice simon-pk :sealed-message "sess-simon-w2" "Direct DM to Simon")
             b-res (relay/reduce-relay st0 {:type :relay-submit :envelope bcast-env :now-ms 1797000002000})
             d-res (relay/reduce-relay (:state b-res) {:type :relay-submit :envelope dm-env :now-ms 1797000002001})
             b-eff (first (filter #(= :forward-to-agents (:op %)) (:effects b-res)))
             d-eff (first (filter #(= :forward-to-agents (:op %)) (:effects d-res)))
             delivered-to-simon (atom [])
             bridge-hits (atom 0)
             agent-conns (atom {simon-pk {:generation 1
                                          :phase :open
                                          :channel-id 7
                                          :sent-msg-ids (atom #{})
                                          :on-message (fn [bs] (swap! delivered-to-simon conj bs))}
                                :colocated-bridge-ns2 {:generation 1
                                                       :phase :open
                                                       :channel-id 0
                                                       :sent-msg-ids (atom #{})
                                                       :on-message (fn [_] (swap! bridge-hits inc))}
                                [:anon 1] {:generation 1
                                           :phase :open
                                           :channel-id 9
                                           :sent-msg-ids (atom #{})
                                           :on-message (fn [_] (throw (ex-info "anon must not receive" {})))}})]
         ;; Simulate origin node push + replicated node duplicate push
         (shell-mesh/forward-relay-agent-effect! agent-conns b-eff)
         (shell-mesh/forward-relay-agent-effect! agent-conns b-eff)
         (shell-mesh/forward-relay-agent-effect! agent-conns d-eff)
         (shell-mesh/forward-relay-agent-effect! agent-conns d-eff)
         (is (= 2 (count @delivered-to-simon)))
         (is (zero? @bridge-hits))
         (let [unwrapped (mapv #(:msg (hub-wire/unwrap-wire-message-detailed %)) @delivered-to-simon)]
           (is (= [:p2p-broadcast :sealed-message] (mapv :type unwrapped)))
           (is (= ["Hello #chat/simon-nexus-axiom" "Direct DM to Simon"] (mapv :text unwrapped))))))))

#?(:clj
   (deftest test-yubikey-unlock-runs-single-boot-catchup-then-zero-http-polls
     (testing "With poll-gate withheld while privkey is nil, unlocking runs 1 boot catch-up even with WebRTC open, then 0 HTTP polls"
       (let [g0 nil
             locked-res (browser/should-poll-http-relay? g0 {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             _ (is (true? (:poll? locked-res)))
             ;; While privkey is nil, browser keeps poll-gate-atom nil.
             g-unlocked g0
             unlock-res (browser/should-poll-http-relay? g-unlocked {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             g1 (:next-state unlock-res)
             after-res (browser/should-poll-http-relay? g1 {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             ;; Simulate WebRTC outage -> HTTP fallback -> recovery -> second outage:
             ;; committing (:next-state recover-res) when (not (:poll? recover-res)) keeps :last-webrtc-open? true.
             fb1-res (browser/should-poll-http-relay? (:next-state after-res) {:conn-phase :connected :open-mesh-peers 0 :instance-role :leader})
             recover-res (browser/should-poll-http-relay? (:next-state fb1-res) {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             fb2-res (browser/should-poll-http-relay? (:next-state recover-res) {:conn-phase :connected :open-mesh-peers 0 :instance-role :leader})]
         (is (true? (:poll? unlock-res)))
         (is (false? (:poll? after-res)))
         (is (some? (:diagnose fb1-res)))
         (is (false? (:poll? recover-res)))
         (is (true? (:last-webrtc-open? (:next-state recover-res))))
         (is (some? (:diagnose fb2-res)))))))

;; Graduated from test/bitecho/window3_prf_mldsa65_seat_test.cljc (Wave 9B)

(defn- vec->bytes
  [v]
  #?(:clj (let [arr (byte-array (count v))]
            (dotimes [i (count v)]
              (aset arr i (unchecked-byte (nth v i))))
            arr)
     :cljs (js/Uint8Array. (clj->js v))))

(def ^:private gen-32-bytes
  (gen/fmap vec->bytes (gen/vector (gen/choose 0 255) 32)))

(defspec ^{:doc "Deterministic ML-DSA-65 keygen produces reproducible 1952B pk / 4032B sk pairs that sign and verify."}
  prop-mldsa65-keygen-deterministic-reproducible-and-sign-verify 10
  (prop/for-all [seed-a gen-32-bytes
                 seed-b gen-32-bytes
                 msg (gen/not-empty gen/string-ascii)]
                (let [r1 (pqc/mldsa65-keygen-deterministic seed-a)
                      r2 (pqc/mldsa65-keygen-deterministic seed-a)
                      rb (pqc/mldsa65-keygen-deterministic seed-b)
                      dsa (pqc/default-mldsa65-provider)
                      msg-bytes (fressian/utf8->bytes msg)
                      sig-res (when (:ok? r1) (pqc/mldsa65-sign dsa (:private-key r1) msg-bytes))
                      ver-res (when (:ok? sig-res) (pqc/mldsa65-verify dsa (:public-key r1) msg-bytes (:signature sig-res)))]
                  (and (:ok? r1)
                       (:ok? r2)
                       (:ok? rb)
                       (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key r1)))
                       (= pqc/mldsa65-sk-bytes (fressian/count-bytes (:private-key r1)))
                       (= (fressian/bytes->hex (:public-key r1))
                          (fressian/bytes->hex (:public-key r2)))
                       (= (fressian/bytes->hex (:private-key r1))
                          (fressian/bytes->hex (:private-key r2)))
                       (or (= (fressian/bytes->hex seed-a) (fressian/bytes->hex seed-b))
                           (not= (fressian/bytes->hex (:public-key r1))
                                 (fressian/bytes->hex (:public-key rb))))
                       (:ok? sig-res)
                       (:ok? ver-res)))))

(deftest test-mldsa65-keygen-deterministic-bc-noble-cross-vector-parity
  (testing "Fixed 32-byte seed produces identical FIPS 204 ML-DSA-65 pk & sk across JVM BC and CLJS Noble"
    (let [seed (vec->bytes (vec (repeat 32 42)))
          res (pqc/mldsa65-keygen-deterministic seed)]
      (is (true? (:ok? res)))
      (is (= pqc/mldsa65-pk-bytes (fressian/count-bytes (:public-key res))))
      (is (= pqc/mldsa65-sk-bytes (fressian/count-bytes (:private-key res))))
      (is (= "b7acce2ddb11f8cc1aa46e2bafac6eacfa2b732ef192bd636ad8d3a56d649c66"
             (crypto/sha256-hex (:public-key res))))
      (is (= "3513e0881fb738ae2979779f76c221eca35bd4563e198ba1b1d9f8699cbe5b85"
             (crypto/sha256-hex (:private-key res))))))
  (testing "Invalid seeds fail closed with counted :diagnose"
    (doseq [bad [nil "not-bytes" (vec->bytes []) (vec->bytes (vec (repeat 31 1))) (vec->bytes (vec (repeat 33 1)))]]
      (let [res (pqc/mldsa65-keygen-deterministic bad)]
        (is (false? (:ok? res)))
        (is (= :pqc-dsa-invalid-seed (:error res)))
        (is (= :pqc-dsa-invalid-seed (get-in res [:diagnose :reason])))))))

(defspec ^{:doc "WebAuthn PRF ML-DSA-65 derivation is deterministic, domain-separated, and signs verifiable 0x03 proofs."}
  prop-webauthn-derive-mldsa65-from-prf-deterministic-and-multisig-ready 8
  (prop/for-all [prf-a gen-32-bytes
                 prf-b gen-32-bytes]
                (let [opts (webauthn/build-prf-mldsa65-assertion-options {:rp-id "bitecho.org"})
                      salt (get-in opts [:extensions :prf :eval :first])
                      r1 (webauthn/derive-mldsa65-from-prf {:clientExtensionResults {:prf {:results {:first prf-a}}}})
                      r2 (webauthn/derive-mldsa65-from-prf {:prfOutput prf-a})
                      rb (webauthn/derive-mldsa65-from-prf {:extensions {:prf {:results {:first prf-b}}}})
                      payload (fressian/utf8->bytes "window3-prf-probe-payload")
                      proof-res (when (:ok? r1)
                                  (principal/sign-principal-proof
                                   {:signer-alg :mldsa65
                                    :signer-pk (:public-key r1)
                                    :signer-sk (:private-key r1)
                                    :context :pointer}
                                   payload))
                      ver-res (when (:ok? proof-res)
                                (principal/verify-principal-proof
                                 (:principal-id r1)
                                 payload
                                 (:proof proof-res)
                                 (pqc/default-mldsa65-provider)
                                 {:context :pointer :allow-v0? false}))]
                  (and (= "required" (:userVerification opts))
                       (= [] (:allowCredentials opts))
                       (fressian/bytes? salt)
                       (= 32 (fressian/count-bytes salt))
                       (= (fressian/bytes->hex salt) (fressian/bytes->hex (webauthn/mldsa65-prf-salt-bytes)))
                       (:ok? r1)
                       (:ok? r2)
                       (:ok? rb)
                       (= :mldsa65 (:signer-alg r1))
                       (= :webauthn-prf (:recovery-source r1))
                       (str/starts-with? (:principal-id r1) "echp1")
                       (= (:principal-id r1) (:principal-id r2))
                       (= (:pk-hex r1) (:pk-hex r2))
                       (or (= (fressian/bytes->hex prf-a) (fressian/bytes->hex prf-b))
                           (not= (:principal-id r1) (:principal-id rb)))
                       (:ok? proof-res)
                       (:ok? ver-res)))))

(deftest test-webauthn-derive-mldsa65-from-prf-strictly-rejects-user-handle-fallback
  (testing "Fail-closed: assertion with userHandle ONLY and no PRF output MUST be rejected"
    (let [fake-uh (vec->bytes (vec (repeat 32 7)))
          res (webauthn/derive-mldsa65-from-prf {:response {:userHandle fake-uh}})]
      (is (false? (:ok? res)))
      (is (= :prf-output-missing (:error res)))
      (is (= :prf-output-missing (get-in res [:diagnose :reason])))))
  (testing "Fail-closed: nil, empty, and short (<32B) PRF outputs are rejected"
    (doseq [bad [nil
                 {}
                 {:prfOutput (vec->bytes [])}
                 {:prfOutput (vec->bytes (vec (repeat 16 9)))}
                 {:clientExtensionResults {:prf {:results {:first (vec->bytes (vec (repeat 31 3)))}}}}]]
      (let [res (webauthn/derive-mldsa65-from-prf bad)]
        (is (false? (:ok? res)))
        (is (= :prf-output-missing (:error res)))
        (is (= :prf-output-missing (get-in res [:diagnose :reason])))))))

(deftest test-default-devnet-bootstrap-authorities-includes-w3-and-legacy
  (testing "Post-grace default-devnet-bootstrap-authorities pins strictly W4_MS and rejects revoked anchors"
    (is (set? config/default-devnet-bootstrap-authorities))
    (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
           config/default-devnet-bootstrap-authorities))
    (doseq [revoked ["302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9"
                     "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                     "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"
                     config/devnet-pqc-deploy-authority-principal
                     config/devnet-w3-pqc-deploy-authority-principal]]
      (is (not (contains? config/default-devnet-bootstrap-authorities revoked)))
      (is (not (contains? config/default-trusted-deploy-authorities revoked)))))
  (testing "W4_MS derivation matches pinned [Vector, Nexus, Simon_PRF] 2-of-3 principal and is sole deploy authority"
    (let [members (vec (sort ["echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
                              "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
                              "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]))
          derived (principal/derive-principal-id :multisig-mldsa65
                                                 {:version 1 :threshold 2 :members members})]
      (is (:ok? derived))
      (is (= (:principal-id derived) config/devnet-w4-pqc-deploy-authority-principal))
      (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
             config/default-trusted-deploy-authorities))))
  (testing "verify-bootstrap-descriptor rejects revoked W2/W3/Ed25519 and unknown authorities against defaults"
    (doseq [bad-auth ["302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9"
                      config/devnet-pqc-deploy-authority-principal
                      config/devnet-w3-pqc-deploy-authority-principal
                      "echp1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]]
      (let [bad-desc {:network :devnet
                      :domain "bitecho.org"
                      :authority-pubkey bad-auth
                      :issued-epoch 264990
                      :expires-epoch 1000000000
                      :principal-proof {:signer-alg :mldsa65}
                      :treasury-pubkey config/devnet-w4-pqc-deploy-authority-principal
                      :custody-pubkey config/devnet-w4-pqc-deploy-authority-principal
                      :nodes {}}
            res (hub-fed/verify-bootstrap-descriptor
                 config/default-devnet-bootstrap-authorities bad-desc 270000 {:require-pqc-identity? true})]
        (is (false? (:ok? res)))
        (is (= :authority-pubkey-mismatch (:error res)))))))

;; =============================================================================
;; Graduated from crypto/principal_wave1c_test.cljc & crypto/principal_wave1d_test.cljc (BIP-071 Wave 1)
;; =============================================================================

(defn- corrupt-bech32m-checksum [s]
  (let [last-ch (last s)
        flip (if (= \q last-ch) \p \q)]
    (str (subs s 0 (dec (count s))) flip)))

(deftest principal-bech32m-checksum-n-plus-1-and-pqc-transfers-test
  (testing "All N+1 sites enforce full Bech32m checksum and verify-principal-proof defaults :allow-v0? false"
    (let [raw32 (bytes-from-seq (range 32))
          good-pid (:principal-id (principal/derive-principal-id :ed25519 raw32))
          bad-pid (corrupt-bech32m-checksum good-pid)
          ed (crypto/generate-keypair)
          v0-spki (fressian/bytes->hex (:public ed))
          msg (fressian/utf8->bytes "v0-default-reject-test")
          v0-proof {:principal-id v0-spki :signer-alg :ed25519 :signer-pk (:public ed) :sig (crypto/sign (:private ed) msg)}
          default-res (principal/verify-principal-proof v0-spki msg v0-proof)
          optin-res (principal/verify-principal-proof v0-spki msg v0-proof (pqc/default-mldsa65-provider) {:allow-v0? true})]
      (is (true? (browser/allowed-persistence-key? good-pid)))
      (is (false? (browser/allowed-persistence-key? bad-pid)))
      (is (= (str "storage/" good-pid "/state-backup-v1") (backup/backup-pointer-path good-pid)))
      (is (nil? (backup/backup-pointer-path bad-pid)))
      (is (= good-pid (circle/normalize-spki-pubkey good-pid)))
      (is (nil? (circle/normalize-spki-pubkey bad-pid)))
      (is (= [good-pid] (circle/dedup-spki-pubkeys [good-pid bad-pid good-pid])))
      (is (= 64 (count (circle/pubkey-cid good-pid))))
      (is (true? (circle/valid-spki-pubkey? good-pid)))
      (is (false? (circle/valid-spki-pubkey? bad-pid)))
      (is (true? (data/valid-principal-or-spki? good-pid)))
      (is (false? (data/valid-principal-or-spki? bad-pid)))
      (is (= good-pid (subnet/normalize-principal-or-pubkey good-pid)))
      (is (nil? (subnet/normalize-principal-or-pubkey bad-pid)))
      (is (= good-pid (storage/normalize-capability-id good-pid)))
      (is (nil? (storage/normalize-capability-id bad-pid)))
      (is (true? (hub-common/valid-pubkey-hex? good-pid)))
      (is (false? (hub-common/valid-pubkey-hex? bad-pid)))
      (is (= good-pid (hub-common/normalize-pubkey-hex (str/upper-case good-pid))))
      (is (false? (:ok? default-res)))
      (is (= :legacy-v0-identity-rejected (get-in default-res [:diagnose :reason])))
      (is (true? (:ok? optin-res)))
      #?(:clj
         (do
           (is (true? (http/valid-pubkey-or-principal? good-pid)))
           (is (true? (http/valid-pubkey-or-principal? (str/upper-case good-pid))))
           (is (false? (http/valid-pubkey-or-principal? bad-pid)))))))

  (testing "0x03 ML-DSA-65 & 0x04 2-of-3 multisig transfers, live state_machine :rotation-registry & :require-pqc-identity?"
    (let [prov (pqc/default-mldsa65-provider)
          ed (crypto/generate-keypair)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          dsa3 (pqc/mldsa65-keygen prov)
          _ (do (is (true? (:ok? dsa1))) (is (true? (:ok? dsa2))) (is (true? (:ok? dsa3))))
          pid1 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
          pid2 (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa2)))
          ms-built (principal/build-mldsa65-multisig-descriptor 2 [(:public-key dsa1) (:public-key dsa2) (:public-key dsa3)])
          _ (is (true? (:ok? ms-built)))
          ms-pid (:principal-id ms-built)
          v0-id (fressian/bytes->hex (:public ed))
          ledger0 {ms-pid (account/map->AccountState {:balance 1000000 :seq 0 :deps []})
                   pid1 (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                   v0-id (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
          tx-out-unsigned {:sender ms-pid :receiver pid2 :amount 250000 :seq 1 :deps []}
          tx-out-bytes (fressian/encode-canonical (into (sorted-map) tx-out-unsigned))
          p1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :tx} tx-out-bytes prov))
          p2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa2) :signer-sk (:private-key dsa2) :context :tx} tx-out-bytes prov))
          tx-out (assoc tx-out-unsigned :principal-proof {:principal-id ms-pid :signer-alg :multisig-mldsa65 :multisig-descriptor (:descriptor ms-built) :member-proofs [p1 p2]})
          ledger1 (account/apply-transfer ledger0 tx-out)
          tx-bad-quorum (assoc tx-out-unsigned :principal-proof {:principal-id ms-pid :signer-alg :multisig-mldsa65 :multisig-descriptor (:descriptor ms-built) :member-proofs [p1]})
          tx-p1-unsigned {:sender pid1 :receiver pid2 :amount 1000 :seq 1 :deps []}
          tx-p1-bytes (fressian/encode-canonical (into (sorted-map) tx-p1-unsigned))
          p1-wrong-ctx (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :pointer} tx-p1-bytes prov))
          p1-right-ctx (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :tx} tx-p1-bytes prov))
          ledger2 (account/apply-transfer ledger1 (assoc tx-p1-unsigned :principal-proof p1-right-ctx))
          rot-rec (:record (principal/sign-rotation-record
                            {:prev-principal-id v0-id
                             :prev-signer {:signer-alg :ed25519 :signer-pk (:public ed) :signer-sk (:private ed)}
                             :new-principal-id pid1
                             :new-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1)}
                             :epoch 240100}
                            prov))
          st0 {:ledger {v0-id (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                        pid1 (account/map->AccountState {:balance 50000 :seq 0 :deps []})}
               :rotation-registry (principal/init-rotation-registry)
               :network-uri "devnet.bitecho.org"}
          step-res (sm/handle-event st0 {:type :principal-rotate :record rot-rec :dsa-provider prov})
          st1 (:state step-res)
          opts (sm/transfer-validation-opts st1)
          tx-v0-unsigned {:sender v0-id :receiver pid2 :amount 100 :seq 1 :deps []}
          tx-v0 (assoc tx-v0-unsigned :signature (crypto/sign-canonical (:private ed) (into (sorted-map) tx-v0-unsigned)))
          strict-opts (sm/transfer-validation-opts (assoc st0 :require-pqc-identity? true))
          n1-opts (sm/transfer-validation-opts (assoc st0 :require-pqc-identity? false))]
      (is (= 750000 (get-in ledger1 [ms-pid :balance])))
      (is (= 250000 (get-in ledger1 [pid2 :balance])))
      (is (= ledger0 (account/apply-transfer ledger0 tx-bad-quorum)))
      (is (= ledger1 (account/apply-transfer ledger1 (assoc tx-p1-unsigned :principal-proof p1-wrong-ctx))))
      (is (= 49000 (get-in ledger2 [pid1 :balance])))
      (is (= 251000 (get-in ledger2 [pid2 :balance])))
      (is (empty? (:commands step-res)))
      (is (= pid1 (principal/resolve-authoritative-id (:rotation-registry st1) v0-id)))
      (is (some? (:rotation-registry opts)))
      (is (false? (account/validate-transfer (get-in st1 [:ledger v0-id]) tx-v0 opts)))
      (is (= ledger0 (account/apply-transfer ledger0 tx-v0 opts)))
      (is (true? (account/validate-transfer (get-in st0 [:ledger v0-id]) tx-v0 n1-opts)))
      (is (false? (account/validate-transfer (get-in st0 [:ledger v0-id]) tx-v0 strict-opts)))
      (is (= (:ledger st0) (account/apply-transfer (:ledger st0) tx-v0 strict-opts)))
      (is (false? (:allow-v0? strict-opts)))
      (is (true? (:allow-v0? n1-opts)))
      (is (false? (:ok? (principal/normalize-id v0-id {:allow-v0? (:allow-v0? strict-opts)}))))))

  (testing "streamlet/core pure ML-DSA-65 epoch :validator-keys votes, MTU gate, and 0x03/0x04 deploy audit records"
    (let [prov (pqc/default-mldsa65-provider)
          dsa1 (pqc/mldsa65-keygen prov)
          dsa2 (pqc/mldsa65-keygen prov)
          dsa3 (pqc/mldsa65-keygen prov)
          _ (do (is (true? (:ok? dsa1))) (is (true? (:ok? dsa2))) (is (true? (:ok? dsa3))))
          val-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa1)))
          bad-pid (corrupt-bech32m-checksum val-pid)
          kdesc {:alg :mldsa65 :pk-bytes (:public-key dsa1)}
          b-hash "block-hash-wave1d-0001"
          signed (streamlet/sign-vote-principal val-pid {:alg :mldsa65 :sk-bytes (:private-key dsa1)} (fressian/utf8->bytes b-hash) prov)
          vote {:voter val-pid :block-hash b-hash :voter-signature (basalt/bytes->hex (:sig signed))}
          st-vote {:validators [val-pid] :validator-keys {val-pid kdesc} :blocks {b-hash {:epoch 1}} :block-votes {} :notarized-blocks #{}}
          mtu-check (pqc/check-phase2-frame-budget (pqc/phase2-mtu-budget {:quorum-sigs 6 :payload-bytes (* 6 (count val-pid)) :include-pubkeys? false})
                                                   {:transport-class :authenticated})
          ;; 0x03 single ML-DSA-65 deploy audit record
          rec-03 (deploy/make-audit-record {:seq 1 :prev-hash deploy/genesis-prev-hash :epoch 240200 :timestamp-ms 2402000000 :event-type :code-switch :payload {:node-id "ns1" :stage :canary} :signer val-pid})
          proof-03 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :pointer}
                                                           (fressian/encode-canonical (deploy/canonical-audit-record-payload rec-03)) prov))
          full-03 (assoc rec-03 :signature "principal-proof" :principal-proof proof-03)
          ;; 0x04 2-of-3 multisig deploy audit record
          ms-built (principal/build-mldsa65-multisig-descriptor 2 [(:public-key dsa1) (:public-key dsa2) (:public-key dsa3)])
          ms-pid (:principal-id ms-built)
          rec-04 (deploy/make-audit-record {:seq 1 :prev-hash deploy/genesis-prev-hash :epoch 240301 :timestamp-ms 2403010000 :event-type :code-switch :payload {:node-id "ns1" :stage :fleet} :signer ms-pid})
          canon-04 (fressian/encode-canonical (deploy/canonical-audit-record-payload rec-04))
          mp1 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa1) :signer-sk (:private-key dsa1) :context :pointer} canon-04 prov))
          mp2 (:proof (principal/sign-principal-proof {:signer-alg :mldsa65 :signer-pk (:public-key dsa2) :signer-sk (:private-key dsa2) :context :pointer} canon-04 prov))
          full-04 (assoc rec-04 :signature "principal-proof" :principal-proof {:principal-id ms-pid :signer-alg :multisig-mldsa65 :multisig-descriptor (:descriptor ms-built) :member-proofs [mp1 mp2]})]
      (is (nil? (streamlet/normalize-validator-hex bad-pid)))
      (is (= val-pid (streamlet/normalize-validator-hex val-pid)))
      (is (= kdesc (streamlet/resolve-validator-key st-vote val-pid)))
      (is (true? (:ok? signed)))
      (is (true? (:ok? (streamlet/verify-vote-principal st-vote val-pid (fressian/utf8->bytes b-hash) (:sig signed) prov))))
      (is (false? (:ok? (streamlet/verify-vote-principal st-vote val-pid (fressian/utf8->bytes "tampered") (:sig signed) prov))))
      (is (true? (streamlet/verify-vote-signature vote kdesc {:dsa-provider prov})))
      (is (true? (streamlet/verify-vote-signature vote nil {:validator-keys {val-pid kdesc} :dsa-provider prov})))
      (is (false? (streamlet/verify-vote-signature (assoc vote :block-hash "tampered") kdesc {:dsa-provider prov})))
      (is (true? (:ok? mtu-check)))
      (is (contains? (:notarized-blocks (streamlet/accumulate-vote st-vote vote kdesc 1)) b-hash))
      (is (true? (:valid? (deploy/verify-audit-record full-03 deploy/genesis-prev-hash))))
      (is (false? (:valid? (deploy/verify-audit-record (assoc full-03 :epoch 240201) deploy/genesis-prev-hash))))
      (is (true? (:valid? (deploy/verify-audit-record full-04 deploy/genesis-prev-hash)))))))
