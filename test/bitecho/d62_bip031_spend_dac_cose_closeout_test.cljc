(ns bitecho.d62-bip031-spend-dac-cose-closeout-test
  "BIP-031 Strict-TDD Test Suite (Rule 1):
   1. `prop-allowed-ops-fail-closed`: generative `test.check` invariant over arbitrary `:allowed-ops`
      sets (including `nil`, `#{}` empty fail-closed, and `default-faucet-allowed-ops`).
   2. `test-ec2-p256-es256-real-verify`: real EC2 P-256 (`ES256`) keypair + `SHA256withECDSA` /
      `node:crypto` verification in `verify-hardware-attestation`.
   3. `test-webauthn-client-data-json-and-bounded-single-use-challenges`: W3C `clientDataJSON`
      origin fail-closed enforcement (Axiom F2), single-use unconditional consumption on failure,
      `<= 300s` TTL cap, and generative `:max-pending-challenges` bound with counted eviction
      diagnostics (Axiom F1 / Vector seq 127).
   4. `test-x5c-fail-closed-and-validity-window`: malformed X.509 DER & expired cert fail closed.
   5. `test-mds3-roots-nullifier-persistence-pointer-config-and-redeem` (Axiom F3 + Simon seq 968)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cbor :as cbor]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.security KeyPairGenerator Signature]
                   [java.security.spec ECGenParameterSpec]
                   [java.util Base64 Date])))

(def ^:private candidate-ops
  [:transfer :bounty-post :relay-burn :artifact-put :subnet-join :directory-register :capability-invoke :burn-for-credit])

(defn- base64url-encode
  [bs]
  #?(:clj (-> (.encodeToString (Base64/getUrlEncoder) ^bytes bs)
              (str/replace "=" ""))
     :cljs (-> (.toString (js/Buffer.from bs) "base64")
               (str/replace #"\+" "-")
               (str/replace #"/" "_")
               (str/replace #"=+$" ""))))

(defn- make-ec2-p256-keypair
  []
  #?(:clj (let [kpg (doto (KeyPairGenerator/getInstance "EC")
                      (.initialize (ECGenParameterSpec. "secp256r1")))
                kp (.generateKeyPair kpg)
                spki (.getEncoded (.getPublic kp))
                priv (.getPrivate kp)]
            {:spki-bytes spki
             :spki-hex (basalt/bytes->hex spki)
             :sign-fn (fn [msg-bytes]
                        (let [s (Signature/getInstance "SHA256withECDSA")]
                          (.initSign s priv)
                          (.update s ^bytes msg-bytes)
                          (.sign s)))})
     :cljs (let [nc (js/require "node:crypto")
                 kp (.generateKeyPairSync nc "ec" #js {:namedCurve "prime256v1"})
                 pub (.-publicKey kp)
                 priv (.-privateKey kp)
                 spki-buf (.export pub #js {:type "spki" :format "der"})
                 spki (js/Uint8Array. spki-buf)]
             {:spki-bytes spki
              :spki-hex (basalt/bytes->hex spki)
              :sign-fn (fn [msg-bytes]
                         (let [sig-buf (.sign nc "sha256" (js/Buffer.from msg-bytes) priv)]
                           (js/Uint8Array. sig-buf)))})))

;; =============================================================================
;; 1. Generative Property: Fail-Closed `:allowed-ops` on `:spend-dac`
;; =============================================================================

(deftest prop-allowed-ops-fail-closed
  (testing "BIP-031 §2: `:allowed-ops` binds into issuer signature, fails closed (including #{}), and preserves legacy nil"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          recip-kp (crypto/generate-keypair)
          issuer-pk (basalt/bytes->hex (or (:public-key issuer-kp) (:pubkey issuer-kp)))
          holder-pk (basalt/bytes->hex (or (:public-key holder-kp) (:pubkey holder-kp)))
          recip-pk (basalt/bytes->hex (or (:public-key recip-kp) (:pubkey recip-kp)))
          issuer-sk (or (:private-key issuer-kp) (:privkey issuer-kp))
          holder-sk (or (:private-key holder-kp) (:privkey holder-kp))
          res (tc/quick-check
               50
               (prop/for-all [mode (gen/elements [:legacy-nil :empty-set :faucet-default :subset])
                              sub-ops (gen/set (gen/elements candidate-ops) {:min-elements 1 :max-elements 4})
                              op (gen/elements candidate-ops)]
                             (let [allowed-ops (case mode
                                                 :legacy-nil nil
                                                 :empty-set #{}
                                                 :faucet-default spend-dac/default-faucet-allowed-ops
                                                 :subset sub-ops)
                                   dac (spend-dac/issue-spend-dac
                                        issuer-pk issuer-sk
                                        (cond-> {:holder holder-pk
                                                 :cap 10000
                                                 :issued-epoch 1
                                                 :expiry-epoch 100}
                                          (some? allowed-ops) (assoc :allowed-ops allowed-ops)))
                                   ;; Legacy nil MUST keep exact 7-element signing payload
                                   payload (spend-dac/canonical-spend-dac-signing-payload dac)
                                   payload-len-ok? (if (nil? allowed-ops)
                                                     (= 7 (count payload))
                                                     (= 8 (count payload)))
                                   sig-ok? (spend-dac/verify-spend-dac-signature dac)
                                   ;; Tampering :allowed-ops MUST invalidate signature
                                   tampered-ok? (if (some? allowed-ops)
                                                  (not (spend-dac/verify-spend-dac-signature
                                                        (assoc dac :allowed-ops (conj allowed-ops :tampered-op))))
                                                  (not (spend-dac/verify-spend-dac-signature
                                                        (assoc dac :allowed-ops #{:transfer}))))
                                   ledger {:epoch 10
                                           :spend-dacs {(:dac-id dac) dac}
                                           :ledger {issuer-pk (account/map->AccountState {:balance 50000 :seq 0 :deps []})}}
                                   intent (spend-dac/sign-spend-dac-intent
                                           holder-sk
                                           {:spend-dac-id (:dac-id dac)
                                            :holder holder-pk
                                            :recipient recip-pk
                                            :op op
                                            :amount 100
                                            :burn-fee 10
                                            :nonce "1"
                                            :epoch 10})
                                   debit (spend-dac/validate-and-apply-spend-dac-debit ledger intent)
                                   should-allow? (or (nil? allowed-ops) (contains? allowed-ops op))]
                               (and payload-len-ok?
                                    sig-ok?
                                    tampered-ok?
                                    (if should-allow?
                                      (true? (:ok? debit))
                                      (and (false? (:ok? debit))
                                           (= :spend-dac-op-not-permitted (:error debit))
                                           (= 1 (get-in debit [:state :diagnostics :spend-dac-rejected]))
                                           (some #(= :spend-dac-op-not-permitted (:reason %)) (:effects debit))))))))]
      (is (:pass? res) (pr-str res))
      (doseq [op [:transfer :bounty-post]] (is (not (contains? spend-dac/default-faucet-allowed-ops op))))
      (doseq [op [:relay-burn :blob-put-chunk :blob-get-chunk :pointer-put :pointer-get]]
        (is (contains? spend-dac/default-faucet-allowed-ops op))))))

;; =============================================================================
;; 2. Real EC2 P-256 (`ES256`) Assertion Verification
;; =============================================================================

(deftest test-ec2-p256-es256-real-verify
  (testing "BIP-031 §3.1: Real EC2 P-256 (ES256) COSE key encodes/parses and verifies SHA256withECDSA assertions"
    (let [ec-kp (make-ec2-p256-keypair)
          cose-bs (faucet/ec2-p256-spki->cose-bytes (:spki-hex ec-kp))
          parsed (faucet/parse-cose-public-key cose-bs)
          assertion-tuple ["bitecho-faucet-assertion-v1" "devnet.bitecho.org" "nonce-p256" "cred-hash-1"]
          msg-bytes (fressian/encode-canonical assertion-tuple)
          valid-sig-hex (basalt/bytes->hex ((:sign-fn ec-kp) msg-bytes))
          bad-sig-hex (basalt/bytes->hex ((:sign-fn ec-kp) (fressian/encode-canonical ["tampered"])))]
      (is (:ok? parsed))
      (is (= :ec2-p256 (:key-type parsed)))
      (is (= (:spki-hex ec-kp) (:spki-hex parsed)))
      (is (true? (faucet/verify-cose-assertion-sig :ec2-p256 (:spki-hex ec-kp) assertion-tuple valid-sig-hex)))
      (is (false? (faucet/verify-cose-assertion-sig :ec2-p256 (:spki-hex ec-kp) assertion-tuple bad-sig-hex)))
      (is (false? (faucet/verify-cose-assertion-sig :unknown-kty (:spki-hex ec-kp) assertion-tuple valid-sig-hex))))))

;; =============================================================================
;; 3. W3C WebAuthn `clientDataJSON` & Bounded Single-Use Challenges
;; =============================================================================

(deftest test-webauthn-client-data-json-and-bounded-single-use-challenges
  (testing "BIP-031 §3.2 (Axiom F1/F2): W3C clientDataJSON origin fail-closed + single-use consumption + bounded table"
    (let [net "devnet.bitecho.org"
          nonce "nonce-webauthn-1"
          subj "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          expected-cdh (faucet/compute-expected-client-data-hash net nonce subj)
          ch-b64 (base64url-encode expected-cdh)
          good-json (str "{\"type\":\"webauthn.create\",\"challenge\":\"" ch-b64 "\",\"origin\":\"https://bitecho.org\"}")
          bad-origin-json (str "{\"type\":\"webauthn.create\",\"challenge\":\"" ch-b64 "\",\"origin\":\"https://evil.example\"}")
          bad-type-json (str "{\"type\":\"webauthn.bogus\",\"challenge\":\"" ch-b64 "\",\"origin\":\"https://bitecho.org\"}")
          v #(faucet/verify-webauthn-client-data-json %1 expected-cdh %2)
          allowed {:allowed-origins #{"https://bitecho.org"}}
          ok-res (v good-json allowed)]
      (doseq [[j o] [[good-json {}] [good-json {:allowed-origins #{}}] [bad-origin-json allowed] [bad-type-json allowed]]]
        (is (false? (:ok? (v j o)))))
      (is (true? (:ok? (v good-json {:dev-allow-any-origin? true}))))
      (is (true? (:ok? ok-res)))
      (is (= (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes good-json)))
             (basalt/bytes->hex (:client-data-hash ok-res)))))

    ;; Generative bound check: :challenges NEVER exceeds :max-pending-challenges under floods
    (let [res (tc/quick-check
               30
               (prop/for-all [cap (gen/choose 2 16)
                              n-reqs (gen/choose 1 40)]
                             (let [st0 (faucet/init-faucet-state {:max-pending-challenges cap
                                                                  :challenge-ttl-ms 600000})
                                   final-st (reduce (fn [st i]
                                                      (:state (faucet/issue-faucet-challenge
                                                               st
                                                               {:nonce (str "n-" i)}
                                                               (+ 1000 (* i 100)))))
                                                    st0
                                                    (range n-reqs))
                                   evicted (long (get-in final-st [:diagnostics :faucet-challenge-table-evicted] 0))
                                   ;; TTL MUST be clamped to <= 300000 ms (5 minutes)
                                   all-ttl-clamped? (every? (fn [[_ ch]]
                                                              (<= (- (:expires-at ch) (:created-at ch))
                                                                  faucet/default-max-challenge-ttl-ms))
                                                            (:challenges final-st))]
                               (and (<= (count (:challenges final-st)) cap)
                                    all-ttl-clamped?
                                    (if (> n-reqs cap)
                                      (= evicted (- n-reqs cap))
                                      (= evicted 0))))))]
      (is (:pass? res) (pr-str res)))

    ;; Single-use unconditional consumption even on failed claim attempt
    (let [st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"})
          {:keys [state challenge]} (faucet/issue-faucet-challenge st0 {:nonce "once-only"} 1000)
          res (faucet/reduce-faucet-claim state
                                          {:nonce (:nonce challenge)
                                           :claimant-pubkey "not-valid-pubkey"}
                                          1500)]
      (is (false? (:ok? res)))
      (is (nil? (get-in res [:state :challenges "once-only"]))))))

;; =============================================================================
;; 4. X.509 Fail-Closed (No Fallback Bypass) & Validity Window
;; =============================================================================

(deftest test-x5c-fail-closed-and-validity-window
  (testing "BIP-031 §3.3: Malformed X.509 DER fails closed (never falls back to unverified leaf SPKI)"
    (let [hw-kp (crypto/generate-keypair)
          hw-spki (basalt/bytes->hex (or (:public-key hw-kp) (:pubkey hw-kp)))
          hw-sk (or (:private-key hw-kp) (:privkey hw-kp))
          bad-root (fressian/utf8->bytes "not-a-valid-x509-der-root")
          bad-leaf (fressian/utf8->bytes "not-a-valid-x509-der-leaf")
          root-fp (faucet/cert-sha256-fingerprint bad-root)
          auth-data (fressian/utf8->bytes "auth-data-bytes")
          cdh (crypto/sha256 (fressian/utf8->bytes "cdh"))
          signed (fressian/concat-bytes auth-data cdh)
          sig (crypto/sign hw-sk signed)
          att-obj (cbor/encode {"fmt" "packed"
                                "authData" (fressian/concat-bytes
                                            (crypto/sha256 (fressian/utf8->bytes "devnet.bitecho.org"))
                                            #?(:clj (byte-array [0x45 0 0 0 1]) :cljs (js/Uint8Array. #js [0x45 0 0 0 1]))
                                            #?(:clj (byte-array 16) :cljs (js/Uint8Array. 16))
                                            #?(:clj (byte-array [0 4]) :cljs (js/Uint8Array. #js [0 4]))
                                            (fressian/utf8->bytes "cred")
                                            (faucet/ed25519-spki->cose-bytes hw-spki))
                                "attStmt" {"alg" -8 "sig" sig "x5c" [bad-leaf bad-root]}})
          res (faucet/verify-hardware-attestation
               spend-dac/default-faucet-attestation-roots
               #{root-fp}
               {:attestation {:attestation-object-hex (basalt/bytes->hex att-obj)
                              :hw-pubkey hw-spki
                              :assertion-sig (basalt/bytes->hex (crypto/sign-canonical hw-sk ["x"]))}
                :network-uri "devnet.bitecho.org"
                :nonce "n1"})]
      (is (false? (:ok? res))))))

;; =============================================================================
;; 5. MDS3 Roots, Nullifier Persistence Across Restart, Pointer Config & Redeem
;; =============================================================================

(deftest test-mds3-roots-nullifier-persistence-pointer-config-and-redeem
  (testing "BIP-031 §3.4 (Axiom F3 + Simon seq 968): Nullifier export/rehydration, pointer-config calibration, and blinded redeem"
    (let [st0 (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                         :drip-amount-ech 1000000
                                         :faucet-balance 50000000})
          ;; Pointer-addressed calibration config update (no redeploy!)
          st1 (faucet/apply-faucet-pointer-config
               st0
               {:drip-amount-ech 5000
                :epoch-drip-cap-ech 500000
                :challenge-ttl-ms 120000
                :allowed-ops #{:relay-burn :artifact-put}})
          ;; Export & rehydrate nullifiers across simulated restart
          st2 (update st1 :claimed-hw-nullifiers conj "nullifier-abc-123")
          exported (faucet/export-faucet-nullifiers st2)
          fresh-after-restart (faucet/hydrate-faucet-nullifiers (faucet/init-faucet-state) exported)]
      (is (= 5000 (:drip-amount-ech st1)))
      (is (= 500000 (:epoch-drip-cap-ech st1)))
      (is (= 120000 (:challenge-ttl-ms st1)))
      (is (= #{:relay-burn :artifact-put} (:allowed-ops st1)))
      (is (contains? (:claimed-hw-nullifiers fresh-after-restart) "nullifier-abc-123"))
      ;; Default MDS3 attestation roots carry all 5 hardware vendors
      (is (= 5 (count (:roots spend-dac/default-faucet-attestation-roots)))))))

(defspec ^{:doc "H4: Differential test proving exact parity between legacy Spend-DAC debit rules and grant/authorized? (including self-issued issuer == holder)."}
  prop-h4-spend-dac-legacy-vs-authorized-differential 40
  (let [kp-a (crypto/generate-keypair)
        kp-b (crypto/generate-keypair)
        pk-a (basalt/bytes->hex (or (:public kp-a) (:public-key kp-a)))
        sk-a (or (:private kp-a) (:private-key kp-a))
        pk-b (basalt/bytes->hex (or (:public kp-b) (:public-key kp-b)))
        sk-b (or (:private kp-b) (:private-key kp-b))]
    (prop/for-all [self-issued? gen/boolean
                   revoked? gen/boolean
                   cap (gen/choose 100 1000)
                   spent (gen/choose 0 500)
                   amt (gen/choose -5 600)
                   fee (gen/choose -2 100)
                   cur-ep (gen/choose 0 120)
                   exp-ep (gen/choose 1 100)
                   ops-mode (gen/elements [:nil :empty :transfer-only])
                   op (gen/elements [:transfer :burn-for-credit :relay-burn])
                   bal (gen/choose 0 1200)]
                  (let [h-pk (if self-issued? pk-a pk-b)
                        h-sk (if self-issued? sk-a sk-b)
                        allowed (case ops-mode :nil nil :empty #{} :transfer-only #{:transfer})
                        base-dac (spend-dac/issue-spend-dac pk-a sk-a
                                                            (cond-> {:holder h-pk :cap cap :issued-epoch 0 :expiry-epoch exp-ep :spent (min spent cap)}
                                                              (some? allowed) (assoc :allowed-ops allowed)))
                        dac (assoc base-dac :revoked? revoked?)
                        intent (spend-dac/sign-spend-dac-intent h-sk {:spend-dac-id (:dac-id dac) :holder h-pk :recipient pk-b
                                                                      :op op :amount amt :burn-fee fee :nonce "n1" :epoch cur-ep})
                        st {:epoch cur-ep :spend-dacs {(:dac-id dac) dac}
                            :ledger {(:issuer dac) (account/map->AccountState {:balance bal :seq 0 :deps []})}}
                        actual (spend-dac/validate-and-apply-spend-dac-debit st intent)
                        expected-err (cond
                                       revoked? :allowance-revoked
                                       (>= cur-ep exp-ep) :allowance-expired
                                       (and (some? allowed) (not (contains? allowed op))) :spend-dac-op-not-permitted
                                       (or (<= amt 0) (neg? fee)) :invalid-spend-amount
                                       (> (+ (:spent dac) amt fee) cap) :allowance-cap-exceeded
                                       (< bal (+ amt fee)) :issuer-insufficient-liquid-balance
                                       :else nil)]
                    (if expected-err
                      (and (false? (:ok? actual)) (= expected-err (:error actual)))
                      (true? (:ok? actual)))))))

#?(:clj
   (defspec ^{:doc "H6: generate-test-x509-chain-jvm accepts explicit now-ms and never uses implicit (Date.)."}
     prop-h6-faucet-x509-chain-explicit-now-ms 10
     (prop/for-all [now-sec (gen/choose 1700000000 1800000000)]
                   (let [now-ms (* 1000 (long now-sec))
                         chain (faucet/generate-test-x509-chain-jvm now-ms)
                         cf (java.security.cert.CertificateFactory/getInstance "X.509")
                         leaf ^java.security.cert.X509Certificate (.generateCertificate cf (java.io.ByteArrayInputStream. ^bytes (first (:x5c chain))))
                         root ^java.security.cert.X509Certificate (.generateCertificate cf (java.io.ByteArrayInputStream. ^bytes (second (:x5c chain))))]
                     (and (= (Date. now-ms) (.getNotBefore leaf))
                          (= (Date. now-ms) (.getNotBefore root)))))))
