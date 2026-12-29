(ns bitecho.bip047-phase1b-hybrid-handshake-test
  "Strict TDD tests for BIP-047 Phase 1B:
   1. Cross-runtime IPqcKem providers (default-mlkem768-provider, BouncyCastle JDK 21 fallback,
      JDK 25+ native JCA, and @noble/post-quantum CLJS bridge).
   2. Deterministic FIPS 203 ML-KEM-768 KAT vectors verified identically on JVM and CLJS.
   3. Live promotion of `suite-v2-x25519-mlkem768-aes256gcm` in `sealed/default-crypto-suites`.
   4. End-to-end live light-node `offer` -> `accept` -> `send`/`receive` hybrid handshake,
      N+1 backward compatibility with `suite-v1-*` peers, and fail-closed KEM tampering."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.shell.browser :as browser]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- wire-offer [st msg priv]
  (env2-h/native->compat (hub-session/handle-wire-offer st msg priv)))

(defn- wire-accept [st msg priv]
  (env2-h/native->compat (hub-session/handle-wire-accept st msg priv)))

;; =============================================================================
;; Deterministic FIPS 203 ML-KEM-768 KAT Constants
;; (Verified bit-for-bit identical across BouncyCastle 1.87 and @noble/post-quantum 0.8.0)
;; =============================================================================

(defn- byte->hex2 [n]
  #?(:clj (format "%02x" (long n))
     :cljs (.padStart (.toString n 16) 2 "0")))

(def ^:private kat-seed-hex
  (apply str (map byte->hex2 (range 64))))

(def ^:private kat-msg-hex
  (apply str (map #(byte->hex2 (+ 128 %)) (range 32))))

(def ^:private kat-expected-ek-sha256
  "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9")

(def ^:private kat-expected-dk-sha256
  "dac268bde6a8dd238e9887117d6b664e7a7a9350ad6b7c08a948e504809572a5")

(def ^:private kat-expected-ct-sha256
  "1f16e217ad23771f7f72522c602dcf10cd1e2eea2648e72d29c1255a3949c33e")

(def ^:private kat-expected-ss-hex
  "ef91db44b6cd5b2c50f483481a3d6e2a08cc149764fcb8dc568851332da45ed9")

(defn- bytes->sha256-hex [b]
  (basalt/bytes->hex (crypto/sha256 b)))

(defn- make-test-node
  [opts]
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        priv (:private kp)
        st (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                      (merge {:epoch 10
                                              :economy-enabled? false
                                              :autonomous? false
                                              :subnet-id "devnet.bitecho.org"}
                                             opts))]
    {:state st :pubkey pub-hex :priv priv}))

(defn- extract-gossip-payload
  [envelopes]
  (some (fn [env]
          (when-let [raw (or (get-in env [:event :message :payload])
                             (get-in env [:message :payload])
                             (:payload env))]
            (fressian/decode-wire raw)))
        envelopes))

;; =============================================================================
;; 1. Default Suite Promotion & Cross-Runtime Provider Availability
;; =============================================================================

(deftest default-crypto-suites-promotes-hybrid-v2-test
  (testing "BIP-047 Phase 1B promotes suite-v2-x25519-mlkem768-* ahead of suite-v1-* in default-crypto-suites"
    (is (= sealed/suite-v2-x25519-mlkem768-aes256gcm
           (first sealed/default-crypto-suites)))
    (is (= sealed/hybrid-default-crypto-suites
           sealed/default-crypto-suites))
    (is (true? (some #(= sealed/suite-v1-aes256gcm %) sealed/default-crypto-suites)))))

(deftest default-mlkem768-provider-roundtrip-test
  (testing "default-mlkem768-provider works on active runtime (JVM JDK 25+/BC and CLJS @noble/post-quantum)"
    (let [prov (pqc/default-mlkem768-provider)
          kp (pqc/mlkem768-keygen prov)]
      (is (true? (:ok? kp)))
      (is (= pqc/mlkem768-ek-bytes (fressian/count-bytes (:public-key kp)))
          "Keygen must emit raw 1,184-byte FIPS 203 encapsulation key")
      (is (fressian/bytes? (:private-key kp))
          "Private key must be Fressian-serializable raw bytes")
      (let [enc (pqc/mlkem768-encapsulate prov (:public-key kp))
            dec (pqc/mlkem768-decapsulate prov (:private-key kp) (:ciphertext enc))]
        (is (true? (:ok? enc)))
        (is (= pqc/mlkem768-ct-bytes (fressian/count-bytes (:ciphertext enc))))
        (is (= pqc/mlkem768-ss-bytes (fressian/count-bytes (:shared-secret enc))))
        (is (true? (:ok? dec)))
        (is (= (basalt/bytes->hex (:shared-secret enc))
               (basalt/bytes->hex (:shared-secret dec))))))))

;; =============================================================================
;; 2. Deterministic NIST FIPS 203 KAT Vector (JVM BouncyCastle & CLJS Noble)
;; =============================================================================

(deftest fips203-mlkem768-deterministic-kat-test
  (testing "Deterministic FIPS 203 ML-KEM-768 KAT matches exact ek/dk/ct/ss across JVM BC and CLJS Noble"
    (let [seed (basalt/hex->bytes kat-seed-hex)
          msg (basalt/hex->bytes kat-msg-hex)
          kp (pqc/mlkem768-keygen-deterministic seed)
          enc (pqc/mlkem768-encapsulate-deterministic (:public-key kp) msg)
          prov #?(:clj (pqc/make-bc-mlkem768-provider)
                  :cljs (pqc/make-noble-mlkem768-provider))
          dec (pqc/mlkem768-decapsulate prov (:private-key kp) (:ciphertext enc))]
      (is (true? (:ok? kp)))
      (is (true? (:ok? enc)))
      (is (true? (:ok? dec)))
      (is (= pqc/mlkem768-ek-bytes (fressian/count-bytes (:public-key kp))))
      (is (= pqc/mlkem768-dk-bytes (fressian/count-bytes (:private-key kp))))
      (is (= pqc/mlkem768-ct-bytes (fressian/count-bytes (:ciphertext enc))))
      (is (= kat-expected-ek-sha256 (bytes->sha256-hex (:public-key kp))))
      (is (= kat-expected-dk-sha256 (bytes->sha256-hex (:private-key kp))))
      (is (= kat-expected-ct-sha256 (bytes->sha256-hex (:ciphertext enc))))
      (is (= kat-expected-ss-hex (basalt/bytes->hex (:shared-secret enc))))
      (is (= kat-expected-ss-hex (basalt/bytes->hex (:shared-secret dec)))))))

#?(:clj
   (deftest jvm-jdk-and-bc-cross-provider-interop-test
     (testing "BouncyCastle JDK 21 fallback and JDK 25+ native JCA interoperate bidirectionally"
       (let [bc (pqc/make-bc-mlkem768-provider)
             bc-kp (pqc/mlkem768-keygen bc)]
         (is (true? (pqc/bc-mlkem768-available?)))
         (is (true? (:ok? bc-kp)))
         (when (pqc/jdk-mlkem768-available?)
           (let [jdk (pqc/make-jdk-mlkem768-provider)
                 jdk-kp (pqc/mlkem768-keygen jdk)
                 ;; BC encapsulates to JDK raw 1184B ek -> JDK decapsulates
                 enc-bc (pqc/mlkem768-encapsulate bc (:public-key jdk-kp))
                 dec-jdk (pqc/mlkem768-decapsulate jdk (:private-key jdk-kp) (:ciphertext enc-bc))
                 ;; JDK encapsulates to BC raw 1184B ek -> BC decapsulates
                 enc-jdk (pqc/mlkem768-encapsulate jdk (:public-key bc-kp))
                 dec-bc (pqc/mlkem768-decapsulate bc (:private-key bc-kp) (:ciphertext enc-jdk))]
             (is (true? (:ok? jdk-kp)))
             (is (= pqc/mlkem768-ek-bytes (fressian/count-bytes (:public-key jdk-kp))))
             (is (true? (:ok? enc-bc)))
             (is (true? (:ok? dec-jdk)))
             (is (= (basalt/bytes->hex (:shared-secret enc-bc))
                    (basalt/bytes->hex (:shared-secret dec-jdk))))
             (is (true? (:ok? enc-jdk)))
             (is (true? (:ok? dec-bc)))
             (is (= (basalt/bytes->hex (:shared-secret enc-jdk))
                    (basalt/bytes->hex (:shared-secret dec-bc))))))))))

;; =============================================================================
;; 3. Live Light-Node Hybrid Offer / Accept / Sealed Message Round-Trip
;; =============================================================================

(defspec ^{:doc "BIP-047 Phase 1B: v2 <-> v2 light nodes negotiate suite-v2-x25519-mlkem768-aes256gcm and exchange sealed messages."}
  prop-live-hybrid-v2-offer-accept-roundtrip
  10
  (prop/for-all
   [msg-text (gen/not-empty gen/string-ascii)]
   (let [alice (make-test-node {})
         bob (make-test-node {})
         ;; Alice sends offer (hybrid default suites)
         offer-res (hub-dispatch/handle-command (:state alice)
                                                {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0}
                                                (:priv alice))
         offer-msg (extract-gossip-payload (:net-envelopes offer-res))
         sid (get-in offer-res [:response "session_id"])
         ;; Bob receives offer
         bob-recv (wire-offer (:state bob) offer-msg (:priv bob))
         ;; Bob accepts offer
         bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob))
         accept-msg (extract-gossip-payload (:net-envelopes bob-acc))
         ;; Alice receives accept
         alice-open (wire-accept (:state offer-res) accept-msg (:priv alice))
         alice-sess (get-in alice-open [:state :sessions sid])
         bob-sess (get-in bob-acc [:state :sessions sid])
         ;; Alice sends sealed message to Bob
         send-res (hub-dispatch/handle-command (:state alice-open)
                                               {"cmd" "send" "session_id" sid "text" msg-text}
                                               (:priv alice))
         sealed-msg (extract-gossip-payload (:net-envelopes send-res))
         bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) sealed-msg (:priv bob))]
     (and (true? (get-in offer-res [:response "ok"]))
          (string? (:caller-mlkem-ek offer-msg))
          (= (* 2 pqc/mlkem768-ek-bytes) (count (:caller-mlkem-ek offer-msg)))
          (string? (:caller-mlkem-sig offer-msg))
          (string? (:callee-mlkem-ct accept-msg))
          (= (* 2 pqc/mlkem768-ct-bytes) (count (:callee-mlkem-ct accept-msg)))
          (= sealed/suite-v2-x25519-mlkem768-aes256gcm (:suite alice-sess))
          (= sealed/suite-v2-x25519-mlkem768-aes256gcm (:suite bob-sess))
          (nil? (:ephemeral-kem-dk alice-sess))
          (= "open" (:state alice-sess))
          (= "open" (:state bob-sess))
          (= msg-text (get (first (:stdout-events bob-msg)) "text"))))))

;; =============================================================================
;; 4. N+1 Backward Compatibility (v2 <-> v1 and v1 <-> v2)
;; =============================================================================

(deftest n-plus-1-interop-v2-and-v1-test
  (testing "v2 initiator cleanly falls back to suite-v1-aes256gcm when talking to a v1-only responder"
    (let [alice (make-test-node {})
          bob-v1 (make-test-node {:crypto-suites [sealed/suite-v1-aes256gcm
                                                  sealed/suite-v1-chacha20poly1305]})
          offer-res (hub-dispatch/handle-command (:state alice)
                                                 {"cmd" "offer" "callee" (:pubkey bob-v1) "price" 0 "burn" 0}
                                                 (:priv alice))
          offer-msg (extract-gossip-payload (:net-envelopes offer-res))
          sid (get-in offer-res [:response "session_id"])
          ;; Simulate legacy v1 responder stripping unknown hybrid fields from offer
          legacy-offer (dissoc offer-msg :caller-mlkem-ek :caller-mlkem-sig)
          bob-recv (wire-offer (:state bob-v1) legacy-offer (:priv bob-v1))
          bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob-v1))
          accept-msg (extract-gossip-payload (:net-envelopes bob-acc))
          alice-open (wire-accept (:state offer-res) accept-msg (:priv alice))
          send-res (hub-dispatch/handle-command (:state alice-open)
                                                {"cmd" "send" "session_id" sid "text" "hello-v1-peer"}
                                                (:priv alice))
          bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) (extract-gossip-payload (:net-envelopes send-res)) (:priv bob-v1))]
      (is (= sealed/suite-v1-aes256gcm (get-in alice-open [:state :sessions sid :suite])))
      (is (= sealed/suite-v1-aes256gcm (get-in bob-acc [:state :sessions sid :suite])))
      (is (nil? (:callee-mlkem-ct accept-msg)))
      (is (nil? (get-in alice-open [:state :sessions sid :ephemeral-kem-dk])))
      (is (= "hello-v1-peer" (get (first (:stdout-events bob-msg)) "text")))))

  (testing "v1-only initiator cleanly opens suite-v1-aes256gcm session with a v2 responder"
    (let [alice-v1 (make-test-node {:crypto-suites [sealed/suite-v1-aes256gcm
                                                    sealed/suite-v1-chacha20poly1305]})
          bob-v2 (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice-v1)
                                                 {"cmd" "offer" "callee" (:pubkey bob-v2) "price" 0 "burn" 0}
                                                 (:priv alice-v1))
          offer-msg (extract-gossip-payload (:net-envelopes offer-res))
          sid (get-in offer-res [:response "session_id"])
          bob-recv (wire-offer (:state bob-v2) offer-msg (:priv bob-v2))
          bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob-v2))
          accept-msg (extract-gossip-payload (:net-envelopes bob-acc))
          alice-open (wire-accept (:state offer-res) accept-msg (:priv alice-v1))
          send-res (hub-dispatch/handle-command (:state alice-open)
                                                {"cmd" "send" "session_id" sid "text" "hello-v2-peer"}
                                                (:priv alice-v1))
          bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc) (extract-gossip-payload (:net-envelopes send-res)) (:priv bob-v2))]
      (is (nil? (:caller-mlkem-ek offer-msg)))
      (is (nil? (:callee-mlkem-ct accept-msg)))
      (is (= sealed/suite-v1-aes256gcm (get-in alice-open [:state :sessions sid :suite])))
      (is (= sealed/suite-v1-aes256gcm (get-in bob-acc [:state :sessions sid :suite])))
      (is (= "hello-v2-peer" (get (first (:stdout-events bob-msg)) "text"))))))

;; =============================================================================
;; 5. Fail-Closed Adversarial Tampering (Zero Silent Downgrades)
;; =============================================================================

(deftest hybrid-kem-tampering-fails-closed-test
  (testing "Tampered or missing caller-mlkem-ek / caller-mlkem-sig fails closed with counted :diagnostics"
    (let [alice (make-test-node {})
          bob (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice)
                                                 {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0}
                                                 (:priv alice))
          offer-msg (extract-gossip-payload (:net-envelopes offer-res))
          sid (get-in offer-res [:response "session_id"])
          ;; Missing ek on v2-negotiated offer
          res-missing (wire-offer (:state bob) (dissoc offer-msg :caller-mlkem-ek) (:priv bob))
          ;; Tampered ek (flipped first hex char)
          bad-ek (str (if (= \0 (first (:caller-mlkem-ek offer-msg))) "1" "0")
                      (subs (:caller-mlkem-ek offer-msg) 1))
          res-tampered (wire-offer (:state bob) (assoc offer-msg :caller-mlkem-ek bad-ek) (:priv bob))]
      (is (nil? (get-in res-missing [:state :pending-offers sid])))
      (is (pos? (long (get-in res-missing [:state :diagnostics :pqc-offer-kem-invalid] 0))))
      (is (nil? (get-in res-tampered [:state :pending-offers sid])))
      (is (pos? (long (get-in res-tampered [:state :diagnostics :pqc-offer-kem-invalid] 0))))))

  (testing "Missing or tampered callee-mlkem-ct on v2 accept fails closed with counted :diagnostics"
    (let [alice (make-test-node {})
          bob (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice)
                                                 {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0}
                                                 (:priv alice))
          offer-msg (extract-gossip-payload (:net-envelopes offer-res))
          sid (get-in offer-res [:response "session_id"])
          bob-recv (wire-offer (:state bob) offer-msg (:priv bob))
          bob-acc (hub-dispatch/handle-command (:state bob-recv) {"cmd" "accept" "session_id" sid} (:priv bob))
          accept-msg (extract-gossip-payload (:net-envelopes bob-acc))
          res-missing (wire-accept (:state offer-res) (dissoc accept-msg :callee-mlkem-ct) (:priv alice))
          bad-ct (str (if (= \0 (first (:callee-mlkem-ct accept-msg))) "1" "0")
                      (subs (:callee-mlkem-ct accept-msg) 1))
          res-tampered (wire-accept (:state offer-res) (assoc accept-msg :callee-mlkem-ct bad-ct) (:priv alice))]
      (is (= "offered" (get-in res-missing [:state :sessions sid :state])))
      (is (pos? (long (get-in res-missing [:state :diagnostics :pqc-accept-kem-failed] 0))))
      (is (= "offered" (get-in res-tampered [:state :sessions sid :state])))
      (is (pos? (long (get-in res-tampered [:state :diagnostics :pqc-accept-kem-failed] 0)))))))

;; =============================================================================
;; 6. Regression Tests (Nexus seq 950 H1 & M1)
;; =============================================================================

(deftest rendezvous-never-claims-hybrid-suite-without-mlkem-test
  (testing "H1 regression: 2-phase rendezvous advertises and negotiates classical suite-v1-aes256gcm (never mislabeling as suite-v2-*)"
    (let [alice (make-test-node {})
          bob (make-test-node {})
          rend-res (hub-dispatch/handle-command (:state alice)
                                                {"cmd" "rendezvous-offer" "callee" (:pubkey bob) "burn" 0 "topic" "pqc-h1"}
                                                (:priv alice))
          offer-msg (extract-gossip-payload (:net-envelopes rend-res))
          oh (:offer-hash offer-msg)
          bob-recv (hub-dispatch/handle-wire-payload (:state bob) offer-msg (:priv bob))
          bob-ack (hub-dispatch/handle-command (:state bob-recv) {"cmd" "rendezvous-accept" "offer_hash" oh} (:priv bob))
          ack-msg (extract-gossip-payload (:net-envelopes bob-ack))
          alice-est (hub-dispatch/handle-wire-payload (:state rend-res) ack-msg (:priv alice))
          sid (get-in rend-res [:state :outbound-rendezvous oh :session-id])]
      (is (every? (complement sealed/hybrid-suite?) (:crypto-suites offer-msg)))
      (is (= sealed/suite-v1-aes256gcm (:selected-suite ack-msg)))
      (is (= sealed/suite-v1-aes256gcm (get-in alice-est [:state :sessions sid :suite])))
      (is (false? (sealed/hybrid-suite? (get-in alice-est [:state :sessions sid :suite])))))))

(deftest browser-persistence-preserves-public-kem-fields-and-strips-secret-dk-test
  (testing "M1 regression: sanitize-state-for-persistence preserves :caller-mlkem-ek/:caller-mlkem-sig in :pending-offers and strips secret :ephemeral-kem-dk"
    (let [alice (make-test-node {})
          bob (make-test-node {})
          offer-res (hub-dispatch/handle-command (:state alice)
                                                 {"cmd" "offer" "callee" (:pubkey bob) "price" 0 "burn" 0}
                                                 (:priv alice))
          offer-msg (extract-gossip-payload (:net-envelopes offer-res))
          sid (get-in offer-res [:response "session_id"])
          bob-recv (wire-offer (:state bob) offer-msg (:priv bob))
          sanitized-bob (browser/sanitize-state-for-persistence (:state bob-recv))
          sanitized-alice (browser/sanitize-state-for-persistence (:state offer-res))]
      (is (= (:caller-mlkem-ek offer-msg)
             (get-in sanitized-bob [:pending-offers sid :caller-mlkem-ek])))
      (is (= (:caller-mlkem-sig offer-msg)
             (get-in sanitized-bob [:pending-offers sid :caller-mlkem-sig])))
      (is (nil? (get-in sanitized-alice [:sessions sid :ephemeral-kem-dk]))
          "Secret ML-KEM-768 decapsulation key must NEVER be persisted in browser state")
      (let [[core-sanitized-alice _] (hub-pers/sanitize-core-state-for-persistence (:state offer-res))]
        (is (nil? (get-in core-sanitized-alice [:sessions sid :ephemeral-kem-dk]))
            "Secret ML-KEM-768 decapsulation key must NEVER be persisted in core state.fressian / export-state"))
      ;; Accepting after simulated callee+caller page refresh completes suite-v2 cleanly on BOTH sides
      (let [bob-acc (hub-dispatch/handle-command sanitized-bob {"cmd" "accept" "session_id" sid} (:priv bob))
            accept-msg (extract-gossip-payload (:net-envelopes bob-acc))
            alice-open (wire-accept sanitized-alice accept-msg (:priv alice))
            send-res (hub-dispatch/handle-command (:state alice-open)
                                                  {"cmd" "send" "session_id" sid "text" "post-reload-pqc-ok"}
                                                  (:priv alice))
            bob-msg (hub-dispatch/handle-wire-payload (:state bob-acc)
                                                      (extract-gossip-payload (:net-envelopes send-res))
                                                      (:priv bob))]
        (is (true? (get-in bob-acc [:response "ok"])))
        (is (= sealed/suite-v2-x25519-mlkem768-aes256gcm
               (get-in bob-acc [:state :sessions sid :suite])))
        (is (= "open" (get-in alice-open [:state :sessions sid :state])))
        (is (= sealed/suite-v2-x25519-mlkem768-aes256gcm
               (get-in alice-open [:state :sessions sid :suite])))
        (is (= "post-reload-pqc-ok" (get (first (:stdout-events bob-msg)) "text")))))))
