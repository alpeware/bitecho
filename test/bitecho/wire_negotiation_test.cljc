(ns bitecho.wire-negotiation-test
  "Cross-runtime test suite for Milestone 9: Wire Format + Crypto-Suite Negotiation.
   Verifies:
   - Fressian wire codec (encode-wire / decode-wire) round-trip with chunked strings,
     chunked byte arrays, records, and untrusted crypto tag stripping.
   - Wire format versioning and rolling upgrade (:wire-format 'fressian-v1' vs 'legacy-nippy'),
     and fail-closed rejection of reserved formats with diagnostics.
   - AES-256-GCM AEAD golden vector and cross-runtime parity (byte-identical on JVM and Node).
   - Generative property tests for crypto-suite negotiation determinism.
   - Downgrade attack resistance: signed offer suite stripping, rendezvous suite tampering,
     directory descriptor suite binding, and mid-session suite switching rejection.
   - Live cross-runtime JVM <-> Node AEAD and wire envelope interop."
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.config :as config]
               [bitecho.core.mesh :as core-mesh]
               [bitecho.crypto :as crypto]
               [bitecho.crypto.sealed :as sealed]
               [bitecho.economy.account :as account]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.identity :as hub-identity]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.sync :as hub-sync]
               [bitecho.rendezvous.core :as rendezvous]
               [bitecho.sieve.core :as sieve]
               [bitecho.state-machine :as sm]
               [bitecho.streamlet.core :as streamlet]
               [bitecho.test-envelope-helpers :as env2-h]
               #?(:clj [clojure.test :refer [deftest is testing]]
                  :cljs [cljs.test :refer-macros [deftest is]])
               #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
                  :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
               [clojure.test.check.generators :as gen]
               #?(:clj [clojure.test.check.properties :refer [for-all]]
                  :cljs [clojure.test.check.properties :refer-macros [for-all]])))

(defrecord ^{:doc "Sample record for wire normalization testing."} WireRecordTest [field-a field-b field-c])

;; =============================================================================
;; 1. Step 9A: Fressian Wire Codec Round-Trip & Chunking Tests
;; =============================================================================

(deftest test-wire-codec-roundtrip-chunking-and-hygiene
  (let [rt #(fressian/decode-wire (fressian/encode-wire %))
        sample {:nil nil :bool-t true :bool-f false :int-small 42 :int-neg -12345 :int-large 9876543210
                :str "Bitecho wire codec" :kw :sample/keyword :sym 'sample/symbol
                :bytes (fressian/utf8->bytes "binary payload") :vec [1 2 3 "four" :five] :set #{:a :b :c}
                :nested {:inner-map {:x 10 :y [20 30]}}}
        dec (rt sample)
        s66 (apply str (repeat 66000 "A"))
        j-str (fressian/concat-bytes (fressian/hex->bytes "e2690000") (fressian/utf8->bytes (apply str (repeat 65536 "A")))
                                     (fressian/hex->bytes "e351d0") (fressian/utf8->bytes (apply str (repeat 464 "A"))))
        j-bs (fressian/concat-bytes (fressian/hex->bytes "d868ffff") (fressian/utf8->bytes (apply str (repeat 65535 "*")))
                                    (fressian/hex->bytes "d951d1") (fressian/utf8->bytes (apply str (repeat 465 "*"))))
        s70 (apply str (repeat 7000 "0123456789"))
        b70 (fressian/utf8->bytes (apply str (repeat 7000 "abcdefghij")))
        dec-rec (rt (->WireRecordTest "val-a" 42 [:x :y]))]
    (is (and (= (dissoc sample :bytes) (dissoc dec :bytes))
             (= (basalt/bytes->hex (:bytes sample)) (basalt/bytes->hex (:bytes dec)))
             (= false (rt false)) (= nil (rt nil))
             (= "ABC" (fressian/decode-wire (fressian/hex->bytes "e2024142db43")))
             (= "414243" (basalt/bytes->hex (fressian/decode-wire (fressian/hex->bytes "d8024142d143"))))
             (= s66 (fressian/decode-wire j-str))
             (= 66000 (fressian/count-bytes (fressian/decode-wire j-bs)))
             (= s70 (rt s70))
             (= (basalt/bytes->hex b70) (basalt/bytes->hex (rt b70)))
             (map? dec-rec) (not (record? dec-rec)) (= {:field-a "val-a" :field-b 42 :field-c [:x :y]} dec-rec)
             (= {:name "peer1" :nested {:amount 100 :items [{:id 1}]}}
                (rt {:name "peer1" :crypto/verified? true :crypto/verified-a? true
                     :nested {:amount 100 :crypto/verified-b? true :items [{:id 1 :crypto/verified? true}]}}))))
    #?(:clj
       (let [raw-s (fressian/encode-wire-uncompressed s66)
             raw-b (fressian/encode-wire-uncompressed (byte-array 66000 (byte 42)))
             nippy (byte-array [78 80 89 0 1 2 3 4])]
         (is (and (= (basalt/bytes->hex raw-s) (basalt/bytes->hex j-str))
                  (= (basalt/bytes->hex raw-b) (basalt/bytes->hex j-bs))
                  (= 226 (bit-and 0xFF (aget ^bytes raw-s 0)))
                  (= 216 (bit-and 0xFF (aget ^bytes raw-b 0)))
                  (fressian/btec-compressed-frame? (fressian/encode-wire s66))
                  (= s66 (rt s66))
                  (fressian/nippy-payload? nippy) (nil? (fressian/decode-wire nippy)) (nil? (fressian/decode nippy))))))))

;; =============================================================================
;; 2. Step 9B: Wire Format Versioning & Rolling Upgrade Rejection Tests
;; =============================================================================

(deftest test-wire-format-validation-rejection-and-status
  (let [kp (crypto/generate-keypair) pub-hex (basalt/bytes->hex (:public kp))
        state (hub-pers/init-light-state {:pubkey-hex pub-hex} {:autonomous? false})
        res (hub-dispatch/handle-wire-payload state {:protocol-version 1 :wire-format "transit-json" :bitecho/type :channel-offer :caller pub-hex} (:private kp))
        evt (first (hub-common/fx-stdout-events res))
        wp (hub-common/fx-reply (hub-dispatch/handle-command state {"cmd" "status"} nil) "wire_protocol")]
    (is (and (= {:ok? true :wire-format "fressian-v1" :legacy-unversioned? true} (hub-pers/validate-wire-format {:some "msg"}))
             (every? #(= {:ok? true :wire-format "fressian-v1" :legacy-unversioned? false} (hub-pers/validate-wire-format {:wire-format %})) ["fressian-v1" :fressian-v1])
             (every? #(let [r (hub-pers/validate-wire-format {:wire-format %})] (= [false "unsupported-wire-format" ["fressian-v1"]] [(:ok? r) (:error r) (:supported-formats r)]))
                     ["legacy-nippy" :legacy-nippy "transit-json" "transit-msgpack" "protobuf-v99"])
             (= [] (hub-common/fx-envelopes res))
             (= [1 "transit-json" "unsupported-wire-format"] (mapv #(get-in (:state res) [:wire-version-diagnostics %]) [:unsupported-format-dropped :last-unsupported-format :last-error]))
             (= ["wire-format-rejected" "unsupported-wire-format" "transit-json"] (mapv evt ["event" "error" "wire_format"]))
             (= [1 "fressian-v1" ["fressian-v1"] 0 nil] (mapv wp ["version" "wire_format" "supported_formats" "unsupported_format_dropped" "last_unsupported_format"]))))))

(defspec ^{:doc "BIP-046 W1a: legacy-nippy wire format is strictly rejected fail-closed across light-node compatibility checks."}
  prop-bip046-w1a-legacy-nippy-wire-rejected-fail-closed 25
  (for-all
   [fmt (gen/elements ["legacy-nippy" :legacy-nippy "transit-json" "protobuf-v99"])]
   (let [res (hub-pers/validate-wire-format {:wire-format fmt})]
     (and (false? (:ok? res))
          (= "unsupported-wire-format" (:error res))
          (= ["fressian-v1"] (:supported-formats res))))))

;; =============================================================================
;; 3. Step 9C: AES-256-GCM AEAD & Cross-Runtime Golden Vectors
;; =============================================================================

(deftest test-aes256gcm-golden-vector-and-tamper-resistance
  (let [key (basalt/hex->bytes "0101010101010101010101010101010101010101010101010101010101010101")
        nonce (basalt/hex->bytes "020202020202020202020202")
        pt (fressian/utf8->bytes "hello bitecho") aad (fressian/utf8->bytes "aad-test")
        raw-ct (sealed/aes-gcm-seal key nonce pt aad)
        ct (:ciphertext (sealed/seal-message key 1 pt aad "suite-v1-aes256gcm"))
        t-ct (let [b (fressian/concat-bytes ct (fressian/utf8->bytes ""))]
               #?(:clj (aset ^bytes b 0 (unchecked-byte (bit-xor 0x01 (aget ^bytes b 0))))
                  :cljs (aset b 0 (bit-xor 0x01 (aget b 0)))) b)]
    (is (and (= "6fb3a5252577a394a7a9dfa033afa4d4959f5b7e4a1e6958257c2c39c4" (basalt/bytes->hex raw-ct))
             (= "hello bitecho" (fressian/bytes->utf8 (sealed/aes-gcm-open key nonce raw-ct aad)))
             (= "d3bffcebb31e1b4b7d56b3115a0d9acf436381dabe5f5cc9bfe3d118a2" (basalt/bytes->hex ct))
             (= "hello bitecho" (fressian/bytes->utf8 (sealed/open-message key 1 ct aad))
                (fressian/bytes->utf8 (sealed/open-message key 1 ct aad "suite-v1-aes256gcm")))
             (nil? (sealed/open-message key 1 t-ct aad "suite-v1-aes256gcm"))
             (nil? (sealed/open-message key 1 ct (fressian/utf8->bytes "aad-bad") "suite-v1-aes256gcm"))
             (nil? (sealed/open-message key 2 ct aad "suite-v1-aes256gcm"))))))

;; =============================================================================
;; 4. Step 9C: Crypto-Suite Negotiation & Generative Property Tests
;; =============================================================================

(def ^:private suite-pool
  ["suite-v1-aes256gcm" "suite-v1-chacha20poly1305" "suite-future-quantum" "suite-legacy-des"])

(def ^:private gen-suite-subsets
  (gen/fmap (fn [items] (vec (distinct items)))
            (gen/vector (gen/elements suite-pool) 0 4)))

(defspec ^{:doc "Property: Crypto-suite negotiation is deterministic and selects caller's highest priority mutual suite."}
  prop-crypto-suite-negotiation-determinism 50
  (for-all [caller-suites gen-suite-subsets
            callee-suites gen-suite-subsets]
           (let [res (sealed/negotiate-crypto-suite caller-suites callee-suites)
                 supported #{"suite-v1-aes256gcm" "suite-v1-chacha20poly1305"}
                 callee-set (set callee-suites)
                 expected (first (filterv (fn [s] (and (contains? supported s) (contains? callee-set s))) caller-suites))]
             (if expected
               (and (:ok? res)
                    (= expected (:selected-suite res)))
               (and (not (:ok? res))
                    (= "no-mutually-supported-crypto-suite" (:error res)))))))

;; =============================================================================
;; 5. Step 9C: Downgrade Attack Resistance Tests
;; =============================================================================

(deftest test-suite-downgrade-and-tamper-resistance
  (let [kp-a (crypto/generate-keypair) kp-b (crypto/generate-keypair)
        pub-a (basalt/bytes->hex (:public kp-a)) pub-b (basalt/bytes->hex (:public kp-b))
        st-a (hub-pers/init-light-state {:pubkey-hex pub-a} {:autonomous? false})
        st-b (hub-pers/init-light-state {:pubkey-hex pub-b} {:autonomous? false})
        dec-env #(or (fressian/decode-wire (get-in % [:event :message :payload]))
                     (fressian/decode-wire (get-in % [:message :payload])))
        off-res (hub-dispatch/handle-command st-a {"cmd" "offer" "callee" pub-b "price" 10 "burn" 500} (:private kp-a))
        off-msg (dec-env (second (hub-common/fx-envelopes off-res))) sid (:session-id off-msg)
        b-off (:state (hub-dispatch/handle-wire-payload st-b off-msg (:private kp-b)))
        acc-msg (dec-env (first (hub-common/fx-envelopes (hub-dispatch/handle-command b-off {"cmd" "accept" "session_id" sid} (:private kp-b)))))
        a-open (:state (hub-dispatch/handle-wire-payload (:state off-res) acc-msg (:private kp-a)))
        rdv-res (hub-dispatch/handle-command st-a {"cmd" "rendezvous-offer" "callee" pub-b "burn" 500 "topic" "test-rendezvous"} (:private kp-a))
        rdv-msg (dec-env (first (hub-common/fx-envelopes rdv-res))) oh (:offer-hash rdv-msg)
        b-rdv (:state (hub-dispatch/handle-wire-payload st-b rdv-msg (:private kp-b)))
        rack-msg (dec-env (first (hub-common/fx-envelopes (hub-dispatch/handle-command b-rdv {"cmd" "rendezvous-accept" "offer_hash" oh} (:private kp-b)))))
        a-rdv-open (:state (hub-dispatch/handle-wire-payload (:state rdv-res) rack-msg (:private kp-a)))
        rsid (get-in (:state rdv-res) [:outbound-rendezvous oh :session-id])
        pop (hub-identity/create-directory-pop (:private kp-b) {:domain "bitecho.org" :nickname "charlie" :pubkey pub-b :epoch 10 :crypto-suites ["suite-v1-aes256gcm" "suite-v1-chacha20poly1305"]})
        desc (hub-identity/sign-directory-descriptor (:private kp-a) pub-a pop {:issued-epoch 10 :expires-epoch 20})
        k32 (fressian/utf8->bytes "01234567890123456789012345678901") pt (fressian/utf8->bytes "classified message") aad (fressian/utf8->bytes "session-xyz")
        s-chacha (sealed/seal-message k32 1 pt aad "suite-v1-chacha20poly1305")
        s-aes (sealed/seal-message k32 1 pt aad "suite-v1-aes256gcm")]
    (is (and (= sealed/suite-v2-x25519-mlkem768-aes256gcm (get-in b-off [:pending-offers sid :selected-suite]))
             (every? #(not (contains? (:pending-offers (:state (hub-dispatch/handle-wire-payload st-b % (:private kp-b)))) sid))
                     [(dissoc off-msg :crypto-suites) (assoc off-msg :crypto-suites ["suite-v1-chacha20poly1305"])])
             (= ["open" sealed/suite-v2-x25519-mlkem768-aes256gcm] [(get-in a-open [:sessions sid :state]) (get-in a-open [:sessions sid :suite])])
             (every? #(= "offered" (get-in (:state (hub-dispatch/handle-wire-payload (:state off-res) % (:private kp-a))) [:sessions sid :state]))
                     [(dissoc acc-msg :selected-suite) (assoc acc-msg :selected-suite "suite-v1-chacha20poly1305")])
             (contains? (:pending-rendezvous b-rdv) oh)
             (every? #(not (contains? (:pending-rendezvous (:state (hub-dispatch/handle-wire-payload st-b % (:private kp-b)))) oh))
                     [(dissoc rdv-msg :crypto-suites) (assoc rdv-msg :crypto-suites ["suite-v1-chacha20poly1305"])])
             (= ["open" sealed/suite-v1-aes256gcm] [(get-in a-rdv-open [:sessions rsid :state]) (get-in a-rdv-open [:sessions rsid :suite])])
             (every? #(contains? (:outbound-rendezvous (:state (hub-dispatch/handle-wire-payload (:state rdv-res) % (:private kp-a)))) oh)
                     [(dissoc rack-msg :selected-suite) (assoc rack-msg :selected-suite "suite-v1-chacha20poly1305")])
             (:ok? (hub-identity/verify-directory-descriptor desc pub-a 10))
             (= "suite-v1-aes256gcm" (:selected-suite (sealed/negotiate-crypto-suite (:crypto-suites desc) ["suite-v1-aes256gcm"])))
             (not (:ok? (sealed/negotiate-crypto-suite (:crypto-suites desc) ["suite-future-quantum"])))
             (not (:ok? (hub-identity/verify-directory-descriptor (dissoc desc :crypto-suites) pub-a 10)))
             (some? (sealed/open-message k32 1 (:ciphertext s-aes) aad "suite-v1-aes256gcm" "suite-v1-aes256gcm"))
             (nil? (sealed/open-message k32 1 (:ciphertext s-chacha) aad "suite-v1-aes256gcm" "suite-v1-chacha20poly1305"))
             (nil? (sealed/open-message k32 1 (:ciphertext s-chacha) aad "suite-v1-aes256gcm" "suite-v1-aes256gcm"))))))

;; =============================================================================
;; 7. Pure-CLJS Browser Cryptographic Fallbacks (Step 10A)
;; =============================================================================

(deftest test-pure-browser-crypto-primitives
  (let [key (fressian/hex->bytes "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        flip (fn [bs] (let [t (fressian/concat-bytes bs)]
                        #?(:clj (aset ^bytes t 0 (unchecked-byte (bit-xor (aget ^bytes t 0) 1)))
                           :cljs (aset t 0 (bit-xor (aget t 0) 1))) t))
        chk-aead (fn [nhex txt aad-s pure-s std-s pure-o std-o]
                   (let [n (fressian/hex->bytes nhex) pt (fressian/utf8->bytes txt) aad (fressian/utf8->bytes aad-s)
                         pc (pure-s key n pt aad) sc (std-s key n pt aad)]
                     (and (= (basalt/bytes->hex sc) (basalt/bytes->hex pc))
                          (= txt (fressian/bytes->utf8 (std-o key n pc aad)) (fressian/bytes->utf8 (pure-o key n sc aad)))
                          (nil? (pure-o key n (flip pc) aad)))))]
    (is (and (= "095d5a21fe6d0646db223fdf3de6436bb8dfb2fab0b51677ecf6441fcf5f2a67"
                (basalt/bytes->hex (sealed/pure-hmac-sha256 (fressian/utf8->bytes "secret-key") (fressian/utf8->bytes "hello world"))))
             (= "61897f186837199212de3506429b0e74b202b5336b3ee24851147eea9742f211"
                (basalt/bytes->hex (sealed/pure-x25519-shared-secret
                                    (fressian/hex->bytes "77076d0a7318a57d3c16c17251525302a50f354c0307c2cb071e649b5c328559")
                                    (fressian/hex->bytes "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))))
             (chk-aead "000000000000000000000001" "browser aes-256-gcm payload" "browser-aad"
                       sealed/pure-aes-gcm-seal sealed/aes-gcm-seal sealed/pure-aes-gcm-open sealed/aes-gcm-open)
             (chk-aead "000000000000000000000002" "browser chacha20-poly1305 payload" "browser-aad-chacha"
                       sealed/pure-chacha-poly-seal sealed/chacha-poly-seal sealed/pure-chacha-poly-open sealed/chacha-poly-open)))))

#?(:clj
   (deftest test-live-node-jvm-interop
     (testing "Live cross-process interop: JVM seals AES-256-GCM AEAD message and Node.js subprocess opens it"
       (let [node-bin (or (System/getenv "NODE_BIN")
                          (let [local-node (java.io.File. (System/getProperty "user.home") ".local/bin/node")]
                            (if (.canExecute local-node)
                              (.getAbsolutePath local-node)
                              "node")))
             key (byte-array 32 (byte 55))
             pt-str "live jvm to node aes-256-gcm test string"
             pt (fressian/utf8->bytes pt-str)
             aad (fressian/utf8->bytes "cross-runtime-aad")
             sealed (sealed/seal-message key 1 pt aad "suite-v1-aes256gcm")
             ct-hex (basalt/bytes->hex (:ciphertext sealed))
             key-hex (basalt/bytes->hex key)
             nonce-hex (basalt/bytes->hex (:nonce sealed))
             aad-hex (basalt/bytes->hex aad)
             js-script (str "const crypto = require('node:crypto');\n"
                            "const key = Buffer.from('" key-hex "', 'hex');\n"
                            "const nonce = Buffer.from('" nonce-hex "', 'hex');\n"
                            "const aad = Buffer.from('" aad-hex "', 'hex');\n"
                            "const ct = Buffer.from('" ct-hex "', 'hex');\n"
                            "const tag = ct.subarray(ct.length - 16);\n"
                            "const data = ct.subarray(0, ct.length - 16);\n"
                            "const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, {authTagLength: 16});\n"
                            "decipher.setAAD(aad);\n"
                            "decipher.setAuthTag(tag);\n"
                            "const out = Buffer.concat([decipher.update(data), decipher.final()]);\n"
                            "process.stdout.write(out.toString('utf8'));\n")
             proc (-> (ProcessBuilder. [node-bin "-e" js-script])
                      (.redirectError java.lang.ProcessBuilder$Redirect/DISCARD)
                      (.start))
             node-out (slurp (.getInputStream proc))
             exit (.waitFor proc)]
         (is (zero? exit))
         (is (= pt-str node-out))))))

;; =============================================================================
;; 8. H-1 / A-1 / A-2 / A-7: Complete Envelope Inventory & Full-Pipeline E2E Wire Tests
;; =============================================================================

(defspec ^{:doc "H-1/A-2: Generative round-trip over all light-node outbound/inbound envelope types through encode-wire and decode-wire."}
  prop-all-light-node-envelopes-wire-roundtrip 25
  (for-all [amount (gen/choose 100 5000) burn (gen/choose 100 1000) price (gen/choose 5 50)
            msg-text (gen/not-empty gen/string-alphanumeric)]
           (let [[alice-kp bob-kp val-kp] (repeatedly 3 crypto/generate-keypair)
                 [alice-pub bob-pub val-pub] (mapv #(basalt/bytes->hex (:public %)) [alice-kp bob-kp val-kp])
                 bs {:network :devnet :nodes {:node1 {:pubkey val-pub :ip "127.0.0.1" :port 5000 :agent-port 5010}}}
                 mk-st #(assoc (hub-pers/init-light-state {:pubkey-hex %} {:bootstrap bs})
                               :epoch 10 :account {:balance 1000000 :spendable 1000000 :seq 0 :deps []})
                 [st-a st-b] [(mk-st alice-pub) (mk-st bob-pub)]
                 hc hub-dispatch/handle-command
                 rt #(fressian/decode-wire (fressian/encode-wire %))
                 r-hs (hc st-a {"cmd" "register-home-set" "price" price "burn" burn} (:private alice-kp))
                 r-off (hc (:state r-hs) {"cmd" "offer" "callee" bob-pub "price" price "burn" burn} (:private alice-kp))
                 sid (hub-common/fx-reply r-off "session_id")
                 b-off (:state (hub-dispatch/handle-wire-payload st-b (rt (env2-h/upgrade-env (first (hub-common/fx-envelopes r-off)) (:private alice-kp))) (:private bob-kp)))
                 r-acc (hc b-off {"cmd" "accept" "session_id" sid} (:private bob-kp))
                 a-open (:state (hub-dispatch/handle-wire-payload (:state r-off) (rt (env2-h/upgrade-env (first (hub-common/fx-envelopes r-acc)) (:private bob-kp))) (:private alice-kp)))
                 r-send (hc a-open {"cmd" "send" "session_id" sid "text" msg-text "burn" burn} (:private alice-kp))
                 r-close (hc (:state r-send) {"cmd" "close" "session_id" sid} (:private alice-kp))
                 r-tf (hc st-a {"cmd" "transfer" "receiver" bob-pub "amount" amount "burn" burn} (:private alice-kp))
                 r-settle (hc st-a {"cmd" "settle-intent" "receiver" bob-pub "amount" amount} (:private alice-kp))
                 preimage "secret-preimage-123"
                 r-lock (hc st-a {"cmd" "lock-intent" "receiver" bob-pub "amount" amount "deliverable_hash" (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes preimage))) "expires_epoch" 50} (:private alice-kp))
                 eid (hub-common/fx-reply r-lock "escrow_id")
                 r-rel (hc (:state r-lock) {"cmd" "release-intent" "escrow_id" eid "preimage" preimage} (:private bob-kp))
                 r-ref (hc (assoc (:state r-lock) :epoch 51) {"cmd" "refund-intent" "escrow_id" eid} (:private alice-kp))
                 r-vouch (hc (assoc st-a :vouchers [(into {} (rendezvous/create-delivery-ack (:private bob-kp) bob-pub :node1 10 "offer-hash-1" 1 price))]) {"cmd" "submit-vouchers"} (:private alice-kp))
                 r-rv-off (hc st-a {"cmd" "rendezvous-offer" "callee" bob-pub "burn" burn "topic" "chat"} (:private alice-kp))
                 b-rv (:state (hub-dispatch/handle-wire-payload st-b (rt (env2-h/upgrade-env (first (hub-common/fx-envelopes r-rv-off)) (:private alice-kp))) (:private bob-kp)))
                 r-rv-acc (hc b-rv {"cmd" "rendezvous-accept" "from" alice-pub} (:private bob-kp))
                 envs (into (vec (mapcat hub-common/fx-envelopes [r-hs r-off r-acc r-send r-close r-tf r-settle r-lock r-rel r-ref r-vouch r-rv-off r-rv-acc]))
                            [(hub-sync/build-chain-state-query-envelope alice-pub (:private alice-kp) {:nonce "n-1" :epoch 10})
                             (hub-sync/sign-chain-state-snapshot {:pubkey alice-pub :validator-pubkey val-pub :finalized-epoch 10 :balance 900000 :spendable 900000 :seq 1 :deps ["d1"] :escrows [] :nonce "n-1"} (:private val-kp))])]
             (and (>= (count envs) 16)
                  (every? #(let [wb (fressian/encode-wire %)]
                             (and (fressian/bytes? wb) (pos? (fressian/count-bytes wb)) (map? (fressian/decode-wire wb))))
                          envs)))))

(defspec ^{:doc "H-1/A-2: Generative round-trip over all 12 validator outbound commands through encode-wire, decode-wire, and state-machine receive handlers."}
  prop-all-validator-commands-wire-roundtrip 25
  (for-all [ep (gen/choose 1 50) amount (gen/choose 100 5000)]
           (let [[kp1 kp2] (repeatedly 2 crypto/generate-keypair)
                 [pub1 pub2] (mapv #(basalt/bytes->hex (:public %)) [kp1 kp2])
                 tx-bytes (fressian/utf8->bytes (pr-str {:transfer (into {} (account/create-transfer (:private kp1) {:sender pub1 :receiver pub2 :amount amount :seq 1 :deps []}))}))
                 blk (streamlet/sign-block (streamlet/->Block ep "genesis" [{:receipt-id (str "transfer:" (basalt/bytes->hex (crypto/sha256 tx-bytes))) :type :transfer :sender pub1 :seq 1 :amount amount :payload-bytes (mapv long tx-bytes)}] pub1) (:private kp1))
                 bhash (streamlet/hash-block blk)
                 sig-b (fressian/utf8->bytes "sig")
                 commands [{:type :send-gossip :targets [pub2] :message (sieve/wrap-message (fressian/utf8->bytes "gossip-msg") (:private kp1) (:public kp1) 100)}
                           {:type :send-sieve-echo :targets [pub2] :message-id "m1" :sender pub1 :signature sig-b}
                           {:type :send-contagion-ready :targets [pub2] :message-id "m1" :sender pub1 :signature sig-b}
                           {:type :send-summary :target pub2 :summary ["m1" "m2"] :epoch ep}
                           {:type :send-subscribe :targets [pub2] :roles {:murmur true :sieve true :contagion true}}
                           {:type :send-push-view :target pub2 :view [pub1 pub2]}
                           {:type :send-pull-request :target pub2 :missing-ids ["m1"]}
                           {:type :send-propose :targets [pub2] :block blk :ancestors [] :notarized-votes {}}
                           {:type :send-vote :targets [pub2] :vote (streamlet/->Vote bhash ep (basalt/bytes->hex (crypto/sign (:private kp1) (fressian/utf8->bytes bhash))))}
                           {:type :send-transcript-sig :targets [pub2] :epoch ep :digest "dig-1" :voter pub1 :signature "ab12"}
                           {:type :send-voucher :target pub2 :voucher (rendezvous/create-delivery-ack (:private kp2) pub2 :node1 ep "offer-h" 1 10)}
                           {:type :forward-rendezvous-offer :target pub2 :offer {:offer-hash "oh1" :caller pub1 :callee pub2 :epoch ep}}]
                 cfg (assoc config/devnet-config :peers-map {pub1 (:public kp1) pub2 (:public kp2)} :validators [pub1 pub2] :mesh-nodes [pub1 pub2])
                 val-state (assoc (sm/init-state [] pub2 (assoc cfg :keypair kp2)) :keypair kp2 :peers-map (:peers-map cfg) :validators (:validators cfg) :node-private-key (:private kp2))]
             (every? (fn [cmd]
                       (let [wb (fressian/encode-wire cmd) dec (fressian/decode-wire wb)
                             rt (if (= (:type dec) :forward-rendezvous-offer) :receive-offer-header (keyword (str "receive-" (subs (name (:type dec)) 5))))]
                         (and (fressian/bytes? wb) (map? dec) (map? (:state (sm/handle-event val-state (assoc (dissoc dec :targets :target) :type rt :sender pub1)))))))
                     commands))))

(deftest test-full-pipeline-browser-transfer-to-validator-finalization-wire-roundtrip
  (let [[alice-kp bob-kp v1-kp v2-kp v3-kp] (repeatedly 5 crypto/generate-keypair)
        [alice-pub bob-pub v1-pub v2-pub v3-pub] (mapv #(basalt/bytes->hex (:public %)) [alice-kp bob-kp v1-kp v2-kp v3-kp])
        validators (vec (sort [v1-pub v2-pub v3-pub]))
        kp-by-pub {v1-pub v1-kp v2-pub v2-kp v3-pub v3-kp}
        peers-map (into {} (map (fn [[p k]] [p (:public k)])) kp-by-pub)
        val-cfg (assoc config/devnet-config
                       :genesis-ledger {alice-pub (account/map->AccountState {:balance 100000 :seq 0 :deps []})
                                        bob-pub (account/map->AccountState {:balance 0 :seq 0 :deps []})}
                       :peers-map peers-map :validators validators :mesh-nodes validators)
        v-states0 (into {} (map (fn [[p k]] [p (assoc (sm/init-state [] p (assoc val-cfg :keypair k))
                                                      :keypair k :peers-map peers-map :validators validators :node-private-key (:private k))])) kp-by-pub)
        alice-st0 (-> (hub-pers/init-light-state {:pubkey-hex alice-pub}
                                                 {:bootstrap {:network :devnet :network-uri "devnet.bitecho.org"
                                                              :nodes {:node1 {:pubkey v1-pub :ip "127.0.0.1" :port 5000 :agent-port 5010}
                                                                      :node2 {:pubkey v2-pub :ip "127.0.0.1" :port 5002 :agent-port 5012}
                                                                      :node3 {:pubkey v3-pub :ip "127.0.0.1" :port 5004 :agent-port 5014}}}
                                                  :network-uri "devnet.bitecho.org"})
                      (assoc :account {:balance 100000 :spendable 100000 :seq 0 :deps []}))
        tf-res (hub-dispatch/handle-command alice-st0
                                            {"cmd" "transfer" "receiver" bob-pub "amount" 25000 "seq" 1 "burn" 500 "network_uri" "devnet.bitecho.org"}
                                            (:private alice-kp) (env2-h/v2-cmd-opts (:private alice-kp)))
        wire-envelopes (mapv (fn [env]
                               (let [wb (fressian/encode-wire env)]
                                 (is (and (fressian/bytes? wb) (map? (fressian/decode-wire wb))))
                                 (:event (core-mesh/unwrap-authenticated-agent-event-detailed wb))))
                             (hub-common/fx-envelopes tf-res))
        v-states-staged (update-vals v-states0 #(reduce (fn [st ev] (:state (sm/handle-event st ev))) % wire-envelopes))
        v-states-finalized
        (reduce (fn [v-map ep]
                  (let [leader (nth validators (mod ep (count validators)))
                        leader-st (get v-map leader)
                        blk (streamlet/sign-block (streamlet/->Block ep (:head-hash leader-st) (vec (:pending-receipts leader-st)) leader) (:private (get kp-by-pub leader)))
                        propose-evt (-> (fressian/decode-wire (fressian/encode-wire {:type :send-propose :targets validators :block blk
                                                                                     :ancestors (streamlet/extract-notarized-ancestors leader-st (:head-hash leader-st) 16) :notarized-votes {}}))
                                        (dissoc :targets) (assoc :type :receive-propose :sender leader))
                        after-prop (update-vals v-map #(sm/handle-event (assoc % :epoch ep) propose-evt))
                        votes (mapcat (fn [[vp res]]
                                        (keep #(when (= :send-vote (:type %))
                                                 {:type :receive-vote :sender vp :vote (:vote (fressian/decode-wire (fressian/encode-wire %)))})
                                              (:commands res)))
                                      after-prop)]
                    (update-vals after-prop #(reduce (fn [st ve] (:state (sm/handle-event st ve))) (:state %) votes))))
                v-states-staged [1 2 3])
        wire-snaps (mapv (fn [vp]
                           (let [vst (get v-states-finalized vp) acct (get-in vst [:ledger alice-pub])]
                             (fressian/decode-wire (fressian/encode-wire
                                                    (hub-sync/sign-chain-state-snapshot
                                                     {:pubkey alice-pub :validator-pubkey vp :finalized-epoch (:last-executed-finalized-epoch vst)
                                                      :balance (:balance acct) :spendable (:balance acct) :seq (:seq acct) :deps (:deps acct) :escrows [] :nonce "sync-1"}
                                                     (:private (get kp-by-pub vp)))))))
                         validators)
        quorum-res (hub-sync/verify-chain-state-quorum wire-snaps {:expected-pubkey alice-pub :expected-nonce "sync-1" :trusted-validators (set validators) :quorum-size 2})
        alice-synced (hub-sync/apply-verified-chain-state-snapshot (:state tf-res) (:snapshot quorum-res))]
    (is (and (true? (hub-common/fx-reply tf-res "ok"))
             (= 2 (count wire-envelopes) (count (:pending-receipts (get v-states-staged v1-pub))))
             (every? (fn [[_ vst]]
                       (= [2 74500 1 25000]
                          [(:last-executed-finalized-epoch vst) (get-in vst [:ledger alice-pub :balance])
                           (get-in vst [:ledger alice-pub :seq]) (get-in vst [:ledger bob-pub :balance])]))
                     v-states-finalized)
             (true? (:ok? quorum-res))
             (= [74500 74500 1] [(get-in alice-synced [:account :balance]) (get-in alice-synced [:account :spendable]) (get-in alice-synced [:account :seq])])))))

