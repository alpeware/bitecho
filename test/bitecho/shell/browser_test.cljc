(ns bitecho.shell.browser-test
  "Cross-runtime generative tests for the CLJS browser shell boundary (Rules 1-6).
   - Rule 1: Model-based generative property test (prop-browser-shell-lifecycle-state-machine).
   - Rule 4: Single-authority lifecycle state, zero persistent derived liveness.
   - Rule 5: Zero silent failures, counted diagnose effects on stale/dropped events.
   - Browser IndexedDB persistence sanitization & roundtrip.
   - Deterministic multi-peer browser subnet demo verification."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            #?(:cljs [bitecho.browser-main :as browser-main])
            [bitecho.config :as config]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.rpc.envelope-v2 :as env2]
            #?(:clj [bitecho.shell.bootstrap-codec :as bc])
            [bitecho.shell.browser :as browser]
            [bitecho.state-machine :as state-machine]
            [bitecho.status.core :as status-core]
            #?(:cljs [bitecho.test-env2-helpers :as env2-h])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.java.shell :as sh])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Generative Command Generator for Lifecycle State Machine (Rule 1)
;; =============================================================================

(def gen-lifecycle-command
  "Generator for individual shell lifecycle transition commands."
  (gen/let [op (gen/elements [:dial :open :send :message-valid :message-invalid :close :dial-failed :visibility :stale])
            target (gen/elements ["rtc://peer-a" "rtc://peer-b" "rtc://node-1"])
            vis (gen/elements ["visible" "hidden"])
            err-msg (gen/elements ["timeout" "network-error" "peer-reset"])]
    {:op op
     :target target
     :visibility vis
     :error-msg err-msg}))

(def gen-command-sequence
  "Generator for variable-length lifecycle command sequences."
  (gen/vector gen-lifecycle-command 5 35))

(defspec ^{:doc "Model-based property test verifying single-authority reducer transitions (Rule 4),
                 stale-generation callback counted diagnostics (Rule 5), and zero silent failures."}
  prop-browser-shell-lifecycle-state-machine 50
  (prop/for-all [cmds gen-command-sequence]
                (let [initial-state (browser/initial-conn-state {:peer-id "test-peer" :subnet-id "test-subnet"})
                      final-result
                      (reduce
                       (fn [{:keys [conn all-effects valid?] :as acc} cmd]
                         (if-not valid?
                           acc
                           (let [curr-gen (:generation conn)
                                 curr-phase (:phase conn)
                                 event (case (:op cmd)
                                         :dial {:type :dial :target-url (:target cmd)}
                                         :open {:type :open :generation curr-gen :channel :mock-ch}
                                         :send {:type :send :generation curr-gen :envelope {:type :ping :seq 1 :wire-format "fressian-v1"}}
                                         :message-valid {:type :message :generation curr-gen :envelope {:type :pong :wire-format "fressian-v1"}}
                                         :message-invalid {:type :message :generation curr-gen :envelope {:type :bad :wire-format "unsupported-wire-format-xyz"}}
                                         :close {:type :close :generation curr-gen :cause "user-disconnect"}
                                         :dial-failed {:type :dial-failed :generation curr-gen :error (:error-msg cmd)}
                                         :visibility {:type :visibility-change :state (:visibility cmd)}
                                         :stale {:type :message :generation (dec curr-gen) :envelope {:type :stale-payload}})
                                 [new-conn effects] (browser/transition-conn conn event)
                                 new-gen (:generation new-conn)
                                 diag (:diagnostics new-conn)]

                 ;; Rule 4: Monotonic non-decreasing generation
                             (if-not (>= (long new-gen) (long curr-gen))
                               (assoc acc :valid? false :reason :non-monotonic-generation)

                   ;; Rule 4: Single authority - no competing atoms or derived keys in conn
                               (if (or (contains? new-conn :connected?)
                                       (contains? new-conn :connection-error)
                                       (contains? new-conn :ephemeral-priv))
                                 (assoc acc :valid? false :reason :illegal-keys-in-conn)

                     ;; Rule 5: Zero silent failures on stale callbacks
                                 (if (and (= (:op cmd) :stale) (pos? curr-gen))
                                   (let [diag-effect (first (filter #(= (:kind %) :ignored-stale) effects))]
                                     (if-not (and diag-effect
                                                  (pos? (:ignored-stale diag))
                                                  (= (:generation new-conn) curr-gen)
                                                  (= (:phase new-conn) curr-phase))
                                       (assoc acc :valid? false :reason :stale-callback-not-counted)
                                       (assoc acc :conn new-conn :all-effects (into all-effects effects))))

                       ;; Rule 5: Unsupported wire format emits counted diagnose effect
                                   (if (= (:op cmd) :message-invalid)
                                     (if (= curr-phase :open)
                                       (let [diag-effect (first (filter #(= (:kind %) :unsupported-format) effects))]
                                         (if-not (and diag-effect (pos? (:unsupported-format-dropped diag)))
                                           (assoc acc :valid? false :reason :unsupported-format-not-counted)
                                           (assoc acc :conn new-conn :all-effects (into all-effects effects))))
                                       (assoc acc :conn new-conn :all-effects (into all-effects effects)))

                         ;; Normal transition
                                     (assoc acc :conn new-conn :all-effects (into all-effects effects)))))))))
                       {:conn initial-state :all-effects [] :valid? true}
                       cmds)]
                  (:valid? final-result))))

;; =============================================================================
;; Persistence Sanitization & Roundtrip Tests (Rule 4)
;; =============================================================================

(deftest test-persistence-sanitization-and-roundtrip
  (testing "Sanitizes state stripping ephemeral secrets and derived liveness per Rule 4"
    (let [raw-state {:peer-id "node-alice"
                     :ephemeral-priv "super-secret-x25519-seed"
                     :connected? true
                     :connection-error "connection-timed-out"
                     :channel :raw-webrtc-channel
                     :transport :raw-transport-object
                     :sessions {"peer-bob" {:ephemeral-priv "bob-session-secret"
                                            :connected? true
                                            :suite "suite-v1-aes256gcm"
                                            :seq 5}}
                     :burned-ech 100
                     :inbox [{:from "peer-bob" :text "hello"}]}
          sanitized (browser/sanitize-state-for-persistence raw-state)]

      (is (nil? (:ephemeral-priv sanitized)))
      (is (nil? (:connected? sanitized)))
      (is (nil? (:connection-error sanitized)))
      (is (nil? (:channel sanitized)))
      (is (nil? (:transport sanitized)))
      (is (= "node-alice" (:peer-id sanitized)))
      (is (= 100 (:burned-ech sanitized)))
      (is (= 1 (count (:inbox sanitized))))

      ;; Sessions inner map also sanitized
      (let [bob-sess (get-in sanitized [:sessions "peer-bob"])]
        (is (some? bob-sess))
        (is (nil? (:ephemeral-priv bob-sess)))
        (is (nil? (:connected? bob-sess)))
        (is (= "suite-v1-aes256gcm" (:suite bob-sess)))
        (is (= 5 (:seq bob-sess))))

      (testing "Storage persistence roundtrip preserves sanitized state"
        (let [p-result (atom nil)
              l-result (atom nil)]
          (browser/persist-state! sanitized (fn [err res] (reset! p-result (or err res))))
          (is (some? @p-result))
          (is (true? (:ok? @p-result)))

          (browser/load-persisted-state (fn [err res] (reset! l-result (or err res))))
          (is (some? @l-result))
          (is (= (:peer-id sanitized) (:peer-id @l-result)))
          (is (= (:burned-ech sanitized) (:burned-ech @l-result)))
          (is (= (get-in sanitized [:sessions "peer-bob" :suite])
                 (get-in @l-result [:sessions "peer-bob" :suite]))))))))

;; =============================================================================
;; Browser-Only Subnet Demo Invariants Test (Step 10C)
;; =============================================================================

(deftest test-run-browser-subnet-demo-invariants
  (testing "Executes deterministic 3-node browser subnet simulation"
    (let [res (browser/run-browser-subnet-demo)]
      (is (true? (:ok? res)))
      (is (= 3 (:nodes-count res)))
      (is (= "browser-subnet-v1" (:demo res)))
      (is (= "fressian-v1" (:wire-format res)))
      (is (= "suite-v2-x25519-mlkem768-aes256gcm" (:crypto-suite res)))
      (is (true? (:autonomous-off? res)))
      (is (= 2 (:messages-exchanged res)))
      (is (= 2000 (:total-burned-ech res)))
      (is (= 2 (:background-throttled-events res)))
      (is (= 1 (:stale-generation-ignored res)))
      (is (= :open (get-in res [:diagnostics :phase]))))))

;; =============================================================================
;; Pure Browser Crypto Primitives Golden Vectors
;; =============================================================================

(deftest test-browser-crypto-boundary-and-pure-fallbacks
  (testing "browser-crypto-boundary implements ICryptoBoundary"
    (let [boundary (browser/browser-crypto-boundary)
          alice-keys (crypto/generate-keypair)
          alice-pub-hex (fressian/bytes->hex (:public-key alice-keys))
          payload {:transfer {:from "alice" :to "bob" :amount 100 :seq 1}}
          signing-payload [alice-pub-hex payload]
          sig (crypto/sign-canonical (:private-key alice-keys) signing-payload)
          env {:type :agent-event
               :agent-pubkey alice-pub-hex
               :event payload
               :signature (fressian/bytes->hex sig)}
          pre-verified (crypto/pre-verify-envelope boundary env)]
      (is (true? (:crypto/verified? pre-verified)))))

  (testing "Pure SHA-512 and RFC 8032 Ed25519 keypair, sign, and verify match RFC 8032 §7.1 test vector 1"
    (let [abc-sha512 (crypto/sha512 "abc")
          seed (fressian/hex->bytes "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
          kp (crypto/pure-ed25519-keypair seed)
          expected-pub-der "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
          expected-sig-hex (str "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
          empty-msg (fressian/hex->bytes "")
          sig (crypto/pure-ed25519-sign (:private kp) empty-msg)]
      (is (= (str "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                  "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
             (fressian/bytes->hex abc-sha512)))
      (is (= expected-pub-der (fressian/bytes->hex (:public kp))))
      (is (= expected-sig-hex (fressian/bytes->hex sig)))
      (is (true? (crypto/pure-ed25519-verify (:public kp) empty-msg sig)))
      (is (true? (crypto/verify (:public kp) empty-msg sig)))
      (is (false? (crypto/pure-ed25519-verify (:public kp) (fressian/utf8->bytes "tampered") sig)))))

  (testing "Pure X25519 Montgomery ladder fallback matches expected shared secret"
    (let [alice-priv (fressian/hex->bytes "77076d0a7318a57d3c16c17251525302a50f354c0307c2cb071e649b5c328559")
          bob-pub (fressian/hex->bytes "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
          ss (sealed/pure-x25519-shared-secret alice-priv bob-pub)]
      (is (= "61897f186837199212de3506429b0e74b202b5336b3ee24851147eea9742f211"
             (fressian/bytes->hex ss)))))

  (testing "Pure HMAC-SHA256 and HKDF-SHA256 match RFC 5869 test vectors"
    (let [salt (fressian/hex->bytes "000102030405060708090a0b0c")
          ikm (fressian/hex->bytes "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
          prk (sealed/pure-hkdf-extract salt ikm)
          info (fressian/hex->bytes "f0f1f2f3f4f5f6f7f8f9")
          okm (sealed/pure-hkdf-expand prk info 42)]
      (is (= "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
             (fressian/bytes->hex prk)))
      (is (= "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
             (fressian/bytes->hex okm)))))

  (testing "Pure AES-256-GCM AEAD seals and opens with tamper detection"
    (let [key (fressian/hex->bytes "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
          nonce (fressian/hex->bytes "000000000000000000000001")
          pt (fressian/utf8->bytes "Deterministic pure AES-256-GCM test in CLJS")
          aad (fressian/utf8->bytes "bitecho-browser-aad")
          ct (sealed/pure-aes-gcm-seal key nonce pt aad)
          opened (sealed/pure-aes-gcm-open key nonce ct aad)]
      (is (some? ct))
      (is (= (fressian/bytes->utf8 opened) "Deterministic pure AES-256-GCM test in CLJS"))
      ;; Tamper detection: modifying 1 byte causes verification failure (nil)
      (let [tampered (let [b (fressian/concat-bytes ct (fressian/hex->bytes ""))]
                       #?(:clj (aset-byte ^bytes b 0 (unchecked-byte (bit-xor (aget ^bytes b 0) 0x01)))
                          :cljs (aset b 0 (bit-xor (int (aget b 0)) 0x01)))
                       b)]
        (is (nil? (sealed/pure-aes-gcm-open key nonce tampered aad))))))

  (testing "Recursive persistence sanitizer strips all private keys, x25519, seeds, and session keys at all nesting levels"
    (let [node-state {:peer-id "browser-test"
                      :keypair {:public-key "pub" :private-key "SECRET-ED25519-PRIV"}
                      :x25519 {:public-key "xpub" :private-key "SECRET-X25519-PRIV"}
                      :seed "SECRET-SEED"
                      :privkey-bytes "SECRET-PRIVKEY-BYTES"
                      :cold-privkey "SECRET-COLD-PRIV"
                      :conn {:phase :open :generation 3}
                      :active-channels {"node1" :mock-dc}
                      :light-state {:pubkey "pub-hex"
                                    :private-key "NESTED-PRIV"
                                    :sessions {"sess-1" {:peer "axiom"
                                                         :status :open
                                                         :ephemeral-priv "SECRET-EPH-PRIV"
                                                         :tx-key "SECRET-TX-KEY"
                                                         :rx-key "SECRET-RX-KEY"
                                                         :session-keys {:tx "k1" :rx "k2"}
                                                         :shared-secret "SECRET-SHARED"}}}}
          sanitized (browser/sanitize-state-for-persistence node-state)]
      (is (nil? (:keypair sanitized)))
      (is (nil? (:x25519 sanitized)))
      (is (nil? (:seed sanitized)))
      (is (nil? (:privkey-bytes sanitized)))
      (is (nil? (:cold-privkey sanitized)))
      (is (nil? (:conn sanitized)))
      (is (nil? (:active-channels sanitized)))
      (is (nil? (get-in sanitized [:light-state :private-key])))
      (is (= :open (get-in sanitized [:light-state :sessions "sess-1" :status])))
      (is (nil? (get-in sanitized [:light-state :sessions "sess-1" :ephemeral-priv])))
      (is (nil? (get-in sanitized [:light-state :sessions "sess-1" :tx-key])))
      (is (nil? (get-in sanitized [:light-state :sessions "sess-1" :rx-key])))
      (is (nil? (get-in sanitized [:light-state :sessions "sess-1" :session-keys])))
      (is (nil? (get-in sanitized [:light-state :sessions "sess-1" :shared-secret])))))

  (testing "canonical-key-name converts camelCase, snake_case, and kebab-case"
    (is (= "seed-bytes" (browser/canonical-key-name :seedBytes)))
    (is (= "seed-bytes" (browser/canonical-key-name "seed_bytes")))
    (is (= "seed-bytes" (browser/canonical-key-name :seed-bytes)))
    (is (= "privkey-bytes" (browser/canonical-key-name :privkeyBytes)))
    (is (= "private-key" (browser/canonical-key-name "privateKey")))
    (is (= "private-key" (browser/canonical-key-name :private_key)))
    (is (= "user-handle" (browser/canonical-key-name :userHandle)))
    (is (= "raw-id" (browser/canonical-key-name "raw_id")))
    (is (= "prf-output" (browser/canonical-key-name :prfOutput)))
    (is (= "backup-seed" (browser/canonical-key-name "backupSeed")))
    (is (= "first" (browser/canonical-key-name :first)))
    (is (= "eval" (browser/canonical-key-name :eval))))

  (testing "forbidden-persistence-key? recognizes all casing variants"
    (doseq [k [:seedBytes "seed_bytes" :seed-bytes
               :privkeyBytes "privkey_bytes" :privkey-bytes
               :privateKey "private_key" :private-key
               :coldPrivkey "cold_privkey" :cold-privkey
               :userHandle "user_handle" :user-handle
               :rawId "raw_id" :raw-id
               :prfOutput "prf_output" :prf-output
               :backupSeed "backup_seed" :backup-seed
               :mnemonic "mnemonic"
               :first "first"
               :eval "eval"
               :ephemeralPriv "ephemeral_priv" :ephemeral-priv
               :sharedSecret "shared_secret" :shared-secret
               :sessionKeys "session_keys" :session-keys
               :txKey "tx_key" :tx-key
               :rxKey "rx_key" :rx-key
               :connected? "connected?"
               :connectionError "connection_error" :connection-error
               :lastError "last_error" :last-error]]
      (is (true? (browser/forbidden-persistence-key? k)) (str "Should be forbidden: " k)))
    (is (false? (browser/forbidden-persistence-key? :public-key)))
    (is (false? (browser/forbidden-persistence-key? :pubkey)))
    (is (false? (browser/forbidden-persistence-key? :node-id)))
    (is (false? (browser/forbidden-persistence-key? "address"))))

  (testing "Sanitization recursively purges sensitive variants inside maps, vectors, sets, and lists"
    (let [input {:safe-field "safe"
                 :seedBytes "SECRET-1"
                 "private_key" "SECRET-2"
                 :nested-map {:userHandle "SECRET-3"
                              :keep-me 42
                              "raw_id" "SECRET-4"}
                 :nested-vec [{:prfOutput "SECRET-5" :val 1}
                              {:backupSeed "SECRET-6" :val 2}]
                 :nested-set #{{:first "SECRET-7" :id :a}
                               {:eval "SECRET-8" :id :b}}
                 :nested-list (list {:mnemonic "SECRET-9" :id :c})}
          sanitized (browser/sanitize-state-for-persistence input)]
      (is (= "safe" (:safe-field sanitized)))
      (is (nil? (:seedBytes sanitized)))
      (is (nil? (get sanitized "private_key")))
      (is (= {:keep-me 42} (:nested-map sanitized)))
      (is (= [{:val 1} {:val 2}] (:nested-vec sanitized)))
      (is (= #{{:id :a} {:id :b}} (:nested-set sanitized)))
      (is (= [{:id :c}] (vec (:nested-list sanitized))))))

  (testing "Allowlist-only persistence (allowed-persistence-key?) strips all known secret/ephemeral keys and unlisted keys while preserving the complete state schema (R9-M1, R9-L1, R9-L3)"
    (let [known-secret-and-ephemeral-stems
          ["private" "private-key" "private-key-bytes" "private-key-hex"
           "privkey" "privkey-bytes" "privkey-hex"
           "seed" "seed-bytes" "seed-hex" "backup-seed" "backup-seed-bytes" "backup-seed-hex"
           "secret" "secret-key" "shared-secret" "shared-secret-bytes"
           "session-key" "session-keys" "session-id"
           "ephemeral-priv" "ephemeral-privkey" "caller-x25519-priv" "callee-x25519-priv"
           "x25519" "x25519-priv" "x25519-privkey" "x25519-private-key"
           "kem-member-keys" "mlkem768-dk" "x25519-seed-hex" "mlkem768-seed-hex"
           "keybox-keyring" "epoch-master-key"
           "cold-privkey" "cold-private-key" "keypair" "tx-key" "rx-key" "tx" "rx"
           "prf" "prf-output" "user-handle" "raw-id" "credential-id"
           "ice-pwd" "pwd" "password" "passphrase" "mnemonic" "first" "eval"
           "connected?" "connected" "connection-error" "conn-diagnostics" "conn-atom" "conn"
           "channel" "active-channels" "connections" "transport" "socket" "last-error"]
          to-camel (fn [s]
                     (let [parts (str/split s #"-")]
                       (apply str (first parts) (map str/capitalize (rest parts)))))
          to-pascal (fn [s]
                      (apply str (map str/capitalize (str/split s #"-"))))
          casings (fn [s]
                    [s
                     (str/replace s "-" "_")
                     (to-camel s)
                     (to-pascal s)
                     (str/upper-case (str/replace s "-" "_"))
                     (str/replace s "-" "")])
          all-forbidden-keys (vec (distinct (for [stem known-secret-and-ephemeral-stems
                                                  cased (casings stem)
                                                  k [cased (keyword cased) (symbol cased)]]
                                              k)))
          unlisted-keys [:kennwort :mot-de-passe :contrasena :cle-privee :wachtwoord
                         :passw0rd :s3cr3t :unlisted-custom-credential
                         :sess-kennwort :kennwort-pubkey]
          independent-allowed-schema
          #{"pubkey" "pubkeys" "public-key" "public-keys" "public" "public-hex"
            ;; BIP-024 non-liveness persistence keys (Blocker 2) + Option B genesis cache-clear keys
            "entity-descriptors" "vaults" "validator-set-history" "network-genesis-cid"
            "prev-network-genesis-cid" "genesis-cid-cache-cleared"
            "network-generation" "network-generation-cache-cleared"
            "spend-dacs-cleared-on-generation-reset"
            "advisory-twin-pubkeys" "directory-cache-v2" "vault-seq" "committee"
            "purpose-cid" "consent-round-cid" "custody-bucket" "owner-multisig"
            "storage-accounting" "retention-policy" "entity-kind" "visibility"
            "lease-holder-uri" "prev-descriptor-cid"
            "pubkey-hex" "public-key-hex" "pubkey-bytes" "public-key-bytes"
            "x25519-pubkey" "x25519-public-key" "ed25519-pubkey" "ed25519-public-key"
            "ed25519" "xpub" "ypub" "zpub" "tpub" "vpub" "upub" "vk" "verification-key"
            "peer-pubkey" "agent-pubkey" "hot-pubkey" "anchor-pubkey" "authority-pubkey"
            "directory-pubkey" "trusted-directory-pubkey" "caller-pubkey" "callee-pubkey"
            "treasury-pubkey" "custody-pubkey" "alice-pubkey" "bob-pubkey" "carol-pubkey"
            "validator-pubkey" "node-pubkey" "sender-pubkey" "recipient-pubkey" "remote-pubkey"
            "local-pubkey" "target-pubkey" "signer-pubkey" "owner-pubkey" "issuer-pubkey"
            "subject-pubkey" "delegate-pubkey" "ephemeral-pubkey" "caller-x25519-pub" "callee-x25519-pub"
            "caller-x25519" "callee-x25519" "coordinator-pubkey" "expected-agent-pubkey" "expected-pubkey"
            "prev-pubkey" "sender-pubkey-bytes" "key-protection"
            "ephemeral-pub" "caller-ephemeral-pub" "callee-ephemeral-pub" "caller-mlkem-ek" "caller-mlkem-sig" "spki" "cose-key" "cose-pubkey"
            "pqc-offer-kem-invalid" "pqc-accept-kem-failed"
            "key-mode" "keys-verified?" "keys-verified" "key-count" "keys-count"
            "key-type" "key-types" "key-id" "key-ids" "api-key-id" "api-key-ids"
            "session-key-id" "signing-key-id" "encryption-key-id" "master-key-id" "public-key-id"
            "key-rotation" "key-rotations" "key-rotation-epoch" "key-rotation-interval" "key-rotation-period"
            "key-schedule" "key-policy" "key-ceremony" "key-holder" "key-owner" "key-age" "key-ttl" "key-epoch"
            "key-algorithm" "key-algo" "key-metadata"
            "key-length" "key-size" "key-bits" "key-format" "key-usage" "key-usages" "key-ops"
            "key-version" "key-index" "key-name" "key-label" "key-path" "key-uri" "key-url"
            "key-status" "key-state" "key-created-at" "key-expires-at" "key-expired?" "key-rotated-at"
            "key-fingerprint" "key-hash" "primary-key" "foreign-key" "sort-key" "partition-key"
            "routing-key" "cache-key" "lookup-key" "safe-key" "innocent-key" "control-key" "allowed-key"
            "resident-key" "require-resident-key" "pub-key-cred-params" "cred-props"
            "cred-protect" "credential-protection-policy" "allow-credentials" "backup-available?"
            "authenticator-selection" "authenticator-attachment" "authenticator-type"
            "sessions" "session-count" "sessions-count" "session-state" "session-status"
            "session-role" "session-epoch" "session-timeout" "session-duration"
            "session-created-at" "session-expires-at" "session-active?" "is-session-active"
            "channel-count" "channels-count" "channel-id" "channel-name" "channel-type"
            "channel-state" "channel-status" "channel-capacity" "channel-balance"
            "ice-creds"
            "a" "b" "c" "x" "y" "z" "k" "v" "foo" "bar" "baz" "qux"
            "ok" "ok?" "safe" "safe-field" "safe-val" "safe-value" "safe-data" "safe-map"
            "keep" "keep-me" "innocent" "control" "allowed"
            "harmless" "benign" "normal" "regular" "pub" "label" "name" "title" "description"
            "text" "message" "msg" "memo" "note" "notes" "comment" "summary" "count" "total" "index" "idx"
            "num" "number" "amount" "burn-amount" "balance" "spendable" "price" "burn" "burn-floor" "fee"
            "epoch" "epoch-initialized?" "max-epoch-skew" "created-epoch" "issued-epoch" "expires-epoch" "finalized-epoch" "revoked-epoch"
            "seq" "tx-seq" "acked-seq" "rx-high-seq" "contiguous-rx-seq" "transfer-seq" "intent-seq" "voucher-seqs"
            "unacked-count" "replays-deduped" "outbox-evicted" "outbox-order" "deps"
            "replay-window" "highest-seq" "seen" "window-size"
            "status" "state" "phase" "generation" "visibility-state" "role" "mode" "type" "kind" "version" "protocol-version"
            "suite" "crypto-suite" "crypto-suites" "format" "wire-format" "wire-protocol" "wire-version-diagnostics"
            "supported-formats" "min-supported" "max-supported"
            "unsupported-dropped" "unsupported-format-dropped" "last-unsupported-version" "last-unsupported-format"
            "background-throttled-events" "ignored-stale" "dropped" "failover-count" "diagnostics-buffered"
            "validator-cursor" "validator-id" "diagnostics"
            "peer" "peers" "peer-id" "peer-petname" "petname" "petnames" "petnames-count"
            "node" "nodes" "node-id" "nodes-count" "node1" "node2" "node3" "ns1" "ns2" "ns3"
            "subnet" "subnet-id" "domain" "network" "address" "anchor-address" "hot-address"
            "ip" "port" "agent-port" "agent-tcp-port" "ingress-host" "ingress-port"
            "host" "hostname" "url" "uri" "path" "fingerprint" "ice-ufrag"
            "created-at" "updated-at" "expires-at" "queued-at" "accepted-at" "registered-at" "logged-at"
            "timestamp" "time" "date" "duration" "timeout" "direction" "sender" "recipient" "payer" "receiver"
            "caller" "callee" "from" "to" "from-petname"
            "offer" "offers" "offer-id" "offer-hash" "pending-offers" "pending-offers-count"
            "outbound-rendezvous" "pending-rendezvous" "pending-rendezvous-count" "pending-rendezvous-accepts"
            "offers-approved" "offers-denied" "last-denied-reason"
            "service-offers" "service-id" "service-types" "rendezvous-policy" "auto-accept" "auto-accept?" "min-burn"
            "allowlist" "home-node" "home-nodes" "home-set"
            "inbox" "inbox-count" "outbox" "chat-history" "messages" "messages-exchanged" "messages-received" "last-message"
            "msg-payload" "gossip-env" "message-id" "payload" "payload-hex" "frame-type" "nonce" "ciphertext" "sealed-frame"
            "burned-ech" "total-burned-ech" "alice-burned" "bob-burned" "vouchers" "vouchers-count" "voucher-id"
            "escrows" "escrows-count" "escrow-id" "deliverable-hash" "puzzle-hash" "last-transfer-hash"
            "settled-epoch" "net-amount" "settlement-mode" "take-amount" "take-burned"
            "refund-amount" "refund-reason" "payer-signature" "preimage" "deliverable"
            "release-submitted" "refund-submitted" "settled-escrow-ids" "settled-escrow-order" "canonical-escrows"
            "payer-petname" "receiver-petname" "recipient-petname" "caller-petname" "callee-petname"
            "chain-state-snapshots" "max-outbox-size" "ufrag" "spent" "delivery-ack" "header"
            "initial-text" "topic" "cumulative-debit" "selected-suite" "ack-seq" "seen-seqs"
            "receipt-id" "nickname" "mailbox" "pop-signature" "directory-signature" "rotation-signature"
            "responsive?" "latency-ms" "price-max" "subnets" "dac-001"
            "local-accounting" "accounting" "scope" "scopes" "permissions" "max-spend" "max-spend-per-epoch"
            "dac" "dac-id" "dac-spend" "active-dac" "active-dac-id" "revoked-dacs" "revoked-dacs-count" "revoked-dac-ids"
            "revocation" "revocation-reason" "denial-reason" "reason"
            "agent" "agents" "agent-id" "supervised-agents" "supervised-agents-count" "supervised-agent-revoked"
            "activity-log" "activity-count" "team-call-subnet" "topic-name" "ai-inference"
            "directory-cache" "directory-cache-count" "bootstrap" "signature"
            "trusted-dac-anchors" "broadcast-seq" "broadcast-seen" "broadcast-inbox" "broadcast?"
            "relay-since-seq" "relay-since-broadcast-seq" "ack-broadcast-seq" "auto-relay-fallback" "auto-relay-fallback?"
            "p2p-relayed" "broadcast-duplicates-dropped" "broadcast-rejected" "msg-id"
            "p2p" "p2p-meta" "zero-burn?" "zero-burn" "candidates" "local-candidates" "remote-candidates"
            "local-transport" "remote-transport" "local-ice-ufrag" "remote-ice-ufrag"
            "local-fingerprint" "remote-fingerprint" "dtls-fingerprint"
            "preferred-transport" "preferred-candidates" "p2p-answer-candidate-self-filter-fallback"
            "early-sealed-messages" "early-sealed-message-buffered"
            "p2p-signaling-rejected" "p2p-dial-failed" "p2p-answer-empty-candidates" "signal-seq" "local-signal-seq" "remote-offer-seq" "remote-answer-seq"
            "p2p-direct?" "p2p-broadcast?" "p2p-peer" "p2p-session-id" "p2p-dial"
            "domain-a" "domain-a-verified?" "domain-b" "domain-b-verified?"
            "advertisement-verified?" "inter-subnet-routed?" "subnet-mismatch-dropped" "unroutable-dropped"
            "autonomous" "autonomous?" "autonomous-off?" "economy-enabled" "economy-enabled?"
            "light-state" "account" "accounts" "identity" "recovery-source"
            "fido-strength" "fido-authenticator" "fido-security" "strength" "score" "verification-status"
            "warning" "yubico-enrollment" "aaguid" "up?" "uv?" "be?" "bs?" "at?" "ed?" "flags" "sign-count"
            "rp-id-hash-hex" "strength-hint" "fmt" "att-stmt"
            "vendor" "user-verification-details" "attestation-types" "certification-level"
            "trust-boundary" "origin-scoping" "rp" "rp-id" "rp-name" "user" "user-id" "username" "display-name" "email"
            "challenge" "alg"
            "user-verification" "attestation" "extensions"
            "extractable" "extractable?" "usages" "algorithm" "named-curve" "hash" "length"
            "val" "value" "id" "ids" "item" "items" "list" "vec" "set" "map" "data" "meta"
            "config" "options" "settings" "profile" "result" "results" "response" "effect" "effects" "event" "events" "cmd" "command"
            "nested" "nested-map" "nested-vec" "nested-set" "nested-list" "child" "children" "parent" "root" "leaf" "branch"
            "level" "depth" "size" "width" "height" "offset" "limit" "page" "cursor" "tag" "tags" "flag"
            "enabled" "enabled?" "active" "active?" "verified" "verified?" "valid" "valid?" "open" "closed" "idle" "dialing"
            "mesh-connected" "connected-nodes" "demo" "stale-generation-ignored" "in-memory?" "bytes-stored"
            "hardware-locked" "hardware-locked?"
            "sess-1" "sess-2" "axiom" "nexus" "alice" "bob" "carol"
            "peer-alice" "peer-bob" "peer-carol" "node-alice" "node-bob" "node-carol"
            "browser-alice" "browser-bob" "browser-carol" "rt-node" "browser-test" "browser-guard-test" "test-peer" "test-subnet" "global"
            "sub-agent-alpha" "worker-node-1" "off-demo-1" "core-devs"
            "storage-blobs" "storage-pointers" "storage-min-seqs"
            "capabilities" "capability-blobs"
            "puzzle-source" "solution" "conditions"
            "cid" "mime" "bytes" "target" "authority" "leader-term" "proof"
            "provider" "price-echo" "target-cid" "capability-id" "capability-type"
            "replication-rejected"
            "governance" "governance-replication-rejected" "lab-subnets" "subnet-anchors"
            "blob-store" "blobs" "pointers" "bips" "bounties" "circles" "circle-responses"
            "regression-vectors" "subnet-regression-vectors" "scheduled-upgrades" "activated-upgrades" "subnet-policies"
            "entries" "hot-bytes" "committed-bytes" "unpinned-bytes" "access-seq" "max-hot-bytes" "max-unpinned-bytes"
            "evicted-hot" "evicted-unpinned" "cache-misses" "cid-mismatch" "dangling-pointers"
            "builders-stewards" "mesh-validators" "anchor-agent-users"
            "invalid-lab-subnet-rejected" "bip-admission-rejected" "sybil-bounty-claim-rejected"
            "bounty-quorum-invalid" "unsubstantiated-objection-ignored" "paramount-objection-recorded" "unauthorized-circle-member"
            "network-uri" "network-replay-rejected"
            "subscribed-subnets" "offer-nonce"
            "raw-public-hex" "stale-browser-bundle"
            "petname-meta" "voice-id" "color" "event-listener-errors"
            ;; BIP-020 Pillar 1-3 bounded delivery telemetry
            "delivery-telemetry" "ring-buffer" "ring-buffer-count" "ring-buffer-max"
            "sent" "acked" "unacked-aged" "unacked-age-threshold-ms"
            "evicted-by-reason" "retries-exhausted" "epoch-skew" "session-not-open"
            "mesh-disconnected" "capacity-overflow" "expired"
            "received-but-not-emitted" "cursor-skip" "subnet-mismatch" "session-mismatch"
            "event-type-mismatch" "min-seq-filter" "min-broadcast-seq-filter" "after-ts-filter"
            "duplicate-replay" "queue-overflow" "foreign-unicast" "watcher-closed" "admission-drop"
            "fanout" "mesh-submitted" "p2p-direct" "peers-targeted" "mesh-peers-targeted"
            "p2p-peers-targeted" "mesh-submit-failed" "route"
            "broadcast-seen-order" "relay-cursors" "event-history"
            "broadcast-gap-detected" "foreign-unicast-dropped" "events-out-mismatch"
            ;; BIP-018 blob-store persistence keys
            "blob-hot-evicted" "max-pinned-app-bytes" "max-hot-blob-bytes"
            "hot-evict-low-water-ratio" "scan-resistant-admission?" "pinned-cids"
            "pinned-app-bytes" "pinned-app-cap-exceeded" "blob-stored-cold"
            ;; v0.23.22 client hotfix diagnostic keys
            "subnet-id-startup-override" "ctl-socket-error"
            ;; BIP-021 non-liveness persisted keys
            "rekey-required?" "rekey-required" "reoffer-recommended?" "reoffer-recommended"
            "tx-tainted?" "tx-tainted" "auto-sync-last-error" "rx-ciphertext-hashes" "ciphertext-sha256"
            "subnet-id-reconciled" "cross-network-subnet-switch-blocked"
            "broadcast-malformed" "broadcast-sig-invalid" "broadcast-dac-missing" "broadcast-dac-invalid"
            "broadcast-sig-invalid-queue-throttled" "dac-required-missing"
            "session-replay-detected" "session-stale-seq-detected" "session-rx-gap-detected"
            "session-tx-seq-rollback-detected" "session-tx-seq-rollback-evicted" "session-ack-invalid"
            "rollback-collision" "auto-update-mesh-fallback" "update-poll-suppressed"
            "keystore-security-tier" "backup-seq" "backup-last-cid" "backup-path"
            "petname-tombstones" "artifact-tombstones" "session-high-water"
            "quarantined?" "quarantine-reason"
            "session-rollback-quarantined" "session-quarantined" "backup-publish-failed"
            ;; Wire-first RPC fallback diagnostics & directory/behavior metadata
            "statusz-http-fallback" "chain-state-http-fallback"
            "last-statusz-fallback" "target-peer-id" "cause"
            "trusted-directory-pubkeys" "behavior-cid"
            ;; BIP-047 PQC identity & enforcement policy keys
            "principal-id" "sig-alg" "require-pqc?" "require-pqc-identity?" "pqc-suite-required-rejected"
            ;; ARTIFACT-DATALOG-QUERY live multi-actor tracker fold monotonic high-water seqs
            "tracker-actor-high-water-seqs"
            ;; BIP B Phase 1b public KEM identity & encrypted broadcast metadata
            "kem-keys" "kem-seq" "kem-alg" "x25519-pub" "mlkem768-ek" "encrypted" "encrypted?"
            "keybox-known-epochs" "min-key-epoch"
            ;; lumen-0173: Browser Storage-RPC Spend-DAC voucher persistence
            "spend-dacs" "faucet-spend-dacs" "vault-spend-dacs"
            "allowed-ops" "expiry-epoch" "cap" "holder" "issuer" "revoked?"
            "storage-voucher-auto-provision-skipped"
            ;; BIP-052 Wave 2 (Lumen L1): Stage-2 gate receipt fields persisted unstripped
            "simulation?" "signers" "signatures" "config-cid" "rollback-target-cid"
            ;; BIP-050 Wave 2 (W2.5/W2.6, Vector 1284 L1): Non-secret Mode B floors, archival receipts & witness buckets
            "mode-b-floors" "known-head-floors" "pointer-floor" "floor-epoch"
            "release-generation" "recovered-from-gen"
            "archival-entitlement-receipts" "pending-archival-keybox-refetches"
            "bundle-cid" "seen-witness-buckets" "witness-epoch" "merkle-root"
            "grant-revocations" "by-grant-id" "revoked-ids"}
          test-map (into {}
                         (concat (map (fn [k] [k "SENSITIVE"]) all-forbidden-keys)
                                 (map (fn [k] [k "UNLISTED"]) unlisted-keys)
                                 (map (fn [k] [k "SCHEMA-OK"]) independent-allowed-schema)))
          sanitized (browser/sanitize-state-for-persistence test-map)
          survivors (remove independent-allowed-schema (keys sanitized))
          false-positives (remove #(contains? sanitized %) independent-allowed-schema)]
      (is (= independent-allowed-schema browser/allowed-persistence-keys))
      (is (every? #(and (browser/allowed-persistence-key? %)
                        (not (browser/forbidden-persistence-key? %)))
                  browser/allowed-persistence-keys))
      (is (every? #(false? (browser/allowed-persistence-key? %)) all-forbidden-keys))
      (is (every? #(false? (browser/allowed-persistence-key? %)) unlisted-keys))
      (is (empty? survivors))
      (is (empty? false-positives))
      ;; R9-L1: 2-tuple [string int] branch requires first element to satisfy allowed-persistence-key?
      (is (false? (browser/allowed-persistence-key? ["kennwort" 5])))
      (is (false? (browser/allowed-persistence-key? ["passw0rd" 5])))
      (is (false? (browser/allowed-persistence-key? ["mot-de-passe" 5])))
      (is (false? (browser/allowed-persistence-key? ["private-key" 5])))
      (is (true? (browser/allowed-persistence-key? ["node1" 42])))
      (is (true? (browser/allowed-persistence-key? ["dac-001" 42]))))

    (testing "R8-M2, R9-M1, R9-L3: Real-state roundtrip preserves all 35 init-light-state keys, locked/released/refunded escrows from state-machine, sessions, replay-window, outbox, voucher-seqs, and init-anchor-state while stripping secrets"
      (let [pub1 "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
            pub2 "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
            sid "91e4541f458367db92b629c77a07633d4110889590ea707f1c3f740d44eefb68"
            esc-id-locked "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            esc-id-released "a1b2c3d498fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b856"
            esc-id-refunded "f5e6d7c898fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b857"
            deliv-hash "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
            ;; R9-M1 & R9-L3: Construct locked, released, and refunded escrows using real state-machine reducer
            sm0 {:epoch 40
                 :ledger {pub1 {:balance 10000 :seq 0 :deps []}
                          pub2 {:balance 1000 :seq 0 :deps []}}}
            sm1 (:state (state-machine/handle-event sm0 {:type :lock-intent
                                                         :escrow-id esc-id-locked
                                                         :payer pub1
                                                         :receiver pub2
                                                         :amount 500
                                                         :deliverable-hash deliv-hash
                                                         :created-epoch 40
                                                         :expires-epoch 60
                                                         :sender pub1}))
            sm2 (:state (state-machine/handle-event sm1 {:type :lock-intent
                                                         :escrow-id esc-id-released
                                                         :payer pub1
                                                         :receiver pub2
                                                         :amount 1000
                                                         :deliverable-hash deliv-hash
                                                         :created-epoch 40
                                                         :expires-epoch 60
                                                         :sender pub1}))
            sm3 (:state (state-machine/handle-event sm2 {:type :release-intent
                                                         :escrow-id esc-id-released
                                                         :epoch 42
                                                         :sender pub1}))
            sm4 (:state (state-machine/handle-event sm3 {:type :lock-intent
                                                         :escrow-id esc-id-refunded
                                                         :payer pub1
                                                         :receiver pub2
                                                         :amount 800
                                                         :deliverable-hash deliv-hash
                                                         :created-epoch 40
                                                         :expires-epoch 45
                                                         :sender pub1}))
            sm5 (:state (state-machine/handle-event sm4 {:type :refund-intent
                                                         :escrow-id esc-id-refunded
                                                         :epoch 46
                                                         :sender pub2}))
            locked-escrow (assoc (get-in sm5 [:escrows esc-id-locked]) :finalized-epoch nil :subnet-id "global")
            released-escrow (get-in sm5 [:escrows esc-id-released])
            refunded-escrow (get-in sm5 [:escrows esc-id-refunded])
            base-light (hub-pers/init-light-state {:pubkey-hex pub1}
                                                  {:economy-enabled? true
                                                   :burn-floor 100
                                                   :autonomous? false})
            populated-light (assoc base-light
                                   :epoch 42
                                   :epoch-initialized? true
                                   :account {:balance 9500 :spendable 9000}
                                   :dac-spend {["dac-001" 42] 500
                                               sid {:epoch 42 :spent 500}}
                                   :home-set {:nodes ["node1" "node2" "node3"] :price 10 :signature "sig-hex"}
                                   :ice-creds {"node1" {:ice-ufrag "1ec0ae74" :ice-pwd "SECRET-ICE-PWD"}}
                                   :transfer-seq 7
                                   :intent-seq 3
                                   :voucher-seqs {["node1" 42] 2
                                                  [sid 42] 1}
                                   :last-transfer-hash deliv-hash
                                   :outbound-rendezvous {sid {:peer pub2 :price 10 :burn 100 :epoch 42
                                                              :caller-x25519-priv "SECRET-CALLER-X25519"}}
                                   :pending-rendezvous-accepts [sid]
                                   :escrows {esc-id-locked locked-escrow
                                             esc-id-released released-escrow
                                             esc-id-refunded refunded-escrow}
                                   :sessions {sid {:peer pub2
                                                   :role :caller
                                                   :status :open
                                                   :suite "suite-v1-aes256gcm"
                                                   :tx-seq 12
                                                   :acked-seq 11
                                                   :rx-high-seq 9
                                                   :contiguous-rx-seq 9
                                                   :replay-window {:highest-seq 9
                                                                   :seen #{8 9}
                                                                   :window-size 64}
                                                   :outbox {12 {:seq 12
                                                                :burn 100
                                                                :msg-payload {:protocol-version 1
                                                                              :suite "suite-v1-aes256gcm"
                                                                              :seq 12
                                                                              :nonce "000102030405060708090a0b"
                                                                              :ciphertext "deadbeef"}
                                                                :gossip-env {:type :gossip-message
                                                                             :frame-type :session-message
                                                                             :message-id "msg-12"
                                                                             :burn-amount 100
                                                                             :payload "cafebabe"
                                                                             :payload-hex "cafebabe"}}}
                                                   :outbox-order [12]
                                                   :replays-deduped 1
                                                   :outbox-evicted 0
                                                   :subnet-id "global"
                                                   :ephemeral-priv "SECRET-EPH-PRIV"
                                                   :caller-x25519-priv "SECRET-CALLER-PRIV"
                                                   :callee-x25519-priv "SECRET-CALLEE-PRIV"
                                                   :shared-secret "SECRET-SHARED"
                                                   :session-keys {:tx "SECRET-TX" :rx "SECRET-RX"}}})
            sanitized-light (browser/sanitize-state-for-persistence populated-light)
            base-anchor (hub-dispatch/init-anchor-state {:pubkey pub1} {:privkey-bytes "SECRET-ANCHOR-PRIV"})
            sanitized-anchor (browser/sanitize-state-for-persistence base-anchor)
            base-conn (browser/initial-conn-state {:peer-id "node1" :subnet-id "global"})
            sanitized-conn (browser/sanitize-state-for-persistence base-conn)
            ;; R9-L3: Recursively collect all keys from real code-constructed state shapes
            collect-keys (fn collect-keys [x]
                           (cond
                             (map? x) (into (set (keys x)) (mapcat collect-keys (vals x)))
                             (coll? x) (into #{} (mapcat collect-keys x))
                             :else #{}))
            intentional-drops #{:privkey-bytes :caller-x25519-priv :callee-x25519-priv :ephemeral-priv
                                :tx-key :rx-key :shared-secret :session-keys :tx :rx :ice-pwd :pwd
                                :session-id :channel :transport :last-error :metadata
                                :ice-disconnects :ice-reconnects :last-ice-state :last-connection-state
                                :close-count :dial-failures :event-seq :recent-events}
            real-code-keys (disj (into #{} (concat (collect-keys (dissoc base-light :read-index))
                                                   (collect-keys (dissoc populated-light :read-index))
                                                   (collect-keys (dissoc base-anchor :read-index))
                                                   (collect-keys base-conn)
                                                   (collect-keys (:escrows sm5))))
                                 :privkey-bytes :caller-x25519-priv :callee-x25519-priv :ephemeral-priv
                                 :tx-key :rx-key :shared-secret :session-keys :tx :rx :ice-pwd :pwd
                                 :session-id :channel :transport :last-error :metadata
                                 :ice-disconnects :ice-reconnects :last-ice-state :last-connection-state
                                 :close-count :dial-failures :event-seq :recent-events)
            loaded-light (atom nil)
            pqc-pid "echp1xme8p24m3rr4j7ezpqx85qdpl68ehm48jpyp7vy0jgpxahkvx9tsea4m8q"
            pqc-light (-> (hub-pers/init-light-state {:pubkey-hex pub1 :principal-id pqc-pid :sig-alg :mldsa65}
                                                     {:economy-enabled? true
                                                      :require-pqc? true
                                                      :require-pqc-identity? true})
                          (assoc :privkey-bytes "SECRET-ED"
                                 :diagnostics {:pqc-suite-required-rejected 2}))
            pqc-sanitized (browser/sanitize-state-for-persistence pqc-light)]
        (browser/persist-state! populated-light nil)
        (browser/load-persisted-state (fn [_err st] (reset! loaded-light st)))
        ;; R9-L3: Every non-secret persistent key produced by real state constructors and reducers is allowed
        (is (every? browser/allowed-persistence-key? real-code-keys)
            (str "Disallowed real-code keys: " (pr-str (remove browser/allowed-persistence-key? real-code-keys))))
        (is (every? intentional-drops
                    (remove browser/allowed-persistence-key?
                            (concat (collect-keys (dissoc base-light :read-index))
                                    (collect-keys (dissoc populated-light :read-index))
                                    (collect-keys (dissoc base-anchor :read-index))
                                    (collect-keys base-conn)))))
        ;; BIP-034 §2: derived :read-index is stripped by state-root on persistence
        (is (not (contains? sanitized-light :read-index)))
        (is (not (contains? @loaded-light :read-index)))
        ;; BIP-047: PQC identity & policy keys survive persistence while secrets strip cleanly
        (is (= pqc-pid (:principal-id pqc-sanitized)))
        (is (= :mldsa65 (:sig-alg pqc-sanitized)))
        (is (true? (:require-pqc? pqc-sanitized)))
        (is (true? (:require-pqc-identity? pqc-sanitized)))
        (is (= 2 (get-in pqc-sanitized [:diagnostics :pqc-suite-required-rejected])))
        (is (not (contains? pqc-sanitized :privkey-bytes)))
        ;; All 58 top-level init-light-state keys (57 persistent + stripped :read-index) and all non-secret anchor/conn keys survive
        (is (= 58 (count (keys base-light))))
        (is (= (disj (set (keys base-light)) :read-index) (set (keys sanitized-light))))
        (is (= (disj (set (keys base-light)) :read-index) (set (keys @loaded-light))))
        (is (= (disj (set (keys base-anchor)) :privkey-bytes :read-index)
               (set (keys sanitized-anchor))))
        (is (= (disj (set (keys base-conn)) :channel :transport)
               (set (keys sanitized-conn))))
        ;; Non-secret nested structures survive intact
        (is (= {["dac-001" 42] 500
                sid {:epoch 42 :spent 500}}
               (:dac-spend @loaded-light)))
        (is (= {:nodes ["node1" "node2" "node3"] :price 10 :signature "sig-hex"} (:home-set @loaded-light)))
        (is (= {"node1" {:ice-ufrag "1ec0ae74"}} (:ice-creds @loaded-light)))
        (is (= 7 (:transfer-seq @loaded-light)))
        (is (= 3 (:intent-seq @loaded-light)))
        (is (= {["node1" 42] 2
                [sid 42] 1}
               (:voucher-seqs @loaded-light)))
        (is (= deliv-hash (:last-transfer-hash @loaded-light)))
        (is (= [sid] (:pending-rendezvous-accepts @loaded-light)))
        (is (= {:peer pub2 :price 10 :burn 100 :epoch 42}
               (get-in @loaded-light [:outbound-rendezvous sid])))
        ;; R9-M1: Locked, settled (:released), and refunded (:refunded) escrows survive with all fields intact
        (is (= :locked (:status locked-escrow)))
        (is (= :released (:status released-escrow)))
        (is (= 42 (:settled-epoch released-escrow)))
        (is (pos? (:take-amount released-escrow)))
        (is (pos? (:net-amount released-escrow)))
        (is (= :payer-authorized (:settlement-mode released-escrow)))
        (is (= :refunded (:status refunded-escrow)))
        (is (= 46 (:settled-epoch refunded-escrow)))
        (is (= 800 (:refund-amount refunded-escrow)))
        (is (= :receiver-voluntary (:refund-reason refunded-escrow)))
        (is (= locked-escrow (get-in @loaded-light [:escrows esc-id-locked])))
        (is (= released-escrow (get-in @loaded-light [:escrows esc-id-released])))
        (is (= refunded-escrow (get-in @loaded-light [:escrows esc-id-refunded])))
        ;; Session record preserves replay-window, contiguous-rx-seq, outbox-order, and outbox while stripping secrets
        (let [sess (get-in @loaded-light [:sessions sid])]
          (is (= pub2 (:peer sess)))
          (is (= :caller (:role sess)))
          (is (= :open (:status sess)))
          (is (= 12 (:tx-seq sess)))
          (is (= 11 (:acked-seq sess)))
          (is (= 9 (:rx-high-seq sess)))
          (is (= 9 (:contiguous-rx-seq sess)))
          (is (= {:highest-seq 9 :seen #{8 9} :window-size 64} (:replay-window sess)))
          (is (= [12] (:outbox-order sess)))
          (is (= (get-in populated-light [:sessions sid :outbox 12])
                 (get-in sess [:outbox 12])))
          (is (nil? (:ephemeral-priv sess)))
          (is (nil? (:caller-x25519-priv sess)))
          (is (nil? (:callee-x25519-priv sess)))
          (is (nil? (:shared-secret sess)))
          (is (nil? (:session-keys sess))))))

    (let [roundtrip-input {:peer-id "rt-node"
                           :x25519-pubkey "PUB-X25519-OK"
                           :x25519Pubkey "PUB-X25519-CAMEL-OK"
                           :public-key "PUB-ED25519-OK"
                           :key-count 2
                           :api-key-id "API-KEY-ID-OK"
                           :key-rotation "ROTATION-OK"
                           :privateKeyBytes "LEAK-1"
                           :x25519Privkey "LEAK-2"
                           :x25519-private-key "LEAK-3"
                           :api-key "LEAK-4"
                           :jwt "LEAK-5"
                           :access-token "LEAK-6"
                           :session-token "LEAK-7"
                           :passcode "LEAK-8"
                           :kek "LEAK-9"
                           :recovery-code "LEAK-10"
                           :session-id "LEAK-11"
                           :walletkey "LEAK-12"
                           :session-handle "LEAK-13"
                           :entropy "LEAK-14"
                           :xprv "LEAK-15"
                           :tprv "LEAK-16"
                           :wif "LEAK-17"
                           :recovery-phrase "LEAK-18"
                           :backup-phrase "LEAK-19"
                           :recovery-words "LEAK-20"
                           :pk "LEAK-21"
                           :pw "LEAK-22"
                           :pass "LEAK-23"
                           :pepper "LEAK-24"
                           :derivation-path "LEAK-25"
                           :pkcs8 "LEAK-26"
                           :pkcs12 "LEAK-27"
                           :password-hint "LEAK-28"
                           :refresh-code "LEAK-29"
                           :email-code "LEAK-30"
                           :private-key-id "LEAK-31"
                           :secret-key-id "LEAK-32"
                           :passkey-rotation "LEAK-33"
                           :key-backup "LEAK-34"
                           :otpauth-url "LEAK-35"
                           :session-ticket "LEAK-36"
                           :puk "LEAK-37"
                           :service-account-json "LEAK-38"
                           :dotenv "LEAK-39"
                           :brainwallet "LEAK-40"
                           :recovery-sentence "LEAK-41"
                           :backup-file "LEAK-42"
                           :nested {:privateKeyBytes "LEAK-43"
                                    :x25519Privkey "LEAK-44"
                                    :api-token "LEAK-45"
                                    :session-handle "LEAK-46"
                                    :refresh-code "LEAK-47"
                                    :key-backup "LEAK-48"
                                    :private-key-id "LEAK-49"
                                    :otpauth-url "LEAK-50"
                                    :x25519-pubkey "NESTED-PUB-OK"
                                    :safe-val 99}}
          loaded-atom (atom nil)]
      (browser/persist-state! roundtrip-input nil)
      (browser/load-persisted-state (fn [_err st] (reset! loaded-atom st)))
      (is (= {:peer-id "rt-node"
              :x25519-pubkey "PUB-X25519-OK"
              :x25519Pubkey "PUB-X25519-CAMEL-OK"
              :public-key "PUB-ED25519-OK"
              :key-count 2
              :api-key-id "API-KEY-ID-OK"
              :key-rotation "ROTATION-OK"
              :nested {:x25519-pubkey "NESTED-PUB-OK"
                       :safe-val 99}}
             @loaded-atom)))))

#?(:cljs
   (deftest browser-main-accept-offer-and-send-sealed-message-guards-test
     (testing "accept-offer and send-sealed-message nil/blank/1-arity/fallback argument guards and happy path (R5-L1, R6-L6)"
       (let [node-atom (browser-main/init-node {:peer-id "browser-guard-test"})
             caller-kp (crypto/generate-keypair)
             caller-x (sealed/generate-x25519-keypair)
             caller-pub-hex (fressian/bytes->hex (:public-key caller-kp))
             offer-hash "offer-hash-r5-l1"
             sig-hex (fressian/bytes->hex (crypto/sign (:private-key caller-kp)
                                                       (fressian/utf8->bytes offer-hash)))
             valid-offer {:caller-pubkey caller-pub-hex
                          :caller-x25519 (fressian/bytes->hex (:public-key caller-x))
                          :offer-hash offer-hash
                          :signature sig-hex
                          :burn 100}
             r-nil-1 (js->clj (browser-main/accept-offer nil) :keywordize-keys true)
             r-nil-2 (js->clj (browser-main/accept-offer node-atom nil) :keywordize-keys true)
             r-send-1-arity (js->clj (browser-main/send-sealed-message caller-pub-hex) :keywordize-keys true)
             r-send-nil-peer-1 (js->clj (browser-main/send-sealed-message nil "hi") :keywordize-keys true)
             r-send-nil-peer-2 (js->clj (browser-main/send-sealed-message node-atom nil "hi") :keywordize-keys true)
             r-send-blank-peer-1 (js->clj (browser-main/send-sealed-message "" "hi") :keywordize-keys true)
             r-send-blank-peer-2 (js->clj (browser-main/send-sealed-message node-atom "   " "hi") :keywordize-keys true)
             r-send-nil-msg-1 (js->clj (browser-main/send-sealed-message caller-pub-hex nil) :keywordize-keys true)
             r-send-nil-msg-2 (js->clj (browser-main/send-sealed-message node-atom caller-pub-hex nil) :keywordize-keys true)
             r-send-no-sess (js->clj (browser-main/send-sealed-message node-atom caller-pub-hex "hi") :keywordize-keys true)
             r-send-empty-no-sess (js->clj (browser-main/send-sealed-message nil caller-pub-hex "") :keywordize-keys true)]
         (is (= {:ok false :accepted false :error "invalid-offer"} r-nil-1))
         (is (= {:ok false :accepted false :error "invalid-offer"} r-nil-2))
         (is (= {:ok false :sent false :error "invalid-message"} r-send-1-arity))
         (is (= {:ok false :sent false :error "invalid-peer"} r-send-nil-peer-1))
         (is (= {:ok false :sent false :error "invalid-peer"} r-send-nil-peer-2))
         (is (= {:ok false :sent false :error "invalid-peer"} r-send-blank-peer-1))
         (is (= {:ok false :sent false :error "invalid-peer"} r-send-blank-peer-2))
         (is (= {:ok false :sent false :error "invalid-message"} r-send-nil-msg-1))
         (is (= {:ok false :sent false :error "invalid-message"} r-send-nil-msg-2))
         (is (= {:ok false :sent false :error "no-open-session"} r-send-no-sess))
         (is (= {:ok false :sent false :error "no-open-session"} r-send-empty-no-sess))
         (is (empty? (:sessions @node-atom)))
         (is (empty? (:outbox @node-atom)))
         (let [r-acc (js->clj (browser-main/accept-offer nil valid-offer) :keywordize-keys true)
               ;; BIP-020 dead-mesh honesty: sending with 0 open channels fails loudly
               r-send-dead (js->clj (browser-main/send-sealed-message nil caller-pub-hex "dead-mesh") :keywordize-keys true)
               _ (swap! node-atom assoc-in [:active-channels "node1"] #js {:readyState "open" :send (fn [_] nil)})
               r-send-ok-1 (js->clj (browser-main/send-sealed-message nil caller-pub-hex "hello-r5") :keywordize-keys true)
               r-send-ok-2 (js->clj (browser-main/send-sealed-message caller-pub-hex "") :keywordize-keys true)]
           (is (true? (:ok r-acc)))
           (is (true? (:accepted r-acc)))
           (is (false? (:ok r-send-dead)))
           (is (false? (:sent r-send-dead)))
           (is (true? (:ok r-send-ok-1)))
           (is (true? (:sent r-send-ok-1)))
           (is (= 2 (:seq r-send-ok-1)))
           (is (true? (:ok r-send-ok-2)))
           (is (true? (:sent r-send-ok-2)))
           (is (= 3 (:seq r-send-ok-2))))))))

#?(:cljs
   (deftest browser-refresh-identity-continuity-and-no-private-key-persistence-test
     (testing "H-5 & A-5: Browser refresh preserves public identity (pubkey & ech1 address) without Frankenstein keypair state and never persists private keys"
       (reset! browser/*in-memory-idb-store* {})
       (let [node1 (browser-main/init-node {:peer-id "refresh-node-1" :persist? true})
             _dash1 (browser-main/init-anchor {:pubkey (get-in @node1 [:light-state :pubkey])})
             status1 (js->clj (browser-main/get-status node1) :keywordize-keys true)
             orig-pub (:pubkey status1)
             orig-addr (get-in (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)
                               [:identity :address])
             ;; Verify A-5: raw persisted state in IDB has zero private keys
             raw-stored-bytes (get @browser/*in-memory-idb-store* "light-node-state")
             decoded-stored (fressian/decode-wire raw-stored-bytes)]
         (is (string? orig-pub))
         (is (str/starts-with? (str orig-addr) "ech1"))
         (is (nil? (:keypair decoded-stored)))
         (is (nil? (:x25519 decoded-stored)))
         (is (nil? (get-in decoded-stored [:light-state :private-key])))
         ;; Simulate browser refresh: a new page load calls init-node + init-anchor, then restores from IndexedDB
         (let [node2 (browser-main/init-node {:peer-id "refresh-node-2"})
               _dash2 (browser-main/init-anchor)
               _ (browser-main/restore-from-indexed-db! node2)
               status2 (js->clj (browser-main/get-status node2) :keywordize-keys true)
               dash2-after (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)]
           ;; Public identity (pubkey + ech1 address) must match original identity across refresh
           (is (= orig-pub (:pubkey status2)))
           (is (= orig-pub (get-in @node2 [:light-state :pubkey])))
           (is (= orig-pub (get-in dash2-after [:identity :anchor-pubkey])))
           (is (= orig-addr (get-in dash2-after [:identity :address])))
           ;; No Frankenstein state: private-key is nil until hardware recovery
           (is (nil? (get-in @node2 [:keypair :private-key])))
           (is (true? (:hardwareLocked status2)))
           ;; Signing operations fail closed with hardware-unlock-required until unlocked
           (swap! node2 assoc-in [:conn :phase] :open)
           (let [offer-locked (js->clj (browser-main/open-channel node2 "axiom" 10 100) :keywordize-keys true)]
             (is (false? (:ok offer-locked)))
             (is (= "hardware-unlock-required" (:error offer-locked))))
           ;; Unlock via YubiKey seed recovery -> updates identity, unlocks signing, and persists new public identity
           (let [hw-seed (fressian/hex->bytes "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
                 rec-res (js->clj (browser-main/recover-from-yubikey hw-seed) :keywordize-keys true)
                 hw-pub (:public-hex rec-res)
                 hw-addr (:address rec-res)
                 ;; Simulate another browser refresh after hardware enrollment
                 node3 (browser-main/init-node {:peer-id "refresh-node-3"})
                 _ (browser-main/init-anchor)
                 restored-cb-val (atom nil)
                 _ (browser-main/restore-from-indexed-db! node3 (fn [_err r] (reset! restored-cb-val r)))
                 status3 (js->clj (browser-main/get-status node3) :keywordize-keys true)
                 dash3 (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)
                 stored-after-hw (fressian/decode-wire (get @browser/*in-memory-idb-store* "light-node-state"))]
             (is (true? (:ok rec-res)))
             (is (= hw-pub (:pubkey status3)))
             (is (= hw-addr (get-in dash3 [:identity :address])))
             (is (= hw-pub (:pubkey @restored-cb-val)))
             (is (= hw-addr (:address @restored-cb-val)))
             (is (true? (:hardwareLocked @restored-cb-val)))
             (is (fn? (.-loadStateFromIndexedDB browser-main/api)))
             (is (fn? (.-loadStateFromIndexedDb browser-main/api)))
             (is (nil? (:keypair stored-after-hw)))
             (is (nil? (:x25519 stored-after-hw)))))))))

#?(:cljs
   (deftest browser-live-fixes-dashboard-balance-ghost-sessions-and-send-message-test
     (testing "Live testing fixes: dashboard balance sync, ghost session pruning on reload, multi-session resolution in send-message, incoming chat peer label, and max-epoch-skew"
       (reset! browser/*in-memory-idb-store* {})
       (let [node (browser-main/init-node {:peer-id "browser-test"})
             _ (browser-main/init-anchor {:pubkey (get-in @node [:light-state :pubkey])})
             peer-kp (crypto/generate-keypair)
             peer-pub (fressian/bytes->hex (:public-key peer-kp))
             peer-priv (:private-key peer-kp)
             my-pub (get-in @node [:light-state :pubkey])
             _my-priv (get-in @node [:keypair :private-key])]
         ;; 1. init-node sets :max-epoch-skew 15 on :light-state
         (is (= 15 (get-in @node [:light-state :max-epoch-skew])))
         ;; 2. get-anchor-dashboard syncs :balance and :burned-ech from active-node-atom's :light-state
         (swap! node #(-> %
                          (assoc-in [:light-state :account :balance] 99000)
                          (assoc-in [:light-state :account :spendable] 99000)
                          (assoc-in [:light-state :local-accounting :burned-ech] 1500)))
         (let [dash (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)]
           (is (= 99000 (get-in dash [:accounting :balance])))
           (is (= 1500 (get-in dash [:accounting :burned-ech]))))
         ;; 3. Register peer petname "nexus", create an unaccepted "offered" session AND an "open" session
         (swap! node assoc-in [:light-state :petnames "nexus"] peer-pub)
         (swap! node assoc-in [:petnames "nexus"] peer-pub)
         (swap! node assoc-in [:conn :phase] :open)
         ;; Outbound offer 1 (remains "offered")
         (let [off1 (js->clj (browser-main/open-channel node "nexus" 10 500) :keywordize-keys true)
               sid-offered (:sessionId off1)
               ;; Peer sends an inbound offer at epoch + 10 (within max-epoch-skew 15, > default 2)
               peer-st0 (-> (hub-pers/init-light-state {:pubkey-hex peer-pub}
                                                       {:subnet-id "global" :economy-enabled? false})
                            (assoc :epoch 12 :epoch-initialized? true))
               peer-off-cmd (hub-dispatch/handle-command peer-st0
                                                         {"cmd" "offer" "callee" my-pub "price" 10 "burn" 500}
                                                         peer-priv)
               offer-env (env2-h/upgrade-env (last (:net-envelopes peer-off-cmd)) peer-priv)
               sid-open (get (:response peer-off-cmd) "session_id")]
           (swap! node assoc-in [:light-state :epoch] 2)
           (swap! node assoc-in [:light-state :epoch-initialized?] true)
           (browser-main/handle-inbound-wire-envelope! node offer-env)
           ;; Inbound offer with +10 epoch skew is accepted into :pending-offers because max-epoch-skew is 15
           (is (contains? (get-in @node [:light-state :pending-offers]) sid-open))
           ;; Capture outgoing accept envelope via a mock DataChannel on node
           (let [sent-wire-atom (atom [])
                 mock-dc #js {:readyState "open"
                              :send (fn [b] (swap! sent-wire-atom conj b))}
                 _ (swap! node assoc-in [:active-channels "node1"] mock-dc)
                 acc-res (js->clj (browser-main/accept-channel-offer node sid-open) :keywordize-keys true)
                 accept-env (fressian/decode-wire (last @sent-wire-atom))]
             (is (true? (:ok acc-res)))
             (is (= "offered" (get-in @node [:light-state :sessions sid-offered :state])))
             (is (= "open" (get-in @node [:light-state :sessions sid-open :state])))
             ;; 4. send-message by petname resolves the usable "open" session even when an "offered" or second session exists
             (let [send-res (js->clj (browser-main/send-message node "nexus" "hello over open session") :keywordize-keys true)]
               (is (true? (:ok send-res)))
               (is (= 1 (:envelopesSent send-res))))
             ;; Also supports sending by explicit session-id
             (let [send-by-sid (js->clj (browser-main/send-message node sid-open "hello by explicit sid") :keywordize-keys true)]
               (is (true? (:ok send-by-sid)))
               (is (= 1 (:envelopesSent send-by-sid))))
             ;; 5. Incoming sealed message populates :peer in :chat-history from :from_petname / :from
             ;;    and duplicate gossip delivery across multiple validators is deduplicated in :chat-history
             (let [peer-st1 (:state (hub-dispatch/handle-wire-payload (:state peer-off-cmd) accept-env peer-priv))
                   peer-msg-cmd (hub-dispatch/handle-command peer-st1
                                                             {"cmd" "send" "session_id" sid-open "text" "welcome from nexus"}
                                                             peer-priv)
                   msg-env (env2-h/upgrade-env (last (:net-envelopes peer-msg-cmd)) peer-priv)]
               (browser-main/handle-inbound-wire-envelope! node msg-env)
               (let [last-chat (last (:chat-history @node))]
                 (is (= :incoming (:direction last-chat)))
                 (is (= "welcome from nexus" (:text last-chat)))
                 (is (= "nexus" (:peer last-chat)))
                 (is (= sid-open (:sessionId last-chat)))
                 (is (= 1 (:seq last-chat))))
               (let [peer-msg2-cmd (hub-dispatch/handle-command (:state peer-msg-cmd)
                                                                {"cmd" "send" "session_id" sid-open "text" "deduped-msg"}
                                                                peer-priv)
                     msg2-env (env2-h/upgrade-env (last (:net-envelopes peer-msg2-cmd)) peer-priv)
                     count-before (count (:chat-history @node))]
                 (browser-main/handle-inbound-wire-envelope! node msg2-env)
                 (browser-main/handle-inbound-wire-envelope! node msg2-env)
                 (is (= (inc count-before) (count (:chat-history @node))))
                 (let [last-chat (last (:chat-history @node))]
                   (is (= "deduped-msg" (:text last-chat)))
                   (is (= sid-open (:sessionId last-chat)))
                   (is (= 2 (:seq last-chat))))))
             ;; 6. Browser refresh (apply-restored-state!) prunes ghost sessions whose keys were stripped during persistence
             (let [sanitized (browser/sanitize-state-for-persistence @node)
                   node-reloaded (browser-main/init-node {:peer-id "browser-test"})]
               ;; Before apply-restored-state!, sanitized still has session records without :tx-key
               (is (contains? (get-in sanitized [:light-state :sessions]) sid-open))
               (is (nil? (get-in sanitized [:light-state :sessions sid-open :tx-key])))
               (browser-main/apply-restored-state! node-reloaded sanitized)
               (is (empty? (get-in @node-reloaded [:light-state :sessions])))
               (is (empty? (:sessions @node-reloaded)))
               ;; 7. Restored sequential :chat-history / :inbox are coerced to persistent vectors so new messages append at end
               (browser-main/apply-restored-state!
                node-reloaded
                (-> sanitized
                    (assoc :chat-history (list {:text "first"} {:text "second"}))
                    (assoc-in [:light-state :inbox] (list {:text "in-1"}))
                    (assoc-in [:light-state :pending-offers sid-open]
                              {:caller peer-pub :callee my-pub :price 10 :burn 500 :epoch 12})))
               (is (vector? (:chat-history @node-reloaded)))
               (is (vector? (get-in @node-reloaded [:light-state :inbox])))
               (is (= ["first" "second"] (mapv :text (:chat-history @node-reloaded))))
               ;; 8. get-anchor-dashboard syncs live :pending-offers from active-node-atom even if anchor-state-atom was re-initialized
               (browser-main/init-anchor {:pubkey my-pub})
               (let [dash-synced (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)
                     pending-ids (set (map :offer-id (:pending-offers dash-synced)))]
                 (is (contains? pending-ids sid-open))))
             ;; 9. send-message with explicit session-id resolves :peer from the session's actual counterparty petname
             ;;    even if the caller passed a stale target peer handle ("axiom") from the input field
             (let [send-mismatch (js->clj (browser-main/send-message node "axiom" "sent on nexus session" sid-open) :keywordize-keys true)
                   last-chat (last (:chat-history @node))]
               (is (true? (:ok send-mismatch)))
               (is (= "nexus" (:peer send-mismatch)))
               (is (= "nexus" (:peer last-chat)))
               (is (= sid-open (:sessionId last-chat))))))))))

(deftest sanitize-state-sequential-to-vector-test
  (testing "sanitize-state-for-persistence converts sequential/list collections into persistent vectors so conj/into appends"
    (let [input {:chat-history (list {:text "m1" :secret-key "drop"} {:text "m2"})
                 :light-state {:inbox (map identity [{:text "i1"} {:text "i2"}])}}
          sanitized (browser/sanitize-state-for-persistence input)]
      (is (vector? (:chat-history sanitized)))
      (is (vector? (get-in sanitized [:light-state :inbox])))
      (is (= ["m1" "m2" "m3"]
             (mapv :text (conj (:chat-history sanitized) {:text "m3"})))))))

(deftest prune-ghost-sessions-test
  (testing "prune-ghost-sessions strips ghost sessions and removes transient :p2p liveness per Rule 4"
    (let [sessions {"s1" {:state "open" :tx-key "k1" :peer "p1" :p2p {:phase :open :connected? true}}
                    "s2" {:state "open" :peer "p2" :p2p {:phase :open :connected? true}} ;; ghost: missing tx-key
                    "s3" {:state "offered" :ephemeral-priv "priv" :p2p {:phase :offered}}
                    "s4" {:state "offered" :p2p {:phase :offered}}} ;; ghost: missing ephemeral-priv
          pruned (browser/prune-ghost-sessions sessions)]
      (is (= #{"s1" "s3"} (set (keys pruned))))
      (is (nil? (get-in pruned ["s1" :p2p])))
      (is (nil? (get-in pruned ["s3" :p2p])))
      (is (= "k1" (get-in pruned ["s1" :tx-key])))
      (is (= "priv" (get-in pruned ["s3" :ephemeral-priv]))))))

(deftest test-format-p2p-sdp-answer-multi-candidate-and-local-safe
  (testing "format-p2p-sdp-answer emits multiple candidates and avoids .local in o= and c= lines"
    (let [dial-info {:session-id "sid-multi-cand"
                     :remote-ice-ufrag "testufrag"
                     :remote-ice-pwd "testpwd"
                     :remote-fingerprint "95:09:40:3B:04:A0:B3:F5:88:26:51:CE:C9:A9:8E:0C:A1:15:92:8F:D5:7D:4A:11:A2:6C:3C:B0:0B:AB:0C:3B"}
          cands [{:host "btec-123.local" :port 5011 :transport :udp}
                 {:host "192.168.86.36" :port 5011 :transport :udp}]
          sdp (browser/format-p2p-sdp-answer dial-info cands)]
      ;; Header lines must use non-.local IP
      (is (str/includes? sdp "o=- 123456789 2 IN IP4 192.168.86.36"))
      (is (str/includes? sdp "c=IN IP4 192.168.86.36"))
      (is (not (str/includes? sdp "c=IN IP4 btec-123.local")))
      ;; Candidate lines must preserve both hostnames/IPs
      (is (str/includes? sdp "a=candidate:1 1 UDP 2130706431 btec-123.local 5011 typ host"))
      (is (str/includes? sdp "a=candidate:2 1 UDP 2130706430 192.168.86.36 5011 typ host")))))

(deftest test-exec-browser-cli-dispatch
  (testing "exec-browser-cli dispatches light node verbs against state"
    (let [kp (crypto/generate-keypair)
          pub (fressian/bytes->hex (:public kp))
          priv (:private kp)
          identity {:public-key (:public kp) :private-key (:private kp) :pubkey-hex pub}
          initial-st (hub-pers/init-light-state identity {})]
      (testing "exec-browser-cli status"
        (let [res (browser/exec-browser-cli initial-st "status" priv)]
          (is (true? (:ok? res)))
          (is (= "status" (:verb res)))
          (is (= pub (get-in res [:response "pubkey"])))))

      (testing "exec-browser-cli storage-put and storage-get"
        (let [put-res (browser/exec-browser-cli initial-st "storage-put --subnet nexus --slot note --data 'secret-data' --seq 1 --local-only" priv)]
          (is (true? (:ok? put-res)))
          (is (= "storage-put" (:verb put-res)))
          (is (true? (get-in put-res [:response "ok"])))
          (let [st1 (:state put-res)
                get-res (browser/exec-browser-cli st1 "storage-get --subnet nexus --slot note --min-seq 1" priv)]
            (is (true? (:ok? get-res)))
            (is (= "storage-get" (:verb get-res)))
            (is (= "secret-data" (get-in get-res [:response "data"]))))))

      (testing "exec-browser-cli invalid verb fails closed with error (Rule 5)"
        (let [res (browser/exec-browser-cli initial-st "not-a-real-verb" priv)]
          (is (false? (:ok? res)))
          (is (= :invalid-verb (:error res))))))))

#?(:clj
   (deftest test-cluster-ops-subcommand-inventory
     (testing "scripts/cluster.sh declares audit and verify-e2e subcommands, E2E deploy gates, non-custody probe recipient, and lag checks"
       (let [script (slurp "scripts/cluster.sh")]
         (is (re-find #"audit\s+Audit /statusz" script))
         (is (re-find #"cmd_audit\(\)" script))
         (is (re-find #"audit\)\s+cmd_audit" script))
         (is (re-find #"verify-e2e" script))
         (is (re-find #"run_pre_deploy_e2e_gate" script))
         (is (re-find #"Max Finalization Lag:" script))
         (is (re-find #"Max Execution Lag:" script))
         (is (re-find #"PROBE_PUB=" script))
         (is (re-find #"cmd_fund \"\$\{PROBE_PUB\}\" 1" script))
         (is (re-find #"state-backup" script))
         (is (re-find #"--streamlet-validators" script))
         (is (re-find #"add-validator" script))
         (is (re-find #"remove-validator" script))))))

#?(:clj
   (deftest ^:integration test-browser-bundle-and-index-html-refresh-restore-wiring
     (testing "M1 & L7 + G-B1: legacy.html/legacy.js are retired and index.html serves Hive Chat UI (./chat.js, never legacy.js) with BitechoBrowser.loadStateFromIndexedDB"
       (let [index-f (if (.exists (io/file "resources/public/index.html"))
                       (io/file "resources/public/index.html")
                       (io/file "dist/index.html"))
             index-html (slurp index-f)
             sri-lines (str/split-lines (str/trim (slurp "dist/bitecho-browser.js.sri")))
             sri-384 (first sri-lines)]
         (is (not (.exists (io/file "resources/public/legacy.html"))))
         (is (not (.exists (io/file "resources/public/legacy.js"))))
         (is (str/includes? index-html "src=\"./chat.js\""))
         (is (not (str/includes? index-html "legacy.js")))
         (is (str/includes? index-html sri-384))
         (let [node-res (sh/sh "node" "-e"
                               "require('./dist/bitecho-browser.js');
                                const api = globalThis.BitechoBrowser;
                                api.initNode();
                                api.initAnchor();
                                const seed = new Uint8Array(32);
                                for (let i = 0; i < 32; i++) seed[i] = i + 1;
                                const rec = api.recoverFromYubiKey(seed);
                                const origPub = rec['public-hex'] || rec.public_hex || rec.publicHex;
                                const origAddr = rec.address;
                                // Simulate browser refresh: new initNode + initAnchor, then exact page loadStateFromIndexedDB() flow
                                api.initNode();
                                api.initAnchor();
                                Promise.resolve(api.loadStateFromIndexedDB()).then(function (restored) {
                                  const restoredPub = restored && (restored.pubkey || (restored['light-state'] && restored['light-state'].pubkey));
                                  const dash = api.getAnchorDashboard();
                                  const st = api.getStatus();
                                  if (!restoredPub || restoredPub !== origPub) {
                                    console.error('MISMATCH pubkey:', restoredPub, origPub);
                                    process.exit(1);
                                  }
                                  if (restored.address !== origAddr || dash.identity.address !== origAddr || st.address !== origAddr) {
                                    console.error('MISMATCH address:', restored.address, dash.identity.address, st.address, origAddr);
                                    process.exit(1);
                                  }
                                  if (restored.hardwareLocked !== true || st.hardwareLocked !== true) {
                                    console.error('MISMATCH hardwareLocked:', restored.hardwareLocked, st.hardwareLocked);
                                    process.exit(1);
                                  }
                                  console.log('REFRESH_WIRING_OK:' + origAddr);
                                  api.stopNode();
                                  process.exit(0);
                                }).catch(function (e) {
                                  console.error(e);
                                  process.exit(1);
                                });")]
           (is (= 0 (:exit node-res)) (str "Node check failed: " (:err node-res) " " (:out node-res)))
           (is (str/includes? (:out node-res) "REFRESH_WIRING_OK:ech1")))))))

;; =============================================================================
;; G-D2: Generative & Unit Tests for Lifted Pure Browser Shell Helpers
;; =============================================================================

(defspec ^{:doc "G-D2: kget and resolve-petname-for-pubkey never throw on string-keyed sorted-maps with keyword probes."}
  prop-g-d2-kget-and-petname-sorted-map-safe 50
  (prop/for-all [k1 gen/string-alphanumeric
                 k2 gen/string-alphanumeric
                 v1 gen/string-alphanumeric
                 v2 gen/string-alphanumeric]
                (let [ek1 (str "a-" k1)
                      ek2 (str "b-" k2)
                      sm (sorted-map ek1 v1 ek2 v2)
                      got (browser/kget sm :nonexistent-kw ek1)
                      pname (browser/resolve-petname-for-pubkey sm v1)]
                  (and (= v1 got)
                       (string? pname)))))

(defspec ^{:doc "G-D2: project-inbound-wire-chat-history is idempotent under duplicate [session-id seq] delivery and sorted-map safe."}
  prop-g-d2-inbound-wire-chat-history-idempotent 50
  (prop/for-all [sid gen/string-alphanumeric
                 seq-n (gen/choose 1 500)
                 txt gen/string-alphanumeric
                 sender gen/string-alphanumeric]
                (let [petnames (sorted-map "alice" sender)
                      msg {:session-id (str "s-" sid) :seq seq-n :sender sender :text txt :encrypted true}
                      h1 (browser/project-inbound-wire-chat-history [] [msg] petnames "2026-01-01T00:00:00Z")
                      h2 (browser/project-inbound-wire-chat-history h1 [msg] petnames "2026-01-01T00:00:01Z")]
                  (and (= 1 (count h1))
                       (= h1 h2)
                       (= "alice" (:peer (first h1)))
                       (true? (:encrypted (first h1)))))))

(defspec ^{:doc "G-D2: classify-directory-post-response commits on 2xx and non-retryable 4xx, retries on 408/429/5xx."}
  prop-g-d2-classify-directory-post-response 50
  (prop/for-all [status (gen/elements [200 201 204 400 403 404 408 429 500 502 503])]
                (let [res (browser/classify-directory-post-response status "{}" {"descriptor" {:ok true} "error" "err"})]
                  (cond
                    (<= 200 status 299) (and (= :commit (:action res)) (true? (get-in res [:outcome :ok?])))
                    (contains? #{408 429} status) (= :retry (:action res))
                    (<= 400 status 499) (and (= :commit (:action res)) (false? (get-in res [:outcome :ok?])))
                    :else (= :retry (:action res))))))

(defspec ^{:doc "G-D2: parse-chunked-artifact-opts validates 64-hex manifest CIDs and normalizes case."}
  prop-g-d2-parse-chunked-artifact-opts 40
  (prop/for-all [hex-ch (gen/elements ["0" "a" "f" "A" "F"])
                 bad-str (gen/elements ["" "abc" "zzzz" nil])]
                (let [good-cid (apply str (repeat 64 hex-ch))
                      ok-r (browser/parse-chunked-artifact-opts good-cid {:concurrency 4} ["https://ns1.bitecho.org"])
                      bad-r (browser/parse-chunked-artifact-opts bad-str {} ["https://ns1.bitecho.org"])]
                  (and (true? (:valid-cid? ok-r))
                       (= (str/lower-case good-cid) (:raw-cid ok-r))
                       (= 4 (:concurrency ok-r))
                       (false? (:valid-cid? bad-r))))))

(deftest test-g-d2-lifted-browser-wire-http-backup-and-tracker-helpers
  (testing "keybox URL/pointer/commit and inbound wire event/decode projection"
    (is (= "https://bitecho.org"
           (browser/resolve-keybox-artifact-base-url {:relay-url "https://bitecho.org/relay/v1"} nil
                                                     #(str/replace (str %) #"/relay/v1$" ""))))
    (is (false? (:ok? (browser/verify-keybox-pointer-payload {} "bitecho.org/dev" "keybox/x"))))
    (let [bcast (browser/build-broadcast-received-event {"from" "pk1" "text" "hi" "encrypted" true} "s1" 1000)]
      (is (= "broadcast-received" (:type bcast)))
      (is (= "s1" (:subnet-id bcast)))
      (is (true? (:encrypted bcast))))
    (let [n1 (browser/record-inbound-wire-decode-failure {} {:error :envelope-v2-signature-invalid})]
      (is (= 1 (get-in n1 [:light-state :diagnostics :env2-rejected-count]))))
    (let [ev (browser/project-inbound-wire-events
              {:prev-st {:pending-offers {} :sessions {} :inbox [] :broadcast-inbox []}
               :new-st {:pending-offers {"o1" {:caller "bob" :price 5 :burn 50 :epoch 2}}
                        :sessions {"s1" {:peer "bob" :state :open}}
                        :inbox [{:session-id "s1" :sender "bob" :seq 1 :text "hello"}]
                        :broadcast-inbox [{:from "bob" :text "bcast"}]}
               :stdout-events [{"event" "peer-rpc-exec-request" "op" "sci-eval"}]
               :now-ms 42})]
      (is (= 2 (count (:new-msgs ev))))
      (is (= 1 (count (:new-offers ev))))
      (is (= 2 (count (:pre-routing-events ev))))
      (is (= 1 (count (:sci-eval-requests ev))))))

  (testing "chain-state verification fail-closed, statusz base URL, chunked manifest/emit formatters"
    (let [r (browser/verify-and-apply-chain-state-response {:node {} :pk "aa" :nonce "n" :resp {:snapshots []} :transport-kw :http})]
      (is (false? (:updated? r)))
      (is (= "no-verified-relay-snapshots" (get-in r [:result :error]))))
    (is (= "https://ns2.bitecho.org" (browser/resolve-statusz-base-url nil "ns2")))
    (is (false? (:ok? (browser/validate-chunked-artifact-manifest
                       {:raw-cid (apply str (repeat 64 "a")) :manifest {} :mirrors [] :concurrency 2 :has-fetch? true}))))
    (is (true? (get (browser/format-chunked-artifact-emit-result
                     {:event :chunked-artifact-complete}
                     {:manifest-cid "m1" :total-sha256 "h1" :total-bytes 3 :diagnostics []}
                     {:diagnostics {}} nil)
                    "ok")))
    (is (false? (get (browser/format-chunked-artifact-emit-result
                      {:event :chunked-artifact-failed :reason :timeout}
                      {:manifest-cid "m1" :diagnostics []}
                      {:diagnostics {}} nil)
                     "ok"))))

  (testing "backup validation, upload headers, payment error, restore planner"
    (is (false? (:ok? (browser/validate-backup-blob-sig {:ok? false :error :user-cancelled}))))
    (is (true? (:ok? (browser/validate-backup-blob-sig (fressian/utf8->bytes "sig")))))
    (let [hdrs (browser/build-backup-blob-upload-headers {:blob/cid "cid1"} "pk1" 5 nil (fressian/utf8->bytes "sig"))]
      (is (= "cid1" (get hdrs "X-Bitecho-Blob-Cid"))))
    (let [pe (browser/format-backup-put-payment-error {:stage :blob-put :rpc-error :insufficient-balance} 402)]
      (is (= "insufficient-balance" (get-in pe [:wire "rpc_error"]))))
    (is (= :inline (:mode (browser/plan-backup-restore-request {} {:blob {} :pointer {}} nil))))
    (is (= :hardware-unlock-required (:mode (browser/plan-backup-restore-request {} {} nil))))
    (is (= :remote (:mode (browser/plan-backup-restore-request {} {} "pk1")))))

  (testing "artifact RPC context, remote fallback planner/formatter, hardware faucet planner, tracker live-fold"
    (let [node {:relay-url "https://bitecho.org" :keypair {:private-key (fressian/utf8->bytes "sk")}}
          plan {:cid (apply str (repeat 64 "a")) :urls ["https://bitecho.org/artifact/v1/blob/a"]}
          ctx (browser/resolve-artifact-rpc-context node {:storage-rpc-identity {:pubkey "pk1"}} plan)
          ctx-disabled (browser/resolve-artifact-rpc-context
                        node
                        {"preferStorageRpc" false :storage-rpc-identity {:pubkey "pk1"}}
                        plan)
          ctx-sorted-disabled (browser/resolve-artifact-rpc-context
                               (assoc node :identity {:pubkey "pk1" :privkey-bytes (fressian/utf8->bytes "sk")})
                               (sorted-map "preferStorageRpc" false)
                               plan)]
      (is (true? (:prefer-rpc? ctx)))
      (is (false? (:prefer-rpc? ctx-disabled)))
      (is (false? (:prefer-rpc? ctx-sorted-disabled))))
    (is (= :conflict (:action (browser/plan-remote-artifact-fallback {} {"cid" (apply str (repeat 64 "a")) "path" "x"} "https://bitecho.org"))))
    (is (= :untrusted-base (:action (browser/plan-remote-artifact-fallback {} {"path" "x" "base_url" "https://evil.example"} "https://bitecho.org"))))
    (is (= :by-cid (:action (browser/plan-remote-artifact-fallback {} {"cid" (apply str (repeat 64 "a"))} "https://bitecho.org"))))
    (is (= :by-pointer (:action (browser/plan-remote-artifact-fallback {} {"path" "plans/a.edn"} "https://bitecho.org"))))
    (let [fmt (browser/format-remote-artifact-fallback-response
               {:target-cid "abc" :resolved-sub "bitecho.org/dev" :resolved-path "a.txt" :blen 2 :txt "hi"})]
      (is (true? (get-in fmt [:response "ok"])))
      (is (false? (:sig-verified? fmt))))
    (is (false? (:ok? (browser/plan-hardware-faucet-claim {} {} nil {}))))
    (is (true? (:ok? (browser/plan-hardware-faucet-claim {} {:pubkey "pk1"} nil {}))))
    (is (= :invalid-query (browser/parse-tracker-live-fold-query {"query" (apply str (repeat 5000 "a"))} identity)))
    (let [tf (browser/format-tracker-live-fold-response [] {:now-ms 1000 :prev-seqs {}})]
      (is (map? (:response tf))))))

(deftest default-bootstrap-descriptor-verifies-under-pqc-gen2-test
  (testing "Browser fallback default-bootstrap-descriptor and repo devnet/bootstrap.{edn,txt} verify under 2-of-3 W4_MS PQC at Gen-2 epochs"
    #?(:cljs
       (let [desc browser-main/default-bootstrap-descriptor
             res-ep0 (hub-fed/verify-bootstrap-descriptor
                      config/default-devnet-bootstrap-authorities desc 0 {:require-pqc-identity? true})
             res-ep900 (hub-fed/verify-bootstrap-descriptor
                        config/default-devnet-bootstrap-authorities desc 900 {:require-pqc-identity? true})]
         (is (= 0 (:issued-epoch desc)))
         (is (= config/devnet-w4-pqc-deploy-authority-principal (:authority-pubkey desc)))
         (is (true? (:ok? res-ep0)) (str "default-bootstrap-descriptor failed at epoch 0: " (pr-str res-ep0)))
         (is (true? (:ok? res-ep900)) (str "default-bootstrap-descriptor failed at epoch 900: " (pr-str res-ep900)))))
    #?(:clj
       (doseq [[label path parse-fn] [["devnet/bootstrap.edn" "devnet/bootstrap.edn" bc/parse-bootstrap-edn]
                                      ["devnet/bootstrap.txt" "devnet/bootstrap.txt" bc/parse-bootstrap-txt]]]
         (when (.exists (io/file path))
           (let [desc (parse-fn (slurp path))
                 r0 (hub-fed/verify-bootstrap-descriptor
                     config/default-devnet-bootstrap-authorities desc 0 {:require-pqc-identity? true})
                 r900 (hub-fed/verify-bootstrap-descriptor
                       config/default-devnet-bootstrap-authorities desc 900 {:require-pqc-identity? true})]
             (is (= 0 (:issued-epoch desc)) label)
             (is (= config/devnet-w4-pqc-deploy-authority-principal (:authority-pubkey desc)) label)
             (is (true? (:ok? r0)) (str label " failed at epoch 0: " (pr-str r0)))
             (is (true? (:ok? r900)) (str label " failed at epoch 900: " (pr-str r900)))))))))

;; =============================================================================
;; Graduated Browser Shell Invariants (BIP-060 Wave 9A)
;; =============================================================================

(def ^:private gen-str-of-len
  (gen/fmap
   (fn [[n ch]] (apply str (repeat n ch)))
   (gen/tuple (gen/choose 0 900) (gen/elements [\a \b \x \0 \f]))))

(def ^:private gen-map-candidate
  (gen/one-of
   [(gen/return {"candidate" "candidate:1 1 udp 2122260287 192.0.2.1 54400 typ host"
                 "sdpMid" "0"
                 "sdpMLineIndex" 0})
    (gen/return {:type :host :port 5015 :protocol "udp"})
    (gen/fmap (fn [s] {"candidate" s}) gen-str-of-len)
    (gen/fmap (fn [k] {k "ok"}) gen-str-of-len)
    (gen/return {"nested" {"big" (apply str (repeat 700 "x"))}})
    (gen/return {"arr" [1 2 3]})
    (gen/return {"" "blank-key"})
    (gen/return {123 "non-str-key"})
    (gen/return (into {} (map (fn [i] [(str "k" i) "v"]) (range 20))))]))

(defspec ^{:doc "Generative proof that map ICE candidates enforce key-len, string-value-len, key-count, and scalar-only bounds."}
  prop-map-candidate-bounds-enforced 80
  (prop/for-all [cands (gen/vector gen-map-candidate 0 45)]
                (let [norm (browser-cli/normalize-browser-event
                            {}
                            {"type" "p2p-offer-received"
                             "sessionId" "sess-w15c"
                             "candidates" cands})
                      out (:candidates norm)]
                  (and (<= (count out) browser-cli/max-browser-event-candidates)
                       (every? (fn [m]
                                 (and (map? m)
                                      (<= (count m) browser-cli/max-browser-event-candidate-map-keys)
                                      (every? (fn [[k v]]
                                                (and (cond
                                                       (string? k) (and (pos? (count k))
                                                                        (<= (count k) browser-cli/max-browser-event-candidate-key-len))
                                                       (keyword? k) (<= (count (name k)) browser-cli/max-browser-event-candidate-key-len)
                                                       :else false)
                                                     (cond
                                                       (nil? v) true
                                                       (boolean? v) true
                                                       (number? v) true
                                                       (string? v) (<= (count v) browser-cli/max-browser-event-candidate-str-len)
                                                       (keyword? v) (<= (count (name v)) browser-cli/max-browser-event-candidate-key-len)
                                                       :else false)))
                                              m)))
                               out)))))

(deftest test-map-candidate-oversized-values-and-nested-blobs-dropped
  (testing "Drops oversized string values, oversized keys, nested maps/vectors, while keeping valid scalar maps"
    (let [good {"candidate" "candidate:1 1 udp 1 192.0.2.1 5015 typ host" "sdpMid" "0" "sdpMLineIndex" 0}
          huge-val {"candidate" (apply str (repeat 600 "x"))}
          huge-key {(apply str (repeat 80 "k")) "ok"}
          nested {"nested" {"inner" "x"}}
          norm (browser-cli/normalize-browser-event
                {}
                {"type" "p2p-offer-received"
                 "sessionId" "sess-w15c-unit"
                 "candidates" [good huge-val huge-key nested]})]
      (is (= [good] (:candidates norm))))))

(deftest test-status-core-honors-user-disconnected
  (testing "user-disconnected? forces closed/disconnected even with open p2p session & relay-fallback"
    (let [st {:pubkey "pk-self"
              :subnet-id "devnet.bitecho.org"
              :sessions {"sid-1" {:peer "pk-peer"
                                  :state "open"
                                  :p2p {:connected? true :phase :open :transport :webrtc}}}}
          rctx {:runtime :browser
                :user-disconnected? true
                :connected? true
                :relay-fallback-active? true
                :mesh-summary {:user-disconnected? true
                               :phase :open
                               :open-peers ["node1" "ns1"]
                               :dialing-peers ["ns2"]
                               :relay-fallback-active? true
                               :degraded? true}}
          rendered (status-core/render-status st rctx)]
      (is (false? (get rendered "connected")))
      (is (= "closed" (get rendered "phase")))
      (is (= 0 (get rendered "mesh_open_peers")))
      (is (false? (get rendered "relay_fallback_active")))
      (is (empty? (get rendered "open_peers"))))))

(deftest test-select-effective-browser-transport-disconnected
  (testing "user-disconnected? returns disconnected even when relay-url is configured"
    (is (= "disconnected"
           (browser/select-effective-browser-transport
            {:open-peer-count 0
             :relay-fallback-active? true
             :conn-transport "webrtc"
             :relay-url "https://ns1.bitecho.org/relay/v1"
             :user-disconnected? true})))
    (is (= "webrtc"
           (browser/select-effective-browser-transport
            {:open-peer-count 2
             :relay-fallback-active? false
             :conn-transport "webrtc"
             :relay-url "https://ns1.bitecho.org/relay/v1"
             :user-disconnected? false})))))

(deftest test-disconnect-sessions-p2p
  (testing "Clears :p2p :connected? and :phase :closed while leaving non-p2p sessions intact"
    (let [out (browser/disconnect-sessions-p2p
               {"s1" {:peer "a" :state "open" :p2p {:connected? true :phase :open :transport :webrtc}}
                "s2" {:peer "b" :state "open"}})]
      (is (false? (get-in out ["s1" :p2p :connected?])))
      (is (= :closed (get-in out ["s1" :p2p :phase])))
      (is (= "open" (get-in out ["s1" :state])))
      (is (= {:peer "b" :state "open"} (get out "s2"))))))

(deftest test-consecutive-rpc-timeout-tracker
  (testing "Triggers redial on 3rd consecutive timeout and resets cleanly on response"
    (let [r1 (browser/record-peer-rpc-timeout {} "ns1")
          r2 (browser/record-peer-rpc-timeout (:counts r1) "ns1")
          r2-reset (browser/reset-peer-rpc-timeouts (:counts r2) "ns1")
          r1-again (browser/record-peer-rpc-timeout r2-reset "ns1")
          r2-again (browser/record-peer-rpc-timeout (:counts r1-again) "ns1")
          r3 (browser/record-peer-rpc-timeout (:counts r2-again) "ns1")]
      (is (false? (:redial? r1)))
      (is (false? (:redial? r2)))
      (is (false? (:redial? r1-again)))
      (is (false? (:redial? r2-again)))
      (is (true? (:redial? r3)))
      (is (= 0 (get (:counts r3) "ns1"))))))

(defspec ^{:doc "Generative proof that peer timeout redial fires iff consecutive streak hits threshold without contaminating other peers."}
  prop-peer-rpc-timeout-threshold-and-isolation 40
  (prop/for-all
   [ops (gen/vector
         (gen/hash-map
          :peer (gen/elements ["ns1" "ns2" "ns3"])
          :kind (gen/elements [:timeout :ok]))
         1 40)]
   (let [final (reduce
                (fn [{:keys [counts model ok-acc]} {:keys [peer kind]}]
                  (if (= :ok kind)
                    {:counts (browser/reset-peer-rpc-timeouts counts peer)
                     :model (assoc model peer 0)
                     :ok-acc ok-acc}
                    (let [res (browser/record-peer-rpc-timeout counts peer 3)
                          exp-n (inc (long (get model peer 0)))
                          exp-redial? (>= exp-n 3)
                          next-model (assoc model peer (if exp-redial? 0 exp-n))]
                      {:counts (:counts res)
                       :model next-model
                       :ok-acc (and ok-acc
                                    (= exp-redial? (:redial? res))
                                    (= (get next-model peer) (get (:counts res) peer)))})))
                {:counts {} :model {} :ok-acc true}
                ops)]
     (:ok-acc final))))

(def ^:private env2-wire-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave19b-ed25519-seed"))))

(def ^:private env2-wire-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave19b-mldsa65-seed"))))

(def ^:private env2-wire-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key env2-wire-mldsa-kp)
   :signer-sk (:private-key env2-wire-mldsa-kp)})

(defn- make-signed-browser-wire-envelopes
  [req-id n]
  (let [pub-hex (basalt/bytes->hex (:public env2-wire-ed-kp))
        priv-bytes (:private env2-wire-ed-kp)
        req {:bitecho/type :rpc-req
             :type :rpc-req
             :req-id req-id
             :op :pointer-get
             :payload {:seq n}
             :ts-ms 1797992800000}
        det-v2 (core-mesh/wrap-agent-event-detailed
                req pub-hex priv-bytes nil
                {:envelope-v2-emit? true
                 :peer-id "ns1"
                 :peer-supports-v2? true
                 :net-uri env2/default-net-uri
                 :mldsa65-signer env2-wire-mldsa-signer})]
    {:env-v2 (:envelope det-v2)
     :wire-v2 (:wire-version det-v2)}))

(defspec ^{:doc "Canonical browser outbound encoder emits zero-backref bytes for signed v2 envelopes accepted by strict v2 decoders."}
  prop-browser-encode-agent-envelope-wire-zero-backref 25
  (prop/for-all [req-id (gen/fmap #(str "w19b-" %) (gen/not-empty gen/string-alphanumeric))
                 n (gen/choose 1 50000)]
                (let [{:keys [env-v2 wire-v2]} (make-signed-browser-wire-envelopes req-id n)
                      canon-v2 (env2/canonical-envelope-v2-bytes env-v2)
                      good-v2 (core-mesh/encode-agent-envelope-wire env-v2)
                      dec-v2 (env2/decode-inbound-wire-v1-or-v2 good-v2 {:net-uri env2/default-net-uri})]
                  (and (= :v2 wire-v2)
                       (= (vec canon-v2) (vec good-v2))
                       (:ok? dec-v2)
                       (= 2 (:wire-version dec-v2))
                       (= :rpc/call (:type dec-v2))))))

#?(:cljs
   (deftest send-webrtc-envelope-zero-backref-cljs-test
     (testing "shell.browser/send-webrtc-envelope! emits canonical zero-backref bytes for signed v2"
       (let [sent (atom [])
             mock-dc #js {:readyState "open"
                          :send (fn [payload] (swap! sent conj payload))}
             conn-atom (atom (assoc (browser/initial-conn-state)
                                    :phase :open
                                    :channel mock-dc))
             {:keys [env-v2]} (make-signed-browser-wire-envelopes "w19b-cljs-1" 42)
             canon-v2 (env2/canonical-envelope-v2-bytes env-v2)
             r2 (browser/send-webrtc-envelope! conn-atom env-v2)
             [b2] @sent
             d2 (env2/decode-inbound-wire-v1-or-v2 b2 {:net-uri env2/default-net-uri})]
         (is (true? (:ok? r2)))
         (is (= (vec canon-v2) (vec b2)))
         (is (true? (:ok? d2)))
         (is (= 2 (:wire-version d2)))
         (is (= :rpc/call (:type d2)))))))

(deftest post-dissoc-ignored-stale-counted-exactly-once-test
  (testing "dispatch-p2p-dial-conn-event! nil-entry branch emits :counted? true and increments :ignored-stale exactly once"
    (let [node-atom (atom {:subnet-id "global"
                           :p2p-dial-conns {}
                           :p2p-dial-gen-seq 2
                           :light-state {:diagnostics {}}})
          closed (atom [])
          exec-eff! (fn [eff]
                      (case (:type eff)
                        :close-transport (swap! closed conj [(:transport eff) (:channel eff)])
                        :diagnose (when (and (= :ignored-stale (:kind eff))
                                             (not (:counted? eff)))
                                    (swap! node-atom update-in [:light-state :diagnostics :ignored-stale] (fnil inc 0)))
                        nil))
          effs (browser/dispatch-p2p-dial-conn-event!
                node-atom
                "peer-dead"
                {:type :attach-transport :generation 1 :transport :tp-x :channel :dc-x}
                exec-eff!)]
      (is (some #(and (= :ignored-stale (:kind %)) (true? (:counted? %))) effs))
      (is (= 1 (get-in @node-atom [:light-state :diagnostics :ignored-stale])))
      (is (= [[:tp-x :dc-x]] @closed))
      (is (nil? (get-in @node-atom [:p2p-dial-conns "peer-dead"]))))))

(deftest canonical-prune-ghost-sessions-test
  (testing "browser/prune-ghost-sessions preserves keyed open/offered sessions, drops ghosts, and strips :p2p"
    (let [sessions {"open-ok" {:state "open" :tx-key "k" :p2p {:live true}}
                    "open-ghost" {:state "open"}
                    "offered-ok" {:status :offered :ephemeral-priv "e" :p2p {:live true}}
                    "offered-ghost" {:status :offered}
                    "other" {:state "closed"}}
          pruned (browser/prune-ghost-sessions sessions)]
      (is (= #{"open-ok" "offered-ok"} (set (keys pruned))))
      (is (nil? (:p2p (get pruned "open-ok"))))
      (is (nil? (:p2p (get pruned "offered-ok"))))
      (is (= {} (browser/prune-ghost-sessions nil))))))

(defn- make-test-bytes
  [n b]
  #?(:clj (byte-array n (byte b))
     :cljs (let [u (js/Uint8Array. n)] (.fill u b) u)))

(deftest bounded-browser-decode-and-strict-v2-bounds-test
  (testing "Valid encoded :v 2 map preserves :v and classifies :env2-kind :v2"
    (let [wire-bytes (fressian/encode-canonical {:v 2 :type :rpc-res :req-id "w31c-1" :ok? true})
          res (browser/decode-browser-wire-bounded wire-bytes)]
      (is (true? (:ok? res)))
      (is (= 2 (get-in res [:value :v])))
      (is (= :v2 (:env2-kind res)))
      (is (= :rpc-res (get-in res [:value :type]))))
    (let [res (browser/decode-browser-wire-bounded {:v 2 :type :dm})]
      (is (true? (:ok? res)))
      (is (= :v2 (:env2-kind res)))))

  (testing "Oversized, empty, corrupted, large-collection, symbol, and backref frames fail closed with counted :diagnose"
    (let [oversized (make-test-bytes (+ 262144 64) 1)
          res (browser/decode-browser-wire-bounded oversized)]
      (is (false? (:ok? res)))
      (is (= :rejected (:env2-kind res)))
      (is (= :wire-size-exceeded (:error res)))
      (is (= :wire-bounds-exceeded (browser/env2-rejection-detail-counter (:error res))))
      (is (map? (:diagnose res))))
    (let [res (browser/decode-browser-wire-bounded (make-test-bytes 0 0))]
      (is (false? (:ok? res)))
      (is (= :wire-empty (:error res)))
      (is (map? (:diagnose res))))
    (let [res (browser/decode-browser-wire-bounded (make-test-bytes 16 (unchecked-byte 0xFF)))]
      (is (false? (:ok? res)))
      (is (some? (:error res)))
      (is (map? (:diagnose res))))
    (let [wire-large (fressian/encode-wire {:v 2 :type :env2-frame :entries (vec (range 1200))})
          res-large (browser/decode-browser-wire-bounded wire-large)
          res-override (browser/decode-browser-wire-bounded
                        wire-large
                        {:strict-v2? true :allow-backrefs? true :max-collection-len 65536 :max-nodes 131072})]
      (is (false? (:ok? res-large)))
      (is (= :rejected (:env2-kind res-large)))
      (is (false? (:ok? res-override)))
      (is (= :rejected (:env2-kind res-override))))
    (let [wire-sym (fressian/encode-wire {:v 2 :type :env2-frame :sym 'bitecho/alpha})
          res-sym (browser/decode-browser-wire-bounded wire-sym {:strict-v2? true :forbidden-tags #{}})]
      (is (false? (:ok? res-sym)))
      (is (= :rejected (:env2-kind res-sym))))
    (let [wire-small (fressian/encode-canonical {:v 2 :t :ping :id "small-1"})
          res-small (browser/decode-browser-wire-bounded wire-small)]
      (is (true? (:ok? res-small)))
      (is (= :v2 (:env2-kind res-small))))
    (is (= :env2-forbidden-wire-backref (browser/env2-rejection-detail-counter :env2-forbidden-wire-backref)))
    (is (= :wire-bounds-exceeded (browser/env2-rejection-detail-counter :wire-depth-exceeded)))
    (is (nil? (browser/env2-rejection-detail-counter :wire-empty)))))

(defspec ^{:doc "apply-browser-env2-opts handles camelCase/kebab-case and defaults unconditionally to enforcing at t=0."}
  prop-browser-env2-boot-opts-roundtrip 50
  (prop/for-all [emit? gen/boolean
                 enforce? gen/boolean
                 use-camel? gen/boolean]
                (let [eff-enforce? (and emit? enforce?)
                      opts (if use-camel?
                             {:envelopeV2Emit emit?
                              :envelopeV2PinEnforce eff-enforce?}
                             {:envelope-v2-emit? emit?
                              :envelope-v2-pin-enforce? eff-enforce?})
                      base-node {:light-state {}
                                 :config-pointer-env2-override {:envelope-v2-emit? true
                                                                :envelope-v2-pin-persist? true
                                                                :envelope-v2-pin-enforce? true}}
                      n-applied (browser/apply-browser-env2-opts base-node opts)
                      pol (browser/resolve-browser-env2-policy n-applied)
                      n-unchanged (browser/apply-browser-env2-opts n-applied {})
                      pol-unchanged (browser/resolve-browser-env2-policy n-unchanged)
                      pol-default (browser/resolve-browser-env2-policy {:light-state {}})]
                  (and (= emit? (boolean (:envelope-v2-emit? pol)))
                       (= eff-enforce? (boolean (:envelope-v2-pin-enforce? pol)))
                       (= pol pol-unchanged)
                       (true? (:envelope-v2-emit? pol-default))
                       (true? (:envelope-v2-pin-enforce? pol-default))
                       (= "enforcing" (:env2-pin-status pol-default))))))

(deftest browser-env2-policy-restore-and-v1-retired-test
  (testing "Pin-enforce fails closed without emit, authenticated :v 1 frames reject unconditionally, and restores preserve explicit boot flags"
    (let [pol-enf-no-emit (browser/resolve-browser-env2-policy
                           {:config-pointer-env2-override {:envelope-v2-emit? false
                                                           :envelope-v2-pin-enforce? true}
                            :light-state {}})]
      (is (true? (:envelope-v2-pin-enforce? pol-enf-no-emit)))
      (is (= :envelope-v2-pin-requires-emit (:policy-error pol-enf-no-emit))))
    (let [pinned-pk (str "302a300506032b6570032100" (apply str (repeat 64 "a")))
          unpinned-pk (str "302a300506032b6570032100" (apply str (repeat 64 "b")))
          base-node {:light-state {:finalized-epoch 365500}}
          n1 (browser/record-browser-inbound-env2-event
              base-node {:from pinned-pk :type :sealed-message} :v2 nil {:authenticated? true})
          n2 (browser/record-browser-inbound-env2-event
              n1 {:sender pinned-pk :type :p2p-link-bind} :v1 nil {:authenticated? true})
          n3 (browser/record-browser-inbound-env2-event
              n2 {:sender unpinned-pk :type :p2p-link-bind} :v1 nil {:authenticated? true})]
      (is (false? (:last-env2-downgrade-rejected? n1)))
      (is (= 1 (get-in n1 [:light-state :diagnostics :env2-rx-count])))
      (is (true? (:last-env2-downgrade-rejected? n2)))
      (is (= :env2-v1-wire-retired (:last-env2-downgrade-reason n2)))
      (is (= 2 (get-in n3 [:light-state :diagnostics :env2-v1-wire-retired]))))
    (let [boot-on (browser/apply-browser-env2-opts
                   {:light-state {:pubkey "old"}}
                   {:envelopeV2Emit true :envelopeV2PinEnforce true})
          restored-on (browser/preserve-restored-env2-light-state boot-on {:pubkey "saved" :finalized-epoch 365500})
          boot-off (browser/apply-browser-env2-opts
                    {:light-state {:config-pointer-env2-override {:envelope-v2-emit? true
                                                                  :envelope-v2-pin-enforce? true}}}
                    {:envelopeV2Emit false :envelopeV2PinEnforce false})
          restored-off (browser/preserve-restored-env2-light-state
                        boot-off
                        {:pubkey "saved"
                         :config-pointer-env2-override {:envelope-v2-emit? true
                                                        :envelope-v2-pin-enforce? true}})
          n0 (browser/apply-browser-env2-opts
              {:light-state {:env2-state {:tier-a-pins {"p1" {:first-v2-epoch 10}}}}}
              {:envelopeV2Emit true :envelopeV2PinPersist nil})
          out (browser/build-browser-env2-opts n0)]
      (is (true? (:envelope-v2-emit? restored-on)))
      (is (true? (:envelope-v2-pin-enforce? restored-on)))
      (is (= "enforcing" (get (browser/build-browser-env2-counters restored-on) "env2_pin_status")))
      (is (false? (:envelope-v2-emit? restored-off)))
      (is (= "disabled" (get (browser/build-browser-env2-counters restored-off) "env2_pin_status")))
      (is (= {:tier-a-pins {"p1" {:first-v2-epoch 10}}} (:env2-state out)))
      (is (not (contains? (:explicit-env2-keys n0) :envelope-v2-pin-persist?))))))

(def ^:private test-pk-hex
  (basalt/bytes->hex (:public env2-wire-ed-kp)))

(def ^:private gen-relay-url
  (gen/elements ["https://ns1.bitecho.org"
                 "https://ns2.bitecho.org/"
                 "https://ns3.bitecho.org/relay/v1"
                 "https://ns1.bitecho.org/relay/v1/"]))

(def ^:private gen-nonce
  (gen/fmap (fn [s] (str "n-" s))
            (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "Wave 20C: build-relay-submit-request and build-relay-chain-state-request produce normalized URLs and canonical envelopes/params."}
  prop-relay-submit-and-chain-state-request-builders 25
  (prop/for-all [rurl gen-relay-url
                 env-hex (gen/fmap #(str "deadbeef" %) (gen/not-empty gen/string-alphanumeric))
                 nonce gen-nonce]
                (let [sub (relay/build-relay-submit-request rurl env-hex)
                      cs (relay/build-relay-chain-state-request rurl {:pubkey test-pk-hex :nonce nonce})]
                  (and (= "POST" (:method sub))
                       (not (re-find #"//relay/v1" (:url sub)))
                       (re-find #"/relay/v1/send$" (:url sub))
                       (= {"Content-Type" "application/json"} (:headers sub))
                       (= {"envelope_hex" env-hex} (:body-map sub))
                       (= "GET" (:method cs))
                       (re-find #"/relay/v1/chain-state\?" (:url cs))
                       (re-find (re-pattern (str "nonce=" nonce)) (:url cs))))))

(defspec ^{:doc "Wave 20C r2 (Axiom M1): dispatch-p2p-dial-conn-event! preserves monotonic generations across redials, rejects stale callbacks from dial1 without touching dial2, atomically dissocs on terminal close, ignores post-dissoc stale events, and bounds active entries."}
  prop-p2p-dial-conn-monotonic-gen-and-stale-isolation 40
  (prop/for-all [peer-suffix (gen/not-empty gen/string-alphanumeric)
                 max-conns (gen/choose 1 4)
                 extra-peers (gen/choose 1 5)]
                (let [peer-pk (str "peer-" peer-suffix)
                      node-atom (atom {:subnet-id "global" :light-state {:diagnostics {}}})
                      closed (atom [])
                      exec-eff! (fn [eff]
                                  (when (= :close-transport (:type eff))
                                    (swap! closed conj [(:transport eff) (:channel eff)])))
                      ;; Dial 1: attach & open
                      d1-effs (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :dial :target-url "udp://1"} exec-eff! {:max-conns max-conns})
                      g1 (:generation (some #(when (= :dial (:type %)) %) d1-effs))
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :attach-transport :generation g1 :transport :tp1 :channel :dc1} exec-eff! {:max-conns max-conns})
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :open :generation g1 :transport :tp1 :channel :dc1} exec-eff! {:max-conns max-conns})
                      ;; Redial same peer (Dial 2): must increment gen and close Dial 1 transport
                      d2-effs (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :dial :target-url "udp://2"} exec-eff! {:max-conns max-conns})
                      g2 (:generation (some #(when (= :dial (:type %)) %) d2-effs))
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :attach-transport :generation g2 :transport :tp2 :channel :dc2} exec-eff! {:max-conns max-conns})
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :open :generation g2 :transport :tp2 :channel :dc2} exec-eff! {:max-conns max-conns})
                      ;; Stale Dial 1 callbacks must NOT close or mutate Dial 2
                      s-fail (browser/dispatch-p2p-dial-conn-event!
                              node-atom peer-pk {:type :dial-failed :generation g1 :error "late-d1"} exec-eff! {:max-conns max-conns})
                      s-close (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :close :generation g1 :cause "late-d1"} exec-eff! {:max-conns max-conns})
                      s-ice (browser/dispatch-p2p-dial-conn-event!
                             node-atom peer-pk {:type :ice-state-change :generation g1 :ice-state "failed"} exec-eff! {:max-conns max-conns})
                      _ (browser/cleanup-p2p-dial-conn! node-atom peer-pk g1)
                      d2-live (get-in @node-atom [:p2p-dial-conns peer-pk])
                      ;; Close Dial 2: must dissoc entry while preserving high-water gen-seq
                      _ (browser/dispatch-p2p-dial-conn-event!
                         node-atom peer-pk {:type :close :generation g2 :cause "normal"} exec-eff! {:max-conns max-conns})
                      after-close (get-in @node-atom [:p2p-dial-conns peer-pk])
                      seq-after-close (long (:p2p-dial-gen-seq @node-atom))
                      ;; Post-dissoc stale callback must NEVER re-create entry & must close stray handles
                      post-effs (browser/dispatch-p2p-dial-conn-event!
                                 node-atom peer-pk {:type :attach-transport :generation g1 :transport :tp-stray :channel :dc-stray} exec-eff! {:max-conns max-conns})
                      after-post (get-in @node-atom [:p2p-dial-conns peer-pk])
                      ;; Redial after dissoc: must get strictly higher gen (> g2)
                      d3-effs (browser/dispatch-p2p-dial-conn-event!
                               node-atom peer-pk {:type :dial :target-url "udp://3"} exec-eff! {:max-conns max-conns})
                      g3 (:generation (some #(when (= :dial (:type %)) %) d3-effs))
                      ;; Bounded cap across distinct peers
                      _ (doseq [i (range (+ max-conns extra-peers))]
                          (browser/dispatch-p2p-dial-conn-event!
                           node-atom (str "flood-" i) {:type :dial :target-url "udp://f"} exec-eff! {:max-conns max-conns}))
                      bounded-cnt (count (:p2p-dial-conns @node-atom))]
                  (and (= 1 g1)
                       (> g2 g1)
                       (some #(= [:tp1 :dc1] %) @closed)
                       (every? #(= :ignored-stale (:kind %)) (concat s-fail s-close s-ice))
                       (= :open (:phase d2-live))
                       (= :tp2 (:transport d2-live))
                       (= :dc2 (:channel d2-live))
                       (= g2 (:generation d2-live))
                       (nil? after-close)
                       (>= seq-after-close g2)
                       (some #(= :ignored-stale (:kind %)) post-effs)
                       (some #(= [:tp-stray :dc-stray] %) @closed)
                       (nil? after-post)
                       (> g3 g2)
                       (<= bounded-cnt max-conns)))))
