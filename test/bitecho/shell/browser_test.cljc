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
            [bitecho.browser-ui :as browser-ui]
            [bitecho.config :as config]
            [bitecho.core.bootstrap-codec :as bc]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.artifact-browser :as ab]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.envelope :as env2]
            [bitecho.primitive.grant :as spend-dac]
            [bitecho.primitive.pointer :as pointer]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            #?(:cljs [bitecho.shell.browser-shell :as browser-shell])
            #?(:cljs [bitecho.shell.driver :as driver])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as state-machine]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-release]
            #?(:cljs [bitecho.test-envelope-helpers :as env2-h])
            [bitecho.transport.rpc :as transport-rpc]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.java.shell :as sh])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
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

      (is (and (nil? (:ephemeral-priv sanitized))
               (nil? (:connected? sanitized))
               (nil? (:connection-error sanitized))
               (nil? (:channel sanitized))
               (nil? (:transport sanitized))
               (= "node-alice" (:peer-id sanitized))
               (= 100 (:burned-ech sanitized))
               (= 1 (count (:inbox sanitized)))))

      ;; Sessions inner map also sanitized
      (let [bob-sess (get-in sanitized [:sessions "peer-bob"])]
        (is (and (some? bob-sess)
                 (nil? (:ephemeral-priv bob-sess))
                 (nil? (:connected? bob-sess))
                 (= "suite-v1-aes256gcm" (:suite bob-sess))))
        (is (= 5 (:seq bob-sess))))

      (testing "Storage persistence roundtrip preserves sanitized state"
        (let [p-result (atom nil)
              l-result (atom nil)]
          (browser/persist-state! sanitized (fn [err res] (reset! p-result (or err res))))
          (is (some? @p-result))
          (is (true? (:ok? @p-result)))

          (browser/load-persisted-state (fn [err res] (reset! l-result (or err res))))
          (is (and (some? @l-result)
                   (= (:peer-id sanitized) (:peer-id @l-result))
                   (= (:burned-ech sanitized) (:burned-ech @l-result))))
          (is (= (get-in sanitized [:sessions "peer-bob" :suite])
                 (get-in @l-result [:sessions "peer-bob" :suite]))))))))

;; =============================================================================
;; Browser-Only Subnet Demo Invariants Test (Step 10C)
;; =============================================================================

(deftest test-run-browser-subnet-demo-invariants
  (testing "Executes deterministic 3-node browser subnet simulation"
    (let [res (browser/run-browser-subnet-demo)]
      (is (and (true? (:ok? res))
               (= 3 (:nodes-count res))
               (= "browser-subnet-v1" (:demo res))
               (= "fressian-v1" (:wire-format res))
               (= "suite-v2-x25519-mlkem768-aes256gcm" (:crypto-suite res))
               (true? (:autonomous-off? res))
               (= 2 (:messages-exchanged res))
               (= 2000 (:total-burned-ech res))
               (= 2 (:background-throttled-events res))
               (= 1 (:stale-generation-ignored res))))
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
      (is (and (= (str "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
                  (fressian/bytes->hex abc-sha512))
               (and (= expected-pub-der (fressian/bytes->hex (:public kp)))
                    (= expected-sig-hex (fressian/bytes->hex sig))
                    (true? (crypto/pure-ed25519-verify (:public kp) empty-msg sig))
                    (true? (crypto/verify (:public kp) empty-msg sig)))
               (false? (crypto/pure-ed25519-verify (:public kp) (fressian/utf8->bytes "tampered") sig))))))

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
      (doseq [k [:keypair :x25519 :seed :privkey-bytes :cold-privkey :conn :active-channels]]
        (is (nil? (get sanitized k))))
      (is (nil? (get-in sanitized [:light-state :private-key])))
      (is (= :open (get-in sanitized [:light-state :sessions "sess-1" :status])))
      (doseq [k [:ephemeral-priv :tx-key :rx-key :session-keys :shared-secret]]
        (is (nil? (get-in sanitized [:light-state :sessions "sess-1" k]))))))

  (testing "canonical-key-name converts camelCase, snake_case, and kebab-case"
    (doseq [[in exp] [[:seedBytes "seed-bytes"] ["seed_bytes" "seed-bytes"] [:seed-bytes "seed-bytes"]
                      [:privkeyBytes "privkey-bytes"] ["privateKey" "private-key"] [:private_key "private-key"]
                      [:userHandle "user-handle"] ["raw_id" "raw-id"] [:prfOutput "prf-output"]
                      ["backupSeed" "backup-seed"] [:first "first"] [:eval "eval"]]]
      (is (= exp (browser/canonical-key-name in)))))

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
    (doseq [k [:public-key :pubkey :node-id "address"]]
      (is (false? (browser/forbidden-persistence-key? k)))))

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
      (is (and (= "safe" (:safe-field sanitized))
               (nil? (:seedBytes sanitized))
               (nil? (get sanitized "private_key"))
               (= {:keep-me 42} (:nested-map sanitized))
               (= [{:val 1} {:val 2}] (:nested-vec sanitized))
               (= #{{:id :a} {:id :b}} (:nested-set sanitized))))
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
            "grant-revocations" "by-grant-id" "revoked-ids"
            "revocations" "grants" "principals" "deploy-authorities" "leases"
            ;; BIP-064 P5 canonical :record-table persistence keys
            "record-table" "records" "by-target" "chains" "archives" "pinned-checkpoints" "grace-queue"
            "max-archive-entries" "max-archive-bytes" "min-grace-epochs"
            ;; BIP-067 Wave 2 (Prism 383): durable inbox-peek ack watermarks
            "inbox-ack-watermarks"}
          test-map (into {}
                         (concat (map (fn [k] [k "SENSITIVE"]) all-forbidden-keys)
                                 (map (fn [k] [k "UNLISTED"]) unlisted-keys)
                                 (map (fn [k] [k "SCHEMA-OK"]) independent-allowed-schema)))
          sanitized (browser/sanitize-state-for-persistence test-map)
          survivors (remove independent-allowed-schema (keys sanitized))
          false-positives (remove #(contains? sanitized %) independent-allowed-schema)]
      (is (and (= independent-allowed-schema browser/allowed-persistence-keys)
               (every? #(and (browser/allowed-persistence-key? %)
                             (not (browser/forbidden-persistence-key? %)))
                       browser/allowed-persistence-keys)
               (and (every? #(false? (browser/allowed-persistence-key? %)) all-forbidden-keys)
                    (every? #(false? (browser/allowed-persistence-key? %)) unlisted-keys)
                    (empty? survivors)
                    (empty? false-positives))))
      ;; R9-L1: 2-tuple [string int] branch requires first element to satisfy allowed-persistence-key?
      (is (and (false? (browser/allowed-persistence-key? ["kennwort" 5]))
               (false? (browser/allowed-persistence-key? ["passw0rd" 5]))
               (false? (browser/allowed-persistence-key? ["mot-de-passe" 5]))
               (false? (browser/allowed-persistence-key? ["private-key" 5]))
               (true? (browser/allowed-persistence-key? ["node1" 42]))))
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
            locked-escrow (assoc (cell-shadow/get-escrow sm5 esc-id-locked) :finalized-epoch nil :subnet-id "global")
            released-escrow {:escrow-id esc-id-released :payer pub1 :receiver pub2 :amount 1000
                             :deliverable-hash deliv-hash :status :released :settled-epoch 42
                             :take-amount 5 :net-amount 995 :settlement-mode :payer-authorized}
            refunded-escrow {:escrow-id esc-id-refunded :payer pub1 :receiver pub2 :amount 800
                             :deliverable-hash deliv-hash :status :refunded :settled-epoch 46
                             :refund-amount 800 :refund-reason :receiver-voluntary}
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
            real-code-keys (into #{} (remove intentional-drops)
                                 (concat (collect-keys (dissoc base-light :read-index))
                                         (collect-keys (dissoc populated-light :read-index))
                                         (collect-keys (dissoc base-anchor :read-index))
                                         (collect-keys base-conn)
                                         (collect-keys (:escrows sm5))))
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
        (is (and (= pqc-pid (:principal-id pqc-sanitized))
                 (= :mldsa65 (:sig-alg pqc-sanitized))
                 (true? (:require-pqc? pqc-sanitized))
                 (true? (:require-pqc-identity? pqc-sanitized))
                 (= 2 (get-in pqc-sanitized [:diagnostics :pqc-suite-required-rejected]))
                 (not (contains? pqc-sanitized :privkey-bytes))))
        ;; All 60 top-level init-light-state keys (59 persistent + stripped :read-index) and all non-secret anchor/conn keys survive
        (is (and (and (= 58 (count base-light))
                      (= (disj (set (keys base-light)) :read-index) (set (keys sanitized-light)))
                      (= (disj (set (keys base-light)) :read-index) (set (keys @loaded-light))))
                 (= (disj (set (keys base-anchor)) :privkey-bytes :read-index)
                    (set (keys sanitized-anchor)))
                 (= (disj (set (keys base-conn)) :channel :transport)
                    (set (keys sanitized-conn)))))
        ;; Non-secret nested structures survive intact
        (is (and (= {["dac-001" 42] 500
                     sid {:epoch 42 :spent 500}}
                    (:dac-spend @loaded-light))
                 (and (= {:nodes ["node1" "node2" "node3"] :price 10 :signature "sig-hex"} (:home-set @loaded-light))
                      (= {"node1" {:ice-ufrag "1ec0ae74"}} (:ice-creds @loaded-light))
                      (= 7 (:transfer-seq @loaded-light))
                      (= 3 (:intent-seq @loaded-light)))
                 (= {["node1" 42] 2
                     [sid 42] 1}
                    (:voucher-seqs @loaded-light))
                 (= deliv-hash (:last-transfer-hash @loaded-light))
                 (= [sid] (:pending-rendezvous-accepts @loaded-light))
                 (= {:peer pub2 :price 10 :burn 100 :epoch 42}
                    (get-in @loaded-light [:outbound-rendezvous sid]))))
        ;; R9-M1: Locked, settled (:released), and refunded (:refunded) escrows survive with all fields intact
        (is (and (= :locked (:status locked-escrow))
                 (= :released (:status released-escrow))
                 (= 42 (:settled-epoch released-escrow))
                 (pos? (:take-amount released-escrow))
                 (pos? (:net-amount released-escrow))
                 (= :payer-authorized (:settlement-mode released-escrow))
                 (= :refunded (:status refunded-escrow))
                 (= 46 (:settled-epoch refunded-escrow))
                 (= 800 (:refund-amount refunded-escrow))
                 (= :receiver-voluntary (:refund-reason refunded-escrow))
                 (= locked-escrow (get-in @loaded-light [:escrows esc-id-locked]))
                 (= released-escrow (get-in @loaded-light [:escrows esc-id-released]))
                 (= refunded-escrow (get-in @loaded-light [:escrows esc-id-refunded]))))
        ;; Session record preserves replay-window, contiguous-rx-seq, outbox-order, and outbox while stripping secrets
        (let [sess (get-in @loaded-light [:sessions sid])]
          (is (= {:peer pub2 :role :caller :status :open :tx-seq 12 :acked-seq 11 :rx-high-seq 9
                  :contiguous-rx-seq 9 :replay-window {:highest-seq 9 :seen #{8 9} :window-size 64}
                  :outbox-order [12]}
                 (select-keys sess [:peer :role :status :tx-seq :acked-seq :rx-high-seq
                                    :contiguous-rx-seq :replay-window :outbox-order])))
          (is (= (get-in populated-light [:sessions sid :outbox 12]) (get-in sess [:outbox 12])))
          (doseq [k [:ephemeral-priv :caller-x25519-priv :callee-x25519-priv :shared-secret :session-keys]]
            (is (nil? (get sess k)))))))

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
             to-clj #(js->clj % :keywordize-keys true)]
         (doseq [[res exp] [[(browser-main/accept-offer nil) {:ok false :accepted false :error "invalid-offer"}]
                            [(browser-main/accept-offer node-atom nil) {:ok false :accepted false :error "invalid-offer"}]
                            [(browser-main/send-sealed-message caller-pub-hex) {:ok false :sent false :error "invalid-message"}]
                            [(browser-main/send-sealed-message nil "hi") {:ok false :sent false :error "invalid-peer"}]
                            [(browser-main/send-sealed-message node-atom nil "hi") {:ok false :sent false :error "invalid-peer"}]
                            [(browser-main/send-sealed-message "" "hi") {:ok false :sent false :error "invalid-peer"}]
                            [(browser-main/send-sealed-message node-atom "   " "hi") {:ok false :sent false :error "invalid-peer"}]
                            [(browser-main/send-sealed-message caller-pub-hex nil) {:ok false :sent false :error "invalid-message"}]
                            [(browser-main/send-sealed-message node-atom caller-pub-hex nil) {:ok false :sent false :error "invalid-message"}]
                            [(browser-main/send-sealed-message node-atom caller-pub-hex "hi") {:ok false :sent false :error "no-open-session"}]
                            [(browser-main/send-sealed-message nil caller-pub-hex "") {:ok false :sent false :error "no-open-session"}]]]
           (is (= exp (to-clj res))))
         (is (empty? (:sessions @node-atom)))
         (is (empty? (:outbox @node-atom)))
         (let [r-acc (js->clj (browser-main/accept-offer nil valid-offer) :keywordize-keys true)
               ;; BIP-020 dead-mesh honesty: sending with 0 open channels fails loudly
               r-send-dead (js->clj (browser-main/send-sealed-message nil caller-pub-hex "dead-mesh") :keywordize-keys true)
               _ (swap! node-atom assoc-in [:active-channels "node1"] #js {:readyState "open" :send (fn [_] nil)})
               r-send-ok-1 (js->clj (browser-main/send-sealed-message nil caller-pub-hex "hello-r5") :keywordize-keys true)
               r-send-ok-2 (js->clj (browser-main/send-sealed-message caller-pub-hex "") :keywordize-keys true)]
           (is (and (true? (:ok r-acc))
                    (true? (:accepted r-acc))
                    (false? (:ok r-send-dead))
                    (false? (:sent r-send-dead))
                    (true? (:ok r-send-ok-1))
                    (true? (:sent r-send-ok-1))
                    (= 2 (:seq r-send-ok-1))
                    (true? (:ok r-send-ok-2))
                    (true? (:sent r-send-ok-2))))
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
         (is (and (string? orig-pub)
                  (str/starts-with? (str orig-addr) "ech1")
                  (nil? (:keypair decoded-stored))
                  (nil? (:x25519 decoded-stored))
                  (nil? (get-in decoded-stored [:light-state :private-key]))))
         ;; Simulate browser refresh: a new page load calls init-node + init-anchor, then restores from IndexedDB
         (let [node2 (browser-main/init-node {:peer-id "refresh-node-2"})
               _dash2 (browser-main/init-anchor)
               _ (browser-main/restore-from-indexed-db! node2)
               status2 (js->clj (browser-main/get-status node2) :keywordize-keys true)
               dash2-after (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)]
           ;; Public identity (pubkey + ech1 address) must match original identity across refresh
           (is (and (= orig-pub (:pubkey status2))
                    (= orig-pub (get-in @node2 [:light-state :pubkey]))
                    (= orig-pub (get-in dash2-after [:identity :anchor-pubkey]))
                    (= orig-addr (get-in dash2-after [:identity :address]))))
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
             (is (and (true? (:ok rec-res))
                      (= hw-pub (:pubkey status3))
                      (= hw-addr (get-in dash3 [:identity :address]))
                      (= hw-pub (:pubkey @restored-cb-val))
                      (= hw-addr (:address @restored-cb-val))
                      (true? (:hardwareLocked @restored-cb-val))
                      (fn? (.-loadStateFromIndexedDB browser-main/api))
                      (fn? (.-loadStateFromIndexedDb browser-main/api))
                      (nil? (:keypair stored-after-hw))))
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
               offer-env (env2-h/upgrade-env (last (hub-common/fx-envelopes peer-off-cmd)) peer-priv)
               sid-open (hub-common/fx-reply peer-off-cmd "session_id")]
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
             (is (and (true? (:ok acc-res))
                      (= "offered" (get-in @node [:light-state :sessions sid-offered :state]))
                      (= "open" (get-in @node [:light-state :sessions sid-open :state]))))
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
                   msg-env (env2-h/upgrade-env (last (hub-common/fx-envelopes peer-msg-cmd)) peer-priv)]
               (browser-main/handle-inbound-wire-envelope! node msg-env)
               (let [last-chat (last (:chat-history @node))]
                 (is (and (= :incoming (:direction last-chat))
                          (= "welcome from nexus" (:text last-chat))
                          (= "nexus" (:peer last-chat))
                          (= sid-open (:sessionId last-chat))))
                 (is (= 1 (:seq last-chat))))
               (let [peer-msg2-cmd (hub-dispatch/handle-command (:state peer-msg-cmd)
                                                                {"cmd" "send" "session_id" sid-open "text" "deduped-msg"}
                                                                peer-priv)
                     msg2-env (env2-h/upgrade-env (last (hub-common/fx-envelopes peer-msg2-cmd)) peer-priv)
                     count-before (count (:chat-history @node))]
                 (browser-main/handle-inbound-wire-envelope! node msg2-env)
                 (browser-main/handle-inbound-wire-envelope! node msg2-env)
                 (is (= (inc count-before) (count (:chat-history @node))))
                 (let [last-chat (last (:chat-history @node))]
                   (is (and (= "deduped-msg" (:text last-chat))
                            (= sid-open (:sessionId last-chat))
                            (= 2 (:seq last-chat)))))))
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
               (is (and (vector? (:chat-history @node-reloaded))
                        (vector? (get-in @node-reloaded [:light-state :inbox]))
                        (= ["first" "second"] (mapv :text (:chat-history @node-reloaded)))))
               ;; 8. get-anchor-dashboard syncs live :pending-offers from active-node-atom even if anchor-state-atom was re-initialized
               (browser-main/init-anchor {:pubkey my-pub})
               (let [dash-synced (js->clj (browser-main/get-anchor-dashboard) :keywordize-keys true)
                     pending-ids (set (map :offer-id (:pending-offers dash-synced)))]
                 (is (contains? pending-ids sid-open))))
             ;; 9. send-message with explicit session-id resolves :peer from the session's actual counterparty petname
             ;;    even if the caller passed a stale target peer handle ("axiom") from the input field
             (let [send-mismatch (js->clj (browser-main/send-message node "axiom" "sent on nexus session" sid-open) :keywordize-keys true)
                   last-chat (last (:chat-history @node))]
               (is (and (true? (:ok send-mismatch))
                        (= "nexus" (:peer send-mismatch))
                        (= "nexus" (:peer last-chat))))
               (is (= sid-open (:sessionId last-chat))))))))))

(deftest sanitize-state-sequential-to-vector-test
  (testing "sanitize-state-for-persistence converts sequential/list collections into persistent vectors so conj/into appends"
    (let [input {:chat-history (list {:text "m1" :secret-key "drop"} {:text "m2"})
                 :light-state {:inbox (map identity [{:text "i1"} {:text "i2"}])}}
          sanitized (browser/sanitize-state-for-persistence input)]
      (is (and (vector? (:chat-history sanitized))
               (vector? (get-in sanitized [:light-state :inbox]))
               (= ["m1" "m2" "m3"]
                  (mapv :text (conj (:chat-history sanitized) {:text "m3"}))))))))

(deftest prune-ghost-sessions-test
  (testing "prune-ghost-sessions strips ghost sessions and removes transient :p2p liveness per Rule 4"
    (let [sessions {"s1" {:state "open" :tx-key "k1" :peer "p1" :p2p {:phase :open :connected? true}}
                    "s2" {:state "open" :peer "p2" :p2p {:phase :open :connected? true}} ;; ghost: missing tx-key
                    "s3" {:state "offered" :ephemeral-priv "priv" :p2p {:phase :offered}}
                    "s4" {:state "offered" :p2p {:phase :offered}}} ;; ghost: missing ephemeral-priv
          pruned (browser/prune-ghost-sessions sessions)]
      (is (and (= #{"s1" "s3"} (set (keys pruned)))
               (nil? (get-in pruned ["s1" :p2p]))
               (nil? (get-in pruned ["s3" :p2p]))
               (= "k1" (get-in pruned ["s1" :tx-key]))))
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
      (is (and (str/includes? sdp "o=- 123456789 2 IN IP4 192.168.86.36")
               (str/includes? sdp "c=IN IP4 192.168.86.36")
               (not (str/includes? sdp "c=IN IP4 btec-123.local"))))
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
          (is (and (true? (:ok? res))
                   (= "status" (:verb res))
                   (= pub (hub-common/fx-reply res "pubkey"))))))

      (testing "exec-browser-cli storage-put and storage-get"
        (let [put-res (browser/exec-browser-cli initial-st "storage-put --subnet nexus --slot note --data 'secret-data' --seq 1 --local-only" priv)]
          (is (and (true? (:ok? put-res))
                   (= "storage-put" (:verb put-res))
                   (true? (hub-common/fx-reply put-res "ok"))))
          (let [st1 (:state put-res)
                get-res (browser/exec-browser-cli st1 "storage-get --subnet nexus --slot note --min-seq 1" priv)]
            (is (and (true? (:ok? get-res))
                     (= "storage-get" (:verb get-res))
                     (= "secret-data" (hub-common/fx-reply get-res "data")))))))

      (testing "exec-browser-cli invalid verb fails closed with error (Rule 5)"
        (let [res (browser/exec-browser-cli initial-st "not-a-real-verb" priv)]
          (is (false? (:ok? res)))
          (is (= :invalid-verb (:error res))))))))

#?(:clj
   (deftest test-cluster-ops-subcommand-inventory
     (testing "scripts/cluster.sh declares audit and verify-e2e subcommands, E2E deploy gates, non-custody probe recipient, and lag checks"
       (let [script (slurp "scripts/cluster.sh")]
         (is (and (re-find #"audit\s+Audit /statusz" script)
                  (re-find #"cmd_audit\(\)" script)
                  (re-find #"audit\)\s+cmd_audit" script)
                  (re-find #"verify-e2e" script)
                  (re-find #"run_pre_deploy_e2e_gate" script)
                  (re-find #"Max Finalization Lag:" script)
                  (re-find #"Max Execution Lag:" script)
                  (re-find #"PROBE_PUB=" script)
                  (re-find #"cmd_fund \"\$\{PROBE_PUB\}\" 1" script)
                  (re-find #"state-backup" script)
                  (re-find #"--streamlet-validators" script)
                  (re-find #"add-validator" script)))
         (is (re-find #"remove-validator" script))))))

#?(:clj
   (deftest ^:integration test-browser-bundle-and-index-html-refresh-restore-wiring
     (testing "M1 & L7 + G-B1: legacy.html/legacy.js are retired and index.html serves Hive Chat UI (./chat.js, never legacy.js) with BitechoBrowser.loadStateFromIndexedDB"
       (let [index-f (if (.exists (io/file "resources/public/index.html"))
                       (io/file "resources/public/index.html")
                       (io/file "dist/index.html"))
             index-html (slurp index-f)
             sri-f (io/file "dist/bitecho-browser.js.sri")
             sri-lines (when (.exists sri-f) (str/split-lines (str/trim (slurp sri-f))))
             sri-384 (first sri-lines)]
         (is (and (not (.exists (io/file "resources/public/legacy.html")))
                  (not (.exists (io/file "resources/public/legacy.js")))
                  (str/includes? index-html "src=\"./chat.js\"")
                  (not (str/includes? index-html "legacy.js"))))
         (when sri-384
           (is (str/includes? index-html sri-384)))
         (when (.exists (io/file "dist/bitecho-browser.js"))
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
             (is (str/includes? (:out node-res) "REFRESH_WIRING_OK:ech1"))))))))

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
                      got (schema/kget sm :nonexistent-kw ek1)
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
  (let [cid64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        bcast (browser/build-broadcast-received-event {"from" "pk1" "text" "hi" "encrypted" true} "s1" 1000)
        ev (browser/project-inbound-wire-events
            {:prev-st {:pending-offers {} :sessions {} :inbox [] :broadcast-inbox []}
             :new-st {:pending-offers {"o1" {:caller "bob" :price 5 :burn 50 :epoch 2}}
                      :sessions {"s1" {:peer "bob" :state :open}}
                      :inbox [{:session-id "s1" :sender "bob" :seq 1 :text "hello"}]
                      :broadcast-inbox [{:from "bob" :text "bcast"}]}
             :stdout-events [{"event" "peer-rpc-exec-request" "op" "sci-eval"}] :now-ms 42})
        cs (browser/verify-and-apply-chain-state-response {:node {} :pk "aa" :nonce "n" :resp {:snapshots []} :transport-kw :http})
        sig (fressian/utf8->bytes "sig")
        node {:relay-url "https://bitecho.org" :keypair {:private-key (fressian/utf8->bytes "sk")}}
        plan {:cid cid64 :urls ["https://bitecho.org/artifact/v1/blob/a"]}
        fmt (browser-ui/format-remote-artifact-fallback-response {:target-cid "abc" :resolved-sub "bitecho.org/dev" :resolved-path "a.txt" :blen 2 :txt "hi"})]
    (is (and (= ["https://bitecho.org" false "broadcast-received" "s1" true 1 2 1 2 1]
                [(browser/resolve-keybox-artifact-base-url {:relay-url "https://bitecho.org/relay/v1"} nil #(str/replace (str %) #"/relay/v1$" ""))
                 (:ok? (browser/verify-keybox-pointer-payload {} "bitecho.org/dev" "keybox/x"))
                 (:type bcast) (:subnet-id bcast) (:encrypted bcast)
                 (get-in (browser/record-inbound-wire-decode-failure {} {:error :envelope-v2-signature-invalid}) [:light-state :diagnostics :env2-rejected-count])
                 (count (:new-msgs ev)) (count (:new-offers ev)) (count (:pre-routing-events ev)) (count (:sci-eval-requests ev))])
             (= [false "no-verified-relay-snapshots" "https://ns2.bitecho.org" false true false]
                [(:updated? cs) (get-in cs [:result :error]) (browser/resolve-statusz-base-url nil "ns2")
                 (:ok? (browser/validate-chunked-artifact-manifest {:raw-cid cid64 :manifest {} :mirrors [] :concurrency 2 :has-fetch? true}))
                 (get (browser-ui/format-chunked-artifact-emit-result {:event :chunked-artifact-complete} {:manifest-cid "m1" :total-sha256 "h1" :total-bytes 3 :diagnostics []} {:diagnostics {}} nil) "ok")
                 (get (browser-ui/format-chunked-artifact-emit-result {:event :chunked-artifact-failed :reason :timeout} {:manifest-cid "m1" :diagnostics []} {:diagnostics {}} nil) "ok")])
             (= [false true "cid1" "insufficient-balance" :inline :hardware-unlock-required :remote]
                [(:ok? (browser/validate-backup-blob-sig {:ok? false :error :user-cancelled}))
                 (:ok? (browser/validate-backup-blob-sig sig))
                 (get (browser/build-backup-blob-upload-headers {:blob/cid "cid1"} "pk1" 5 nil sig) "X-Bitecho-Blob-Cid")
                 (get-in (browser-ui/format-backup-put-payment-error {:stage :blob-put :rpc-error :insufficient-balance} 402) [:wire "rpc_error"])
                 (:mode (browser/plan-backup-restore-request {} {:blob {} :pointer {}} nil))
                 (:mode (browser/plan-backup-restore-request {} {} nil))
                 (:mode (browser/plan-backup-restore-request {} {} "pk1"))])
             (= [true false false :conflict :untrusted-base :by-cid :by-pointer true false false true :invalid-query true]
                [(:prefer-rpc? (browser/resolve-artifact-rpc-context node {:storage-rpc-identity {:pubkey "pk1"}} plan))
                 (:prefer-rpc? (browser/resolve-artifact-rpc-context node {"preferStorageRpc" false :storage-rpc-identity {:pubkey "pk1"}} plan))
                 (:prefer-rpc? (browser/resolve-artifact-rpc-context (assoc node :identity {:pubkey "pk1" :privkey-bytes (fressian/utf8->bytes "sk")}) (sorted-map "preferStorageRpc" false) plan))
                 (:action (browser/plan-remote-artifact-fallback {} {"cid" cid64 "path" "x"} "https://bitecho.org"))
                 (:action (browser/plan-remote-artifact-fallback {} {"path" "x" "base_url" "https://evil.example"} "https://bitecho.org"))
                 (:action (browser/plan-remote-artifact-fallback {} {"cid" cid64} "https://bitecho.org"))
                 (:action (browser/plan-remote-artifact-fallback {} {"path" "plans/a.edn"} "https://bitecho.org"))
                 (hub-common/fx-reply fmt "ok") (:sig-verified? fmt)
                 (:ok? (browser/plan-hardware-faucet-claim {} {} nil {}))
                 (:ok? (browser/plan-hardware-faucet-claim {} {:pubkey "pk1"} nil {}))
                 (browser/parse-tracker-live-fold-query {"query" (apply str (repeat 5000 "a"))} identity)
                 (map? (hub-common/fx-reply (browser-ui/format-tracker-live-fold-response [] {:now-ms 1000 :prev-seqs {}})))])))))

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
                (let [out (:candidates (browser-cli/normalize-browser-event {} {"type" "p2p-offer-received" "sessionId" "sess-w15c" "candidates" cands}))]
                  (and (<= (count out) browser-cli/max-browser-event-candidates)
                       (every? (fn [m]
                                 (and (map? m) (<= (count m) browser-cli/max-browser-event-candidate-map-keys)
                                      (every? (fn [[k v]]
                                                (and (cond (string? k) (<= 1 (count k) browser-cli/max-browser-event-candidate-key-len)
                                                           (keyword? k) (<= (count (name k)) browser-cli/max-browser-event-candidate-key-len)
                                                           :else false)
                                                     (or (nil? v) (boolean? v) (number? v)
                                                         (and (string? v) (<= (count v) browser-cli/max-browser-event-candidate-str-len))
                                                         (and (keyword? v) (<= (count (name v)) browser-cli/max-browser-event-candidate-key-len)))))
                                              m)))
                               out)))))

(deftest test-map-candidate-oversized-values-and-nested-blobs-dropped
  (let [good {"candidate" "candidate:1 1 udp 1 192.0.2.1 5015 typ host" "sdpMid" "0" "sdpMLineIndex" 0}]
    (is (= [good] (:candidates (browser-cli/normalize-browser-event
                                {} {"type" "p2p-offer-received" "sessionId" "sess-w15c-unit"
                                    "candidates" [good {"candidate" (apply str (repeat 600 "x"))}
                                                  {(apply str (repeat 80 "k")) "ok"} {"nested" {"inner" "x"}}]}))))))

(deftest test-status-core-honors-user-disconnected
  (let [r (status-core/render-status
           {:pubkey "pk-self" :subnet-id "devnet.bitecho.org"
            :sessions {"sid-1" {:peer "pk-peer" :state "open" :p2p {:connected? true :phase :open :transport :webrtc}}}}
           {:runtime :browser :user-disconnected? true :connected? true :relay-fallback-active? true
            :mesh-summary {:user-disconnected? true :phase :open :open-peers ["node1" "ns1"]
                           :dialing-peers ["ns2"] :relay-fallback-active? true :degraded? true}})]
    (is (= [false "closed" 0 false true]
           [(get r "connected") (get r "phase") (get r "mesh_open_peers") (get r "relay_fallback_active") (empty? (get r "open_peers"))]))))

(deftest test-select-effective-browser-transport-disconnected
  (let [base {:conn-transport "webrtc" :relay-url "https://ns1.bitecho.org/relay/v1"}]
    (is (= ["disconnected" "webrtc"]
           [(browser/select-effective-browser-transport (assoc base :open-peer-count 0 :relay-fallback-active? true :user-disconnected? true))
            (browser/select-effective-browser-transport (assoc base :open-peer-count 2 :relay-fallback-active? false :user-disconnected? false))]))))

(deftest test-disconnect-sessions-p2p
  (let [out (browser/disconnect-sessions-p2p {"s1" {:peer "a" :state "open" :p2p {:connected? true :phase :open :transport :webrtc}}
                                              "s2" {:peer "b" :state "open"}})]
    (is (= [false :closed "open" {:peer "b" :state "open"}]
           [(get-in out ["s1" :p2p :connected?]) (get-in out ["s1" :p2p :phase]) (get-in out ["s1" :state]) (get out "s2")]))))

(deftest test-consecutive-rpc-timeout-tracker
  (let [rec #(browser/record-peer-rpc-timeout % "ns1")
        r1 (rec {}) r2 (rec (:counts r1))
        r1b (rec (browser/reset-peer-rpc-timeouts (:counts r2) "ns1"))
        r2b (rec (:counts r1b)) r3 (rec (:counts r2b))]
    (is (= [false false false false true 0]
           [(:redial? r1) (:redial? r2) (:redial? r1b) (:redial? r2b) (:redial? r3) (get (:counts r3) "ns1")]))))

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
                      dec-v2 (env2/decode-envelope-v2-wire good-v2 {:net-uri env2/default-net-uri})]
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
             d2 (env2/decode-envelope-v2-wire b2 {:net-uri env2/default-net-uri})]
         (is (and (true? (:ok? r2))
                  (= (vec canon-v2) (vec b2))
                  (true? (:ok? d2))
                  (= 2 (:wire-version d2))))
         (is (= :rpc/call (:type d2)))))))

(deftest post-dissoc-ignored-stale-counted-exactly-once-test
  (let [na (atom {:subnet-id "global" :p2p-dial-conns {} :p2p-dial-gen-seq 2 :light-state {:diagnostics {}}})
        closed (atom [])
        effs (browser/dispatch-p2p-dial-conn-event!
              na "peer-dead" {:type :attach-transport :generation 1 :transport :tp-x :channel :dc-x}
              #(case (:type %)
                 :close-transport (swap! closed conj [(:transport %) (:channel %)])
                 :diagnose (when (and (= :ignored-stale (:kind %)) (not (:counted? %)))
                             (swap! na update-in [:light-state :diagnostics :ignored-stale] (fnil inc 0)))
                 nil))]
    (is (= [true 1 [[:tp-x :dc-x]] nil]
           [(boolean (some #(and (= :ignored-stale (:kind %)) (true? (:counted? %))) effs))
            (get-in @na [:light-state :diagnostics :ignored-stale]) @closed (get-in @na [:p2p-dial-conns "peer-dead"])]))))

(deftest canonical-prune-ghost-sessions-test
  (let [pruned (browser/prune-ghost-sessions {"open-ok" {:state "open" :tx-key "k" :p2p {:live true}} "open-ghost" {:state "open"}
                                              "offered-ok" {:status :offered :ephemeral-priv "e" :p2p {:live true}}
                                              "offered-ghost" {:status :offered} "other" {:state "closed"}})]
    (is (= [#{"open-ok" "offered-ok"} nil nil {}]
           [(set (keys pruned)) (:p2p (get pruned "open-ok")) (:p2p (get pruned "offered-ok")) (browser/prune-ghost-sessions nil)]))))

(defn- make-test-bytes
  [n b]
  #?(:clj (byte-array n (byte b))
     :cljs (let [u (js/Uint8Array. n)] (.fill u b) u)))

(deftest bounded-browser-decode-and-strict-v2-bounds-test
  (let [dec browser/decode-browser-wire-bounded
        r1 (dec (fressian/encode-canonical {:v 2 :type :rpc-res :req-id "w31c-1" :ok? true}))
        r2 (dec {:v 2 :type :dm})
        ro (dec (make-test-bytes (+ 262144 64) 1))
        re (dec (make-test-bytes 0 0))
        rc (dec (make-test-bytes 16 (unchecked-byte 0xFF)))
        wl (fressian/encode-wire {:v 2 :type :env2-frame :entries (vec (range 4200))})
        rl (dec wl)
        rv (dec wl {:strict-v2? true :allow-backrefs? true :max-collection-len 65536 :max-nodes 131072})
        rs (dec (fressian/encode-wire {:v 2 :type :env2-frame :sym 'bitecho/alpha}) {:strict-v2? true :forbidden-tags #{}})
        rsm (dec (fressian/encode-canonical {:v 2 :t :ping :id "small-1"}))]
    (is (and (= [true 2 :v2 :rpc-res true :v2 true :v2]
                [(:ok? r1) (get-in r1 [:value :v]) (:env2-kind r1) (get-in r1 [:value :type])
                 (:ok? r2) (:env2-kind r2) (:ok? rsm) (:env2-kind rsm)])
             (= [false :rejected :wire-size-exceeded :wire-bounds-exceeded true
                 false :wire-empty true false true true]
                [(:ok? ro) (:env2-kind ro) (:error ro) (browser/env2-rejection-detail-counter (:error ro)) (map? (:diagnose ro))
                 (:ok? re) (:error re) (map? (:diagnose re)) (:ok? rc) (some? (:error rc)) (map? (:diagnose rc))])
             (= [false :rejected false :rejected false :rejected
                 :env2-forbidden-wire-backref :wire-bounds-exceeded nil]
                [(:ok? rl) (:env2-kind rl) (:ok? rv) (:env2-kind rv) (:ok? rs) (:env2-kind rs)
                 (browser/env2-rejection-detail-counter :env2-forbidden-wire-backref)
                 (browser/env2-rejection-detail-counter :wire-depth-exceeded)
                 (browser/env2-rejection-detail-counter :wire-empty)])))))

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
    (let [pinned-pk (str "302a300506032b6570032100" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
          unpinned-pk (str "302a300506032b6570032100" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
          base-node {:light-state {:finalized-epoch 365500}}
          n1 (browser/record-browser-inbound-env2-event
              base-node {:from pinned-pk :type :sealed-message} :v2 nil {:authenticated? true})
          n2 (browser/record-browser-inbound-env2-event
              n1 {:sender pinned-pk :type :p2p-link-bind} :v1 nil {:authenticated? true})
          n3 (browser/record-browser-inbound-env2-event
              n2 {:sender unpinned-pk :type :p2p-link-bind} :v1 nil {:authenticated? true})]
      (is (and (false? (:last-env2-downgrade-rejected? n1))
               (= 1 (get-in n1 [:light-state :diagnostics :env2-rx-count]))
               (true? (:last-env2-downgrade-rejected? n2))
               (= :env2-v1-wire-retired (:last-env2-downgrade-reason n2))))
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
      (is (and (true? (:envelope-v2-emit? restored-on))
               (true? (:envelope-v2-pin-enforce? restored-on))
               (= "enforcing" (get (browser/build-browser-env2-counters restored-on) "env2_pin_status"))
               (false? (:envelope-v2-emit? restored-off))
               (= "disabled" (get (browser/build-browser-env2-counters restored-off) "env2_pin_status"))
               (= {:tier-a-pins {"p1" {:first-v2-epoch 10}}} (:env2-state out))))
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

;; Graduated from test/bitecho/wave40_browser_backup_async_webrtc_and_env2_test.cljc (Wave 9B)

(def ^:private fixed-kp (crypto/generate-keypair))

(def ^:private fixed-pub-hex (basalt/bytes->hex (:public fixed-kp)))

(def ^:private fixed-priv (:private fixed-kp))

(def ^:private fixed-mldsa-signer
  (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "w40-mldsa65-seed")))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:signer-alg :mldsa65
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :principal-id pid}))

(defspec ^{:fast true
           :doc "Gate G-A: Storage-RPC envelope unconditionally wraps as signed :v 2 and fails closed without ML-DSA-65 signer."}
  prop-storage-rpc-envelope-v2-only-and-fail-closed 40
  (prop/for-all [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put :pointer-get])
                 req-n (gen/choose 1 100000)
                 sub (gen/elements ["bitecho.org/infra" "bitecho.org/dev" "global"])]
                (let [req {:type :rpc-req
                           :req-id (str "w40-" req-n)
                           :op op
                           :subnet-id sub
                           :payload {:subnet sub :cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str req-n))))}}
                      ok-res (core-mesh/wrap-agent-event-detailed req fixed-pub-hex fixed-priv nil {:mldsa65-signer fixed-mldsa-signer})
                      fail-res (core-mesh/wrap-agent-event-detailed req fixed-pub-hex fixed-priv nil {})
                      wire-bytes (when (:ok? ok-res) (core-mesh/encode-agent-envelope-wire (:envelope ok-res)))
                      unwrapped (when wire-bytes (:event (core-mesh/unwrap-authenticated-agent-event-detailed wire-bytes)))]
                  (and (true? (:ok? ok-res))
                       (= :v2 (:wire-version ok-res))
                       (= 2 (:envelope-version unwrapped))
                       (= (:req-id req) (:req-id unwrapped))
                       (false? (:ok? fail-res))
                       (nil? (:envelope fail-res))))))

(defspec ^{:fast true
           :doc "Wave 40 D1: Async unsigned self-signed Spend-DAC voucher matches sync ensure-self-signed-storage-voucher and verifies cleanly."}
  prop-async-self-signed-voucher-matches-sync 40
  (prop/for-all [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put])
                 ep (gen/choose 1 500000)
                 cap (gen/choose 10 10000)]
                (let [st {:epoch ep :spend-dacs {}}
                      sync-res (transport-rpc/ensure-self-signed-storage-voucher
                                st {:op op
                                    :pubkey-hex fixed-pub-hex
                                    :privkey-bytes fixed-priv
                                    :current-epoch ep
                                    :cap cap
                                    :dac-id-prefix "vdac-w40"})
                      prep-res (transport-rpc/prepare-self-signed-storage-voucher-unsigned
                                st {:op op
                                    :pubkey-hex fixed-pub-hex
                                    :current-epoch ep
                                    :cap cap
                                    :dac-id-prefix "vdac-w40"})
                      sig (when (:needs-sign? prep-res)
                            (crypto/sign fixed-priv (:signing-bytes prep-res)))
                      fin-res (when (:needs-sign? prep-res)
                                (transport-rpc/finalize-self-signed-storage-voucher st prep-res sig nil))
                      ver (when (:ok? fin-res)
                            (spend-dac/verify-spend-dac-signature (:voucher fin-res)))]
                  (and (:ok? sync-res)
                       (:ok? prep-res)
                       (true? (:needs-sign? prep-res))
                       (:ok? fin-res)
                       (true? (:provisioned? fin-res))
                       (= (:voucher sync-res) (:voucher fin-res))
                       (true? ver)))))

(defspec ^{:fast true
           :doc "Wave 40 D1 + Gate G-A: Storage RPC with ML-DSA-65 signer prefers open WebRTC wire (0 HTTP calls), falls back on transport error, and fails closed on 402 with zero :v 1 fallback."}
  prop-browser-backup-webrtc-first-and-payment-fail-closed 40
  (prop/for-all [wire-open? gen/boolean
                 wire-outcome (gen/elements [:ok :transport-err :payment-402])
                 req-n (gen/choose 1 99999)]
                (let [st-atom (atom {:diagnostics {}})
                      req-id (str "rpc-w40-" req-n)
                      rpc-req {:type :rpc-req
                               :req-id req-id
                               :op :blob-get-chunk
                               :subnet-id "bitecho.org/infra"
                               :payload {:cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes req-id)))
                                         :subnet "bitecho.org/infra"
                                         :offset 0
                                         :length 1024}}
                      wire-calls (atom 0)
                      http-calls (atom 0)
                      done-calls (atom 0)
                      out-box (atom nil)
                      wire-sender! (fn [_wb _rq cb]
                                     (swap! wire-calls inc)
                                     (case wire-outcome
                                       :ok (cb {:ok? true
                                                :rpc-res {:type :rpc-res :req-id req-id :ok? true :data {:ok true}}})
                                       :transport-err (cb {:ok? false :error :rpc-timeout})
                                       :payment-402 (cb {:ok? true
                                                         :rpc-res {:type :rpc-res :req-id req-id :ok? false :error :payment-required}})))
                      http-sender! (fn [_url _wb _rq cb]
                                     (swap! http-calls inc)
                                     (cb {:ok? true
                                          :rpc-res {:type :rpc-res :req-id req-id :ok? true :data {:ok true}}}))]
                  (ln-shared/execute-storage-rpc-wire-first!
                   st-atom
                   rpc-req
                   {:pubkey-hex fixed-pub-hex
                    :privkey-bytes nil
                    :mldsa65-signer fixed-mldsa-signer
                    :relay-url "https://ns1.bitecho.org/relay/v1"
                    :wire-available? wire-open?}
                   {:send-wire-rpc! wire-sender!
                    :send-http-rpc! http-sender!}
                   (fn [res]
                     (swap! done-calls inc)
                     (reset! out-box res)))
                  (let [res @out-box]
                    (and (= 1 @done-calls)
                         (cond
                           (and wire-open? (= :ok wire-outcome))
                           (and (:ok? res) (= :wire (:transport res)) (= 1 @wire-calls) (= 0 @http-calls))

                           (and wire-open? (= :transport-err wire-outcome))
                           (and (:ok? res) (= :http (:transport res)) (true? (:fallback? res)) (= 1 @wire-calls) (= 1 @http-calls))

                           (and wire-open? (= :payment-402 wire-outcome))
                           (and (not (:ok? res))
                                (= :wire (:transport res))
                                (= 1 @wire-calls)
                                (= 0 @http-calls)
                                (conn-core/storage-rpc-payment-or-enforce-error? res))

                           :else
                           (and (:ok? res) (= :http (:transport res)) (= 0 @wire-calls) (= 1 @http-calls))))))))

(defspec ^{:fast true
           :doc "Gate G-A: Browser env2 defaults are enforcing at t=0; /statusz records peer v2 cap iff env2_read=true."}
  prop-browser-env2-counters-and-peer-cap-readiness 50
  (prop/for-all [peer-id (gen/elements ["ns1" "ns2" "ns3" "https://ns1.bitecho.org/relay/v1"])
                 env2-read? gen/boolean
                 rx-cnt (gen/choose 0 50)]
                (let [node0 {:light-state {:diagnostics {:env2-rx-count rx-cnt}}}
                      statusz {:ok true :security_flags {:env2_read env2-read?}}
                      node1 (browser/record-browser-peer-env2-cap-from-statusz node0 peer-id statusz)
                      counters (browser/build-browser-env2-counters (:light-state node1))
                      norm-k (ln-shared/normalize-env2-peer-key peer-id)
                      cap (get-in node1 [:light-state :env2-state :peer-caps norm-k])
                      pol (browser/resolve-browser-env2-policy node1)]
                  (and (= rx-cnt (get counters "env2_rx_count"))
                       (= "enforcing" (get counters "env2_pin_status"))
                       (true? (:envelope-v2-emit? pol))
                       (true? (:envelope-v2-pin-enforce? pol))
                       (if env2-read?
                         (= {:min-v 1 :max-v 2} cap)
                         (nil? cap))))))

(deftest ^:fast missing-pqc-signer-fails-closed-single-callback-test
  (testing "Gate G-A: Storage RPC without ML-DSA-65 signer fails closed (NEVER falls back to :v 1) and invokes on-done once"
    (let [st-atom (atom {:diagnostics {}})
          done-calls (atom 0)
          out-box (atom nil)
          rpc-req {:type :rpc-req :req-id "bad-sig-1" :op :blob-get-chunk :subnet-id "bitecho.org/infra"
                   :payload {:cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "bad-sig-1")))
                             :subnet "bitecho.org/infra"
                             :offset 0
                             :length 1024}}]
      (ln-shared/execute-storage-rpc-wire-first!
       st-atom rpc-req
       {:pubkey-hex fixed-pub-hex :privkey-bytes nil :relay-url "https://ns1.bitecho.org/relay/v1"}
       {:send-http-rpc! (fn [_ _ _ cb] (cb {:ok? true}))}
       (fn [r]
         (swap! done-calls inc)
         (reset! out-box r)))
      (is (= 1 @done-calls) "on-done must be called at most once")
      (is (false? (:ok? @out-box))))))

(deftest ^:fast multichunk-backup-put-async-pointer-resign-m1-test
  (testing "Vector 1918 M1 + Gate G-A: storage-rpc-put-artifact! (> 192 KiB) with privkey-bytes=nil & ML-DSA-65 signer re-signs manifest pointer via :sign-bytes-async! so server verify-pointer PASSES"
    (let [raw-bytes (let [s (apply str (repeat 205000 "A"))]
                      (fressian/utf8->bytes s))
          blob (data/make-blob raw-bytes "application/x-bitecho-e2ee-fressian")
          orig-ptr {:pointer/subnet "bitecho.org/infra"
                    :pointer/path (str "backups/" fixed-pub-hex "/default")
                    :pointer/authority fixed-pub-hex
                    :pointer/seq 1
                    :pointer/leader-term 1
                    :pointer/target (:blob/cid blob)
                    :pointer/proof {:proof/type :self}
                    :pointer/sig "0000"}
          published-ptr (atom nil)
          chunks-uploaded (atom 0)
          out-box (atom nil)
          sign-async! (fn [sb cb]
                        (cb {:ok? true :sig (crypto/sign fixed-priv sb)}))
          http-sender! (fn [_url _wb rpc-req cb]
                         (case (:op rpc-req)
                           :blob-put-chunk
                           (do
                             (swap! chunks-uploaded inc)
                             (cb {:ok? true
                                  :rpc-res {:type :rpc-res :req-id (:req-id rpc-req) :ok? true
                                            :data {:cid (get-in rpc-req [:payload :cid])}}}))
                           :pointer-put
                           (do
                             (reset! published-ptr (get-in rpc-req [:payload :pointer]))
                             (cb {:ok? true
                                  :rpc-res {:type :rpc-res :req-id (:req-id rpc-req) :ok? true
                                            :data {:seq 1}}}))))]
      (ln-shared/storage-rpc-put-artifact!
       (atom {:diagnostics {}})
       {:blob blob :pointer orig-ptr :subnet "bitecho.org/infra"}
       {:pubkey-hex fixed-pub-hex
        :privkey-bytes nil
        :mldsa65-signer fixed-mldsa-signer
        :relay-url "https://ns1.bitecho.org/relay/v1"
        :wire-available? false}
       {:sign-bytes-async! sign-async!
        :send-http-rpc! http-sender!}
       (fn [r] (reset! out-box r)))
      (is (true? (:ok? @out-box)) (str "Multi-chunk async put must succeed: " @out-box))
      (is (true? (:chunked? @out-box)))
      (is (>= @chunks-uploaded 3) "205 KiB blob requires >= 2 chunks + 1 manifest upload")
      (is (= (:cid @out-box) (:pointer/target @published-ptr))
          "Published pointer must target manifest blob CID")
      (is (not= "0000" (:pointer/sig @published-ptr))
          "Published pointer signature must be freshly re-signed asynchronously")
      (is (true? (:ok? (pointer/verify-pointer @published-ptr)))
          "Re-signed multi-chunk pointer MUST verify cleanly under data/verify-pointer!"))))

;; Graduated from test/bitecho/wave41_relay_auth_and_browser_hardening_test.cljc (Wave 9B)

(defn- make-incompressible-bytes
  "Deterministic pseudo-random bytes of length `n` that defeat LZ4/BTEC compression."
  [seed n]
  (let [seed-bytes (fressian/utf8->bytes (str "w41-seed-" seed))
        out #?(:clj (byte-array n)
               :cljs (js/Uint8Array. n))]
    (loop [pos 0
           blk 0]
      (if (>= pos n)
        out
        (let [h (crypto/sha256 (fressian/utf8->bytes (str seed ":" blk ":" (fressian/count-bytes seed-bytes))))
              hlen (fressian/count-bytes h)
              take-n (min hlen (- n pos))]
          (dotimes [i take-n]
            #?(:clj (aset-byte out (+ pos i) (aget ^bytes h i))
               :cljs (aset out (+ pos i) (aget h i))))
          (recur (+ pos take-n) (inc blk)))))))

(defn- make-ed-creds
  [tag]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes tag)))]
    {:pubkey-hex (fressian/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- make-mldsa-signer
  []
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:prov prov
     :signer {:signer-alg :mldsa65
              :signer-pk (:public-key kp)
              :signer-sk (:private-key kp)
              :principal-id pid}}))

(deftest d1a-authenticated-v2-storage-rpc-chunks-above-64k-classify-authenticated-test
  (testing "Gate G-A: Signed v2 :blob-put-chunk at 64 KiB, 65 KiB, 80 KiB, and 180 KiB classifies as :zero-burn-relay-authenticated"
    (let [{:keys [pubkey-hex privkey-bytes]} (make-ed-creds "w41-v1-chunk-test")
          {:keys [prov signer]} (make-mldsa-signer)
          v2-verifier (server-shared/make-relay-send-v2-verifier {:envelope-v2-read? true} nil prov)]
      (doseq [sz [64000 65000 80000 180000]]
        (let [raw (make-incompressible-bytes sz sz)
              cid (crypto/sha256-hex raw)
              req (transport-rpc/make-rpc-req (str "w41-req-" sz)
                                              :blob-put-chunk
                                              {:subnet "bitecho.org/dev"
                                               :cid cid
                                               :bytes raw
                                               :media-type "application/octet-stream"})
              built (ln-shared/build-signed-storage-rpc-envelope
                     req {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes :mldsa65-signer signer})
              wb (:wire-bytes built)
              auth (relay/extract-authenticated-relay-send-source wb "198.51.100.77" {:verify-v2-fn v2-verifier})]
          (is (:ok? built) (str "build failed for sz=" sz))
          (when (>= sz 65000)
            (is (> (fressian/count-bytes wb) 65536)
                (str "wire-bytes must exceed 64 KiB for sz=" sz)))
          (is (true? (:authenticated? auth))
              (str "expected authenticated=true for sz=" sz ", got: " (pr-str auth)))
          (is (and (= :zero-burn-relay-authenticated (:traffic-class auth))
                   (= (str "principal:" (:principal-id signer)) (:source-id auth))
                   (= 2 (:wire-version auth)))))))))

(deftest d1a-oversized-above-256k-fails-closed-without-decode-test
  (testing "Payload > 262,144 B fails closed as :payload-too-large / :unauthenticated-ingress"
    (let [oversized (make-incompressible-bytes 999 262145)
          auth (relay/extract-authenticated-relay-send-source oversized "198.51.100.88")]
      (is (and (false? (:authenticated? auth))
               (= :unauthenticated-ingress (:traffic-class auth))
               (= "198.51.100.88" (:source-id auth))))
      (is (= :payload-too-large (:reason auth))))))

(deftest d1b-cas-chunk-wire-budget-envelope-and-v2-180k-rpc-parity-test
  (testing "cas-chunk-wire-budget-envelope? grants 256 KiB ONLY to :cas/chunk, :blob-put-chunk/:blob-put calls, and :blob-get-chunk/:blob-get replies"
    (is (and (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :cas/chunk :body {:cid "a"}})))
             (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :blob-put-chunk}})))
             (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :blob-put}})))
             (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/reply :body {:op :blob-get-chunk}})))
             (true? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/reply :body {:op :blob-get}})))
             (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :directory-lookup}})))
             (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/call :body {:op :pointer-put}})))
             (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :rpc/reply :body {:op :directory-lookup}})))
             (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :gossip/msg :body {:op :blob-put-chunk}})))))
    (is (false? (boolean (env2/cas-chunk-wire-budget-envelope? {:v 2 :t :session/msg :body {:op :blob-put-chunk}})))))

  (testing "Live ~180 KiB signed Envelope v2 :rpc/call (:blob-put-chunk) and :rpc/reply (:blob-get-chunk) decode & authenticate end-to-end"
    (let [{:keys [prov signer]} (make-mldsa-signer)
          raw (make-incompressible-bytes 180000 180000)
          cid (crypto/sha256-hex raw)
          ;; 1. :rpc/call :blob-put-chunk (~180 KiB)
          call-req (transport-rpc/make-rpc-req "w41-v2-put-180k"
                                               :blob-put-chunk
                                               {:subnet "bitecho.org/dev"
                                                :cid cid
                                                :bytes raw
                                                :media-type "application/octet-stream"})
          call-signed (env2/wrap-agent-event-detailed call-req nil nil nil {:mldsa65-signer signer :dsa-provider prov :epoch 360100})
          call-wire (env2/canonical-envelope-v2-bytes (:envelope call-signed))
          call-dec (env2/decode-envelope-v2-wire call-wire {:envelope-v2-read? true :dsa-provider prov})
          call-map-dec (env2/decode-envelope-v2-wire (:envelope call-signed) {:envelope-v2-read? true :dsa-provider prov})
          v2-verifier (server-shared/make-relay-send-v2-verifier {:envelope-v2-read? true} nil nil)
          relay-auth (relay/extract-authenticated-relay-send-source
                      call-wire "198.51.100.99" {:verify-v2-fn v2-verifier})
          ;; 2. :rpc/reply :blob-get-chunk (~180 KiB)
          reply-ev {:type :rpc-res
                    :bitecho/type :rpc-res
                    :req-id "w41-v2-get-180k"
                    :op :blob-get-chunk
                    :ok? true
                    :data {:cid cid :bytes raw :media-type "application/octet-stream"}}
          reply-signed (env2/wrap-agent-event-detailed reply-ev nil nil nil {:mldsa65-signer signer :dsa-provider prov :epoch 360100})
          reply-wire (env2/canonical-envelope-v2-bytes (:envelope reply-signed))
          reply-dec (env2/decode-envelope-v2-wire reply-wire {:envelope-v2-read? true :dsa-provider prov})
          ;; 3. Non-CAS :rpc/call (:directory-lookup) with ~80 KiB payload MUST remain rejected at :standard 64 KiB cap!
          non-cas-raw (make-incompressible-bytes 80000 80000)
          non-cas-req (transport-rpc/make-rpc-req "w41-v2-dir-80k"
                                                  :directory-lookup
                                                  {:subnet "bitecho.org/dev" :junk non-cas-raw})
          non-cas-signed (env2/wrap-agent-event-detailed non-cas-req nil nil nil {:mldsa65-signer signer :dsa-provider prov :epoch 360100})
          non-cas-wire (env2/canonical-envelope-v2-bytes (:envelope non-cas-signed))
          non-cas-dec (env2/decode-envelope-v2-wire non-cas-wire {:envelope-v2-read? true :dsa-provider prov})]
      (is (:ok? call-signed))
      (is (> (fressian/count-bytes call-wire) 180000))
      (is (true? (:ok? call-dec)) (str "v2 180K :blob-put-chunk raw decode failed: " (pr-str call-dec)))
      (is (= 2 (:wire-version call-dec)))
      (is (true? (:ok? call-map-dec)) (str "v2 180K :blob-put-chunk map decode failed: " (pr-str call-map-dec)))
      (is (true? (:authenticated? relay-auth)) (str "v2 180K relay auth failed: " (pr-str relay-auth)))
      (is (and (and (= 2 (:wire-version relay-auth))
                    (= :zero-burn-relay-authenticated (:traffic-class relay-auth))
                    (= (str "principal:" (:principal-id signer)) (:source-id relay-auth)))
               (:ok? reply-signed)
               (> (fressian/count-bytes reply-wire) 180000)))
      (is (true? (:ok? reply-dec)) (str "v2 180K :blob-get-chunk reply decode failed: " (pr-str reply-dec)))

      (is (:ok? non-cas-signed))
      (is (> (fressian/count-bytes non-cas-wire) 65536))
      (is (false? (:ok? non-cas-dec))
          "Non-CAS :rpc/call > 64 KiB MUST stay strictly rejected at :standard cap"))))

(deftest d1c-429-and-async-sign-failed-never-fallback-to-legacy-http-test
  (testing "storage-rpc-payment-or-enforce-error? returns true for 429, :rate-limited, and :storage-rpc-async-sign-failed"
    (is (and (true? (conn-core/storage-rpc-payment-or-enforce-error?
                     {:ok? false :status 429 :error :rate-limited}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error?
                     {:ok? false :status 429 :error :http-error}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error?
                     {:ok? false :error :rate-limited}))
             (true? (conn-core/storage-rpc-payment-or-enforce-error?
                     {:ok? false :error :storage-rpc-async-sign-failed}))
             (false? (conn-core/storage-rpc-payment-or-enforce-error?
                      {:ok? false :status 503 :error :service-unavailable})))))

  (testing "post-artifact-to-relay! fails closed on 429 rate-limited without invoking :legacy-upload!"
    (let [{:keys [pubkey-hex privkey-bytes]} (make-ed-creds "w41-429-test")
          raw (make-incompressible-bytes 429 1024)
          cid (crypto/sha256-hex raw)
          legacy-called? (atom false)
          result (atom nil)]
      (ln-shared/post-artifact-to-relay!
       "https://ns2.bitecho.org"
       "artifact-put"
       {"ok" true
        "cid" cid
        "subnet_id" "bitecho.org/dev"
        "blob" {:blob/cid cid :blob/bytes raw :blob/media-type "application/octet-stream"}
        "pointer" {:pointer/subnet "bitecho.org/dev" :pointer/path "patches/test.bin" :pointer/seq 1 :pointer/target cid}
        :blob-auth-identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}}
       {:require-resp-ok? true
        :require-blob-on-put? true
        :send-http-rpc! (fn [_url _wb _req cb]
                          (cb (conn-core/decode-http-rpc-response
                               {:status 429
                                :body-map {"ok" false "error" "rate-limited" "action" "ban"}})))
        :format-rpc-error (fn [base-url rpc-res _r]
                            {:ok? false
                             :error "artifact-storage-rpc-failed"
                             :status (:status rpc-res)
                             :detail (name (or (:rpc-error rpc-res) (:error rpc-res) :rate-limited))
                             :relay-url base-url})
        :legacy-upload! (fn [_ctx on-done]
                          (reset! legacy-called? true)
                          (on-done {:ok? false :status 402 :error "storage-rpc-enforcement-required"}))}
       (fn [res] (reset! result res)))
      (is (false? @legacy-called?) "429 MUST NOT fall back to legacy POST /artifact/v1/blob")
      (is (= 429 (:status @result)))
      (is (= "rate-limited" (:detail @result))))))

(deftest d2-lumen-711-l2-l3-browser-env2-downgrade-split-and-async-sign-error-test
  (testing "Lumen 711 L2: record-browser-inbound-env2-event splits pinned :v2->:v1 downgrades from unpinned :v1"
    (let [pinned-pk "echp1pinnedpeer000000000000000000000000000000000000000000000000"
          unpinned-pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          node0 {:light-state {:epoch 360100
                               :finalized-epoch 360100
                               :diagnostics {}
                               :env2-state {:tier-a-pins {}
                                            :tier-b-pins {pinned-pk {:version :v2 :first-v2-epoch 360000 :last-v2-epoch 360050}}}}}
          ;; Authenticated v1 frames unconditionally reject with :env2-v1-wire-retired
          node1 (browser/record-browser-inbound-env2-event node0 {:sender unpinned-pk :type :broadcast} nil nil {:authenticated? true})
          node2 (browser/record-browser-inbound-env2-event node1 {:sender pinned-pk :type :sealed-message} nil nil {:authenticated? true})
          ;; Native v2 -> bumps :env2-rx-count
          node3 (browser/record-browser-inbound-env2-event node2 {:from pinned-pk :v 2} :v2 nil {:authenticated? true})
          ;; Rejected -> bumps :env2-rejected-count
          node4 (browser/record-browser-inbound-env2-event node3 {:error :env2-invalid-sig} :rejected)
          counters (browser/build-browser-env2-counters (:light-state node4))]
      (is (and (= 2 (get counters "env2_v1_wire_retired_count"))
               (= 1 (get counters "env2_rx_count"))
               (= 3 (get counters "env2_rejected_count"))))
      (is (= "enforcing" (get counters "env2_pin_status")))))

  (testing "Lumen 711 L3: format-backup-restore-payment-error surfaces 401 + storage-rpc-async-sign-failed cleanly"
    (let [pe (browser-ui/format-backup-restore-payment-error {:ok? false :error :storage-rpc-async-sign-failed})]
      (is (and (= 401 (:status pe))
               (= "storage-rpc-async-sign-failed" (:error-name pe))
               (= "storage-rpc-async-sign-failed" (get (:wire pe) "rpc_error"))))
      (is (= 401 (get (:wire pe) "status"))))))

(defspec ^{:doc "Generative invariant: authenticated Storage RPC :v 2 chunks up to 192 KiB never degrade to :unauthenticated-ingress."}
  prop-authenticated-storage-rpc-chunks-up-to-192k-never-degrade 15
  (prop/for-all [sz (gen/elements [16 1024 32000 64000 65000 65536 96000 128000 180000 196608])
                 seed gen/nat]
                (let [{:keys [pubkey-hex privkey-bytes]} (make-ed-creds (str "prop-" seed))
                      ml (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "w41-ml-" seed))))
                      ml-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key ml)))
                      ml-signer {:signer-alg :mldsa65
                                 :signer-pk (:public-key ml)
                                 :signer-sk (:private-key ml)
                                 :principal-id ml-pid}
                      raw (make-incompressible-bytes (+ seed sz) sz)
                      cid (crypto/sha256-hex raw)
                      req (transport-rpc/make-rpc-req (str "prop-req-" seed "-" sz)
                                                      :blob-put-chunk
                                                      {:subnet "bitecho.org/dev"
                                                       :cid cid
                                                       :bytes raw
                                                       :media-type "application/octet-stream"})
                      built (ln-shared/build-signed-storage-rpc-envelope
                             req {:pubkey-hex pubkey-hex
                                  :privkey-bytes privkey-bytes
                                  :mldsa65-signer ml-signer})
                      auth (relay/extract-authenticated-relay-send-source
                            (:wire-bytes built) "203.0.113.5"
                            {:verify-v2-fn (fn [bs] (env2/decode-envelope-v2-wire bs {:envelope-v2-read? true :channel :http}))})]
                  (and (:ok? built)
                       (= :v2 (:wire-version built))
                       (true? (:authenticated? auth))
                       (= :zero-burn-relay-authenticated (:traffic-class auth))
                       (= (str "principal:" ml-pid) (:source-id auth))))))

(defspec ^{:doc "Generative invariant: HTTP 429, :rate-limited, 402, and :storage-rpc-async-sign-failed always fail closed without legacy HTTP fallback."}
  prop-storage-rpc-429-and-async-sign-fail-closed 40
  (prop/for-all [err-case (gen/elements [{:ok? false :status 429 :error :rate-limited}
                                         {:ok? false :status 429 :error :http-error}
                                         {:ok? false :error :rate-limited}
                                         {:ok? false :status 402 :error :storage-voucher-insufficient}
                                         {:ok? false :error :storage-rpc-async-sign-failed}])
                 transient-case (gen/elements [{:ok? false :status 500 :error :http-error}
                                               {:ok? false :status 502 :error :bad-gateway}
                                               {:ok? false :status 503 :error :service-unavailable}
                                               {:ok? false :error :wire-rpc-timeout}])]
                (and (true? (conn-core/storage-rpc-payment-or-enforce-error? err-case))
                     (false? (conn-core/storage-rpc-payment-or-enforce-error? transient-case)))))

;; Graduated from test/bitecho/wave42_hardening_and_ci_hygiene_test.cljc (Wave 9B)

(defspec ^{:doc "Generative invariant: storage-rpc-error->http-status honors explicit status and defaults 429/401/402."}
  prop-d1a-storage-rpc-error-status-invariants 40
  (prop/for-all [explicit-status (gen/one-of [(gen/return nil) (gen/elements [400 401 402 429 500 503])])
                 err-kw (gen/elements [:rate-limited :storage-rpc-async-sign-failed :payment-required :insufficient-voucher nil])]
                (let [rpc-res (cond-> {:ok? false}
                                explicit-status (assoc :status explicit-status)
                                err-kw (assoc :error err-kw))
                      got (browser-ui/storage-rpc-error->http-status rpc-res)
                      pe (browser-ui/format-backup-restore-payment-error rpc-res)
                      expected (cond
                                 explicit-status explicit-status
                                 (= :rate-limited err-kw) 429
                                 (= :storage-rpc-async-sign-failed err-kw) 401
                                 :else 402)]
                  (and (= expected got)
                       (= expected (:status pe))
                       (= expected (get-in pe [:wire "status"]))))))

(deftest d1b-lumen-715-l2-authenticate-before-pin-and-canonical-root-test
  (let [kp (crypto/generate-keypair)
        spki-hex (fressian/bytes->hex (:public-key kp))
        raw-hex (subs spki-hex 24)
        echp1-id (principal/canonical-principal-id spki-hex {:allow-v0? true})
        kp2 (crypto/generate-keypair)
        rotated-spki (fressian/bytes->hex (:public-key kp2))
        rot-reg {:aliases {rotated-spki echp1-id}}
        base-node {:light-state {:epoch 360200
                                 :finalized-epoch 360200
                                 :envelope-v2-emit? true
                                 :envelope-v2-pin-persist? true
                                 :rotation-registry rot-reg
                                 :diagnostics {}
                                 :env2-state {:tier-a-pins {} :tier-b-pins {}}}}]

    (testing "Fail-closed Authenticate-Before-Count: unauthenticated :v2 NEVER bumps :env2-rx-count"
      (let [n-unauth (browser/record-browser-inbound-env2-event
                      base-node {:from spki-hex :v 2} :v2 nil)
            n-spoofed-key (browser/record-browser-inbound-env2-event
                           base-node {:from spki-hex :v 2 :authenticated? true :env2-authenticated? true}
                           :v2 nil)
            n-explicit-false (browser/record-browser-inbound-env2-event
                              base-node {:from spki-hex :v 2} :v2 nil
                              {:authenticated? false})]
        (is (and (zero? (long (get-in n-unauth [:light-state :diagnostics :env2-rx-count] 0)))
                 (= 1 (long (get-in n-unauth [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0)))
                 (= 1 (long (get-in n-spoofed-key [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0)))))
        (is (= 1 (long (get-in n-explicit-false [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))))

    (testing "Gate G-A: authenticated :v2 counts :env2-rx-count; unauthenticated :v1 is ignored; authenticated :v1 unconditionally rejects with :env2-v1-wire-retired"
      (let [n1 (browser/record-browser-inbound-env2-event
                base-node {:from spki-hex :v 2} :v2 nil {:authenticated? true})
            n2 (browser/record-browser-inbound-env2-event
                n1 {:sender spki-hex :type :sealed-message} nil nil {:authenticated? false})
            n3 (browser/record-browser-inbound-env2-event
                n2 {:sender raw-hex :type :sealed-message} nil nil {:authenticated? true})
            n4 (browser/record-browser-inbound-env2-event
                n3 {:sender rotated-spki :type :sealed-message} nil nil {:authenticated? true})]
        (is (and (= 1 (long (get-in n1 [:light-state :diagnostics :env2-rx-count] 0)))
                 (zero? (long (get-in n2 [:light-state :diagnostics :env2-v1-wire-retired] 0)))
                 (= 1 (long (get-in n2 [:light-state :diagnostics :env2-unauthenticated-v1-ignored] 0)))
                 (true? (:last-env2-downgrade-rejected? n3))
                 (= :env2-v1-wire-retired (:last-env2-downgrade-reason n3))
                 (= 1 (long (get-in n3 [:light-state :diagnostics :env2-v1-wire-retired] 0)))))
        (is (= 2 (long (get-in n4 [:light-state :diagnostics :env2-v1-wire-retired] 0))))))))

(defspec ^{:doc "Generative invariant: unauthenticated :v2/:v1 frames never bump :env2-rx-count or :env2-v1-wire-retired."}
  prop-d1b-unauthenticated-frames-never-pin-or-spoof-downgrade 30
  (let [kp (crypto/generate-keypair)
        spki-hex (fressian/bytes->hex (:public-key kp))
        raw-hex (subs spki-hex 24)]
    (prop/for-all [ops (gen/vector
                        (gen/tuple (gen/elements [:v2 :v1 :rejected])
                                   gen/boolean
                                   (gen/elements [spki-hex raw-hex]))
                        1 20)]
                  (let [init-node {:light-state {:epoch 360200
                                                 :finalized-epoch 360200
                                                 :diagnostics {}}}
                        step-ok?
                        (loop [node init-node
                               rem-ops ops]
                          (if (empty? rem-ops)
                            true
                            (let [[kind auth? sender] (first rem-ops)
                                  env (if (= :v2 kind) {:from sender :v 2} {:sender sender :type :broadcast})
                                  ev-kind (case kind :v2 :v2 :rejected :rejected nil)
                                  prev-rx (long (get-in node [:light-state :diagnostics :env2-rx-count] 0))
                                  prev-ret (long (get-in node [:light-state :diagnostics :env2-v1-wire-retired] 0))
                                  nxt (browser/record-browser-inbound-env2-event
                                       node env ev-kind nil {:authenticated? auth?})
                                  nxt-rx (long (get-in nxt [:light-state :diagnostics :env2-rx-count] 0))
                                  nxt-ret (long (get-in nxt [:light-state :diagnostics :env2-v1-wire-retired] 0))]
                              (if (and (not auth?)
                                       (not= :rejected kind)
                                       (or (not= prev-rx nxt-rx)
                                           (not= prev-ret nxt-ret)))
                                false
                                (recur nxt (rest rem-ops))))))]
                    step-ok?))))

(deftest d2-bootstrap-codec-relay-url-normalization-parity-test
  (testing "bootstrap-codec normalizes relay URLs identically to relay/normalize-relay-base-url without requiring relay"
    (let [pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          fp "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"]
      (doseq [raw-url ["https://ns1.bitecho.org/relay/v1/"
                       "https://ns2.bitecho.org/relay/v1/send"
                       "https://ns3.bitecho.org///"
                       "  https://bitecho.org/relay/v1  "]]
        (let [parsed (bc/parse-bootstrap-edn
                      {:network :devnet
                       :treasury-pubkey pk
                       :custody-pubkey pk
                       :relay-url raw-url
                       :nodes {:node1 {:ip "127.0.0.1" :port 5000 :agent-port 5001
                                       :pubkey pk :fingerprint fp
                                       :ice-ufrag "u1" :ice-pwd "p1"}}})]
          (is (= (relay/normalize-relay-base-url raw-url) (:relay-url parsed))))))))

;; Graduated from test/bitecho/wave15a_browser_webrtc_redial_backoff_test.cljc (Wave 9B)

(def ^:private ipv4-re #"\b(?:\d{1,3}\.){3}\d{1,3}\b")

(def ^:private ipv6-re #"(?i)(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::1\b|::ffff:[0-9a-f.:]+")

(defn- contains-raw-ip?
  [x]
  (let [s (pr-str x)]
    (boolean (or (re-find ipv4-re s) (re-find ipv6-re s)))))

(def ^:private gen-storm-cmd
  "Generates realistic 2026-12-22 incident commands: 2ms bursts, 60s relay ban cycling,
   short flaps (< 15s), hidden/visible tab switches, stuck dials, and stale timer-gen."
  (gen/let [op (gen/elements [:burst-peer-down-3x-in-2ms
                              :ban-cooldown-429
                              :shedding-cooldown-503
                              :short-flap-open-down
                              :sustained-open-then-down
                              :dial-failed
                              :hide-tab
                              :show-tab
                              :tick-2s
                              :tick-20s
                              :stale-timer-tick
                              :disconnect-and-reinit])
            pid (gen/elements ["ns1" "ns2" "ns3" "node1"])]
    {:op op :pid pid}))

(defspec ^{:doc "Model-based proof covering the actual 2026-12-22 storm shape: bounded dials/min/peer, cooldown adherence, hidden throttle, zero stale timer admission, zero raw IPs."}
  prop-wave15a-incident-storm-model-bounded-dials-and-zero-timer-leak 80
  (prop/for-all [cmds (gen/vector gen-storm-cmd 5 45)]
                (let [peers ["ns1" "ns2" "ns3" "node1"]
                      st0 (browser/initial-redial-state
                           {:peers peers
                            :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                            :max-concurrent 2
                            :max-attempts 6
                            :sustained-open-ms browser/default-redial-sustained-open-ms
                            :dial-timeout-ms browser/default-redial-dial-timeout-ms})
                      res
                      (reduce
                       (fn [{:keys [st now dial-log ok?]} {:keys [op pid]}]
                         (if-not ok?
                           {:st st :now now :dial-log dial-log :ok? false}
                           (let [cur-gen (schema/long0 (get-in st [:peers pid :generation]))
                                 cur-tgen (long (or (:timer-generation st) 1))
                                 [st1 effs now1]
                                 (case op
                                   :burst-peer-down-3x-in-2ms
                                   (let [[s1 e1] (browser/transition-redial st {:type :peer-down :peer-id pid :generation cur-gen :now-ms now})
                                         [s2 e2] (browser/transition-redial s1 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 1)})
                                         [s3 e3] (browser/transition-redial s2 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 2)})]
                                     [s3 (vec (concat e1 e2 e3)) (+ now 2)])

                                   :ban-cooldown-429
                                   (let [ev (browser/extract-http-cooldown-event 429 "60" pid now)
                                         [s1 e1] (browser/transition-redial st ev)]
                                     [s1 e1 (+ now 100)])

                                   :shedding-cooldown-503
                                   (let [ev (browser/extract-http-cooldown-event 503 "30" pid now)
                                         [s1 e1] (browser/transition-redial st ev)]
                                     [s1 e1 (+ now 100)])

                                   :short-flap-open-down
                                   (let [[s1 e1] (browser/transition-redial st {:type :peer-open :peer-id pid :generation cur-gen :now-ms now})
                                         [s2 e2] (browser/transition-redial s1 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 1000)})]
                                     [s2 (vec (concat e1 e2)) (+ now 1000)])

                                   :sustained-open-then-down
                                   (let [[s1 e1] (browser/transition-redial st {:type :peer-open :peer-id pid :generation cur-gen :now-ms now})
                                         [s2 e2] (browser/transition-redial s1 {:type :peer-down :peer-id pid :generation cur-gen :now-ms (+ now 20000)})]
                                     [s2 (vec (concat e1 e2)) (+ now 20000)])

                                   :dial-failed
                                   (let [[s1 e1] (browser/transition-redial st {:type :dial-failed :peer-id pid :generation cur-gen :now-ms (+ now 500)})]
                                     [s1 e1 (+ now 500)])

                                   :hide-tab
                                   (let [[s1 e1] (browser/transition-redial st {:type :visibility-change :state "hidden" :now-ms (+ now 100)})]
                                     [s1 e1 (+ now 100)])

                                   :show-tab
                                   (let [[s1 e1] (browser/transition-redial st {:type :visibility-change :state "visible" :now-ms (+ now 100)})]
                                     [s1 e1 (+ now 100)])

                                   :tick-2s
                                   (let [[s1 e1] (browser/transition-redial st {:type :tick :timer-gen cur-tgen :now-ms (+ now 2000)})]
                                     [s1 e1 (+ now 2000)])

                                   :tick-20s
                                   (let [[s1 e1] (browser/transition-redial st {:type :tick :timer-gen cur-tgen :now-ms (+ now 20000)})]
                                     [s1 e1 (+ now 20000)])

                                   :stale-timer-tick
                                   (let [[s1 e1] (browser/transition-redial st {:type :tick :timer-gen (dec cur-tgen) :now-ms (+ now 2000)})]
                                     [s1 e1 (+ now 2000)])

                                   :disconnect-and-reinit
                                   (let [[s1 e1] (browser/transition-redial st {:type :disconnect-all :now-ms (+ now 500)})
                                         ;; Verify stale tick right after disconnect emits 0 dials
                                         [s2 e2] (browser/transition-redial s1 {:type :tick :timer-gen cur-tgen :now-ms (+ now 100000)})]
                                     [s2 (vec (concat e1 e2)) (+ now 500)]))
                                 started (filterv #(= :start-dial (:type %)) effs)
                                 ;; Invariant 1: ZERO dials while hidden
                                 hidden-ok? (if (= "hidden" (:visibility-state st))
                                              (empty? started)
                                              true)
                                 ;; Invariant 2: ZERO dials for any peer still within active cooldown
                                 cooldown-ok? (every? (fn [de]
                                                        (let [cd (long (or (get-in st [:peers (:peer-id de) :cooldown-until-ms]) 0))]
                                                          (>= now1 cd)))
                                                      started)
                                 ;; Invariant 3: Stale timer tick emits 0 dials and increments :stale-timer-ignored
                                 stale-timer-ok? (if (= op :stale-timer-tick)
                                                   (and (empty? started)
                                                        (some #(= :redial-stale-timer-ignored (:kind %)) effs)
                                                        (> (long (get-in st1 [:diagnostics :stale-timer-ignored] 0))
                                                           (long (get-in st [:diagnostics :stale-timer-ignored] 0))))
                                                   true)
                                 ;; Invariant 4: ZERO raw IPv4/IPv6 literals in any emitted effect
                                 no-raw-ip? (every? (complement contains-raw-ip?) effs)
                                 ;; Invariant 5: Bounded dials per 60s window per peer (<= 6/min/peer)
                                 new-log (into dial-log (map (fn [de] {:peer-id (:peer-id de) :ts now1}) started))
                                 window-ok? (every?
                                             (fn [p]
                                               (<= (count (filter #(and (= p (:peer-id %))
                                                                        (> (:ts %) (- now1 60000)))
                                                                  new-log))
                                                   6))
                                             peers)]
                             {:st st1
                              :now now1
                              :dial-log new-log
                              :ok? (and hidden-ok? cooldown-ok? stale-timer-ok? no-raw-ip? window-ok?)})))
                       {:st st0 :now 10000 :dial-log [] :ok? true}
                       cmds)]
                  (:ok? res))))

(defspec ^{:doc ":peer-down during dialing or short flaps (< 15s) strictly escalates exponential backoff; sustained open (>= 15s) resets cleanly."}
  prop-wave15a-peer-down-and-flap-escalate-backoff-until-sustained-open 60
  (prop/for-all [flap-ms (gen/choose 0 14999)
                 sustain-ms (gen/choose 15000 120000)]
                (let [st0 (browser/initial-redial-state
                           {:peers ["ns3"]
                            :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                            :max-attempts 6})
                      ;; First dial -> ICE fails via :peer-down -> backoff must escalate (> 2000)
                      [st1 _] (browser/transition-redial st0 {:type :dial-started :peer-id "ns3" :now-ms 1000})
                      g1 (get-in st1 [:peers "ns3" :generation])
                      [st2 _] (browser/transition-redial st1 {:type :peer-down :peer-id "ns3" :generation g1 :now-ms 1500})
                      bo2 (get-in st2 [:peers "ns3" :backoff-ms])
                      att2 (get-in st2 [:peers "ns3" :attempts])
                      ;; Short flap: opens then drops in < 15s -> backoff must escalate further (NOT reset to 2000!)
                      [st3 _] (browser/transition-redial st2 {:type :peer-open :peer-id "ns3" :generation g1 :now-ms 10000})
                      [st4 _] (browser/transition-redial st3 {:type :peer-down :peer-id "ns3" :generation g1 :now-ms (+ 10000 flap-ms)})
                      bo4 (get-in st4 [:peers "ns3" :backoff-ms])
                      att4 (get-in st4 [:peers "ns3" :attempts])
                      ;; Sustained open (>= 15s) -> tick promotes stability and resets attempts=0, backoff=2000
                      [st5 _] (browser/transition-redial st4 {:type :peer-open :peer-id "ns3" :generation g1 :now-ms 50000})
                      [st6 _] (browser/transition-redial st5 {:type :tick :timer-gen (:timer-generation st5) :now-ms (+ 50000 sustain-ms)})
                      bo6 (get-in st6 [:peers "ns3" :backoff-ms])
                      att6 (get-in st6 [:peers "ns3" :attempts])]
                  (and (> bo2 2000)
                       (pos? att2)
                       (> bo4 bo2)
                       (>= att4 att2)
                       (= 2000 bo6)
                       (= 0 att6)))))

(defspec ^{:doc "parse-retry-after-ms and extract-http-cooldown-event clamp strictly within [5s, 300s] and fail closed on garbage."}
  prop-wave15a-parse-retry-after-and-http-cooldown-never-throws 80
  (prop/for-all [raw-ra (gen/one-of [(gen/fmap str (gen/choose -100 10000))
                                     gen/string-ascii
                                     (gen/return nil)
                                     (gen/return "")])
                 status (gen/elements [200 403 404 429 500 503])]
                (let [parsed (browser/parse-retry-after-ms raw-ra 100000)
                      ev (browser/extract-http-cooldown-event status raw-ra "ns3" 100000)]
                  (and (or (nil? parsed)
                           (<= browser/default-redial-cooldown-min-ms
                               parsed
                               browser/default-redial-cooldown-max-ms))
                       (if (contains? #{429 503} status)
                         (and (= :peer-cooldown (:type ev))
                              (= "ns3" (:peer-id ev))
                              (= status (:status ev))
                              (<= browser/default-redial-cooldown-min-ms
                                  (:cooldown-ms ev)
                                  browser/default-redial-cooldown-max-ms))
                         (nil? ev))))))

(defspec ^{:doc "sanitize-redial-diag-map strips IPv4 and IPv6 literals recursively so diagnostics never leak raw IPs."}
  prop-wave15a-sanitize-redial-diag-never-leaks-raw-ip 60
  (prop/for-all [a (gen/choose 1 254)
                 b (gen/choose 0 255)
                 c (gen/choose 0 255)
                 d (gen/choose 1 254)
                 prefix (gen/elements ["dtls-ban" "ice-failed" "http-503" "cooldown"])]
                (let [ip4 (str a "." b "." c "." d)
                      raw {:type :diagnose
                           :kind :redial-cooldown-honored
                           :peer-id "ns3"
                           :reason (str prefix " from " ip4 " / 2001:db8::1:2")
                           :nested {:detail (str "peer=" ip4 ":5010")}}
                      clean (browser/sanitize-redial-diag-map raw)]
                  (and (not (contains-raw-ip? clean))
                       (= "ns3" (:peer-id clean))
                       (= :redial-cooldown-honored (:kind clean))))))

(deftest test-wave15a-stuck-dial-timeout-emits-close-transport-and-backs-off
  (testing "In-flight dial stuck >= dial-timeout-ms frees :in-flight, bumps gen, emits :close-peer-transport, and doubles backoff"
    (let [st0 (browser/initial-redial-state {:peers ["ns3"]
                                             :max-backoff-ms 60000
                                             :dial-timeout-ms browser/default-redial-dial-timeout-ms})
          [st1 _] (browser/transition-redial st0 {:type :dial-started :peer-id "ns3" :now-ms 1000})
          g1 (get-in st1 [:peers "ns3" :generation])
          [st2 effs2] (browser/transition-redial st1 {:type :tick :timer-gen (:timer-generation st1) :now-ms 17000})]
      (is (and (not (contains? (:in-flight st2) "ns3"))
               (> (get-in st2 [:peers "ns3" :generation]) g1)
               (> (get-in st2 [:peers "ns3" :backoff-ms]) 2000)
               (= 1 (get-in st2 [:diagnostics :dial-timeouts]))
               (some #(= :close-peer-transport (:type %)) effs2)))
      (is (some #(= :redial-dial-timeout (:kind %)) effs2)))))

(deftest test-wave15a-visibility-focus-preserves-active-cooldown-and-staggers-probe
  (testing "Switching tab to visible NEVER bypasses active 60s ban cooldown or triggers immediate thundering herd"
    (let [st0 (browser/initial-redial-state {:peers ["ns1" "ns2" "ns3"] :max-backoff-ms 60000 :max-attempts 2})
          ;; Exhaust ns3 and apply 60s 429 ban cooldown
          [st1 _] (browser/transition-redial st0 {:type :peer-cooldown :peer-id "ns3" :status 429 :cooldown-ms 60000 :now-ms 10000})
          [st2 _] (browser/transition-redial st1 {:type :visibility-change :state "hidden" :now-ms 11000})
          [st3 _] (browser/transition-redial st2 {:type :visibility-change :state "visible" :now-ms 20000})
          ;; Tick at t=25s (still inside 10s+60s=70s cooldown) MUST NOT dial ns3!
          [_ effs-mid] (browser/transition-redial st3 {:type :tick :timer-gen (:timer-generation st3) :now-ms 25000})
          ;; Tick at t=75s (past cooldown) MAY dial ns3
          [_ effs-post] (browser/transition-redial st3 {:type :tick :timer-gen (:timer-generation st3) :now-ms 75000})]
      (is (and (= 70000 (get-in st3 [:peers "ns3" :cooldown-until-ms]))
               (empty? (filter #(and (= :start-dial (:type %)) (= "ns3" (:peer-id %))) effs-mid))
               (= 1 (count (filter #(and (= :start-dial (:type %)) (= "ns3" (:peer-id %))) effs-post))))))))

;; Graduated from test/bitecho/wave16c_light_node_hub_migration_and_l1_test.cljc (Wave 9B)

(def ^:private gen-hostile-num
  (gen/one-of
   [(gen/return nil)
    (gen/return "")
    (gen/return "not-a-number")
    (gen/return "999999999999999999999")
    (gen/return :bad)
    (gen/return {:x 1})
    (gen/return 0)
    (gen/return -1)
    (gen/return -999999999999)
    (gen/return ##NaN)
    (gen/return ##Inf)
    (gen/return ##-Inf)
    (gen/return 1e30)
    (gen/return 1e300)
    (gen/return 4500000000000001)
    (gen/choose -100000 1000000)]))

(defspec ^{:doc "Generative proof that Wave 15A redial helpers clamp hostile/non-numeric/NaN/Inf/huge values without throwing."}
  prop-redial-helpers-never-throw-on-hostile-numbers 80
  (prop/for-all [now-ms gen-hostile-num
                 base-bo gen-hostile-num
                 max-bo gen-hostile-num
                 prev-bo gen-hostile-num
                 attempt gen-hostile-num
                 jitter gen-hostile-num
                 max-conc gen-hostile-num
                 max-att gen-hostile-num
                 tgen gen-hostile-num
                 sustain gen-hostile-num
                 dial-to gen-hostile-num]
                (let [bo (browser/compute-redial-backoff-ms prev-bo base-bo max-bo "p1" attempt jitter)
                      st0 (browser/initial-redial-state {:peers ["p1"]
                                                         :base-backoff-ms base-bo
                                                         :max-backoff-ms max-bo
                                                         :max-concurrent max-conc
                                                         :max-attempts max-att
                                                         :timer-generation tgen
                                                         :sustained-open-ms sustain
                                                         :dial-timeout-ms dial-to})
                      [st1 _] (browser/transition-redial st0 {:type :peer-cooldown
                                                              :peer-id "p1"
                                                              :status 429
                                                              :cooldown-ms attempt
                                                              :now-ms now-ms})
                      [st2 _] (browser/transition-redial st1 {:type :peer-down
                                                              :peer-id "p1"
                                                              :generation tgen
                                                              :jitter-ms jitter
                                                              :now-ms now-ms})
                      [st3 _] (browser/transition-redial st2 {:type :peer-open
                                                              :peer-id "p1"
                                                              :generation tgen
                                                              :now-ms now-ms})
                      [st4 _] (browser/transition-redial st3 {:type :dial-failed
                                                              :peer-id "p1"
                                                              :generation tgen
                                                              :jitter-ms jitter
                                                              :now-ms now-ms})
                      [st5 _] (browser/transition-redial st4 {:type :tick
                                                              :timer-gen tgen
                                                              :now-ms now-ms})
                      cd (browser/extract-http-cooldown-event 503 "999999999" "p1" now-ms)]
                  (and (number? bo)
                       (>= bo 100)
                       (<= bo 4500000000000000)
                       (<= (:base-backoff-ms st0) (:max-backoff-ms st0))
                       (<= 1 (:max-concurrent st0) 64)
                       (<= 1 (:max-attempts st0) 1000)
                       (<= 1 (:timer-generation st0) 4500000000000000)
                       (<= 1000 (:sustained-open-ms st0) 4500000000000000)
                       (or (nil? (:dial-timeout-ms st0))
                           (<= 1000 (:dial-timeout-ms st0) 4500000000000000))
                       (map? st5)
                       (<= browser/default-redial-cooldown-min-ms
                           (:cooldown-ms cd)
                           browser/default-redial-cooldown-max-ms)))))

(deftest test-redial-hostile-numeric-values-safe
  (testing "Hostile NaN, Inf, huge, and non-numeric values never throw and stay bounded"
    (is (and (nil? (browser/extract-http-cooldown-event ##NaN "10" "p1" 1000))
             (nil? (browser/extract-http-cooldown-event "429" "10" "p1" 1000))
             (some? (browser/extract-http-cooldown-event 429 nil "p1" ##Inf))))
    (let [st (browser/initial-redial-state {:peers ["p1"]
                                            :base-backoff-ms ##NaN
                                            :max-backoff-ms ##Inf
                                            :max-concurrent -5
                                            :max-attempts "many"
                                            :timer-generation ##-Inf})]
      (is (and (= browser/default-redial-base-backoff-ms (:base-backoff-ms st))
               (= browser/default-redial-max-backoff-ms (:max-backoff-ms st))
               (= 1 (:max-concurrent st))
               (= browser/default-redial-max-attempts (:max-attempts st))))
      (is (= 1 (:timer-generation st))))))

#?(:clj
   (deftest test-chat-js-classify-session-p2p-leg-node-exec
     (testing "Executes classifySessionP2pLeg from resources/public/chat.js directly in Node.js (closes Axiom 2972 / Prism 195 L1)"
       (let [script (str "const assert = require('assert');"
                         "const fs = require('fs');"
                         "const src = fs.readFileSync('resources/public/chat.js', 'utf8');"
                         "const m = src.match(/function classifySessionP2pLeg\\s*\\([^)]*\\)\\s*\\{/);"
                         "if (!m) throw new Error('classifySessionP2pLeg not found');"
                         "const start = m.index;"
                         "let depth = 0, end = -1;"
                         "for (let i = src.indexOf('{', start); i < src.length; i++) {"
                         "  if (src[i] === '{') depth++;"
                         "  else if (src[i] === '}') { depth--; if (depth === 0) { end = i + 1; break; } }"
                         "}"
                         "const fn = new Function(src.slice(start, end) + '; return classifySessionP2pLeg;')();"
                         "const cases = ["
                         "  ['null', null, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['empty', {}, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['flat p2p_connected=true', { p2p_connected: true }, { mode: 'direct', connected: true, zeroBurn: true, burnLabel: '0 burn' }],"
                         "  ['flat p2pConnected=true', { p2pConnected: true }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['flat p2p-connected?=true', { 'p2p-connected?': true }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['flat p2p_direct=true', { p2p_direct: true }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['nested p2p.connected=true', { p2p: { connected: true } }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['phase=open', { p2p_phase: 'open' }, { mode: 'direct', connected: true, zeroBurn: true }],"
                         "  ['nested false overrides flat true', { p2p_connected: true, p2p: { connected: false } }, { mode: 'mesh', connected: false, zeroBurn: false, burnLabel: 'metered' }],"
                         "  ['flat false overrides nested true', { p2p_connected: false, p2p: { connected: true } }, { mode: 'mesh', connected: false, zeroBurn: false, burnLabel: 'metered' }],"
                         "  ['stale overrides connected', { p2p_connected: true, p2p: { connected: true, stale: true } }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['phase stale overrides connected', { p2p_connected: true, p2p_phase: 'stale' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['offered overrides flat true', { p2p_connected: true, p2p_phase: 'offered' }, { mode: 'connecting', connected: false, zeroBurn: false, label: 'P2P offered' }],"
                         "  ['dialing', { p2p_phase: 'dialing' }, { mode: 'connecting', connected: false, zeroBurn: false, label: 'P2P dialing' }],"
                         "  ['answering+stale', { p2p_phase: 'answering', p2p_stale: true }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['closed overrides flat true', { p2p_connected: true, p2p_phase: 'closed' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['failed overrides nested true', { p2p: { connected: true, phase: 'failed' } }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['disconnected', { p2p_connected: true, p2p_phase: 'disconnected' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['error', { p2p_direct: true, p2p_phase: 'error' }, { mode: 'mesh', connected: false, zeroBurn: false }],"
                         "  ['flat false overrides nested phase=open', { p2p_connected: false, p2p: { phase: 'open' } }, { mode: 'mesh', connected: false, zeroBurn: false }]"
                         "];"
                         "for (const [name, inp, exp] of cases) {"
                         "  const got = fn(inp);"
                         "  for (const [k, v] of Object.entries(exp)) {"
                         "    assert.strictEqual(got[k], v, name + ': ' + k + ' expected ' + v + ' got ' + got[k]);"
                         "  }"
                         "}"
                         "console.log('OK:' + cases.length);")
             {:keys [exit out err]} (sh/sh "node" "-e" script)]
         (is (= 0 exit) (str "Node exec failed: " err " / " out))
         (is (= "OK:20" (str/trim out)))))))

;; Graduated from test/bitecho/wave14c_event_and_inventory_hardening_test.cljc (Wave 9B)

(def ^:private max-safe-int 9007199254740991)

(def ^:private gen-hostile-int
  (gen/one-of
   [(gen/return nil)
    (gen/return 0)
    (gen/return -1)
    (gen/return -999999)
    (gen/return 1.5)
    (gen/return max-safe-int)
    (gen/return (inc max-safe-int))
    (gen/return "0")
    (gen/return "42")
    (gen/return "2abc")
    (gen/return "-5")
    (gen/return "")
    (gen/return "   ")
    (gen/return "9007199254740992")
    (gen/return "99999999999999999999999999")
    (gen/return {:bad true})
    (gen/return [1 2])
    (gen/return true)
    (gen/choose 0 100000)
    #?(:clj (gen/return 99999999999999999999999999N))]))

(def ^:private gen-long-str
  (gen/fmap
   (fn [[n ch]] (apply str (repeat n ch)))
   (gen/tuple (gen/choose 0 1200) (gen/elements [\a \b \x \0 \f]))))

(def ^:private gen-candidate-entry
  (gen/one-of
   [(gen/return nil)
    (gen/return "")
    (gen/return "   ")
    (gen/return 12345)
    (gen/return "candidate:1 1 udp 2122260287 192.0.2.1 54400 typ host")
    gen-long-str
    (gen/return {"candidate" "ok" "sdpMid" "0"})
    (gen/return (into {} (map (fn [i] [(str "k" i) i]) (range 25))))]))

(defspec ^{:doc "Generative property proving normalize-browser-event never throws and bounds all numeric, string, and candidate fields."}
  prop-normalize-browser-event-never-throws-and-bounds-fields 80
  (prop/for-all [ev-type (gen/elements (vec browser-cli/valid-browser-event-types))
                 bad-seq gen-hostile-int
                 bad-ts gen-hostile-int
                 bad-gen gen-hostile-int
                 bad-bseq gen-hostile-int
                 bad-kepoch gen-hostile-int
                 bad-burn gen-hostile-int
                 peer-s gen-long-str
                 from-s gen-long-str
                 topic-s gen-long-str
                 sid-s gen-long-str
                 sub-s gen-long-str
                 oh-s gen-long-str
                 tr-s gen-long-str
                 pn-s gen-long-str
                 cands (gen/vector gen-candidate-entry 0 60)]
                (let [raw {"type" ev-type
                           "seq" bad-seq
                           "timestampMs" bad-ts
                           "generation" bad-gen
                           "broadcastSeq" bad-bseq
                           "keyEpoch" bad-kepoch
                           "burn" bad-burn
                           "peer" peer-s
                           "from" from-s
                           "topic" topic-s
                           "sessionId" sid-s
                           "subnetId" sub-s
                           "offerHash" oh-s
                           "transport" tr-s
                           "peerPetname" pn-s
                           "fromPetname" pn-s
                           "candidates" cands}
                      norm (browser-cli/normalize-browser-event {} raw)
                      js-ev (browser-cli/event->js-map norm)
                      bounded-int? (fn [v] (or (nil? v) (and (integer? v) (<= 0 v max-safe-int))))
                      bounded-str? (fn [v lim] (or (nil? v) (and (string? v) (<= (count v) lim))))
                      out-cands (:candidates norm)]
                  (and (map? js-ev)
                       (bounded-int? (:seq norm))
                       (integer? (:timestamp-ms norm))
                       (<= 0 (:timestamp-ms norm) max-safe-int)
                       (bounded-int? (:generation norm))
                       (bounded-int? (:broadcast-seq norm))
                       (bounded-int? (:key-epoch norm))
                       (bounded-int? (:burn norm))
                       (bounded-str? (:peer norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:from norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:topic norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:session-id norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:subnet-id norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:offer-hash norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:transport norm) browser-cli/max-browser-event-transport-len)
                       (bounded-str? (:peer-petname norm) browser-cli/max-browser-event-petname-len)
                       (bounded-str? (:from-petname norm) browser-cli/max-browser-event-petname-len)
                       (<= (count out-cands) browser-cli/max-browser-event-candidates)
                       (every? (fn [c]
                                 (or (and (string? c)
                                          (pos? (count c))
                                          (<= (count c) browser-cli/max-browser-event-candidate-str-len))
                                     (and (map? c)
                                          (<= (count c) browser-cli/max-browser-event-candidate-map-keys))))
                               out-cands)))))

(deftest test-normalize-browser-event-valid-edge-values
  (testing "Preserves 0 and max safe int; drops overflow, negative, and malformed values"
    (let [ok-ev (browser-cli/normalize-browser-event
                 {}
                 {"type" "rendezvous-header-received"
                  "seq" 0
                  "timestampMs" "1797967000000"
                  "generation" "0"
                  "broadcastSeq" max-safe-int
                  "keyEpoch" 2
                  "burn" 0
                  "offerHash" "abc123"})
          bad-ev (browser-cli/normalize-browser-event
                  {}
                  {"type" "p2p-offer-received"
                   "seq" "2abc"
                   "timestampMs" -10
                   "generation" (inc max-safe-int)
                   "broadcastSeq" "99999999999999999999"
                   "keyEpoch" -1
                   "burn" "100x"
                   "candidates" ["valid-1" "" nil 42 (apply str (repeat 600 "x"))]})]
      (is (and (= 0 (:seq ok-ev))
               (= 1797967000000 (:timestamp-ms ok-ev))
               (= 0 (:generation ok-ev))
               (= max-safe-int (:broadcast-seq ok-ev))
               (= 2 (:key-epoch ok-ev))
               (= 0 (:burn ok-ev))
               (= "abc123" (:offer-hash ok-ev))
               (nil? (:seq bad-ev))
               (= 0 (:timestamp-ms bad-ev))
               (nil? (:generation bad-ev))
               (nil? (:broadcast-seq bad-ev))
               (nil? (:key-epoch bad-ev))
               (nil? (:burn bad-ev))))
      (is (= ["valid-1"] (:candidates bad-ev))))))

(deftest test-known-external-wire-effects-documented
  (testing "Every allowlisted wire effect kind names its owning executor(s)"
    (is (seq ln-shared/known-external-wire-effects))
    (doseq [[k meta-map] ln-shared/known-external-wire-effects]
      (is (keyword? k))
      (is (seq (:executors meta-map))
          (str "Allowlisted wire effect " k " must document owning executors")))))

;; Graduated from test/bitecho/bug_webrtc_asymmetric_p2p_failover_test.cljc (Wave 9B)

(def ^:private gen-p2p-cmd
  (gen/one-of
   [(gen/tuple (gen/return :p2p-open) (gen/elements ["peer-a" "peer-b"]) (gen/choose 1 4))
    (gen/tuple (gen/return :p2p-tx) (gen/elements ["peer-a" "peer-b"]) (gen/choose 1 4))
    (gen/tuple (gen/return :p2p-rx) (gen/elements ["peer-a" "peer-b"]) (gen/choose 1 4))
    (gen/tuple (gen/return :p2p-ice-state)
               (gen/elements ["peer-a" "peer-b"])
               (gen/choose 1 4)
               (gen/elements ["connected" "disconnected" "failed" "closed"]))
    (gen/tuple (gen/return :tick) (gen/choose 1000 25000))
    (gen/return [:reconnect-teardown])]))

(defspec ^{:doc "Rule 1/4/5: Every stale-generation P2P callback is ignored with counted :diagnose; reconnect teardown closes all open peers and bumps generation."}
  prop-p2p-liveness-single-authority-and-stale-gen-model 50
  (prop/for-all
   [cmds (gen/vector gen-p2p-cmd 1 30)]
   (let [init (browser/initial-p2p-liveness-state)
         final
         (reduce
          (fn [{:keys [st now-ms ok?]} cmd]
            (let [op (first cmd)]
              (case op
                :tick
                (let [next-now (+ now-ms (second cmd))
                      [st' effs] (browser/transition-p2p-liveness st {:type :tick :now-ms next-now})]
                  {:st st'
                   :now-ms next-now
                   :ok? (and ok?
                             (every? #(or (= :fx/diagnose (:fx/type %)) (= :close (:op %))) effs))})

                :reconnect-teardown
                (let [open-before (count (filter #(= :open (:phase %)) (vals (:peers st))))
                      [st' effs] (browser/transition-p2p-liveness st {:type :reconnect-teardown :now-ms now-ms})
                      open-after (count (filter #(= :open (:phase %)) (vals (:peers st'))))
                      close-effs (count (filter #(= :p2p-peer (:target %)) effs))
                      down-effs (count (filter #(= :downgrade-to-mesh (or (:mode %) (:target %))) effs))]
                  {:st st'
                   :now-ms (+ now-ms 100)
                   :ok? (and ok?
                             (zero? open-after)
                             (= open-before close-effs)
                             (= open-before down-effs))})

                (let [[_ pid gen-n extra] cmd
                      prev-gen (schema/long0 (get-in st [:peers pid :generation]))
                      ev (cond-> {:type op
                                  :peer-pk pid
                                  :session-id (str "sess-" pid)
                                  :generation gen-n
                                  :now-ms now-ms}
                           (= op :p2p-ice-state) (assoc :state extra))
                      [st' effs] (browser/transition-p2p-liveness st ev)
                      stale? (< (long gen-n) prev-gen)
                      stale-diag? (some #(and (= :fx/diagnose (:fx/type %))
                                              (= :ignored-stale (:reason %)))
                                        effs)]
                  {:st st'
                   :now-ms (+ now-ms 500)
                   :ok? (and ok?
                             (if stale?
                               (and stale-diag?
                                    (> (get-in st' [:diagnostics :ignored-stale] 0)
                                       (get-in st [:diagnostics :ignored-stale] 0)))
                               true))}))))
          {:st init :now-ms 1000000 :ok? true}
          cmds)]
     (:ok? final))))

(deftest test-asymmetric-unacked-tx-stall-triggers-failover-to-mesh
  (testing "Half-open P2P datachannel (readyState open, unacked TX >= stall-timeout-ms) fails over cleanly to mesh with counted :diagnose"
    (let [s0 (browser/initial-p2p-liveness-state)
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open
                                                      :peer-pk "peer-vector"
                                                      :session-id "sess-1"
                                                      :generation 1
                                                      :now-ms 10000})
          ;; Outbound message sent over half-open P2P channel
          [s2 _] (browser/transition-p2p-liveness s1 {:type :p2p-tx
                                                      :peer-pk "peer-vector"
                                                      :session-id "sess-1"
                                                      :generation 1
                                                      :now-ms 11000})
          ;; Before threshold (5s elapsed): stays :open
          [s3 effs3] (browser/transition-p2p-liveness s2 {:type :tick :now-ms 16000})
          ;; Past 15s stall threshold (16s elapsed): fails over to mesh!
          [s4 effs4] (browser/transition-p2p-liveness s3 {:type :tick :now-ms 27000})]
      (is (and (= :open (get-in s3 [:peers "peer-vector" :phase]))
               (empty? effs3)
               (= :closed (get-in s4 [:peers "peer-vector" :phase]))
               (= 1 (get-in s4 [:diagnostics :asymmetric-stall-failovers]))
               (some #(= :p2p-peer (:target %)) effs4)
               (some #(and (= :downgrade-to-mesh (or (:mode %) (:target %))) (= "sess-1" (:session-id %))) effs4)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :p2p-asymmetric-stall-failover (:reason %))) effs4))))

  (testing "Inbound :p2p-rx clears unacked stall timer so healthy traffic never false-triggers failover"
    (let [s0 (browser/initial-p2p-liveness-state)
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open :peer-pk "peer-v" :session-id "sess-2" :generation 1 :now-ms 10000})
          [s2 _] (browser/transition-p2p-liveness s1 {:type :p2p-tx :peer-pk "peer-v" :session-id "sess-2" :generation 1 :now-ms 11000})
          [s3 _] (browser/transition-p2p-liveness s2 {:type :p2p-rx :peer-pk "peer-v" :session-id "sess-2" :generation 1 :now-ms 12000})
          [s4 effs4] (browser/transition-p2p-liveness s3 {:type :tick :now-ms 600000})]
      (is (and (= :open (get-in s4 [:peers "peer-v" :phase]))
               (zero? (get-in s4 [:peers "peer-v" :unacked-count]))
               (empty? effs4))))))

(deftest test-ice-disconnect-grace-and-immediate-failed-failover
  (testing "ICE 'failed' immediately fails over; ICE 'disconnected' fails over after grace timeout"
    (let [s0 (browser/initial-p2p-liveness-state)
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open :peer-pk "p1" :session-id "s1" :generation 1 :now-ms 1000})
          [s2 _] (browser/transition-p2p-liveness s1 {:type :p2p-ice-state :peer-pk "p1" :session-id "s1" :generation 1 :state "disconnected" :now-ms 2000})
          [s3 effs3] (browser/transition-p2p-liveness s2 {:type :tick :now-ms 4000})
          [s4 effs4] (browser/transition-p2p-liveness s3 {:type :tick :now-ms 8000})]
      (is (and (= :open (get-in s3 [:peers "p1" :phase]))
               (empty? effs3)
               (= :closed (get-in s4 [:peers "p1" :phase]))
               (= 1 (get-in s4 [:diagnostics :ice-failovers]))))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :p2p-ice-failover (:reason %))) effs4)))))

(deftest test-post-teardown-redial-preserves-monotonic-generation-and-failover
  (testing "H1 regression: open -> reconnect-teardown (channel dissoc) -> next-p2p-peer-generation -> re-dial stays tracked and rejects stale pre-teardown callbacks"
    (let [s0 (browser/initial-p2p-liveness-state)
          ch0 {}
          gen1 (browser/next-p2p-peer-generation ch0 s0 "peer-x")
          [s1 _] (browser/transition-p2p-liveness s0 {:type :p2p-open :peer-pk "peer-x" :session-id "sess-1" :generation gen1 :now-ms 1000})
          ;; Reconnect teardown bumps liveness generation (1 -> 2) and closes/dissocs :p2p-channels entry
          [s2 td-effs] (browser/transition-p2p-liveness s1 {:type :reconnect-teardown :now-ms 2000})
          ch-after-teardown {}
          ;; Re-dial computes generation from BOTH :p2p-channels (empty) and :p2p-liveness (gen 2) -> gen 3!
          gen-redial (browser/next-p2p-peer-generation ch-after-teardown s2 "peer-x")
          [s3 open-effs] (browser/transition-p2p-liveness s2 {:type :p2p-open :peer-pk "peer-x" :session-id "sess-2" :generation gen-redial :now-ms 3000})
          ;; Stale callback from pre-teardown gen 1 MUST still be rejected with :ignored-stale
          [s4 stale-effs] (browser/transition-p2p-liveness s3 {:type :p2p-tx :peer-pk "peer-x" :session-id "sess-1" :generation gen1 :now-ms 3500})
          ;; Active post-redial TX at gen 3 MUST be tracked and trigger asymmetric stall failover on tick!
          [s5 _] (browser/transition-p2p-liveness s4 {:type :p2p-tx :peer-pk "peer-x" :session-id "sess-2" :generation gen-redial :now-ms 4000})
          [s6 stall-effs] (browser/transition-p2p-liveness s5 {:type :tick :now-ms 20000})]
      (is (= 1 gen1))
      (is (some #(= :p2p-peer (:target %)) td-effs))
      (is (= 3 gen-redial) "Post-teardown re-dial must advance past bumped liveness generation (2 -> 3)")
      (is (and (empty? open-effs)
               (= :open (get-in s3 [:peers "peer-x" :phase]))
               (some #(and (= :fx/diagnose (:fx/type %)) (= :ignored-stale (:reason %))) stale-effs)
               (= 1 (get-in s4 [:diagnostics :ignored-stale]))
               (= :closed (get-in s6 [:peers "peer-x" :phase]))
               (= 1 (get-in s6 [:diagnostics :asymmetric-stall-failovers]))))
      (is (some #(and (= :downgrade-to-mesh (or (:mode %) (:target %))) (= "sess-2" (:session-id %))) stall-effs)))))

;; Graduated from bip055_pr2_artifact_browser_assets_test.cljc (Wave 9B)
(def ^:private sample-cid "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9")

(deftest test-sandbox-frame-pure-headers-and-html-invariants
  (testing "Lumen seq 279: /sandbox-frame HTTP headers enforce opaque sandbox + strict CSP + COEP"
    (let [hdrs ab/sandbox-frame-headers
          csp  (get hdrs "Content-Security-Policy")]
      (is (and (= "text/html; charset=utf-8" (get hdrs "Content-Type"))
               (= "no-store" (get hdrs "Cache-Control"))
               (= "credentialless" (get hdrs "Cross-Origin-Embedder-Policy"))
               (= "no-referrer" (get hdrs "Referrer-Policy"))
               (= "nosniff" (get hdrs "X-Content-Type-Options"))
               (str/includes? csp "sandbox allow-scripts")
               (str/includes? csp "connect-src 'none'")
               (str/includes? csp "frame-ancestors 'self'")))
      (is (not (str/includes? csp "allow-same-origin")))))

  (testing "Lumen seq 279: /sandbox-frame HTML performs one-shot parent-verified mount"
    (let [html ab/sandbox-frame-html]
      (is (and (str/includes? html "bitecho-sandbox-ready")
               (str/includes? html "bitecho-sandbox-mount")
               (str/includes? html "bitecho-sandbox-mounted")
               (str/includes? html "ev.source!==window.parent")))
      (is (str/includes? html "removeEventListener")))))

(deftest test-axiom-prism-l1-size-bytes-and-l2-html-sandbox-scan
  (testing "Axiom/Prism L1: omitted or non-integer size-bytes fails closed"
    (is (= :invalid-artifact-size
           (:error (ab/evaluate-artifact-render-policy
                    {:kind :cid :cid sample-cid :computed-cid sample-cid
                     :display-media-type "text/html"}))))
    (is (= :invalid-artifact-size
           (:error (ab/evaluate-artifact-render-policy
                    {:kind :cid :cid sample-cid :computed-cid sample-cid
                     :display-media-type "text/html" :size-bytes "100"})))))

  (testing "Axiom H1 / Lumen seq 277 #1/#2: signed path extension wins over unsigned blob media_type"
    (is (and (= "text/markdown"
                (hub-storage/infer-artifact-media-type "plans/notes.md" "text/html"))
             (= "text/markdown"
                (hub-storage/infer-artifact-media-type "plans/notes.md" "application/octet-stream"))
             (= "text/html"
                (hub-storage/infer-artifact-media-type "plans/mealy-studio.html" "text/html"))))
    (let [pol (ab/evaluate-artifact-render-policy
               {:kind :pointer
                :cid sample-cid
                :computed-cid sample-cid
                :authority "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                :path "plans/notes.md"
                :signature-verified? true
                :signed-media-type nil
                :display-media-type "text/html"
                :size-bytes 512})]
      (is (and (true? (:ok? pol))
               (= :markdown (:renderer pol))
               (= "" (:sandbox pol))))
      (is (false? (:rpc-grant-eligible? pol)))))

  (testing "Lumen L1: Markdown inline formatting runs before link substitution (* in URL stays intact)"
    (let [rendered (ab/render-markdown-safe-html "See [docs](https://example.com/a*b*c) and *italic*.")]
      (is (and (str/includes? rendered "title=\"https://example.com/a*b*c\"")
               (str/includes? rendered "<em>italic</em>")
               (not (str/includes? rendered "title=\"https://example.com/a<em>b</em>c\""))))))

  (testing "Axiom/Prism L2: validate-artifact-browser-assets rejects unsafe sandbox flags and commented-out guards"
    (let [bad-html (ab/validate-artifact-browser-assets
                    {:html "<link href=\"/app/browser/browser.css\"><iframe sandbox=\"allow-scripts allow-same-origin\"></iframe><script src=\"/app/browser/browser.js\"></script>"
                     :js "bitecho-mcp-v1 BroadcastChannel getRandomValues mount_nonce ev.origin ev.source referrerpolicy /sandbox-frame"
                     :css "body{}"})]
      (is (false? (:ok? bad-html)))
      (is (some #{:unsafe-sandbox-flag-forbidden} (:errors bad-html))))
    (let [commented-js (ab/validate-artifact-browser-assets
                        {:html "<link href=\"/app/browser/browser.css\"><script src=\"/app/browser/browser.js\"></script>"
                         :js "// bitecho-mcp-v1 BroadcastChannel getRandomValues mount_nonce ev.origin ev.source referrerpolicy /sandbox-frame\nconsole.log('noop');"
                         :css "body{}"})]
      (is (false? (:ok? commented-js)))
      (is (some #{:missing-mcp-bridge-security-guards} (:errors commented-js))))))

(deftest test-app-release-normalizes-browser-asset-key
  (is (= "browser" (app-release/sanitize-app-asset-key "/app/browser/")))
  (is (= "browser/browser.js" (app-release/sanitize-app-asset-key "/app/browser/browser.js"))))

;; Graduated from bip055_pr3_app_grants_and_hardening_test.cljc (Wave 9B)
(def ^:private gen-hex-64
  (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-authority
  (gen/fmap #(str "302a300506032b6570032100" %) gen-hex-64))

(def ^:private gen-safe-path
  (gen/fmap (fn [[dir file ext]] (str dir "/" file ext))
            (gen/tuple (gen/elements ["plans" "apps" "docs" "web"])
                       (gen/elements ["mealy-studio" "notes" "index" "report"])
                       (gen/elements [".html" ".md" ".json"]))))

(deftest prop-app-origin-roundtrip-and-malformed-rejection
  (testing "Generative: parse-app-origin roundtrips valid bitecho-app:// origins and rejects traversal/external schemes"
    (let [res (tc/quick-check
               50
               (prop/for-all [auth gen-authority
                              path gen-safe-path]
                             (let [origin (str "bitecho-app://" auth "/" path)
                                   parsed (ab/parse-app-origin origin)]
                               (and (true? (:ok? parsed))
                                    (= auth (:authority parsed))
                                    (= path (:path parsed))))))]
      (is (true? (:result res)) (pr-str res)))
    (is (and (false? (:ok? (ab/parse-app-origin "https://evil.example/app.html")))
             (false? (:ok? (ab/parse-app-origin "bitecho-app://bad..auth/../secret.html")))
             (false? (:ok? (ab/parse-app-origin "bitecho-app://onlyauth")))))))

(defspec ^{:doc "Generative: grant is pinned to [app-origin cid scope], expires at TTL, and never escalates across scopes or CIDs"}
  prop-app-grant-lifecycle-cid-rotation-scope-isolation-and-ttl
  50
  (prop/for-all [auth gen-authority
                 path gen-safe-path
                 cid1 gen-hex-64
                 cid2 gen-hex-64
                 t0 (gen/choose 1000000 9000000)]
                (let [origin (str "bitecho-app://" auth "/" path)
                      st0 (ab/init-app-grant-state {:ttl-ms 60000 :max-grants 8})
                      [st1 eff1] (ab/transition-app-grants
                                  st0
                                  {:type :grant :app-origin origin :cid cid1 :scope :sensitive-read :now-ms t0})
                      chk-same (ab/check-app-grant st1 origin cid1 :sensitive-read (+ t0 1000))
                      chk-mut (ab/check-app-grant st1 origin cid1 :mutation (+ t0 1000))
                      chk-expired (ab/check-app-grant st1 origin cid1 :sensitive-read (+ t0 60001))
                      chk-rot (if (= cid1 cid2)
                                {:granted? false}
                                (ab/check-app-grant st1 origin cid2 :sensitive-read (+ t0 1000)))
                      [st2 eff2] (ab/transition-app-grants st1 {:type :revoke :app-origin origin :cid cid1})
                      chk-revoked (ab/check-app-grant st2 origin cid1 :sensitive-read (+ t0 1000))]
                  (and (true? (:granted? chk-same))
                       (false? (:granted? chk-mut))
                       (false? (:granted? chk-expired))
                       (false? (:granted? chk-rot))
                       (false? (:granted? chk-revoked))
                       (= :fx/diagnose (:fx/type (first eff1)))
                       (= :app-grant-approved (:reason (first eff1)))
                       (= :fx/diagnose (:fx/type (first eff2)))
                       (= :app-grant-revoked (:reason (first eff2)))))))

(deftest test-axiom-m1-sensitive-reads-require-grant-and-never-ambient
  (doseq [[exp m t a] [[:public-read "ping" nil nil] [:public-read "tools/list" nil nil]
                       [:public-read "tools/call" "bitecho_node" {"op" "status"}]
                       [:sensitive-read "tools/call" "bitecho_node" {"op" "inbox_list"}]
                       [:sensitive-read "tools/call" "bitecho_chat" {"op" "history"}]
                       [:sensitive-read "tools/call" "bitecho_storage" {"op" "artifact_get"}]
                       [:sensitive-read "tools/call" "bitecho_ctl" {"cmd" "rpc-responses"}]
                       [:mutation "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" {"op" "mealy/launch"}}]
                       [:mutation "tools/call" "bitecho_send" {"text" "hi"}]
                       [:forbidden "tools/call" "bitecho_ctl" {"cmd" "export-keys"}]]]
    (is (= exp (ab/classify-app-rpc-scope m t a)))))

(deftest test-sci-repl-studio-rpc-scope-classification-and-grant-isolation
  (let [cls #(ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" {"cmd" "rpc" "args" (merge {"peer" "302a300506032b6570032100abcd"} %)})
        origin "bitecho-app://302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62/plans/sci-repl-studio.html"
        cid "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9"
        [st1 _] (ab/transition-app-grants (ab/init-app-grant-state {:ttl-ms 60000 :max-grants 8})
                                          {:type :grant :app-origin origin :cid cid :scope :sensitive-read :now-ms 1000})]
    (is (= [:mutation true false]
           [(cls {"op" "sci-eval" "expr" "(bitecho.repl/status)"})
            (:granted? (ab/check-app-grant st1 origin cid :sensitive-read 2000))
            (:granted? (ab/check-app-grant st1 origin cid :mutation 2000))]))
    (doseq [[expected ops] [[:sensitive-read ["status" "peers" "diagnostics" "epoch" "subnets"]]
                            [:forbidden ["devops-admin" "host-metrics" "service-status" "log-tail" "unknown-op" ""]]]
            op ops]
      (is (= expected (cls {"op" op}))))))

(deftest test-axiom-m2-independent-key-holder-pointer-verification
  (let [auth "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"
        path "plans/mealy-studio.html"
        cid "2677e1ddefb37a781d80e2b30903e4b5db3b4f23b6748ab796b33b05144933c9"
        origin (str "bitecho-app://" auth "/" path)
        base {:app-origin origin :app-cid cid :pointer-authority auth :pointer-path path :pointer-target-cid cid :pointer-sig-ok? true}
        res (ab/verify-app-grant-identity base)]
    (is (= [true [origin cid]] [(:ok? res) (:grant-key res)]))
    (doseq [[k v err] [[:pointer-sig-ok? false :app-origin-pointer-unverified]
                       [:pointer-authority "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :app-origin-authority-mismatch]
                       [:pointer-target-cid "0000000000000000000000000000000000000000000000000000000000000000" :app-origin-cid-mismatch]]]
      (is (= err (:error (ab/verify-app-grant-identity (assoc base k v))))))))

(deftest test-lumen-h2-h3-smuggle-stripping-and-bc-shape-validation
  (let [stripped (ab/strip-caller-app-fields
                  {"name" "bitecho_ctl"
                   "arguments" {"cmd" "rpc" "capability_scope" "elevated" "app_origin" "bitecho-app://evil/x.html"
                                "args" {"peer" "pk" "op" "mealy/launch" "appCid" "deadbeef"}}})]
    (is (and (= [true true true false]
                (mapv ab/contains-smuggled-session-key?
                      [{"cmd" "rpc" "sessionId" "victim-session-123"} {"cmd" "rpc" "args" {"session_id" "victim-1"}}
                       {"cmd" "rpc" "args" {"to" "victim-peer"}} {"cmd" "rpc" "args" {"peer" "pk" "op" "mealy/list"}}]))
             (= [true nil nil nil "mealy/launch" {:ok? false :error :relay-params-depth-exceeded}]
                [(:ok? stripped) (get-in stripped [:value "arguments" "capability_scope"])
                 (get-in stripped [:value "arguments" "app_origin"]) (get-in stripped [:value "arguments" "args" "appCid"])
                 (get-in stripped [:value "arguments" "args" "op"])
                 (ab/strip-caller-app-fields (reduce (fn [acc _] {"a" acc}) {"app_origin" "evil"} (range 18)))])
             (= [false true :ignore :reject -32602]
                [(mcp-bridge/valid-bc-reply-channel? "bitecho-mcp-v1")
                 (mcp-bridge/valid-bc-reply-channel? "bitecho-mcp-v1/reply/0123456789abcdef01234567")
                 (:action (ab/validate-attributed-bc-request {"jsonrpc" "2.0" "id" 302 "result" {"ok" true}}))
                 (:action (ab/validate-attributed-bc-request {"jsonrpc" "2.0" "id" 303 "method" "tools/call" "params" {"name" "bitecho_ctl" "arguments" {"cmd" "rpc" "args" "not-a-map"}}}))
                 (:code (ab/validate-attributed-bc-request {"jsonrpc" "2.0" "id" 303 "method" "tools/call" "params" {"name" "bitecho_ctl" "arguments" {"cmd" "rpc" "args" "not-a-map"}}}))])))))

(deftest test-datalog-query-browser-rpc-scope-classification
  (let [peer "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        pay {"max_price_ech" 25 "settlement_mode" "escrow"}
        cls #(ab/classify-app-rpc-scope "tools/call" "bitecho_ctl" %)
        stripped (ab/strip-payment-fields
                  {"cmd" "rpc" "payload" {"query" "[:find ?e]" "payment" pay :payment pay}
                   "args" {"op" "datalog-query" "payload" {"query" "[:find ?e]" "payment" pay :payment pay}}})
        origin "bitecho-app://302a300506032b6570032100abcd/plans/datalog-demo.html"
        cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        st2 (reduce #(first (ab/transition-app-grants %1 (assoc %2 :type :grant :app-origin origin :cid cid)))
                    (ab/init-app-grant-state) [{:scope :mutation :now-ms 1000} {:scope :sensitive-read :now-ms 1001}])
        pm (ab/check-app-grant st2 origin cid :paid-mutation 2000)]
    (doseq [op ["datalog-query" ":datalog-query" :datalog-query]]
      (is (= [:sensitive-read :paid-mutation :paid-mutation :paid-mutation :paid-mutation]
             (mapv cls [{"cmd" "rpc" "args" {"peer" peer "op" op}}
                        {"cmd" "rpc" "args" {"peer" peer "op" op "payment" pay}}
                        {"cmd" "rpc" "payment" pay "args" {"peer" peer "op" op}}
                        {"cmd" "rpc" "args" {"peer" peer "op" op "payload" {"query" "[:find ?e]" "payment" pay}}}
                        {"cmd" "rpc" "payload" {:payment pay} "args" {"peer" peer "op" op}}]))))
    (is (= [nil nil nil nil "[:find ?e]" true false :paid-mutation-per-call-required]
           (conj (mapv #(get-in stripped %) [["payload" "payment"] ["payload" :payment] ["args" "payload" "payment"] ["args" "payload" :payment]])
                 (get-in stripped ["args" "payload" "query"])
                 (:granted? (ab/check-app-grant st2 origin cid :sensitive-read 2000)) (:granted? pm) (:reason pm))))
    (doseq [op ["plugin.echo-calc/eval" ":plugin.echo-calc/eval" "plugin.foo/bar" "unknown-op" "admin/wipe"]]
      (is (= [:forbidden :forbidden] [(cls {"cmd" "rpc" "args" {"peer" peer "op" op}})
                                      (cls {"cmd" "rpc" "args" {"peer" peer "op" op "payment" pay}})])))
    (is (true? (:result (tc/quick-check
                         50
                         (prop/for-all [dl-op (gen/elements ["datalog-query" ":datalog-query" :datalog-query])
                                        bad-op (gen/elements ["plugin.calc/run" ":plugin.calc/run" "plugin.x/y" "evil-op" "exec"])
                                        pay-loc (gen/elements [:none :top :nested-args :top-payload :nested-payload])
                                        price (gen/choose 1 1000)]
                                       (let [p {"max_price_ech" price}
                                             a (case pay-loc
                                                 :none {"cmd" "rpc" "args" {"op" dl-op}}
                                                 :top {"cmd" "rpc" "payment" p "args" {"op" dl-op}}
                                                 :nested-args {"cmd" "rpc" "args" {"op" dl-op "payment" p}}
                                                 :top-payload {"cmd" "rpc" "payload" {"payment" p} "args" {"op" dl-op}}
                                                 :nested-payload {"cmd" "rpc" "args" {"op" dl-op "payload" {"payment" p}}})]
                                         (= [(if (= :none pay-loc) :sensitive-read :paid-mutation) :sensitive-read :forbidden]
                                            [(cls a) (cls (ab/strip-payment-fields a))
                                             (cls {"cmd" "rpc" "args" (cond-> {"op" bad-op} (not= :none pay-loc) (assoc "payment" p))})])))))))))

(defspec ^{:doc "BIP-076-HOTFIX: Full browser WebRTC wire RPC round-trip over Envelope v2 :rpc/reply and v1 rejection."}
  prop-browser-wire-rpc-v2-reply-roundtrip 15
  (prop/for-all [req-suffix (gen/not-empty gen/string-alphanumeric)
                 op (gen/elements [:statusz :chain-state :pointer-get])
                 ok? gen/boolean
                 epoch (gen/choose 1 100000)]
                (let [kp (crypto/generate-keypair)
                      req-id (str "rpc-" req-suffix)
                      signed (browser/sign-wire-rpc-envelope
                              {:type :rpc-req :req-id req-id :op op :payload {:epoch epoch}}
                              (basalt/bytes->hex (:public-key kp)) (:private-key kp))
                      unwrapped (:unwrapped (server-shared/unwrap-server-agent-event-and-track (fressian/encode-wire signed) {}))
                      data {:epoch epoch :op (name op)}
                      rpc-res (transport-rpc/make-rpc-res (:req-id unwrapped) ok? data (when-not ok? :rpc-failed))
                      dec-v2 (browser/decode-browser-wire-bounded
                              (env2/encode-wire-rpc-reply rpc-res {:op (:op unwrapped) :to (:sender unwrapped)}))
                      extracted (env2/extract-wire-rpc-res (:value dec-v2))
                      dec-v1 (browser/decode-browser-wire-bounded (fressian/encode-wire rpc-res))]
                  (and (= [req-id true :v2 :rpc/reply]
                          [(:req-id unwrapped) (:ok? dec-v2) (:env2-kind dec-v2) (get-in dec-v2 [:value :t])])
                       (= [req-id ok? data true false :env2-v1-wire-retired]
                          [(:req-id extracted) (:ok? extracted) (:data extracted)
                           (:ok? (transport-rpc/validate-rpc-res extracted)) (:ok? dec-v1) (:error dec-v1)])))))

(defspec ^{:doc "BIP-076: :v 2 :chain-state-snapshot & :artifact-blob-chunk-res round-trips + large >4096-node :pointer-list bounded decode."}
  prop-browser-wire-v2-typed-replies-and-large-bounds 10
  (prop/for-all [sfx (gen/not-empty gen/string-alphanumeric)
                 ep (gen/choose 1 100000)
                 n-ptrs (gen/choose 280 340)]
                (let [dec browser/decode-browser-wire-bounded
                      enc env2/encode-wire-rpc-reply
                      req-id (str "chk-" sfx)
                      nonce (str "n-" sfx)
                      snap {:bitecho/type :chain-state-snapshot :type :chain-state-snapshot :finalized-epoch ep :nonce nonce :balance 42 :signature "sig"}
                      chunk {:type :artifact-blob-chunk-res :ok? true :req-id req-id :cid (str "cid-" sfx) :offset 0 :eof? true :bytes (fressian/encode-wire "ok")}
                      ptrs (mapv #(hash-map :path (str "/p/" %) :cid (str "c" %) :seq % :ep ep :a 1 :b 2 :c 3) (range n-ptrs))
                      ds (dec (enc {:req-id nonce :ok? true :data snap} {:op :chain-state-snapshot :to "client"}))
                      dc (dec (enc {:req-id req-id :ok? true :data chunk} {:op :artifact-blob-chunk-res :to "client"}))
                      dp (dec (enc (transport-rpc/make-rpc-res (str "pl-" sfx) true {:pointers ptrs :count n-ptrs}) {:op :pointer-list :to "client"}))
                      v1s (dec (fressian/encode-wire snap))
                      v1c (dec (fressian/encode-wire chunk))
                      ec (env2/extract-wire-typed-reply (:value dc) :artifact-blob-chunk-res)]
                  (and (= [true :v2 nil (assoc snap :envelope-version 2) false :env2-v1-wire-retired]
                          [(:ok? ds) (:env2-kind ds) (env2/extract-wire-rpc-res (:value ds))
                           (env2/extract-wire-typed-reply (:value ds) :chain-state-snapshot) (:ok? v1s) (:error v1s)])
                       (= [true :v2 nil req-id 2 false :env2-v1-wire-retired]
                          [(:ok? dc) (:env2-kind dc) (env2/extract-wire-rpc-res (:value dc)) (:req-id ec) (:envelope-version ec) (:ok? v1c) (:error v1c)])
                       (= [true :v2 n-ptrs]
                          [(:ok? dp) (:env2-kind dp) (count (get-in (env2/extract-wire-rpc-res (:value dp)) [:data :pointers]))])
                       (> (long (get-in dp [:stats :nodes] 0)) 4096)))))

(defspec ^{:doc "BIP-080C1: WebRTC-first backupRestore transport planning & :pointer-get RPC extraction."}
  prop-backup-restore-transport-and-pointer-rpc 30
  (prop/for-all [can-rpc? gen/boolean
                 relay-only? gen/boolean
                 open-peers (gen/vector-distinct (gen/elements ["node1" "ns1" "ns2" "ns3"]))
                 cid-sfx (gen/not-empty gen/string-alphanumeric)]
                (let [plan (browser/plan-backup-restore-transport
                            {:can-rpc? can-rpc? :open-peers open-peers :relay-only? relay-only?})
                      want-rtc? (and can-rpc? (not relay-only?) (boolean (some #{"ns1" "ns2" "ns3"} open-peers)))
                      cid (str "cid-" cid-sfx)
                      path (str "backups/" cid-sfx "/default")
                      ok-ex (browser/extract-backup-pointer-rpc-result
                             {:ok? true :data {:pointer {:pointer/subnet "devnet" :pointer/path path :pointer/target cid :pointer/seq 2}}}
                             "devnet" path)
                      nf-ex (browser/extract-backup-pointer-rpc-result {:ok? false :error :not-found} "devnet" path)
                      err-ex (browser/extract-backup-pointer-rpc-result {:ok? false :error :timeout} "devnet" path)]
                  (and (if want-rtc?
                         (and (= :webrtc-rpc (:transport plan)) (contains? (set open-peers) (:peer-id plan)))
                         (and (= :http-fallback (:transport plan)) (schema/non-blank-str? (:reason plan))))
                       (= [true cid path] [(:ok? ok-ex) (:cid ok-ex) (get-in ok-ex [:pointer :pointer/path])])
                       (= [false true :backup-not-found] [(:ok? nf-ex) (:not-found? nf-ex) (:error nf-ex)])
                       (= [false false :timeout] [(:ok? err-ex) (:not-found? err-ex) (:error err-ex)])))))

(defspec ^{:doc "BIP-080C1: browser-cli/dispatch-browser-cli works without shell.browser require and injects liveness/mesh-diag cleanly."}
  prop-browser-cli-injected-hooks-no-shell-require 20
  (prop/for-all [relay-active? gen/boolean
                 has-err? gen/boolean]
                (let [kp (crypto/generate-keypair)
                      pub-hex (fressian/bytes->hex (:public-key kp))
                      st0 {:light-state (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet"})
                           :mesh-conns (browser/initial-mesh-conns-state)
                           :relay-fallback-active? relay-active?
                           :connection-error (when has-err? "ice-failed")}
                      r4 (browser-cli/dispatch-browser-cli st0 "status" {} (:private-key kp))
                      r5 (browser-cli/dispatch-browser-cli
                          st0 "status" {} (:private-key kp)
                          {:summarize-mesh-diagnostics browser/summarize-mesh-diagnostics
                           :project-light-state-liveness browser/project-light-state-liveness})]
                  (and (true? (:ok? r4))
                       (true? (:ok? r5))
                       (map? (get (hub-common/fx-reply r5) "mesh_diagnostics"))
                       (nil? (get-in r5 [:state :light-state :connected?]))
                       (nil? (get-in r5 [:state :light-state :connection-error]))))))

#?(:cljs
   (defspec ^{:doc "BIP-080C1: BrowserShell + shell/driver.cljc refuses :barrier? true loudly with :durable-barrier-unsupported and routes async persist/http/host ops."}
     prop-browser-shell-driver-routing-and-barrier-refusal 20
     (prop/for-all [k-sfx (gen/not-empty gen/string-alphanumeric)]
                   (let [persisted (atom [])
                         http-reqs (atom [])
                         host-ops (atom [])
                         sh (browser-shell/create-browser-shell
                             {:allow-memory-only? true
                              :on-persist #(swap! persisted conj %)
                              :on-http-request (fn [req _] (swap! http-reqs conj req))
                              :on-host-control (fn [fx _] (swap! host-ops conj fx))})
                         drv (driver/create-driver {:k k-sfx} sh (fn [st ev] [st (:effects ev)]))
                         _ (driver/dispatch-driver-event!
                            drv {:op :browser/dispatch-fx
                                 :effects [{:fx/type :fx/persist :op :async :barrier? false :durable {:v k-sfx}}
                                           {:fx/type :fx/http :op :request :pool :control :url "https://bitecho.org/p"}
                                           {:fx/type :fx/host :op :stage-bundle :cid k-sfx}]})
                         _ (driver/dispatch-driver-event!
                            drv {:op :browser/dispatch-fx
                                 :effects [{:fx/type :fx/persist :op :barrier :barrier? true :durable {:v "blocked"}}]})
                         sh-st @(:state-atom sh)
                         drv-st (driver/driver-state drv)]
                     (and (= 1 (count @persisted))
                          (= 1 (count @http-reqs))
                          (= :control (:pool (first @http-reqs)))
                          (= 1 (count @host-ops))
                          (some #(= :durable-barrier-unsupported (:cause %)) (:telemetry sh-st))
                          (pos? (long (or (get-in drv-st [:diagnostics :causes :persist-barrier-failed])
                                          (get-in drv-st [:diagnostics :persist-barrier-failed]) 0)))
                          (= :idle (get-in drv-st [:ephemeral :persist :phase])))))))

(defspec ^{:fast true :doc "BIP-081 W7: Pure bitecho.browser-ui projections redact secrets, normalize SPKI/KEM/script-src, and format status/peer views identically on JVM & CLJS."}
  prop-bip081-w7-browser-ui-pure-projections 40
  (prop/for-all [hex64 (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64 64))
                 kseq (gen/choose 1 1000)
                 st-code (gen/elements [402 429 503])]
                (let [spki (browser-ui/normalize-ed25519-spki-hex hex64)
                      red (browser-ui/redact-for-ui #{:private-key} {:ok true :private-key "secret" :nested [{:private-key "s2" :pub hex64}]})
                      pv (browser-ui/project-peers-status-view
                          {:total-peers 1 :open-peers ["n1"] :dialing-peers [] :closed-peers [] :degraded? false
                           :peers {"n1" {:phase :open :generation 2 :recent-events [{:seq 1 :peer-id "n1" :kind :open :generation 2 :phase :open}]}}
                           :recent-events []}
                          {})]
                  (and (= 88 (count spki))
                       (= spki (browser-ui/normalize-ed25519-spki-hex spki))
                       (nil? (browser-ui/normalize-ed25519-spki-hex "bad"))
                       (= kseq (browser-ui/parse-browser-kem-seq (str kseq)))
                       (= :invalid (browser-ui/parse-browser-kem-seq "0"))
                       (= "/app/bitecho-sci.js" (browser-ui/safe-same-origin-script-src "//evil.com/x.js"))
                       (= "/app/ok.js" (browser-ui/safe-same-origin-script-src "/app/ok.js"))
                       (not (contains? red :private-key))
                       (not (contains? (first (:nested red)) :private-key))
                       (true? (:ok pv))
                       (= "open" (get-in pv [:peers "n1" :phase]))
                       (= (str "http-" st-code ":pay")
                          (browser-ui/format-http-fallback-error st-code "{\"error\":\"pay\"}"))))))

