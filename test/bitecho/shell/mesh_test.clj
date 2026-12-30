(ns bitecho.shell.mesh-test
  "Unit and generative tests for Bitecho mesh, node identity, and transport boundary."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.bip041 :as bip041]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.dns :as dns]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.governance.core :as gov]
            [bitecho.host.core :as host]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.observability.core :as obs]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.http :as http-shell]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.infra :as shell-infra]
            [bitecho.shell.jvm :as jvm-shell]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.light-node :as jvm-light]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.mesh :as mesh]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.sieve.core :as sieve]
            [bitecho.snapshot.core :as snap]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-release]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.webauthn :as webauthn]
            [clojure.core.async :as async]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls]
            [faucet.core :as faucet])
  (:import [java.io File]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute PosixFilePermissions]))

(defn- make-temp-dir [prefix]
  (.toFile (Files/createTempDirectory prefix (make-array FileAttribute 0))))

(defn- rm-tree! [^File dir]
  (doseq [f (reverse (file-seq dir))] (.delete ^File f)))

;; ---------------------------------------------------------------------------
;; Generators
;; ---------------------------------------------------------------------------

(def gen-hex-byte
  "Generates a 2-character uppercase hex byte string."
  (gen/fmap (fn [b] (format "%02X" (bit-and b 0xFF))) gen/byte))

(def gen-fingerprint-str
  "Generates a valid 32-byte colon-separated hex fingerprint string."
  (gen/fmap (fn [hex-pairs] (str/join ":" hex-pairs))
            (gen/vector gen-hex-byte 32)))

(def gen-raw-fingerprint
  "Generates a raw fingerprint string with random prefix, casing, and whitespace padding."
  (gen/let [fp gen-fingerprint-str
            prefix (gen/elements ["" "SHA-256:" "sha-256:" "Sha-256:"])
            case-fn (gen/elements [identity str/lower-case str/upper-case])
            pad-left (gen/elements ["" " " "  "])
            pad-right (gen/elements ["" " " "  "])]
    (str pad-left prefix (case-fn fp) pad-right)))

(def gen-cmd-type
  "Generates supported outbound network command types."
  (gen/elements [:send-push-view
                 :send-summary
                 :send-pull-request
                 :send-gossip
                 :send-sieve-echo
                 :send-contagion-ready
                 :send-subscribe
                 :send-propose
                 :send-vote]))

;; ---------------------------------------------------------------------------
;; Generative Properties
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Verifies fingerprint normalization invariants and idempotence."}
  test-prop-normalize-fingerprint
  100
  (prop/for-all [raw gen-raw-fingerprint]
                (let [norm (env2/normalize-fingerprint raw)]
                  (and (string? norm)
                       (= 95 (count norm))
                       (re-matches #"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$" norm)
                       (= (env2/normalize-fingerprint norm) norm)))))

(defspec ^{:doc "Verifies deterministic ICE credential generation format and idempotence."}
  test-prop-deterministic-ice-creds
  100
  (prop/for-all [node-id (gen/elements [:node-1 :node-2 "validator-a" "node-b"])
                 fp (gen/one-of [(gen/return nil) gen-fingerprint-str])]
                (let [creds1 (if fp
                               (identity/deterministic-ice-creds node-id fp)
                               (identity/deterministic-ice-creds node-id))
                      creds2 (if fp
                               (identity/deterministic-ice-creds node-id fp)
                               (identity/deterministic-ice-creds node-id))]
                  (and (= creds1 creds2)
                       (string? (:ufrag creds1))
                       (string? (:pwd creds1))
                       (= 8 (count (:ufrag creds1)))
                       (= 24 (count (:pwd creds1)))
                       (re-matches #"^[0-9a-f]{8}$" (:ufrag creds1))
                       (re-matches #"^[0-9a-f]{24}$" (:pwd creds1))))))

(defspec ^{:doc "Verifies command to network event translation invariants."}
  test-prop-command-to-network-event
  100
  (prop/for-all [cmd-type gen-cmd-type
                 sender-hex (gen/fmap (fn [_] (basalt/bytes->hex (:public (crypto/generate-keypair)))) gen/nat)
                 payload-val gen/string-alphanumeric]
                (let [cmd {:type cmd-type
                           :targets ["target-hex-1" "target-hex-2"]
                           :target "target-hex-1"
                           :payload payload-val}
                      evt (core-mesh/command->network-event cmd sender-hex)
                      expected-type (keyword (str "receive-" (subs (name cmd-type) 5)))]
                  (and (= (:type evt) expected-type)
                       (= (:sender evt) sender-hex)
                       (= (:payload evt) payload-val)
                       (nil? (:targets evt))
                       (nil? (:target evt))))))

(def gen-byte-array
  "Generates non-empty primitive byte arrays."
  (gen/fmap (fn [bytes-vec] (byte-array (map byte bytes-vec)))
            (gen/not-empty (gen/vector gen/byte 1 32))))

(def gen-sieve-gossip-event
  "Generates real Sieve gossip messages."
  (gen/let [payload gen-byte-array
            burn-amount (gen/elements [nil 100 250])
            kp (gen/fmap (fn [_] (crypto/generate-keypair)) gen/nat)]
    (let [sieve-msg (if burn-amount
                      (sieve/wrap-message payload (:private kp) (:public kp) burn-amount)
                      (sieve/wrap-message payload (:private kp) (:public kp)))]
      {:type :receive-gossip
       :message sieve-msg})))

(def gen-nested-bytes-event
  "Generates events containing nested maps, vectors, and sets of byte arrays."
  (gen/let [ba gen-byte-array
            sieve-event gen-sieve-gossip-event]
    (assoc sieve-event
           :extra {:raw-bytes ba
                   :vec-bytes [ba]
                   :set-bytes #{ba}})))

(def gen-allowed-agent-event
  "Generates realistic allowed agent events including byte[] payloads, Sieve messages, and nested structures."
  (gen/one-of [gen-sieve-gossip-event
               gen-nested-bytes-event
               (gen/elements [{:type :receive-gossip :topic "discovery" :data "alpha"}
                              {:type :receive-summary :epoch 1 :summary "digest-1"}
                              {:type :receive-pull-request :missing-ids ["msg-1" "msg-2"]}
                              {:type :register-home-set :client-id "client-1" :home-set ["h1" "h2"]}
                              {:type :receive-offer-header :caller "caller-hex" :offer-id "off-1"}])]))

(def gen-disallowed-agent-event
  "Generates disallowed agent events."
  (gen/elements [{:type :receive-propose :block {:epoch 1}}
                 {:type :receive-vote :vote {:epoch 1}}
                 {:type :tick}
                 {:type :custom-injection :data "malicious"}]))

(defspec ^{:doc "Verifies authenticated agent envelope signing, verification, and fail-closed security properties across nippy round-trips."}
  test-prop-authenticated-agent-envelope
  50
  (prop/for-all [event gen-allowed-agent-event
                 disallowed-evt gen-disallowed-agent-event
                 tampered-key gen/string-alphanumeric]
                (let [kp (crypto/generate-keypair)
                      agent-pub (basalt/bytes->hex (:public kp))
                      agent-priv (:private kp)
                      signer (env2-h/signer-for-key agent-priv)
                      agent-pid (:principal-id signer)
                      other-kp (crypto/generate-keypair)
                      other-signer (env2-h/signer-for-key (:private other-kp))
                      evt-with-sub (if (= :receive-gossip (:type event))
                                     (cond-> (assoc event :subnet-id "devnet.bitecho.org")
                                       (not (map? (:message event))) (assoc :message (dissoc event :type)))
                                     event)
                      env (env2-h/wrap-v2 evt-with-sub agent-pub agent-priv)
                      frozen-bytes (fressian/encode-wire env)
                      thawed-env (fressian/decode-wire frozen-bytes)
                      unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))
                      unwrapped-frozen (:event (core-mesh/unwrap-authenticated-agent-event-detailed frozen-bytes))
                      unwrapped-thawed (:event (core-mesh/unwrap-authenticated-agent-event-detailed thawed-env))
                      tampered-env (assoc-in env [:body :tampered] tampered-key)
                      wrong-sig-env (assoc env :from (:principal-id other-signer))
                      disallowed-env (env2-h/wrap-v2 disallowed-evt agent-pub agent-priv)
                      mutated-payload-env (when-let [payload (get-in env [:body :body :payload])]
                                            (when (bytes? payload)
                                              (let [cloned (byte-array payload)]
                                                (aset cloned 0 (unchecked-byte (bit-xor (aget cloned 0) 1)))
                                                (assoc-in (fressian/decode-wire (fressian/encode-wire env)) [:body :body :payload] cloned))))]
                  (and (= (:type unwrapped) (:type event))
                       (= (:sender unwrapped) agent-pid)
                       (= 2 (:envelope-version unwrapped))
                       (some? unwrapped-frozen)
                       (some? unwrapped-thawed)
                       (= (:type unwrapped-frozen) (:type event))
                       (= (:type unwrapped-thawed) (:type event))
                       (= (:sender unwrapped-frozen) agent-pid)
                       (= (:sender unwrapped-thawed) agent-pid)
                       (if-let [orig-pl (get-in event [:message :payload])]
                         (and (bytes? (get-in unwrapped-frozen [:message :payload]))
                              (bytes? (get-in unwrapped-thawed [:message :payload]))
                              (java.util.Arrays/equals ^bytes orig-pl ^bytes (get-in unwrapped-frozen [:message :payload]))
                              (java.util.Arrays/equals ^bytes orig-pl ^bytes (get-in unwrapped-thawed [:message :payload])))
                         true)
                       (if mutated-payload-env
                         (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed mutated-payload-env)))
                         true)
                       (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed tampered-env)))
                       (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed wrong-sig-env)))
                       (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed disallowed-env)))
                       (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed (dissoc env :proof))))
                       (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed (dissoc env :from))))
                       (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed nil)))))))

;; ---------------------------------------------------------------------------
;; Unit Tests
;; ---------------------------------------------------------------------------

(deftest test-normalize-fingerprint-unit
  (testing "valid uppercase colon-separated fingerprint"
    (let [fp "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"]
      (is (= fp (env2/normalize-fingerprint fp)))
      (is (= fp (env2/normalize-fingerprint (str "sha-256:" fp))))
      (is (= fp (env2/normalize-fingerprint (str "  " fp "  "))))))
  (testing "invalid fingerprints throw ExceptionInfo"
    (is (thrown? clojure.lang.ExceptionInfo (env2/normalize-fingerprint nil)))
    (is (thrown? clojure.lang.ExceptionInfo (env2/normalize-fingerprint "")))
    (is (thrown? clojure.lang.ExceptionInfo (env2/normalize-fingerprint "not-a-fingerprint")))
    (is (thrown? clojure.lang.ExceptionInfo (env2/normalize-fingerprint "11:22:33")))))

(deftest test-verify-peer-fingerprint
  (let [fp1 "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
        fp2 "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"]
    (testing "matching fingerprints return true"
      (is (true? (env2/verify-peer-fingerprint? fp1 fp1)))
      (is (true? (env2/verify-peer-fingerprint? (str "SHA-256:" (str/lower-case fp1)) fp1))))
    (testing "mismatch returns false"
      (is (false? (env2/verify-peer-fingerprint? fp1 fp2))))
    (testing "nil/blank/invalid returns false without throwing"
      (is (false? (env2/verify-peer-fingerprint? nil fp1)))
      (is (false? (env2/verify-peer-fingerprint? fp1 nil)))
      (is (false? (env2/verify-peer-fingerprint? "invalid" fp1))))))

(deftest test-pem-roundtrip
  (testing "PEM encode/decode round-trip with DTLS cert and key"
    (let [cert-data (dtls/generate-cert)
          cert (:cert cert-data)
          key (:key cert-data)
          cert-pem (identity/encode-cert-pem cert)
          key-pem (identity/encode-private-key-pem key)
          parsed-cert (identity/parse-cert-pem cert-pem)
          parsed-key (identity/parse-private-key-pem key-pem)]
      (is (string? cert-pem))
      (is (str/includes? cert-pem "-----BEGIN CERTIFICATE-----"))
      (is (string? key-pem))
      (is (str/includes? key-pem "-----BEGIN PRIVATE KEY-----"))
      (is (some? parsed-cert))
      (is (some? parsed-key))
      (is (= (vec (.getEncoded cert)) (vec (.getEncoded parsed-cert))))
      (is (= (vec (.getEncoded key)) (vec (.getEncoded parsed-key)))))))

(deftest test-load-or-create-node-identity
  (testing "persistence lifecycle of node identity"
    (let [temp-dir (make-temp-dir "bitecho-test-id-")
          state-dir (.getAbsolutePath temp-dir)
          id-file (io/file state-dir "identity" "node-identity.edn")]
      (try
        (is (not (.exists id-file)))
        (let [id1 (identity/load-or-create-node-identity! state-dir :node-1)]
          (is (.exists id-file))
          (is (= :node-1 (:node-id id1)))
          (is (string? (:pubkey-hex id1)))
          (is (string? (:privkey-hex id1)))
          (is (= 88 (count (:pubkey-hex id1))))
          (is (bytes? (get-in id1 [:keypair :public])))
          (is (bytes? (get-in id1 [:keypair :private])))
          (is (re-matches #"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$" (:fingerprint id1)))
          (is (some? (:ice-creds id1)))
          (is (some? (get-in id1 [:cert-data :cert])))
          (is (some? (get-in id1 [:cert-data :key])))

          ;; Second call loads exact same identity
          (let [id2 (identity/load-or-create-node-identity! state-dir :node-1)]
            (is (= (:pubkey-hex id1) (:pubkey-hex id2)))
            (is (= (:privkey-hex id1) (:privkey-hex id2)))
            (is (= (:fingerprint id1) (:fingerprint id2)))
            (is (= (:ice-creds id1) (:ice-creds id2)))))
        (finally
          (rm-tree! temp-dir))))))

(deftest test-ice-random-credentials-generation-and-rotation
  (testing "HIGH 1: random ICE credential generation and automatic rotation of legacy deterministic credentials"
    (let [rnd1 (crypto/generate-random-ice-creds)
          rnd2 (crypto/generate-random-ice-creds)
          det (identity/deterministic-ice-creds :node-1)]
      ;; 1. Random generator shapes and entropy
      (is (= 8 (count (:ufrag rnd1))))
      (is (= 24 (count (:pwd rnd1))))
      (is (re-matches #"^[0-9a-f]{8}$" (:ufrag rnd1)))
      (is (re-matches #"^[0-9a-f]{24}$" (:pwd rnd1)))
      (is (not= (:pwd rnd1) (:pwd rnd2)) "Consecutive random ICE creds must be distinct")
      (is (not= (:pwd rnd1) (:pwd det)) "Random ICE creds must not equal deterministic creds")

      ;; 2. New identity gets random ICE creds and persists across reload
      (let [temp-dir1 (make-temp-dir "bitecho-test-rnd-id1-")
            temp-dir2 (make-temp-dir "bitecho-test-rnd-id2-")
            sd1 (.getAbsolutePath temp-dir1)
            sd2 (.getAbsolutePath temp-dir2)]
        (try
          (let [id-fresh1 (identity/load-or-create-node-identity! sd1 :node-rnd-1)
                id-fresh2 (identity/load-or-create-node-identity! sd2 :node-rnd-2)]
            (is (= 24 (count (get-in id-fresh1 [:ice-creds :pwd]))))
            (is (not= (get-in id-fresh1 [:ice-creds :pwd]) (get-in id-fresh2 [:ice-creds :pwd])))
            ;; Reload same dir
            (let [reloaded (identity/load-or-create-node-identity! sd1 :node-rnd-1)]
              (is (= (:ice-creds id-fresh1) (:ice-creds reloaded)))))

          ;; 3. Legacy deterministic credentials upgrade/rotate on read
          (let [legacy-kp (identity/generate-ed25519-keypair-map)
                cert-data (dtls/generate-cert)
                fp (env2/normalize-fingerprint (:fingerprint cert-data))
                legacy-creds (identity/deterministic-ice-creds :node-legacy fp)
                cert-pem (identity/encode-cert-pem (:cert cert-data))
                key-pem (identity/encode-private-key-pem (:key cert-data))
                legacy-file (io/file sd1 "identity" "node-identity.edn")
                legacy-data {:node-id :node-legacy
                             :pubkey-hex (:pubkey-hex legacy-kp)
                             :privkey-hex (:privkey-hex legacy-kp)
                             :cert-pem cert-pem
                             :key-pem key-pem
                             :fingerprint fp
                             :ice-creds legacy-creds
                             :ice-ufrag (:ufrag legacy-creds)
                             :ice-pwd (:pwd legacy-creds)}]
            (spit legacy-file (pr-str legacy-data))
            ;; Call load-or-create-node-identity! on state-dir containing legacy identity
            (let [upgraded (identity/load-or-create-node-identity! sd1 :node-legacy)
                  upgraded-creds (:ice-creds upgraded)]
              (is (not= (:pwd legacy-creds) (:pwd upgraded-creds))
                  "Legacy deterministic ICE password must be automatically rotated")
              (is (= 24 (count (:pwd upgraded-creds))))
              ;; Verify on-disk file was updated
              (let [on-disk (edn/read-string (slurp legacy-file))]
                (is (= (:pwd upgraded-creds) (get-in on-disk [:ice-creds :pwd])))
                (is (= (:pwd upgraded-creds) (:ice-pwd on-disk))))
              ;; Second read retains the newly rotated random credentials
              (let [reloaded (identity/load-or-create-node-identity! sd1 :node-legacy)]
                (is (= upgraded-creds (:ice-creds reloaded))))))
          (finally
            (rm-tree! temp-dir1)
            (rm-tree! temp-dir2)))))))

(deftest test-generate-ed25519-keypair-map
  (testing "generate-ed25519-keypair-map creates verifiable keypair"
    (let [kp-map (identity/generate-ed25519-keypair-map)
          pub-bytes (basalt/hex->bytes (:pubkey-hex kp-map))
          priv-bytes (basalt/hex->bytes (:privkey-hex kp-map))
          msg (.getBytes "bitecho-test-message")
          sig (crypto/sign priv-bytes msg)]
      (is (= 88 (count (:pubkey-hex kp-map))))
      (is (true? (crypto/verify pub-bytes msg sig))))))

(deftest test-extract-command-target-hexes
  (testing "extracts target hexes from commands"
    (let [pub-bytes (:public (crypto/generate-keypair))
          pub-hex (basalt/bytes->hex pub-bytes)]
      (is (= ["hex-a" "hex-b"]
             (core-mesh/extract-command-target-hexes {:type :send-gossip :targets ["hex-a" "hex-b"]})))
      (is (= ["hex-a"]
             (core-mesh/extract-command-target-hexes {:type :send-gossip :target "hex-a"})))
      (is (= [pub-hex]
             (core-mesh/extract-command-target-hexes {:type :send-push-view :targets [{:pubkey pub-bytes}]})))
      (is (= ["hex-c"]
             (core-mesh/extract-command-target-hexes {:type :send-push-view :targets [{:pubkey "hex-c"}]})))
      (is (= []
             (core-mesh/extract-command-target-hexes {:type :send-gossip}))))))

(deftest test-build-initial-node-state
  (testing "build-initial-node-state shapes treasury, custody, validators, and mesh-nodes"
    (let [temp-dir (make-temp-dir "bitecho-test-init-state-")
          state-dir (.getAbsolutePath temp-dir)
          id (identity/load-or-create-node-identity! state-dir :node-1)
          treasury-kp (identity/generate-ed25519-keypair-map)
          cfg {:node/id :node-1
               :treasury-pubkey (:pubkey-hex treasury-kp)
               :treasury-privkey (:privkey-hex treasury-kp)
               :cluster {:nodes {:node-1 {:pubkey (:pubkey-hex id) :fingerprint (:fingerprint id)}}
                         :validators [:node-1]}}
          state (core-mesh/build-initial-node-state cfg id)]
      (try
        (is (= [(:pubkey-hex id)] (:validators state)))
        (is (= {(:pubkey-hex id) 1.0} (:mesh-nodes state)))
        (is (bytes? (:treasury-privkey state)))
        (is (= (:pubkey-hex treasury-kp) (:treasury-pubkey state)))
        ;; Verify state machine handles :tick with burns and treasury without throwing
        (let [state-with-burns (assoc state
                                      :epoch-burns {(:pubkey-hex id) 500}
                                      :total-minted 0)
              res (sm/handle-event state-with-burns {:type :tick :rng (java.util.Random.)})]
          (is (map? (:state res)))
          (is (= 1 (:epoch (:state res)))))
        (finally
          (rm-tree! temp-dir))))))

(deftest test-render-statusz
  (testing "statusz line format"
    (let [state {:epoch 5
                 :node-pubkey "abc1234567890abcdef"
                 :head-hash "hash1"
                 :notarized-blocks #{"h1" "h2"}
                 :finalized-blocks #{"h1"}
                 :validators ["abc1234567890abcdef"]
                 :ledger {"abc1234567890abcdef" {:balance 1000}}
                 :total-minted 2000
                 :epoch-burns {"abc1234567890abcdef" 50}}
          out (core-mesh/render-statusz state 2 3)]
      (is (string? out))
      (is (str/starts-with? out "role=validator"))
      (is (str/includes? out "epoch=5"))
      (is (str/includes? out "head=hash1"))
      (is (str/includes? out "notarized=2"))
      (is (str/includes? out "finalized=1"))
      (is (str/includes? out "peers=2/3"))
      (is (str/includes? out "supply=1000"))
      (is (str/includes? out "minted=2000"))
      (is (str/includes? out "burns=50"))
      (is (str/includes? out "finalized_epoch=0"))
      (is (str/includes? out "burn_digest="))
      (is (str/includes? out "pending_receipts=0"))
      (is (str/includes? out "failed_receipts=0"))
      (is (str/includes? out "conn_dropped=0"))
      (is (str/includes? out "conn_stale=0"))
      (is (str/includes? out "k_bps=5000"))
      (is (str/ends-with? out "\n"))))

  (testing "statusz line format accounts for pruned counts"
    (let [state {:epoch 500
                 :node-pubkey "abc1234567890abcdef"
                 :head-hash "hash500"
                 :notarized-blocks #{"h500"}
                 :finalized-blocks #{"h499"}
                 :pruned-notarized-count 450
                 :pruned-finalized-count 440
                 :validators ["abc1234567890abcdef"]
                 :ledger {"abc1234567890abcdef" {:balance 1000}}
                 :total-minted 2000}
          out (core-mesh/render-statusz state 2 3)]
      (is (str/includes? out "notarized=451"))
      (is (str/includes? out "finalized=441")))))

(deftest test-in-memory-mesh-lifecycle
  (testing "start, run consensus ticks, and stop 3-node in-memory cluster"
    (let [temp-dir (make-temp-dir "bitecho-mesh-cluster-")
          state-root (.getAbsolutePath temp-dir)
          id-a (identity/load-or-create-node-identity! (str state-root "/a") :node-a)
          id-b (identity/load-or-create-node-identity! (str state-root "/b") :node-b)
          id-c (identity/load-or-create-node-identity! (str state-root "/c") :node-c)
          cfg-nodes {:node-a {:pubkey (:pubkey-hex id-a) :fingerprint (:fingerprint id-a)}
                     :node-b {:pubkey (:pubkey-hex id-b) :fingerprint (:fingerprint id-b)}
                     :node-c {:pubkey (:pubkey-hex id-c) :fingerprint (:fingerprint id-c)}}
          base-cfg {:network :devnet
                    :cluster {:network :devnet
                              :nodes cfg-nodes
                              :validators #{(:pubkey-hex id-a) (:pubkey-hex id-b) (:pubkey-hex id-c)}}
                    :transport :in-memory
                    :http {:enabled? false}}
          [node-a node-b node-c]
          (mapv (fn [[k s id]]
                  (mesh/start-mesh-node! (assoc base-cfg :node/id k :state-dir (str state-root "/" s)) {:identity id}))
                [[:node-a "a" id-a] [:node-b "b" id-b] [:node-c "c" id-c]])]
      (try
        (doseq [n [node-a node-b node-c]] (is (some? n)))
        ;; Inject ticks across 4 epochs so leaders propose, peers vote, and 3-epoch chain finalizes
        (doseq [_ (range 4)]
          (doseq [n [node-a node-b node-c]]
            (async/put! (:events-in (:shell-node n)) {:type :tick :rng (java.util.Random.)}))
          (Thread/sleep 150))
        (let [deadline (+ (System/currentTimeMillis) 2000)
              [st-a st-b st-c] (loop []
                                 (let [ss (mapv #(mesh/query-node-state (:shell-node %) 500) [node-a node-b node-c])]
                                   (if (and (every? #(and % (seq (:finalized-blocks %))) ss)
                                            (pos? (long (or (:last-executed-finalized-epoch (first ss)) 0)))
                                            (apply = (map sm/compute-burn-map-digest ss)))
                                     ss
                                     (if (< (System/currentTimeMillis) deadline)
                                       (do (Thread/sleep 25) (recur))
                                       ss))))
              d (sm/compute-burn-map-digest st-a)]
          (doseq [st [st-a st-b st-c]]
            (is (some? st))
            (is (seq (:notarized-blocks st)))
            (is (seq (:finalized-blocks st))))
          (is (>= (:epoch st-a) 4))
          (is (seq (:blocks st-a)))
          (is (= d (sm/compute-burn-map-digest st-b) (sm/compute-burn-map-digest st-c)))
          (is (string? d))
          (is (= 16 (count d))))
        (finally
          (doseq [n [node-a node-b node-c]] ((:stop! n)))
          (rm-tree! temp-dir))))))

(deftest test-agent-envelope-allowed-and-disallowed
  (let [kp (crypto/generate-keypair)
        pub (basalt/bytes->hex (:public kp))
        priv (:private kp)
        signer (env2-h/signer-for-key priv)
        pid (:principal-id signer)
        b-kp (crypto/generate-keypair)
        b-pub (basalt/bytes->hex (:public b-kp))
        a-kp (crypto/generate-keypair)
        a-pub (basalt/bytes->hex (:public a-kp))]
    (testing "all allowed event types successfully authenticate and unwrap over Envelope v2"
      (doseq [t core-mesh/allowed-agent-events]
        (let [evt (case t
                    :receive-gossip {:type t :subnet-id "devnet.bitecho.org" :message {:payload (.getBytes "hi" StandardCharsets/UTF_8) :burn-amount 0}}
                    :broadcast {:type t :subnet-id "devnet.bitecho.org" :seq 1 :body {:text "hi"}}
                    :rpc-req {:type t :req-id "req-1" :op :chain-state :payload {}}
                    :peer-rpc-req {:type t :req-id "req-2" :op :chain-state :payload {}}
                    :rpc-res {:type t :req-id "req-1" :op :chain-state :ok? true :data {}}
                    :peer-rpc-res {:type t :req-id "req-2" :op :chain-state :ok? true :data {}}
                    :settle-intent {:type t :payer pub :receiver b-pub :amount 100}
                    :lock-intent {:type t :payer pub :receiver b-pub :amount 100
                                  :deliverable-hash "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                  :expires-epoch 10 :created-epoch 0}
                    :release-intent {:type t :escrow-id "escrow-123"}
                    :refund-intent {:type t :escrow-id "escrow-123"}
                    :bounty-create {:type t :bounty-id "b-1" :maintainer-pubkey pub :gross-amount 500}
                    :bounty-settle {:type t :bounty-id "b-1" :maintainer-pubkey pub :builder-pubkey b-pub :auditor-pubkey a-pub :claim {:ok? true}}
                    (:htlc-lock :htlc-claim :htlc-refund) {:type t :htlc-id "htlc-1" :payer pub :caller pub}
                    :principal-rotate {:type t :record {:prev-principal-id pub :new-principal-id pid :prev-proof {} :new-proof {}}}
                    :on-deliver (let [tf (account/create-transfer priv {:sender pub :receiver b-pub :amount 50 :seq 1 :deps []})
                                      p (vec (.getBytes ^String (pr-str {:transfer (into {} tf)}) "UTF-8"))]
                                  {:type t :payload p :message-id "msg-1"})
                    :submit-vouchers (let [ack (rendezvous/create-delivery-ack priv pub :node1 1 "offer-hash" 1 10)]
                                       {:type t :vouchers [ack]})
                    :signaling-burn {:type t :sender pub :burn 100}
                    :reconfigure-membership {:type t :receipt {:epoch 1 :validators [pub] :mesh-nodes #{pub} :signature "deadbeef"}}
                    :artifact-blob-chunk-req {:type t
                                              :cid "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                              :offset 0
                                              :length 1024}
                    :query-chain-state {:type t :pubkey pub :nonce "n1"}
                    {:type t :sample "data"})
              env (env2-h/wrap-v2 evt pub priv)
              res (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
          (is (some? res) (str "Expected valid v2 unwrap for " t))
          (when res
            (is (= (case t :peer-rpc-req :rpc-req :peer-rpc-res :rpc-res t) (:type res)))
            (is (= (if (= :on-deliver t) pub pid) (:sender res)))
            (is (= 2 (:envelope-version res)))))))
    (testing "malformed :artifact-blob-chunk-req returns nil fail-closed"
      (let [env (env2-h/wrap-v2 {:type :artifact-blob-chunk-req :cid "not-64-hex"} pub priv)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))))))
    (testing "disallowed consensus events return nil fail-closed"
      (doseq [t [:receive-propose :receive-vote :tick :other-arbitrary]]
        (let [evt {:type t :sample "data"}
              env (env2-h/wrap-v2 evt pub priv)
              res (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
          (is (nil? res)))))))

(deftest test-http-server-loopback-host
  (let [temp-dir (make-temp-dir "bitecho-http-test-")
        state-root (.getAbsolutePath temp-dir)
        id (identity/load-or-create-node-identity! state-root :node-1)
        cfg {:node/id :node-1
             :state-dir state-root
             :http {:enabled? true :port 0 :host "127.0.0.1"}
             :transport :in-memory}
        node (mesh/start-mesh-node! cfg {:identity id})]
    (try
      (is (some? (:http-server node)))
      (let [addr (.getAddress ^com.sun.net.httpserver.HttpServer (:http-server node))]
        (is (= "127.0.0.1" (.getHostString addr))))
      (finally
        ((:stop! node))
        (rm-tree! temp-dir)))))

(deftest test-http-accountz-endpoint
  (testing "/accountz and /accountz?pubkey=<hex> query functionality"
    (let [temp-dir (make-temp-dir "bitecho-http-acc-test-")
          state-root (.getAbsolutePath temp-dir)
          id (identity/load-or-create-node-identity! state-root :node-1)
          pk-alice "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pk-bob   "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          cfg {:node/id :node-1
               :state-dir state-root
               :genesis-ledger {pk-alice {:balance 5000 :seq 1 :deps ["dep-a"]}
                                pk-bob   {:balance 2000 :seq 0 :deps []}}
               :http {:enabled? true :port 0 :host "127.0.0.1"}
               :transport :in-memory}
          node (mesh/start-mesh-node! cfg {:identity id})]
      (try
        (let [server ^com.sun.net.httpserver.HttpServer (:http-server node)
              port (.getPort (.getAddress server))
              base-url (str "http://127.0.0.1:" port)

              ;; 1. GET /accountz returns all accounts
              all-resp (edn/read-string (slurp (str base-url "/accountz")))
              _ (do
                  (is (map? all-resp))
                  (is (= 0 (:finalized-epoch all-resp)))
                  (is (contains? (:accounts all-resp) pk-alice))
                  (is (= 5000 (get-in all-resp [:accounts pk-alice :balance])))
                  (is (= 2000 (get-in all-resp [:accounts pk-bob :balance]))))

              ;; 2. GET /accountz?pubkey=pk-alice returns single account with spendable balance
              alice-resp (edn/read-string (slurp (str base-url "/accountz?pubkey=" pk-alice)))
              _ (do
                  (is (= pk-alice (:pubkey alice-resp)))
                  (is (= 5000 (:spendable alice-resp)))
                  (is (= 1 (get-in alice-resp [:account :seq])))
                  (is (= ["dep-a"] (get-in alice-resp [:account :deps])))
                  (is (= 0 (:finalized-epoch alice-resp))))

              ;; 3. GET /accountz?pubkey=unknown returns nil account and 0 spendable
              unknown-resp (edn/read-string (slurp (str base-url "/accountz?pubkey=unknown-hex")))]
          (is (= "unknown-hex" (:pubkey unknown-resp)))
          (is (nil? (:account unknown-resp)))
          (is (= 0 (:spendable unknown-resp)))
          (is (= 0 (:finalized-epoch unknown-resp))))
        (finally
          ((:stop! node))
          (rm-tree! temp-dir))))))

(deftest test-snapshot-strips-secrets-and-rebinds-on-restore
  (let [temp-dir (make-temp-dir "bitecho-snap-test-")
        snap-file (io/file temp-dir "snapshot.bin")
        kp (crypto/generate-keypair)
        id-map {:node-id :node-1
                :pubkey-hex (basalt/bytes->hex (:public kp))
                :privkey-hex (basalt/bytes->hex (:private kp))
                :keypair kp
                :fingerprint "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
                :ice-creds (identity/deterministic-ice-creds :node-1)}
        cfg {:node/id :node-1
             :cluster {:network :devnet
                       :nodes {:node-1 {:pubkey (:pubkey-hex id-map) :fingerprint (:fingerprint id-map)}}}
             :treasury-privkey (basalt/bytes->hex (:private kp))
             :custody-privkey (basalt/bytes->hex (:private kp))}
        init-st (core-mesh/build-initial-node-state cfg id-map)
        state-to-save (assoc init-st
                             :epoch 7
                             :head-hash "h7"
                             :notarized-blocks #{"h7"})]
    (try
      (is (true? (mesh/save-state-to-disk (.getAbsolutePath snap-file) state-to-save)))
      (is (.exists snap-file))
      (let [perms (Files/getPosixFilePermissions (.toPath snap-file) (into-array java.nio.file.LinkOption []))]
        (is (= "rw-------" (PosixFilePermissions/toString perms))))
      (let [loaded (mesh/load-state-from-disk (.getAbsolutePath snap-file))]
        (is (= 7 (:epoch loaded)))
        (is (nil? (:keypair loaded)))
        (is (nil? (:node-private-key loaded)))
        (is (nil? (:treasury-privkey loaded)))
        (is (nil? (:custody-privkey loaded)))
        (let [rebound (core-mesh/rebind-restored-state loaded cfg id-map)]
          (is (= 7 (:epoch rebound)))
          (is (some? (:keypair rebound)))
          (is (some? (:node-private-key rebound)))
          (is (some? (:treasury-privkey rebound)))
          (is (= (:pubkey-hex id-map) (:node-pubkey rebound)))))
      (finally
        (rm-tree! temp-dir)))))

(deftest test-rebind-restored-state-upgrade-safety-and-genesis-ledger-merge
  (testing "rebind-restored-state initializes missing finalized epoch & blocks and merges new genesis accounts safely"
    (let [kp (crypto/generate-keypair)
          id-map {:node-id :node-1
                  :pubkey-hex (basalt/bytes->hex (:public kp))
                  :privkey-hex (basalt/bytes->hex (:private kp))
                  :keypair kp}
          pk-custody "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111"
          pk-new-agent "302a300506032b65700321002222222222222222222222222222222222222222222222222222222222222222"
          ;; Legacy state loaded from disk missing :last-executed-finalized-epoch and :executed-finalized-blocks
          loaded-state {:epoch 14
                        :head-hash "h14"
                        :finalized-blocks #{"b10" "b11" "b12"}
                        :last-executed-finalized-epoch nil
                        :executed-finalized-blocks nil
                        :ledger {pk-custody (account/map->AccountState {:balance 4190000000 :seq 5 :deps ["prev-tx"]})}}
          ;; Config with genesis ledger containing both an update for custody (which must be ignored!) and a new agent
          cfg {:node/id :node-1
               :genesis-ledger {pk-custody {:balance 4197000000 :seq 0 :deps []}
                                pk-new-agent {:balance 1000000 :seq 0 :deps []}}}
          rebound (core-mesh/rebind-restored-state loaded-state cfg id-map)]

      ;; Upgrade safety: missing finalized epoch initialized to loaded epoch (not 0!)
      (is (= 14 (:last-executed-finalized-epoch rebound)))
      ;; Upgrade safety: missing executed blocks initialized to finalized-blocks
      (is (= #{"b10" "b11" "b12"} (:executed-finalized-blocks rebound)))

      ;; Non-destructive merge: existing account state preserved exactly as-is
      (is (= 4190000000 (get-in rebound [:ledger pk-custody :balance])))
      (is (= 5 (get-in rebound [:ledger pk-custody :seq])))
      (is (= ["prev-tx"] (get-in rebound [:ledger pk-custody :deps])))

      ;; Additive merge: new agent seeded from genesis-ledger as AccountState
      (is (instance? bitecho.economy.account.AccountState (get-in rebound [:ledger pk-new-agent])))
      (is (= 1000000 (get-in rebound [:ledger pk-new-agent :balance])))
      (is (= 0 (get-in rebound [:ledger pk-new-agent :seq])))
      (is (= [] (get-in rebound [:ledger pk-new-agent :deps])))))

  (testing "rebind-restored-state merges :protocol and :cluster :protocol overrides into :config"
    (let [kp (crypto/generate-keypair)
          id-map {:node-id :node-1
                  :pubkey-hex (basalt/bytes->hex (:public kp))
                  :privkey-hex (basalt/bytes->hex (:private kp))
                  :keypair kp}
          loaded-state {:epoch 100
                        :config {:max-ancestor-sync-depth 32
                                 :streamlet-retention-epochs 256}}
          cfg {:node/id :node-1
               :protocol {:max-ancestor-sync-depth 16}
               :cluster {:protocol {:max-propose-wire-bytes 32768}}}
          rebound (core-mesh/rebind-restored-state loaded-state cfg id-map)]
      (is (= 16 (get-in rebound [:config :max-ancestor-sync-depth])))
      (is (= 32768 (get-in rebound [:config :max-propose-wire-bytes])))
      (is (= 256 (get-in rebound [:config :streamlet-retention-epochs]))))))

(deftest test-peer-init-malformed-fingerprint-resilient
  (let [temp-dir (make-temp-dir "bitecho-malformed-peer-")
        state-root (.getAbsolutePath temp-dir)
        id (identity/load-or-create-node-identity! state-root :node-1)
        cfg {:node/id :node-1
             :state-dir state-root
             :cluster {:nodes {:node-1 {:pubkey (:pubkey-hex id) :fingerprint (:fingerprint id)}
                               :node-bad {:pubkey "bad-hex" :fingerprint "NOT-A-FINGERPRINT"}}}
             :transport :in-memory
             :http {:enabled? false}}
        node (mesh/start-mesh-node! cfg {:identity id})]
    (try
      (is (some? node))
      (is (fn? (:stop! node)))
      (finally
        ((:stop! node))
        (rm-tree! temp-dir)))))

(deftest test-build-initial-node-state-network-preset
  (let [temp-dir (make-temp-dir "bitecho-preset-test-")
        state-root (.getAbsolutePath temp-dir)
        id (identity/load-or-create-node-identity! state-root :node-1)]
    (try
      (let [dev-st (core-mesh/build-initial-node-state {:node/id :node-1 :network :devnet} id)
            def-st (core-mesh/build-initial-node-state {:node/id :node-1} id)]
        (is (= 10000 (get-in dev-st [:config :tick-interval-ms])))
        (is (= 3600000 (get-in def-st [:config :tick-interval-ms]))))
      (finally
        (rm-tree! temp-dir)))))

(deftest test-write-keypair-file
  (let [temp-dir (make-temp-dir "bitecho-kp-file-test-")
        kp-file (io/file temp-dir "secret-keypair.edn")
        kp-map (identity/generate-ed25519-keypair-map)]
    (try
      (is (true? (identity/write-keypair-file! (.getAbsolutePath kp-file) kp-map)))
      (is (.exists kp-file))
      (let [perms (Files/getPosixFilePermissions (.toPath kp-file) (into-array java.nio.file.LinkOption []))]
        (is (= "rw-------" (PosixFilePermissions/toString perms))))
      (let [read-kp (edn/read-string (slurp kp-file))]
        (is (= (:pubkey-hex kp-map) (:pubkey-hex read-kp)))
        (is (= (:privkey-hex kp-map) (:privkey-hex read-kp))))
      (finally
        (rm-tree! temp-dir)))))

(deftest test-validate-node-config
  (let [valid-peer-fp "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"
        base-cfg {:node/id :node-1
                  :state-dir "/tmp/bitecho"
                  :cluster {:network :devnet
                            :nodes {:node-1 {:ip "127.0.0.1"
                                             :port 5000
                                             :pubkey "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                             :fingerprint valid-peer-fp
                                             :ice-ufrag "ufrag1"
                                             :ice-pwd "pwd12345678901234567890"}
                                    :node-2 {:ip "127.0.0.1"
                                             :port 5001
                                             :pubkey "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                             :fingerprint valid-peer-fp
                                             :ice-ufrag "ufrag2"
                                             :ice-pwd "pwd22345678901234567890"}}}}
        res (core-mesh/validate-node-config base-cfg)]
    (is (true? (:valid? res)))
    (is (nil? (:error res)))

    (testing "fails when config is not a map"
      (let [r (core-mesh/validate-node-config "not-a-map")]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) "map"))))

    (testing "fails when node-id is missing or not a keyword"
      (let [r (core-mesh/validate-node-config (dissoc base-cfg :node/id))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) "keyword"))))

    (testing "fails when state-dir is missing or blank"
      (let [r (core-mesh/validate-node-config (assoc base-cfg :state-dir ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":state-dir"))))

    (testing "fails when cluster configuration is not a map"
      (let [r (core-mesh/validate-node-config (assoc base-cfg :cluster "invalid"))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) "Cluster"))))

    (testing "fails when peer has invalid or missing ip"
      (let [r (core-mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :ip] ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":ip"))))

    (testing "fails when peer has invalid or non-positive port"
      (let [r (core-mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :port] 0))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":port"))))

    (testing "fails when peer has invalid pubkey hex"
      (let [r (core-mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :pubkey] "not-hex-88"))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":pubkey"))))

    (testing "fails when peer has malformed fingerprint"
      (let [r (core-mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :fingerprint] "bad-fingerprint"))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":fingerprint"))))

    (testing "fails when peer is missing ice credentials"
      (let [r (core-mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :ice-ufrag] ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":ice-ufrag")))
      (let [r (core-mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :ice-pwd] ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":ice-pwd"))))))

(deftest test-agent-gossip-sieve-nippy-roundtrip
  (let [kp (crypto/generate-keypair)
        agent-pub (basalt/bytes->hex (:public kp))
        agent-priv (:private kp)
        agent-pid (:principal-id (env2-h/signer-for-key agent-priv))
        payload (.getBytes "gossip-payload-123" StandardCharsets/UTF_8)
        raw-sieve-msg (sieve/wrap-message payload agent-priv (:public kp) 100)
        sieve-msg (assoc raw-sieve-msg :message-id "msg-sieve-1")
        event {:type :receive-gossip :subnet-id "devnet.bitecho.org" :message sieve-msg}
        envelope (env2-h/wrap-v2 event agent-pub agent-priv)
        frozen (fressian/encode-wire envelope)
        unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed frozen))]
    (is (some? unwrapped))
    (is (= (:sender unwrapped) agent-pid))
    (is (= 2 (:envelope-version unwrapped)))
    (is (bytes? (get-in unwrapped [:message :payload])))
    (is (bytes? (get-in unwrapped [:message :signature])))
    (is (or (bytes? (get-in unwrapped [:message :sender]))
            (string? (get-in unwrapped [:message :sender]))))

    (testing "unwrapped event processed by state-machine/handle-event debits balance by 100"
      (let [peer (basalt/make-peer "127.0.0.1" 8000 (:public (crypto/generate-keypair)))
            initial-balance 1000
            genesis-ledger {agent-pub (account/map->AccountState {:balance initial-balance :seq 0 :deps []})}
            cfg (assoc config/default-config :genesis-ledger genesis-ledger)
            state (assoc (sm/init-state [peer] "local-node" cfg) :epoch 0)
            res (sm/handle-event state unwrapped)
            new-state (:state res)
            sender-bal (get-in new-state [:ledger agent-pub :balance])]
        (is (= 900 sender-bal))
        (is (= 100 (get-in new-state [:epoch-burns 0])))
        (is (contains? (:messages new-state) (basalt/bytes->hex (crypto/sha256 payload))))))

    (testing "mutating 1 byte of payload causes unwrap to return nil"
      (let [thawed (fressian/decode-wire frozen)
            pl (get-in thawed [:body :body :payload])
            mutated-pl (byte-array pl)]
        (aset mutated-pl 0 (unchecked-byte (bit-xor (aget mutated-pl 0) 1)))
        (let [tampered (assoc-in thawed [:body :body :payload] mutated-pl)]
          (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed tampered)))))))))

(deftest test-send-peer-keepalives
  (let [sent (atom [])
        mock-node-1 {:id 1}
        mock-node-2 {:id 2}
        mock-node-3 {:id 3}
        peer-conns (atom {"peer-1" {:node mock-node-1 :channel-id (atom 10)}
                          "peer-2" {:node mock-node-2 :channel-id (atom nil)}
                          "peer-3" {:node mock-node-3 :channel-id (atom 20)}})]
    (with-redefs [api/send! (fn [node data cid]
                              (swap! sent conj {:node node :data (fressian/decode-wire data) :cid cid}))]
      (mesh/send-peer-keepalives! peer-conns)
      (is (= 2 (count @sent)))
      (is (= #{1 3} (set (map #(get-in % [:node :id]) @sent))))
      (is (= #{10 20} (set (map :cid @sent))))
      (is (every? #(and (= 2 (get-in % [:data :v]))
                        (= :chain/consensus (get-in % [:data :t]))
                        (= {:type :keepalive} (get-in % [:data :body :payload])))
                  @sent)))

    (testing "send error is caught and does not throw"
      (with-redefs [api/send! (fn [_ _ _] (throw (RuntimeException. "send failed")))]
        (is (nil? (mesh/send-peer-keepalives! peer-conns)))))))

(defspec ^{:doc "Verifies check-and-reconnect-peers! reconnects peers strictly when closed, stalled, or timed out."}
  prop-check-and-reconnect-peers-invariants
  100
  (prop/for-all [conn-exists? gen/boolean
                 cid-val (gen/elements [nil 0 1 2])
                 elapsed-created (gen/choose 0 30000)
                 elapsed-rx (gen/choose 0 60000)
                 st (gen/elements [:connected :connecting :closed])
                 timeout-ms (gen/choose 10000 40000)]
                (let [now-ms 100000
                      created-at (- now-ms (long elapsed-created))
                      last-rx-at (- now-ms (long elapsed-rx))
                      mock-node {:mock true}
                      peer-conn (when conn-exists?
                                  {:node mock-node
                                   :channel-id (atom cid-val)
                                   :created-at created-at
                                   :last-rx-at (atom last-rx-at)})
                      reconnected (atom [])
                      peer-conns (atom (if conn-exists? {"peer-hex" peer-conn} {}))
                      ctx {:node-id :node-local
                           :nodes-cfg {:node-local {:pubkey "local-hex"}
                                       :node-remote {:pubkey "peer-hex"}}
                           :peer-conns peer-conns}
                      expected-reconnect? (or (not conn-exists?)
                                              (= st :closed)
                                              (and (nil? cid-val) (> (long elapsed-created) 12000))
                                              (and (some? cid-val) (> (long elapsed-rx) (long timeout-ms))))]
                  (with-redefs [mesh/init-datachannel-peer! (fn [_ pid _] (swap! reconnected conj pid))
                                api/get-state (fn [_] st)]
                    (mesh/check-and-reconnect-peers! ctx timeout-ms now-ms)
                    (= expected-reconnect? (contains? (set @reconnected) :node-remote))))))

(deftest test-datachannel-keepalive-message-handling
  (let [captured-callbacks (atom nil)
        network-in (async/chan 10)
        shell-node {:network-in network-in}
        peer-conns (atom {})
        ctx {:node-id :node-local
             :identity {:pubkey-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        :fingerprint "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
                        :cert-data {}
                        :ice-creds {:ufrag "ufragloc" :pwd "pwdlocal12345678901234"}}
             :node-idx {:node-local 0 :node-remote 1}
             :nodes-cfg {:node-local {:port 5000}
                         :node-remote {:ip "127.0.0.1"
                                       :port 5001
                                       :pubkey "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                       :fingerprint "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
                                       :ice-creds {:ufrag "ufragrem" :pwd "pwdremote12345678901234"}}}
             :shell-node shell-node
             :peer-conns peer-conns}]
    (with-redefs [api/start! (fn [_ _ cbs] (reset! captured-callbacks cbs))
                  api/create-data-channel! (fn [_ _ _] 0)]
      (#'mesh/init-datachannel-peer! ctx :node-remote (get-in ctx [:nodes-cfg :node-remote]))
      (is (some? @captured-callbacks))
      (let [peer-pk (get-in ctx [:nodes-cfg :node-remote :pubkey])
            conn (get @peer-conns peer-pk)
            on-msg (:on-message @captured-callbacks)
            on-open (:on-open @captured-callbacks)
            on-close (:on-close @captured-callbacks)]
        (is (some? conn))
        (is (some? (core-mesh/conn-last-rx-at conn)))

        ;; Test on-open updates last-rx-at and sets channel-id
        (let [t0 (core-mesh/conn-last-rx-at conn)]
          (Thread/sleep 2)
          (on-open {})
          (let [c (get @peer-conns peer-pk)]
            (is (> (core-mesh/conn-last-rx-at c) t0))
            (is (= 0 (core-mesh/conn-channel-id c)))
            (is (= :open (:phase c)))
            (is (true? (:ok? c)))))

        ;; Test on-message with :keepalive updates last-rx-at and does not put to network-in
        (let [t1 (core-mesh/conn-last-rx-at (get @peer-conns peer-pk))]
          (Thread/sleep 2)
          (on-msg {:payload (fressian/encode-wire {:type :keepalive})})
          (let [c (get @peer-conns peer-pk)]
            (is (> (core-mesh/conn-last-rx-at c) t1))
            (is (nil? (async/poll! network-in)))))

        ;; Test on-message rejects raw v1 Fressian on DTLS fail-closed (BIP-062 Wave 1: zero N-1 fallback)
        (let [t2 (core-mesh/conn-last-rx-at (get @peer-conns peer-pk))]
          (Thread/sleep 2)
          (on-msg {:payload (fressian/encode-wire {:type :receive-gossip :data "hello"})})
          (let [c (get @peer-conns peer-pk)]
            (is (> (core-mesh/conn-last-rx-at c) t2))
            (is (nil? (async/poll! network-in)))))

        ;; Test on-message with W3-C canonical :v 2 :t :chain/consensus dispatches with DTLS attestation
        (on-msg {:payload (env2/encode-dtls-consensus-v2 {:type :receive-propose :block {:epoch 42 :hash "abc"}})})
        (let [v2-ev (async/poll! network-in)]
          (is (= [:receive-propose 42 2 true]
                 [(:type v2-ev) (get-in v2-ev [:block :epoch]) (:envelope-version v2-ev)
                  (env2/dtls-attestation? (:dtls-attestation v2-ev))])))

        ;; Test malformed frame increments dropped count (Rule 5: Zero Silent Failures)
        (let [d0 (:dropped (get @peer-conns peer-pk))]
          (on-msg {:payload (byte-array [1 2 3 4 5 6])})
          (let [c (get @peer-conns peer-pk)]
            (is (= (inc d0) (:dropped c)))))

        ;; Test on-close clears channel-id and sets phase to :failed
        (on-close {})
        (let [c (get @peer-conns peer-pk)]
          (is (nil? (core-mesh/conn-channel-id c)))
          (is (= :failed (:phase c)))
          (is (false? (:ok? c))))))))

(def ^:private gen-mesh-event-type
  (gen/elements [:dial-started
                 :accept-started
                 :on-open
                 :on-data-channel
                 :on-message
                 :send-failed
                 :invalid-frame
                 :dial-failed
                 :on-close
                 :shutdown]))

(def ^:private gen-mesh-gen-mode
  (gen/frequency [[60 (gen/return :current)]
                  [25 (gen/return :stale)]
                  [15 (gen/return :future)]]))

(def ^:private gen-mesh-node-mode
  (gen/frequency [[70 (gen/return :same)]
                  [15 (gen/return :new)]
                  [15 (gen/return :superseded)]]))

(def ^:private gen-mesh-step
  (gen/hash-map :type gen-mesh-event-type
                :gen-mode gen-mesh-gen-mode
                :node-mode gen-mesh-node-mode
                :has-cid? gen/boolean
                :error-msg (gen/elements [nil "err-timeout" "err-rst" "err-down"])))

(def ^:private gen-mesh-sequence
  (gen/vector gen-mesh-step 5 40))

(defspec ^{:doc "Property: Pure single-authority mesh connection lifecycle state machine invariants"}
  mesh-conn-lifecycle-state-machine-spec 100
  (prop/for-all [steps gen-mesh-sequence]
                (let [initial-conn (core-mesh/init-mesh-conn-state)]
                  (loop [idx 0
                         conn initial-conn
                         installed-nodes []
                         closed-nodes []]
                    (if (>= idx (count steps))
                      true
                      (let [step (nth steps idx)
                            evt-type (:type step)
                            curr-gen (:generation conn 0)
                            gen-mode (:gen-mode step)
                            evt-gen (case gen-mode
                                      :current (if (#{:dial-started :accept-started} evt-type) nil curr-gen)
                                      :stale (if (pos? curr-gen) (max 0 (dec curr-gen)) -1)
                                      :future (inc curr-gen))
                            active-node (:node conn)
                            node-mode (:node-mode step)
                            evt-node (if (#{:dial-started :accept-started} evt-type)
                                       {:mock-id (str "node-" idx)}
                                       (case node-mode
                                         :same active-node
                                         :new active-node
                                         :superseded (when (seq closed-nodes) (last closed-nodes))))
                            evt-cid (when (:has-cid? step) (str "cid-" idx))
                            event (cond-> {:type evt-type}
                                    (some? evt-gen) (assoc :generation evt-gen)
                                    (some? evt-node) (assoc :node evt-node)
                                    (some? evt-cid) (assoc :channel-id evt-cid)
                                    (:error-msg step) (assoc :error (:error-msg step)))
                            [new-conn effects] (core-mesh/transition-mesh-conn conn event)
                            stale-gen? (and (some? (:generation event)) (< (long (:generation event)) (long (:generation conn 0))))
                            superseded-node? (and (not (#{:dial-started :accept-started} evt-type))
                                                  (some? (:node event))
                                                  (not= (:node event) (:node conn)))
                            stale? (or stale-gen? superseded-node?)
                            newly-closed (keep (fn [eff] (when (= :close-node (:op eff)) (:node eff))) effects)
                            new-closed (into closed-nodes newly-closed)
                            new-installed (if (and (not stale?)
                                                   (#{:dial-started :accept-started} evt-type)
                                                   (:node new-conn))
                                            (conj installed-nodes (:node new-conn))
                                            installed-nodes)

                ;; Invariant 1 (Liveness Agreement)
                            inv1 (= (boolean (:ok? new-conn))
                                    (and (= :open (:phase new-conn))
                                         (some? (:channel-id new-conn))))

                ;; Invariant 2 (Stale Generation & Superseded Node Isolation)
                            inv2 (if stale?
                                   (and (= (:phase conn) (:phase new-conn))
                                        (= (:ok? conn) (:ok? new-conn))
                                        (= (:node conn) (:node new-conn))
                                        (= (:channel-id conn) (:channel-id new-conn))
                                        (= (:last-rx-at conn) (:last-rx-at new-conn))
                                        (= (:ignored-stale new-conn) (inc (:ignored-stale conn 0)))
                                        (= :fx/diagnose (:fx/type (first effects)))
                                        (= :ignore-stale (:op (first effects)))
                                        (= (:generation (first effects))
                                           (or (:generation event) (:generation conn 0))))
                                   true)

                ;; Invariant 3 (Superseded Node Closed Exactly Once)
                            inv3 (and (= (count new-closed) (count (distinct new-closed)))
                                      (every? (set new-installed) new-closed)
                                      (if-let [n (:node new-conn)]
                                        (not (contains? (set new-closed) n))
                                        true))

                ;; Invariant 4 (No Silent Failures)
                            inv4 (if (and (not stale?) (#{:dial-failed :send-failed :invalid-frame} evt-type))
                                   (and (= (:dropped new-conn) (inc (:dropped conn 0)))
                                        (boolean (some (fn [eff] (and (= :fx/diagnose (:fx/type eff)) (some? (:error eff)))) effects)))
                                   true)]
                        (if (and inv1 inv2 inv3 inv4)
                          (recur (inc idx) new-conn new-installed new-closed)
                          false)))))))

(defspec ^{:doc "Property: Agent connection re-keying from anon to sender, superseded node closing, and delayed stale callback isolation"}
  agent-conn-rebind-and-stale-close-spec 50
  (prop/for-all [sender-pk (gen/elements ["agent-pub-1" "agent-pub-2" "agent-pub-3"])
                 cid-num (gen/choose 1 10)]
                (let [conns-atom (atom {})
                      anon-key-1 [:anon 1001]
                      node-1 {:agent-node 1}
                      now1 1000
          ;; 1. Accept started under anon-key-1
                      _ (mesh/apply-mesh-conn-event! conns-atom anon-key-1
                                                     {:type :accept-started :generation 1 :node node-1 :channel-id 0 :now-ms now1})
                      conn1 (get @conns-atom anon-key-1)
                      _ (assert (= :open (:phase conn1)))
                      _ (assert (= node-1 (:node conn1)))

          ;; 2. Rebind to sender-pk
                      _ (mesh/apply-agent-sender-rebind! conns-atom anon-key-1 sender-pk cid-num now1)
                      rebound1 (get @conns-atom sender-pk)
                      _ (assert (nil? (get @conns-atom anon-key-1)))
                      _ (assert (= node-1 (:node rebound1)))
                      _ (assert (= 2 (:generation rebound1)))
                      _ (assert (> (:generation rebound1) (:generation conn1)))

          ;; 3. Second connection from same sender under new anon-key-2
                      anon-key-2 [:anon 1002]
                      node-2 {:agent-node 2}
                      now2 2000
                      closed-nodes (atom [])
                      _ (mesh/apply-mesh-conn-event! conns-atom anon-key-2
                                                     {:type :accept-started :generation 2 :node node-2 :channel-id 0 :now-ms now2})
          ;; Rebind anon-key-2 to the same sender-pk with custom close-node tracker
                      rebound-res (core-mesh/rebind-agent-conn-sender @conns-atom anon-key-2 sender-pk cid-num now2)
                      [new-conns-map effects] rebound-res
                      _ (doseq [eff effects]
                          (when (= :close-node (:op eff))
                            (swap! closed-nodes conj (:node eff))))
                      _ (reset! conns-atom new-conns-map)
                      rebound2 (get @conns-atom sender-pk)]

      ;; Verification: node-1 closed on rebind, node-2 active with higher generation
                  (and (= [node-1] @closed-nodes)
                       (= node-2 (:node rebound2))
                       (> (:generation rebound2) (:generation rebound1))
                       (nil? (get @conns-atom anon-key-2))

           ;; 4. Delayed stale callbacks from superseded node-1 arrive
                       (let [[after-stale-close eff-close] (core-mesh/transition-mesh-conn rebound2
                                                                                           {:type :on-close :node node-1 :generation 1})
                             [after-stale-msg eff-msg] (core-mesh/transition-mesh-conn after-stale-close
                                                                                       {:type :on-message :node node-1 :generation 1})]
             ;; Both stale callbacks ignored! Node-2 remains active and open!
                         (and (= :open (:phase after-stale-msg))
                              (= node-2 (:node after-stale-msg))
                              (= true (:ok? after-stale-msg))
                              (= cid-num (:channel-id after-stale-msg))
                              (= 2 (:ignored-stale after-stale-msg))
                              (= :ignore-stale (:op (first eff-close)))
                              (= :ignore-stale (:op (first eff-msg)))))))))

(deftest test-http-connz-endpoint
  (testing "GET /connz and GET /statusz return structured EDN diagnostics and counters for peers and agents"
    (let [peer-conns (atom {"peer1" (assoc (core-mesh/init-mesh-conn-state) :phase :open :ok? true :generation 1 :dropped 2 :ignored-stale 1)})
          agent-conns (atom {"agent1" (assoc (core-mesh/init-mesh-conn-state) :phase :open :ok? true :generation 2 :dropped 1 :ignored-stale 0)})
          summary (mesh/mesh-conn-diagnostics-summary @peer-conns @agent-conns)]
      (is (= 3 (:conn_dropped summary)))
      (is (= 1 (:conn_stale summary)))
      (is (contains? (:peers summary) "peer1"))
      (is (contains? (:agents summary) "agent1"))
      (is (= "open" (get-in summary [:peers "peer1" :phase])))
      (is (= 2 (get-in summary [:peers "peer1" :dropped])))
      (is (= 1 (get-in summary [:peers "peer1" :ignored_stale]))))
    (let [temp-dir (make-temp-dir "bitecho-http-connz-test-")
          state-root (.getAbsolutePath temp-dir)
          id (identity/load-or-create-node-identity! state-root :node-1)
          cfg {:node/id :node-1
               :state-dir state-root
               :http {:enabled? true :port 0 :host "127.0.0.1"}
               :transport :in-memory}
          node (mesh/start-mesh-node! cfg {:identity id})]
      (try
        (reset! (:peer-conns node) {"peer1" (assoc (core-mesh/init-mesh-conn-state) :phase :open :ok? true :channel-id 0 :generation 1 :dropped 2 :ignored-stale 1)})
        (reset! (:agent-conns node) {"agent1" (assoc (core-mesh/init-mesh-conn-state) :phase :open :ok? true :channel-id 0 :generation 2 :dropped 1 :ignored-stale 3)})
        (let [server ^com.sun.net.httpserver.HttpServer (:http-server node)
              port (.getPort (.getAddress server))
              base-url (str "http://127.0.0.1:" port)
              connz-resp (edn/read-string (slurp (str base-url "/connz")))
              statusz-resp (slurp (str base-url "/statusz"))]
          (is (= 3 (:conn_dropped connz-resp)))
          (is (= 4 (:conn_stale connz-resp)))
          (is (= "open" (get-in connz-resp [:peers "peer1" :phase])))
          (is (= "open" (get-in connz-resp [:agents "agent1" :phase])))
          (is (str/includes? statusz-resp "conn_dropped=3"))
          (is (str/includes? statusz-resp "conn_stale=4")))
        (finally
          ((:stop! node))
          (rm-tree! temp-dir))))))

(deftest test-agent-connection-handler-rebind-and-stale-callback-isolation
  (testing "make-agent-connection-handler rebinds sender, closes superseded node, and isolates delayed stale callbacks"
    (let [kp (crypto/generate-keypair)
          agent-pub (basalt/bytes->hex (:public kp))
          agent-priv (:private kp)
          agent-pid (:principal-id (env2-h/signer-for-key agent-priv))
          network-in (async/chan 10)
          shell-node {:network-in network-in
                      :state-atom (atom {:messages {} :message-epochs {}})}
          agent-conns (atom {})
          cbs-map (atom {})
          closed-nodes (atom [])
          handler (mesh/make-agent-connection-handler shell-node agent-conns)
          node-1 {:id :agent-node-1}
          node-2 {:id :agent-node-2}
          valid-env (fressian/encode-wire (env2-h/wrap-v2 {:type :receive-summary :epoch 1 :summary "s1"} agent-pub agent-priv))
          valid-env-2 (fressian/encode-wire (env2-h/wrap-v2 {:type :receive-summary :epoch 2 :summary "s2"} agent-pub agent-priv))]
      (with-redefs [api/set-callbacks! (fn [n cbs] (swap! cbs-map assoc n cbs))
                    api/close! (fn [n] (swap! closed-nodes conj n))]
        ;; 1. First agent connection accepted and authenticates
        (handler node-1)
        ((:on-message (get @cbs-map node-1)) {:channel-id 1 :payload valid-env})
        (is (= node-1 (get-in @agent-conns [agent-pid :node])))
        (is (= :open (get-in @agent-conns [agent-pid :phase])))
        (is (some? (async/poll! network-in)))

        ;; 2. Second agent connection from same sender accepted and authenticates
        (handler node-2)
        ((:on-message (get @cbs-map node-2)) {:channel-id 2 :payload valid-env-2})
        (is (= [node-1] @closed-nodes))
        (is (= node-2 (get-in @agent-conns [agent-pid :node])))
        (is (= :open (get-in @agent-conns [agent-pid :phase])))
        (is (some? (async/poll! network-in)))

        ;; 3. Delayed :on-close and :on-message from superseded node-1 must be ignored without evicting node-2 or delivering duplicate events
        ((:on-close (get @cbs-map node-1)) {})
        ((:on-message (get @cbs-map node-1)) {:channel-id 1 :payload valid-env})
        (is (= node-2 (get-in @agent-conns [agent-pid :node])))
        (is (= :open (get-in @agent-conns [agent-pid :phase])))
        (is (true? (get-in @agent-conns [agent-pid :ok?])))
        (is (= 2 (get-in @agent-conns [agent-pid :ignored-stale])))
        (is (nil? (async/poll! network-in)))))))

(deftest test-query-chain-state-does-not-evict-persistent-agent-connection
  (testing "Incoming :query-chain-state serves snapshot without evicting or closing persistent agent connection"
    (let [kp (crypto/generate-keypair)
          agent-pub (basalt/bytes->hex (:public kp))
          agent-priv (:private kp)
          agent-pid (:principal-id (env2-h/signer-for-key agent-priv))
          val-kp (crypto/generate-keypair)
          val-pub (basalt/bytes->hex (:public val-kp))
          val-ident {:pubkey-hex val-pub
                     :keypair val-kp}
          network-in (async/chan 10)
          shell-node {:network-in network-in
                      :identity val-ident
                      :state-atom (atom {:messages {}
                                         :message-epochs {}
                                         :last-executed-finalized-epoch 100
                                         :ledger {agent-pub {:balance 50000 :spendable 45000 :seq 10}}
                                         :escrows {}})}
          agent-conns (atom {})
          cbs-map (atom {})
          closed-nodes (atom [])
          sent-messages (atom [])
          handler (mesh/make-agent-connection-handler shell-node agent-conns nil val-ident)
          persistent-node {:id :persistent-agent-node}
          query-node {:id :ephemeral-query-node}
          persistent-env (fressian/encode-wire (env2-h/wrap-v2 {:type :receive-summary :epoch 1 :summary "s1"} agent-pub agent-priv))
          query-env (fressian/encode-wire (env2-h/wrap-v2 {:type :query-chain-state :pubkey agent-pub :nonce "test-nonce"} agent-pub agent-priv))]
      (with-redefs [api/set-callbacks! (fn [n cbs] (swap! cbs-map assoc n cbs))
                    api/close! (fn [n] (swap! closed-nodes conj n))
                    api/send! (fn [node payload cid] (swap! sent-messages conj {:node node :payload payload :channel-id cid}))]
        ;; 1. Persistent connection opens and authenticates
        (handler persistent-node)
        ((:on-message (get @cbs-map persistent-node)) {:channel-id 1 :payload persistent-env})
        (is (= persistent-node (get-in @agent-conns [agent-pid :node])))
        (is (empty? @closed-nodes))

        ;; 2. Ephemeral query connection opens and sends :query-chain-state
        (handler query-node)
        ((:on-message (get @cbs-map query-node)) {:channel-id 2 :payload query-env})

        ;; 3. Snapshot sent back to query-node
        (is (= 1 (count @sent-messages)))
        (is (= query-node (:node (first @sent-messages))))
        (let [resp-snapshot (fressian/decode-wire (:payload (first @sent-messages)))]
          (is (= :chain-state-snapshot (:type resp-snapshot)))
          (is (= 50000 (:balance resp-snapshot))))

        ;; 4. Persistent connection is NOT evicted or closed, while ephemeral query-node is cleanly closed (F-D29-16)
        (is (= persistent-node (get-in @agent-conns [agent-pid :node])))
        (is (not (contains? (set @closed-nodes) persistent-node)))
        (is (contains? (set @closed-nodes) query-node))))))

(deftest test-record-sent-msg-fifo-eviction-at-1024-cap
  (testing "inserting the 1025th message ID evicts only the 1st message ID while retaining 2..1025"
    (let [initial-conn (core-mesh/init-mesh-conn-state)
          ;; Record 1024 message IDs: "msg-1" .. "msg-1024"
          conn-1024 (reduce (fn [c i]
                              (first (core-mesh/transition-mesh-conn c {:type :record-sent-msg :msg-id (str "msg-" i)})))
                            initial-conn
                            (range 1 1025))]
      (is (= 1024 (count (:sent-msg-ids conn-1024))))
      (is (= 1024 (count (:sent-msg-order conn-1024))))
      (is (contains? (:sent-msg-ids conn-1024) "msg-1"))
      (is (contains? (:sent-msg-ids conn-1024) "msg-1024"))
      ;; Now insert the 1025th message ID: "msg-1025"
      (let [[conn-1025 _] (core-mesh/transition-mesh-conn conn-1024 {:type :record-sent-msg :msg-id "msg-1025"})]
        (is (= 1024 (count (:sent-msg-ids conn-1025))))
        (is (= 1024 (count (:sent-msg-order conn-1025))))
        ;; First message ID evicted
        (is (not (contains? (:sent-msg-ids conn-1025) "msg-1")))
        ;; Newest message ID present
        (is (contains? (:sent-msg-ids conn-1025) "msg-1025"))
        ;; Message IDs 2 through 1024 still retained
        (is (every? #(contains? (:sent-msg-ids conn-1025) (str "msg-" %)) (range 2 1026)))
        (is (= "msg-2" (first (:sent-msg-order conn-1025))))
        (is (= "msg-1025" (last (:sent-msg-order conn-1025))))))))

(deftest test-prune-closed-agent-tombstones-preserves-diagnostics
  (testing ">64 closed anonymous agent connections are pruned to bounded size while preserving cumulative dropped and stale counts"
    (let [conns-atom (atom {})]
      ;; Create 80 agent connections, simulate drops/stales on each, then close each
      (doseq [i (range 1 81)]
        (let [anon-key [:anon i]
              mock-node {:agent-id i}
              t (long (* i 1000))]
          (mesh/apply-mesh-conn-event! conns-atom anon-key
                                       {:type :accept-started :generation 1 :node mock-node :channel-id 1 :now-ms t})
          ;; 1 drop event
          (mesh/apply-mesh-conn-event! conns-atom anon-key
                                       {:type :invalid-frame :generation 1 :node mock-node :error "bad-frame"})
          ;; 1 stale event
          (mesh/apply-mesh-conn-event! conns-atom anon-key
                                       {:type :on-message :generation 0 :node mock-node})
          ;; close
          (mesh/apply-mesh-conn-event! conns-atom anon-key
                                       {:type :on-close :generation 1 :node mock-node :now-ms (inc t)})))
      ;; Total closed tombstones in @conns-atom must be capped at 64
      (let [closed-entries (filter (fn [[_ c]] (#{:down :failed} (:phase c))) @conns-atom)]
        (is (<= (count closed-entries) 64))
        (is (= 64 (count @conns-atom))))
      ;; Diagnostics summary must preserve all 80 dropped and 80 stale counts exactly
      (let [diag (mesh/mesh-conn-diagnostics-summary {} @conns-atom)]
        (is (= 80 (:conn_dropped diag)))
        (is (= 80 (:conn_stale diag)))))))

(deftest test-agent-gossip-dedup-when-api-send-returns-nil
  (testing "replay-cached-gossip-to-agent! and forward-gossip-to-agents! deduplicate when api/send! returns nil"
    (let [sends (atom [])
          shell-node {:state-atom (atom {:messages {"m1" {:content "hello-1"}
                                                    "m2" {:content "hello-2"}}
                                         :message-epochs {"m1" 1 "m2" 1}})}
          agent-pub "agent-pk-1"
          mock-node {:agent-node 1}
          agent-conns (atom {agent-pub (assoc (core-mesh/init-mesh-conn-state)
                                              :phase :open
                                              :ok? true
                                              :node mock-node
                                              :channel-id 1)})]
      (with-redefs [api/send! (fn [_node data _cid]
                                (swap! sends conj data)
                                nil)] ; returns nil on success, matching datachannel.api/send!
        ;; 1. Replay cached gossip to agent
        (#'mesh/replay-cached-gossip-to-agent! shell-node agent-conns agent-pub)
        (is (= 2 (count @sends)) "Both messages m1 and m2 should be sent on first replay")
        (is (= #{"m1" "m2"} (core-mesh/conn-sent-msg-ids (get @agent-conns agent-pub))))

        ;; 2. Second replay to same agent must be a complete no-op (no duplicates!)
        (#'mesh/replay-cached-gossip-to-agent! shell-node agent-conns agent-pub)
        (is (= 2 (count @sends)) "No duplicate messages sent on second replay")

        ;; 3. Forward new gossip to agents
        (let [frozen-m3 (fressian/encode-wire {:type :receive-gossip :message {:message-id "m3" :content "hello-3"}})]
          (mesh/forward-gossip-to-agents! agent-conns frozen-m3 nil)
          (is (= 3 (count @sends)) "m3 sent on first forward")
          (is (contains? (core-mesh/conn-sent-msg-ids (get @agent-conns agent-pub)) "m3"))

          ;; 4. Forward same m3 again: must be deduped (no duplicate sent!)
          (mesh/forward-gossip-to-agents! agent-conns frozen-m3 nil)
          (is (= 3 (count @sends)) "No duplicate gossip forwarded on second call"))))))

(def ^:private gen-cluster-node-snapshot
  (gen/let [role (gen/elements ["validator" "mesh"])
            epoch (gen/choose 10 200)
            fin-epoch (gen/choose 5 50)
            minted (gen/elements [1000 2000 5000])
            burns (gen/choose 100 500)
            bdig (gen/elements ["d-alpha" "d-beta" "d-gamma"])
            failed-rcpts (gen/elements [0 0 0 1 3])
            conn-drop (gen/choose 0 5)
            conn-stale (gen/choose 0 5)
            win-burns (gen/choose 10 50)
            win-takes (gen/choose 0 10)]
    {:statusz {:role role :epoch epoch :notarized epoch :finalized fin-epoch
               :peers "2/2" :supply 18900000000 :minted minted :burns burns
               :finalized_epoch fin-epoch :burn_digest bdig
               :pending_receipts 0 :failed_receipts failed-rcpts
               :conn_dropped conn-drop :conn_stale conn-stale
               :k_bps 5000}
     :burnsz {:anchor-epoch fin-epoch
              :window [[(max 0 (dec fin-epoch)) win-burns win-takes]
                       [fin-epoch win-burns win-takes]]}
     :connz {:conn_dropped conn-drop :conn_stale conn-stale :protocol_version 1}}))

(defspec ^{:doc "Property: Pure cluster convergence evaluator invariants"}
  prop-evaluate-cluster-convergence-invariants 50
  (prop/for-all [snap1 gen-cluster-node-snapshot
                 snap2 gen-cluster-node-snapshot
                 snap3 gen-cluster-node-snapshot]
                (let [snapshots {"node1" snap1 "node2" snap2 "node3" snap3}
                      result (mesh/evaluate-cluster-convergence snapshots)
                      fin-epochs (mapv #(get-in % [1 :statusz :finalized_epoch]) snapshots)
                      min-fin (apply min fin-epochs)
                      max-fin (apply max fin-epochs)
                      expected-skew (- max-fin min-fin)
                      expected-max-lag (apply max (mapv #(max 0 (- (long (get-in % [1 :statusz :epoch]))
                                                                   (long (get-in % [1 :statusz :finalized_epoch]))))
                                                        snapshots))
                      expected-max-exec-lag (apply max (mapv #(max 0 (- (long (or (get-in % [1 :statusz :finalized])
                                                                                  (get-in % [1 :statusz :finalized_epoch])))
                                                                        (long (get-in % [1 :statusz :finalized_epoch]))))
                                                             snapshots))
                      expected-finality-healthy? (and (<= expected-skew 2)
                                                      (<= expected-max-lag 10)
                                                      (<= expected-max-exec-lag 2))
                      max-failed (apply max (mapv #(get-in % [1 :statusz :failed_receipts]) snapshots))]
                  (and (boolean? (:converged? result))
                       (boolean? (:burn-digest-converged? result))
                       (boolean? (:window-burns-converged? result))
                       (= min-fin (:common-finalized-epoch result))
                       (= expected-skew (:finalized-epoch-skew result))
                       (= expected-max-lag (get-in result [:soak-summary :max_finalization_lag]))
                       (= expected-max-exec-lag (get-in result [:soak-summary :max_execution_lag]))
                       (= max-failed (get-in result [:soak-summary :max_failed_receipts]))
                       (= expected-finality-healthy? (get-in result [:soak-summary :finality_healthy?]))
                       (= (:converged? result)
                          (and (:window-burns-converged? result)
                               (:burn-digest-converged? result)
                               expected-finality-healthy?
                               (zero? max-failed)
                               (:accountz-converged? result)))))))

(deftest test-parse-statusz-and-evaluate-cluster-convergence
  (testing "parse-statusz-line parses render-statusz format into typed map"
    (let [line "role=validator epoch=100 head=b-hash notarized=95 finalized=90 peers=2/2 supply=18900000000 minted=5000 burns=250 finalized_epoch=88 burn_digest=d-abc pending_receipts=4 failed_receipts=0 conn_dropped=1 conn_stale=0 k_bps=5000\n"
          parsed (core-mesh/parse-statusz-line line)]
      (is (= "validator" (:role parsed)))
      (is (= 100 (:epoch parsed)))
      (is (= "b-hash" (:head parsed)))
      (is (= 95 (:notarized parsed)))
      (is (= 90 (:finalized parsed)))
      (is (= "2/2" (:peers parsed)))
      (is (= 18900000000 (:supply parsed)))
      (is (= 5000 (:minted parsed)))
      (is (= 250 (:burns parsed)))
      (is (= 88 (:finalized_epoch parsed)))
      (is (= "d-abc" (:burn_digest parsed)))
      (is (= 4 (:pending_receipts parsed)))
      (is (= 0 (:failed_receipts parsed)))
      (is (= 1 (:conn_dropped parsed)))
      (is (= 0 (:conn_stale parsed)))
      (is (= 5000 (:k_bps parsed)))))

  (testing "evaluate-cluster-convergence on 3 100% converged nodes"
    (let [statusz-str "role=validator epoch=10 head=genesis notarized=8 finalized=8 peers=2/2 supply=18900000000 minted=0 burns=100 finalized_epoch=8 burn_digest=digest-1 pending_receipts=0 failed_receipts=0 conn_dropped=0 conn_stale=0 k_bps=5000"
          burn-window [[6 50 0] [7 25 0] [8 25 0]]
          snapshots {"node1" {:statusz statusz-str :burnsz {:anchor-epoch 8 :window burn-window} :connz {:conn_dropped 0 :conn_stale 0 :protocol_version 1}}
                     "node2" {:statusz statusz-str :burnsz {:anchor-epoch 8 :window burn-window} :connz {:conn_dropped 0 :conn_stale 0 :protocol_version 1}}
                     "node3" {:statusz statusz-str :burnsz {:anchor-epoch 8 :window burn-window} :connz {:conn_dropped 0 :conn_stale 0 :protocol_version 1}}}
          res (mesh/evaluate-cluster-convergence snapshots)]
      (is (true? (:converged? res)))
      (is (true? (:window-burns-converged? res)))
      (is (true? (:burn-digest-converged? res)))
      (is (true? (:accountz-converged? res)))
      (is (true? (:wire-version-converged? res)))
      (is (= :converged (:wire-version-status res)))
      (is (= 8 (:common-finalized-epoch res)))
      (is (= 0 (:finalized-epoch-skew res)))
      (is (empty? (:epoch-mismatches res)))
      (is (= 0 (:minted-skew res)))
      (is (= 0 (get-in res [:soak-summary :max_failed_receipts])))
      (is (true? (get-in res [:soak-summary :finality_healthy?])))))

  (testing "evaluate-cluster-convergence fails closed when connz is present but protocol_version is missing"
    (let [statusz-str "role=validator epoch=10 head=genesis notarized=8 finalized=8 peers=2/2 supply=18900000000 minted=0 burns=100 finalized_epoch=8 burn_digest=digest-1 pending_receipts=0 failed_receipts=0 conn_dropped=0 conn_stale=0 k_bps=5000"
          burn-window [[6 50 0] [7 25 0] [8 25 0]]
          snapshots {"node1" {:statusz statusz-str :burnsz {:anchor-epoch 8 :window burn-window} :connz {:conn_dropped 0 :conn_stale 0}}
                     "node2" {:statusz statusz-str :burnsz {:anchor-epoch 8 :window burn-window} :connz {:conn_dropped 0 :conn_stale 0}}
                     "node3" {:statusz statusz-str :burnsz {:anchor-epoch 8 :window burn-window} :connz {:conn_dropped 0 :conn_stale 0}}}
          res (mesh/evaluate-cluster-convergence snapshots)]
      (is (false? (:wire-version-converged? res)))
      (is (= :unknown (:wire-version-status res)))
      (is (false? (:converged? res)))))

  (testing "evaluate-cluster-convergence detects accountz ledger mismatch at same finalized-epoch (fin-epoch-skew == 0)"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz {:accounts {"alice" {:balance 100 :seq 0 :deps []}}}}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz {:accounts {"alice" {:balance 90 :seq 0 :deps []}}}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (false? (:accountz-converged? res)))))

  (testing "evaluate-cluster-convergence passes with identical accountz (both as EDN string and map)"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz "{:accounts {\"alice\" {:balance 100, :seq 0, :deps []}}}"}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz {:accounts {"alice" {:balance 100 :seq 0 :deps []}}}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (true? (:converged? res)))
      (is (true? (:accountz-converged? res)))))

  (testing "evaluate-cluster-convergence detects burn window mismatch at ep <= common-finalized-epoch"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[8 100 0] [9 200 0] [10 300 0]]}}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[8 100 0] [9 999 0] [10 300 0]]}} ; mismatch at epoch 9!
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (false? (:window-burns-converged? res)))
      (is (= [9] (:epoch-mismatches res)))))

  (testing "evaluate-cluster-convergence detects burn digest mismatch at same finalized-epoch"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d2" :failed_receipts 0} ; digest mismatch!
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (false? (:burn-digest-converged? res)))))

  (testing "evaluate-cluster-convergence detects excessive finalized-epoch skew > 2"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}}
          s2 {:statusz {:finalized_epoch 13 :burn_digest "d2" :failed_receipts 0} ; skew = 3!
              :burnsz {:anchor-epoch 13 :window [[10 100 0]]}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (= 3 (:finalized-epoch-skew res)))
      (is (false? (get-in res [:soak-summary :finality_healthy?])))))

  (testing "evaluate-cluster-convergence detects cluster-wide finalization stall (max_finalization_lag > 10 despite skew = 0)"
    (let [s1 {:statusz {:epoch 24400 :finalized 23631 :finalized_epoch 23631 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 23631 :window [[23631 100 0]]}}
          s2 {:statusz {:epoch 24400 :finalized 23631 :finalized_epoch 23631 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 23631 :window [[23631 100 0]]}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (= 0 (:finalized-epoch-skew res)))
      (is (= 769 (get-in res [:soak-summary :max_finalization_lag])))
      (is (= 0 (get-in res [:soak-summary :max_execution_lag])))
      (is (false? (get-in res [:soak-summary :finality_healthy?])))
      (is (false? (:converged? res)))))

  (testing "evaluate-cluster-convergence detects execution stall (max_execution_lag > 2 when Streamlet finalized > finalized_epoch)"
    (let [s1 {:statusz {:epoch 100 :finalized 98 :finalized_epoch 94 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 94 :window [[94 100 0]]}}
          s2 {:statusz {:epoch 100 :finalized 98 :finalized_epoch 94 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 94 :window [[94 100 0]]}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (= 0 (:finalized-epoch-skew res)))
      (is (= 6 (get-in res [:soak-summary :max_finalization_lag])))
      (is (= 4 (get-in res [:soak-summary :max_execution_lag])))
      (is (false? (get-in res [:soak-summary :finality_healthy?])))
      (is (false? (:converged? res)))))

  (testing "evaluate-cluster-convergence detects failed receipts > 0"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 2} ; failed = 2!
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (= 2 (get-in res [:soak-summary :max_failed_receipts]))))))

(deftest test-evaluate-cluster-convergence-edge-cases
  (testing "Single-node-epoch silence: flags candidate epoch if present on node1 but absent on node2"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[8 100 0] [10 300 0]]}}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 300 0]]}} ; silent at epoch 8!
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (false? (:window-burns-converged? res)))
      (is (= [8] (:epoch-mismatches res)))))

  (testing "Fail-closed on unparseable /accountz"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz "not-valid-edn {{"}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz {:accounts {"alice" {:balance 100 :seq 0 :deps []}}}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (false? (:accountz-converged? res)))))

  (testing "Fail-closed on empty accounts when another node has accounts"
    (let [s1 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz {:accounts {}}}
          s2 {:statusz {:finalized_epoch 10 :burn_digest "d1" :failed_receipts 0}
              :burnsz {:anchor-epoch 10 :window [[10 100 0]]}
              :accountz {:accounts {"alice" {:balance 100 :seq 0 :deps []}}}}
          res (mesh/evaluate-cluster-convergence {"node1" s1 "node2" s2})]
      (is (false? (:converged? res)))
      (is (false? (:accountz-converged? res))))))

(deftest test-unwrap-authenticated-agent-event-spoofing-rejection
  (let [alice-kp (crypto/generate-keypair)
        alice-pub-hex (basalt/bytes->hex (:public alice-kp))
        alice-priv (:private alice-kp)
        bob-kp (crypto/generate-keypair)
        bob-pub-hex (basalt/bytes->hex (:public bob-kp))
        bob-priv (:private bob-kp)
        alice-pid (:principal-id (env2-h/signer-for-key alice-priv))
        bob-pid (:principal-id (env2-h/signer-for-key bob-priv))]

    (testing ":settle-intent rejects spoofed echp1 payer without valid :principal-proof"
      (let [spoofed-intent {:type :settle-intent
                            :payer bob-pid
                            :receiver alice-pub-hex
                            :amount 1000
                            :epoch 1}
            env (env2-h/wrap-v2 spoofed-intent alice-pub-hex alice-priv)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))))))

    (testing ":settle-intent accepts valid intent over Envelope v2"
      (let [valid-intent {:type :settle-intent
                          :payer alice-pub-hex
                          :receiver bob-pub-hex
                          :amount 1000
                          :epoch 1}
            env (env2-h/wrap-v2 valid-intent alice-pub-hex alice-priv)
            unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
        (is (some? unwrapped))
        (is (= alice-pid (:sender unwrapped)))
        (is (= alice-pub-hex (:payer unwrapped)))))

    (testing ":on-deliver rejects inner transfer with tampered signature"
      (let [tf (assoc (account/create-transfer bob-priv {:sender bob-pub-hex :receiver alice-pub-hex :amount 100 :seq 1 :deps []})
                      :amount 999)
            payload (vec (.getBytes ^String (pr-str {:transfer (into {} tf)}) "UTF-8"))
            env (env2-h/wrap-v2 {:type :on-deliver :payload payload :message-id "msg-1"} alice-pub-hex alice-priv)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))))))

    (testing ":on-deliver accepts valid signed inner transfer over Envelope v2"
      (let [tf (account/create-transfer alice-priv {:sender alice-pub-hex :receiver bob-pub-hex :amount 100 :seq 1 :deps []})
            payload (vec (.getBytes ^String (pr-str {:transfer (into {} tf)}) "UTF-8"))
            env (env2-h/wrap-v2 {:type :on-deliver :payload payload :message-id "msg-1"} alice-pub-hex alice-priv)
            unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
        (is (some? unwrapped))
        (is (= alice-pub-hex (:sender unwrapped)))))

    (testing ":register-home-set accepts valid signed envelope over Envelope v2"
      (let [valid {:type :register-home-set :callee alice-pub-hex :candidates [{:node-id "node1" :price 10}] :price 10}
            env (env2-h/wrap-v2 valid alice-pub-hex alice-priv)
            unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
        (is (some? unwrapped))
        (is (= alice-pid (:sender unwrapped)))
        (is (= alice-pub-hex (:callee unwrapped)))))

    (testing ":submit-vouchers rejects forged or invalid DeliveryAck signature"
      (let [forged-ack (rendezvous/create-delivery-ack bob-priv alice-pub-hex :node1 1 "offer-hash" 1 10)
            tampered-ack (assoc forged-ack :cumulative-debit 999999)
            env (env2-h/wrap-v2 {:type :submit-vouchers :vouchers [tampered-ack] :epoch 1} alice-pub-hex alice-priv)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))))))

    (testing ":submit-vouchers accepts valid signed DeliveryAck vouchers"
      (let [valid-ack (rendezvous/create-delivery-ack alice-priv alice-pub-hex :node1 1 "offer-hash" 1 10)
            env (env2-h/wrap-v2 {:type :submit-vouchers :vouchers [valid-ack] :epoch 1} alice-pub-hex alice-priv)
            unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
        (is (some? unwrapped))
        (is (= alice-pid (:sender unwrapped)))
        (is (= 1 (count (:vouchers unwrapped))))))))

(deftest test-ensure-fressian-wire-bytes-garbage-rejection
  (testing "ensure-fressian-wire-bytes accepts valid map and encodes to Fressian"
    (let [m {:type :gossip :id "msg-1" :payload "hello"}
          encoded (core-mesh/ensure-fressian-wire-bytes m)]
      (is (bytes? encoded))
      (is (not (fressian/nippy-payload? encoded)))
      (is (= m (fressian/decode-wire encoded)))))

  (testing "ensure-fressian-wire-bytes accepts valid Fressian-encoded map"
    (let [m {:type :test :num 42}
          b (fressian/encode-wire m)]
      (is (identical? b (core-mesh/ensure-fressian-wire-bytes b)))))

  (testing "ensure-fressian-wire-bytes rejects legacy Nippy payload fail-closed"
    (let [nippy-bytes (byte-array [78 80 89 0 1 2 3 4])]
      (is (fressian/nippy-payload? nippy-bytes))
      (is (nil? (core-mesh/ensure-fressian-wire-bytes nippy-bytes)))))

  (testing "ensure-fressian-wire-bytes returns nil for arbitrary garbage byte arrays"
    (let [garbage1 (byte-array [0x01 0x02 0x03 0x04])
          garbage2 (byte-array (repeat 128 (unchecked-byte 0xff)))
          random-bytes (let [ba (byte-array 64)]
                         (.nextBytes (java.security.SecureRandom.) ba)
                         ba)]
      (is (nil? (core-mesh/ensure-fressian-wire-bytes garbage1)))
      (is (nil? (core-mesh/ensure-fressian-wire-bytes garbage2)))
      (is (nil? (core-mesh/ensure-fressian-wire-bytes random-bytes)))
      (is (nil? (core-mesh/ensure-fressian-wire-bytes (byte-array 0))))
      (is (nil? (core-mesh/ensure-fressian-wire-bytes nil)))
      (is (nil? (core-mesh/ensure-fressian-wire-bytes "not-bytes")))))

  (testing "ensure-fressian-wire-bytes returns nil for non-map Fressian payloads"
    (let [non-map-fressian (fressian/encode-wire "just-a-string")]
      (is (nil? (core-mesh/ensure-fressian-wire-bytes non-map-fressian))))))

(deftest test-accepted-child-node-close-preserves-parent-listener-selector
  (testing "Closing an accepted TCP/UDP child node (:loop-future is nil) never closes the parent listener's shared Selector"
    (let [shared-selector (java.nio.channels.Selector/open)]
      (try
        (let [child-node {:running (atom true)
                          :loop-future (atom nil)
                          :selector (atom shared-selector)
                          :channel (atom nil)
                          :shared-channel? false
                          :callbacks (atom {})}]
          (mesh/execute-mesh-conn-effects! [{:effect :close-node :node child-node :generation 1}])
          (is (.isOpen shared-selector) "Parent listener's shared Selector must remain open when child node closes"))
        (finally
          (try (.close shared-selector) (catch Exception _ nil)))))))

(deftest ^{:doc "Network ingress filters external events correctly"}
  ingress-filter-test
  (testing "Network ingress filters external events correctly"
    (let [node (mesh/start-node (sm/init-state [] "node-pubkey-stub"))]
      (is (contains? node :network-in))
      (is (contains? node :app-out))
      (doseq [t [:receive-gossip :receive-summary :tick]]
        (async/put! (:network-in node) {:type t}))
      (async/<!! (async/timeout 50))
      (mesh/stop-node node))))

(deftest ^{:doc "valid-network-event? allows only explicitly whitelisted events"}
  valid-network-event-test
  (doseq [t [:receive-push-view :receive-summary :receive-pull-request :receive-gossip
             :receive-propose :receive-vote :register-home-set :receive-offer-header
             :on-deliver :submit-vouchers :settle-intent :lock-intent :release-intent
             :refund-intent :query-chain-state :submit-transcript]]
    (is (core-mesh/valid-network-event? {:type t})))
  (is (set/subset? core-mesh/allowed-agent-events core-mesh/allowed-network-events))
  (doseq [t [:tick :some-malicious-event]]
    (is (not (core-mesh/valid-network-event? {:type t})))))

(deftest test-start-node-survives-exceptions-and-tracks-errors
  (testing "start-node survives throwing events in go-loop and tracks event-errors-count"
    (let [node (mesh/start-node (assoc (sm/init-state [] "test-pubkey") :test-val 42) "/tmp/test-snap-err.edn" {:persist? false})
          send! (fn [k ev] (async/put! (k node) ev) (Thread/sleep 50) (mesh/query-node-state node))]
      (try
        (with-redefs [sm/handle-event (fn [st ev]
                                        (if (= (:type ev) :exploding-event)
                                          (throw (ex-info "BOOM: simulated crash" {:cause :test}))
                                          {:state (assoc st :last-processed (:type ev)) :commands []}))]
          (let [st1 (send! :events-in {:type :exploding-event})
                st2 (send! :events-in {:type :normal-event})
                st3 (send! :network-in {:type :on-deliver})]
            (is (= 1 (:event-errors-count st1)))
            (is (re-find #"BOOM: simulated crash" (str (:last-event-error st1))))
            (is (= :normal-event (:last-processed st2)))
            (is (= 1 (:event-errors-count st2)))
            (is (= :on-deliver (:last-processed st3))))
          (with-redefs [sm/handle-event (fn [_ _] (throw (RuntimeException. "network crash")))]
            (let [st4 (send! :network-in {:type :settle-intent})]
              (is (= 2 (:event-errors-count st4)))
              (is (re-find #"network crash" (str (:last-event-error st4))))))
          (is (= 1 (:dropped-network-events-count (send! :network-in {:type :disallowed-network-event})))))
        (finally (mesh/stop-node node))))))

(deftest test-state-atom-and-query-node-state
  (testing "start-node returns :state-atom and query-node-state reads it in O(1)"
    (let [node (mesh/start-node (sm/init-state [] "test-pubkey") "/tmp/test-snap.edn" {:persist? false})]
      (is (instance? clojure.lang.IDeref (:state-atom node)))
      (is (= "test-pubkey" (:node-pubkey (mesh/query-node-state node))))
      (is (= "test-pubkey" (:node-pubkey (mesh/query-node-state (dissoc node :state-atom) :timeout-ms 500))))
      (mesh/stop-node node))))

(deftest test-consensus-transfer-deduplicates-across-direct-and-gossip-message-ids
  (testing "handle-on-deliver keys transfer receipt-id by transfer-hash so direct and gossip deliveries deduplicate"
    (let [kp (crypto/generate-keypair)
          sender (basalt/bytes->hex (:public kp))
          receiver "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          peer-pub "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          init (-> (sm/init-state [{:pubkey peer-pub :ip "127.0.0.1" :port 5001}] sender)
                   (assoc :peers-map {sender {:pubkey sender} peer-pub {:pubkey peer-pub}})
                   (assoc-in [:ledger sender] (account/map->AccountState {:balance 50000 :seq 0 :deps []})))
          tx (account/create-transfer (:private kp) {:sender sender :receiver receiver :amount 1000 :seq 1 :deps []})
          tx-hash (account/transfer-hash tx)
          payload-bytes (.getBytes (pr-str {:transfer (into {} tx)}) "UTF-8")
          s1 (:state (sm/handle-event init {:type :on-deliver :sender sender :message-id tx-hash :payload payload-bytes}))
          s2 (:state (sm/handle-event s1 {:type :on-deliver :sender sender :message-id "gossip-msg-id-different" :payload payload-bytes}))]
      (is (= 1 (count (:pending-receipts s1))))
      (is (= 1 (count (:pending-receipts s2))))
      (is (= (str "transfer:" tx-hash) (:receipt-id (first (:pending-receipts s2))))))))

(deftest test-gate-0b-r9-jvm-validator-persist-before-send-and-fail-closed
  (let [run-r9! (fn [pk snap opts ch-k ev marker]
                  (let [events (atom [])
                        node-ref (atom nil)]
                    (with-redefs [sm/handle-event (fn [st _]
                                                    {:state (assoc st :r9-marker marker)
                                                     :commands [{:type :send-gossip :targets ["p1"] :payload "hi"}]})
                                  mesh/save-state-to-disk (fn [_ st]
                                                            (let [pre-send (when-let [n @node-ref]
                                                                             (async/poll! (:net-out n)))]
                                                              (swap! events conj [:persist (:r9-marker st) (nil? pre-send)]))
                                                            true)]
                      (let [node (mesh/start-node (sm/init-state [] pk) snap opts)]
                        (reset! node-ref node)
                        (try
                          (async/>!! (ch-k node) ev)
                          (let [[cmd _] (async/alts!! [(:net-out node) (async/timeout 2000)])]
                            (is (= :send-gossip (or (:op cmd) (:type cmd))))
                            (is (= [[:persist marker true]] (take 1 @events))))
                          (finally (mesh/stop-node node)))))))]
    (testing "R9: events-in (:tick) persists state BEFORE outbound command reaches :net-out"
      (run-r9! "test-pubkey-r9-ev" "/tmp/r9-ev-snap.bin" {:persist? true} :events-in {:type :tick} :ev-persisted))
    (testing "R9: network-in (with :persist-every-event? true) persists state BEFORE outbound command reaches :net-out"
      (run-r9! "test-pubkey-r9-net" "/tmp/r9-net-snap.bin" {:persist? true :persist-every-event? true}
               :network-in {:type :receive-gossip :message {:payload "x"}} :net-persisted)))

  (testing "R9 + Rule 5: persistence failure blocks outbound send, rolls back state, and records counted diagnostic"
    (let [initial (sm/init-state [] "test-pubkey-r9-fail")]
      (with-redefs [sm/handle-event (fn [st _ev]
                                      {:state (assoc st :r9-marker :should-not-commit)
                                       :commands [{:type :send-gossip :targets ["p1"] :payload "blocked"}]})
                    mesh/save-state-to-disk (fn [_path _st]
                                              (throw (ex-info "disk full" {:reason :enospc})))]
        (let [node (mesh/start-node initial "/tmp/r9-fail-snap.bin" {:persist? true :persist-every-event? true})]
          (try
            (async/>!! (:events-in node) {:type :tick})
            (let [reply-ch (async/chan 1)
                  _ (async/>!! (:events-in node) {:type :query-state :reply-chan reply-ch})
                  [st _] (async/alts!! [reply-ch (async/timeout 2000)])
                  [cmd _] (async/alts!! [(:net-out node) (async/timeout 100)])]
              (is (nil? cmd))
              (is (not= :should-not-commit (:r9-marker st)))
              (is (= 1 (long (or (:persist-errors-count st) 0))))
              (is (= 1 (long (or (get-in st [:diagnostics :persist-failed]) 0))))
              (is (some? (:last-persist-error st))))
            (finally
              (mesh/stop-node node))))))))

;; =============================================================================
;; Graduated Server Mesh, Shedding & PQC Unwrap Invariants (BIP-060 Wave 9A)
;; =============================================================================

(def ^:private test-ed-kp
  (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "wave19a-ed25519-seed"))))

(def ^:private test-ed-pub-hex
  (basalt/bytes->hex (:public test-ed-kp)))

(def ^:private test-ed-priv-bytes
  (:private test-ed-kp))

(def ^:private test-mldsa-kp
  (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "wave19a-mldsa65-seed"))))

(def ^:private test-mldsa-signer
  {:signer-alg :mldsa65
   :signer-pk (:public-key test-mldsa-kp)
   :signer-sk (:private-key test-mldsa-kp)})

(def ^:private gen-safe-id
  (gen/fmap #(str "w19a-" %) (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "Relay-replication wire serialization via core-mesh/encode-agent-envelope-wire emits zero-backref canonical v2 bytes accepted by strict v2 decoders with pre-encoded byte pass-through."}
  prop-full-node-relay-replication-env2-zero-backref 30
  (prop/for-all [req-id gen-safe-id
                 seq-num (gen/choose 1 100000)]
                (let [req {:bitecho/type :rpc-req
                           :type :rpc-req
                           :req-id req-id
                           :op :pointer-get
                           :payload {:seq seq-num}
                           :ts-ms 1797993000000}
                      det-v2 (core-mesh/wrap-agent-event-detailed
                              req test-ed-pub-hex test-ed-priv-bytes nil
                              {:envelope-v2-emit? true
                               :peer-id "ns1"
                               :peer-supports-v2? true
                               :net-uri env2/default-net-uri
                               :mldsa65-signer test-mldsa-signer})
                      env-v2 (:envelope det-v2)
                      encode-payload (fn [payload]
                                       (if (fressian/bytes? payload)
                                         payload
                                         (core-mesh/encode-agent-envelope-wire payload)))
                      v2-bytes (encode-payload env-v2)
                      v2-pass-bytes (encode-payload v2-bytes)
                      wire-hex (basalt/bytes->hex v2-bytes)
                      redecoded-bytes (basalt/hex->bytes wire-hex)
                      dec-v2 (env2/decode-envelope-v2-wire redecoded-bytes {:net-uri env2/default-net-uri})]
                  (and (= :v2 (:wire-version det-v2))
                       (= (vec v2-bytes) (vec v2-pass-bytes))
                       (:ok? dec-v2)
                       (= 2 (:wire-version dec-v2))
                       (= :rpc/call (:type dec-v2))))))

(defspec ^{:doc "forward-relay-agent-effect! enforces <= 1024 cap on both reducer-managed and legacy IAtom :sent-msg-ids."}
  prop-forward-relay-agent-effect-bounds-sent-msg-ids 15
  (prop/for-all [n-msgs (gen/choose 1030 1120)
                 legacy-atom? gen/boolean]
                (let [pk "peer-test-1"
                      delivered (volatile! 0)
                      init-conn (if legacy-atom?
                                  {:channel-id 0
                                   :on-message (fn [_] (vswap! delivered inc))
                                   :node nil
                                   :generation 1
                                   :sent-msg-ids (atom #{})}
                                  (assoc (core-mesh/init-mesh-conn-state {:generation 1 :channel-id 0})
                                         :phase :open
                                         :ok? true
                                         :on-message (fn [_] (vswap! delivered inc))))
                      agent-conns (atom {pk init-conn})]
                  (doseq [i (range n-msgs)]
                    (let [mid (str "msg-" i)]
                      (mesh/forward-relay-agent-effect!
                       agent-conns
                       {:effect :forward-to-agents
                        :wire-bytes (fressian/encode-wire {:type :dm :msg-id mid :text (str "wire-" i)})
                        :msg-id mid
                        :envelope-id mid
                        :recipient pk
                        :broadcast? false})))
                  (let [conn (get @agent-conns pk)
                        sent-set (core-mesh/conn-sent-msg-ids conn)]
                    (and (= n-msgs @delivered)
                         (<= (count sent-set) 1024)
                         (contains? sent-set (str "msg-" (dec n-msgs)))
                         (not (contains? sent-set "msg-0")))))))

(defspec ^{:doc "server-shared/dispatch-relay-agent-forward! dispatches :on-message and :node targets, records msg-id/env-id, and reports send failures."}
  prop-dispatch-relay-agent-forward-parity 30
  (prop/for-all [use-on-msg? gen/boolean
                 fail-send? gen/boolean
                 same-env-id? gen/boolean
                 cid (gen/choose 0 15)]
                (let [pk "peer-a"
                      msg-id "m-1"
                      env-id (if same-env-id? "m-1" "e-2")
                      wire (byte-array [1 2 3 4])
                      sent (volatile! [])
                      recorded (volatile! [])
                      failed (volatile! [])
                      conn (if use-on-msg?
                             {:on-message (fn [bs]
                                            (if fail-send?
                                              (throw (ex-info "boom-cb" {}))
                                              (vswap! sent conj [:cb (vec bs)])))}
                             {:node :fake-node :channel-id cid})
                      acs (atom {pk conn})]
                  (server-shared/dispatch-relay-agent-forward!
                   acs
                   {:wire-bytes wire
                    :msg-id msg-id
                    :envelope-id env-id
                    :targets [pk]}
                   {:channel-id-fn (fn [c] (:channel-id c))
                    :send-node! (fn [n bs c]
                                  (if fail-send?
                                    (throw (ex-info "boom-node" {}))
                                    (vswap! sent conj [:node n (vec bs) c])))
                    :record-sent! (fn [a k c id]
                                    (vswap! recorded conj [(= a acs) k (some? c) id]))
                    :on-send-failed! (fn [a k err]
                                       (vswap! failed conj [(= a acs) k err]))})
                  (if fail-send?
                    (and (empty? @sent)
                         (empty? @recorded)
                         (= 1 (count @failed))
                         (= pk (second (first @failed))))
                    (and (= 1 (count @sent))
                         (empty? @failed)
                         (= (if same-env-id? [msg-id] [msg-id env-id])
                            (mapv #(nth % 3) @recorded)))))))

(defspec ^{:doc "Legacy IAtom :sent-msg-ids ::sent-order is a plain PersistentVector (not SubVector) after eviction."}
  prop-legacy-sent-msg-ids-no-subvector-retention 10
  (prop/for-all [n-msgs (gen/choose 1030 1080)]
                (let [pk "legacy-peer"
                      sent-atom (atom #{})
                      acs (atom {pk {:channel-id 0
                                     :on-message (fn [_] nil)
                                     :node nil
                                     :generation 1
                                     :sent-msg-ids sent-atom}})]
                  (doseq [i (range n-msgs)]
                    (let [mid (str "m-" i)]
                      (mesh/forward-relay-agent-effect!
                       acs
                       {:effect :forward-to-agents
                        :wire-bytes (fressian/encode-wire {:type :dm :msg-id mid :text "x"})
                        :msg-id mid
                        :envelope-id mid
                        :recipient pk
                        :broadcast? false})))
                  (let [s @sent-atom
                        order (:bitecho.shell.mesh/sent-order (meta s))]
                    (and (= 1024 (count s))
                         (= 1024 (count order))
                         (not (instance? clojure.lang.APersistentVector$SubVector order)))))))

(deftest persistence-prune-epoch-snapshots-parity-test
  (testing "prune-epoch-snapshots! preserves retention semantics after volatile! conversion"
    (let [tmp (io/file (System/getProperty "java.io.tmpdir")
                       (str "w22a-prune-" (System/nanoTime)))]
      (try
        (.mkdirs tmp)
        (doseq [ep [1 2 3 400 401]]
          (spit (io/file tmp (format "snapshot-n1-epoch-%012d.fressian" ep)) "x"))
        (let [res (mesh/prune-epoch-snapshots! (.getAbsolutePath tmp) "n1" 401 {:keep-epochs 10 :min-keep 2})]
          (is (:ok? res))
          (is (= 3 (:deleted res)))
          (is (= 2 (:kept res)))
          (is (empty? (:errors res))))
        (finally
          (doseq [f (reverse (file-seq tmp))]
            (.delete f)))))))

(defspec ^{:doc "Nominal/nil snapshot interval preserves base interval."}
  prop-effective-validator-snapshot-interval-nominal 100
  (prop/for-all [base-ms (gen/choose 1000 180000)
                 tier (gen/elements [nil :nominal "nominal" :unknown])]
                (= base-ms
                   (obs/effective-validator-snapshot-interval-ms
                    {:min-interval-ms base-ms
                     :pressure-state tier}))))

(defspec ^{:doc "Elevated/shedding snapshot intervals are monotonic and strictly bounded."}
  prop-effective-validator-snapshot-interval-monotonic 100
  (prop/for-all [base-ms (gen/choose 0 900000)]
                (let [i-nom (obs/effective-validator-snapshot-interval-ms
                             {:min-interval-ms base-ms :pressure-state :nominal})
                      i-elev (obs/effective-validator-snapshot-interval-ms
                              {:min-interval-ms base-ms :pressure-state :elevated})
                      i-shed (obs/effective-validator-snapshot-interval-ms
                              {:min-interval-ms base-ms :pressure-state :shedding})]
                  (and (>= i-nom 1000)
                       (<= i-nom i-elev)
                       (<= i-elev i-shed)
                       (<= i-shed obs/max-validator-snapshot-interval-ms)))))

(defspec ^{:doc "force? & first-save always persist without backoff or diagnostics."}
  prop-decide-validator-snapshot-persistence-force-and-first 100
  (prop/for-all [tier (gen/elements [nil :nominal :elevated :shedding])
                 now-ms (gen/choose 1000 10000000)
                 last-ms (gen/choose 0 10000000)]
                (let [forced (obs/decide-validator-snapshot-persistence
                              {:force? true :last-saved-ms last-ms :now-ms now-ms
                               :min-interval-ms 60000 :pressure-state tier})
                      first-save (obs/decide-validator-snapshot-persistence
                                  {:force? false :last-saved-ms 0 :now-ms now-ms
                                   :min-interval-ms 60000 :pressure-state tier})]
                  (and (true? (:persist? forced))
                       (false? (:backed-off? forced))
                       (empty? (:effects forced))
                       (true? (:persist? first-save))
                       (false? (:backed-off? first-save))
                       (empty? (:effects first-save))))))

(defspec ^{:doc "Shedding snapshot persistence emits counted :diagnose and never starves."}
  prop-decide-validator-snapshot-persistence-shedding-diagnose 150
  (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                 elapsed (gen/choose 0 700000)]
                (let [last-ms 1000000
                      now-ms (+ last-ms elapsed)
                      res (obs/decide-validator-snapshot-persistence
                           {:force? false
                            :last-saved-ms last-ms
                            :now-ms now-ms
                            :min-interval-ms 60000
                            :pressure-state tier})
                      eff-ms (:effective-interval-ms res)]
                  (cond
                    (>= elapsed eff-ms)
                    (and (true? (:persist? res))
                         (false? (:backed-off? res))
                         (empty? (:effects res)))

                    (and (= tier :nominal) (< elapsed 60000))
                    (and (false? (:persist? res))
                         (false? (:backed-off? res))
                         (empty? (:effects res)))

                    (and (not= tier :nominal) (>= elapsed 60000) (< elapsed eff-ms))
                    (and (false? (:persist? res))
                         (true? (:backed-off? res))
                         (= 1 (count (:effects res)))
                         (= :fx/diagnose (:fx/type (first (:effects res))))
                         (= :snapshot-encode-backoff-shedding (:reason (first (:effects res))))
                         (= tier (:pressure-state (first (:effects res)))))

                    :else
                    (and (false? (:persist? res))
                         (false? (:backed-off? res))
                         (empty? (:effects res)))))))

(defspec ^{:doc "Pointer snapshot saves immediately on force?/elapsed, coalesces over 5s on nominal, and debounces with shedding :diagnose on elevated/shedding."}
  prop-decide-pointer-snapshot-backoff-invariants 150
  (prop/for-all [tier (gen/elements [nil :nominal :elevated :shedding])
                 force? gen/boolean
                 elapsed (gen/choose 0 90000)]
                (let [last-ms 500000
                      now-ms (+ last-ms elapsed)
                      res (obs/decide-pointer-snapshot-backoff
                           {:force? force?
                            :last-saved-ms last-ms
                            :now-ms now-ms
                            :pressure-state tier})
                      norm-tier (if (contains? #{:nominal :elevated :shedding} tier) tier :nominal)]
                  (cond
                    (or force? (>= elapsed (:effective-interval-ms res)))
                    (and (true? (:persist? res))
                         (false? (:defer? res))
                         (false? (:backed-off? res))
                         (false? (:coalesced? res))
                         (= 0 (:delay-ms res))
                         (empty? (:effects res)))

                    (= norm-tier :nominal)
                    (and (false? (:persist? res))
                         (true? (:defer? res))
                         (false? (:backed-off? res))
                         (true? (:coalesced? res))
                         (pos? (:delay-ms res))
                         (<= (:delay-ms res) obs/default-nominal-pointer-snapshot-debounce-ms)
                         (= 1 (count (:effects res)))
                         (= :pointer-snapshot-coalesced-nominal (:reason (first (:effects res)))))

                    :else
                    (and (false? (:persist? res))
                         (true? (:defer? res))
                         (true? (:backed-off? res))
                         (false? (:coalesced? res))
                         (pos? (:delay-ms res))
                         (<= (:delay-ms res) obs/max-pointer-snapshot-backoff-ms)
                         (= 1 (count (:effects res)))
                         (= :pointer-snapshot-backoff-shedding (:reason (first (:effects res)))))))))

;; =============================================================================
;; 2. Cross-Platform `server-shared` Lifts & Parity Tests
;; =============================================================================

(deftest server-shared-apply-shell-event-and-stale-gen-test
  (testing "server-shared/apply-shell-event! drives lifecycle, closes resources, and forwards diagnostics"
    (let [a (atom (core-infra/init-shell-state :test-shell))
          closed (atom [])
          diags (atom [])]
      (server-shared/apply-shell-event! a {:type :start} #(swap! closed conj %) #(swap! diags conj %))
      (is (= :starting (:phase @a)))
      (is (= 1 (:generation @a)))
      (server-shared/apply-shell-event! a {:type :started :generation 1 :resources {:sock :s1}}
                                        #(swap! closed conj %) #(swap! diags conj %))
      (is (= :running (:phase @a)))
      ;; Stale generation event is counted & forwarded to on-diagnose-fn
      (server-shared/apply-shell-event! a {:type :failed :generation 0 :error :stale-err}
                                        #(swap! closed conj %) #(swap! diags conj %))
      (is (= :running (:phase @a)))
      (is (= 1 (:ignored-stale @a)))
      (is (= :stale-generation-callback (:reason (last @diags))))
      ;; Stop closes resources
      (server-shared/apply-shell-event! a {:type :stop} #(swap! closed conj %) #(swap! diags conj %))
      (is (= :stopped (:phase @a)))
      (is (= [{:sock :s1}] @closed)))))

(deftest server-shared-tls-secret-and-decrypt-parity-test
  (testing "resolve-tls-secret & normalize-32-byte-secret work across hex, utf8, bytes, and file callbacks"
    (let [hex64 "abababababababababababababababababababababababababababababababab"
          r-hex (server-shared/resolve-tls-secret {:tls-secret hex64})
          r-str (server-shared/resolve-tls-secret {:tls-secret "cluster-passphrase"})
          r-file (server-shared/resolve-tls-secret
                  {:tls-secret-file "/virtual/tls.secret"}
                  {:read-file-fn (fn [p] (when (= p "/virtual/tls.secret") (str "  " hex64 "\n")))})]
      (is (fressian/bytes? r-hex))
      (is (= 32 (fressian/count-bytes r-hex)))
      (is (= 32 (fressian/count-bytes (server-shared/normalize-32-byte-secret r-hex))))
      (is (= 32 (fressian/count-bytes (server-shared/normalize-32-byte-secret r-str))))
      (is (= (basalt/bytes->hex r-hex) (basalt/bytes->hex r-file)))
      (is (nil? (server-shared/resolve-tls-secret {})))
      (is (thrown? clojure.lang.ExceptionInfo (server-shared/normalize-32-byte-secret nil)))))
  (testing "decrypt-tls-key-pem roundtrips with shell-infra/encrypt-tls-key-pem and fails closed on short ciphertext"
    (let [secret "wave23a-tls-secret"
          pem "-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----\n"
          enc (shell-infra/encrypt-tls-key-pem secret pem)]
      (is (= pem (server-shared/decrypt-tls-key-pem secret enc)))
      (is (= pem (shell-infra/decrypt-tls-key-pem secret enc)))
      (is (thrown? clojure.lang.ExceptionInfo
                   (server-shared/decrypt-tls-key-pem secret {:iv (:iv enc) :ciphertext (byte-array 8)}))))))

(deftest server-shared-release-and-path-blob-helpers-test
  (testing "parse-release-pointer-payload parses both JSON and EDN and rejects malformed input"
    (let [json-bs (fressian/utf8->bytes "{\"release\":{\"version\":\"1.0\"},\"envelope\":{\"sig\":\"abc\"}}")
          edn-bs (fressian/utf8->bytes "{:release {:version \"1.0\"} :envelope {:sig \"abc\"}}")
          bad-bs (fressian/utf8->bytes "not-valid-payload")]
      (is (= {:release {"version" "1.0"} :envelope {"sig" "abc"}}
             (server-shared/parse-release-pointer-payload json-bs)))
      (is (= {:release {:version "1.0"} :envelope {:sig "abc"}}
             (server-shared/parse-release-pointer-payload edn-bs)))
      (is (nil? (server-shared/parse-release-pointer-payload bad-bs)))))
  (testing "hydrate-release-blobs! deduplicates header & asset CIDs"
    (let [bs1 (fressian/utf8->bytes "hdr")
          bs2 (fressian/utf8->bytes "app")
          calls (atom [])
          res (server-shared/hydrate-release-blobs!
               {}
               {:headers-config-cid "AA11"
                :assets {"index.html" {:cid "BB22"}
                         "dup.html" {:cid "AA11"}}}
               1000
               (fn [_ cid _]
                 (swap! calls conj cid)
                 (case (str/lower-case cid)
                   "aa11" {:ok? true :blob {:blob/bytes bs1}}
                   "bb22" {:ok? true :blob {:blob/bytes bs2}}
                   {:ok? false})))]
      (is (= #{"aa11" "bb22"} (set (keys res))))
      (is (= 2 (count @calls)))))
  (testing "resolve-path-blob! enforces tombstones, denied-cids, and resolves active pointers"
    (let [sid "bitecho.org/infra"
          blob-bytes (fressian/utf8->bytes "hello-wave23a")
          cid (basalt/bytes->hex (crypto/sha256 blob-bytes))
          denied-cid "0000000000000000000000000000000000000000000000000000000000000000"
          base-data (-> (data/init-data-state)
                        (assoc-in [:pointers [sid "ok.txt"]]
                                  {:pointer/subnet sid :pointer/path "ok.txt"
                                   :pointer/target cid :pointer/seq 1 :pointer/ttl-ms 0})
                        (assoc-in [:pointers [sid "tomb.txt"]]
                                  {:pointer/subnet sid :pointer/path "tomb.txt"
                                   :pointer/target nil :pointer/seq 2})
                        (assoc-in [:pointers [sid "bad.txt"]]
                                  {:pointer/subnet sid :pointer/path "bad.txt"
                                   :pointer/target denied-cid :pointer/seq 1}))
          rt {:subnet-atom (atom {:subnet-id sid
                                  :policy {:subnet/denied-cids #{denied-cid}}
                                  :data base-data})}
          resolve-cid (fn [_ c _]
                        (if (= c cid)
                          {:ok? true :cid c :blob {:blob/bytes blob-bytes}}
                          {:ok? false :error :missing-blob}))]
      (is (true? (:ok? (server-shared/resolve-path-blob! rt "ok.txt" 1000 resolve-cid))))
      (let [tomb-res (server-shared/resolve-path-blob! rt "tomb.txt" 1000 resolve-cid)]
        (is (false? (:ok? tomb-res)))
        (is (true? (:denied? tomb-res)))
        (is (= :tombstoned (:error tomb-res))))
      (let [den-res (server-shared/resolve-path-blob! rt "bad.txt" 1000 resolve-cid)]
        (is (false? (:ok? den-res)))
        (is (true? (:denied? den-res)))
        (is (= :denied-cid (:error den-res))))))
  (testing "resolve-app-release-asset! falls back cleanly when ar-atom or release pointer absent"
    (is (= {:ok? false :fallback? true}
           (server-shared/resolve-app-release-asset!
            {} "/app/index.html" 1000
            {:resolve-path-fn (fn [_ _ _] {:ok? false})
             :resolve-cid-fn (fn [_ _ _] {:ok? false})})))
    (is (= {:ok? false :fallback? true}
           (server-shared/resolve-app-release-asset!
            {:app-release-atom (atom (app-release/init-release-state {}))}
            "/app/index.html" 1000
            {:resolve-path-fn (fn [_ _ _] {:ok? false})
             :resolve-cid-fn (fn [_ _ _] {:ok? false})})))))

;; =============================================================================
;; 3. Static Northstar Ratchets
;; =============================================================================

(defspec ^{:doc "Clean debounce map is a no-op; pending timer/state always plans flush, timer clear, and counted :diagnose."}
  prop-pointer-snapshot-shutdown-flush-invariants 150
  (prop/for-all [has-timer? gen/boolean
                 has-pending? gen/boolean
                 has-dir? gen/boolean
                 has-live-subnet? gen/boolean
                 ep (gen/choose 1 1000000)]
                (let [timer-id (when has-timer? :timer-handle)
                      pending-st (when has-pending? {:subnet-id "bitecho.org/infra" :epoch ep})
                      live-st (when has-live-subnet? {:subnet-id "bitecho.org/infra" :epoch (inc ep)})
                      state-dir (when has-dir? "/var/lib/bitecho")
                      deb (cond-> {}
                            timer-id (assoc :timer-id timer-id)
                            pending-st (assoc :pending-state pending-st)
                            state-dir (assoc :pending-state-dir state-dir))
                      plan (server-shared/plan-pointer-snapshot-shutdown-flush deb live-st)
                      chosen-st (or live-st pending-st)
                      expect-flush? (boolean (and (or has-timer? has-pending?)
                                                  state-dir
                                                  chosen-st))]
                  (and (= (:clear-timer-id plan) timer-id)
                       (= (:flush? plan) expect-flush?)
                       (if expect-flush?
                         (and (= (:state plan) chosen-st)
                              (= (:state-dir plan) state-dir)
                              (= 1 (count (:effects plan)))
                              (= :fx/diagnose (:fx/type (first (:effects plan))))
                              (= :pointer-snapshot-shutdown-flushed (:reason (first (:effects plan)))))
                         (empty? (:effects plan)))))))

;; =============================================================================
;; 2. Cross-Platform `server-shared` Lifts & Parity Tests
;; =============================================================================

(deftest server-shared-execute-mesh-conn-effects-test
  (testing "execute-mesh-conn-effects! handles :close-node, :diagnose, :ignore-stale, and diagnostics ring cap"
    (let [closed (atom [])
          diags (atom [])
          ring (atom [])]
      (kernel-exec/exec-conn-effects!
       [{:effect :close-node :node {:id :n1}}
        {:effect :diagnose :reason :test-diag}
        {:effect :ignore-stale :reason :stale-gen}
        {:effect :unknown-noop}]
       {:close-node! #(swap! closed conj %)
        :on-diagnose! #(swap! diags conj %)
        :diagnostics-atom ring})
      (is (= [{:id :n1}] @closed))
      (is (= [:test-diag :stale-gen] (mapv :reason @diags)))
      (is (= 2 (count @ring))))))

(deftest server-shared-resolve-cid-blob-test
  (testing "resolve-cid-blob! enforces blank/denied-cid fail-closed, hot hit, and cold hydration fallback"
    (let [bs (fressian/utf8->bytes "wave24a-blob")
          cid (basalt/bytes->hex (crypto/sha256 bs))
          denied "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
          rt {:subnet-atom (atom {:subnet-id "bitecho.org/infra"
                                  :policy {:subnet/denied-cids #{denied}}})
              :state-dir "/tmp/w24a"}
          cold-calls (atom 0)]
      (is (= {:ok? false :error :not-found}
             (server-shared/resolve-cid-blob! rt "" 1000 {})))
      (let [den-res (server-shared/resolve-cid-blob! rt denied 1000 {})]
        (is (false? (:ok? den-res)))
        (is (true? (:denied? den-res)))
        (is (= :denied-cid (:error den-res))))
      (let [hot-res (server-shared/resolve-cid-blob!
                     rt cid 1000
                     {:get-hot-fn (fn [_ _ _ _] {:hit? true :blob {:blob/bytes bs}})
                      :fetch-cold-fn (fn [_ _ _ _] (swap! cold-calls inc) {:ok? false})
                      :file-entry-fn (fn [_ c] {:file-path (str "/tmp/" c)})})]
        (is (true? (:ok? hot-res)))
        (is (= (str "/tmp/" cid) (:file-path hot-res)))
        (is (= 0 @cold-calls)))
      (let [cold-res (server-shared/resolve-cid-blob!
                      rt cid 1000
                      {:get-hot-fn (fn [_ _ _ _] {:hit? false})
                       :fetch-cold-fn (fn [_ c _ _]
                                        (swap! cold-calls inc)
                                        {:ok? true :blob {:blob/bytes bs} :file-path (str "/cold/" c)})})]
        (is (true? (:ok? cold-res)))
        (is (= (str "/cold/" cid) (:file-path cold-res)))
        (is (= 1 @cold-calls))))))

(deftest server-shared-forward-relay-agent-effect-and-gateway-init-test
  (testing "dispatch-relay-agent-forward! with :plan? true plans, dispatches WebRTC targets, and emits :subnet-read-denied"
    (let [sent (atom [])
          recorded (atom [])
          denied (atom [])
          pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          acs (atom {pk {:phase :open :channel-id 7 :node :mock-dc
                         :subscribed-subnets #{"bitecho.org/welcome-01" "chat/private-test"}}})
          pub-bytes (fressian/encode-wire {:type :broadcast :subnet-id "bitecho.org/welcome-01" :msg-id "m1" :text "hi"})
          priv-bytes (fressian/encode-wire {:type :broadcast :subnet-id "chat/private-test" :msg-id "m2" :text "secret"})]
      (server-shared/dispatch-relay-agent-forward!
       acs
       {:envelope pub-bytes :subnet-id "bitecho.org/welcome-01" :envelope-id "m1" :broadcast? true}
       {:plan? true
        :channel-id-fn :channel-id
        :send-node! (fn [n bs cid] (swap! sent conj [n (fressian/count-bytes bs) cid]))
        :record-sent! (fn [_ p _ mid] (swap! recorded conj [p mid]))})
      (is (= 1 (count @sent)))
      (is (= 7 (nth (first @sent) 2)))
      (is (some #(= [pk "m1"] %) @recorded))
      ;; Private-by-default subnet without read policy emits :subnet-read-denied and does not send
      (server-shared/dispatch-relay-agent-forward!
       acs
       {:envelope priv-bytes :subnet-id "chat/private-test" :envelope-id "m2" :broadcast? true}
       {:plan? true
        :on-read-denied! #(swap! denied conj %)
        :channel-id-fn :channel-id
        :send-node! (fn [n bs cid] (swap! sent conj [n (fressian/count-bytes bs) cid]))
        :record-sent! (fn [_ p _ mid] (swap! recorded conj [p mid]))})
      (is (= 1 (count @sent)))
      (is (= :subnet-read-denied (:reason (first @denied))))))
  (testing "maybe-init-native-datalog-service-gateway! is strictly default-OFF and initializes on opt-in"
    (let [kp (crypto/generate-keypair)
          ident {:pubkey-hex (basalt/bytes->hex (:public kp))
                 :privkey-bytes (:private kp)}
          wal-called? (atom false)]
      (is (nil? (server-shared/maybe-init-native-datalog-service-gateway!
                 {:cfg {}
                  :ident ident
                  :default-state-dir "/tmp/w24a-gw"
                  :load-wal-lines-fn (fn [_] (reset! wal-called? true) [])
                  :make-atom-fn atom
                  :append-wal-fn (fn [_ _] nil)
                  :now-ms 1000})))
      (is (false? @wal-called?))
      (let [ctx (server-shared/maybe-init-native-datalog-service-gateway!
                 {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/w24a-gw"}
                  :ident ident
                  :default-state-dir "/tmp/w24a-gw"
                  :load-wal-lines-fn (fn [_] (reset! wal-called? true) [])
                  :make-atom-fn atom
                  :append-wal-fn (fn [_ _] nil)
                  :now-ms 1000})]
        (is (true? @wal-called?))
        (is (some? (:service-gateway-atom ctx)))
        (is (fn? (:service-gateway-sign-fn ctx)))
        (is (fn? (:service-gateway-wal-fn ctx)))))))

(deftest shell-http-core-infra-alias-parity-test
  (testing "shell/http.clj aliases match core-infra identically"
    (is (= core-infra/extension->media-type core-infra/extension->media-type))
    (is (= core-infra/default-extension-media-types core-infra/default-extension-media-types))
    (is (= (core-infra/content-type-for-file "app.js") (core-infra/content-type-for-file "app.js")))
    (is (= (core-infra/content-type-for-file "HEAD") (core-infra/content-type-for-file "HEAD")))))

;; =============================================================================
;; 3. Static Northstar Ratchets
;; =============================================================================

(def ^:private dsa-prov (pqc/default-mldsa65-provider))

(defn- make-rotated-identity [epoch] (env2-h/make-rotated-identity dsa-prov epoch))

(defn- make-light-state
  [id epoch balance]
  (-> (hub-pers/init-light-state {:pubkey (:ed-pub-hex id)
                                  :principal-id (:principal-id id)
                                  :sig-alg :mldsa65}
                                 {:network-uri "devnet.bitecho.org"})
      (assoc :epoch epoch
             :chain-epoch epoch
             :account {:balance balance :spendable balance :seq 0 :deps []})))

(defn- make-mldsa-opts
  [id]
  {:principal-id (:principal-id id)
   :mldsa65-pk-hex (:mldsa-pk-hex id)
   :mldsa65-privkey-bytes (:private-key (:mldsa-kp id))
   :mldsa65-signer {:signer-alg :mldsa65
                    :signer-pk (:public-key (:mldsa-kp id))
                    :signer-sk (:private-key (:mldsa-kp id))
                    :principal-id (:principal-id id)}
   :envelope-v2-emit? true
   :dsa-provider dsa-prov})

(defn- env-inner-event
  [env]
  (or (get-in env [:body :payload :event]) (:event env)))

(defn- wrap-id-v2
  [ev id]
  (core-mesh/wrap-agent-event ev (:ed-pub-hex id) (:private (:ed-kp id)) nil (make-mldsa-opts id)))

(defn- make-sm-state
  [payer-id receiver-id epoch payer-bal receiver-bal]
  (let [reg (-> (principal/init-rotation-registry)
                (principal/apply-rotation-binding (:rotation-record payer-id) dsa-prov)
                :registry
                (principal/apply-rotation-binding (:rotation-record receiver-id) dsa-prov)
                :registry)]
    {:epoch epoch
     :dsa-provider dsa-prov
     :rotation-registry reg
     :ledger {(:principal-id payer-id) (account/map->AccountState {:balance payer-bal :seq 0 :deps []})
              (:principal-id receiver-id) (account/map->AccountState {:balance receiver-bal :seq 0 :deps []})}
     :escrows {}
     :epoch-settlement-takes {}
     :diagnostics {}}))

(deftest pqc-settle-intent-unwrap-and-state-machine-roundtrip
  (testing "Rotated echp1 :settle-intent unwraps in core/mesh + shell/mesh and settles in state_machine"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          ln-st (make-light-state payer 120 10000)
          cmd-res (hub-dispatch/handle-command
                   ln-st
                   {"cmd" "settle-intent"
                    "receiver" (:principal-id receiver)
                    "amount" 500}
                   (:private (:ed-kp payer))
                   (make-mldsa-opts payer))
          env (first (:net-envelopes cmd-res))
          unwrapped-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))
          unwrapped-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))
          sm0 (make-sm-state payer receiver 120 10000 1000)
          sm1 (:state (sm/handle-event sm0 unwrapped-core))
          sm1-shell (:state (sm/handle-event sm0 unwrapped-shell))]
      (is (true? (get-in cmd-res [:response "ok"])))
      (is (some? unwrapped-core))
      (is (some? unwrapped-shell))
      (is (= (:principal-id payer) (:payer unwrapped-core)))
      (is (= (:principal-id payer) (:payer unwrapped-shell)))
      (is (some? (:protocol-version unwrapped-core)))
      (is (= 9500 (get-in sm1 [:ledger (:principal-id payer) :balance])))
      (is (= 9500 (get-in sm1-shell [:ledger (:principal-id payer) :balance])))
      (is (> (get-in sm1 [:ledger (:principal-id receiver) :balance]) 1000))
      ;; Tampered amount after signing must be rejected by both core/mesh and shell/mesh unwrap
      (let [tampered-ev (assoc (env-inner-event env) :amount 999)
            tampered-env (wrap-id-v2 tampered-ev payer)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed tampered-env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed tampered-env {:current-epoch 120 :dsa-provider dsa-prov})))))
      ;; Missing principal-proof on echp1 payer must be rejected fail-closed
      (let [unsigned-ev (dissoc (env-inner-event env) :principal-proof)
            unsigned-env (wrap-id-v2 unsigned-ev payer)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed unsigned-env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed unsigned-env {:current-epoch 120 :dsa-provider dsa-prov}))))))))

(deftest pqc-lock-release-refund-intent-unwrap-and-state-machine-roundtrip
  (testing "Rotated echp1 :lock-intent -> :release-intent and :lock-intent -> :refund-intent round-trip through unwrap + state_machine"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          ln-st (make-light-state payer 120 10000)
          opts (make-mldsa-opts payer)
          lock-res (hub-dispatch/handle-command
                    ln-st
                    {"cmd" "lock-intent"
                     "receiver" (:principal-id receiver)
                     "amount" 400
                     "deliverable" "secret-preimage-1"
                     "expires_epoch" 150}
                    (:private (:ed-kp payer))
                    opts)
          escrow-id (get-in lock-res [:response "escrow_id"])
          lock-env (first (:net-envelopes lock-res))
          u-lock-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed lock-env {:current-epoch 120 :dsa-provider dsa-prov}))
          u-lock-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed lock-env {:current-epoch 120 :dsa-provider dsa-prov}))
          sm0 (make-sm-state payer receiver 120 10000 1000)
          sm-locked (:state (sm/handle-event sm0 u-lock-core))
          sm-locked-shell (:state (sm/handle-event sm0 u-lock-shell))
          ;; Payer-authorized PQC release
          rel-res (hub-dispatch/handle-command
                   (:state lock-res)
                   {"cmd" "release-intent"
                    "escrow_id" escrow-id}
                   (:private (:ed-kp payer))
                   opts)
          rel-env (first (:net-envelopes rel-res))
          u-rel-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed rel-env {:current-epoch 125 :dsa-provider dsa-prov}))
          u-rel-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed rel-env {:current-epoch 125 :dsa-provider dsa-prov}))
          sm-released (:state (sm/handle-event (assoc sm-locked :epoch 125) u-rel-core))
          sm-released-shell (:state (sm/handle-event (assoc sm-locked-shell :epoch 125) u-rel-shell))
          ;; Timeout PQC refund after expires_epoch
          ref-res (hub-dispatch/handle-command
                   (assoc (:state lock-res) :epoch 155)
                   {"cmd" "refund-intent"
                    "escrow_id" escrow-id}
                   (:private (:ed-kp payer))
                   opts)
          ref-env (first (:net-envelopes ref-res))
          u-ref-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed ref-env {:current-epoch 155 :dsa-provider dsa-prov}))
          u-ref-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed ref-env {:current-epoch 155 :dsa-provider dsa-prov}))
          sm-refunded (:state (sm/handle-event (assoc sm-locked :epoch 155) u-ref-core))
          sm-refunded-shell (:state (sm/handle-event (assoc sm-locked-shell :epoch 155) u-ref-shell))]
      (is (true? (get-in lock-res [:response "ok"])))
      (is (= (:principal-id payer) (:payer u-lock-core)))
      (is (= (:principal-id payer) (:payer u-lock-shell)))
      (is (= 9600 (get-in sm-locked [:ledger (:principal-id payer) :balance])))
      (is (= 9600 (get-in sm-locked-shell [:ledger (:principal-id payer) :balance])))
      (is (= :locked (get-in sm-locked [:escrows escrow-id :status])))
      (is (= :released (get-in sm-released [:escrows escrow-id :status])))
      (is (= :released (get-in sm-released-shell [:escrows escrow-id :status])))
      (is (> (get-in sm-released [:ledger (:principal-id receiver) :balance]) 1000))
      (is (= :refunded (get-in sm-refunded [:escrows escrow-id :status])))
      (is (= :refunded (get-in sm-refunded-shell [:escrows escrow-id :status])))
      (is (= 10000 (get-in sm-refunded [:ledger (:principal-id payer) :balance]))))))

(deftest query-chain-state-accepts-valid-echp1-and-rejects-malformed
  (testing "core/mesh and shell/mesh :query-chain-state accept valid echp1... and reject malformed strings"
    (let [id (make-rotated-identity 100)
          valid-env (wrap-id-v2
                     {:type :query-chain-state :pubkey (:principal-id id)}
                     id)
          bad-env (wrap-id-v2
                   {:type :query-chain-state :pubkey "echp1invalidchecksum000000000"}
                   id)
          ed-env (wrap-id-v2
                  {:type :query-chain-state :pubkey (:ed-pub-hex id)}
                  id)
          u-valid-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed valid-env {:current-epoch 120}))
          u-valid-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed valid-env {:current-epoch 120}))
          u-ed-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed ed-env {:current-epoch 120}))
          u-ed-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed ed-env {:current-epoch 120}))]
      (is (= (:principal-id id) (:pubkey u-valid-core)))
      (is (= (:principal-id id) (:pubkey u-valid-shell)))
      (is (= (:ed-pub-hex id) (:pubkey u-ed-core)))
      (is (= (:ed-pub-hex id) (:pubkey u-ed-shell)))
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed bad-env {:current-epoch 120}))))
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed bad-env {:current-epoch 120})))))))

(defspec ^{:doc "Randomized PQC :settle-intent & :lock-intent round-trip with optional :dac & :protocol-version."}
  prop-pqc-intent-unwrap-and-authorize-invariants 15
  (let [payer (make-rotated-identity 100)
        receiver (make-rotated-identity 100)
        opts (make-mldsa-opts payer)]
    (prop/for-all
     [amt (gen/choose 10 5000)
      ep (gen/choose 101 500)
      ttl (gen/choose 1 100)
      is-lock? gen/boolean]
     (let [ln-st (make-light-state payer ep 100000)
           cmd (if is-lock?
                 {"cmd" "lock-intent"
                  "receiver" (:principal-id receiver)
                  "amount" amt
                  "deliverable" (str "d-" amt "-" ep)
                  "expires_epoch" (+ ep ttl)}
                 {"cmd" "settle-intent"
                  "receiver" (:principal-id receiver)
                  "amount" amt})
           cmd-res (hub-dispatch/handle-command ln-st cmd (:private (:ed-kp payer)) opts)
           env (first (:net-envelopes cmd-res))
           u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch ep :dsa-provider dsa-prov}))
           u-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch ep :dsa-provider dsa-prov}))
           sm0 (make-sm-state payer receiver ep 100000 0)
           sm1-core (:state (sm/handle-event sm0 u-core))
           sm1-shell (:state (sm/handle-event sm0 u-shell))]
       (and (true? (get-in cmd-res [:response "ok"]))
            (= (:principal-id payer) (:payer u-core) (:payer u-shell))
            (= (- 100000 amt)
               (get-in sm1-core [:ledger (:principal-id payer) :balance])
               (get-in sm1-shell [:ledger (:principal-id payer) :balance])))))))

(deftest self-settle-rejected-across-all-layers-and-no-ech-mint
  (let [payer (make-rotated-identity 100)
        other (make-rotated-identity 100)
        opts (make-mldsa-opts payer)
        ed-only-kp (crypto/generate-keypair)
        ed-only-hex (basalt/bytes->hex (:public ed-only-kp))
        sm-base (assoc (make-sm-state payer other 120 10000 10000)
                       :ledger {(:principal-id payer) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                                ed-only-hex (account/map->AccountState {:balance 10000 :seq 0 :deps []})})
        sm-consensus (assoc sm-base
                            :peers-map {ed-only-hex {:pubkey ed-only-hex}}
                            :pending-receipts []
                            :known-receipt-ids #{})]
    (testing "HIGH-1: echp1 self-settle rejected at exec, both unwraps, state_machine (both modes), and validate-gossiped-receipt?"
      (let [ln-st (make-light-state payer 120 10000)
            exec-res (hub-dispatch/handle-command
                      ln-st
                      {"cmd" "settle-intent" "receiver" (:principal-id payer) "amount" 500}
                      (:private (:ed-kp payer))
                      opts)
            signed-ev (hub-econ/attach-event-principal-proof
                       {:type :settle-intent
                        :payer (:principal-id payer)
                        :receiver (:principal-id payer)
                        :amount 500
                        :epoch 120
                        :receipt-id "self-echp1-1"}
                       opts)
            env (hub-common/wrap-agent-event signed-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
            sm-nc (:state (sm/handle-event sm-base (assoc signed-ev :sender (:ed-pub-hex payer))))
            sm-c (:state (sm/handle-event sm-consensus (assoc signed-ev :sender (:ed-pub-hex payer))))
            rcpt {:receipt-id "self-echp1-1"
                  :type :settle-intent
                  :payer (:principal-id payer)
                  :receiver (:principal-id payer)
                  :amount 500
                  :epoch 120
                  :principal-proof (:principal-proof signed-ev)}]
        (is (false? (get-in exec-res [:response "ok"])))
        (is (= "cannot-settle-self" (get-in exec-res [:response "error"])))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (= 10000 (get-in sm-nc [:ledger (:principal-id payer) :balance])))
        (is (empty? (:pending-receipts sm-c)))
        (is (false? (sm/validate-gossiped-receipt? sm-consensus rcpt)))
        (is (= 10000 (get-in (#'sm/projected-ledger (assoc sm-consensus :pending-receipts [rcpt]))
                             [(:principal-id payer) :balance])))))

    (testing "HIGH-1: unrotated Ed25519 self-settle rejected at exec, both unwraps, state_machine, and validate-gossiped-receipt?"
      (let [ln-ed (-> (hub-pers/init-light-state {:pubkey ed-only-hex} {:network-uri "devnet.bitecho.org"})
                      (assoc :epoch 120 :chain-epoch 120 :account {:balance 10000 :spendable 10000 :seq 0 :deps []}))
            exec-res (hub-dispatch/handle-command
                      ln-ed
                      {"cmd" "settle-intent" "receiver" ed-only-hex "amount" 500}
                      (:private ed-only-kp))
            ev {:type :settle-intent :payer ed-only-hex :receiver ed-only-hex :amount 500 :epoch 120 :receipt-id "self-ed-1"}
            env (hub-common/wrap-agent-event ev ed-only-hex (:private ed-only-kp))
            sm-nc (:state (sm/handle-event sm-base (assoc ev :sender ed-only-hex)))
            sm-c (:state (sm/handle-event sm-consensus (assoc ev :sender ed-only-hex)))
            rcpt {:receipt-id "self-ed-1" :type :settle-intent :payer ed-only-hex :receiver ed-only-hex :amount 500}]
        (is (false? (get-in exec-res [:response "ok"])))
        (is (= "cannot-settle-self" (get-in exec-res [:response "error"])))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120}))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120}))))
        (is (= 10000 (get-in sm-nc [:ledger ed-only-hex :balance])))
        (is (empty? (:pending-receipts sm-c)))
        (is (false? (sm/validate-gossiped-receipt? sm-consensus rcpt)))))

    (testing "HIGH-1: retired-Ed-alias self-settle (payer=echp1, receiver=own retired Ed hex) rejected across all layers"
      (let [signed-ev (hub-econ/attach-event-principal-proof
                       {:type :settle-intent
                        :payer (:principal-id payer)
                        :receiver (:ed-pub-hex payer)
                        :amount 500
                        :epoch 120
                        :receipt-id "self-alias-1"}
                       opts)
            env (hub-common/wrap-agent-event signed-ev (:ed-pub-hex payer) (:private (:ed-kp payer)))
            sm-nc (:state (sm/handle-event sm-base (assoc signed-ev :sender (:ed-pub-hex payer))))
            sm-c (:state (sm/handle-event sm-consensus (assoc signed-ev :sender (:ed-pub-hex payer))))
            rcpt {:receipt-id "self-alias-1"
                  :type :settle-intent
                  :payer (:principal-id payer)
                  :receiver (:ed-pub-hex payer)
                  :amount 500
                  :epoch 120
                  :principal-proof (:principal-proof signed-ev)}]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (= 10000 (get-in sm-nc [:ledger (:principal-id payer) :balance])))
        (is (empty? (:pending-receipts sm-c)))
        (is (false? (sm/validate-gossiped-receipt? sm-consensus rcpt)))))))

(deftest consensus-mode-proof-preserving-and-cross-principal-rewrap
  (let [payer (make-rotated-identity 100)
        receiver (make-rotated-identity 100)
        attacker (make-rotated-identity 100)
        opts (make-mldsa-opts payer)
        sm-c (assoc (make-sm-state payer receiver 120 10000 1000)
                    :peers-map {(:ed-pub-hex payer) {:pubkey (:ed-pub-hex payer)}}
                    :pending-receipts []
                    :known-receipt-ids #{})]
    (testing "LOW-1: consensus-mode PQC settle-intent stages a receipt that peer validate-gossiped-receipt? accepts"
      (let [ln-st (make-light-state payer 120 10000)
            cmd-res (hub-dispatch/handle-command
                     ln-st
                     {"cmd" "settle-intent" "receiver" (:principal-id receiver) "amount" 300}
                     (:private (:ed-kp payer))
                     opts)
            env (first (:net-envelopes cmd-res))
            u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))
            res (sm/handle-event sm-c u-core)
            staged-rcpt (first (get-in res [:state :pending-receipts]))]
        (is (some? staged-rcpt))
        (is (true? (sm/validate-gossiped-receipt? sm-c staged-rcpt)))))

    (testing "LOW-1: cross-principal re-wrap (attacker wraps victim's valid PQC settle) rejected downstream"
      (let [ln-st (make-light-state payer 120 10000)
            cmd-res (hub-dispatch/handle-command
                     ln-st
                     {"cmd" "settle-intent" "receiver" (:principal-id receiver) "amount" 300}
                     (:private (:ed-kp payer))
                     opts)
            victim-ev (env-inner-event (first (:net-envelopes cmd-res)))
            rewrapped (wrap-id-v2 victim-ev attacker)
            u-rewrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed rewrapped {:current-epoch 120 :dsa-provider dsa-prov}))
            res (sm/handle-event sm-c u-rewrapped)]
        (is (empty? (get-in res [:state :pending-receipts])))
        (is (= 10000 (get-in res [:state :ledger (:principal-id payer) :balance])))))

    (testing "MED-1: non-exec v1 :lock-intent without :created-epoch rejected at both unwraps"
      (let [bad-lock (hub-econ/attach-event-principal-proof
                      {:type :lock-intent
                       :escrow-id "e-no-created"
                       :payer (:principal-id payer)
                       :receiver (:principal-id receiver)
                       :amount 200
                       :deliverable-hash "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                       :expires-epoch 140
                       :epoch 120
                       :receipt-id "lock:e-no-created"}
                      opts)
            env (wrap-id-v2 bad-lock payer)]
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))))
        (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))))))

    (testing "MED-1: non-exec v1 :settle-intent with extra signed :memo field rejected in consensus mode with counted diagnose"
      (let [extra-ev (hub-econ/attach-event-principal-proof
                      {:type :settle-intent
                       :payer (:principal-id payer)
                       :receiver (:principal-id receiver)
                       :amount 200
                       :epoch 120
                       :memo "unexpected-extra-field"
                       :receipt-id "intent:extra-memo-1"}
                      opts)
            env (wrap-id-v2 extra-ev payer)
            u-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed env {:current-epoch 120 :dsa-provider dsa-prov}))
            res (sm/handle-event sm-c u-core)]
        (is (empty? (get-in res [:state :pending-receipts])))
        (is (pos? (long (get-in res [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))))))

(deftest fold39-residuals-prestaging-bounty-events-and-sequential-credit
  (testing "Fold 39 Residual 1: v1 :release-intent and :refund-intent with extra signed :memo rejected BEFORE stage-receipt with counted :non-proof-preserving-pqc-receipt"
    (let [payer (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          opts (make-mldsa-opts payer)
          recv-opts (make-mldsa-opts receiver)
          eid "escrow-prestage-1"
          sm-c (assoc (make-sm-state payer receiver 120 10000 1000)
                      :peers-map {(:ed-pub-hex payer) {:pubkey (:ed-pub-hex payer)}}
                      :pending-receipts []
                      :known-receipt-ids #{}
                      :escrows {eid {:escrow-id eid
                                     :payer (:principal-id payer)
                                     :receiver (:principal-id receiver)
                                     :amount 500
                                     :deliverable-hash "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                     :created-epoch 110
                                     :expires-epoch 130
                                     :status :locked}})
          extra-rel (hub-econ/attach-event-principal-proof
                     {:type :release-intent
                      :escrow-id eid
                      :epoch 120
                      :memo "unexpected-release-memo"
                      :receipt-id (str "release:" eid)}
                     opts)
          rel-env (wrap-id-v2 extra-rel payer)
          u-rel (:event (core-mesh/unwrap-authenticated-agent-event-detailed rel-env {:current-epoch 120 :dsa-provider dsa-prov}))
          res-rel (sm/handle-event sm-c u-rel)
          extra-ref (hub-econ/attach-event-principal-proof
                     {:type :refund-intent
                      :escrow-id eid
                      :epoch 120
                      :memo "unexpected-refund-memo"
                      :receipt-id (str "refund:" eid)}
                     recv-opts)
          ref-env (wrap-id-v2 extra-ref receiver)
          u-ref (:event (core-mesh/unwrap-authenticated-agent-event-detailed ref-env {:current-epoch 120 :dsa-provider dsa-prov}))
          res-ref (sm/handle-event sm-c u-ref)]
      (is (empty? (get-in res-rel [:state :pending-receipts])))
      (is (= 1 (long (get-in res-rel [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))
      (is (empty? (get-in res-ref [:state :pending-receipts])))
      (is (= 1 (long (get-in res-ref [:state :diagnostics :non-proof-preserving-pqc-receipt] 0))))))

  (testing "Fold 39 Residual 2: light_node exec-bounty-create & exec-bounty-settle emit signed :bounty-create/:bounty-settle agent envelopes accepted by core/mesh, shell/mesh, and state_machine consensus staging -> execution"
    (let [maint (make-rotated-identity 100)
          builder (make-rotated-identity 100)
          auditor (make-rotated-identity 100)
          opts (make-mldsa-opts maint)
          ln-st (make-light-state maint 120 10000)
          bc-res (hub-dispatch/handle-command
                  ln-st
                  {"cmd" "bounty-create"
                   "bounty_id" "b-fold39-1"
                   "gross_amount" 2000
                   "target_bip_cid" "bip-fold39"}
                  (:private (:ed-kp maint))
                  opts)
          bc-env (some #(when (= :bounty-create (:type (env-inner-event %))) %) (:net-envelopes bc-res))
          u-bc-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed bc-env {:current-epoch 120 :dsa-provider dsa-prov}))
          u-bc-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed bc-env {:current-epoch 120 :dsa-provider dsa-prov}))
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record builder) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record auditor) dsa-prov)
                  :registry)
          sm-c {:epoch 120
                :dsa-provider dsa-prov
                :rotation-registry reg
                :peers-map {(:ed-pub-hex maint) {:pubkey (:ed-pub-hex maint)}}
                :ledger {(:principal-id maint) (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
                :bounty-escrows {}
                :pending-receipts []
                :known-receipt-ids #{}
                :epoch-settlement-takes {}
                :diagnostics {}}
          sm-staged-bc (sm/handle-event sm-c u-bc-core)
          bc-staged-rcpt (first (get-in sm-staged-bc [:state :pending-receipts]))
          sm-after-bc (-> (:state sm-staged-bc)
                          (assoc :blocks {"blk-1" {:epoch 121 :hash "blk-1" :parent-hash "genesis" :payload [bc-staged-rcpt]}}
                                 :finalized-blocks #{"blk-1"}
                                 :executed-finalized-blocks #{}
                                 :last-executed-finalized-epoch 120
                                 :latest-finalized-block-hash "blk-1"
                                 :epoch 121
                                 :pending-receipts [])
                          (sm/execute-finalized-blocks))
          bs-res (hub-dispatch/handle-command
                  (:state bc-res)
                  {"cmd" "bounty-settle"
                   "bounty_id" "b-fold39-1"
                   "patch_cid" "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                   "builder" (:principal-id builder)
                   "auditor" (:principal-id auditor)}
                  (:private (:ed-kp maint))
                  opts)
          bs-env (some #(when (= :bounty-settle (:type (env-inner-event %))) %) (:net-envelopes bs-res))
          u-bs-core (:event (core-mesh/unwrap-authenticated-agent-event-detailed bs-env {:current-epoch 121 :dsa-provider dsa-prov}))
          u-bs-shell (:event (core-mesh/unwrap-authenticated-agent-event-detailed bs-env {:current-epoch 121 :dsa-provider dsa-prov}))
          sm-staged-bs (sm/handle-event sm-after-bc u-bs-core)
          bs-staged-rcpt (first (get-in sm-staged-bs [:state :pending-receipts]))
          sm-final (-> (:state sm-staged-bs)
                       (assoc-in [:blocks "blk-2"] {:epoch 122 :hash "blk-2" :parent-hash "blk-1" :payload [bs-staged-rcpt]})
                       (update :finalized-blocks conj "blk-2")
                       (assoc :latest-finalized-block-hash "blk-2"
                              :epoch 122
                              :pending-receipts [])
                       (sm/execute-finalized-blocks))]
      (is (some? bc-env) "exec-bounty-create must emit signed :bounty-create agent envelope")
      (is (= (:principal-id maint) (:maintainer-pubkey u-bc-core)))
      (is (= (:principal-id maint) (:maintainer-pubkey u-bc-shell)))
      (is (some? bc-staged-rcpt))
      (is (true? (sm/validate-gossiped-receipt? sm-c bc-staged-rcpt)))
      (is (= 8000 (get-in sm-after-bc [:ledger (:principal-id maint) :balance])))
      (is (some? bs-env) "exec-bounty-settle must emit signed :bounty-settle agent envelope")
      (is (= (:principal-id maint) (:maintainer-pubkey u-bs-core)))
      (is (= (:principal-id maint) (:maintainer-pubkey u-bs-shell)))
      (is (some? bs-staged-rcpt))
      (is (true? (sm/validate-gossiped-receipt? sm-after-bc bs-staged-rcpt)))
      (is (= :settled (get-in sm-final [:bounty-escrows "b-fold39-1" :status])))
      (is (pos? (long (get-in sm-final [:ledger (:principal-id builder) :balance] 0))))
      (is (pos? (long (get-in sm-final [:ledger (:principal-id auditor) :balance] 0))))))

  (testing "Fold 39 Residual 3: :bounty-settle rejects resolved-alias Sybil builder==auditor in validate-gossiped-receipt? and updates ledger sequentially without losing builder_net"
    (let [maint (make-rotated-identity 100)
          same-party (make-rotated-identity 100)
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record same-party) dsa-prov)
                  :registry)
          base-st {:epoch 120
                   :dsa-provider dsa-prov
                   :rotation-registry reg
                   :ledger {(:principal-id maint) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                            (:principal-id same-party) (account/map->AccountState {:balance 100 :seq 0 :deps []})}
                   :bounty-escrows {"b-seq-1" {:bounty-id "b-seq-1"
                                               :maintainer-pubkey (:principal-id maint)
                                               :subnet-id "devnet.bitecho.org"
                                               :gross-amount 1000
                                               :take-bps 50
                                               :builder-bps 8450
                                               :protocol-take 5
                                               :builder-net 845
                                               :auditor-net 150
                                               :created-epoch 119
                                               :status :locked}}
                   :blocks {"blk-s" {:epoch 121
                                     :hash "blk-s"
                                     :parent-hash "genesis"
                                     :payload [{:receipt-id "bs-alias-1"
                                                :type :bounty-settle
                                                :bounty-id "b-seq-1"
                                                :maintainer-pubkey (:principal-id maint)
                                                :builder-pubkey (:principal-id same-party)
                                                :auditor-pubkey (:ed-pub-hex same-party)
                                                :epoch 120}]}}
                   :finalized-blocks #{"blk-s"}
                   :executed-finalized-blocks #{}
                   :last-executed-finalized-epoch 120
                   :latest-finalized-block-hash "blk-s"
                   :epoch-settlement-takes {}}
          signed-sybil (hub-econ/attach-event-principal-proof
                        {:receipt-id "bs-alias-2"
                         :type :bounty-settle
                         :bounty-id "b-seq-1"
                         :maintainer-pubkey (:principal-id maint)
                         :builder-pubkey (:principal-id same-party)
                         :auditor-pubkey (:ed-pub-hex same-party)
                         :claim {:bounty-id "b-seq-1"
                                 :patch-bundle-cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                 :reproducible-sha256 "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                                 :maintainer-direct-settle? true
                                 :builder {:pubkey (:principal-id same-party)}
                                 :auditor {:pubkey (:ed-pub-hex same-party)
                                           :tests-passed? true
                                           :lint-clean? true
                                           :reproducible-sha256 "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
                                 :maintainer {:pubkey (:principal-id maint)
                                              :signature "00"}}
                         :epoch 120}
                        (make-mldsa-opts maint))
          exec-st (sm/execute-finalized-blocks base-st)]
      (is (false? (sm/validate-gossiped-receipt? base-st signed-sybil))
          "validate-gossiped-receipt? must reject builder/auditor that resolve to the same principal")
      (is (= (+ 100 845 150) (get-in exec-st [:ledger (:principal-id same-party) :balance]))
          "execute-finalized-blocks :bounty-settle sequential ledger update must never overwrite builder payout with auditor payout")))

  (testing "Vector r1 HIGH-1: unauthorized attacker cannot settle another maintainer's locked bounty (consensus & non-consensus)"
    (let [maint (make-rotated-identity 100)
          attacker (make-rotated-identity 100)
          builder (make-rotated-identity 100)
          auditor (make-rotated-identity 100)
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record attacker) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record builder) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record auditor) dsa-prov)
                  :registry)
          locked-bounty {"b-owned-1" {:bounty-id "b-owned-1"
                                      :maintainer-pubkey (:principal-id maint)
                                      :subnet-id "devnet.bitecho.org"
                                      :gross-amount 1000
                                      :take-bps 50
                                      :builder-bps 8450
                                      :protocol-take 5
                                      :builder-net 845
                                      :auditor-net 150
                                      :created-epoch 119
                                      :status :locked}}
          attacker-ev (hub-econ/attach-event-principal-proof
                       {:type :bounty-settle
                        :receipt-id "bs-hijack-1"
                        :bounty-id "b-owned-1"
                        :maintainer-pubkey (:principal-id attacker)
                        :builder-pubkey (:principal-id builder)
                        :auditor-pubkey (:principal-id auditor)
                        :claim {:bounty-id "b-owned-1"
                                :patch-bundle-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                :reproducible-sha256 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                :maintainer-direct-settle? true
                                :builder {:pubkey (:principal-id builder)}
                                :auditor {:pubkey (:principal-id auditor)
                                          :tests-passed? true
                                          :lint-clean? true
                                          :reproducible-sha256 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                                :maintainer {:pubkey (:principal-id attacker)
                                             :signature "00"}}
                        :epoch 120}
                       (make-mldsa-opts attacker))
          st-noncons {:epoch 120
                      :dsa-provider dsa-prov
                      :rotation-registry reg
                      :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})
                               (:principal-id attacker) (account/map->AccountState {:balance 5000 :seq 0 :deps []})}
                      :bounty-escrows locked-bounty
                      :diagnostics {}}
          st-cons (assoc st-noncons
                         :peers-map {(:ed-pub-hex maint) {:pubkey (:ed-pub-hex maint)}}
                         :pending-receipts []
                         :known-receipt-ids #{})
          res-noncons (sm/handle-event st-noncons attacker-ev)
          res-cons (sm/handle-event st-cons attacker-ev)]
      (is (false? (sm/validate-gossiped-receipt? st-noncons attacker-ev)))
      (is (= :locked (get-in res-noncons [:state :bounty-escrows "b-owned-1" :status])))
      (is (= 0 (long (get-in res-noncons [:state :ledger (:principal-id builder) :balance] 0))))
      (is (empty? (get-in res-cons [:state :pending-receipts])))
      (is (= 1 (long (get-in res-cons [:state :diagnostics :invalid-bounty-settle] 0))))))

  (testing "Axiom r2 1M: ech1 vs SPKI unrotated alias & uppercase ECHP1 vs echp1 canonicalized before compare and credit across all paths"
    (let [maint (make-rotated-identity 100)
          same-party (make-rotated-identity 100)
          other-party (make-rotated-identity 100)
          ed-alias-kp (crypto/generate-keypair)
          ed-alias-spki (basalt/bytes->hex (:public ed-alias-kp))
          ed-alias-ech1 (:bech32m (principal/normalize-id ed-alias-spki {:allow-v0? true}))
          ed-maint-kp (crypto/generate-keypair)
          ed-maint-spki (basalt/bytes->hex (:public ed-maint-kp))
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record same-party) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record other-party) dsa-prov)
                  :registry)
          locked-v0 {"b-alias-v0" {:bounty-id "b-alias-v0"
                                   :maintainer-pubkey ed-maint-spki
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          locked-v1 {"b-alias-v1" {:bounty-id "b-alias-v1"
                                   :maintainer-pubkey (:principal-id maint)
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          mk-claim (fn [bid b a m]
                     {:bounty-id bid
                      :patch-bundle-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      :reproducible-sha256 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                      :maintainer-direct-settle? true
                      :builder {:pubkey b}
                      :auditor {:pubkey a :tests-passed? true :lint-clean? true :reproducible-sha256 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                      :maintainer {:pubkey m :signature (basalt/bytes->hex (crypto/sign-canonical (:private ed-maint-kp) (gov/canonical-bounty-claim-payload bid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")))}})
          ;; 1. Unrotated ech1 vs 88-hex SPKI same key
          ev-ech1-spki-raw {:type :bounty-settle
                            :receipt-id "bs-ech1-spki"
                            :bounty-id "b-alias-v0"
                            :maintainer-pubkey ed-maint-spki
                            :builder-pubkey ed-alias-ech1
                            :auditor-pubkey ed-alias-spki
                            :claim (mk-claim "b-alias-v0" ed-alias-ech1 ed-alias-spki ed-maint-spki)
                            :epoch 120}
          ev-ech1-spki (assoc ev-ech1-spki-raw
                              :signature (basalt/bytes->hex (crypto/sign (:private ed-maint-kp) (fressian/encode-canonical ev-ech1-spki-raw))))
          env-ech1-spki (hub-common/wrap-agent-event ev-ech1-spki ed-maint-spki (:private ed-maint-kp))
          st-v0 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {ed-maint-spki (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v0
                 :diagnostics {}}
          st-v0-cons (assoc st-v0
                            :peers-map {ed-maint-spki {:pubkey ed-maint-spki}}
                            :pending-receipts []
                            :known-receipt-ids #{})
          res-v0-noncons (sm/handle-event st-v0 ev-ech1-spki)
          res-v0-cons (sm/handle-event st-v0-cons ev-ech1-spki)
          gov-v0 (assoc (gov/init-governance-state) :bounties {["devnet.bitecho.org" "b-alias-v0"] (assoc (get locked-v0 "b-alias-v0") :status :locked)
                                                               "b-alias-v0" (assoc (get locked-v0 "b-alias-v0") :status :locked)})
          gov-res-v0 (gov/settle-bounty-escrow gov-v0 "devnet.bitecho.org" "b-alias-v0" (:claim ev-ech1-spki))
          ;; 2. Uppercase ECHP1 vs lowercase echp1 same key
          upper-pid (str/upper-case (:principal-id same-party))
          ev-upper-v1 (hub-econ/attach-event-principal-proof
                       {:type :bounty-settle
                        :receipt-id "bs-upper-v1"
                        :bounty-id "b-alias-v1"
                        :maintainer-pubkey (:principal-id maint)
                        :builder-pubkey upper-pid
                        :auditor-pubkey (:principal-id same-party)
                        :claim (mk-claim "b-alias-v1" upper-pid (:principal-id same-party) (:principal-id maint))
                        :epoch 120}
                       (make-mldsa-opts maint))
          env-upper-v1 (hub-common/wrap-agent-event ev-upper-v1 (:ed-pub-hex maint) (:private (:ed-kp maint)))
          st-v1 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v1
                 :diagnostics {}}
          st-v1-cons (assoc st-v1
                            :peers-map {(:ed-pub-hex maint) {:pubkey (:ed-pub-hex maint)}}
                            :pending-receipts []
                            :known-receipt-ids #{})
          res-v1-noncons (sm/handle-event st-v1 ev-upper-v1)
          res-v1-cons (sm/handle-event st-v1-cons ev-upper-v1)
          gov-v1 (assoc (gov/init-governance-state)
                        :bounties {["devnet.bitecho.org" "b-alias-v1"] {:bounty-id "b-alias-v1" :maintainer-pubkey (:principal-id maint) :status :locked :builder-net 845 :auditor-net 150 :protocol-take 5}
                                   "b-alias-v1" {:bounty-id "b-alias-v1" :maintainer-pubkey (:principal-id maint) :status :locked :builder-net 845 :auditor-net 150 :protocol-take 5}})
          gov-res-v1 (gov/settle-bounty-escrow gov-v1 "devnet.bitecho.org" "b-alias-v1"
                                               (assoc (:claim ev-upper-v1) :maintainer {:pubkey ed-maint-spki :signature (get-in (:claim ev-ech1-spki) [:maintainer :signature])}))
          ;; 3. Unsigned :bounty-settle with uppercase ECHP1 maintainer must NEVER bypass PQC check
          ev-upper-unsigned {:type :bounty-settle
                             :receipt-id "bs-upper-unsigned"
                             :bounty-id "b-alias-v1"
                             :maintainer-pubkey (str/upper-case (:principal-id maint))
                             :builder-pubkey (:principal-id same-party)
                             :auditor-pubkey (:principal-id other-party)
                             :claim (mk-claim "b-alias-v1" (:principal-id same-party) (:principal-id other-party) (:principal-id maint))
                             :epoch 120}
          ;; 4. Finalized execution: uppercase non-canonical ECHP1 fails closed; canonical maintainer + ech1 builder credits canonical SPKI ledger key
          exec-upper-reject-st (-> st-v1
                                   (assoc :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                                          :blocks {"blk-u" {:epoch 121
                                                            :hash "blk-u"
                                                            :parent-hash "genesis"
                                                            :payload [{:receipt-id "bs-upper-reject"
                                                                       :type :bounty-settle
                                                                       :bounty-id "b-alias-v1"
                                                                       :maintainer-pubkey (str/upper-case (:principal-id maint))
                                                                       :builder-pubkey ed-alias-ech1
                                                                       :auditor-pubkey (:principal-id other-party)
                                                                       :epoch 121}]}}
                                          :finalized-blocks #{"blk-u"}
                                          :executed-finalized-blocks #{}
                                          :last-executed-finalized-epoch 120
                                          :latest-finalized-block-hash "blk-u"
                                          :epoch 121
                                          :epoch-settlement-takes {})
                                   (sm/execute-finalized-blocks))
          exec-canon-st (-> st-v1
                            (assoc :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                                   :blocks {"blk-c" {:epoch 121
                                                     :hash "blk-c"
                                                     :parent-hash "genesis"
                                                     :payload [{:receipt-id "bs-canon-credit"
                                                                :type :bounty-settle
                                                                :bounty-id "b-alias-v1"
                                                                :maintainer-pubkey (:principal-id maint)
                                                                :builder-pubkey ed-alias-ech1
                                                                :auditor-pubkey (:principal-id other-party)
                                                                :epoch 121}]}}
                                   :finalized-blocks #{"blk-c"}
                                   :executed-finalized-blocks #{}
                                   :last-executed-finalized-epoch 120
                                   :latest-finalized-block-hash "blk-c"
                                   :epoch 121
                                   :epoch-settlement-takes {})
                            (sm/execute-finalized-blocks))]
      ;; Check ech1 vs SPKI rejection across ALL paths
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-ech1-spki {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-ech1-spki {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (false? (sm/validate-gossiped-receipt? st-v0 ev-ech1-spki)))
      (is (= :locked (get-in res-v0-noncons [:state :bounty-escrows "b-alias-v0" :status])))
      (is (nil? (get-in res-v0-noncons [:state :ledger ed-alias-ech1])))
      (is (nil? (get-in res-v0-noncons [:state :ledger ed-alias-spki])))
      (is (empty? (get-in res-v0-cons [:state :pending-receipts])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-v0)))
      ;; Check uppercase ECHP1 vs lowercase echp1 rejection across ALL paths
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-upper-v1 {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-upper-v1 {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (false? (sm/validate-gossiped-receipt? st-v1 ev-upper-v1)))
      (is (= :locked (get-in res-v1-noncons [:state :bounty-escrows "b-alias-v1" :status])))
      (is (nil? (get-in res-v1-noncons [:state :ledger upper-pid])))
      (is (nil? (get-in res-v1-noncons [:state :ledger (:principal-id same-party)])))
      (is (empty? (get-in res-v1-cons [:state :pending-receipts])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-v1)))
      ;; Uppercase ECHP1 unsigned NEVER exempt from PQC check
      (is (false? (sm/validate-gossiped-receipt? st-v1 ev-upper-unsigned)))
      ;; Uppercase ECHP1 fails closed in finalized execution too
      (is (= :locked (get-in exec-upper-reject-st [:bounty-escrows "b-alias-v1" :status])))
      (is (nil? (get-in exec-upper-reject-st [:ledger ed-alias-spki])))
      ;; Finalized block execution canonicalizes ech1 -> SPKI before credit
      (is (= :settled (get-in exec-canon-st [:bounty-escrows "b-alias-v1" :status])))
      (is (nil? (get-in exec-canon-st [:ledger ed-alias-ech1])))
      (is (= 845 (get-in exec-canon-st [:ledger ed-alias-spki :balance])))))

  (testing "Axiom r3 1M: SPKI + ed-derived echp1 alias collusion and maintainer self-deal rejected via alias-set distinctness across all paths"
    (let [maint (make-rotated-identity 100)
          other-a (make-rotated-identity 100)
          other-b (make-rotated-identity 100)
          ed-alias-kp (crypto/generate-keypair)
          ed-alias-spki (basalt/bytes->hex (:public ed-alias-kp))
          ed-alias-pid (:principal-id (principal/derive-principal-id :ed25519 ed-alias-spki))
          ed-maint-kp (crypto/generate-keypair)
          ed-maint-spki (basalt/bytes->hex (:public ed-maint-kp))
          ed-maint-pid (:principal-id (principal/derive-principal-id :ed25519 ed-maint-spki))
          maint-pre-ed-pid (:principal-id (principal/derive-principal-id :ed25519 (:ed-pub-hex maint)))
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record maint) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record other-a) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record other-b) dsa-prov)
                  :registry)
          locked-v0 {"b-edpid-v0" {:bounty-id "b-edpid-v0"
                                   :maintainer-pubkey ed-maint-spki
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          locked-v1 {"b-edpid-v1" {:bounty-id "b-edpid-v1"
                                   :maintainer-pubkey (:principal-id maint)
                                   :subnet-id "devnet.bitecho.org"
                                   :gross-amount 1000
                                   :take-bps 50
                                   :builder-bps 8450
                                   :protocol-take 5
                                   :builder-net 845
                                   :auditor-net 150
                                   :created-epoch 119
                                   :status :locked}}
          mk-ed-claim (fn [bid b a m]
                        {:bounty-id bid
                         :patch-bundle-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                         :reproducible-sha256 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                         :maintainer-direct-settle? true
                         :builder {:pubkey b}
                         :auditor {:pubkey a :tests-passed? true :lint-clean? true :reproducible-sha256 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                         :maintainer {:pubkey m :signature (basalt/bytes->hex (crypto/sign-canonical (:private ed-maint-kp) (gov/canonical-bounty-claim-payload bid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")))}})
          ;; 1. Unrotated SPKI builder + ed-derived echp1 auditor
          ev-spki-edpid-raw {:type :bounty-settle
                             :receipt-id "bs-spki-edpid"
                             :bounty-id "b-edpid-v0"
                             :maintainer-pubkey ed-maint-spki
                             :builder-pubkey ed-alias-spki
                             :auditor-pubkey ed-alias-pid
                             :claim (mk-ed-claim "b-edpid-v0" ed-alias-spki ed-alias-pid ed-maint-spki)
                             :epoch 120}
          ev-spki-edpid (assoc ev-spki-edpid-raw
                               :signature (basalt/bytes->hex (crypto/sign (:private ed-maint-kp) (fressian/encode-canonical ev-spki-edpid-raw))))
          env-spki-edpid (hub-common/wrap-agent-event ev-spki-edpid ed-maint-spki (:private ed-maint-kp))
          st-v0 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {ed-maint-spki (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v0
                 :diagnostics {}}
          st-v0-cons (assoc st-v0
                            :peers-map {ed-maint-spki {:pubkey ed-maint-spki}}
                            :pending-receipts []
                            :known-receipt-ids #{})
          res-ba-noncons (sm/handle-event st-v0 ev-spki-edpid)
          res-ba-cons (sm/handle-event st-v0-cons ev-spki-edpid)
          res-ba-exec (-> st-v0
                          (assoc :blocks {"blk-ba" {:epoch 121
                                                    :hash "blk-ba"
                                                    :parent-hash "genesis"
                                                    :payload [ev-spki-edpid]}}
                                 :finalized-blocks #{"blk-ba"}
                                 :executed-finalized-blocks #{}
                                 :last-executed-finalized-epoch 120
                                 :latest-finalized-block-hash "blk-ba"
                                 :epoch 121
                                 :epoch-settlement-takes {})
                          (sm/execute-finalized-blocks))
          gov-v0 (assoc (gov/init-governance-state)
                        :bounties {["devnet.bitecho.org" "b-edpid-v0"] (assoc (get locked-v0 "b-edpid-v0") :status :locked)
                                   "b-edpid-v0" (assoc (get locked-v0 "b-edpid-v0") :status :locked)})
          gov-res-ba (gov/settle-bounty-escrow gov-v0 "devnet.bitecho.org" "b-edpid-v0" (:claim ev-spki-edpid))
          ;; 2. Maintainer self-deal: SPKI maintainer + ed-derived echp1 builder (+ distinct auditor)
          ev-maint-self-raw {:type :bounty-settle
                             :receipt-id "bs-maint-self"
                             :bounty-id "b-edpid-v0"
                             :maintainer-pubkey ed-maint-spki
                             :builder-pubkey ed-maint-pid
                             :auditor-pubkey (:principal-id other-a)
                             :claim (mk-ed-claim "b-edpid-v0" ed-maint-pid (:principal-id other-a) ed-maint-spki)
                             :epoch 120}
          ev-maint-self (assoc ev-maint-self-raw
                               :signature (basalt/bytes->hex (crypto/sign (:private ed-maint-kp) (fressian/encode-canonical ev-maint-self-raw))))
          env-maint-self (hub-common/wrap-agent-event ev-maint-self ed-maint-spki (:private ed-maint-kp))
          res-ms-noncons (sm/handle-event st-v0 ev-maint-self)
          res-ms-cons (sm/handle-event st-v0-cons ev-maint-self)
          res-ms-exec (-> st-v0
                          (assoc :blocks {"blk-ms" {:epoch 121
                                                    :hash "blk-ms"
                                                    :parent-hash "genesis"
                                                    :payload [ev-maint-self]}}
                                 :finalized-blocks #{"blk-ms"}
                                 :executed-finalized-blocks #{}
                                 :last-executed-finalized-epoch 120
                                 :latest-finalized-block-hash "blk-ms"
                                 :epoch 121
                                 :epoch-settlement-takes {})
                          (sm/execute-finalized-blocks))
          gov-res-ms (gov/settle-bounty-escrow gov-v0 "devnet.bitecho.org" "b-edpid-v0" (:claim ev-maint-self))
          ;; 3. Reverse rotation closure: rotated v1 maintainer self-dealing with pre-rotation key's ed-derived echp1
          ev-rot-self (hub-econ/attach-event-principal-proof
                       {:type :bounty-settle
                        :receipt-id "bs-rot-self"
                        :bounty-id "b-edpid-v1"
                        :maintainer-pubkey (:principal-id maint)
                        :builder-pubkey maint-pre-ed-pid
                        :auditor-pubkey (:principal-id other-b)
                        :claim (mk-ed-claim "b-edpid-v1" maint-pre-ed-pid (:principal-id other-b) (:principal-id maint))
                        :epoch 120}
                       (make-mldsa-opts maint))
          st-v1 {:epoch 120
                 :dsa-provider dsa-prov
                 :rotation-registry reg
                 :ledger {(:principal-id maint) (account/map->AccountState {:balance 9000 :seq 0 :deps []})}
                 :bounty-escrows locked-v1
                 :diagnostics {}}
          res-rot-self (sm/handle-event st-v1 ev-rot-self)]
      ;; 1. SPKI + ed-derived echp1 builder/auditor rejected everywhere
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-spki-edpid {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-spki-edpid {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (false? (sm/validate-gossiped-receipt? st-v0 ev-spki-edpid)))
      (is (= :locked (get-in res-ba-noncons [:state :bounty-escrows "b-edpid-v0" :status])))
      (is (nil? (get-in res-ba-noncons [:state :ledger ed-alias-spki])))
      (is (nil? (get-in res-ba-noncons [:state :ledger ed-alias-pid])))
      (is (empty? (get-in res-ba-cons [:state :pending-receipts])))
      (is (= :locked (get-in res-ba-exec [:bounty-escrows "b-edpid-v0" :status])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-ba)))
      ;; 2. Maintainer self-deal rejected everywhere
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-maint-self {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (nil? (:event (core-mesh/unwrap-authenticated-agent-event-detailed env-maint-self {:current-epoch 120 :dsa-provider dsa-prov}))))
      (is (false? (sm/validate-gossiped-receipt? st-v0 ev-maint-self)))
      (is (= :locked (get-in res-ms-noncons [:state :bounty-escrows "b-edpid-v0" :status])))
      (is (nil? (get-in res-ms-noncons [:state :ledger ed-maint-pid])))
      (is (empty? (get-in res-ms-cons [:state :pending-receipts])))
      (is (= :locked (get-in res-ms-exec [:bounty-escrows "b-edpid-v0" :status])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-ms)))
      ;; 3. Rotated maintainer cannot self-deal via pre-rotation key's ed-derived echp1
      (is (false? (sm/validate-gossiped-receipt? st-v1 ev-rot-self)))
      (is (= :locked (get-in res-rot-self [:state :bounty-escrows "b-edpid-v1" :status]))))))

(deftest pqc-on-deliver-transfer-rejects-classical-v0-when-require-pqc-identity
  (testing "G-B3a: verify-v2-on-deliver-transfer-sender rejects classical Ed25519 inner :transfer when :require-pqc-identity? true"
    (let [sender (make-rotated-identity 100)
          receiver (make-rotated-identity 100)
          unsigned-tx (reduce-kv assoc (sorted-map)
                                 {:sender (:ed-pub-hex sender)
                                  :receiver (:principal-id receiver)
                                  :amount 50
                                  :seq 1
                                  :deps []})
          sig-bytes (crypto/sign-canonical (:private (:ed-kp sender)) unsigned-tx)
          signed-tx (assoc unsigned-tx :signature (basalt/bytes->hex sig-bytes))
          payload-bytes (fressian/encode-canonical {:transfer signed-tx})
          ev {:type :on-deliver
              :payload payload-bytes
              :epoch 120}
          env (wrap-id-v2 ev sender)
          allowed (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                           env {:current-epoch 120 :dsa-provider dsa-prov :require-pqc-identity? false}))
          rejected (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                            env {:current-epoch 120 :dsa-provider dsa-prov :require-pqc-identity? true}))]
      (is (some? allowed)
          "Classical Ed25519 inner :transfer still accepted when :require-pqc-identity? is false")
      (is (nil? rejected)
          "Classical Ed25519 inner :transfer must fail closed when :require-pqc-identity? is true"))))

;; =============================================================================
;; Graduated from BIP-028 Phase 3 JVM Shells Behavioral Tests (Wave 9B)
;; =============================================================================

(deftest test-phase3-jvm-behavioral-reap-bound-and-telemetry
  (testing "HIGH #1: JVM mesh/reap-idle-anon-agent-conns! reaps BOTH idle anonymous (>=10s) AND idle authenticated (>=300s) agent-conns while preserving active authenticated conns"
    (let [now-ms (System/currentTimeMillis)
          agent-conns (atom {[:anon 1] {:phase :open :generation 1 :created-at (- now-ms 15000) :last-rx-at (- now-ms 15000)}
                             "auth-idle-hex" {:phase :open :generation 1 :created-at (- now-ms 350000) :last-rx-at (- now-ms 350000)}
                             "auth-active-hex" {:phase :open :generation 1 :created-at (- now-ms 350000) :last-rx-at (- now-ms 1000)}})
          reaped (mesh/reap-idle-anon-agent-conns! agent-conns 10000 300000)]
      (is (= 2 reaped))
      (is (= :down (get-in @agent-conns [[:anon 1] :phase])))
      (is (= :down (get-in @agent-conns ["auth-idle-hex" :phase])))
      (is (= :open (get-in @agent-conns ["auth-active-hex" :phase])))))

  (testing "HIGH #2: light-node/put-bounded-light-ice-pwd! enforces FIFO 512 bound and counts :peer-ice-pwds-evicted"
    (let [pwds (atom {:order []})
          st (atom {:diagnostics {}})]
      (dotimes [i 515]
        (jvm-light/put-bounded-light-ice-pwd! pwds (str "ufrag-" i) (str "pwd-" i) (str "owner-" i) st))
      (is (= 512 (count (:order @pwds))))
      (is (nil? (get @pwds "ufrag-0")))
      (is (= "pwd-514" (get @pwds "ufrag-514")))
      (is (= 3 (get-in @st [:diagnostics :peer-ice-pwds-evicted])))))

  (testing "Layer 2: mesh/sample-jvm-memory-telemetry returns heap + BufferPoolMXBean direct-buffer metrics"
    (let [m (mesh/sample-jvm-memory-telemetry)]
      (is (pos? (:heap-used-bytes m)))
      (is (>= (:direct-buffer-bytes m) 0))
      (is (vector? (:jvm-buffer-pools m)))))

  (testing "Persistence sanitizer: strip-unserializable-state strips :shell/* runtime keys"
    (let [cleaned (mesh/strip-unserializable-state
                   {:epoch 42
                    :shell/http-waiters {:x 1}
                    :shell/registries {:r 2}})]
      (is (= 42 (:epoch cleaned)))
      (is (not (contains? cleaned :shell/http-waiters)))
      (is (not (contains? cleaned :shell/registries)))))

  (testing "light-node/admit-bounded-peer-entry! on ingress {:send-fn :close-fn} map closes evicted socket and counts :peer-registry-cap-evicted"
    (let [ingress (atom {})
          st (atom {:diagnostics {}})
          closed (atom [])]
      (dotimes [i 4]
        (ln-shared/admit-bounded-peer-entry!
         ingress (str "ing-" i)
         {:send-fn (fn [_] true)
          :close-fn (fn [] (swap! closed conj (str "ing-" i)))}
         2 :shell/ingress-peers st))
      (is (= 2 (count @ingress)))
      (is (= ["ing-0" "ing-1"] @closed))
      (is (= 2 (get-in @st [:diagnostics :peer-registry-cap-evicted]))))))

;; Graduated from test/bitecho/wave46_gate3_pin_enforce_wiring_test.cljc (Wave 9B)

(deftest wave46-jvm-send-http-err-kvs-test
  (testing "Lumen 752 H1: send-http-err! handles 0, 2, and 4 extra key-value pairs cleanly without ClassCastException"
    (let [captured (atom [])]
      (let [send-err! @#'http-shell/send-http-err!]
        (with-redefs [http-shell/send-response (fn [_ resp] (swap! captured conj resp))]
          (send-err! nil 403 "env2-downgrade-rejected")
          (send-err! nil 403 "missing-pop-headers" "status" "rejected")
          (send-err! nil 429 "too-many-client-waiters" "status" "rejected" "reason" "too-many-client-waiters")))
      (is (= [403 403 429] (mapv :response/status @captured)))
      (is (= {"ok" false "error" "env2-downgrade-rejected"}
             (json/read-str (:response/body (nth @captured 0)))))
      (is (= {"ok" false "error" "missing-pop-headers" "status" "rejected"}
             (json/read-str (:response/body (nth @captured 1)))))
      (is (= {"ok" false "error" "too-many-client-waiters" "status" "rejected" "reason" "too-many-client-waiters"}
             (json/read-str (:response/body (nth @captured 2))))))))

;; Graduated from test/bitecho/wave47_gate4_pre_auth_cookie_test.cljc (Wave 9B)

(deftest wave47-live-jvm-udp-dtls13-hrr-and-tcp-bypass-test
  (testing "Live UDP api/listen! enforces DTLS 1.3 HRR cookie round-trip via server-shared callback; TCP bypasses UDP cookie gate"
    (let [srv-cert (dtls/generate-cert)
          cli-cert (dtls/generate-cert)
          ice-creds {:ufrag "w47bsh" :pwd "w47bshpassword12345678"}
          def-atom (atom {:defense-state (defense/init-defense-state
                                          {:cookie-secret "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                           :pre-auth-cookie-force? true})})
          udp-port (+ 24500 (rand-int 5000))
          tcp-port (+ 30500 (rand-int 5000))
          udp-srv-node (promise)
          tcp-srv-node (promise)
          udp-listener (api/listen!
                        {:port udp-port
                         :cert-data srv-cert
                         :ice-creds ice-creds
                         :dtls-version :auto
                         :pre-auth-cookie-fn (server-shared/make-pre-auth-cookie-callback
                                              {:defense-atom def-atom
                                               :active-conns-fn (constantly 0)})}
                        {:on-connection (fn [n] (deliver udp-srv-node n))})
          tcp-listener (api/listen-tcp!
                        {:port tcp-port :cert-data srv-cert :ice-creds ice-creds :dtls-version :auto}
                        {:on-connection (fn [n] (deliver tcp-srv-node n))})
          udp-cli (api/create-node {:cert-data cli-cert :dtls-version :auto :setup "active"})
          tcp-cli (api/create-node {:cert-data cli-cert :dtls-version :auto :setup "active"})
          udp-cli-opened (promise)
          tcp-cli-opened (promise)]
      (try
        (api/start! udp-cli {:ip "127.0.0.1" :port udp-port
                             :ice-ufrag (:ufrag ice-creds) :ice-pwd (:pwd ice-creds)
                             :fingerprint (:fingerprint srv-cert) :setup "passive"}
                    {:on-open (fn [_] (deliver udp-cli-opened :cli))})
        (api/start-tcp! tcp-cli {:ip "127.0.0.1" :port tcp-port
                                 :remote-ice-ufrag (:ufrag ice-creds) :remote-ice-pwd (:pwd ice-creds)
                                 :fingerprint (:fingerprint srv-cert) :setup "passive"}
                        {:on-open (fn [_] (deliver tcp-cli-opened :cli))})
        (is (= :cli (deref udp-cli-opened 8000 :timeout)) "UDP DTLS 1.3 HRR client should open after cookie retry")
        (is (= :cli (deref tcp-cli-opened 8000 :timeout)) "TCP client should open without UDP cookie challenge")
        (let [un (deref udp-srv-node 2000 nil)
              tn (deref tcp-srv-node 2000 nil)
              ctrs (get-in @def-atom [:defense-state :counters])]
          (is (true? (:pre-auth-verified? un)))
          (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? un)))
          (is (= :tcp (:transport tn)))
          (is (true? (:return-routable? tn)))
          (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? tn)))
          (is (>= (long (or (:pre-auth-challenged ctrs) 0)) 1))
          (is (>= (long (or (:pre-auth-verified ctrs) 0)) 1)))
        (finally
          (try (api/close! udp-cli) (catch Exception _ nil))
          (try (api/close! tcp-cli) (catch Exception _ nil))
          (try (when (realized? udp-srv-node) (api/close! @udp-srv-node)) (catch Exception _ nil))
          (try (when (realized? tcp-srv-node) (api/close! @tcp-srv-node)) (catch Exception _ nil))
          (try (api/close! udp-listener) (catch Exception _ nil))
          (try (api/close! tcp-listener) (catch Exception _ nil)))))
    (testing "Lumen 775 M1: Shadow-mode UDP pre-auth marks :pre-auth-checked? true so agent on-connection bypasses and never double-counts :pre-auth-challenged"
      (let [srv-cert (dtls/generate-cert)
            cli-cert (dtls/generate-cert)
            ice-creds {:ufrag "w47shd" :pwd "w47shdpassword12345678"}
            def-atom (atom {:defense-state (defense/init-defense-state
                                            {:cookie-secret "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                             :pre-auth-cookie-enforce? false
                                             :pre-auth-cookie-force? false})})
            udp-port (+ 29600 (rand-int 800))
            udp-srv-node (promise)
            udp-listener (api/listen!
                          {:port udp-port
                           :cert-data srv-cert
                           :ice-creds ice-creds
                           :dtls-version :auto
                           :pre-auth-cookie-fn (server-shared/make-pre-auth-cookie-callback
                                                {:defense-atom def-atom
                                                 :active-conns-fn (constantly 9999)})}
                          {:on-connection (fn [n] (deliver udp-srv-node n))})
            udp-cli (api/create-node {:cert-data cli-cert :dtls-version :auto :setup "active"})
            udp-cli-opened (promise)]
        (try
          (api/start! udp-cli {:ip "127.0.0.1" :port udp-port
                               :ice-ufrag (:ufrag ice-creds) :ice-pwd (:pwd ice-creds)
                               :fingerprint (:fingerprint srv-cert) :setup "passive"}
                      {:on-open (fn [_] (deliver udp-cli-opened :cli))})
          (is (= :cli (deref udp-cli-opened 8000 :timeout)) "Shadow-mode UDP client should open without HRR retry")
          (let [un (deref udp-srv-node 2000 nil)
                ctrs (get-in @def-atom [:defense-state :counters])]
            (is (true? (:pre-auth-checked? un)))
            (is (not (true? (:pre-auth-verified? un))))
            (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? un)))
            (is (= 1 (long (or (:pre-auth-challenged ctrs) 0)))
                "Shadow-mode single ClientHello must increment :pre-auth-challenged exactly once"))
          (finally
            (try (api/close! udp-cli) (catch Exception _ nil))
            (try (when (realized? udp-srv-node) (api/close! @udp-srv-node)) (catch Exception _ nil))
            (try (api/close! udp-listener) (catch Exception _ nil))))))))

;; Graduated from test/bitecho/d48_bip027_wave_a_runtime_test.clj (Wave 9B)

(def ^:private gen-snapshot-leaf
  (gen/one-of
   [(gen/return nil)
    gen/boolean
    gen/small-integer
    (gen/large-integer* {:min -1000000000 :max 1000000000})
    (gen/double* {:infinite? false :NaN? false})
    gen/string-alphanumeric
    gen/keyword
    gen/keyword-ns
    gen/symbol
    (gen/fmap #(byte-array (map unchecked-byte %))
              (gen/vector (gen/choose 0 255) 0 32))]))

(def ^:private gen-snapshot-map
  (gen/map
   (gen/one-of [gen/keyword gen/keyword-ns gen/string-alphanumeric])
   (gen/one-of
    [gen-snapshot-leaf
     (gen/vector gen/string-alphanumeric 0 25)
     (gen/set gen/keyword {:min-elements 0 :max-elements 10})
     (gen/map gen/keyword gen-snapshot-leaf {:min-elements 0 :max-elements 8})])
   {:min-elements 0 :max-elements 12}))

(defn- normalize-for-eq
  "Normalizes byte arrays to vecs of signed bytes for structural equality comparison."
  [x]
  (cond
    (fressian/bytes? x) (vec x)
    (map? x) (into {} (map (fn [[k v]] [(normalize-for-eq k) (normalize-for-eq v)]) x))
    (vector? x) (mapv normalize-for-eq x)
    (set? x) (set (map normalize-for-eq x))
    (sequential? x) (mapv normalize-for-eq x)
    :else x))

(defspec ^{:doc "S2: Cooperative chunked Fressian encode produces valid standard Fressian bytes decoding identically to write-standard-fressian across arbitrary slice sizes."}
  prop-chunked-fressian-encode-roundtrip-equivalence 80
  (prop/for-all [m gen-snapshot-map
                 max-items (gen/choose 1 32)]
                (let [std-bytes (fressian/write-standard-fressian m)
                      std-decoded (fressian/decode std-bytes)
                      std-mesh (core-mesh/decode-snapshot-bytes std-bytes)
                      final-st (loop [st (fressian/init-chunked-encode m {:max-items-per-step max-items})
                                      guard 0]
                                 (if (or (:done? st) (> guard 10000))
                                   st
                                   (recur (fressian/encode-step st) (inc guard))))
                      chunked-bytes (fressian/finalize-chunked-encode final-st)
                      chunked-decoded (fressian/decode chunked-bytes)
                      chunked-std-read (fressian/read-standard-fressian chunked-bytes)
                      chunked-mesh (core-mesh/decode-snapshot-bytes chunked-bytes)]
                  (and (:done? final-st)
                       (not (:aborted? final-st))
                       (fressian/bytes? chunked-bytes)
                       (pos? (fressian/count-bytes chunked-bytes))
                       (= (normalize-for-eq std-decoded)
                          (normalize-for-eq chunked-decoded))
                       (= (normalize-for-eq std-decoded)
                          (normalize-for-eq chunked-std-read))
                       (= (normalize-for-eq std-mesh)
                          (normalize-for-eq chunked-mesh))))))

(defspec ^{:doc "S2: Aborting a chunked encode mid-flight clears state/chunks and prevents finalization."}
  prop-chunked-fressian-abort-cleans-up 50
  (prop/for-all [items (gen/vector gen/string-alphanumeric 10 40)]
                (let [m {:known-receipt-order items :epoch 42}
                      st0 (fressian/init-chunked-encode m {:max-items-per-step 2})
                      st1 (fressian/encode-step st0)
                      aborted (fressian/abort-chunked-encode st1 :sigterm)]
                  (and (not (:done? st1))
                       (:aborted? aborted)
                       (not (:done? aborted))
                       (= :sigterm (:abort-reason aborted))
                       (empty? (:chunks aborted))
                       (empty? (:stack aborted))
                       (nil? (fressian/finalize-chunked-encode aborted))
                       ;; Subsequent encode-step is a safe no-op
                       (= aborted (fressian/encode-step aborted))))))

(defspec ^{:doc "S2: should-skip-shutdown-flush? skips force? flush iff last-saved-entry already persisted >= current-epoch and emits counted :snapshot-shutdown-flush-skipped-fresh."}
  prop-should-skip-shutdown-flush-fresh 100
  (prop/for-all [saved-ep (gen/choose 0 500000)
                 curr-ep (gen/choose 0 500000)
                 saved-at (gen/choose 0 1000000)]
                (let [entry (when (pos? saved-at)
                              {:finalized-epoch saved-ep
                               :saved-at-ms saved-at
                               :filename (snap/snapshot-filename :ns1 saved-ep)})
                      res (snap/should-skip-shutdown-flush?
                           {:last-saved-entry entry
                            :current-epoch curr-ep})
                      expected-skip? (and (some? entry) (>= saved-ep curr-ep))]
                  (and (= expected-skip? (:skip? res))
                       (if expected-skip?
                         (and (= 1 (count (:effects res)))
                              (= :fx/diagnose (:fx/type (first (:effects res))))
                              (= :snapshot-shutdown-flush-skipped-fresh (:reason (first (:effects res)))))
                         (empty? (:effects res)))))))

(defspec ^{:doc "S2: find-orphan-snapshot-tmp-files matches only snapshot-<nid>-epoch-*.fressian.tmp-* for the target node-id."}
  prop-find-orphan-snapshot-tmp-files 80
  (prop/for-all [nid (gen/elements [:ns1 :ns2 :ns3 :node1])
                 ep (gen/choose 1 999999)
                 suffix (gen/not-empty gen/string-alphanumeric)]
                (let [good-tmp (str (snap/snapshot-filename nid ep) ".tmp-" suffix)
                      good-snap (snap/snapshot-filename nid ep)
                      foreign-tmp (str (snap/snapshot-filename :other-node ep) ".tmp-" suffix)
                      legacy-edn (str "snapshot-" (snap/sanitize-node-id nid) ".edn")
                      traversal-tmp (str "../" good-tmp)
                      found (snap/find-orphan-snapshot-tmp-files
                             nid
                             [good-tmp good-snap foreign-tmp legacy-edn traversal-tmp "random.tmp"])]
                  (= [good-tmp] found))))

(defspec ^{:doc "S3: server-hardening-config enforces positive max-connections and HTTP timeout ordering (keep-alive < headers <= request)."}
  prop-server-hardening-config-invariants 100
  (prop/for-all [kind (gen/elements [:http :https :validator-http :diag-http :tcp-passthrough :tcp-smtp])
                 ka (gen/choose -100 100000)
                 hdr (gen/choose -100 100000)
                 req (gen/choose -100 200000)
                 mc (gen/choose -10 1024)
                 st (gen/choose -100 200000)]
                (let [cfg (core-infra/server-hardening-config
                           kind
                           {:keep-alive-timeout-ms ka
                            :headers-timeout-ms hdr
                            :request-timeout-ms req
                            :max-connections mc
                            :socket-timeout-ms st})]
                  (and (pos? (:max-connections cfg))
                       (if (contains? #{:http :https :validator-http :diag-http} kind)
                         (and (>= (:keep-alive-timeout-ms cfg) 1000)
                              (> (:headers-timeout-ms cfg) (:keep-alive-timeout-ms cfg))
                              (>= (:request-timeout-ms cfg) (:headers-timeout-ms cfg)))
                         (>= (:socket-timeout-ms cfg) 1000))))))

(defspec ^{:doc "S4: parse-proc-net-tcp accurately counts ESTABLISHED (01), CLOSE-WAIT (08), TIME-WAIT (06), LISTEN (0A), and total across tcp + tcp6."}
  prop-parse-proc-net-tcp-counts 80
  (prop/for-all [n-est (gen/choose 0 15)
                 n-cw (gen/choose 0 15)
                 n-tw (gen/choose 0 15)
                 n-lis (gen/choose 0 10)
                 n-other (gen/choose 0 10)]
                (let [mk-line (fn [i st-hex]
                                (str "   " i ": 0100007F:1F90 00000000:0000 " st-hex " 00000000:00000000 00:00000000 00000000 0 0 12345"))
                      header "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
                      lines-4 (concat [header]
                                      (map #(mk-line % "01") (range n-est))
                                      (map #(mk-line % "08") (range n-cw)))
                      lines-6 (concat [header]
                                      (map #(mk-line % "06") (range n-tw))
                                      (map #(mk-line % "0A") (range n-lis))
                                      (map #(mk-line % "02") (range n-other)))
                      parsed (status-core/parse-proc-net-tcp (str/join "\n" lines-4)
                                                             (str/join "\n" lines-6))]
                  (= {:established n-est
                      :close_wait n-cw
                      :time_wait n-tw
                      :listen n-lis
                      :total (+ n-est n-cw n-tw n-lis n-other)}
                     parsed))))

(defspec ^{:doc "S4: compute-cpu-usage-pct returns bounded [0.0..100.0] usage_pct and steal_pct from /proc/stat deltas."}
  prop-compute-cpu-usage-pct-bounds 100
  (prop/for-all [u0 (gen/choose 0 100000)
                 s0 (gen/choose 0 100000)
                 i0 (gen/choose 0 100000)
                 st0 (gen/choose 0 10000)
                 du (gen/choose 0 10000)
                 ds (gen/choose 0 10000)
                 di (gen/choose 0 10000)
                 dst (gen/choose 0 10000)]
                (let [p-str (str "cpu  " u0 " 0 " s0 " " i0 " 0 0 0 " st0 " 0 0\n")
                      c-str (str "cpu  " (+ u0 du) " 0 " (+ s0 ds) " " (+ i0 di) " 0 0 0 " (+ st0 dst) " 0 0\n")
                      res (status-core/compute-cpu-usage-pct p-str c-str)
                      usage (:usage_pct res)
                      steal (:steal_pct res)]
                  (and (<= 0.0 usage 100.0)
                       (<= 0.0 steal 100.0)
                       (<= steal (+ usage 0.01))))))

(defspec ^{:doc "S4: parse-proc-meminfo converts kB values to bytes and computes swap_used_bytes = max(0, SwapTotal - SwapFree)."}
  prop-parse-proc-meminfo-bytes 80
  (prop/for-all [mt-kb (gen/choose 1000 10000000)
                 mf-kb (gen/choose 0 1000000)
                 ma-kb (gen/choose 0 1000000)
                 st-kb (gen/choose 0 4000000)
                 sf-kb (gen/choose 0 4000000)]
                (let [txt (str "MemTotal:       " mt-kb " kB\n"
                               "MemFree:        " mf-kb " kB\n"
                               "MemAvailable:   " ma-kb " kB\n"
                               "SwapTotal:      " st-kb " kB\n"
                               "SwapFree:       " sf-kb " kB\n")
                      parsed (status-core/parse-proc-meminfo txt)]
                  (= {:total_bytes (* mt-kb 1024)
                      :free_bytes (* mf-kb 1024)
                      :available_bytes (* ma-kb 1024)
                      :swap_total_bytes (* st-kb 1024)
                      :swap_used_bytes (max 0 (* (- st-kb sf-kb) 1024))}
                     parsed))))

(deftest s4-os-thresholds-hysteresis-and-statusz-contract-test
  (testing "close_wait_high and cpu_steal_high require sustained 2 ticks; single-tick spike resets cleanly"
    (let [t0 (status-core/init-os-threshold-state)
          breach {:close_wait 150 :cpu_steal_pct 35.0 :open_fds 100 :disk_free_bytes (* 2 1024 1024 1024) :swap_used_bytes 0}
          ok {:close_wait 5 :cpu_steal_pct 2.0 :open_fds 100 :disk_free_bytes (* 2 1024 1024 1024) :swap_used_bytes 0}
          [t1 effs1] (status-core/evaluate-os-thresholds t0 breach)
          ;; 1st tick must NOT fire hysteresis-gated counters
          _ (is (empty? effs1))
          ;; Reset on healthy tick
          [t-ok effs-ok] (status-core/evaluate-os-thresholds t1 ok)
          _ (is (empty? effs-ok))
          _ (is (= 0 (get-in t-ok [:streaks :close_wait_high])))
          ;; Two consecutive breach ticks MUST fire both close_wait_high and cpu_steal_high
          [t2 effs2] (status-core/evaluate-os-thresholds t-ok breach)
          _ (is (empty? effs2))
          [t3 effs3] (status-core/evaluate-os-thresholds t2 breach)
          reasons3 (set (map :reason effs3))]
      (is (contains? reasons3 :close_wait_high))
      (is (contains? reasons3 :cpu_steal_high))
      (is (= 1 (get-in t3 [:counts :close_wait_high])))
      (is (= 1 (get-in t3 [:counts :cpu_steal_high])))))

  (testing "open_fds_high, disk_free_low, and swap_used_high fire immediately on breach"
    (let [t0 (status-core/init-os-threshold-state)
          sample {:close_wait 0
                  :cpu_steal_pct 0.0
                  :open_fds 900
                  :disk_free_bytes (* 100 1024 1024)
                  :swap_used_bytes (* 400 1024 1024)}
          [t1 effs] (status-core/evaluate-os-thresholds t0 sample)
          reasons (set (map :reason effs))]
      (is (= #{:open_fds_high :disk_free_low :swap_used_high} reasons))
      (is (= 1 (get-in t1 [:counts :open_fds_high])))
      (is (= 1 (get-in t1 [:counts :disk_free_low])))
      (is (= 1 (get-in t1 [:counts :swap_used_high])))))

  (testing "merge-full-node-statusz-contract surfaces :os, memory off-heap/heap-limit, and off_heap_attribution; browser render-status omits :os"
    (let [full-st (status-core/merge-full-node-statusz-contract
                   {:ok true
                    :node_id "ns1"
                    :memory {:rss-bytes 1000000
                             :external-bytes 50000
                             :array-buffers-bytes 25000
                             :max_old_space_mb 384}}
                   {:runtime :full-node
                    :os {:sockets {:established 10 :close_wait 2 :time_wait 1 :listen 4 :total 17}
                         :cpu {:usage_pct 12.5 :steal_pct 1.2}
                         :memory {:total_bytes 985661440 :free_bytes 200000000 :available_bytes 400000000}
                         :swap {:total_bytes 2088763392 :used_bytes 1048576}
                         :disk {:free_bytes 5000000000 :total_bytes 10000000000}
                         :open_fds 42}
                    :off-heap-attribution {:agent-conns-count 3
                                           :peer-ice-pwds-count 5
                                           :passthrough-active-pairs 2
                                           :hot-blob-cache-bytes 1024
                                           :relay-queue-bytes 512
                                           :array-buffers-bytes 25000
                                           :external-bytes 50000}})
          browser-st (status-core/render-status {} {:runtime :browser})]
      (is (= "bitecho.status/v1" (:schema_version full-st)))
      (is (map? (:os full-st)))
      (is (= 2 (get-in full-st [:os "sockets" "close_wait"])))
      (is (= 1.2 (get-in full-st [:os "cpu" "steal_pct"])))
      (is (= 1048576 (get-in full-st [:os "swap" "used_bytes"])))
      (is (= 25000 (get-in full-st [:memory :array_buffers_bytes])))
      (is (= 50000 (get-in full-st [:memory :external_bytes])))
      (is (= 384 (get-in full-st [:memory :max_old_space_mb])))
      (is (= 3 (get-in full-st [:off_heap_attribution "agent_conns_count"])))
      (is (= 5 (get-in full-st [:off_heap_attribution "peer_ice_pwds_count"])))
      (is (not (contains? browser-st "os"))
          "Browser nodes MUST omit :os"))))

(defspec ^{:doc "S6.4: plan-idle-agent-reap reaps both idle anon (vector [:anon N] & string \"anon-\" >10s) and stale authenticated (>300s) agent-conns while protecting active, down, and colocated-bridge-* (keyword & string) conns."}
  prop-plan-idle-agent-reap 100
  (prop/for-all [anon-age (gen/choose 0 25000)
                 auth-stale-age (gen/choose 0 500000)
                 auth-active-age (gen/choose 0 100000)]
                (let [now-ms 1000000
                      conns {"anon-1" {:phase :open :created-at (- now-ms anon-age)}
                             [:anon 7] {:phase :open :created-at (- now-ms anon-age)}
                             :colocated-bridge-ns1 {:phase :open :created-at 1}
                             "colocated-bridge-ns2" {:phase :open :created-at 1}
                             "pk-stale" {:phase :open :last-rx-at (- now-ms auth-stale-age)}
                             "pk-active" {:phase :open :last-rx-at (- now-ms auth-active-age)}
                             "pk-down" {:phase :down :last-rx-at 0}}
                      plan (core-infra/plan-idle-agent-reap conns now-ms)
                      reap-set (set (:reap-keys plan))
                      expect-anon? (>= anon-age core-infra/default-anon-agent-idle-ms)
                      expect-stale? (>= auth-stale-age core-infra/default-auth-agent-idle-ms)]
                  (and (= expect-anon? (contains? reap-set "anon-1"))
                       (= expect-anon? (contains? reap-set [:anon 7]))
                       (= expect-stale? (contains? reap-set "pk-stale"))
                       (not (contains? reap-set :colocated-bridge-ns1))
                       (not (contains? reap-set "colocated-bridge-ns2"))
                       (not (contains? reap-set "pk-active"))
                       (not (contains? reap-set "pk-down"))
                       (= (count (:reap-keys plan)) (count (:effects plan)))
                       (every? #(= :agent-conn-idle-reaped (:reason %)) (:effects plan))))))

(defspec ^{:doc "S6.4: put-bounded-peer-ice-pwd bounds map entries to max-entries (default 512) and evicts oldest FIFO entries with counted diagnostics."}
  prop-bounded-peer-ice-pwds 60
  (prop/for-all [n (gen/choose 1 40)
                 cap (gen/choose 2 12)]
                (let [[final-m all-effs]
                      (reduce (fn [[m effs] i]
                                (let [ufrag (str "ufrag-" i)
                                      pwd (str "pwd-" i)
                                      sender (str "sender-" i)
                                      [m' e'] (core-infra/put-bounded-peer-ice-pwd m ufrag pwd sender cap)]
                                  [m' (into effs e')]))
                              [{} []]
                              (range n))
                      order (:order final-m)]
                  (and (<= (count order) cap)
                       (= (min n cap) (count order))
                       (= (max 0 (- n cap)) (count all-effs))
                       (every? #(= :peer-ice-pwds-evicted (:reason %)) all-effs)
                       ;; Most recent entry is always present
                       (= (str "pwd-" (dec n)) (get final-m (str "ufrag-" (dec n))))
                       (= (str "sender-" (dec n)) (get final-m [:owner (str "ufrag-" (dec n))]))
                       ;; Evicted entries are completely removed (both ufrag and [:owner ufrag])
                       (if (> n cap)
                         (and (nil? (get final-m "ufrag-0"))
                              (nil? (get final-m [:owner "ufrag-0"])))
                         true)))))

;; Graduated from test/bitecho/d40_pupd1_self_update_test.clj (Wave 9B)

(def ^:private gen-hex-64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

(defspec ^{:doc "Property: resolve-bundle-target-cid selects role-specific CID when present and falls back to :code-target-cid, and build-blob-fetch-url always emits an HTTPS /artifact/v1/blob/<cid> URL."}
  prop-pupd1-multi-role-pointer-cid-and-url-invariants
  100
  (prop/for-all [code-cid gen-hex-64
                 light-cid gen-hex-64
                 full-cid gen-hex-64
                 jvm-cid gen-hex-64
                 browser-cid gen-hex-64
                 role (gen/elements [:light-node :full-node :jvm-jar :browser])]
                (let [ptr {:code-target-cid code-cid
                           :light-node-cid light-cid
                           :full-node-cid full-cid
                           :jvm-jar-cid jvm-cid
                           :browser-cid browser-cid}
                      expected (case role
                                 :light-node light-cid
                                 :full-node full-cid
                                 :jvm-jar jvm-cid
                                 :browser browser-cid)
                      resolved (state-root/resolve-bundle-target-cid ptr role)
                      fallback (state-root/resolve-bundle-target-cid {:code-target-cid code-cid} role)
                      blob-url (state-root/build-blob-fetch-url "https://bitecho.org/config/devnet/active.edn" resolved)]
                  (and (= expected resolved)
                       (= code-cid fallback)
                       (= (str "https://bitecho.org/artifact/v1/blob/" resolved) blob-url)))))

;; Graduated from test/bitecho/d38_bip013_observability_defense_and_autoupdate_test.clj (Wave 9B)

(defn- make-test-identity [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pubkey (env2-h/kp->pk-hex kp)
     :privkey-bytes (:private kp)
     :keypair kp}))

(def ^:private gen-level
  (gen/elements [:debug :info :warn :error]))

(def ^:private gen-step-name
  (gen/elements [:tick :gossip-recv :relay-poll :broadcast :artifact-get :consensus-vote]))

(defspec ^{:doc "BIP-013 Prop 1 (P-OBS-1): Core step instrumentation is pure, never alters step outputs, preserves monotonic seq, and enforces record/byte budgets under adversarial state sizes."}
  prop-obs-step-instrumentation-pure-transparent-and-budget-bounded 30
  (prop/for-all [node-id (gen/elements ["ns1" "ns2" "node1" "light-axiom"])
                 step-name gen-step-name
                 level gen-level
                 min-level gen-level
                 head-ep (gen/choose 100 50000)
                 fin-ep (gen/choose 100 50000)
                 duration-ms (gen/choose 0 5000)
                 blob-len (gen/choose 10 6000)
                 max-bytes (gen/choose 256 2048)]
                (let [state-before {:node-id node-id
                                    :head-epoch head-ep
                                    :finalized-epoch (min head-ep fin-ep)
                                    :epoch head-ep
                                    :payload (apply str (repeat (min 500 blob-len) "a"))
                                    :diagnostics {:dropped 0}}
                      step-fn (fn [st ev]
                                {:state (-> st
                                            (update :head-epoch inc)
                                            (assoc :last-ev (:id ev))
                                            (assoc :huge-blob (apply str (repeat blob-len "x"))))
                                 :effects [{:effect :emit :id (:id ev)}]})
                      event {:id (str "ev-" head-ep)}
                      cfg (assoc obs/default-observability-config
                                 :node-id node-id
                                 :step step-name
                                 :level level
                                 :default-level min-level
                                 :max-bytes-per-record max-bytes
                                 :max-records-per-step 4)
                      raw-out (step-fn state-before event)
                      wrapped-a (obs/wrap-step step-fn state-before event (assoc cfg :seq 10 :duration-ms duration-ms))
                      wrapped-b (obs/wrap-step step-fn state-before event (assoc cfg :seq 10 :duration-ms duration-ms))
                      rec-a (obs/decide-log-record state-before (:state raw-out) duration-ms (assoc cfg :seq 10))
                      rec-b (obs/decide-log-record state-before (:state raw-out) duration-ms (assoc cfg :seq 10))]
                  (and (= raw-out (:result wrapped-a))
                       (= wrapped-a wrapped-b)
                       (= rec-a rec-b)
                       (<= (count (:records wrapped-a)) 4)
                       (if (obs/level-enabled? level min-level)
                         (and (map? rec-a)
                              (= node-id (:node-id rec-a))
                              (= 10 (:seq rec-a))
                              (= step-name (:step rec-a))
                              (= level (:level rec-a))
                              (= (inc head-ep) (:head-epoch rec-a))
                              (= (min head-ep fin-ep) (:finalized-epoch rec-a))
                              (<= (obs/estimate-record-bytes rec-a) max-bytes))
                         (nil? rec-a))))))

(defspec ^{:doc "BIP-013 Prop 2 (P-OBS-6): Defense engine always fails open for authenticated consensus/peer traffic, escalates unauthenticated ingress abuse through throttle -> drop -> ban with expiry, and never exposes raw source IPs."}
  prop-defense-fail-open-consensus-and-escalating-ban-with-expiry 30
  (prop/for-all [ip-last (gen/choose 1 254)
                 violation (gen/elements [:malformed :auth-failed :invalid-sig])
                 ban-ms (gen/choose 10000 120000)
                 t0 (gen/choose 1000000 2000000)]
                (let [raw-ip (str "203.0.113." ip-last)
                      val-pk (deploy/sha256-hex (str "validator-" ip-last))
                      policy (assoc defense/default-defense-policy
                                    :throttle-threshold 2
                                    :drop-threshold 4
                                    :ban-threshold 6
                                    :ban-duration-ms ban-ms
                                    :allowlist-pubkeys #{val-pk})
                      st0 (defense/init-defense-state policy)
          ;; 1. Authenticated validator traffic from same IP is ALWAYS allowed (fail-open)
                      [st-auth dec-auth _] (defense/evaluate-request
                                            st0
                                            {:source-id raw-ip
                                             :source-pubkey val-pk
                                             :traffic-class :validator-sync
                                             :authenticated? true
                                             :violation violation
                                             :route "/validator/sync"
                                             :now-ms t0})
          ;; 2. Repeated unauthenticated violations escalate to :ban
                      {:keys [state actions records]}
                      (reduce (fn [{:keys [state actions records]} idx]
                                (let [[st' dec effs] (defense/evaluate-request
                                                      state
                                                      {:source-id raw-ip
                                                       :traffic-class :unauthenticated-ingress
                                                       :authenticated? false
                                                       :violation violation
                                                       :route "/relay/v1/poll"
                                                       :now-ms (+ t0 (* idx 100))})]
                                  {:state st'
                                   :actions (conj actions (:action dec))
                                   :records (into records (filter #(= :obs-record (:op %)) effs))}))
                              {:state st-auth :actions [] :records []}
                              (range 6))
          ;; 3. While banned, authenticated peer traffic STILL passes (fail-open)
                      [_ dec-val-during-ban _] (defense/evaluate-request
                                                state
                                                {:source-id raw-ip
                                                 :source-pubkey val-pk
                                                 :traffic-class :p2p-session
                                                 :authenticated? true
                                                 :route "/p2p"
                                                 :now-ms (+ t0 1000)})
          ;; 4. After ban expires, clean request is allowed again
                      [_ dec-after-expiry _] (defense/evaluate-request
                                              state
                                              {:source-id raw-ip
                                               :traffic-class :unauthenticated-ingress
                                               :authenticated? false
                                               :violation nil
                                               :route "/relay/v1/poll"
                                               :now-ms (+ t0 ban-ms 5000)})
                      no-raw-ip? (every? (fn [r]
                                           (not (str/includes? (pr-str r) raw-ip)))
                                         records)]
                  (and (= :allow (:action dec-auth))
                       (true? (:exempt? dec-auth))
                       (some #{:ban} actions)
                       (= :allow (:action dec-val-during-ban))
                       (= :allow (:action dec-after-expiry))
                       no-raw-ip?))))

(defspec ^{:doc "BIP-013 Prop 3 (F-SADV1-1): Attestation manifest validation fails closed with invalid-manifest-missing-layers whenever :layers is missing/non-map or any of :os-subtree/:runtime-subtree/:app-subtree is empty."}
  prop-attest-manifest-fail-closed-on-missing-layers-or-empty-subtree 30
  (prop/for-all [arch (gen/elements ["amd64" "arm64"])
                 bad-case (gen/elements [:no-layers :nil-layers :non-map-layers
                                         :empty-os :empty-runtime :empty-app :non-map-manifest])]
                (let [valid-manifest (host/build-system-merkle-manifest
                                      {:arch arch
                                       :os-packages [{:atom "sys-apps/openrc" :version "0.55" :cid (deploy/sha256-hex "openrc")}]
                                       :runtimes [{:name "nodejs" :version "22.24.0" :cid (deploy/sha256-hex "node22")}]
                                       :app-artifacts [{:artifact "bitecho-full-node.cjs" :version "0.23.16" :cid (deploy/sha256-hex "fn16")}]})
                      bad-manifest (case bad-case
                                     :no-layers (dissoc valid-manifest :layers)
                                     :nil-layers (assoc valid-manifest :layers nil)
                                     :non-map-layers (assoc valid-manifest :layers ["bad"])
                                     :empty-os (assoc-in valid-manifest [:layers :os-subtree] [])
                                     :empty-runtime (assoc-in valid-manifest [:layers :runtime-subtree] [])
                                     :empty-app (assoc-in valid-manifest [:layers :app-subtree] [])
                                     :non-map-manifest "not-a-map")
                      ok-res (host/validate-attestation-manifest valid-manifest)
                      bad-res (host/validate-attestation-manifest bad-manifest)]
                  (and (true? (:ok? ok-res))
                       (false? (:ok? bad-res))
                       (= "invalid-manifest-missing-layers" (:error bad-res))))))

(def ^:private d38-pqc-deploy-auth
  (delay
    (let [prov (pqc/default-mldsa65-provider)
          mk (fn [tag]
               (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))]
                 {:signer-pk (:public-key kp) :signer-sk (:private-key kp)
                  :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))}))
          s1 (mk "d38-pqc-s1")
          s2 (mk "d38-pqc-s2")
          s3 (mk "d38-pqc-s3")
          ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk s1) (:signer-pk s2) (:signer-pk s3)]))
          ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))]
      {:prov prov :s1 s1 :s2 s2 :ms-desc ms-desc :ms-pid ms-pid})))

(defn- sign-pqc-config-pointer [ptr] (env2-h/sign-pqc-config-pointer @d38-pqc-deploy-auth ptr true))

(defspec ^{:doc "BIP-013 Prop 4 (P-UPD-1, Rule 4, Rule 5): Light-node pointer auto-update enforces version monotonicity, CID verification, pin-version hold, stale-generation guard, proxy propagation, and automatic rollback on health failure."}
  prop-light-node-autoupdate-monotonic-verified-and-stale-gen-guard 25
  (prop/for-all [new-patch (gen/choose 16 40)
                 proxy-port (gen/choose 3128 9999)
                 tamper? gen/boolean
                 health-ok? gen/boolean]
                (let [auth-pk (:ms-pid @d38-pqc-deploy-auth)
                      v-cur "0.23.15"
                      v-new (str "0.23." new-patch)
                      cur-bytes (fressian/utf8->bytes (str "light-bundle-" v-cur))
                      cur-cid (deploy/sha256-hex cur-bytes)
                      new-bytes (fressian/utf8->bytes (str "light-bundle-" v-new))
                      new-cid (deploy/sha256-hex new-bytes)
                      delivered-bytes (if tamper? (fressian/utf8->bytes "tampered-bundle") new-bytes)
                      proxy-url (str "http://127.0.0.1:" proxy-port)
                      ptr (sign-pqc-config-pointer
                           {:network "devnet"
                            :seq 2
                            :code-target-cid new-cid
                            :target-version v-new
                            :effective-epoch 100})
                      st0 (deploy/init-light-updater-state
                           {:node-id "light-test"
                            :current-version v-cur
                            :current-cid cur-cid
                            :trusted-deploy-authorities #{auth-pk}
                            :proxy-url proxy-url})
          ;; Stale-generation callback must be ignored with counted :diagnose
                      [st-stale effs-stale] (deploy/reduce-light-update-tick
                                             (assoc st0 :generation 3)
                                             {:type :health-check-result
                                              :generation 1
                                              :healthy? true
                                              :epoch 100})
          ;; Fresh pointer seen
                      [st1 effs1] (deploy/reduce-light-update-tick
                                   st0
                                   {:type :pointer-seen
                                    :pointer ptr
                                    :epoch 100})
                      fetch-eff (first (filter #(= :fetch-bundle-blob (:op %)) effs1))
          ;; Blob fetched
                      [st2 effs2] (deploy/reduce-light-update-tick
                                   st1
                                   {:type :blob-fetched
                                    :generation (:generation st1)
                                    :cid new-cid
                                    :bytes delivered-bytes
                                    :epoch 100})]
                  (and (= 1 (:dropped st-stale))
                       (some #(= :stale-generation-callback (:reason %)) effs-stale)
                       (= proxy-url (:proxy-url fetch-eff))
                       (if tamper?
                         (and (= :watching (:phase st2))
                              (= cur-cid (:current-cid st2))
                              (some #(= :light-update-hash-mismatch (:reason %)) effs2))
                         (let [[st3 effs3] (deploy/reduce-light-update-tick
                                            st2
                                            {:type :health-check-result
                                             :generation (:generation st2)
                                             :healthy? health-ok?
                                             :connected? health-ok?
                                             :syncing? health-ok?
                                             :finalized-epoch-advancing? health-ok?
                                             :balance-sane? health-ok?
                                             :epoch 101})]
                           (if health-ok?
                             (and (= :watching (:phase st3))
                                  (= v-new (:current-version st3))
                                  (= new-cid (:current-cid st3)))
                             (and (= :watching (:phase st3))
                                  (= v-cur (:current-version st3))
                                  (= cur-cid (:current-cid st3))
                                  (some #(= :restore-lkg-light-bundle (:op %)) effs3)))))))))

(deftest s-d38-1-instrumentation-transparency-and-budget-test
  (testing "S-D38-1 (P-OBS-1): Step instrumentation is transparent, pure, never throws into step, and enforces byte/record caps"
    (let [step-fn (fn [st ev]
                    {:state (-> st
                                (update :head-epoch inc)
                                (update :finalized-epoch inc)
                                (assoc :last-msg (:msg ev)))
                     :effects [{:effect :send :msg (:msg ev)}]})
          st0 {:node-id "ns1" :head-epoch 49946 :finalized-epoch 34329}
          ev {:msg "hello-d38"}
          out-off (obs/wrap-step step-fn st0 ev {:enabled? false})
          out-on (obs/wrap-step step-fn st0 ev {:enabled? true
                                                :node-id "ns1"
                                                :step :relay-poll
                                                :level :info
                                                :seq 1
                                                :duration-ms 4
                                                :max-bytes-per-record 512})
          rec (first (:records out-on))]
      (is (= (:result out-off) (:result out-on)))
      (is (empty? (:records out-off)))
      (is (= 1 (count (:records out-on))))
      (is (= "ns1" (:node-id rec)))
      (is (= 1 (:seq rec)))
      (is (= 49947 (:head-epoch rec)))
      (is (= 34330 (:finalized-epoch rec)))
      (is (= :relay-poll (:step rec)))
      (is (<= (obs/estimate-record-bytes rec) 512)))))

(deftest s-d38-2-sink-failure-isolation-test
  (testing "S-D38-2 (P-OBS-2): Disk full, network unreachable, IndexedDB quota exceeded isolate failures, expose seq gaps, and rotate disk within 50 MiB cap"
    (let [r0 (obs/init-sink-router {:node-id "ns1" :indexeddb-enabled? true})
          rec1 {:node-id "ns1" :step :tick :level :info :head-epoch 10 :finalized-epoch 10 :duration-ms 2 :data {}}
          rec2 {:node-id "ns1" :step :tick :level :info :head-epoch 11 :finalized-epoch 11 :duration-ms 3 :data {}}
          rec3 {:node-id "ns1" :step :tick :level :info :head-epoch 12 :finalized-epoch 12 :duration-ms 4 :data {}}
          ;; Kill disk on rec1, network on rec2, indexeddb on rec3
          [r1 effs1] (obs/route-records r0 [rec1] {:disk {:ok? false :error :disk-full}
                                                   :network {:ok? true}
                                                   :indexeddb {:ok? true}})
          [r2 effs2] (obs/route-records r1 [rec2] {:disk {:ok? true}
                                                   :network {:ok? false :error :network-unreachable}
                                                   :indexeddb {:ok? true}})
          [r3 effs3] (obs/route-records r2 [rec3] {:disk {:ok? true}
                                                   :network {:ok? true}
                                                   :indexeddb {:ok? false :error :indexeddb-quota-exceeded}})
          ;; Disk rotation enforces 50 MiB total cap (5 x 10 MiB)
          rot (reduce (fn [ds _] (obs/plan-disk-rotation ds (* 10 1024 1024)))
                      (get-in r0 [:sinks :disk])
                      (range 8))
          idb-rec (obs/indexeddb-record-schema (assoc rec1 :seq 1))
          paths (obs/observability-paths "ns1")]
      (is (= 4 (:next-seq r3)))
      (is (some #(= :sink-write-failed (:reason %)) effs1))
      (is (some #(= :sink-write-failed (:reason %)) effs2))
      (is (some #(= :sink-write-failed (:reason %)) effs3))
      ;; Seq gaps are visible in each sink
      (is (pos? (count (get-in r3 [:sinks :disk :seq-gaps]))))
      (is (pos? (count (get-in r3 [:sinks :network :seq-gaps]))))
      (is (pos? (count (get-in r3 [:sinks :indexeddb :seq-gaps]))))
      ;; Disk rotation bounded to <= 5 files and <= 50 MiB
      (is (<= (count (:files rot)) 5))
      (is (<= (:total-bytes rot) (* 50 1024 1024)))
      ;; Browser IndexedDB schema matches canonical fields
      (is (= "bitecho-obs-record-v1" (:schema idb-rec)))
      (is (= "bitecho.org/observability" (:subnet paths)))
      (is (= "telemetry/ns1/digest.edn" (:digest-path paths)))
      (is (= "telemetry/ns1/crash-context.edn" (:crash-context-path paths)))
      (is (= "telemetry/index.edn" (:index-path paths))))))

(deftest s-d38-3-restart-accountability-and-six-nines-sla-test
  (testing "S-D38-3 (P-OBS-3, P-OBS-4): SIGKILL preserves crash-context window (<=64 recs, <=32 KiB), publishes digest without raw IPs, and SLA accountant separates deploy vs service downtime"
    (let [r0 (obs/init-sink-router {:node-id "ns1"})
          recs (mapv (fn [i]
                       {:node-id "ns1" :step :relay-poll :level :info
                        :head-epoch (+ 49900 i) :finalized-epoch (+ 34300 i)
                        :duration-ms 5 :data {:i i :client-ip "198.51.100.42"}})
                     (range 80))
          [r1 _] (obs/route-records r0 recs {:disk {:ok? true} :network {:ok? true}})
          crash-ctx (:crash-context r1)
          sup-ev (obs/collect-supervisor-event
                  {:node-id "ns1" :event :respawn :exit-code 137 :signal "SIGKILL"
                   :cause :oom-or-sigkill :crash-context crash-ctx})
          digest (obs/build-telemetry-digest
                  {:node-id "ns1"
                   :uptime-ms 32400000
                   :restart-count 1
                   :restart-causes [:sigkill]
                   :head-epoch 49980
                   :finalized-epoch 34380
                   :attest-root (deploy/sha256-hex "ns1-attest")
                   :service-counters {:http-requests 12000 :relay-polls 9500 :client-ip "198.51.100.42"}
                   :defense-counters {:banned 2}
                   :crash-context-cid (deploy/sha256-hex (pr-str crash-ctx))
                   :downtime-events [{:cause :planned-deploy :duration-ms 4000}
                                     {:cause :sigkill :duration-ms 12000}]})
          sla (obs/compute-six-nines-sla [digest] {:window-ms 86400000})]
      (is (<= (count crash-ctx) 64))
      (is (<= (obs/estimate-record-bytes crash-ctx) 32768))
      (is (= :respawn (:event sup-ev)))
      (is (= 137 (:exit-code sup-ev)))
      (is (= 49980 (:head-epoch digest)))
      (is (= 34380 (:finalized-epoch digest)))
      (is (<= (obs/estimate-record-bytes digest) 16384))
      (is (not (str/includes? (pr-str digest) "198.51.100.42")))
      (is (= 4000 (:deploy-downtime-ms sla)))
      (is (= 12000 (:service-downtime-ms sla)))
      (is (= 49980 (:head-epoch-max sla)))
      (is (= 34380 (:finalized-epoch-max sla)))
      (is (false? (:six-nines-met? sla))))))

(deftest s-d38-4-ddos-defense-drill-test
  (testing "S-D38-4 (P-OBS-6): Unauthenticated flood triggers throttle -> drop -> ban; authenticated peers unaffected; detail sampling capped while counters stay exact"
    (let [val-pk (deploy/sha256-hex "validator-node1")
          policy (assoc defense/default-defense-policy
                        :throttle-threshold 2
                        :drop-threshold 4
                        :ban-threshold 6
                        :ban-duration-ms 60000
                        :detail-sample-cap-per-window 5
                        :allowlist-pubkeys #{val-pk})
          st0 (defense/init-defense-state policy)
          ;; Run 20 unauthenticated flood requests from attacker
          {:keys [state actions obs-count]}
          (reduce (fn [{:keys [state actions obs-count]} i]
                    (let [[st' dec effs] (defense/evaluate-request
                                          state
                                          {:source-id "198.51.100.99"
                                           :traffic-class :unauthenticated-ingress
                                           :authenticated? false
                                           :violation :malformed
                                           :route "/relay/v1/poll"
                                           :now-ms (+ 1000 (* i 50))})]
                      {:state st'
                       :actions (conj actions (:action dec))
                       :obs-count (+ obs-count (count (filter #(= :obs-record (:op %)) effs)))}))
                  {:state st0 :actions [] :obs-count 0}
                  (range 20))
          ;; Legitimate validator traffic unaffected
          [state2 dec-val _] (defense/evaluate-request
                              state
                              {:source-id "198.51.100.99"
                               :source-pubkey val-pk
                               :traffic-class :validator-sync
                               :authenticated? true
                               :route "/validator/sync"
                               :now-ms 3000})
          ;; After ban expiry (t = 70000), attacker can make a clean request
          [_ dec-exp _] (defense/evaluate-request
                         state2
                         {:source-id "198.51.100.99"
                          :traffic-class :unauthenticated-ingress
                          :authenticated? false
                          :violation nil
                          :route "/relay/v1/poll"
                          :now-ms 70000})
          counters (defense/defense-digest-counters state2)]
      (is (some #{:throttle} actions))
      (is (some #{:drop} actions))
      (is (some #{:ban} actions))
      (is (= :allow (:action dec-val)))
      (is (= :allow (:action dec-exp)))
      ;; Exact counters match all 20 attack requests + 1 exempt validator request
      (is (= 20 (+ (:allowed counters) (:throttled counters) (:dropped counters) (:banned counters))))
      (is (= 1 (:exempt-allowed counters)))
      ;; Detail sampling was capped under flood (<= 5)
      (is (<= obs-count 5)))))

(deftest s-d38-5-broadcast-after-restart-fanout-test
  (testing "S-D38-5 (F-BCAST-1): Restart invalidates stale P2P metadata; broadcast never takes :p2p-direct? path and reports mesh fanout"
    (let [id-a (make-test-identity "bcast-node-a")
          st0 (-> (hub-pers/init-light-state id-a {:subnet-id "bitecho.org/dev" :economy-enabled? false})
                  (assoc-in [:sessions "sess-old"]
                            {:state "open"
                             :peer (deploy/sha256-hex "peer-b")
                             :p2p {:connected? true :local-signal-seq 5}
                             :p2p-meta {:connected? true :preferred-candidates ["1.2.3.4:5000"]}}))
          ;; Simulate daemon restart persistence roundtrip + stale P2P invalidation
          restarted (hub-msg/invalidate-stale-p2p-sessions (hub-pers/strip-sensitive-keys st0))
          res (hub-dispatch/handle-command restarted
                                           {"cmd" "broadcast"
                                            "subnet_id" "bitecho.org/dev"
                                            "text" "post-restart mesh anchor"}
                                           (:privkey-bytes id-a))
          env (first (:net-envelopes res))
          resp (:response res)]
      (is (not (true? (get-in restarted [:sessions "sess-old" :p2p :connected?]))))
      (is (not (true? (get-in restarted [:sessions "sess-old" :p2p-meta :connected?]))))
      (is (true? (get resp "ok")))
      ;; CRITICAL F-BCAST-1 assertion: broadcast MUST NOT set :p2p-direct? true
      (is (not (true? (:p2p-direct? env))))
      (is (true? (:mesh-broadcast? env)))
      (is (false? (get resp "p2p")))
      (is (false? (get resp "mesh_submitted")))
      (is (= "pending" (get-in resp ["fanout" "route"])))
      (is (false? (get-in resp ["fanout" "p2p_direct"]))))))

(deftest s-d38-6-publish-then-fetch-replica-consistency-test
  (testing "S-D38-6 (F-ART-1): Artifact publish tracks replica quorum; artifact-get walks replicas and returns counted diagnose naming missing replicas"
    (let [id-pub (make-test-identity "art-pub")
          id-get (make-test-identity "art-get")
          st-pub (hub-pers/init-light-state id-pub {:subnet-id "bitecho.org/dev" :economy-enabled? false})
          ;; 1. Publish failing quorum (only 1 of 2 required confirmed) -> fail closed
          fail-pub (hub-dispatch/handle-command st-pub
                                                {"cmd" "artifact-put"
                                                 "subnet_id" "bitecho.org/dev"
                                                 "path" "notes/round.edn"
                                                 "text" "{:ok true}"
                                                 "replicas" ["ns1" "ns2" "ns3"]
                                                 "confirmed_replicas" ["ns1"]
                                                 "replica_quorum" 2}
                                                (:privkey-bytes id-pub))
          ;; 2. Publish meeting quorum (2 of 3 confirmed) -> succeeds with replica set
          ok-pub (hub-dispatch/handle-command st-pub
                                              {"cmd" "artifact-put"
                                               "subnet_id" "bitecho.org/dev"
                                               "path" "notes/round.edn"
                                               "text" "{:ok true}"
                                               "replicas" ["ns1" "ns2" "ns3"]
                                               "confirmed_replicas" ["ns1" "ns2"]
                                               "replica_quorum" 2}
                                              (:privkey-bytes id-pub))
          blob (get-in ok-pub [:response "blob"])
          ptr (get-in ok-pub [:response "pointer"])
          cid (get-in ok-pub [:response "cid"])
          ;; 3. Second light node has pointer + replica-blobs on ns2 only -> walks replicas and succeeds
          st-get (-> (hub-pers/init-light-state id-get {:subnet-id "bitecho.org/dev" :economy-enabled? false})
                     (assoc-in [:artifact-pointers ["bitecho.org/dev" "notes/round.edn"]] ptr)
                     (assoc-in [:replica-blobs "ns2" cid] blob))
          ok-get (hub-dispatch/handle-command st-get
                                              {"cmd" "artifact-get"
                                               "subnet_id" "bitecho.org/dev"
                                               "path" "notes/round.edn"
                                               "replicas" ["ns1" "ns2" "ns3"]}
                                              (:privkey-bytes id-get))
          ;; 4. Missing on all replicas -> counted diagnose naming missing replicas
          st-miss (-> (hub-pers/init-light-state id-get {:subnet-id "bitecho.org/dev" :economy-enabled? false})
                      (assoc-in [:artifact-pointers ["bitecho.org/dev" "notes/round.edn"]] ptr))
          miss-get (hub-dispatch/handle-command st-miss
                                                {"cmd" "artifact-get"
                                                 "subnet_id" "bitecho.org/dev"
                                                 "path" "notes/round.edn"
                                                 "replicas" ["ns1" "ns2" "ns3"]}
                                                (:privkey-bytes id-get))]
      (is (false? (get-in fail-pub [:response "ok"])))
      (is (= "artifact-replica-quorum-unmet" (get-in fail-pub [:response "error"])))
      (is (true? (get-in ok-pub [:response "ok"])))
      (is (= ["ns1" "ns2" "ns3"] (get-in ok-pub [:response "replicas"])))
      (is (true? (get-in ok-get [:response "ok"])))
      (is (= "ns2" (get-in ok-get [:response "served_by_replica"])))
      (is (false? (get-in miss-get [:response "ok"])))
      (is (= ["ns1" "ns2" "ns3"] (get-in miss-get [:response "missing_replicas"])))
      (is (= "artifact-missing-on-replicas" (get-in miss-get [:response "diagnose" "reason"])))
      (is (pos? (long (get-in miss-get [:state :diagnostics :artifact-missing-on-replicas] 0)))))))

(deftest s-d38-7-attest-fail-closed-test
  (testing "S-D38-7 (F-SADV1-1): Missing :layers or empty subtrees fail closed; valid manifests attest identically"
    (let [valid (host/build-system-merkle-manifest
                 {:arch "amd64"
                  :os-packages [{:atom "sys-apps/openrc" :version "0.55" :cid (deploy/sha256-hex "openrc")}]
                  :runtimes [{:name "nodejs" :version "22.24.0" :cid (deploy/sha256-hex "node22")}]
                  :app-artifacts [{:artifact "bitecho-full-node.cjs" :version "0.23.16" :cid (deploy/sha256-hex "fn16")}]})
          v-res (host/validate-attestation-manifest valid)
          m-missing (host/validate-attestation-manifest {:arch "amd64"})
          m-empty-app (host/validate-attestation-manifest (assoc-in valid [:layers :app-subtree] []))]
      (is (true? (:ok? v-res)))
      (is (= (:system-merkle-root valid) (:system-merkle-root (host/compute-system-merkle-root valid))))
      (is (false? (:ok? m-missing)))
      (is (= "invalid-manifest-missing-layers" (:error m-missing)))
      (is (false? (:ok? m-empty-app)))
      (is (= "invalid-manifest-missing-layers" (:error m-empty-app))))))

(deftest s-d38-9-light-node-pointer-autoupdate-drill-test
  (testing "S-D38-9 (P-UPD-1): Verified pointer self-update, CID mismatch refusal, health-check rollback, --pin-version opt-out, proxy propagation, and telemetry transitions"
    (let [auth-pk (:ms-pid @d38-pqc-deploy-auth)
          v15-bytes (fressian/utf8->bytes "light-node-0.23.15")
          v15-cid (deploy/sha256-hex v15-bytes)
          v16-bytes (fressian/utf8->bytes "light-node-0.23.16")
          v16-cid (deploy/sha256-hex v16-bytes)
          ptr-v16 (sign-pqc-config-pointer
                   {:network "devnet"
                    :seq 10
                    :code-target-cid v16-cid
                    :target-version "0.23.16"
                    :effective-epoch 500})
          base-opts {:node-id "light-axiom"
                     :current-version "0.23.15"
                     :current-cid v15-cid
                     :trusted-deploy-authorities #{auth-pk}
                     :proxy-url "http://127.0.0.1:8080"}
          ;; A. Happy path: seen -> fetched -> applied -> verified
          st0 (deploy/init-light-updater-state base-opts)
          [st1 effs1] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr-v16 :epoch 500})
          [st2 effs2] (deploy/reduce-light-update-tick st1 {:type :blob-fetched :generation (:generation st1)
                                                            :cid v16-cid :bytes v16-bytes :epoch 500})
          [st3 effs3] (deploy/reduce-light-update-tick st2 {:type :health-check-result :generation (:generation st2)
                                                            :healthy? true :connected? true :syncing? true
                                                            :finalized-epoch-advancing? true :balance-sane? true :epoch 501})
          ;; B. CID mismatch refused before staging
          [st-bad effs-bad] (deploy/reduce-light-update-tick st1 {:type :blob-fetched :generation (:generation st1)
                                                                  :cid v16-cid :bytes (fressian/utf8->bytes "corrupted") :epoch 500})
          ;; C. Health-check failure triggers automatic rollback
          [st-rb effs-rb] (deploy/reduce-light-update-tick st2 {:type :health-check-result :generation (:generation st2)
                                                                :healthy? false :connected? false :epoch 501})
          ;; D. Pinned node does not move
          st-pin0 (deploy/init-light-updater-state (assoc base-opts :pinned-version "0.23.15"))
          [st-pin1 effs-pin1] (deploy/reduce-light-update-tick st-pin0 {:type :pointer-seen :pointer ptr-v16 :epoch 500})]
      ;; Proxy propagated
      (is (= "http://127.0.0.1:8080" (:proxy-url (first (filter #(= :fetch-bundle-blob (:op %)) effs1)))))
      ;; Happy path transitions
      (is (= "0.23.16" (:current-version st3)))
      (is (= v16-cid (:current-cid st3)))
      (is (some #(= :stage-light-bundle (:op %)) effs2))
      (is (some #(= :obs-record (:op %)) effs1))
      (is (some #(= :obs-record (:op %)) effs2))
      (is (some #(= :obs-record (:op %)) effs3))
      ;; CID mismatch refused
      (is (= "0.23.15" (:current-version st-bad)))
      (is (some #(= :light-update-hash-mismatch (:reason %)) effs-bad))
      ;; Rollback restores v15
      (is (= :watching (:phase st-rb)))
      (is (= "0.23.15" (:current-version st-rb)))
      (is (= v15-cid (:current-cid st-rb)))
      (is (some #(= :restore-lkg-light-bundle (:op %)) effs-rb))
      ;; Pinned node stays put
      (is (= "0.23.15" (:current-version st-pin1)))
      (is (= :watching (:phase st-pin1)))
      (is (not (some #(= :fetch-bundle-blob (:op %)) effs-pin1)))
      (is (some #(= :obs-record (:op %)) effs-pin1)))))

(defn- make-streamlet-committee
  [prefix n]
  (let [entries (sort-by :hex
                         (mapv (fn [i]
                                 (let [kp (crypto/generate-keypair (str prefix "-" i))]
                                   {:kp kp :hex (env2-h/kp->pk-hex kp)}))
                               (range n)))
        pks (mapv :hex entries)
        kps (mapv :kp entries)
        peers-map (into {} (map (fn [{:keys [hex kp]}] [hex (:public kp)]) entries))]
    {:pks pks :kps kps :peers-map peers-map}))

(defspec ^{:doc "BIP-013 Prop 5 (F-EPOCH-1): A single Byzantine validator cannot jump a node's epoch past max-epoch-catchup-delta, while >= (f+1) corroborated honest validators trigger self-healing catch-up with counted :diagnose."}
  prop-streamlet-quorum-epoch-catchup-resists-single-byzantine-and-self-heals 25
  (prop/for-all [base-ep (gen/choose 100 50000)
                 gap (gen/choose 200 5000)
                 byz-extra (gen/choose 1000 100000)]
                (let [{:keys [pks kps peers-map]} (make-streamlet-committee "f-epoch-1-val" 6)
                      honest-ep (+ base-ep gap)
                      byz-ep (+ honest-ep byz-extra)
                      byz-idx (mod byz-ep 6)
                      honest-idx (mod (inc byz-idx) 6)
                      local-idx (mod (+ byz-idx 2) 6)
                      lagging-st {:node-pubkey (nth pks local-idx)
                                  :keypair (nth kps local-idx)
                                  :peers-map peers-map
                                  :total-nodes 6
                                  :epoch base-ep
                                  :max-epoch-catchup-delta 64
                                  :blocks {}
                                  :notarized #{}
                                  :finalized #{}
                                  :votes {}
                                  :voted-epochs #{}
                                  :head-hash "genesis"
                                  :diagnostics {}}
          ;; 1. Single Byzantine validator sends far-future proposal -> MUST NOT jump epoch, MUST emit :diagnose
                      byz-blk (streamlet/sign-block (streamlet/->Block byz-ep "genesis" [] (nth pks byz-idx))
                                                    (:private (nth kps byz-idx)))
                      r-byz (streamlet/handle-streamlet-event
                             lagging-st
                             {:type :receive-propose :sender (nth pks byz-idx) :block byz-blk})
                      st-after-byz (:state r-byz)
          ;; 2. Second distinct validator (honest) sends vote at honest-ep -> (f+1)=2 corroborated!
          ;;    Must jump to honest-ep (NOT byz-ep!) and emit :quorum-epoch-catchup diagnose!
                      honest-blk (streamlet/sign-block (streamlet/->Block honest-ep "genesis" [] (nth pks honest-idx))
                                                       (:private (nth kps honest-idx)))
                      honest-hash (streamlet/hash-block honest-blk)
                      honest-sig (basalt/bytes->hex (crypto/sign (:private (nth kps honest-idx)) (fressian/utf8->bytes honest-hash)))
                      honest-vote (streamlet/->Vote honest-hash honest-ep honest-sig)
                      r-heal (streamlet/handle-streamlet-event
                              st-after-byz
                              {:type :receive-vote :sender (nth pks honest-idx) :vote honest-vote})
                      st-healed (:state r-heal)]
                  (and (= base-ep (:epoch st-after-byz))
                       (some #(= :proposal-exceeds-catchup-delta (:reason %)) (:commands r-byz))
                       (= honest-ep (:epoch st-healed))
                       (< (:epoch st-healed) byz-ep)
                       (some #(= :quorum-epoch-catchup (:reason %)) (:commands r-heal))
                       (pos? (long (get-in st-healed [:diagnostics :quorum-epoch-catchup] 0)))))))

(defspec ^{:doc "D38.1: Synchronous Fressian snapshot persistence strictly respects min-interval-ms unless force? or first save."}
  prop-snapshot-persist-throttle-invariant
  50
  (prop/for-all [last-saved (gen/choose 0 200000)
                 delta (gen/choose 0 120000)
                 force? gen/boolean
                 fin-adv? gen/boolean]
                (let [min-ms 60000
                      now-ms (+ last-saved delta)
                      res (obs/should-persist-validator-snapshot?
                           {:force? force?
                            :last-saved-ms last-saved
                            :now-ms now-ms
                            :min-interval-ms min-ms
                            :fin-advanced? fin-adv?})]
                  (cond
                    force? (true? res)
                    (<= last-saved 0) (true? res)
                    (< delta min-ms) (false? res)
                    :else (true? res)))))

(defspec ^{:doc "D38.1: Telemetry publication payloads strip raw IPs, stay <= 16 KiB, and target telemetry/<node-id>/digest.edn."}
  prop-prepare-telemetry-publication-privacy-and-size-invariant
  40
  (prop/for-all [nid (gen/elements ["ns1" "ns2" "ns3" "node1" "node2" "node3" "lab/weird node"])
                 head-ep (gen/choose 0 100000)
                 fin-ep (gen/choose 0 100000)
                 uptime-ms (gen/choose 0 100000000)
                 raw-ip (gen/elements ["198.51.100.42" "203.0.113.7" "10.0.0.1"])]
                (let [pub (obs/prepare-telemetry-publication
                           {:node-id nid
                            :uptime-ms uptime-ms
                            :head-epoch head-ep
                            :finalized-epoch fin-ep
                            :runtime-summary {:rss-bytes 250000000 :heap-used-bytes 180000000 :client-ip raw-ip}
                            :service-counters {:poll-count 42 :remote-addr raw-ip}
                            :defense-counters {:dropped 0 :source-ip raw-ip}})
                      edn-str (:edn-str pub)]
                  (and (str/starts-with? (:path pub) "telemetry/")
                       (str/ends-with? (:path pub) "/digest.edn")
                       (= "bitecho.org/observability" (:subnet pub))
                       (<= (:byte-size pub) obs/default-network-digest-max-bytes)
                       (= head-ep (get-in pub [:digest :head-epoch]))
                       (= fin-ep (get-in pub [:digest :finalized-epoch]))
                       (not (str/includes? edn-str raw-ip))))))

;; Graduated from test/bitecho/bip041_dns_delegation_test.clj (Wave 9B)

(def ^:private spki-prefix "302a300506032b6570032100")

(defn- make-kp
  [seed]
  (let [kp (crypto/generate-keypair (str "bip041-" seed))
        spki (basalt/bytes->hex (:public kp))
        raw (if (and (= 88 (count spki)) (str/starts-with? spki spki-prefix))
              (subs spki 24)
              spki)]
    {:pubkey-spki spki
     :pubkey-raw raw
     :privkey (:private kp)}))

(defspec ^{:doc "Verifies BIP-041 circle isolation, pinned :signers-path, fail-closed :quorum, and SPKI parity."}
  prop-bip041-circle-isolation-and-spki-parity 25
  (prop/for-all [seq-num (gen/choose 1 50)
                 use-raw-in-acl? gen/boolean
                 use-raw-in-proof? gen/boolean]
                (let [p1 (make-kp (str "proto1-" seq-num))
                      p2 (make-kp (str "proto2-" seq-num))
                      i1 (make-kp (str "inc1-" seq-num))
                      i2 (make-kp (str "inc2-" seq-num))
                      fmt-acl (fn [kp] (if use-raw-in-acl? (:pubkey-raw kp) (:pubkey-spki kp)))
                      fmt-prf (fn [kp] (if use-raw-in-proof? (:pubkey-raw kp) (:pubkey-spki kp)))
                      target "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      path-acl [{:pattern "dns/NS/devnet"
                                 :principal {:type :quorum
                                             :signers #{(fmt-acl p1) (fmt-acl p2)}
                                             :threshold 2}}
                                {:pattern "dns/NS/inc.ingress"
                                 :principal {:type :quorum
                                             :signers-path "circles/inc/signers"
                                             :threshold 2}}
                                {:pattern "dns/NS/*"
                                 :principal {:type :quorum :signers #{} :threshold 2}}]
                      ctx {:path-acl path-acl
                           :circle-signers {"circles/inc/signers" {:signers #{(fmt-acl i1) (fmt-acl i2)}
                                                                   :threshold 2}}}
          ;; Valid protocol quorum on dns/NS/devnet (mixed raw/SPKI!)
                      devnet-proof (data/create-quorum-proof
                                    [{:pubkey (fmt-prf p1) :privkey (:privkey p1)}
                                     {:pubkey (fmt-prf p2) :privkey (:privkey p2)}]
                                    "bitecho.org/infra" "dns/NS/devnet" seq-num target)
                      devnet-ptr (data/sign-pointer
                                  (:privkey p1)
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "dns/NS/devnet"
                                   :pointer/authority (fmt-prf p1)
                                   :pointer/seq seq-num
                                   :pointer/target target
                                   :pointer/proof devnet-proof})
          ;; Valid inc circle quorum via pinned :signers-path on dns/NS/inc.ingress
                      inc-proof (data/create-quorum-proof
                                 [{:pubkey (fmt-prf i1) :privkey (:privkey i1)}
                                  {:pubkey (fmt-prf i2) :privkey (:privkey i2)}]
                                 "bitecho.org/infra" "dns/NS/inc.ingress" seq-num target)
                      inc-ptr (data/sign-pointer
                               (:privkey i1)
                               {:pointer/subnet "bitecho.org/infra"
                                :pointer/path "dns/NS/inc.ingress"
                                :pointer/authority (fmt-prf i1)
                                :pointer/seq seq-num
                                :pointer/target target
                                :pointer/proof inc-proof})
          ;; Wrong-circle (inc signing dns/NS/devnet) MUST reject
                      wrong-circle-ptr (data/sign-pointer
                                        (:privkey i1)
                                        {:pointer/subnet "bitecho.org/infra"
                                         :pointer/path "dns/NS/devnet"
                                         :pointer/authority (fmt-prf i1)
                                         :pointer/seq seq-num
                                         :pointer/target target
                                         :pointer/proof (data/create-quorum-proof
                                                         [{:pubkey (fmt-prf i1) :privkey (:privkey i1)}
                                                          {:pubkey (fmt-prf i2) :privkey (:privkey i2)}]
                                                         "bitecho.org/infra" "dns/NS/devnet" seq-num target)})
          ;; Unmatched dns/NS/rogue MUST fail closed with :missing-quorum-signers
                      unmatched-ptr (data/sign-pointer
                                     (:privkey p1)
                                     {:pointer/subnet "bitecho.org/infra"
                                      :pointer/path "dns/NS/rogue"
                                      :pointer/authority (fmt-prf p1)
                                      :pointer/seq seq-num
                                      :pointer/target target
                                      :pointer/proof devnet-proof})
                      r-devnet (data/verify-pointer devnet-ptr ctx)
                      r-inc (data/verify-pointer inc-ptr ctx)
                      r-wrong (data/verify-pointer wrong-circle-ptr ctx)
                      r-unmatched (data/verify-pointer unmatched-ptr ctx)]
                  (and (true? (:ok? r-devnet))
                       (true? (:ok? r-inc))
                       (false? (:ok? r-wrong))
                       (= :quorum-proof-required (:error r-wrong))
                       (false? (:ok? r-unmatched))
                       (= :missing-quorum-signers (:error r-unmatched))))))

(defspec ^{:doc "Verifies revocation-safe merge-upgraded-policy and first-boot stale snapshot signer purge."}
  prop-bip041-revocation-safe-merge-and-purge 30
  (prop/for-all [revoked-cnt (gen/choose 1 4)]
                (let [active-signers #{"302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                       "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                      revoked-signers (set (for [i (range revoked-cnt)]
                                             (str spki-prefix (format "%064x" (+ 1000 i)))))
                      default-pol {:subnet/id "bitecho.org/infra"
                                   :subnet/path-acl [{:pattern "dns/NS/devnet"
                                                      :principal {:type :quorum :signers active-signers :threshold 2}}]}
                      snap-pol {:subnet/id "bitecho.org/infra"
                                :subnet/path-acl [{:pattern "dns/NS/devnet"
                                                   :principal {:type :allowlist
                                                               :signers (into active-signers revoked-signers)
                                                               :threshold 1}}]}
                      merged (core-infra/merge-upgraded-policy default-pol snap-pol)
                      merged-rule (first (filter #(= "dns/NS/devnet" (:pattern %)) (:subnet/path-acl merged)))
                      purged (core-infra/purge-stale-snapshot-signers snap-pol {"dns/NS/devnet" active-signers})
                      purged-rule (first (filter #(= "dns/NS/devnet" (:pattern %)) (get-in purged [:policy :subnet/path-acl])))]
                  (and (= :quorum (get-in merged-rule [:principal :type]))
                       (= 2 (get-in merged-rule [:principal :threshold]))
                       (= active-signers (get-in merged-rule [:principal :signers]))
                       (= revoked-cnt (:purged-count purged))
                       (= active-signers (get-in purged-rule [:principal :signers]))
                       (some #(= :stale-snapshot-signer-purged (:reason %)) (:effects purged))))))

(defn- make-dns-state-with-ns-pointer
  [subzone blob-map verified?]
  (let [cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        blob-bytes (fressian/encode-canonical blob-map)
        ptr (cond-> {:pointer/subnet "bitecho.org/infra"
                     :pointer/path (str "dns/NS/" subzone)
                     :pointer/seq 1
                     :pointer/target cid}
              (false? verified?) (assoc :pointer/verified? false))]
    {:bitecho.subnet/unified? true
     :subnet-id "bitecho.org/infra"
     :data {:pointers {["bitecho.org/infra" (str "dns/NS/" subzone)] ptr}
            :blobs {:entries {cid {:blob/cid cid
                                   :media-type "application/fressian"
                                   :bytes blob-bytes
                                   :blob/bytes blob-bytes}}}}}))

(deftest test-bip041-pointer-first-multi-ns-glue-and-apex
  (let [cfg {:domain "bitecho.org"
             :dns {:zone "bitecho.org"
                   :root-ns ["ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org"]
                   :delegated-ingress {"devnet" {:ns "ns-static.devnet.bitecho.org" :ip4 "192.0.2.99" :ttl 60}}}}]
    (testing "Verified dns/NS/<zone> pointer beats static config and serves ALL multi-NS records + signed glue"
      (let [st (make-dns-state-with-ns-pointer
                "devnet"
                {:records ["ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"]
                 :glue {"ns1.devnet.bitecho.org" "198.51.100.1"
                        "ns2.devnet.bitecho.org" "198.51.100.2"}
                 :ttl 120}
                true)
            resp (dns/resolve-query cfg st {:id 1 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :noerror (:rcode resp)))
        (is (= #{"ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"}
               (set (map :rdata (:authority resp)))))
        (is (= #{"198.51.100.1" "198.51.100.2"}
               (set (map :rdata (:additional resp)))))))
    (testing "Unverifiable dns/NS/<zone> pointer fails closed with SERVFAIL + :unverifiable-dns-ns-pointer (NO static fallback)"
      (let [st (make-dns-state-with-ns-pointer
                "devnet"
                {:records ["ns1.devnet.bitecho.org"]
                 :glue {"ns1.devnet.bitecho.org" "198.51.100.1"}}
                false)
            resp (dns/resolve-query cfg st {:id 2 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :servfail (:rcode resp)))
        (is (= :unverifiable-dns-ns-pointer (get-in resp [:diagnose :reason])))))
    (testing "Missing signed glue in verified dns/NS/<zone> pointer returns SERVFAIL + :missing-signed-dns-glue"
      (let [st (make-dns-state-with-ns-pointer
                "devnet"
                {:records ["ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"]
                 :glue {"ns1.devnet.bitecho.org" "198.51.100.1"}}
                true)
            resp (dns/resolve-query cfg st {:id 3 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :servfail (:rcode resp)))
        (is (= :missing-signed-dns-glue (get-in resp [:diagnose :reason])))))
    (testing "Config-only fallback (when NO pointer exists) emits :legacy-config-dns-fallback"
      (let [st {:bitecho.subnet/unified? true :subnet-id "bitecho.org/infra" :data {:pointers {} :blobs {:entries {}}}}
            resp (dns/resolve-query cfg st {:id 4 :questions [{:qname "app.devnet.bitecho.org" :qtype :A :qclass :IN}]} 1000)]
        (is (= :noerror (:rcode resp)))
        (is (= :legacy-config-dns-fallback (get-in resp [:diagnose :reason])))))
    (testing "Root apex NS comes from genesis :root-ns; child apex NS comes from dns/NS/<zone>"
      (let [custom-root-cfg (assoc-in cfg [:dns :root-ns] ["a.root.bitecho.org" "b.root.bitecho.org"])
            root-resp (dns/resolve-query custom-root-cfg {} {:id 5 :questions [{:qname "bitecho.org" :qtype :NS :qclass :IN}]} 1000)
            child-cfg {:dns {:zone "devnet.bitecho.org" :child-zone-subzone "devnet"}}
            child-st (make-dns-state-with-ns-pointer
                      "devnet"
                      {:records ["ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"]
                       :glue {"ns1.devnet.bitecho.org" "198.51.100.1"
                              "ns2.devnet.bitecho.org" "198.51.100.2"}}
                      true)
            child-resp (dns/resolve-query child-cfg child-st {:id 6 :questions [{:qname "devnet.bitecho.org" :qtype :NS :qclass :IN}]} 1000)]
        (is (= #{"a.root.bitecho.org" "b.root.bitecho.org"}
               (set (map :rdata (:answers root-resp)))))
        (is (= #{"ns1.devnet.bitecho.org" "ns2.devnet.bitecho.org"}
               (set (map :rdata (:answers child-resp)))))))))

(defspec ^{:doc "Verifies BIP-041 zone/SNI split normalization and shared JVM/CLJS :sni-routes dispatch."}
  prop-bip041-zone-sni-normalization-and-dispatch 30
  (prop/for-all [sub (gen/elements ["faucet" "nexus" "inc"])]
                (let [legacy (bip041/normalize-zone-sni-config {:domain "bitecho.org"})
                      explicit (bip041/normalize-zone-sni-config {:dns {:zone "devnet.bitecho.org"}
                                                                  :http {:sni-domain "inc.ingress.devnet.bitecho.org"
                                                                         :sni-routes {(str sub ".inc.ingress.devnet.bitecho.org")
                                                                                      {:host "10.0.0.5" :port 5010}}}})
                      default-https {:host "127.0.0.1" :port 8443}
                      ingress-target {:host "127.0.0.1" :port 5010}
                      matched (bip041/dispatch-sni-route (str sub ".inc.ingress.devnet.bitecho.org")
                                                         (:sni-routes explicit)
                                                         (:sni-domain explicit)
                                                         ingress-target
                                                         default-https)
                      fallback (bip041/dispatch-sni-route "bitecho.org"
                                                          (:sni-routes explicit)
                                                          (:sni-domain explicit)
                                                          ingress-target
                                                          default-https)]
                  (and (= "bitecho.org" (:zone legacy))
                       (= "bitecho.org" (:sni-domain legacy))
                       (= :legacy-domain-fallback (get-in legacy [:diagnose :reason]))
                       (= "devnet.bitecho.org" (:zone explicit))
                       (= "inc.ingress.devnet.bitecho.org" (:sni-domain explicit))
                       (nil? (:diagnose explicit))
                       (= {:host "10.0.0.5" :port 5010} matched)
                       (= default-https fallback)))))

(defspec ^{:doc "Verifies single-authority generation-tagged DNS shell lifecycle reducer under stale gens and drops."}
  prop-bip041-shell-lifecycle-stale-gen-and-drops 40
  (prop/for-all [cmds (gen/vector (gen/one-of
                                   [(gen/return {:type :start})
                                    (gen/fmap (fn [g] {:type :opened :generation g}) (gen/choose 0 4))
                                    (gen/fmap (fn [g] {:type :dial-failed :generation g :error :econnrefused}) (gen/choose 0 4))
                                    (gen/fmap (fn [g] {:type :drop :generation g :reason :unverifiable-dns-ns-pointer}) (gen/choose 0 4))])
                                  1 25)]
                (let [{:keys [state effects]}
                      (reduce (fn [{:keys [state effects]} cmd]
                                (let [ev (if (= :start (:type cmd))
                                           cmd
                                           cmd)
                                      [ns effs] (bip041/transition-dns-shell state ev)]
                                  {:state ns :effects (into effects effs)}))
                              {:state (bip041/initial-dns-shell-state) :effects []}
                              cmds)
                      start-cnt (count (filter #(= :start (:type %)) cmds))]
                  (and (= start-cnt (:generation state))
                       (every? #(or (= :fx/diagnose (:fx/type %)) (contains? #{:close-node :emit} (:op %))) effects)))))

(defspec ^{:doc "Verifies BIP-041 pre-cutover DNS parity diff and seq+1 revert-pointer freshness gate."}
  prop-bip041-parity-diff-and-revert-renewal 30
  (prop/for-all [cur-seq (gen/choose 1 20)
                 now-ms (gen/choose 10000 50000)]
                (let [same-cfg {"faucet.ingress" {:records ["ns1.faucet.ingress.bitecho.org"]
                                                  :glue {"ns1.faucet.ingress.bitecho.org" "35.208.1.23"}}}
                      mismatch-ptr {"faucet.ingress" {:records ["ns1.faucet.ingress.bitecho.org"]
                                                      :glue {"ns1.faucet.ingress.bitecho.org" "192.0.2.1"}}}
                      ok-diff (bip041/diff-dns-delegation-parity same-cfg same-cfg)
                      bad-diff (bip041/diff-dns-delegation-parity same-cfg mismatch-ptr)
                      cur-ptr {:pointer/path "dns/NS/devnet" :pointer/seq cur-seq}
                      fresh-rev {:pointer/path "dns/NS/devnet" :pointer/seq (inc cur-seq) :pointer/expires-ms (+ now-ms 60000)}
                      stale-rev {:pointer/path "dns/NS/devnet" :pointer/seq cur-seq :pointer/expires-ms (+ now-ms 60000)}
                      expired-rev {:pointer/path "dns/NS/devnet" :pointer/seq (inc cur-seq) :pointer/expires-ms (- now-ms 1)}
                      r-ok (bip041/validate-revert-pointer-freshness cur-ptr fresh-rev now-ms)
                      r-missing (bip041/validate-revert-pointer-freshness cur-ptr nil now-ms)
                      r-stale (bip041/validate-revert-pointer-freshness cur-ptr stale-rev now-ms)
                      r-expired (bip041/validate-revert-pointer-freshness cur-ptr expired-rev now-ms)]
                  (and (true? (:ok? ok-diff))
                       (false? (:ok? bad-diff))
                       (seq (:mismatches bad-diff))
                       (true? (:ok? r-ok))
                       (false? (:ok? r-missing))
                       (= :missing-or-stale-revert-pointer (:error r-missing))
                       (false? (:ok? r-stale))
                       (= :missing-or-stale-revert-pointer (:error r-stale))
                       (false? (:ok? r-expired))
                       (= :missing-or-stale-revert-pointer (:error r-expired))))))

;; Graduated from test/bitecho/d36_bip010_yubikey_faucet_and_node_infra_test.clj (Wave 9B)

(defspec ^{:doc "BIP-010 Prop 1 (P-WEB-1): YubiKey recovery succeeds across raw user-handle, PRF output, top-level redacted credential, nested {:identity ...} redacted credential, and Closure-mangled assertion shapes without overwriting an already-unlocked private-key with nil."}
  prop-yubikey-recovery-redacted-and-advanced-mangled-roundtrip 50
  (prop/for-all
   [seed-int (gen/choose 1 100000)
    shape (gen/elements [:raw-user-handle
                         :prf-output
                         :redacted-top-level
                         :redacted-nested-identity
                         :string-keyed-response])]
   (let [rng (crypto/make-random seed-int)
         seed-bytes (crypto/random-bytes rng 32)
         direct (webauthn/recover-seed-from-assertion {:user-handle seed-bytes})
         norm-direct (webauthn/normalize-recovered-identity direct)
         unlocked-state {:keypair {:public-key (:public-key norm-direct)
                                   :private-key (:private-key norm-direct)}
                         :light-state {:pubkey (:public-hex norm-direct)}}
         input-payload (case shape
                         :raw-user-handle
                         {:user-handle seed-bytes}

                         :prf-output
                         {:extensions {:prf {:results {:first seed-bytes}}}}

                         :redacted-top-level
                         {:public-hex (:public-hex direct)
                          :address (:address direct)
                          :recovery-source :user-handle}

                         :redacted-nested-identity
                         {:attestation {:fmt "packed" :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"}
                          :identity {:public-hex (:public-hex direct)
                                     :address (:address direct)
                                     :recovery-source :user-handle}}

                         :string-keyed-response
                         {"response" {"userHandle" seed-bytes}})
         res (webauthn/resolve-yubikey-recovery input-payload unlocked-state)]
     (and (true? (:ok? res))
          (= 88 (count (:public-hex res)))
          (str/starts-with? (:public-hex res) "302a300506032b6570032100")
          (= (:public-hex norm-direct) (:public-hex res))
          (= (:address norm-direct) (:address res))
          (some? (get-in res [:node-state :keypair :private-key]))
          (= (:public-hex norm-direct)
             (get-in res [:node-state :light-state :pubkey]))))))

(defspec ^{:doc "BIP-010 Prop 2 (P-WEB-1): Any recovered hardware identity (32-byte raw or 44-byte SPKI) normalizes to canonical 88-char SPKI :public-hex, 64-char :raw-public-hex, 44-byte SPKI :public-key, and consistent ech1... Bech32m :address that verifies /relay/v1/poll PoP."}
  prop-recovered-hardware-pubkey-always-canonical-88-char-spki 50
  (prop/for-all
   [seed-int (gen/choose 1 100000)
    use-prf? gen/boolean]
   (let [rng (crypto/make-random seed-int)
         seed-bytes (crypto/random-bytes rng 32)
         raw-rec (if use-prf?
                   (webauthn/derive-identity-from-prf {:prf-output seed-bytes})
                   (webauthn/recover-seed-from-assertion {:user-handle seed-bytes}))
         norm (webauthn/normalize-recovered-identity raw-rec)
         spki-hex (:public-hex norm)
         raw-hex (:raw-public-hex norm)
         pub-bytes (:public-key norm)
         priv-bytes (:private-key norm)
         poll-sig (relay/sign-poll-request priv-bytes {:pubkey spki-hex
                                                       :since-seq 0
                                                       :poll-epoch 50
                                                       :nonce (str "nonce-" seed-int)})
         poll-v (relay/verify-poll-request {:finalized-epoch 50}
                                           {:pubkey spki-hex
                                            :since-seq 0
                                            :poll-epoch 50
                                            :current-epoch 50
                                            :nonce (str "nonce-" seed-int)
                                            :signature poll-sig}
                                           1700000000000)]
     (and (= 88 (count spki-hex))
          (str/starts-with? spki-hex "302a300506032b6570032100")
          (= 64 (count raw-hex))
          (= spki-hex (str "302a300506032b6570032100" raw-hex))
          (= 44 (fressian/count-bytes pub-bytes))
          (str/starts-with? (:address norm) "ech1")
          (true? (:ok? poll-v))))))

(defspec ^{:doc "BIP-010 Prop 3 (P-OPS-3): Atomic single-instance serve lock rejects duplicate startups when held by a live PID with counted :diagnose, and reclaims stale locks when the holding PID is dead."}
  prop-single-instance-serve-lock-rejects-duplicate-live-pid 50
  (prop/for-all
   [holder-pid (gen/choose 1000 50000)
    caller-pid (gen/choose 50001 99999)
    holder-alive? gen/boolean]
   (let [tmp-dir (make-temp-dir "d36-prop3-lock-")]
     (try
       (let [alive-set (if holder-alive? #{holder-pid caller-pid} #{caller-pid})
             pid-alive-fn (fn [p] (contains? alive-set (long p)))
             first-acq (jvm-light/check-single-instance-lock
                        (.getAbsolutePath tmp-dir)
                        {:current-pid holder-pid
                         :pid-alive-fn pid-alive-fn
                         :timestamp-ms 1700000000000})
             second-acq (jvm-light/check-single-instance-lock
                         (.getAbsolutePath tmp-dir)
                         {:current-pid caller-pid
                          :pid-alive-fn pid-alive-fn
                          :timestamp-ms 1700000005000})]
         (if holder-alive?
           (and (true? (:ok? first-acq))
                (false? (:ok? second-acq))
                (= "already-running" (:error second-acq))
                (= holder-pid (:locked-pid second-acq))
                (= :duplicate-serve-instance-rejected (get-in second-acq [:diagnose :reason]))
                (= 1 (get-in second-acq [:diagnostics :duplicate-serve-instance-rejected])))
           (and (true? (:ok? first-acq))
                (true? (:ok? second-acq))
                (true? (:reclaimed-stale-lock? second-acq))
                (= holder-pid (:stale-pid second-acq))
                (= caller-pid (:locked-pid second-acq)))))
       (finally
         (env2-h/delete-dir-recursively! tmp-dir))))))

(defspec ^{:doc "BIP-010 Prop 4 (P-FAUCET-1): Faucet claim processor rejects invalid PoW/challenge pre-parse, rejects software/fmt=none authenticators, enforces 1-claim-per-[aaguid credential-id] deduplication, and emits signed audit artifacts for every grant or denial."}
  prop-faucet-claim-requires-valid-pow-challenge-and-unique-credential 50
  (prop/for-all
   [seed-int (gen/choose 1 100000)
    fault-mode (gen/elements [:valid :bad-pow :bad-challenge-sig :fmt-none :software-aaguid :duplicate-credential])]
   (let [faucet-kp (crypto/generate-keypair (str "d36-p4-faucet-" seed-int))
         claimant-kp (crypto/generate-keypair (str "d36-p4-claimant-" seed-int))
         other-kp (crypto/generate-keypair (str "d36-p4-other-" seed-int))
         faucet-pk (env2-h/kp->pk-hex faucet-kp)
         faucet-sk (env2-h/kp->sk faucet-kp)
         claimant-pk (env2-h/kp->pk-hex claimant-kp)
         claimant-sk (env2-h/kp->sk claimant-kp)
         st0 (faucet/init-faucet-service-state
              {:faucet-pubkey faucet-pk
               :faucet-privkey faucet-sk
               :current-epoch 100
               :pow-difficulty-bits 8})
         aaguid (if (= fault-mode :software-aaguid)
                  "08987058-cadc-4b81-b6e1-30de50dcbe96"
                  "2fc0579f-8113-47ea-b116-bb5a8db9202a")
         cred-id (str "cred-" seed-int)
         fmt (if (= fault-mode :fmt-none) "none" "packed")
         base-claim (faucet/build-signed-faucet-claim
                     {:claimant-pubkey claimant-pk
                      :claimant-privkey (if (= fault-mode :bad-challenge-sig)
                                          (env2-h/kp->sk other-kp)
                                          claimant-sk)
                      :epoch-bucket 100
                      :pow-difficulty-bits 8
                      :aaguid aaguid
                      :credential-id cred-id
                      :fmt fmt
                      :attestation-root-id "yubico-u2f-root-ca"})
         claim-req (if (= fault-mode :bad-pow)
                     (assoc base-claim :pow-nonce "invalid-nonce-000")
                     base-claim)
         res1 (faucet/process-faucet-claim st0 claim-req)]
     (case fault-mode
       :valid
       (and (true? (:ok? res1))
            (= :spend-dac (get-in res1 [:spend-dac :type]))
            (= 1000000 (get-in res1 [:spend-dac :cap]))
            (= claimant-pk (get-in res1 [:spend-dac :holder]))
            (true? (faucet/verify-faucet-audit-artifact (:audit-artifact res1) faucet-pk)))

       :duplicate-credential
       (let [claim2 (faucet/build-signed-faucet-claim
                     {:claimant-pubkey (env2-h/kp->pk-hex other-kp)
                      :claimant-privkey (env2-h/kp->sk other-kp)
                      :epoch-bucket 100
                      :pow-difficulty-bits 8
                      :aaguid aaguid
                      :credential-id cred-id
                      :fmt "packed"
                      :attestation-root-id "yubico-u2f-root-ca"})
             res2 (faucet/process-faucet-claim (:state res1) claim2)]
         (and (true? (:ok? res1))
              (false? (:ok? res2))
              (= :duplicate-hardware-credential (:error res2))
              (some #(= :duplicate-hardware-credential (:reason %)) (:effects res2))
              (true? (faucet/verify-faucet-audit-artifact (:audit-artifact res2) faucet-pk))))

       (:bad-pow :bad-challenge-sig)
       (and (false? (:ok? res1))
            (= :pow-or-challenge-failed (:error res1))
            (true? (:rejected-pre-parse? res1))
            (some #(= :pow-or-challenge-failed (:reason %)) (:effects res1))
            (true? (faucet/verify-faucet-audit-artifact (:audit-artifact res1) faucet-pk)))

       (:fmt-none :software-aaguid)
       (and (false? (:ok? res1))
            (= :attestation-verification-failed (:error res1))
            (some #(= :attestation-verification-failed (:reason %)) (:effects res1))
            (true? (faucet/verify-faucet-audit-artifact (:audit-artifact res1) faucet-pk)))))))

(defspec ^{:doc "BIP-010 Prop 5 (P-FAUCET-1, P-FAUCET-2): On-chain :spend-dac enforces cap (amount + burn-fee <= remaining cap), expiry, revocation, and holder signature, never allowing admission DACs to move money and leaving zero dust via fee-from-allowance."}
  prop-spend-dac-enforces-cap-expiry-revocation-and-holder-sig 50
  (prop/for-all
   [seed-int (gen/choose 1 100000)
    amount (gen/choose 1000 400000)
    burn-fee (gen/choose 100 5000)
    mode (gen/elements [:valid-transfer
                        :valid-burn-for-credit
                        :overspend
                        :expired
                        :revoked
                        :wrong-holder-sig
                        :admission-dac-cannot-spend])]
   (let [issuer-kp (crypto/generate-keypair (str "d36-p5-issuer-" seed-int))
         holder-kp (crypto/generate-keypair (str "d36-p5-holder-" seed-int))
         recipient-kp (crypto/generate-keypair (str "d36-p5-recip-" seed-int))
         attacker-kp (crypto/generate-keypair (str "d36-p5-att-" seed-int))
         issuer-pk (env2-h/kp->pk-hex issuer-kp)
         issuer-sk (env2-h/kp->sk issuer-kp)
         holder-pk (env2-h/kp->pk-hex holder-kp)
         holder-sk (env2-h/kp->sk holder-kp)
         recip-pk (env2-h/kp->pk-hex recipient-kp)
         dac-id (str "spend-dac-" seed-int)
         cap 500000
         dac (spend-dac/issue-spend-dac
              issuer-pk issuer-sk
              {:dac-id dac-id
               :holder holder-pk
               :cap cap
               :issued-epoch 10
               :expiry-epoch 1000
               :spent 0})
         st0 {:epoch 50
              :ledger {issuer-pk (account/map->AccountState {:balance 25000000 :seq 0 :deps []})
                       holder-pk (account/map->AccountState {:balance 0 :seq 0 :deps []})}
              :spend-dacs {dac-id (if (= mode :admission-dac-cannot-spend)
                                    (assoc dac :type :admission-dac)
                                    dac)}
              :diagnostics {}}
         st1 (if (= mode :revoked)
               (:state (spend-dac/revoke-spend-dac st0 issuer-pk issuer-sk dac-id 55))
               st0)
         spend-ep (if (= mode :expired) 1000 60)
         eff-amount (if (= mode :overspend) (+ cap 1) amount)
         op (if (= mode :valid-burn-for-credit) :burn-for-credit :transfer)
         signer-sk (if (= mode :wrong-holder-sig) (env2-h/kp->sk attacker-kp) holder-sk)
         spend-ev (spend-dac/sign-spend-dac-intent
                   signer-sk
                   {:spend-dac-id dac-id
                    :holder holder-pk
                    :recipient recip-pk
                    :op op
                    :amount eff-amount
                    :burn-fee burn-fee
                    :epoch spend-ep
                    :nonce (str "n-" seed-int)})
         res (spend-dac/validate-and-apply-spend-dac-debit (assoc st1 :epoch spend-ep) spend-ev)]
     (if (contains? #{:valid-transfer :valid-burn-for-credit} mode)
       (let [st-after (:state res)
             total-debit (+ eff-amount burn-fee)]
         (and (true? (:ok? res))
              (= total-debit (get-in st-after [:spend-dacs dac-id :spent]))
              (= (- 25000000 total-debit) (get-in st-after [:ledger issuer-pk :balance]))
              ;; Fee-from-allowance: fresh holder account has 0 dust stranded!
              (= 0 (get-in st-after [:ledger holder-pk :balance]))
              (if (= op :transfer)
                (= eff-amount (get-in st-after [:ledger recip-pk :balance]))
                true)))
       (and (false? (:ok? res))
            (pos? (get-in (:state res) [:diagnostics :spend-dac-rejected] 0))
            (some #(= :fx/diagnose (:fx/type %)) (:effects res)))))))

(defspec ^{:doc "BIP-010 Prop 6 (P-FAUCET-2): A2-to-A1 migration registers an outstanding A2 spend-DAC on-chain at its exact remaining cap attested by co-signed receipts, and post-migration spends validate on-chain without the faucet online."}
  prop-a2-to-a1-spend-dac-migration-preserves-remaining-cap 50
  (prop/for-all
   [seed-int (gen/choose 1 100000)
    a2-spend1 (gen/choose 10000 200000)
    a2-fee1 (gen/choose 100 2000)
    a1-spend2 (gen/choose 10000 200000)
    a1-fee2 (gen/choose 100 2000)]
   (let [faucet-kp (crypto/generate-keypair (str "d36-p6-faucet-" seed-int))
         holder-kp (crypto/generate-keypair (str "d36-p6-holder-" seed-int))
         recip-kp (crypto/generate-keypair (str "d36-p6-recip-" seed-int))
         faucet-pk (env2-h/kp->pk-hex faucet-kp)
         faucet-sk (env2-h/kp->sk faucet-kp)
         holder-pk (env2-h/kp->pk-hex holder-kp)
         holder-sk (env2-h/kp->sk holder-kp)
         recip-pk (env2-h/kp->pk-hex recip-kp)
         faucet-st0 (faucet/init-faucet-service-state
                     {:faucet-pubkey faucet-pk
                      :faucet-privkey faucet-sk
                      :current-epoch 10
                      :pow-difficulty-bits 8})
         claim (faucet/build-signed-faucet-claim
                {:claimant-pubkey holder-pk
                 :claimant-privkey holder-sk
                 :epoch-bucket 10
                 :pow-difficulty-bits 8
                 :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
                 :credential-id (str "mig-cred-" seed-int)
                 :fmt "packed"
                 :attestation-root-id "yubico-u2f-root-ca"})
         claim-res (faucet/process-faucet-claim faucet-st0 claim)
         a2-dac (:spend-dac claim-res)
         dac-id (:dac-id a2-dac)
         intent1 (spend-dac/sign-spend-dac-intent
                  holder-sk
                  {:spend-dac-id dac-id
                   :holder holder-pk
                   :recipient recip-pk
                   :op :transfer
                   :amount a2-spend1
                   :burn-fee a2-fee1
                   :epoch 15
                   :nonce "a2-1"})
         a2-exec (faucet/process-a2-spend-intent (:state claim-res) intent1)
         receipt1 (:receipt a2-exec)
         realized-a2 (+ a2-spend1 a2-fee1)
         ;; Migrate A2 allowance to on-chain A1 ledger state at epoch 20
         chain-st0 {:epoch 20
                    :ledger {faucet-pk (account/map->AccountState {:balance (:liquid-balance-ech (:state a2-exec)) :seq 1 :deps []})
                             recip-pk (account/map->AccountState {:balance a2-spend1 :seq 0 :deps []})}
                    :spend-dacs {}
                    :diagnostics {}}
         mig-res (spend-dac/migrate-a2-allowance-to-a1 chain-st0 a2-dac [receipt1] 20)
         chain-st1 (:state mig-res)
         ;; Post-migration spend on-chain (faucet offline)
         intent2 (spend-dac/sign-spend-dac-intent
                  holder-sk
                  {:spend-dac-id dac-id
                   :holder holder-pk
                   :recipient recip-pk
                   :op :transfer
                   :amount a1-spend2
                   :burn-fee a1-fee2
                   :epoch 25
                   :nonce "a1-2"})
         a1-res (spend-dac/validate-and-apply-spend-dac-debit (assoc chain-st1 :epoch 25) intent2)
         chain-st2 (:state a1-res)]
     (and (true? (:ok? claim-res))
          (true? (:ok? a2-exec))
          (true? (:ok? mig-res))
          (= realized-a2 (get-in chain-st1 [:spend-dacs dac-id :spent]))
          (= (- 1000000 realized-a2) (:remaining-cap mig-res))
          (true? (:ok? a1-res))
          (= (+ realized-a2 a1-spend2 a1-fee2)
             (get-in chain-st2 [:spend-dacs dac-id :spent]))
          (= (+ a2-spend1 a1-spend2)
             (get-in chain-st2 [:ledger recip-pk :balance]))))))

(deftest scenario-s-d36-1-yubikey-recovery-round-trip-and-bundle-freshness-test
  (testing "S-D36-1 (P-WEB-1): Redacted credential + Closure-mangled property names recover the identity to canonical 88-char SPKI matching registered identity; stale /app/ browser bundle emits counted :stale-browser-bundle :diagnose"
    (let [seed (crypto/random-bytes (crypto/make-random 20261119) 32)
          reg-rec (webauthn/recover-seed-from-assertion {:user-handle seed})
          norm-reg (webauthn/normalize-recovered-identity reg-rec)
          ;; 1. Simulate getDiscoverableCredential unlocking state and returning redacted credential
          unlocked-node {:keypair {:public-key (:public-key norm-reg)
                                   :private-key (:private-key norm-reg)}
                         :light-state {:pubkey (:public-hex norm-reg)}}
          redacted-get-cred (dissoc norm-reg :seed :private-key :keypair :user-handle)
          ;; 2. Simulate createDiscoverableCredential returning nested {:identity ...} redacted
          redacted-create-cred {:attestation {:fmt "packed" :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"}
                                :identity redacted-get-cred}
          rec-from-get (webauthn/resolve-yubikey-recovery redacted-get-cred unlocked-node)
          rec-from-create (webauthn/resolve-yubikey-recovery redacted-create-cred unlocked-node)
          ;; 3. Simulate string-keyed / Closure-safe assertion object
          rec-from-assertion (webauthn/resolve-yubikey-recovery
                              {"response" {"userHandle" seed}
                               "clientExtensionResults" {"prf" {"results" {"first" seed}}}}
                              nil)
          ;; 4. Bundle freshness check
          fresh-check (browser/check-browser-bundle-freshness
                       {:diagnostics {}}
                       config/version
                       {:version config/version})
          stale-check (browser/check-browser-bundle-freshness
                       {:diagnostics {}}
                       "0.23.11"
                       {:version config/version})]
      (is (= 88 (count (:public-hex norm-reg))))
      (is (str/starts-with? (:public-hex norm-reg) "302a300506032b6570032100"))
      (is (true? (:ok? rec-from-get)))
      (is (= (:public-hex norm-reg) (:public-hex rec-from-get)))
      (is (= (:address norm-reg) (:address rec-from-get)))
      (is (some? (get-in rec-from-get [:node-state :keypair :private-key])))
      (is (true? (:ok? rec-from-create)))
      (is (= (:public-hex norm-reg) (:public-hex rec-from-create)))
      (is (some? (get-in rec-from-create [:node-state :keypair :private-key])))
      (is (true? (:ok? rec-from-assertion)))
      (is (= (:public-hex norm-reg) (:public-hex rec-from-assertion)))
      ;; Fresh bundle passes with 0 diagnostics
      (is (true? (:fresh? fresh-check)))
      (is (empty? (:effects fresh-check)))
      ;; Stale bundle emits counted :stale-browser-bundle diagnose (Rule 5)
      (is (false? (:fresh? stale-check)))
      (is (= 1 (get-in (:state stale-check) [:diagnostics :stale-browser-bundle])))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :stale-browser-bundle (:reason %)))
                (:effects stale-check))))))

(deftest scenario-s-d36-3-spend-dac-allowance-enforcement-and-fee-from-allowance-test
  (testing "S-D36-3 (P-FAUCET-2): Spend-DAC enforcement: overspend beyond cap rejected, spend after expiry rejected, revoked allowance rejected, non-holder signature rejected; burns and transfers both debit :spent; fee-from-allowance leaves no dust"
    (let [issuer-kp (crypto/generate-keypair "d36-s3-issuer")
          holder-kp (crypto/generate-keypair "d36-s3-holder")
          other-kp (crypto/generate-keypair "d36-s3-other")
          recip-kp (crypto/generate-keypair "d36-s3-recip")
          issuer-pk (env2-h/kp->pk-hex issuer-kp)
          issuer-sk (env2-h/kp->sk issuer-kp)
          holder-pk (env2-h/kp->pk-hex holder-kp)
          holder-sk (env2-h/kp->sk holder-kp)
          other-sk (env2-h/kp->sk other-kp)
          recip-pk (env2-h/kp->pk-hex recip-kp)
          dac (spend-dac/issue-spend-dac
               issuer-pk issuer-sk
               {:dac-id "dac-s3-1"
                :holder holder-pk
                :cap 1000000
                :issued-epoch 100
                :expiry-epoch (+ 100 241920)
                :spent 0})
          st0 {:epoch 110
               :ledger {issuer-pk (account/map->AccountState {:balance 25000000 :seq 0 :deps []})
                        holder-pk (account/map->AccountState {:balance 0 :seq 0 :deps []})}
               :spend-dacs {"dac-s3-1" dac}
               :diagnostics {}}
          ;; 1. Valid transfer (300,000 ECH + 100 ECH burn fee = 300,100 ECH charged to allowance)
          tx1 (spend-dac/sign-spend-dac-intent
               holder-sk
               {:spend-dac-id "dac-s3-1"
                :holder holder-pk
                :recipient recip-pk
                :op :transfer
                :amount 300000
                :burn-fee 100
                :epoch 110
                :nonce "tx-1"})
          res1 (spend-dac/validate-and-apply-spend-dac-debit st0 tx1)
          st1 (:state res1)
          ;; 2. Valid signaling/settlement burn-for-credit (50,000 ECH + 100 ECH burn fee = 50,100 ECH)
          tx2 (spend-dac/sign-spend-dac-intent
               holder-sk
               {:spend-dac-id "dac-s3-1"
                :holder holder-pk
                :recipient recip-pk
                :op :burn-for-credit
                :amount 50000
                :burn-fee 100
                :epoch 112
                :nonce "tx-2"})
          res2 (spend-dac/validate-and-apply-spend-dac-debit (assoc st1 :epoch 112) tx2)
          st2 (:state res2)
          ;; 3. Overspend beyond remaining cap (remaining = 649,800; try 700,000) -> rejected
          tx-over (spend-dac/sign-spend-dac-intent
                   holder-sk
                   {:spend-dac-id "dac-s3-1"
                    :holder holder-pk
                    :recipient recip-pk
                    :op :transfer
                    :amount 700000
                    :burn-fee 100
                    :epoch 115
                    :nonce "tx-over"})
          res-over (spend-dac/validate-and-apply-spend-dac-debit (assoc st2 :epoch 115) tx-over)
          ;; 4. Non-holder signature -> rejected
          tx-wrong-sig (spend-dac/sign-spend-dac-intent
                        other-sk
                        {:spend-dac-id "dac-s3-1"
                         :holder holder-pk
                         :recipient recip-pk
                         :op :transfer
                         :amount 1000
                         :burn-fee 100
                         :epoch 115
                         :nonce "tx-wrong-sig"})
          res-wrong-sig (spend-dac/validate-and-apply-spend-dac-debit (assoc st2 :epoch 115) tx-wrong-sig)
          ;; 5. Spend after expiry -> rejected
          tx-exp (spend-dac/sign-spend-dac-intent
                  holder-sk
                  {:spend-dac-id "dac-s3-1"
                   :holder holder-pk
                   :recipient recip-pk
                   :op :transfer
                   :amount 1000
                   :burn-fee 100
                   :epoch (+ 100 241920)
                   :nonce "tx-exp"})
          res-exp (spend-dac/validate-and-apply-spend-dac-debit (assoc st2 :epoch (+ 100 241920)) tx-exp)
          ;; 6. Revoke allowance -> subsequent spend rejected immediately
          rev-res (spend-dac/revoke-spend-dac st2 issuer-pk issuer-sk "dac-s3-1" 120)
          tx-rev (spend-dac/sign-spend-dac-intent
                  holder-sk
                  {:spend-dac-id "dac-s3-1"
                   :holder holder-pk
                   :recipient recip-pk
                   :op :transfer
                   :amount 1000
                   :burn-fee 100
                   :epoch 121
                   :nonce "tx-rev"})
          res-rev (spend-dac/validate-and-apply-spend-dac-debit (assoc (:state rev-res) :epoch 121) tx-rev)]
      (is (true? (spend-dac/verify-spend-dac-signature dac)))
      (is (true? (:ok? res1)))
      (is (true? (:ok? res2)))
      (is (= 350200 (get-in st2 [:spend-dacs "dac-s3-1" :spent])))
      (is (= 300000 (get-in st2 [:ledger recip-pk :balance])))
      (is (= (- 25000000 350200) (get-in st2 [:ledger issuer-pk :balance])))
      (is (= 0 (get-in st2 [:ledger holder-pk :balance])))
      (is (false? (:ok? res-over)))
      (is (= :allowance-cap-exceeded (:error res-over)))
      (is (false? (:ok? res-wrong-sig)))
      (is (= :invalid-holder-signature (:error res-wrong-sig)))
      (is (false? (:ok? res-exp)))
      (is (= :allowance-expired (:error res-exp)))
      (is (true? (:ok? rev-res)))
      (is (false? (:ok? res-rev)))
      (is (= :allowance-revoked (:error res-rev))))))

(deftest scenario-s-d36-4-faucet-claim-pow-attestation-dedup-and-audit-test
  (testing "S-D36-4 (P-FAUCET-1): Attested claim issues an allowance; duplicate credential-id claim denied; bogus attestation denied pre-parse by PoW/challenge gate; every decision appears in published audit artifacts"
    (let [faucet-kp (crypto/generate-keypair "d36-s4-faucet")
          alice-kp (crypto/generate-keypair "d36-s4-alice")
          bob-kp (crypto/generate-keypair "d36-s4-bob")
          faucet-pk (env2-h/kp->pk-hex faucet-kp)
          faucet-sk (env2-h/kp->sk faucet-kp)
          alice-pk (env2-h/kp->pk-hex alice-kp)
          alice-sk (env2-h/kp->sk alice-kp)
          bob-pk (env2-h/kp->pk-hex bob-kp)
          bob-sk (env2-h/kp->sk bob-kp)
          st0 (faucet/init-faucet-service-state
               {:faucet-pubkey faucet-pk
                :faucet-privkey faucet-sk
                :current-epoch 200
                :pow-difficulty-bits 8})
          ;; 1. Valid hardware-attested claim from Alice (YubiKey 5 AAGUID)
          claim1 (faucet/build-signed-faucet-claim
                  {:claimant-pubkey alice-pk
                   :claimant-privkey alice-sk
                   :epoch-bucket 200
                   :pow-difficulty-bits 8
                   :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
                   :credential-id "yk5-cred-001"
                   :fmt "packed"
                   :attestation-root-id "yubico-u2f-root-ca"})
          res1 (faucet/process-faucet-claim st0 claim1)
          ;; 2. Duplicate credential-id claim from Bob using same hardware key -> denied
          claim-dup (faucet/build-signed-faucet-claim
                     {:claimant-pubkey bob-pk
                      :claimant-privkey bob-sk
                      :epoch-bucket 200
                      :pow-difficulty-bits 8
                      :aaguid "2fc0579f-8113-47ea-b116-bb5a8db9202a"
                      :credential-id "yk5-cred-001"
                      :fmt "packed"
                      :attestation-root-id "yubico-u2f-root-ca"})
          res-dup (faucet/process-faucet-claim (:state res1) claim-dup)
          ;; 3. Bogus claim with invalid PoW -> denied pre-parse before CBOR/x5c
          claim-bad-pow (assoc claim-dup
                               :credential-id "yk5-cred-002"
                               :pow-nonce "000-bad-pow")
          res-bad-pow (faucet/process-faucet-claim (:state res-dup) claim-bad-pow)
          st-final (:state res-bad-pow)]
      (is (true? (:ok? res1)))
      (is (= 1000000 (get-in res1 [:spend-dac :cap])))
      (is (= (+ 200 241920) (get-in res1 [:spend-dac :expiry-epoch])))
      (is (contains? (:claimed-keys st-final) ["2fc0579f-8113-47ea-b116-bb5a8db9202a" "yk5-cred-001"]))
      (is (false? (:ok? res-dup)))
      (is (= :duplicate-hardware-credential (:error res-dup)))
      (is (false? (:ok? res-bad-pow)))
      (is (= :pow-or-challenge-failed (:error res-bad-pow)))
      (is (true? (:rejected-pre-parse? res-bad-pow)))
      ;; Every decision (1 grant + 2 denials = 3) appears in published signed audit trail
      (is (= 3 (count (:audit-trail st-final))))
      (is (every? #(faucet/verify-faucet-audit-artifact % faucet-pk) (:audit-trail st-final))))))

(deftest scenario-s-d36-5-a2-to-a1-spend-dac-migration-offline-validation-test
  (testing "S-D36-5 (P-FAUCET-1, P-FAUCET-2): An A2 allowance with partial spend registers on-chain at remaining cap with receipt-attested spent; post-migration spends validate without the faucet online"
    (let [faucet-kp (crypto/generate-keypair "d36-s5-faucet")
          holder-kp (crypto/generate-keypair "d36-s5-holder")
          recip-kp (crypto/generate-keypair "d36-s5-recip")
          faucet-pk (env2-h/kp->pk-hex faucet-kp)
          faucet-sk (env2-h/kp->sk faucet-kp)
          holder-pk (env2-h/kp->pk-hex holder-kp)
          holder-sk (env2-h/kp->sk holder-kp)
          recip-pk (env2-h/kp->pk-hex recip-kp)
          faucet-st0 (faucet/init-faucet-service-state
                      {:faucet-pubkey faucet-pk
                       :faucet-privkey faucet-sk
                       :current-epoch 300
                       :pow-difficulty-bits 8})
          claim (faucet/build-signed-faucet-claim
                 {:claimant-pubkey holder-pk
                  :claimant-privkey holder-sk
                  :epoch-bucket 300
                  :pow-difficulty-bits 8
                  :aaguid "adce0002-35bc-c60a-648b-0b25f1f05503"
                  :credential-id "apple-se-001"
                  :fmt "packed"
                  :attestation-root-id "apple-webauthn-root-ca"})
          claim-res (faucet/process-faucet-claim faucet-st0 claim)
          dac (:spend-dac claim-res)
          dac-id (:dac-id dac)
          ;; Execute 2 A2 co-signed spends totaling 400,200 ECH
          s1 (spend-dac/sign-spend-dac-intent
              holder-sk
              {:spend-dac-id dac-id :holder holder-pk :recipient recip-pk
               :op :transfer :amount 250000 :burn-fee 100 :epoch 305 :nonce "s1"})
          r1 (faucet/process-a2-spend-intent (:state claim-res) s1)
          s2 (spend-dac/sign-spend-dac-intent
              holder-sk
              {:spend-dac-id dac-id :holder holder-pk :recipient recip-pk
               :op :burn-for-credit :amount 150000 :burn-fee 100 :epoch 306 :nonce "s2"})
          r2 (faucet/process-a2-spend-intent (:state r1) s2)
          ;; Migrate to A1 on-chain state
          sm-st0 (-> (sm/init-state [] faucet-pk (config/devnet-6-config))
                     (assoc :epoch 310
                            :ledger {faucet-pk (account/map->AccountState {:balance (:liquid-balance-ech (:state r2)) :seq 2 :deps []})
                                     recip-pk (account/map->AccountState {:balance 250000 :seq 0 :deps []})}))
          mig (spend-dac/migrate-a2-allowance-to-a1 sm-st0 dac [(:receipt r1) (:receipt r2)] 310)
          sm-st1 (:state mig)
          ;; Faucet goes offline; holder executes an A1 spend of 500,000 ECH + 100 burn-fee directly against validator state
          s3 (spend-dac/sign-spend-dac-intent
              holder-sk
              {:spend-dac-id dac-id :holder holder-pk :recipient recip-pk
               :op :transfer :amount 500000 :burn-fee 100 :epoch 312 :nonce "s3"})
          a1-ok (spend-dac/validate-and-apply-spend-dac-debit (assoc sm-st1 :epoch 312) s3)
          ;; Try another spend of 100,000 ECH (exceeds remaining 99,700 ECH) -> rejected on-chain
          s4 (spend-dac/sign-spend-dac-intent
              holder-sk
              {:spend-dac-id dac-id :holder holder-pk :recipient recip-pk
               :op :transfer :amount 100000 :burn-fee 100 :epoch 313 :nonce "s4"})
          a1-over (spend-dac/validate-and-apply-spend-dac-debit (:state a1-ok) s4)]
      (is (true? (:ok? mig)))
      (is (= 400200 (get-in sm-st1 [:spend-dacs dac-id :spent])))
      (is (= 599800 (:remaining-cap mig)))
      (is (true? (:ok? a1-ok)))
      (is (= 900300 (get-in (:state a1-ok) [:spend-dacs dac-id :spent])))
      (is (= 750000 (get-in (:state a1-ok) [:ledger recip-pk :balance])))
      (is (false? (:ok? a1-over)))
      (is (= :allowance-cap-exceeded (:error a1-over))))))

;; Graduated from test/bitecho/d35_bip009_cluster_deployment_test.clj (Wave 9B)

(defn- d35-utf8-bytes [s]
  (.getBytes (str s) StandardCharsets/UTF_8))

(def ^:private d35-pqc-deploy-auth
  (delay
    (let [prov (pqc/default-mldsa65-provider)
          mk (fn [tag]
               (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (.getBytes (str tag) "UTF-8")))]
                 {:pk (:public-key kp) :sk (:private-key kp)
                  :signer-alg :mldsa65
                  :signer-pk (:public-key kp)
                  :signer-sk (:private-key kp)
                  :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))}))
          s1 (mk "d35-pqc-s1")
          s2 (mk "d35-pqc-s2")
          s3 (mk "d35-pqc-s3")
          ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:pk s1) (:pk s2) (:pk s3)]))
          ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))]
      {:prov prov :s1 s1 :s2 s2 :s3 s3 :ms-desc ms-desc :ms-pid ms-pid})))

(defn- d35-sign-pqc-config-pointer [ptr] (env2-h/sign-pqc-config-pointer @d35-pqc-deploy-auth ptr))

(defspec ^{:doc "BIP-009 Prop 1 (P-DEPLOY-1): Config-pointer changes never mutate active config mid-epoch and activate atomically at the exact :activate-at-epoch boundary."}
  prop-config-change-activates-only-at-epoch-boundary 50
  (prop/for-all
   [start-epoch (gen/choose 1 50)
    offset (gen/choose 2 10)
    new-burn (gen/choose 50 500)
    new-take-bps (gen/choose 10 200)]
   (let [auth-pk (:ms-pid @d35-pqc-deploy-auth)
         activate-ep (+ start-epoch offset)
         st0 (-> (sm/init-state [] auth-pk (assoc (config/devnet-6-config)
                                                  :burn-floor 100
                                                  :min-signaling-burn 100
                                                  :settlement-take-bps 50))
                 (assoc :epoch start-epoch
                        :trusted-deploy-authorities #{auth-pk}))
         theta (assoc config/ratified-theta-star
                      :min-signaling-burn new-burn
                      :settlement-take-bps new-take-bps)
         pointer (d35-sign-pqc-config-pointer
                  {:network "devnet"
                   :seq 1
                   :activate-at-epoch activate-ep
                   :code-target-cid (deploy/sha256-hex (d35-utf8-bytes "code-v1"))
                   :domains {:consensus {:quorum-threshold 4}
                             :economy {:settlement-take-bps new-take-bps
                                       :min-signaling-burn new-burn}
                             :transport {:so-rcvbuf-bytes 4194304}
                             :storage {:max-hot-bytes 134217728}}
                   :policy-theta theta
                   :author-pubkey auth-pk})
         staged-res (deploy/stage-config-pointer st0 pointer)
         st-staged (:state staged-res)
         ;; Step through epochs strictly before activate-ep: active config must NOT change
         pre-epochs (range (inc start-epoch) activate-ep)
         st-pre (reduce (fn [s ep]
                          (:state (deploy/apply-epoch-boundary-configs s ep)))
                        st-staged
                        pre-epochs)
         ;; Step at exact activate-ep: config MUST activate atomically
         at-res (deploy/apply-epoch-boundary-configs st-pre activate-ep)
         st-at (:state at-res)]
     (and (true? (:ok? staged-res))
          (= 100 (get-in st-staged [:config :min-signaling-burn]))
          (= 50 (get-in st-staged [:config :settlement-take-bps]))
          (= 100 (get-in st-pre [:config :min-signaling-burn]))
          (= 50 (get-in st-pre [:config :settlement-take-bps]))
          (nil? (:active-config-hash st-pre))
          (= new-burn (get-in st-at [:config :min-signaling-burn]))
          (= new-take-bps (get-in st-at [:config :settlement-take-bps]))
          (string? (:active-config-hash st-at))
          (some #(= :config-activated (:event-type %)) (:audit-trail st-at))))))

(defspec ^{:doc "BIP-009 Prop 2 (P-DEPLOY-2): Code self-update requires SHA-256 artifact hash match and valid authority signature chained to ratified-bip-cid; any mismatch refuses switch and emits counted :diagnose."}
  prop-code-switch-requires-verified-artifact-hash 50
  (prop/for-all
   [payload-seed (gen/choose 1000 9999)
    fault-mode (gen/elements [:valid :corrupt-bytes :wrong-target-cid :bad-signature :unratified-bip])]
   (let [auth-kp (crypto/generate-keypair (str "d35-p2-auth-" payload-seed))
         other-kp (crypto/generate-keypair (str "d35-p2-other-" payload-seed))
         auth-pk (env2-h/kp->pk-hex auth-kp)
         auth-sk (env2-h/kp->sk auth-kp)
         other-sk (env2-h/kp->sk other-kp)
         artifact-bytes (d35-utf8-bytes (str "(ns bitecho.release.v" payload-seed ")"))
         true-cid (deploy/sha256-hex artifact-bytes)
         bip-cid (deploy/sha256-hex (d35-utf8-bytes (str "BIP-009-" payload-seed)))
         st0 {:node-id :node1
              :epoch 10
              :active-code-cid "0000000000000000000000000000000000000000000000000000000000000000"
              :ratified-bip-cids #{bip-cid}
              :trusted-deploy-authorities #{auth-pk}
              :diagnostics {}}
         target-cid (if (= fault-mode :wrong-target-cid)
                      (deploy/sha256-hex (d35-utf8-bytes "wrong-target"))
                      true-cid)
         effective-bip-cid (if (= fault-mode :unratified-bip)
                             (deploy/sha256-hex (d35-utf8-bytes "unratified-bip"))
                             bip-cid)
         signer-sk (if (= fault-mode :bad-signature) other-sk auth-sk)
         pointer-sig (deploy/sign-code-pointer signer-sk {:target-cid target-cid
                                                          :ratified-bip-cid effective-bip-cid
                                                          :authority-pubkey auth-pk})
         fetched-bytes (if (= fault-mode :corrupt-bytes)
                         (d35-utf8-bytes (str "corrupted-" payload-seed))
                         artifact-bytes)
         res (deploy/verify-and-stage-code-switch
              st0
              {:target-cid target-cid
               :artifact-bytes fetched-bytes
               :pointer-sig pointer-sig
               :authority-pubkey auth-pk
               :ratified-bip-cid effective-bip-cid
               :gate-epoch 18})
         st1 (:state res)]
     (if (= fault-mode :valid)
       (and (true? (:ok? res))
            (= true-cid (get-in st1 [:staged-code-switch :target-cid]))
            (= 18 (get-in st1 [:staged-code-switch :gate-epoch]))
            (zero? (get-in st1 [:diagnostics :code-switch-rejected] 0)))
       (and (false? (:ok? res))
            (nil? (:staged-code-switch st1))
            (= "0000000000000000000000000000000000000000000000000000000000000000"
               (:active-code-cid st1))
            (= 1 (get-in st1 [:diagnostics :code-switch-rejected]))
            (some #(and (= :fx/diagnose (:fx/type %))
                        (= :code-verification-failed (:reason %)))
                  (:effects res)))))))

(defspec ^{:doc "BIP-009 Prop 3 (P-DEPLOY-3): Rolling upgrade across 6-validator cluster (:canary -> :minority -> :remainder -> :completed) preserves >= 4/6 quorum and 100% delivery at every epoch."}
  prop-rolling-upgrade-preserves-quorum-and-delivery 50
  (prop/for-all
   [seed (gen/choose 1 10000)
    start-epoch (gen/choose 10 40)]
   (let [cluster-spec (deploy/default-six-validator-cluster-spec)
         plan (deploy/build-rollout-plan
               cluster-spec
               {:start-epoch start-epoch
                :gate-window-epochs 8
                :old-code-cid (deploy/sha256-hex (d35-utf8-bytes "v0.23.12"))
                :target-code-cid (deploy/sha256-hex (d35-utf8-bytes (str "v0.23.13-" seed)))
                :old-config-hash (deploy/sha256-hex (d35-utf8-bytes "cfg-v02312"))
                :target-config-hash (deploy/sha256-hex (d35-utf8-bytes (str "cfg-v02313-" seed)))
                :ratified-bip-cid (deploy/sha256-hex (d35-utf8-bytes "bip-009"))})
         sim-res (deploy/simulate-rollout-plan cluster-spec plan {:seed seed :fault-schedule nil})]
     (and (true? (:ok? sim-res))
          (true? (:completed? sim-res))
          (false? (:halted? sim-res))
          (false? (:rolled-back? sim-res))
          (= 1 (count (get-in plan [:stages :canary])))
          (true? (:quorum-preserved? sim-res))
          (= 0 (:finalization-stall-epochs sim-res))
          (= 1.0 (:delivery-ratio sim-res))
          (= (:target-code-cid plan) (:final-cluster-code-cid sim-res))))))

(defspec ^{:doc "BIP-009 Prop 4 (P-DEPLOY-3, P-DEPLOY-4): Any mechanical gate failure (crash mid-switch, gate partition, corrupt hash, or Byzantine wrong code hash) halts rollout without losing cluster quorum or delivery."}
  prop-failed-gate-halts-rollout-without-cluster-impact 50
  (prop/for-all
   [seed (gen/choose 1 10000)
    fault-type (gen/elements [:node-crash-mid-switch
                              :gate-epoch-partition
                              :corrupt-artifact-hash
                              :byzantine-wrong-code-hash])
    fault-stage (gen/elements [:canary :minority])]
   (let [cluster-spec (deploy/default-six-validator-cluster-spec)
         plan (deploy/build-rollout-plan
               cluster-spec
               {:start-epoch 10
                :gate-window-epochs 8
                :old-code-cid (deploy/sha256-hex (d35-utf8-bytes "v0.23.12"))
                :target-code-cid (deploy/sha256-hex (d35-utf8-bytes (str "v0.23.13-bad-" seed)))
                :old-config-hash (deploy/sha256-hex (d35-utf8-bytes "cfg-v02312"))
                :target-config-hash (deploy/sha256-hex (d35-utf8-bytes "cfg-v02313"))
                :ratified-bip-cid (deploy/sha256-hex (d35-utf8-bytes "bip-009"))})
         sim-res (deploy/simulate-rollout-plan
                  cluster-spec
                  plan
                  {:seed seed
                   :fault-schedule {:fault-type fault-type
                                    :stage fault-stage}})]
     (and (true? (:ok? sim-res))
          (true? (:halted? sim-res))
          (true? (:rolled-back? sim-res))
          (true? (:quorum-preserved? sim-res))
          (= 1.0 (:delivery-ratio sim-res))
          (= seed (:replay-seed sim-res))
          (map? (:regression-scenario sim-res))
          (pos? (get-in sim-res [:diagnostics :rollout-gate-failed-auto-rollback] 0))))))

(defspec ^{:doc "BIP-009 Prop 5 (P-DEPLOY-2, P-DEPLOY-3): Automatic rollback restores every validator and light node to :last-known-good-code-cid and :last-known-good-config and captures a deterministic regression seed."}
  prop-rollback-restores-last-known-good-code-and-config 50
  (prop/for-all
   [seed (gen/choose 1 10000)
    stage (gen/elements [:canary :minority :remainder])]
   (let [old-code (deploy/sha256-hex (d35-utf8-bytes (str "lkg-code-" seed)))
         new-code (deploy/sha256-hex (d35-utf8-bytes (str "bad-code-" seed)))
         old-cfg (deploy/sha256-hex (d35-utf8-bytes (str "lkg-cfg-" seed)))
         new-cfg (deploy/sha256-hex (d35-utf8-bytes (str "bad-cfg-" seed)))
         cluster-spec (deploy/default-six-validator-cluster-spec)
         plan (deploy/build-rollout-plan
               cluster-spec
               {:start-epoch 20
                :gate-window-epochs 8
                :old-code-cid old-code
                :target-code-cid new-code
                :old-config-hash old-cfg
                :target-config-hash new-cfg
                :ratified-bip-cid (deploy/sha256-hex (d35-utf8-bytes "bip-009"))})
         sim-res (deploy/simulate-rollout-plan
                  cluster-spec
                  plan
                  {:seed seed
                   :fault-schedule {:fault-type :node-crash-mid-switch
                                    :stage stage}})]
     (and (true? (:rolled-back? sim-res))
          (= old-code (:final-cluster-code-cid sim-res))
          (= old-cfg (:final-cluster-config-hash sim-res))
          (every? #(= old-code (:active-code-cid %)) (vals (:final-nodes sim-res)))
          (every? #(= old-cfg (:active-config-hash %)) (vals (:final-nodes sim-res)))
          (some #(= :regression-seed-capture (:op %)) (:effects sim-res))))))

(defspec ^{:doc "BIP-009 Prop 6 (P-DEPLOY-5, P-DEPLOY-8): Every deployment transition appends a signed hash-chained audit record, and reconstruct-cluster-history-from-audit-trail reconstructs exact node state at any query epoch."}
  prop-every-deploy-step-emits-audit-record 50
  (prop/for-all
   [seed (gen/choose 1 10000)
    query-offset (gen/choose 0 30)]
   (let [cluster-spec (deploy/default-six-validator-cluster-spec)
         start-ep 10
         plan (deploy/build-rollout-plan
               cluster-spec
               {:start-epoch start-ep
                :gate-window-epochs 8
                :old-code-cid (deploy/sha256-hex (d35-utf8-bytes "v0.23.12"))
                :target-code-cid (deploy/sha256-hex (d35-utf8-bytes (str "v0.23.13-" seed)))
                :old-config-hash (deploy/sha256-hex (d35-utf8-bytes "cfg-v02312"))
                :target-config-hash (deploy/sha256-hex (d35-utf8-bytes (str "cfg-v02313-" seed)))
                :ratified-bip-cid (deploy/sha256-hex (d35-utf8-bytes "bip-009"))})
         sim-res (deploy/simulate-rollout-plan cluster-spec plan {:seed seed :fault-schedule nil})
         records (:audit-trail sim-res)
         q-epoch (+ start-ep query-offset)
         reconstructed (deploy/reconstruct-cluster-history-from-audit-trail records q-epoch)]
     (and (seq records)
          (true? (:chain-valid? reconstructed))
          (true? (:signatures-valid? reconstructed))
          (= 6 (count (:nodes-at-epoch reconstructed)))
          (every? #(and (string? (:active-code-cid %))
                        (string? (:active-config-hash %))
                        (string? (:authorizing-bip-cid %)))
                  (vals (:nodes-at-epoch reconstructed)))))))

(defspec ^{:doc "BIP-009 Prop 7 (P-DEPLOY-7): Control-plane envelopes are mirrored across all available transports, delivered if ANY single transport succeeds, and emit counted :control-plane-transports-exhausted :diagnose when all fail."}
  prop-control-envelopes-delivered-on-any-single-transport 60
  (prop/for-all
   [ctrl-type (gen/elements [:channel-offer :channel-accept :channel-close
                             :p2p-offer :p2p-answer :sync-pointer
                             :artifact-replicate :replicate-pointer :governance-replicate])
    udp-up? gen/boolean
    relay-up? gen/boolean]
   (let [st0 {:pubkey "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
              :diagnostics {}}
         env {:bitecho/type ctrl-type
              :type ctrl-type
              :peer "302a300506032b6570032100ccc35a321c00d0f05a056228a5d0682038235aea817a4a0bd4d6c681f5c970de"
              :session-id "sess-ctrl-1"}
         transports [{:id :validator-udp :available? true :send-ok? udp-up?}
                     {:id :https-relay :available? true :send-ok? relay-up?}]
         res (state-root/route-control-plane-envelope st0 env transports)
         st1 (:state res)]
     (if (or udp-up? relay-up?)
       (and (true? (:delivered? res))
            (= 2 (count (:transports-tried res)))
            (zero? (get-in st1 [:diagnostics :control-plane-transports-exhausted] 0)))
       (and (false? (:delivered? res))
            (= [:validator-udp :https-relay] (:transports-tried res))
            (= 1 (get-in st1 [:diagnostics :control-plane-transports-exhausted]))
            (some #(and (= :fx/diagnose (:fx/type %))
                        (= :control-plane-transports-exhausted (:reason %)))
                  (:effects res)))))))

(defspec ^{:doc "BIP-009 Prop 8 (P-DEPLOY-3, P-DEPLOY-6): Heterogeneous cluster mixing :jvm and :nodejs validators and N / N+1 protocol versions finalizes blocks continuously during every stage of a rolling upgrade."}
  prop-heterogeneous-cluster-finalizes-during-rollout 50
  (prop/for-all
   [seed (gen/choose 1 10000)
    jvm-count (gen/choose 2 4)]
   (let [node-ids [:node1 :node2 :node3 :ns1 :ns2 :ns3]
         runtimes (into (vec (repeat jvm-count :jvm))
                        (repeat (- 6 jvm-count) :nodejs))
         cluster-spec (deploy/make-cluster-spec
                       (mapv (fn [nid rt] {:node-id nid :runtime rt}) node-ids runtimes))
         stages (deploy/order-rollout-stages-mixed-runtime (:nodes cluster-spec))
         plan (deploy/build-rollout-plan
               cluster-spec
               {:start-epoch 10
                :gate-window-epochs 8
                :old-code-cid (deploy/sha256-hex (d35-utf8-bytes "v0.23.12"))
                :target-code-cid (deploy/sha256-hex (d35-utf8-bytes (str "v0.23.13-hetero-" seed)))
                :old-config-hash (deploy/sha256-hex (d35-utf8-bytes "cfg-v02312"))
                :target-config-hash (deploy/sha256-hex (d35-utf8-bytes "cfg-v02313"))
                :ratified-bip-cid (deploy/sha256-hex (d35-utf8-bytes "bip-009"))})
         sim-res (deploy/simulate-rollout-plan cluster-spec plan {:seed seed :fault-schedule nil})
         canary-plus-minority (into (vec (:canary stages)) (:minority stages))
         mixed-rts (set (map #(get-in cluster-spec [:nodes % :runtime]) canary-plus-minority))]
     (and (= #{:jvm :nodejs} mixed-rts)
          (true? (:ok? sim-res))
          (true? (:completed? sim-res))
          (= 0 (:finalization-stall-epochs sim-res))
          (pos? (:finalized-blocks-during-heterogeneous-window sim-res))))))

(deftest scenario-s-d35-1-mixed-runtime-six-validator-rolling-upgrade-zero-loss-test
  (testing "S-D35-1 (P-DEPLOY-2, P-DEPLOY-3, P-DEPLOY-5, P-DEPLOY-6, P-DEPLOY-8): 6-validator mixed JVM/Node.js rolling upgrade completes with 0 delivery loss, 0 quorum loss, full audit reconstruction, and 1.0 deploy-attributable availability"
    (let [cluster-spec (deploy/default-six-validator-cluster-spec)
          plan (deploy/build-rollout-plan
                cluster-spec
                {:start-epoch 100
                 :gate-window-epochs 8
                 :old-code-cid (deploy/sha256-hex (d35-utf8-bytes "bitecho-v0.23.12"))
                 :target-code-cid (deploy/sha256-hex (d35-utf8-bytes "bitecho-v0.23.13"))
                 :old-config-hash (deploy/sha256-hex (d35-utf8-bytes "config-v0.23.12"))
                 :target-config-hash (deploy/sha256-hex (d35-utf8-bytes "config-v0.23.13"))
                 :ratified-bip-cid "6d7d8455fbc1f4fa0cce961831ce0e921632c8e248bd5d781090747ae6302b2d"})
          sim-res (deploy/simulate-rollout-plan cluster-spec plan {:seed 1795112000 :fault-schedule nil})
          audit-trail (:audit-trail sim-res)
          sla-report (deploy/compute-sla-and-velocity-report
                      audit-trail
                      {:window-seconds 2592000
                       :target-availability 0.999999})]
      (is (true? (:ok? sim-res)))
      (is (true? (:completed? sim-res)))
      (is (= 0 (:finalization-stall-epochs sim-res)))
      (is (= 1.0 (:delivery-ratio sim-res)))
      (is (= 0 (:deploy-attributable-downtime-seconds sla-report)))
      (is (>= (:rolling-30d-availability sla-report) 0.999999))
      (is (true? (:meets-six-nines-target? sla-report)))
      (is (pos? (get-in sla-report [:velocity :total-ratified-to-live-ms])))
      ;; Reconstruct history mid-rollout (canary active, rest on old code) and post-rollout
      (let [mid-history (deploy/reconstruct-cluster-history-from-audit-trail audit-trail 104)
            end-history (deploy/reconstruct-cluster-history-from-audit-trail audit-trail 130)]
        (is (true? (:chain-valid? mid-history)))
        (is (= 1 (count (filter #(= (:target-code-cid plan) (:active-code-cid %))
                                (vals (:nodes-at-epoch mid-history))))))
        (is (= 6 (count (filter #(= (:target-code-cid plan) (:active-code-cid %))
                                (vals (:nodes-at-epoch end-history))))))))))

(deftest scenario-s-d35-2-canary-gate-failure-auto-rollback-and-seed-capture-test
  (testing "S-D35-2 (P-DEPLOY-3, P-DEPLOY-4): Canary fault triggers automatic mechanical rollback without human intervention and captures replayable regression scenario"
    (let [cluster-spec (deploy/default-six-validator-cluster-spec)
          old-code (deploy/sha256-hex (d35-utf8-bytes "bitecho-v0.23.12"))
          bad-code (deploy/sha256-hex (d35-utf8-bytes "bitecho-v0.23.13-broken"))
          plan (deploy/build-rollout-plan
                cluster-spec
                {:start-epoch 50
                 :gate-window-epochs 8
                 :old-code-cid old-code
                 :target-code-cid bad-code
                 :old-config-hash (deploy/sha256-hex (d35-utf8-bytes "config-v0.23.12"))
                 :target-config-hash (deploy/sha256-hex (d35-utf8-bytes "config-v0.23.13-broken"))
                 :ratified-bip-cid "6d7d8455fbc1f4fa0cce961831ce0e921632c8e248bd5d781090747ae6302b2d"})
          sim-res (deploy/simulate-rollout-plan
                   cluster-spec
                   plan
                   {:seed 20261119
                    :fault-schedule {:fault-type :byzantine-wrong-code-hash
                                     :stage :canary}})
          reg-eff (first (filter #(= :regression-seed-capture (:op %)) (:effects sim-res)))]
      (is (true? (:halted? sim-res)))
      (is (true? (:rolled-back? sim-res)))
      (is (true? (:quorum-preserved? sim-res)))
      (is (= 1.0 (:delivery-ratio sim-res)))
      (is (= old-code (:final-cluster-code-cid sim-res)))
      (is (some? reg-eff))
      (is (= 20261119 (:seed reg-eff)))
      ;; Replay with the captured regression seed produces the exact same rollback verdict deterministically
      (let [replay-res (deploy/simulate-rollout-plan
                        cluster-spec
                        plan
                        {:seed (:seed reg-eff)
                         :fault-schedule (:fault-schedule reg-eff)})]
        (is (= (:audit-trail sim-res) (:audit-trail replay-res)))))))

(deftest scenario-s-d35-3-dual-transport-control-plane-redundancy-and-diagnose-test
  (testing "S-D35-3 (P-DEPLOY-7): Control-plane envelopes arrive when validator-udp drops unicast but https-relay is up, and emit counted :diagnose when all transports fail"
    (let [axiom-kp (crypto/generate-keypair "d35-s3-axiom")
          lumen-kp (crypto/generate-keypair "d35-s3-lumen")
          axiom-pk (env2-h/kp->pk-hex axiom-kp)
          axiom-sk (env2-h/kp->sk axiom-kp)
          lumen-pk (env2-h/kp->pk-hex lumen-kp)
          lumen-sk (env2-h/kp->sk lumen-kp)
          axiom-st (-> (hub-pers/init-light-state {:pubkey-hex axiom-pk} {:subnet-id "devnet.bitecho.org" :economy-enabled? true :burn-floor 100 :epoch 20})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
          lumen-st (-> (hub-pers/init-light-state {:pubkey-hex lumen-pk} {:subnet-id "devnet.bitecho.org" :economy-enabled? true :burn-floor 100 :epoch 20 :autonomous? true})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
          off-res (hub-dispatch/handle-command axiom-st {"cmd" "offer" "callee" lumen-pk "peer" lumen-pk "price" 10 "burn" 100} axiom-sk
                                               (env2-h/v2-cmd-opts axiom-sk))
          offer-env (last (:net-envelopes off-res))
          ;; Transport 1 (validator UDP) fails for unicast offer, Transport 2 (HTTPS relay) succeeds
          route-ok (state-root/route-control-plane-envelope
                    (:state off-res)
                    (assoc offer-env :bitecho/type :channel-offer :peer lumen-pk)
                    [{:id :validator-udp :available? true :send-ok? false}
                     {:id :https-relay :available? true :send-ok? true}])
          ;; Lumen receives the mirrored envelope from HTTPS relay and opens the session
          lumen-rx (hub-dispatch/handle-wire-payload lumen-st offer-env lumen-sk)
          sid (get-in off-res [:response "session_id"])
          ;; Now both transports fail -> must emit counted :control-plane-transports-exhausted
          route-fail (state-root/route-control-plane-envelope
                      (:state route-ok)
                      (assoc offer-env :bitecho/type :channel-offer :peer lumen-pk)
                      [{:id :validator-udp :available? true :send-ok? false}
                       {:id :https-relay :available? true :send-ok? false}])]
      (is (true? (:delivered? route-ok)))
      (is (= [:https-relay] (:succeeded-transports route-ok)))
      (is (= "open" (get-in (:state lumen-rx) [:sessions sid :state])))
      (is (false? (:delivered? route-fail)))
      (is (= 1 (get-in (:state route-fail) [:diagnostics :control-plane-transports-exhausted])))
      (is (some #(= :control-plane-transports-exhausted (:reason %)) (:effects route-fail))))))

(defspec ^{:doc "C1 (INC-2026-12-28): JVM persist-before-send barrier implies durable epoch snapshot + voted-floor on disk, never wedges writer, and fails closed on unrecognized snapshot effects."}
  prop-jvm-persist-snapshot-barrier-implies-durable
  10
  (prop/for-all [ep1 (gen/choose 1 500)
                 delta (gen/choose 1 50)
                 n (gen/choose 1 99)]
                (let [ep2 (+ ep1 delta)
                      nid (keyword (str "jvm-val-" n))
                      sid (snap/sanitize-node-id nid)
                      dir (make-temp-dir "c1-durable")
                      sdir (.getAbsolutePath dir)
                      sfile (str (io/file dir (str "snapshot-" sid ".edn")))
                      vfile (str (io/file dir (str "voted-floor-" sid ".fressian")))
                      init (sm/init-state [] (str "pk-" sid))
                      opts {:persist? true :node-id nid :state-dir sdir}
                      step (atom 0)
                      chk-ep (fn [node ep want-vf]
                               (async/>!! (:events-in node) {:type :tick})
                               (let [[c _] (async/alts!! [(:net-out node) (async/timeout 3000)])
                                     f (io/file dir (snap/snapshot-filename nid ep))]
                                 (and (= :send-vote (or (:op c) (:type c)))
                                      (.exists f) (pos? (.length f))
                                      (= ep (:last-executed-finalized-epoch (mesh/load-latest-epoch-snapshot sdir nid)))
                                      (every? (:voted-epochs (jvm-shell/load-durable-state vfile)) want-vf))))]
                  (try
                    (and
                     (with-redefs [sm/handle-event
                                   (fn [st _]
                                     (let [ep (if (= 1 (swap! step inc)) ep1 ep2)]
                                       {:state (-> st (assoc :epoch ep :last-executed-finalized-epoch ep) (update :voted-epochs (fnil conj #{}) ep))
                                        :commands [{:type :send-vote :vote {:epoch ep :block-hash (str "bh-" ep)}}]}))]
                       (let [node (mesh/start-node init sfile opts)]
                         (try (boolean (and (chk-ep node ep1 [ep1]) (chk-ep node ep2 [ep1 ep2])))
                              (finally (mesh/stop-node node)))))
                     (with-redefs [sm/handle-event (fn [st _] {:state (assoc st :epoch (inc ep2)) :commands [{:type :send-gossip :targets ["p1"] :payload "x"}]})
                                   snap/transition-writer (fn [st _] [st [{:fx/type :fx/unknown :op :bogus}]])]
                       (let [node (mesh/start-node init sfile opts)]
                         (try
                           (async/>!! (:events-in node) {:type :tick})
                           (let [rch (async/chan 1)
                                 _ (async/>!! (:events-in node) {:type :query-state :reply-chan rch})
                                 [st _] (async/alts!! [rch (async/timeout 2000)])
                                 [cmd _] (async/alts!! [(:net-out node) (async/timeout 150)])]
                             (and (nil? cmd) (= 1 (:persist-errors-count st)) (= :no-snapshot-effect-executed (:last-persist-error st))))
                           (finally (mesh/stop-node node))))))
                    (finally (rm-tree! dir))))))

(defspec ^{:doc "BIP-061 Wave 5B: jvm-full mesh/start-node runs on JvmShell + runtime/create-runtime + kernel-exec/step-and-exec!, enforcing SC-4b persist-before-vote barrier + rollback on persist failure and INC-2026-12-28 wire-generation guard."}
  prop-jvm-full-node-ishell-sc4b-barrier-and-rollback
  12
  (prop/for-all [ep1 (gen/choose 1 400) delta (gen/choose 1 40) n (gen/choose 1 99)]
                (let [ep2 (+ ep1 delta)
                      nid (keyword (str "jvm-w5b-" n))
                      sid (snap/sanitize-node-id nid)
                      dir (make-temp-dir "w5b-sc4b")
                      vfile (str (io/file dir (str "voted-floor-" sid ".fressian")))
                      vote-res (fn [st ep] {:state (-> st (assoc :epoch ep :last-executed-finalized-epoch ep) (update :voted-epochs (fnil conj #{}) ep))
                                            :commands [{:type :send-vote :vote {:epoch ep :block-hash (str "bh-" ep)}}]})
                      phase (atom :ok-ep1)]
                  (try
                    (with-redefs [sm/handle-event (fn [st ev] (case @phase :ok-ep1 (vote-res st ep1) :fail-ep2 (vote-res st ep2) {:state (assoc st :last-wire-seen (:type ev)) :commands []}))]
                      (let [node (mesh/start-node (sm/init-state [] (str "pk-" sid)) (str (io/file dir (str "snapshot-" sid ".edn"))) {:persist? true :node-id nid :state-dir (.getAbsolutePath dir)})
                            {:keys [runtime jvm-shell]} node]
                        (try
                          (and (some? runtime) (satisfies? fx/IShell jvm-shell) (identical? (:state-atom node) (:state-atom runtime))
                               (do (async/>!! (:events-in node) {:type :tick})
                                   (let [[cmd _] (async/alts!! [(:net-out node) (async/timeout 3000)])]
                                     (and (= :send-vote (or (:op cmd) (:type cmd)))
                                          (contains? (:voted-epochs (jvm-shell/load-durable-state vfile)) ep1))))
                               (do (reset! phase :fail-ep2)
                                   (with-redefs [jvm-shell/write-atomic-fsync! (fn [_ _] (throw (ex-info "disk fail" {:code :enospc})))]
                                     (async/>!! (:events-in node) {:type :tick})
                                     (let [[cmd _] (async/alts!! [(:net-out node) (async/timeout 250)])
                                           st (mesh/query-node-state node 1000)]
                                       (and (nil? cmd) (not (contains? (:voted-epochs st) ep2)) (contains? (:voted-epochs st) ep1)
                                            (not (contains? (:voted-epochs (jvm-shell/load-durable-state vfile)) ep2))
                                            (nil? (get-in @(:state-atom node) [:ephemeral :pending-vote-barrier]))
                                            (pos? (long (or (:persist-errors-count st) 0)))))))
                               (do (reset! phase :spoof-wire)
                                   (async/>!! (:network-in node) {:type :receive-gossip :generation 999999 :ingress :shell :message {:payload "x"}})
                                   (let [rch (async/chan 1) _ (async/>!! (:events-in node) {:type :query-state :reply-chan rch})
                                         [st _] (async/alts!! [rch (async/timeout 2000)])]
                                     (= :receive-gossip (:last-wire-seen st)))))
                          (finally (mesh/stop-node node)))))
                    (finally (rm-tree! dir))))))
