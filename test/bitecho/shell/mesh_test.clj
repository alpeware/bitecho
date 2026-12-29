(ns bitecho.shell.mesh-test
  "Unit and generative tests for Bitecho mesh, node identity, and transport boundary."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.observability.core :as obs]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.http :as http-shell]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.infra :as shell-infra]
            [bitecho.shell.mesh :as mesh]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.sieve.core :as sieve]
            [bitecho.state-machine :as sm]
            [bitecho.storage.app-release :as app-release]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.core.async :as async]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.api :as api]
            [datachannel.dtls :as dtls])
  (:import [java.io File]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute PosixFilePermissions]))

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
                (let [norm (identity/normalize-fingerprint raw)]
                  (and (string? norm)
                       (= 95 (count norm))
                       (re-matches #"^[0-9A-F]{2}(:[0-9A-F]{2}){31}$" norm)
                       (= (identity/normalize-fingerprint norm) norm)))))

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
                      evt (mesh/command->network-event cmd sender-hex)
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
                      unwrapped (mesh/unwrap-authenticated-agent-event env)
                      unwrapped-frozen (mesh/unwrap-authenticated-agent-event frozen-bytes)
                      unwrapped-thawed (mesh/unwrap-authenticated-agent-event thawed-env)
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
                         (nil? (mesh/unwrap-authenticated-agent-event mutated-payload-env))
                         true)
                       (nil? (mesh/unwrap-authenticated-agent-event tampered-env))
                       (nil? (mesh/unwrap-authenticated-agent-event wrong-sig-env))
                       (nil? (mesh/unwrap-authenticated-agent-event disallowed-env))
                       (nil? (mesh/unwrap-authenticated-agent-event (dissoc env :proof)))
                       (nil? (mesh/unwrap-authenticated-agent-event (dissoc env :from)))
                       (nil? (mesh/unwrap-authenticated-agent-event nil))))))

;; ---------------------------------------------------------------------------
;; Unit Tests
;; ---------------------------------------------------------------------------

(deftest test-normalize-fingerprint-unit
  (testing "valid uppercase colon-separated fingerprint"
    (let [fp "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"]
      (is (= fp (identity/normalize-fingerprint fp)))
      (is (= fp (identity/normalize-fingerprint (str "sha-256:" fp))))
      (is (= fp (identity/normalize-fingerprint (str "  " fp "  "))))))
  (testing "invalid fingerprints throw ExceptionInfo"
    (is (thrown? clojure.lang.ExceptionInfo (identity/normalize-fingerprint nil)))
    (is (thrown? clojure.lang.ExceptionInfo (identity/normalize-fingerprint "")))
    (is (thrown? clojure.lang.ExceptionInfo (identity/normalize-fingerprint "not-a-fingerprint")))
    (is (thrown? clojure.lang.ExceptionInfo (identity/normalize-fingerprint "11:22:33")))))

(deftest test-verify-peer-fingerprint
  (let [fp1 "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
        fp2 "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"]
    (testing "matching fingerprints return true"
      (is (true? (identity/verify-peer-fingerprint? fp1 fp1)))
      (is (true? (identity/verify-peer-fingerprint? (str "SHA-256:" (str/lower-case fp1)) fp1))))
    (testing "mismatch returns false"
      (is (false? (identity/verify-peer-fingerprint? fp1 fp2))))
    (testing "nil/blank/invalid returns false without throwing"
      (is (false? (identity/verify-peer-fingerprint? nil fp1)))
      (is (false? (identity/verify-peer-fingerprint? fp1 nil)))
      (is (false? (identity/verify-peer-fingerprint? "invalid" fp1))))))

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
    (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-test-id-" (into-array FileAttribute [])))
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
          (doseq [f (reverse (file-seq temp-dir))]
            (.delete ^File f)))))))

(deftest test-ice-random-credentials-generation-and-rotation
  (testing "HIGH 1: random ICE credential generation and automatic rotation of legacy deterministic credentials"
    (let [rnd1 (identity/generate-random-ice-creds)
          rnd2 (identity/generate-random-ice-creds)
          det (identity/deterministic-ice-creds :node-1)]
      ;; 1. Random generator shapes and entropy
      (is (= 8 (count (:ufrag rnd1))))
      (is (= 24 (count (:pwd rnd1))))
      (is (re-matches #"^[0-9a-f]{8}$" (:ufrag rnd1)))
      (is (re-matches #"^[0-9a-f]{24}$" (:pwd rnd1)))
      (is (not= (:pwd rnd1) (:pwd rnd2)) "Consecutive random ICE creds must be distinct")
      (is (not= (:pwd rnd1) (:pwd det)) "Random ICE creds must not equal deterministic creds")

      ;; 2. New identity gets random ICE creds and persists across reload
      (let [temp-dir1 (.toFile (Files/createTempDirectory "bitecho-test-rnd-id1-" (into-array FileAttribute [])))
            temp-dir2 (.toFile (Files/createTempDirectory "bitecho-test-rnd-id2-" (into-array FileAttribute [])))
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
                fp (identity/normalize-fingerprint (:fingerprint cert-data))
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
            (doseq [f (reverse (file-seq temp-dir1))] (.delete ^File f))
            (doseq [f (reverse (file-seq temp-dir2))] (.delete ^File f))))))))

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
             (mesh/extract-command-target-hexes {:type :send-gossip :targets ["hex-a" "hex-b"]})))
      (is (= ["hex-a"]
             (mesh/extract-command-target-hexes {:type :send-gossip :target "hex-a"})))
      (is (= [pub-hex]
             (mesh/extract-command-target-hexes {:type :send-push-view :targets [{:pubkey pub-bytes}]})))
      (is (= ["hex-c"]
             (mesh/extract-command-target-hexes {:type :send-push-view :targets [{:pubkey "hex-c"}]})))
      (is (= []
             (mesh/extract-command-target-hexes {:type :send-gossip}))))))

(deftest test-build-initial-node-state
  (testing "build-initial-node-state shapes treasury, custody, validators, and mesh-nodes"
    (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-test-init-state-" (into-array FileAttribute [])))
          state-dir (.getAbsolutePath temp-dir)
          id (identity/load-or-create-node-identity! state-dir :node-1)
          treasury-kp (identity/generate-ed25519-keypair-map)
          cfg {:node/id :node-1
               :treasury-pubkey (:pubkey-hex treasury-kp)
               :treasury-privkey (:privkey-hex treasury-kp)
               :cluster {:nodes {:node-1 {:pubkey (:pubkey-hex id) :fingerprint (:fingerprint id)}}
                         :validators [:node-1]}}
          state (mesh/build-initial-node-state cfg id)]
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
          (doseq [f (reverse (file-seq temp-dir))]
            (.delete ^File f)))))))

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
          out (mesh/render-statusz state 2 3)]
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
          out (mesh/render-statusz state 2 3)]
      (is (str/includes? out "notarized=451"))
      (is (str/includes? out "finalized=441")))))

(deftest test-in-memory-mesh-lifecycle
  (testing "start, run consensus ticks, and stop 3-node in-memory cluster"
    (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-mesh-cluster-" (into-array FileAttribute [])))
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
          node-a-cfg (assoc base-cfg :node/id :node-a :state-dir (str state-root "/a"))
          node-b-cfg (assoc base-cfg :node/id :node-b :state-dir (str state-root "/b"))
          node-c-cfg (assoc base-cfg :node/id :node-c :state-dir (str state-root "/c"))
          node-a (mesh/start-mesh-node! node-a-cfg {:identity id-a})
          node-b (mesh/start-mesh-node! node-b-cfg {:identity id-b})
          node-c (mesh/start-mesh-node! node-c-cfg {:identity id-c})]
      (try
        (is (some? node-a))
        (is (some? node-b))
        (is (some? node-c))
        ;; Inject ticks across 4 epochs so leaders propose, peers vote, and 3-epoch chain finalizes
        (doseq [_ (range 4)]
          (doseq [n [node-a node-b node-c]]
            (async/put! (:events-in (:shell-node n)) {:type :tick :rng (java.util.Random.)}))
          (Thread/sleep 50))
        (let [deadline (+ (System/currentTimeMillis) 2000)
              [st-a st-b st-c] (loop []
                                 (let [sa (#'mesh/query-node-state (:shell-node node-a) 500)
                                       sb (#'mesh/query-node-state (:shell-node node-b) 500)
                                       sc (#'mesh/query-node-state (:shell-node node-c) 500)]
                                   (if (and sa sb sc
                                            (seq (:finalized-blocks sa))
                                            (seq (:finalized-blocks sb))
                                            (seq (:finalized-blocks sc))
                                            (pos? (long (or (:last-executed-finalized-epoch sa) 0)))
                                            (= (sm/compute-burn-map-digest sa)
                                               (sm/compute-burn-map-digest sb)
                                               (sm/compute-burn-map-digest sc)))
                                     [sa sb sc]
                                     (if (< (System/currentTimeMillis) deadline)
                                       (do (Thread/sleep 25) (recur))
                                       [sa sb sc]))))]
          (is (some? st-a))
          (is (some? st-b))
          (is (some? st-c))
          (is (>= (:epoch st-a) 4))
          (is (seq (:blocks st-a)))
          (is (seq (:notarized-blocks st-a)))
          (is (seq (:notarized-blocks st-b)))
          (is (seq (:notarized-blocks st-c)))
          (is (seq (:finalized-blocks st-a)))
          (is (seq (:finalized-blocks st-b)))
          (is (seq (:finalized-blocks st-c)))
          (is (= (sm/compute-burn-map-digest st-a)
                 (sm/compute-burn-map-digest st-b)
                 (sm/compute-burn-map-digest st-c)))
          (is (string? (sm/compute-burn-map-digest st-a)))
          (is (= 16 (count (sm/compute-burn-map-digest st-a)))))
        (finally
          ((:stop! node-a))
          ((:stop! node-b))
          ((:stop! node-c))
          (doseq [f (reverse (file-seq temp-dir))]
            (.delete ^File f)))))))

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
      (doseq [t mesh/allowed-agent-events]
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
              res (mesh/unwrap-authenticated-agent-event env)]
          (is (some? res) (str "Expected valid v2 unwrap for " t))
          (when res
            (is (= (case t :peer-rpc-req :rpc-req :peer-rpc-res :rpc-res t) (:type res)))
            (is (= (if (= :on-deliver t) pub pid) (:sender res)))
            (is (= 2 (:envelope-version res)))))))
    (testing "malformed :artifact-blob-chunk-req returns nil fail-closed"
      (let [env (env2-h/wrap-v2 {:type :artifact-blob-chunk-req :cid "not-64-hex"} pub priv)]
        (is (nil? (mesh/unwrap-authenticated-agent-event env)))))
    (testing "disallowed consensus events return nil fail-closed"
      (doseq [t [:receive-propose :receive-vote :tick :other-arbitrary]]
        (let [evt {:type t :sample "data"}
              env (env2-h/wrap-v2 evt pub priv)
              res (mesh/unwrap-authenticated-agent-event env)]
          (is (nil? res)))))))

(deftest test-http-server-loopback-host
  (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-http-test-" (into-array FileAttribute [])))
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
        (doseq [f (reverse (file-seq temp-dir))]
          (.delete ^File f))))))

(deftest test-http-accountz-endpoint
  (testing "/accountz and /accountz?pubkey=<hex> query functionality"
    (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-http-acc-test-" (into-array FileAttribute [])))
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
          (doseq [f (reverse (file-seq temp-dir))]
            (.delete ^File f)))))))

(deftest test-snapshot-strips-secrets-and-rebinds-on-restore
  (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-snap-test-" (into-array FileAttribute [])))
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
        init-st (mesh/build-initial-node-state cfg id-map)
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
        (let [rebound (mesh/rebind-restored-state loaded cfg id-map)]
          (is (= 7 (:epoch rebound)))
          (is (some? (:keypair rebound)))
          (is (some? (:node-private-key rebound)))
          (is (some? (:treasury-privkey rebound)))
          (is (= (:pubkey-hex id-map) (:node-pubkey rebound)))))
      (finally
        (doseq [f (reverse (file-seq temp-dir))]
          (.delete ^File f))))))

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
          rebound (mesh/rebind-restored-state loaded-state cfg id-map)]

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
          rebound (mesh/rebind-restored-state loaded-state cfg id-map)]
      (is (= 16 (get-in rebound [:config :max-ancestor-sync-depth])))
      (is (= 32768 (get-in rebound [:config :max-propose-wire-bytes])))
      (is (= 256 (get-in rebound [:config :streamlet-retention-epochs]))))))

(deftest test-peer-init-malformed-fingerprint-resilient
  (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-malformed-peer-" (into-array FileAttribute [])))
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
        (doseq [f (reverse (file-seq temp-dir))]
          (.delete ^File f))))))

(deftest test-build-initial-node-state-network-preset
  (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-preset-test-" (into-array FileAttribute [])))
        state-root (.getAbsolutePath temp-dir)
        id (identity/load-or-create-node-identity! state-root :node-1)]
    (try
      (let [dev-st (mesh/build-initial-node-state {:node/id :node-1 :network :devnet} id)
            def-st (mesh/build-initial-node-state {:node/id :node-1} id)]
        (is (= 10000 (get-in dev-st [:config :tick-interval-ms])))
        (is (= 3600000 (get-in def-st [:config :tick-interval-ms]))))
      (finally
        (doseq [f (reverse (file-seq temp-dir))]
          (.delete ^File f))))))

(deftest test-write-keypair-file
  (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-kp-file-test-" (into-array FileAttribute [])))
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
        (doseq [f (reverse (file-seq temp-dir))]
          (.delete ^File f))))))

(deftest test-validate-node-config
  (let [valid-peer-fp "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"
        base-cfg {:node/id :node-1
                  :state-dir "/tmp/bitecho"
                  :cluster {:network :devnet
                            :nodes {:node-1 {:ip "127.0.0.1"
                                             :port 5000
                                             :pubkey (apply str (repeat 88 "a"))
                                             :fingerprint valid-peer-fp
                                             :ice-ufrag "ufrag1"
                                             :ice-pwd "pwd12345678901234567890"}
                                    :node-2 {:ip "127.0.0.1"
                                             :port 5001
                                             :pubkey (apply str (repeat 88 "b"))
                                             :fingerprint valid-peer-fp
                                             :ice-ufrag "ufrag2"
                                             :ice-pwd "pwd22345678901234567890"}}}}
        res (mesh/validate-node-config base-cfg)]
    (is (true? (:valid? res)))
    (is (nil? (:error res)))

    (testing "fails when config is not a map"
      (let [r (mesh/validate-node-config "not-a-map")]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) "map"))))

    (testing "fails when node-id is missing or not a keyword"
      (let [r (mesh/validate-node-config (dissoc base-cfg :node/id))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) "keyword"))))

    (testing "fails when state-dir is missing or blank"
      (let [r (mesh/validate-node-config (assoc base-cfg :state-dir ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":state-dir"))))

    (testing "fails when cluster configuration is not a map"
      (let [r (mesh/validate-node-config (assoc base-cfg :cluster "invalid"))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) "Cluster"))))

    (testing "fails when peer has invalid or missing ip"
      (let [r (mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :ip] ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":ip"))))

    (testing "fails when peer has invalid or non-positive port"
      (let [r (mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :port] 0))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":port"))))

    (testing "fails when peer has invalid pubkey hex"
      (let [r (mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :pubkey] "not-hex-88"))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":pubkey"))))

    (testing "fails when peer has malformed fingerprint"
      (let [r (mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :fingerprint] "bad-fingerprint"))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":fingerprint"))))

    (testing "fails when peer is missing ice credentials"
      (let [r (mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :ice-ufrag] ""))]
        (is (false? (:valid? r)))
        (is (str/includes? (:error r) ":ice-ufrag")))
      (let [r (mesh/validate-node-config (assoc-in base-cfg [:cluster :nodes :node-2 :ice-pwd] ""))]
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
        unwrapped (mesh/unwrap-authenticated-agent-event frozen)]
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
          (is (nil? (mesh/unwrap-authenticated-agent-event tampered))))))))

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
      (is (every? #(= {:type :keepalive} (:data %)) @sent)))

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
             :identity {:pubkey-hex (apply str (repeat 88 "a"))
                        :fingerprint "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"
                        :cert-data {}
                        :ice-creds {:ufrag "ufragloc" :pwd "pwdlocal12345678901234"}}
             :node-idx {:node-local 0 :node-remote 1}
             :nodes-cfg {:node-local {:port 5000}
                         :node-remote {:ip "127.0.0.1"
                                       :port 5001
                                       :pubkey (apply str (repeat 88 "b"))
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
        (is (some? (mesh/conn-last-rx-at conn)))

        ;; Test on-open updates last-rx-at and sets channel-id
        (let [t0 (mesh/conn-last-rx-at conn)]
          (Thread/sleep 2)
          (on-open {})
          (let [c (get @peer-conns peer-pk)]
            (is (> (mesh/conn-last-rx-at c) t0))
            (is (= 0 (mesh/conn-channel-id c)))
            (is (= :open (:phase c)))
            (is (true? (:ok? c)))))

        ;; Test on-message with :keepalive updates last-rx-at and does not put to network-in
        (let [t1 (mesh/conn-last-rx-at (get @peer-conns peer-pk))]
          (Thread/sleep 2)
          (on-msg {:payload (fressian/encode-wire {:type :keepalive})})
          (let [c (get @peer-conns peer-pk)]
            (is (> (mesh/conn-last-rx-at c) t1))
            (is (nil? (async/poll! network-in)))))

        ;; Test on-message with regular event puts to network-in (N-1 raw Fressian compat on DTLS)
        (let [t2 (mesh/conn-last-rx-at (get @peer-conns peer-pk))]
          (Thread/sleep 2)
          (on-msg {:payload (fressian/encode-wire {:type :receive-gossip :data "hello"})})
          (let [c (get @peer-conns peer-pk)]
            (is (> (mesh/conn-last-rx-at c) t2))
            (let [received (async/poll! network-in)]
              (is (some? received))
              (is (= :receive-gossip (:type received)))
              (is (= "hello" (:data received))))))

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
          (is (nil? (mesh/conn-channel-id c)))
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
                (let [initial-conn (mesh/init-mesh-conn-state)]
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
                            [new-conn effects] (mesh/transition-mesh-conn conn event)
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
                      rebound-res (mesh/rebind-agent-conn-sender @conns-atom anon-key-2 sender-pk cid-num now2)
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
                       (let [[after-stale-close eff-close] (mesh/transition-mesh-conn rebound2
                                                                                      {:type :on-close :node node-1 :generation 1})
                             [after-stale-msg eff-msg] (mesh/transition-mesh-conn after-stale-close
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
    (let [peer-conns (atom {"peer1" (assoc (mesh/init-mesh-conn-state) :phase :open :ok? true :generation 1 :dropped 2 :ignored-stale 1)})
          agent-conns (atom {"agent1" (assoc (mesh/init-mesh-conn-state) :phase :open :ok? true :generation 2 :dropped 1 :ignored-stale 0)})
          summary (mesh/mesh-conn-diagnostics-summary @peer-conns @agent-conns)]
      (is (= 3 (:conn_dropped summary)))
      (is (= 1 (:conn_stale summary)))
      (is (contains? (:peers summary) "peer1"))
      (is (contains? (:agents summary) "agent1"))
      (is (= "open" (get-in summary [:peers "peer1" :phase])))
      (is (= 2 (get-in summary [:peers "peer1" :dropped])))
      (is (= 1 (get-in summary [:peers "peer1" :ignored_stale]))))
    (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-http-connz-test-" (into-array FileAttribute [])))
          state-root (.getAbsolutePath temp-dir)
          id (identity/load-or-create-node-identity! state-root :node-1)
          cfg {:node/id :node-1
               :state-dir state-root
               :http {:enabled? true :port 0 :host "127.0.0.1"}
               :transport :in-memory}
          node (mesh/start-mesh-node! cfg {:identity id})]
      (try
        (reset! (:peer-conns node) {"peer1" (assoc (mesh/init-mesh-conn-state) :phase :open :ok? true :channel-id 0 :generation 1 :dropped 2 :ignored-stale 1)})
        (reset! (:agent-conns node) {"agent1" (assoc (mesh/init-mesh-conn-state) :phase :open :ok? true :channel-id 0 :generation 2 :dropped 1 :ignored-stale 3)})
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
          (doseq [f (reverse (file-seq temp-dir))]
            (.delete ^File f)))))))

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
          handler (#'mesh/make-agent-connection-handler shell-node agent-conns)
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
    (let [initial-conn (mesh/init-mesh-conn-state)
          ;; Record 1024 message IDs: "msg-1" .. "msg-1024"
          conn-1024 (reduce (fn [c i]
                              (first (mesh/transition-mesh-conn c {:type :record-sent-msg :msg-id (str "msg-" i)})))
                            initial-conn
                            (range 1 1025))]
      (is (= 1024 (count (:sent-msg-ids conn-1024))))
      (is (= 1024 (count (:sent-msg-order conn-1024))))
      (is (contains? (:sent-msg-ids conn-1024) "msg-1"))
      (is (contains? (:sent-msg-ids conn-1024) "msg-1024"))
      ;; Now insert the 1025th message ID: "msg-1025"
      (let [[conn-1025 _] (mesh/transition-mesh-conn conn-1024 {:type :record-sent-msg :msg-id "msg-1025"})]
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
          agent-conns (atom {agent-pub (assoc (mesh/init-mesh-conn-state)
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
        (is (= #{"m1" "m2"} (mesh/conn-sent-msg-ids (get @agent-conns agent-pub))))

        ;; 2. Second replay to same agent must be a complete no-op (no duplicates!)
        (#'mesh/replay-cached-gossip-to-agent! shell-node agent-conns agent-pub)
        (is (= 2 (count @sends)) "No duplicate messages sent on second replay")

        ;; 3. Forward new gossip to agents
        (let [frozen-m3 (fressian/encode-wire {:type :receive-gossip :message {:message-id "m3" :content "hello-3"}})]
          (#'mesh/forward-gossip-to-agents! agent-conns frozen-m3 nil)
          (is (= 3 (count @sends)) "m3 sent on first forward")
          (is (contains? (mesh/conn-sent-msg-ids (get @agent-conns agent-pub)) "m3"))

          ;; 4. Forward same m3 again: must be deduped (no duplicate sent!)
          (#'mesh/forward-gossip-to-agents! agent-conns frozen-m3 nil)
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
          parsed (mesh/parse-statusz-line line)]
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
        (is (nil? (mesh/unwrap-authenticated-agent-event env)))))

    (testing ":settle-intent accepts valid intent over Envelope v2"
      (let [valid-intent {:type :settle-intent
                          :payer alice-pub-hex
                          :receiver bob-pub-hex
                          :amount 1000
                          :epoch 1}
            env (env2-h/wrap-v2 valid-intent alice-pub-hex alice-priv)
            unwrapped (mesh/unwrap-authenticated-agent-event env)]
        (is (some? unwrapped))
        (is (= alice-pid (:sender unwrapped)))
        (is (= alice-pub-hex (:payer unwrapped)))))

    (testing ":on-deliver rejects inner transfer with tampered signature"
      (let [tf (assoc (account/create-transfer bob-priv {:sender bob-pub-hex :receiver alice-pub-hex :amount 100 :seq 1 :deps []})
                      :amount 999)
            payload (vec (.getBytes ^String (pr-str {:transfer (into {} tf)}) "UTF-8"))
            env (env2-h/wrap-v2 {:type :on-deliver :payload payload :message-id "msg-1"} alice-pub-hex alice-priv)]
        (is (nil? (mesh/unwrap-authenticated-agent-event env)))))

    (testing ":on-deliver accepts valid signed inner transfer over Envelope v2"
      (let [tf (account/create-transfer alice-priv {:sender alice-pub-hex :receiver bob-pub-hex :amount 100 :seq 1 :deps []})
            payload (vec (.getBytes ^String (pr-str {:transfer (into {} tf)}) "UTF-8"))
            env (env2-h/wrap-v2 {:type :on-deliver :payload payload :message-id "msg-1"} alice-pub-hex alice-priv)
            unwrapped (mesh/unwrap-authenticated-agent-event env)]
        (is (some? unwrapped))
        (is (= alice-pub-hex (:sender unwrapped)))))

    (testing ":register-home-set accepts valid signed envelope over Envelope v2"
      (let [valid {:type :register-home-set :callee alice-pub-hex :candidates [{:node-id "node1" :price 10}] :price 10}
            env (env2-h/wrap-v2 valid alice-pub-hex alice-priv)
            unwrapped (mesh/unwrap-authenticated-agent-event env)]
        (is (some? unwrapped))
        (is (= alice-pid (:sender unwrapped)))
        (is (= alice-pub-hex (:callee unwrapped)))))

    (testing ":submit-vouchers rejects forged or invalid DeliveryAck signature"
      (let [forged-ack (rendezvous/create-delivery-ack bob-priv alice-pub-hex :node1 1 "offer-hash" 1 10)
            tampered-ack (assoc forged-ack :cumulative-debit 999999)
            env (env2-h/wrap-v2 {:type :submit-vouchers :vouchers [tampered-ack] :epoch 1} alice-pub-hex alice-priv)]
        (is (nil? (mesh/unwrap-authenticated-agent-event env)))))

    (testing ":submit-vouchers accepts valid signed DeliveryAck vouchers"
      (let [valid-ack (rendezvous/create-delivery-ack alice-priv alice-pub-hex :node1 1 "offer-hash" 1 10)
            env (env2-h/wrap-v2 {:type :submit-vouchers :vouchers [valid-ack] :epoch 1} alice-pub-hex alice-priv)
            unwrapped (mesh/unwrap-authenticated-agent-event env)]
        (is (some? unwrapped))
        (is (= alice-pid (:sender unwrapped)))
        (is (= 1 (count (:vouchers unwrapped))))))))

(deftest test-ensure-fressian-wire-bytes-garbage-rejection
  (testing "ensure-fressian-wire-bytes accepts valid map and encodes to Fressian"
    (let [m {:type :gossip :id "msg-1" :payload "hello"}
          encoded (mesh/ensure-fressian-wire-bytes m)]
      (is (bytes? encoded))
      (is (not (fressian/nippy-payload? encoded)))
      (is (= m (fressian/decode-wire encoded)))))

  (testing "ensure-fressian-wire-bytes accepts valid Fressian-encoded map"
    (let [m {:type :test :num 42}
          b (fressian/encode-wire m)]
      (is (identical? b (mesh/ensure-fressian-wire-bytes b)))))

  (testing "ensure-fressian-wire-bytes rejects legacy Nippy payload fail-closed"
    (let [nippy-bytes (byte-array [78 80 89 0 1 2 3 4])]
      (is (fressian/nippy-payload? nippy-bytes))
      (is (nil? (mesh/ensure-fressian-wire-bytes nippy-bytes)))))

  (testing "ensure-fressian-wire-bytes returns nil for arbitrary garbage byte arrays"
    (let [garbage1 (byte-array [0x01 0x02 0x03 0x04])
          garbage2 (byte-array (repeat 128 (unchecked-byte 0xff)))
          random-bytes (let [ba (byte-array 64)]
                         (.nextBytes (java.security.SecureRandom.) ba)
                         ba)]
      (is (nil? (mesh/ensure-fressian-wire-bytes garbage1)))
      (is (nil? (mesh/ensure-fressian-wire-bytes garbage2)))
      (is (nil? (mesh/ensure-fressian-wire-bytes random-bytes)))
      (is (nil? (mesh/ensure-fressian-wire-bytes (byte-array 0))))
      (is (nil? (mesh/ensure-fressian-wire-bytes nil)))
      (is (nil? (mesh/ensure-fressian-wire-bytes "not-bytes")))))

  (testing "ensure-fressian-wire-bytes returns nil for non-map Fressian payloads"
    (let [non-map-fressian (fressian/encode-wire "just-a-string")]
      (is (nil? (mesh/ensure-fressian-wire-bytes non-map-fressian))))))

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
      ;; Test allowed events
      (async/put! (:network-in node) {:type :receive-gossip})
      (async/put! (:network-in node) {:type :receive-summary})

      ;; Test disallowed events (e.g. state injection)
      (async/put! (:network-in node) {:type :tick})

      ;; Wait for processing
      (async/<!! (async/timeout 50))

      (mesh/stop-node node))))

(deftest ^{:doc "valid-network-event? allows only explicitly whitelisted events"}
  valid-network-event-test
  (is (#'mesh/valid-network-event? {:type :receive-push-view}))
  (is (#'mesh/valid-network-event? {:type :receive-summary}))
  (is (#'mesh/valid-network-event? {:type :receive-pull-request}))
  (is (#'mesh/valid-network-event? {:type :receive-gossip}))
  (is (#'mesh/valid-network-event? {:type :receive-propose}))
  (is (#'mesh/valid-network-event? {:type :receive-vote}))
  (is (#'mesh/valid-network-event? {:type :register-home-set}))
  (is (#'mesh/valid-network-event? {:type :receive-offer-header}))
  (is (#'mesh/valid-network-event? {:type :on-deliver}))
  (is (#'mesh/valid-network-event? {:type :submit-vouchers}))
  (is (#'mesh/valid-network-event? {:type :settle-intent}))
  (is (#'mesh/valid-network-event? {:type :lock-intent}))
  (is (#'mesh/valid-network-event? {:type :release-intent}))
  (is (#'mesh/valid-network-event? {:type :refund-intent}))
  (is (#'mesh/valid-network-event? {:type :query-chain-state}))
  (is (#'mesh/valid-network-event? {:type :submit-transcript}))
  (is (set/subset? mesh/allowed-agent-events @#'mesh/allowed-network-events))
  (is (not (#'mesh/valid-network-event? {:type :tick})))
  (is (not (#'mesh/valid-network-event? {:type :some-malicious-event}))))

(deftest test-start-node-survives-exceptions-and-tracks-errors
  (testing "start-node survives throwing events in go-loop and tracks event-errors-count"
    (let [initial (assoc (sm/init-state [] "test-pubkey") :test-val 42)
          node (mesh/start-node initial "/tmp/test-snap-err.edn" {:persist? false})]
      (try
        ;; Hook into sm/handle-event dynamically to throw on a specific trigger
        (with-redefs [sm/handle-event (fn [st ev]
                                        (if (= (:type ev) :exploding-event)
                                          (throw (ex-info "BOOM: simulated crash" {:cause :test}))
                                          {:state (assoc st :last-processed (:type ev))
                                           :commands []}))]
          ;; 1. Send an exploding event on events-in
          (async/put! (:events-in node) {:type :exploding-event})
          (Thread/sleep 50)
          (let [st1 (mesh/query-node-state node)]
            (is (= 1 (:event-errors-count st1)))
            (is (re-find #"BOOM: simulated crash" (str (:last-event-error st1)))))

          ;; 2. Verify go-loop is still alive by processing a normal event on events-in
          (async/put! (:events-in node) {:type :normal-event})
          (Thread/sleep 50)
          (let [st2 (mesh/query-node-state node)]
            (is (= :normal-event (:last-processed st2)))
            (is (= 1 (:event-errors-count st2))))

          ;; 3. Send exploding event on network-in
          (async/put! (:network-in node) {:type :on-deliver}) ; allowed network event, will call handle-event
          (Thread/sleep 50)
          (let [st3 (mesh/query-node-state node)]
            (is (= :on-deliver (:last-processed st3))))

          ;; 4. Exploding allowed network event
          (with-redefs [sm/handle-event (fn [_ _]
                                          (throw (RuntimeException. "network crash")))]
            (async/put! (:network-in node) {:type :settle-intent})
            (Thread/sleep 50)
            (let [st4 (mesh/query-node-state node)]
              (is (= 2 (:event-errors-count st4)))
              (is (re-find #"network crash" (str (:last-event-error st4))))))

          ;; 5. Dropped network event increments :dropped-network-events-count
          (async/put! (:network-in node) {:type :disallowed-network-event})
          (Thread/sleep 50)
          (let [st5 (mesh/query-node-state node)]
            (is (= 1 (:dropped-network-events-count st5)))))
        (finally
          (mesh/stop-node node))))))

(deftest test-state-atom-and-query-node-state
  (testing "start-node returns :state-atom and query-node-state reads it in O(1)"
    (let [initial (sm/init-state [] "test-pubkey")
          node (mesh/start-node initial "/tmp/test-snap.edn" {:persist? false})]
      (is (some? (:state-atom node)))
      (is (instance? clojure.lang.IDeref (:state-atom node)))
      (is (= "test-pubkey" (:node-pubkey (mesh/query-node-state node))))

      ;; Test channel fallback when :state-atom is absent
      (let [node-no-atom (dissoc node :state-atom)]
        (is (= "test-pubkey" (:node-pubkey (mesh/query-node-state node-no-atom :timeout-ms 500)))))

      (mesh/stop-node node))))

(deftest test-consensus-transfer-deduplicates-across-direct-and-gossip-message-ids
  (testing "handle-on-deliver keys transfer receipt-id by transfer-hash so direct and gossip deliveries deduplicate"
    (let [kp (crypto/generate-keypair)
          sender (basalt/bytes->hex (:public kp))
          receiver (apply str (repeat 64 "b"))
          peer-pub (apply str (repeat 64 "c"))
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
  (testing "R9: events-in (:tick) persists state BEFORE dispatch-commands! sends outbound commands"
    (let [events (atom [])
          initial (sm/init-state [] "test-pubkey-r9-ev")
          orig-dispatch @#'mesh/dispatch-commands!]
      (with-redefs [sm/handle-event (fn [st _ev]
                                      {:state (assoc st :r9-marker :ev-persisted)
                                       :commands [{:type :send-gossip :targets ["p1"] :payload "hi"}]})
                    mesh/save-state-to-disk (fn [_path st]
                                              (swap! events conj [:persist (:r9-marker st)])
                                              true)
                    mesh/dispatch-commands! (fn [cmds app-out net-out events-in pk]
                                              (swap! events conj [:dispatch (mapv :type cmds)])
                                              (orig-dispatch cmds app-out net-out events-in pk))]
        (let [node (mesh/start-node initial "/tmp/r9-ev-snap.bin" {:persist? true})]
          (try
            (async/>!! (:events-in node) {:type :tick})
            (let [[cmd _] (async/alts!! [(:net-out node) (async/timeout 2000)])]
              (is (= :send-gossip (:type cmd)))
              (is (= [[:persist :ev-persisted] [:dispatch [:send-gossip]]]
                     (take 2 @events))))
            (finally
              (mesh/stop-node node)))))))

  (testing "R9: network-in (with :persist-every-event? true) persists state BEFORE dispatch-commands!"
    (let [events (atom [])
          initial (sm/init-state [] "test-pubkey-r9-net")
          orig-dispatch @#'mesh/dispatch-commands!]
      (with-redefs [sm/handle-event (fn [st _ev]
                                      {:state (assoc st :r9-marker :net-persisted)
                                       :commands [{:type :send-gossip :targets ["p1"] :payload "net"}]})
                    mesh/save-state-to-disk (fn [_path st]
                                              (swap! events conj [:persist (:r9-marker st)])
                                              true)
                    mesh/dispatch-commands! (fn [cmds app-out net-out events-in pk]
                                              (swap! events conj [:dispatch (mapv :type cmds)])
                                              (orig-dispatch cmds app-out net-out events-in pk))]
        (let [node (mesh/start-node initial "/tmp/r9-net-snap.bin" {:persist? true :persist-every-event? true})]
          (try
            (async/>!! (:network-in node) {:type :receive-gossip :message {:payload "x"}})
            (let [[cmd _] (async/alts!! [(:net-out node) (async/timeout 2000)])]
              (is (= :send-gossip (:type cmd)))
              (is (= [[:persist :net-persisted] [:dispatch [:send-gossip]]]
                     (take 2 @events))))
            (finally
              (mesh/stop-node node)))))))

  (testing "R9 + Rule 5: persistence failure blocks dispatch-commands! and records counted diagnostic"
    (let [dispatched? (atom false)
          initial (sm/init-state [] "test-pubkey-r9-fail")]
      (with-redefs [sm/handle-event (fn [st _ev]
                                      {:state (assoc st :r9-marker :should-not-commit)
                                       :commands [{:type :send-gossip :targets ["p1"] :payload "blocked"}]})
                    mesh/save-state-to-disk (fn [_path _st]
                                              (throw (ex-info "disk full" {:reason :enospc})))
                    mesh/dispatch-commands! (fn [& _]
                                              (reset! dispatched? true))]
        (let [node (mesh/start-node initial "/tmp/r9-fail-snap.bin" {:persist? true :persist-every-event? true})]
          (try
            (async/>!! (:events-in node) {:type :tick})
            (let [reply-ch (async/chan 1)
                  _ (async/>!! (:events-in node) {:type :query-state :reply-chan reply-ch})
                  [st _] (async/alts!! [reply-ch (async/timeout 2000)])
                  [cmd _] (async/alts!! [(:net-out node) (async/timeout 100)])]
              (is (false? @dispatched?))
              (is (nil? cmd))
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
                      dec-v2 (env2/decode-inbound-wire-v1-or-v2 redecoded-bytes {:net-uri env2/default-net-uri})]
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

(defspec ^{:doc "Pointer snapshot saves immediately on nominal/force?, debounces with counted :diagnose on elevated/shedding."}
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
                            :pressure-state tier})]
                  (cond
                    (or force? (nil? tier) (= tier :nominal))
                    (and (true? (:persist? res))
                         (false? (:defer? res))
                         (= 0 (:delay-ms res))
                         (empty? (:effects res)))

                    (>= elapsed (:effective-interval-ms res))
                    (and (true? (:persist? res))
                         (false? (:defer? res))
                         (empty? (:effects res)))

                    :else
                    (and (false? (:persist? res))
                         (true? (:defer? res))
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
    (let [hex64 (apply str (repeat 32 "ab"))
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
          denied-cid (apply str (repeat 64 "0"))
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
      (server-shared/execute-mesh-conn-effects!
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
          denied (apply str (repeat 64 "f"))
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
          pk (apply str (repeat 64 "a"))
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
    (is (= core-infra/extension->media-type http-shell/extension->media-type))
    (is (= core-infra/default-extension-media-types http-shell/default-extension-media-types))
    (is (= (core-infra/content-type-for-file "app.js") (http-shell/content-type-for-file "app.js")))
    (is (= (core-infra/content-type-for-file "HEAD") (http-shell/content-type-for-file "HEAD")))))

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
   :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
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
          unwrapped-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
          unwrapped-shell (mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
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
        (is (nil? (core-mesh/unwrap-authenticated-agent-event tampered-env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (mesh/unwrap-authenticated-agent-event tampered-env {:current-epoch 120 :dsa-provider dsa-prov}))))
      ;; Missing principal-proof on echp1 payer must be rejected fail-closed
      (let [unsigned-ev (dissoc (env-inner-event env) :principal-proof)
            unsigned-env (wrap-id-v2 unsigned-ev payer)]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event unsigned-env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (mesh/unwrap-authenticated-agent-event unsigned-env {:current-epoch 120 :dsa-provider dsa-prov})))))))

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
          u-lock-core (core-mesh/unwrap-authenticated-agent-event lock-env {:current-epoch 120 :dsa-provider dsa-prov})
          u-lock-shell (mesh/unwrap-authenticated-agent-event lock-env {:current-epoch 120 :dsa-provider dsa-prov})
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
          u-rel-core (core-mesh/unwrap-authenticated-agent-event rel-env {:current-epoch 125 :dsa-provider dsa-prov})
          u-rel-shell (mesh/unwrap-authenticated-agent-event rel-env {:current-epoch 125 :dsa-provider dsa-prov})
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
          u-ref-core (core-mesh/unwrap-authenticated-agent-event ref-env {:current-epoch 155 :dsa-provider dsa-prov})
          u-ref-shell (mesh/unwrap-authenticated-agent-event ref-env {:current-epoch 155 :dsa-provider dsa-prov})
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
          u-valid-core (core-mesh/unwrap-authenticated-agent-event valid-env {:current-epoch 120})
          u-valid-shell (mesh/unwrap-authenticated-agent-event valid-env {:current-epoch 120})
          u-ed-core (core-mesh/unwrap-authenticated-agent-event ed-env {:current-epoch 120})
          u-ed-shell (mesh/unwrap-authenticated-agent-event ed-env {:current-epoch 120})]
      (is (= (:principal-id id) (:pubkey u-valid-core)))
      (is (= (:principal-id id) (:pubkey u-valid-shell)))
      (is (= (:ed-pub-hex id) (:pubkey u-ed-core)))
      (is (= (:ed-pub-hex id) (:pubkey u-ed-shell)))
      (is (nil? (core-mesh/unwrap-authenticated-agent-event bad-env {:current-epoch 120})))
      (is (nil? (mesh/unwrap-authenticated-agent-event bad-env {:current-epoch 120}))))))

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
           u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch ep :dsa-provider dsa-prov})
           u-shell (mesh/unwrap-authenticated-agent-event env {:current-epoch ep :dsa-provider dsa-prov})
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
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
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
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120})))
        (is (nil? (mesh/unwrap-authenticated-agent-event env {:current-epoch 120})))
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
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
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
            u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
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
            u-rewrapped (core-mesh/unwrap-authenticated-agent-event rewrapped {:current-epoch 120 :dsa-provider dsa-prov})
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
                       :deliverable-hash (apply str (repeat 64 "a"))
                       :expires-epoch 140
                       :epoch 120
                       :receipt-id "lock:e-no-created"}
                      opts)
            env (wrap-id-v2 bad-lock payer)]
        (is (nil? (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))
        (is (nil? (mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})))))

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
            u-core (core-mesh/unwrap-authenticated-agent-event env {:current-epoch 120 :dsa-provider dsa-prov})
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
                                     :deliverable-hash (apply str (repeat 64 "a"))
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
          u-rel (core-mesh/unwrap-authenticated-agent-event rel-env {:current-epoch 120 :dsa-provider dsa-prov})
          res-rel (sm/handle-event sm-c u-rel)
          extra-ref (hub-econ/attach-event-principal-proof
                     {:type :refund-intent
                      :escrow-id eid
                      :epoch 120
                      :memo "unexpected-refund-memo"
                      :receipt-id (str "refund:" eid)}
                     recv-opts)
          ref-env (wrap-id-v2 extra-ref receiver)
          u-ref (core-mesh/unwrap-authenticated-agent-event ref-env {:current-epoch 120 :dsa-provider dsa-prov})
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
          u-bc-core (core-mesh/unwrap-authenticated-agent-event bc-env {:current-epoch 120 :dsa-provider dsa-prov})
          u-bc-shell (mesh/unwrap-authenticated-agent-event bc-env {:current-epoch 120 :dsa-provider dsa-prov})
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
                   "patch_cid" (apply str (repeat 64 "e"))
                   "builder" (:principal-id builder)
                   "auditor" (:principal-id auditor)}
                  (:private (:ed-kp maint))
                  opts)
          bs-env (some #(when (= :bounty-settle (:type (env-inner-event %))) %) (:net-envelopes bs-res))
          u-bs-core (core-mesh/unwrap-authenticated-agent-event bs-env {:current-epoch 121 :dsa-provider dsa-prov})
          u-bs-shell (mesh/unwrap-authenticated-agent-event bs-env {:current-epoch 121 :dsa-provider dsa-prov})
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
                                 :patch-bundle-cid (apply str (repeat 64 "c"))
                                 :reproducible-sha256 (apply str (repeat 64 "d"))
                                 :maintainer-direct-settle? true
                                 :builder {:pubkey (:principal-id same-party)}
                                 :auditor {:pubkey (:ed-pub-hex same-party)
                                           :tests-passed? true
                                           :lint-clean? true
                                           :reproducible-sha256 (apply str (repeat 64 "d"))}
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
                                :patch-bundle-cid (apply str (repeat 64 "a"))
                                :reproducible-sha256 (apply str (repeat 64 "b"))
                                :maintainer-direct-settle? true
                                :builder {:pubkey (:principal-id builder)}
                                :auditor {:pubkey (:principal-id auditor)
                                          :tests-passed? true
                                          :lint-clean? true
                                          :reproducible-sha256 (apply str (repeat 64 "b"))}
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
                      :patch-bundle-cid (apply str (repeat 64 "a"))
                      :reproducible-sha256 (apply str (repeat 64 "b"))
                      :maintainer-direct-settle? true
                      :builder {:pubkey b}
                      :auditor {:pubkey a :tests-passed? true :lint-clean? true :reproducible-sha256 (apply str (repeat 64 "b"))}
                      :maintainer {:pubkey m :signature (basalt/bytes->hex (crypto/sign-canonical (:private ed-maint-kp) (gov/canonical-bounty-claim-payload bid (apply str (repeat 64 "a")) (apply str (repeat 64 "b")))))}})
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
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-ech1-spki {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (mesh/unwrap-authenticated-agent-event env-ech1-spki {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (false? (sm/validate-gossiped-receipt? st-v0 ev-ech1-spki)))
      (is (= :locked (get-in res-v0-noncons [:state :bounty-escrows "b-alias-v0" :status])))
      (is (nil? (get-in res-v0-noncons [:state :ledger ed-alias-ech1])))
      (is (nil? (get-in res-v0-noncons [:state :ledger ed-alias-spki])))
      (is (empty? (get-in res-v0-cons [:state :pending-receipts])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-v0)))
      ;; Check uppercase ECHP1 vs lowercase echp1 rejection across ALL paths
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-upper-v1 {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (mesh/unwrap-authenticated-agent-event env-upper-v1 {:current-epoch 120 :dsa-provider dsa-prov})))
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
                         :patch-bundle-cid (apply str (repeat 64 "a"))
                         :reproducible-sha256 (apply str (repeat 64 "b"))
                         :maintainer-direct-settle? true
                         :builder {:pubkey b}
                         :auditor {:pubkey a :tests-passed? true :lint-clean? true :reproducible-sha256 (apply str (repeat 64 "b"))}
                         :maintainer {:pubkey m :signature (basalt/bytes->hex (crypto/sign-canonical (:private ed-maint-kp) (gov/canonical-bounty-claim-payload bid (apply str (repeat 64 "a")) (apply str (repeat 64 "b")))))}})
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
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-spki-edpid {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (mesh/unwrap-authenticated-agent-event env-spki-edpid {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (false? (sm/validate-gossiped-receipt? st-v0 ev-spki-edpid)))
      (is (= :locked (get-in res-ba-noncons [:state :bounty-escrows "b-edpid-v0" :status])))
      (is (nil? (get-in res-ba-noncons [:state :ledger ed-alias-spki])))
      (is (nil? (get-in res-ba-noncons [:state :ledger ed-alias-pid])))
      (is (empty? (get-in res-ba-cons [:state :pending-receipts])))
      (is (= :locked (get-in res-ba-exec [:bounty-escrows "b-edpid-v0" :status])))
      (is (= :sybil-bounty-claim-rejected (:error gov-res-ba)))
      ;; 2. Maintainer self-deal rejected everywhere
      (is (nil? (core-mesh/unwrap-authenticated-agent-event env-maint-self {:current-epoch 120 :dsa-provider dsa-prov})))
      (is (nil? (mesh/unwrap-authenticated-agent-event env-maint-self {:current-epoch 120 :dsa-provider dsa-prov})))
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
          allowed (core-mesh/unwrap-authenticated-agent-event
                   env {:current-epoch 120 :dsa-provider dsa-prov :require-pqc-identity? false})
          rejected (core-mesh/unwrap-authenticated-agent-event
                    env {:current-epoch 120 :dsa-provider dsa-prov :require-pqc-identity? true})]
      (is (some? allowed)
          "Classical Ed25519 inner :transfer still accepted when :require-pqc-identity? is false")
      (is (nil? rejected)
          "Classical Ed25519 inner :transfer must fail closed when :require-pqc-identity? is true"))))
