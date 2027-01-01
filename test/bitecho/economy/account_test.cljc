(ns bitecho.economy.account-test
  (:refer-clojure :exclude [bytes?])
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.circles.vault :as vault]
               [bitecho.config :as config]
               [bitecho.core.mesh :as core-mesh]
               [bitecho.core.protocol.faucet :as faucet]
               [bitecho.core.protocol.relay :as relay]
               [bitecho.crypto :as crypto]
               [bitecho.crypto.pqc :as pqc]
               [bitecho.crypto.principal :as principal]
               [bitecho.economy.account :as account]
               [bitecho.economy.cell-shadow :as cell-shadow]
               [bitecho.economy.escrow :as escrow]
               [bitecho.economy.puzzle]
               [bitecho.economy.puzzle-ops :as puzzle]
               [bitecho.economy.spend-dac :as spend-dac]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.economy :as hub-econ]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.sync :as hub-sync]
               [bitecho.light-node.cli :as cli]
               [bitecho.physics.receipt :as receipt]
               [bitecho.rpc.envelope-v2 :as env2]
               [bitecho.rpc.pipeline :as pipeline]
               [bitecho.rpc.server-ctx :as server-ctx]
               #?(:clj [bitecho.shell.light-node :as jvm-ln])
               [bitecho.state-machine :as sm]
               [bitecho.streamlet.core :as streamlet]
               [bitecho.test-envelope-helpers :as env2-h]
               [bitecho.transport.rpc :as rpc]
               #?(:clj [clojure.data.json :as json])
               [clojure.string :as str]
               #?(:clj [clojure.test :refer [deftest is testing]]
                  :cljs [cljs.test :refer-macros [deftest is testing]])
               [clojure.test.check :as tc]
               #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
                  :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop]))

(deftest account-records-test
  (testing "AccountState record creation"
    (let [state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})]
      (is (and (= 100 (:balance state))
               (= 5 (:seq state))
               (= ["hash1" "hash2"] (:deps state))))))

  (testing "Transfer record creation"
    (let [transfer (account/map->Transfer {:sender "pubkey1"
                                           :receiver "pubkey2"
                                           :amount 50
                                           :seq 6
                                           :deps ["hash3"]
                                           :signature "sig123"})]
      (is (and (= "pubkey1" (:sender transfer))
               (= "pubkey2" (:receiver transfer))
               (= 50 (:amount transfer))
               (= 6 (:seq transfer))
               (= ["hash3"] (:deps transfer))))
      (is (= "sig123" (:signature transfer))))))

(deftest validate-transfer-test
  (testing "Valid transfer"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          privkey (:private keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          unsigned-transfer {:sender pubkey
                             :receiver "pubkey2"
                             :amount 50
                             :seq 6
                             :deps ["hash1" "hash2"]}
          payload-bytes (crypto/canonical-signing-bytes (into (sorted-map) unsigned-transfer))
          signature (crypto/sign privkey payload-bytes)
          transfer (account/map->Transfer (assoc unsigned-transfer :signature (vec signature)))]
      (is (true? (account/validate-transfer state transfer)))))

  (testing "Invalid seq - not incremented by 1"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          privkey (:private keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          unsigned-transfer {:sender pubkey
                             :receiver "pubkey2"
                             :amount 50
                             :seq 7
                             :deps ["hash1" "hash2"]}
          payload-bytes (crypto/canonical-signing-bytes unsigned-transfer)
          signature (crypto/sign privkey payload-bytes)
          transfer (account/map->Transfer (assoc unsigned-transfer :signature signature))]
      (is (false? (account/validate-transfer state transfer)))))

  (testing "Invalid seq - same sequence"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          privkey (:private keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          unsigned-transfer {:sender pubkey
                             :receiver "pubkey2"
                             :amount 50
                             :seq 5
                             :deps ["hash1" "hash2"]}
          payload-bytes (crypto/canonical-signing-bytes unsigned-transfer)
          signature (crypto/sign privkey payload-bytes)
          transfer (account/map->Transfer (assoc unsigned-transfer :signature signature))]
      (is (false? (account/validate-transfer state transfer)))))

  (testing "Invalid deps - mismatch"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          privkey (:private keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          unsigned-transfer {:sender pubkey
                             :receiver "pubkey2"
                             :amount 50
                             :seq 6
                             :deps ["hash1" "hash3"]}
          payload-bytes (crypto/canonical-signing-bytes unsigned-transfer)
          signature (crypto/sign privkey payload-bytes)
          transfer (account/map->Transfer (assoc unsigned-transfer :signature signature))]
      (is (false? (account/validate-transfer state transfer)))))

  (testing "Invalid balance - not enough funds"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          privkey (:private keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          unsigned-transfer {:sender pubkey
                             :receiver "pubkey2"
                             :amount 150
                             :seq 6
                             :deps ["hash1" "hash2"]}
          payload-bytes (crypto/canonical-signing-bytes unsigned-transfer)
          signature (crypto/sign privkey payload-bytes)
          transfer (account/map->Transfer (assoc unsigned-transfer :signature signature))]
      (is (false? (account/validate-transfer state transfer)))))

  (testing "Invalid signature - tampered amount"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          privkey (:private keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          unsigned-transfer {:sender pubkey
                             :receiver "pubkey2"
                             :amount 50
                             :seq 6
                             :deps ["hash1" "hash2"]}
          payload-bytes (crypto/canonical-signing-bytes unsigned-transfer)
          signature (crypto/sign privkey payload-bytes)
          tampered-transfer (account/map->Transfer (assoc unsigned-transfer :amount 60 :signature signature))]
      (is (false? (account/validate-transfer state tampered-transfer)))))

  (testing "Invalid signature - completely invalid signature bytes"
    (let [keys (crypto/generate-keypair)
          pubkey (:public keys)
          state (account/map->AccountState {:balance 100
                                            :seq 5
                                            :deps ["hash1" "hash2"]})
          transfer (account/map->Transfer {:sender pubkey
                                           :receiver "pubkey2"
                                           :amount 50
                                           :seq 6
                                           :deps ["hash1" "hash2"]
                                           :signature #?(:clj (byte-array 64) :cljs (js/Uint8Array. 64))})]
      (is (false? (account/validate-transfer state transfer))))))

(deftest apply-transfer-test
  (testing "Valid apply-transfer"
    (let [keys1 (crypto/generate-keypair)
          sender-pubkey (:public keys1)
          sender-privkey (:private keys1)
          receiver-pubkey "pubkey2"
          initial-sender-state (account/map->AccountState {:balance 100 :seq 5 :deps ["hash1"]})
          ledger {sender-pubkey initial-sender-state}
          unsigned-transfer {:sender sender-pubkey
                             :receiver receiver-pubkey
                             :amount 40
                             :seq 6
                             :deps ["hash1"]}
          transfer (account/create-transfer sender-privkey unsigned-transfer)
          updated-ledger (account/apply-transfer ledger transfer)
          transfer-hash (account/transfer-hash transfer)]
      (is (and (= 60 (:balance (get updated-ledger sender-pubkey)))
               (= 6 (:seq (get updated-ledger sender-pubkey)))
               (= [transfer-hash] (:deps (get updated-ledger sender-pubkey)))
               (= 40 (:balance (get updated-ledger receiver-pubkey)))
               (= 0 (:seq (get updated-ledger receiver-pubkey)))))
      (is (= [] (:deps (get updated-ledger receiver-pubkey))))))

  (testing "Invalid apply-transfer (bad signature)"
    (let [keys1 (crypto/generate-keypair)
          sender-pubkey (:public keys1)
          receiver-pubkey "pubkey2"
          initial-sender-state (account/map->AccountState {:balance 100 :seq 5 :deps ["hash1"]})
          ledger {sender-pubkey initial-sender-state}
          unsigned-transfer {:sender sender-pubkey
                             :receiver receiver-pubkey
                             :amount 40
                             :seq 6
                             :deps ["hash1"]}
          transfer (account/map->Transfer (assoc unsigned-transfer :signature #?(:clj (byte-array 64) :cljs (js/Uint8Array. 64))))
          updated-ledger (account/apply-transfer ledger transfer)]
      (is (= ledger updated-ledger))))

  (testing "Valid apply-transfer with existing receiver"
    (let [keys1 (crypto/generate-keypair)
          sender-pubkey (:public keys1)
          sender-privkey (:private keys1)
          receiver-pubkey "pubkey2"
          initial-sender-state (account/map->AccountState {:balance 100 :seq 5 :deps ["hash1"]})
          initial-receiver-state (account/map->AccountState {:balance 50 :seq 2 :deps ["hash2"]})
          ledger {sender-pubkey initial-sender-state
                  receiver-pubkey initial-receiver-state}
          unsigned-transfer {:sender sender-pubkey
                             :receiver receiver-pubkey
                             :amount 40
                             :seq 6
                             :deps ["hash1"]}
          transfer (account/create-transfer sender-privkey unsigned-transfer)
          updated-ledger (account/apply-transfer ledger transfer)]
      (is (and (= 60 (:balance (get updated-ledger sender-pubkey)))
               (= 90 (:balance (get updated-ledger receiver-pubkey)))
               (= 2 (:seq (get updated-ledger receiver-pubkey)))))
      (is (= ["hash2"] (:deps (get updated-ledger receiver-pubkey))))))

  (testing "Valid apply-transfer to self (self-transfer)"
    (let [keys1 (crypto/generate-keypair)
          sender-pubkey (:public keys1)
          receiver-pubkey sender-pubkey
          initial-sender-state (account/map->AccountState {:balance 100 :seq 5 :deps ["hash1"]})
          ledger {sender-pubkey initial-sender-state}
          unsigned-transfer {:sender sender-pubkey
                             :receiver receiver-pubkey
                             :amount 40
                             :seq 6
                             :deps ["hash1"]}
          transfer (account/create-transfer (:private keys1) unsigned-transfer)
          updated-ledger (account/apply-transfer ledger transfer)
          transfer-hash (account/transfer-hash transfer)]
      ;; The balance should be (100 - 40) + 40 = 100
      (is (= 100 (:balance (get updated-ledger sender-pubkey))))
      ;; Seq and deps should update
      (is (= 6 (:seq (get updated-ledger sender-pubkey))))
      (is (= [transfer-hash] (:deps (get updated-ledger sender-pubkey)))))))

(deftest hex-sender-ed25519-lifecycle-test
  (testing "Transfer created with real Ed25519 keypair and hex public key validates and applies"
    (let [sender-kp (crypto/generate-keypair)
          receiver-kp (crypto/generate-keypair)
          sender-pubhex (basalt/bytes->hex (:public sender-kp))
          receiver-pubhex (basalt/bytes->hex (:public receiver-kp))
          sender-priv (:private sender-kp)
          initial-sender (account/map->AccountState {:balance 500 :seq 10 :deps ["prev-hash"]})
          initial-receiver (account/map->AccountState {:balance 100 :seq 3 :deps []})
          ledger {sender-pubhex initial-sender
                  receiver-pubhex initial-receiver}
          unsigned-tx {:sender sender-pubhex
                       :receiver receiver-pubhex
                       :amount 150
                       :seq 11
                       :deps ["prev-hash"]}
          tx (account/create-transfer sender-priv unsigned-tx)
          expected-hash (account/transfer-hash tx)]
      (testing "validate-transfer succeeds for valid transfer with hex sender"
        (is (true? (account/validate-transfer initial-sender tx))))

      (testing "apply-transfer applies transfer with hex sender correctly"
        (let [updated-ledger (account/apply-transfer ledger tx)]
          (is (and (= 350 (:balance (get updated-ledger sender-pubhex)))
                   (= 250 (:balance (get updated-ledger receiver-pubhex)))
                   (= 11 (:seq (get updated-ledger sender-pubhex)))))
          (is (= [expected-hash] (:deps (get updated-ledger sender-pubhex))))))

      (testing "validate-transfer rejects tampered amounts"
        (let [tampered (assoc tx :amount 151)]
          (is (false? (account/validate-transfer initial-sender tampered)))
          (is (= ledger (account/apply-transfer ledger tampered)))))

      (testing "validate-transfer rejects invalid signature bytes"
        (let [tampered (assoc tx :signature (vec #?(:clj (byte-array 64) :cljs (js/Uint8Array. 64))))]
          (is (false? (account/validate-transfer initial-sender tampered)))
          (is (= ledger (account/apply-transfer ledger tampered))))))))

(defspec ^{:doc "Generative property test verifying that transfers created with real Ed25519 keys and hex public keys preserve balance invariants, update causal sequence and dependencies, and reject tampered signatures or amounts."} transfer-lifecycle-property-test 100
  (prop/for-all [initial-balance (gen/choose 100 10000)
                 transfer-amount (gen/choose 1 100)
                 initial-seq (gen/choose 0 100)
                 deps-count (gen/choose 0 3)]
                (let [sender-kp (crypto/generate-keypair)
                      receiver-kp (crypto/generate-keypair)
                      sender-pubhex (basalt/bytes->hex (:public sender-kp))
                      receiver-pubhex (basalt/bytes->hex (:public receiver-kp))
                      initial-deps (vec (repeatedly deps-count #(str "dep-" #?(:clj (java.util.UUID/randomUUID) :cljs (random-uuid)))))
                      sender-state (account/map->AccountState {:balance initial-balance
                                                               :seq initial-seq
                                                               :deps initial-deps})
                      receiver-state (account/map->AccountState {:balance 50 :seq 0 :deps []})
                      ledger {sender-pubhex sender-state
                              receiver-pubhex receiver-state}
                      unsigned-tx {:sender sender-pubhex
                                   :receiver receiver-pubhex
                                   :amount transfer-amount
                                   :seq (inc initial-seq)
                                   :deps initial-deps}
                      tx (account/create-transfer (:private sender-kp) unsigned-tx)
                      expected-hash (account/transfer-hash tx)]
                  (and
       ;; Invariant 1: Valid transfer validates successfully with hex sender
                   (true? (account/validate-transfer sender-state tx))

       ;; Invariant 2: Applying transfer updates ledger accurately
                   (let [updated-ledger (account/apply-transfer ledger tx)
                         updated-sender (get updated-ledger sender-pubhex)
                         updated-receiver (get updated-ledger receiver-pubhex)]
                     (and
          ;; Balance conservation
                      (= (+ initial-balance 50)
                         (+ (:balance updated-sender) (:balance updated-receiver)))
                      (= (- initial-balance transfer-amount) (:balance updated-sender))
                      (= (+ 50 transfer-amount) (:balance updated-receiver))
          ;; Sequence progression
                      (= (inc initial-seq) (:seq updated-sender))
          ;; Causal dependencies updated to transfer-hash
                      (= [expected-hash] (:deps updated-sender))))

       ;; Invariant 3: Tampered signature fails validation and apply-transfer rejects it
                   (let [bad-sig #?(:clj (byte-array 64) :cljs (js/Uint8Array. 64))
                         tampered-sig-tx (assoc tx :signature (vec bad-sig))]
                     (and (false? (account/validate-transfer sender-state tampered-sig-tx))
                          (= ledger (account/apply-transfer ledger tampered-sig-tx))))

       ;; Invariant 4: Tampered amount fails validation (signature mismatch)
                   (let [tampered-amount-tx (assoc tx :amount (inc transfer-amount))]
                     (and (false? (account/validate-transfer sender-state tampered-amount-tx))
                          (= ledger (account/apply-transfer ledger tampered-amount-tx))))))))

(deftest apply-mint-test
  (testing "apply-mint credits receiver without requiring a funded sender"
    (let [ledger {}
          res (account/apply-mint ledger "recv1" 500)]
      (is (and (= 500 (:balance (get res "recv1")))
               (= 0 (:seq (get res "recv1")))
               (= [] (:deps (get res "recv1")))))))

  (testing "apply-mint increments existing account balance without altering seq or deps"
    (let [ledger {"recv1" (account/map->AccountState {:balance 300 :seq 2 :deps ["tx-1"]})}
          res (account/apply-mint ledger "recv1" 200)]
      (is (and (= 500 (:balance (get res "recv1")))
               (= 2 (:seq (get res "recv1")))
               (= ["tx-1"] (:deps (get res "recv1")))))))

  (testing "apply-mint accepts multi-recipient allocation map"
    (let [ledger {"recv1" (account/map->AccountState {:balance 100 :seq 0 :deps []})}
          res (account/apply-mint ledger {"recv1" 50 "recv2" 200})]
      (is (= 150 (:balance (get res "recv1"))))
      (is (= 200 (:balance (get res "recv2"))))))

  (testing "apply-mint rejects negative or non-integer amounts and leaves ledger unchanged"
    (let [ledger {"recv1" (account/map->AccountState {:balance 100 :seq 0 :deps []})}]
      (is (= ledger (account/apply-mint ledger "recv1" -50)))
      (is (= ledger (account/apply-mint ledger {"recv1" 50 "recv2" -10}))))))

(defspec ^{:doc "Property: apply-mint strictly increases ledger balances by exact allocation amounts without creating or destroying funds elsewhere"}
  prop-apply-mint-invariants 50
  (prop/for-all [initial-bal (gen/choose 0 5000)
                 mint-amt-1 (gen/choose 1 1000)
                 mint-amt-2 (gen/choose 1 1000)]
                (let [ledger {"recv1" (account/map->AccountState {:balance initial-bal :seq 1 :deps ["dep1"]})}
                      allocs {"recv1" mint-amt-1 "recv2" mint-amt-2}
                      updated (account/apply-mint ledger allocs)]
                  (and (= (+ initial-bal mint-amt-1) (:balance (get updated "recv1")))
                       (= mint-amt-2 (:balance (get updated "recv2")))
                       (= (+ initial-bal mint-amt-1 mint-amt-2)
                          (reduce + 0 (map :balance (vals updated))))
                       (= 1 (:seq (get updated "recv1")))
                       (= ["dep1"] (:deps (get updated "recv1")))
                       (= 0 (:seq (get updated "recv2")))
                       (= [] (:deps (get updated "recv2")))))))

;; Graduated from test/bitecho/bug_escrow_verdict_replay_binding_test.cljc (Wave 9B)

(defn- gen-test-party
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bug-escrow-verdict|" label)))
        kp (crypto/generate-keypair seed)]
    {:pubkey-hex (basalt/bytes->hex (:public-key kp))
     :privkey-bytes (:private-key kp)}))

(defn- sample-dhash
  [label]
  (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str "deliverable|" label)))))

(deftest canonical-escrow-verdict-binding-and-fail-closed-test
  (let [verifier (gen-test-party "verifier-1")
        other-verifier (gen-test-party "verifier-other")
        eid-a "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"
        eid-b "ffeeddccbbaa9988776655443322110009f8e7d6c5b4a39281706f5e4d3c2b1a"
        dhash-1 (sample-dhash "artifact-1")
        dhash-2 (sample-dhash "artifact-2")
        sig-a (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash-1 "PASS")
        sig-a-no-dhash (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a "PASS")
        sig-a-fail (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash-1 "FAIL")
        bare-pass-sig (let [sig (crypto/sign (:privkey-bytes verifier) (fressian/utf8->bytes "PASS"))]
                        (if (string? sig) (str/lower-case sig) (basalt/bytes->hex sig)))]
    (testing "Canonical verdict string embeds version domain, normalized escrow-id, deliverable-hash, and verdict"
      (is (= (str "bitecho-escrow-verdict-v1|" eid-a "|" dhash-1 "|PASS")
             (escrow/canonical-escrow-verdict-str (str "  " (str/upper-case eid-a) " ")
                                                  (str/upper-case dhash-1)
                                                  :pass)))
      (is (= (str "bitecho-escrow-verdict-v1|" eid-a "||PASS")
             (escrow/canonical-escrow-verdict-str eid-a "PASS"))))

    (testing "Valid escrow-bound PASS verdict verifies cleanly ONLY for exact escrow, deliverable, verdict, and signer"
      (is (and (string? sig-a)
               (true? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-1 "PASS" sig-a))
               (true? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a "PASS" sig-a-no-dhash))))
      ;; Cross-escrow PASS replay MUST fail closed
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-b dhash-1 "PASS" sig-a)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-b "PASS" sig-a-no-dhash)))
      ;; Bare "PASS" signature (without escrow-id binding) MUST fail closed
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-1 "PASS" bare-pass-sig)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a "PASS" bare-pass-sig)))
      ;; Deliverable mismatch MUST fail closed
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-2 "PASS" sig-a)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a "" "PASS" sig-a)))
      ;; FAIL verdict cannot settle PASS check; wrong signer rejected
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-1 "PASS" sig-a-fail)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex other-verifier) eid-a dhash-1 "PASS" sig-a))))

    (testing "Fail-closed rejection on blank escrow-id, blank verdict, or delimiter smuggling"
      (is (and (nil? (escrow/canonical-escrow-verdict-str "" dhash-1 "PASS"))
               (nil? (escrow/canonical-escrow-verdict-str "   " dhash-1 "PASS"))
               (nil? (escrow/canonical-escrow-verdict-str nil dhash-1 "PASS"))
               (nil? (escrow/canonical-escrow-verdict-str eid-a dhash-1 ""))
               (nil? (escrow/canonical-escrow-verdict-str (str eid-a "|extra") dhash-1 "PASS"))
               (nil? (escrow/canonical-escrow-verdict-str eid-a (str dhash-1 "|extra") "PASS"))
               (nil? (escrow/canonical-escrow-verdict-str eid-a dhash-1 "PASS|extra"))
               (nil? (escrow/canonical-escrow-verdict-str (str eid-a "\nfoo") dhash-1 "PASS"))
               (nil? (escrow/sign-escrow-verdict (:privkey-bytes verifier) "" dhash-1 "PASS"))))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) "" dhash-1 "PASS" bare-pass-sig))))))

(deftest sci-puzzle-verdict-sandbox-and-assert-verdict-replay-protection-test
  (let [payer (gen-test-party "payer")
        receiver (gen-test-party "receiver")
        verifier (gen-test-party "verifier-sci")
        eid-a "escrow-verdict-a-001"
        eid-b "escrow-verdict-b-002"
        dhash (sample-dhash "sci-deliverable")
        sig-a-pass (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash "PASS")
        sig-a-fail (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash "FAIL")
        bare-pass-sig (let [sig (crypto/sign (:privkey-bytes verifier) (fressian/utf8->bytes "PASS"))]
                        (if (string? sig) (str/lower-case sig) (basalt/bytes->hex sig)))
        sandbox-puzzle-src (str "(if (verify-escrow-verdict " (pr-str (:pubkey-hex verifier)) " (:sig solution))\n"
                                "  [{:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]\n"
                                "  [])")
        cond-puzzle-src (str "[{:type :assert-verdict\n"
                             "   :pubkey " (pr-str (:pubkey-hex verifier)) "\n"
                             "   :verdict (:verdict solution)\n"
                             "   :signature (:sig solution)}\n"
                             " {:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]")
        refund-cond-src (str "[{:type :assert-verdict\n"
                             "   :pubkey " (pr-str (:pubkey-hex verifier)) "\n"
                             "   :expected-verdict \"FAIL\"\n"
                             "   :verdict (:verdict solution)\n"
                             "   :signature (:sig solution)}\n"
                             " {:type :refund :receiver (:payer escrow) :amount (:amount escrow)}]")
        base-env {:payer (:pubkey-hex payer)
                  :receiver (:pubkey-hex receiver)
                  :amount 1000
                  :deliverable-hash dhash
                  :epoch 15}]
    (testing "SCI sandbox verify-escrow-verdict settles escrow A cleanly and blocks replay on escrow B, FAIL, bare PASS, and nil escrow-id"
      (let [res-a (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-pass} (assoc base-env :escrow-id eid-a))
            replay-b (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-pass} (assoc base-env :escrow-id eid-b))
            fail-res (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-fail} (assoc base-env :escrow-id eid-a))
            bare-res (puzzle/eval-puzzle sandbox-puzzle-src {:sig bare-pass-sig} (assoc base-env :escrow-id eid-a))
            no-eid-res (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-pass} base-env)
            explicit-mismatch-src (str "(if (verify-verdict " (pr-str (:pubkey-hex verifier)) " "
                                       (pr-str eid-a) " \"PASS\" (:sig solution))\n"
                                       "  [{:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]\n"
                                       "  [])")
            mismatch-res (puzzle/eval-puzzle explicit-mismatch-src {:sig sig-a-pass} (assoc base-env :escrow-id eid-b))]
        (is (true? (:valid? res-a)) (pr-str res-a))
        (is (and (= [{:type :release :receiver (:pubkey-hex receiver) :amount 1000}] (:conditions res-a))
                 (false? (:valid? replay-b))
                 (false? (:valid? fail-res))
                 (false? (:valid? bare-res))
                 (false? (:valid? no-eid-res))))
        (is (false? (:valid? mismatch-res)))))

    (testing ":assert-verdict condition enforces bound escrow-id, deliverable-hash, and PASS default (even if signed FAIL submitted)"
      (let [ok-res (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig sig-a-pass} (assoc base-env :escrow-id eid-a))
            replay-b (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig sig-a-pass} (assoc base-env :escrow-id eid-b))
            fail-swap (puzzle/eval-puzzle cond-puzzle-src {:verdict "FAIL" :sig sig-a-fail} (assoc base-env :escrow-id eid-a))
            bare-res (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig bare-pass-sig} (assoc base-env :escrow-id eid-a))
            no-eid-res (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig sig-a-pass} base-env)
            refund-ok (puzzle/eval-puzzle refund-cond-src {:verdict "FAIL" :sig sig-a-fail} (assoc base-env :escrow-id eid-a))
            refund-replay-b (puzzle/eval-puzzle refund-cond-src {:verdict "FAIL" :sig sig-a-fail} (assoc base-env :escrow-id eid-b))]
        (is (true? (:valid? ok-res)) (pr-str ok-res))
        (is (and (false? (:valid? replay-b))
                 (= :invalid-verdict-condition (:error replay-b))
                 (false? (:valid? fail-swap))
                 (= :invalid-verdict-condition (:error fail-swap))
                 (false? (:valid? bare-res))
                 (= :invalid-verdict-condition (:error bare-res))
                 (false? (:valid? no-eid-res))
                 (= :invalid-verdict-condition (:error no-eid-res))))
        (is (true? (:valid? refund-ok)) (pr-str refund-ok))
        (is (false? (:valid? refund-replay-b)))
        (is (= :invalid-verdict-condition (:error refund-replay-b)))))

    (testing "eval-bounty-escrow-settlement forwards :escrow-id and :deliverable-hash to bind verdict checks"
      (let [settle-ok (escrow/eval-bounty-escrow-settlement
                       cond-puzzle-src
                       {:escrow-id eid-a
                        :deliverable-hash dhash
                        :amount-ech 1000
                        :claimant-pubkey (:pubkey-hex receiver)
                        :current-epoch 15
                        :solution {:verdict "PASS" :sig sig-a-pass}})
            settle-replay (escrow/eval-bounty-escrow-settlement
                           cond-puzzle-src
                           {:escrow-id eid-b
                            :deliverable-hash dhash
                            :amount-ech 1000
                            :claimant-pubkey (:pubkey-hex receiver)
                            :current-epoch 15
                            :solution {:verdict "PASS" :sig sig-a-pass}})]
        (is (true? (:ok? settle-ok)) (pr-str settle-ok))
        (is (and (= 995 (:payout-ech settle-ok))
                 (= 5 (:take-burned-ech settle-ok))
                 (false? (:ok? settle-replay))))
        (is (= :invalid-verdict-condition (:error settle-replay)))))))

(deftest light-node-release-intent-verdict-replay-binding-test
  (let [payer (gen-test-party "ln-payer")
        receiver (gen-test-party "ln-receiver")
        verifier (gen-test-party "ln-verifier")
        eid-a "ln-escrow-alpha"
        eid-b "ln-escrow-beta"
        dhash (sample-dhash "ln-artifact")
        puzzle-src (str "[{:type :assert-verdict\n"
                        "   :pubkey " (pr-str (:pubkey-hex verifier)) "\n"
                        "   :signature (:sig solution)}\n"
                        " {:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]")
        puzzle-cid (puzzle/puzzle-cid puzzle-src)
        sig-a (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash "PASS")
        mk-state (fn [eid]
                   (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex receiver)} {:epoch 20})
                       (assoc :finalized-epoch 20
                              :escrows {eid {:escrow-id eid
                                             :payer (:pubkey-hex payer)
                                             :receiver (:pubkey-hex receiver)
                                             :amount 500
                                             :deliverable-hash dhash
                                             :puzzle-hash puzzle-cid
                                             :puzzle-source puzzle-src
                                             :created-epoch 10
                                             :expires-epoch 50
                                             :status :locked}})))
        res-a (hub-dispatch/handle-command
               (mk-state eid-a)
               {"cmd" "release-intent"
                "escrow_id" eid-a
                "puzzle_source" puzzle-src
                "solution" (pr-str {:sig sig-a})}
               (:privkey-bytes receiver))
        res-b-replay (hub-dispatch/handle-command
                      (mk-state eid-b)
                      {"cmd" "release-intent"
                       "escrow_id" eid-b
                       "puzzle_source" puzzle-src
                       "solution" (pr-str {:sig sig-a})}
                      (:privkey-bytes receiver))]
    (testing "release-intent accepts valid escrow-A PASS verdict and rejects cross-escrow replay on escrow-B"
      (is (true? (hub-common/fx-reply res-a "ok")) (pr-str (hub-common/fx-reply res-a)))
      (is (= 1 (count (hub-common/fx-envelopes res-a))))
      (is (false? (hub-common/fx-reply res-b-replay "ok")) (pr-str (hub-common/fx-reply res-b-replay)))
      (is (empty? (hub-common/fx-envelopes res-b-replay))))))

(defspec ^{:doc "Property: Escrow-bound PASS verdict signatures verify exclusively for matching escrow-id + deliverable-hash and fail closed against cross-escrow replay."}
  prop-escrow-verdict-replay-binding-invariant
  40
  (prop/for-all [raw-eid-a (gen/not-empty gen/string-alphanumeric)
                 raw-eid-b (gen/not-empty gen/string-alphanumeric)
                 raw-dhash (gen/fmap #(apply str %) (gen/vector (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]) 64))
                 seed-int gen/nat]
                (let [eid-a (str "ea-" (str/lower-case raw-eid-a))
                      eid-b (str "eb-" (str/lower-case raw-eid-b))
                      party-v (gen-test-party (str "prop-v-" seed-int))
                      party-recv (gen-test-party (str "prop-r-" seed-int))
                      sig-a (escrow/sign-escrow-verdict (:privkey-bytes party-v) eid-a raw-dhash "PASS")
                      puzzle-src (str "[{:type :assert-verdict :pubkey " (pr-str (:pubkey-hex party-v)) " :signature (:sig solution)}"
                                      " {:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]")
                      ok-eval (puzzle/eval-puzzle puzzle-src {:sig sig-a} {:escrow-id eid-a
                                                                           :deliverable-hash raw-dhash
                                                                           :receiver (:pubkey-hex party-recv)
                                                                           :amount 100
                                                                           :epoch 1})
                      replay-eval (puzzle/eval-puzzle puzzle-src {:sig sig-a} {:escrow-id eid-b
                                                                               :deliverable-hash raw-dhash
                                                                               :receiver (:pubkey-hex party-recv)
                                                                               :amount 100
                                                                               :epoch 1})]
                  (and (not= eid-a eid-b)
                       (true? (escrow/verify-escrow-verdict-sig (:pubkey-hex party-v) eid-a raw-dhash "PASS" sig-a))
                       (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex party-v) eid-b raw-dhash "PASS" sig-a))
                       (true? (:valid? ok-eval))
                       (false? (:valid? replay-eval))
                       (= :invalid-verdict-condition (:error replay-eval))))))

;; Graduated from test/bitecho/bug_faucet_spend_dac_funding_test.cljc (Wave 9B)

(defn- make-test-node-with-faucet
  [spendable cap]
  (let [kp (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public kp))
        peer-kp (crypto/generate-keypair)
        peer-hex (basalt/bytes->hex (:public peer-kp))
        st0 (-> (hub-pers/init-light-state {:pubkey-hex pk-hex} {})
                (assoc :epoch 100
                       :account {:balance spendable :spendable spendable}
                       :faucet-spend-dacs
                       {"vdac-faucet-test-1"
                        {:dac-id "vdac-faucet-test-1"
                         :vault-id "vault-faucet-01"
                         :cap cap
                         :holder-pubkey pk-hex
                         :network-uri "devnet.bitecho.org"
                         :faucet-url "https://bitecho.org/faucet/v1"}}))]
    {:state st0 :priv (:private kp) :pub pk-hex :peer peer-hex}))

(defn- make-faucet-vault-st
  [holder ledger cfg]
  (:state
   (cell-shadow/direct-lock-cell
    {:epoch 100
     :config (merge {:network-uri "devnet.bitecho.org"} cfg)
     :vault-spend-dacs {"vdac-faucet-test-1" {:dac-id "vdac-faucet-test-1" :vault-id "vault-faucet-01"
                                              :holder-pubkey holder :max-per-epoch-bps 5000 :expires-epoch 500}}
     :ledger ledger}
    {:origin-kind :vault :origin-id "vault-faucet-01"
     :owner (str principal/ed25519-spki-prefix-hex "1111111111111111111111111111111111111111111111111111111111111111")
     :amount 1000000 :asset-id :ECHO :custody-bucket :bootstrap :epoch 1})))

(deftest h1-gross-up-vault-dac-draw-and-real-vault-spend-test
  (testing "gross-up-vault-dac-draw guarantees (- gross take) >= shortfall for all positive shortfalls"
    (let [res (tc/quick-check
               100
               (prop/for-all [need (gen/choose 1 100000)]
                             (let [gross (hub-econ/gross-up-vault-dac-draw need)
                                   take-amt (escrow/calculate-escrow-settlement-take gross)
                                   net (- gross take-amt)
                                   prev-gross (dec gross)
                                   prev-net (- prev-gross (escrow/calculate-escrow-settlement-take prev-gross))]
                               (and (>= net need)
                                    (< prev-net need)))))]
      (is (:pass? res) (pr-str res))))
  (testing "Real vault/spend-via-vault-dac execution credits net-amount >= shortfall (H1)"
    (let [{:keys [state priv pub]} (make-test-node-with-faucet 400 50000)
          shortfall 100
          gross (hub-econ/gross-up-vault-dac-draw shortfall)
          draw-res (hub-dispatch/handle-command state
                                                {"cmd" "spend-dac-spend"
                                                 "dac_id" "vdac-faucet-test-1"
                                                 "amount" gross}
                                                priv)
          payload (get-in (first (hub-common/fx-envelopes draw-res)) [:event])
          v-res (vault/spend-via-vault-dac (make-faucet-vault-st pub {pub {:balance 400}} {}) payload)]
      (is (true? (:ok? v-res)) (pr-str v-res))
      (is (>= (:net-amount v-res) shortfall))
      (is (>= (get-in (:state v-res) [:ledger pub :balance]) 500)
          "After 0.5% settlement take, newcomer balance must reach >= 500 ECH"))))

(deftest spend-dac-spend-resolves-faucet-vault-id-and-guards-mismatch-test
  (testing "spend-dac-spend resolves vault_id from :faucet-spend-dacs when omitted and updates drawn/remaining_cap"
    (let [{:keys [state priv pub]} (make-test-node-with-faucet 0 5000)
          res (hub-dispatch/handle-command state
                                           {"cmd" "spend-dac-spend"
                                            "dac_id" "vdac-faucet-test-1"
                                            "amount" 1200}
                                           priv)
          resp (hub-common/fx-reply res)
          st' (:state res)]
      (is (true? (get resp "ok")) (pr-str resp))
      (is (and (= "consensus-vault" (get resp "mode"))
               (= "vault-faucet-01" (get resp "vault_id"))
               (= pub (get resp "receiver"))
               (= 1200 (get resp "amount"))
               (= 1 (count (hub-common/fx-envelopes res)))
               (= 1200 (get-in st' [:faucet-spend-dacs "vdac-faucet-test-1" :drawn]))))
      (let [st-resp (hub-common/fx-reply (hub-dispatch/handle-command st' {"cmd" "status"} priv))
            faucet-entry (first (get st-resp "faucet_spend_dacs"))]
        (is (= 1200 (get faucet-entry "drawn")))
        (is (= 3800 (get faucet-entry "remaining_cap"))))))
  (testing "Mismatched explicit vault_id on a tracked faucet dac_id fails closed (Prism L1)"
    (let [{:keys [state priv]} (make-test-node-with-faucet 0 5000)
          res (hub-dispatch/handle-command state
                                           {"cmd" "spend-dac-spend"
                                            "dac_id" "vdac-faucet-test-1"
                                            "vault_id" "vault-wrong-99"
                                            "amount" 100}
                                           priv)]
      (is (and (false? (hub-common/fx-reply res "ok"))
               (= "faucet-vault-id-mismatch" (hub-common/fx-reply res "error"))
               (empty? (hub-common/fx-envelopes res))))
      (is (= 1 (get-in res [:state :diagnostics :faucet-vault-id-mismatch])))))
  (testing "Rotated echp1 account attaches :principal-proof on :vault-spend-dac-spend (M2)"
    (let [{:keys [state priv]} (make-test-node-with-faucet 0 5000)
          dsa (pqc/default-mldsa65-provider)
          kp-pqc (pqc/mldsa65-keygen dsa)
          pk-pqc-hex (basalt/bytes->hex (:public-key kp-pqc))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp-pqc)))
          st-rot (assoc state :principal-id pid)
          res (hub-dispatch/handle-command st-rot
                                           {"cmd" "spend-dac-spend"
                                            "dac_id" "vdac-faucet-test-1"
                                            "amount" 500}
                                           priv
                                           {:principal-id pid
                                            :mldsa65-pk-hex pk-pqc-hex
                                            :mldsa65-privkey-bytes (or (:secret-key kp-pqc) (:private-key kp-pqc))
                                            :dsa-provider dsa})
          payload (get-in (first (hub-common/fx-envelopes res)) [:event])
          pqc-res (vault/spend-via-vault-dac (make-faucet-vault-st pid {} {:require-pqc-identity? true}) payload)]
      (is (true? (hub-common/fx-reply res "ok")))
      (is (map? (:principal-proof payload)) "Rotated echp1 vault draw must carry :principal-proof")
      (is (true? (:ok? pqc-res)) (str "Real PQC-only vault must accept :principal-proof: " (pr-str pqc-res))))))

(deftest h2-two-phase-offer-shortfall-funding-test
  (testing "offer with spendable < burn submits ONLY grossed-up shortfall draw (2-phase H2 + M1) and succeeds after sync"
    (let [{:keys [state priv peer]} (make-test-node-with-faucet 400 2000)
          ;; Phase 1: spendable=400, burn=500 -> shortfall=100, gross=101, net=100
          res1 (hub-dispatch/handle-command state
                                            {"cmd" "offer"
                                             "to" peer
                                             "burn" 500}
                                            priv)
          resp1 (hub-common/fx-reply res1)
          st1 (:state res1)]
      (is (and (false? (get resp1 "ok"))
               (= "faucet-draw-submitted-retry-after-sync" (get resp1 "error"))
               (true? (get resp1 "faucet_draw_submitted"))
               (true? (get resp1 "retry_after_sync"))
               (= 100 (get resp1 "shortfall"))
               (= 101 (get resp1 "gross_amount"))
               (>= (get resp1 "estimated_net_credit") 100)))
      (is (= 1 (count (hub-common/fx-envelopes res1)))
          "Must emit ONLY [:vault-spend-dac-spend] — never same-block gossip-env")
      (is (= :vault-spend-dac-spend (get-in (first (hub-common/fx-envelopes res1)) [:event :type])))
      (is (= 101 (get-in st1 [:faucet-spend-dacs "vdac-faucet-test-1" :drawn])))
      (is (= 400 (get-in st1 [:account :spendable])) "Spendable unchanged until draw finalizes")
      ;; Phase 2: simulate sync finalizing net credit (+100 -> spendable 500) -> retry offer succeeds
      (let [st-synced (assoc-in st1 [:account :spendable] (+ 400 (get resp1 "estimated_net_credit")))
            res2 (hub-dispatch/handle-command st-synced
                                              {"cmd" "offer"
                                               "to" peer
                                               "burn" 500}
                                              priv)]
        (is (true? (hub-common/fx-reply res2 "ok")) (pr-str (hub-common/fx-reply res2)))
        (is (= 2 (count (hub-common/fx-envelopes res2))))
        (is (= 0 (get-in res2 [:state :account :spendable]))))))
  (testing "offer fails closed with insufficient-funds when spendable + remaining faucet cap cannot cover gross shortfall"
    (let [{:keys [state priv peer]} (make-test-node-with-faucet 0 500)
          ;; gross-up(500) = 502 > cap 500 -> must fail closed!
          res (hub-dispatch/handle-command state
                                           {"cmd" "offer"
                                            "to" peer
                                            "burn" 500}
                                           priv)
          resp (hub-common/fx-reply res)
          st' (:state res)]
      (is (false? (get resp "ok")) (pr-str resp))
      (is (and (= "insufficient-funds" (get resp "error"))
               (= 502 (get resp "required_gross_draw"))
               (empty? (hub-common/fx-envelopes res))
               (= 0 (get-in st' [:account :spendable]))))
      (is (= 1 (get-in st' [:diagnostics :insufficient-funds]))))))

(defspec ^{:doc "Sequence of offers and explicit draws never exceeds faucet Spend-DAC cap or drives spendable negative"}
  prop-faucet-spend-dac-cap-conservation-test
  40
  (let [{:keys [state priv peer]} (make-test-node-with-faucet 0 2000)
        gen-ops (gen/vector
                 (gen/one-of
                  [(gen/fmap (fn [amt] {:op :draw :amt amt}) (gen/choose 100 900))
                   (gen/fmap (fn [burn] {:op :offer :burn burn}) (gen/choose 500 900))])
                 1 8)]
    (prop/for-all [ops gen-ops]
                  (let [final-st
                        (reduce
                         (fn [st {:keys [op amt burn]}]
                           (let [cmd (if (= op :draw)
                                       {"cmd" "spend-dac-spend"
                                        "dac_id" "vdac-faucet-test-1"
                                        "amount" amt}
                                       {"cmd" "offer"
                                        "to" peer
                                        "burn" burn})]
                             (:state (hub-dispatch/handle-command st cmd priv))))
                         state
                         ops)
                        drawn (long (get-in final-st [:faucet-spend-dacs "vdac-faucet-test-1" :drawn] 0))
                        spendable (long (get-in final-st [:account :spendable] 0))]
                    (and (>= drawn 0)
                         (<= drawn 2000)
                         (>= spendable 0))))))

;; Graduated from test/bitecho/d83_bip038_spend_dac_hardening_test.cljc (Wave 9B)

(deftest bip038-gate1-canonical-cli-routing-test
  (testing "#9: canonical put/list/spend routes desugar Spend-DAC & anchor-DAC flags cleanly"
    (let [r-issue (cli/build-cmd-map "put" ["--spend-dac" "--dac-id" "sd-1" "--holder" "bob" "--cap" "500" "--vault-id" "v-1"])
          r-revoke (cli/build-cmd-map "put" ["--spend-dac" "--revoke" "--dac-id" "sd-1" "--vault-id" "v-1"])
          r-attach (cli/build-cmd-map "put" ["--dac" "--attach" "--dac-file" "/tmp/my-dac.json"])
          r-list (cli/build-cmd-map "list" ["--dacs"])
          r-spend (cli/build-cmd-map "spend" ["--spend-dac" "--dac-id" "sd-1" "--to" "bob" "--amount" "100" "--vault-id" "v-1"])]
      (is (and (and (= "spend-dac-issue" (get r-issue "cmd"))
                    (= "put" (get r-issue "canonical_cmd"))
                    (= "v-1" (get r-issue "vault_id"))
                    (= 500 (get r-issue "cap")))
               (= "spend-dac-revoke" (get r-revoke "cmd"))
               (= "v-1" (get r-revoke "vault_id"))
               (= "dac-attach" (get r-attach "cmd"))
               (= "/tmp/my-dac.json" (get r-attach "dac_file"))
               (= "spend-dac-list" (get r-list "cmd"))
               (= "list" (get r-list "canonical_cmd"))
               (and (= "spend-dac-spend" (get r-spend "cmd"))
                    (= "spend" (get r-spend "canonical_cmd"))
                    (= "v-1" (get r-spend "vault_id")))
               (= 100 (get r-spend "amount")))))))

#?(:clj
   (deftest bip038-gate1-dac-attach-json-and-schema-separation-test
     (testing "#20: dac-attach parses inline JSON anchor DACs and rejects spend-dac schema with explicit error"
       (let [anchor (env2-h/gen-kp-hex)
             agent (env2-h/gen-kp-hex)
             anchor-dac (hub-econ/create-dac (:privkey-bytes anchor)
                                             {:anchor-pubkey (:pubkey-hex anchor)
                                              :agent-pubkey (:pubkey-hex agent)
                                              :issued-epoch 5
                                              :expires-epoch 100
                                              :max-spend-per-epoch 1000
                                              :scopes ["transfer"]})
             json-dac (json/write-str
                       {"dac_id" (:dac-id anchor-dac)
                        "anchor_pubkey" (:anchor-pubkey anchor-dac)
                        "agent_pubkey" (:agent-pubkey anchor-dac)
                        "issued_epoch" (:issued-epoch anchor-dac)
                        "expires_epoch" (:expires-epoch anchor-dac)
                        "max_spend_per_epoch" (:max-spend-per-epoch anchor-dac)
                        "scopes" (:scopes anchor-dac)
                        "signature" (:signature anchor-dac)})
             st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex agent)} {:epoch 10})
             res-ok (hub-dispatch/handle-command st0 {"cmd" "dac-attach" "dac" json-dac} (:privkey-bytes agent))
             ;; 3-DAC-schema separation: passing a bitecho-spend-dac-v1 to dac-attach MUST fail closed
             sdac (spend-dac/issue-spend-dac (:pubkey-hex anchor) (:privkey-bytes anchor)
                                             {:dac-id "sd-wrong-schema" :holder (:pubkey-hex agent) :cap 500 :issued-epoch 5 :expiry-epoch 100})
             res-wrong (hub-dispatch/handle-command st0 {"cmd" "dac-attach" "dac" sdac} (:privkey-bytes agent))
             res-bad (hub-dispatch/handle-command st0 {"cmd" "dac-attach" "dac" "{not-valid-json"} (:privkey-bytes agent))
             ;; Lumen M1: exec-dac-revoke parses inline JSON/EDN string revocation payloads
             rev-map (hub-econ/create-dac-revocation (:privkey-bytes anchor)
                                                     {:anchor-pubkey (:pubkey-hex anchor)
                                                      :agent-pubkey (:pubkey-hex agent)
                                                      :dac-id (:dac-id anchor-dac)
                                                      :revoked-epoch 12})
             rev-json (json/write-str
                       {"dac_id" (:dac-id rev-map)
                        "anchor_pubkey" (:anchor-pubkey rev-map)
                        "agent_pubkey" (:agent-pubkey rev-map)
                        "revoked_epoch" (:revoked-epoch rev-map)
                        "signature" (:signature rev-map)})
             res-rev-ok (hub-dispatch/handle-command (:state res-ok) {"cmd" "dac-revoke" "revocation" rev-json} (:privkey-bytes agent))
             ;; Axiom L3: real temp-file --dac-file / --revocation-file roundtrip through enrich-artifact-cmd-map
             tmp-dac (java.io.File/createTempFile "bip038-dac" ".json")
             tmp-rev (java.io.File/createTempFile "bip038-rev" ".json")]
         (try
           (spit tmp-dac json-dac)
           (spit tmp-rev rev-json)
           (let [enriched-att (#'jvm-ln/jvm-enrich-artifact-cmd-map "dac-attach" {"cmd" "dac-attach" "dac_file" (.getAbsolutePath tmp-dac)})
                 res-file-att (hub-dispatch/handle-command st0 enriched-att (:privkey-bytes agent))
                 enriched-rev (#'jvm-ln/jvm-enrich-artifact-cmd-map "dac-revoke" {"cmd" "dac-revoke" "revocation_file" (.getAbsolutePath tmp-rev)})
                 res-file-rev (hub-dispatch/handle-command (:state res-file-att) enriched-rev (:privkey-bytes agent))]
             (is (true? (hub-common/fx-reply res-file-att "ok")) (pr-str (hub-common/fx-reply res-file-att)))
             (is (true? (hub-common/fx-reply res-file-rev "ok")) (pr-str (hub-common/fx-reply res-file-rev)))
             (is (nil? (:dac (:state res-file-rev)))))
           (finally
             (.delete tmp-dac)
             (.delete tmp-rev)))
         (is (true? (hub-common/fx-reply res-ok "ok")) (pr-str (hub-common/fx-reply res-ok)))
         (is (and (= (:dac-id anchor-dac) (hub-common/fx-reply res-ok "dac_id"))
                  (false? (hub-common/fx-reply res-wrong "ok"))
                  (= "wrong-dac-schema-use-spend-dac" (hub-common/fx-reply res-wrong "error"))
                  (false? (hub-common/fx-reply res-bad "ok"))))
         (is (true? (hub-common/fx-reply res-rev-ok "ok")) (pr-str (hub-common/fx-reply res-rev-ok)))
         (is (nil? (:dac (:state res-rev-ok))))))))

(deftest bip038-gate2-local-vs-vault-consensus-reconciliation-test
  (testing "without --vault-id, exec-spend-dac-* explicitly reports mode=local-only and emits 0 envelopes"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex issuer)} {:epoch 10})
          r-iss (hub-dispatch/handle-command st0
                                             {"cmd" "spend-dac-issue" "dac_id" "sd-loc-1" "holder" (:pubkey-hex holder) "cap" 500}
                                             (:privkey-bytes issuer))
          r-rev (hub-dispatch/handle-command (:state r-iss)
                                             {"cmd" "spend-dac-revoke" "dac_id" "sd-loc-1"}
                                             (:privkey-bytes issuer))]
      (is (true? (hub-common/fx-reply r-iss "ok")))
      (is (= "local-only" (hub-common/fx-reply r-iss "mode")))
      ;; Axiom M1: bare spend-dac-issue defaults to default-faucet-allowed-ops (never unrestricted nil)
      (is (and (seq (hub-common/fx-reply r-iss "allowed_ops"))
               (empty? (hub-common/fx-envelopes r-iss))
               (true? (hub-common/fx-reply r-rev "ok"))
               (= "local-only" (hub-common/fx-reply r-rev "mode"))))
      (is (empty? (hub-common/fx-envelopes r-rev)))))

  (testing "with --vault-id, exec-spend-dac-{issue,spend,revoke} emit signed consensus envelopes accepted by vault.cljc"
    (let [root (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          recv (env2-h/gen-kp-hex)
          vid "vault-faucet-1"
          st-root (hub-pers/init-light-state {:pubkey (:pubkey-hex root)} {:epoch 10})
          st-holder (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {:epoch 12})
          ;; Build a real active custody vault in vault.cljc state matching st-root's network-uri
          v-st0 (:state (cell-shadow/direct-lock-cell
                         {:network-uri (str (or (:network-uri st-root) ""))
                          :network-genesis-cid (str (or (:network-genesis-cid st-root) ""))
                          :vault-spend-dacs {}
                          :ledger {}}
                         {:origin-kind :vault :origin-id vid :owner (:pubkey-hex root)
                          :meta {:payer (:pubkey-hex root)}
                          :amount 100000 :asset-id :ECHO :epoch 1}))
          ;; 1. Issue vault-spend-dac
          r-iss (hub-dispatch/handle-command st-root
                                             {"cmd" "spend-dac-issue"
                                              "dac_id" "vdac-1"
                                              "vault_id" vid
                                              "holder" (:pubkey-hex holder)
                                              "max_per_epoch_bps" 500
                                              "expiry_epoch" 50}
                                             (:privkey-bytes root)
                                             (env2-h/v2-cmd-opts (:privkey-bytes root)))
          iss-env (first (hub-common/fx-envelopes r-iss))
          iss-inner (:event (core-mesh/unwrap-authenticated-agent-event-detailed iss-env))
          v-after-iss (vault/issue-vault-spend-dac v-st0 iss-inner)
          ;; 2. Holder spends via vault-spend-dac
          r-spd (hub-dispatch/handle-command st-holder
                                             {"cmd" "spend-dac-spend"
                                              "dac_id" "vdac-1"
                                              "vault_id" vid
                                              "to" (:pubkey-hex recv)
                                              "amount" 1000}
                                             (:privkey-bytes holder)
                                             (env2-h/v2-cmd-opts (:privkey-bytes holder)))
          spd-env (first (hub-common/fx-envelopes r-spd))
          spd-inner (:event (core-mesh/unwrap-authenticated-agent-event-detailed spd-env))
          v-after-spd (vault/spend-via-vault-dac (:state v-after-iss) spd-inner)
          ;; 3. Root revokes vault-spend-dac
          r-rev (hub-dispatch/handle-command st-root
                                             {"cmd" "spend-dac-revoke"
                                              "dac_id" "vdac-1"
                                              "vault_id" vid}
                                             (:privkey-bytes root)
                                             (env2-h/v2-cmd-opts (:privkey-bytes root)))
          rev-env (first (hub-common/fx-envelopes r-rev))
          rev-inner (:event (core-mesh/unwrap-authenticated-agent-event-detailed rev-env))
          v-after-rev (vault/revoke-vault-spend-dac (:state v-after-spd) rev-inner)
          ;; 4. Post-revocation spend fails closed in vault.cljc
          v-post-rev-spend (vault/spend-via-vault-dac (:state v-after-rev) (assoc spd-inner :epoch 13))]
      (is (= "consensus-vault" (hub-common/fx-reply r-iss "mode")))
      (is (= :vault-spend-dac-issue (:type iss-inner)))
      (is (true? (:ok? v-after-iss)) (pr-str v-after-iss))

      (is (= "consensus-vault" (hub-common/fx-reply r-spd "mode")))
      (is (= :vault-spend-dac-spend (:type spd-inner)))
      (is (true? (:ok? v-after-spd)) (pr-str v-after-spd))

      (is (= "consensus-vault" (hub-common/fx-reply r-rev "mode")))
      (is (= :vault-spend-dac-revoke (:type rev-inner)))
      (is (true? (:ok? v-after-rev)) (pr-str v-after-rev))

      (is (false? (:ok? v-post-rev-spend))
          "post-revocation spend must fail closed")

      ;; Lumen H1 + H2 + H3: valid-network-event?, sm/handle-event, cross-epoch closing-ep != cur-ep, and [:bootstrap :network-uri]
      (is (and (true? (core-mesh/valid-network-event? iss-inner))
               (true? (core-mesh/valid-network-event? spd-inner))
               (true? (core-mesh/valid-network-event? rev-inner))))
      (let [sm0 (assoc v-st0 :epoch 14) ;; closing/validator epoch 14 != client cur-ep 10/12 (within <=5 skew, Lumen H2+M1!)
            sm1 (:state (sm/handle-event sm0 iss-inner))
            sm2 (:state (sm/handle-event sm1 spd-inner))
            ;; Lumen M1: backdated spend past DAC expiry (validator at epoch 60, spend signed at epoch 12) MUST fail closed!
            sm-backdated (:state (sm/handle-event (assoc sm1 :epoch 60) spd-inner))
            sm3 (:state (sm/handle-event sm2 rev-inner))]
        (is (and (some? (get-in sm1 [:vault-spend-dacs "vdac-1"]))
                 (< (:balance (cell-shadow/get-vault sm2 vid)) 100000)
                 (= 100000 (:balance (cell-shadow/get-vault sm-backdated vid)))
                 (pos? (get-in sm-backdated [:diagnostics :vault-dac-expired-at-admission] 0))))
        (is (true? (get-in sm3 [:vault-spend-dacs "vdac-1" :revoked?]))))
      ;; Lumen H3 + L1 + L2: [:bootstrap :network-uri] fallback + auto-incrementing default nonce avoids receipt-id collisions
      (let [st-bs (assoc st-holder :network-uri nil :bootstrap {:network-uri "devnet.bitecho.org"})
            r-s1 (hub-dispatch/handle-command st-bs {"cmd" "spend-dac-spend" "dac_id" "vdac-1" "vault_id" vid "to" (:pubkey-hex recv) "amount" 50} (:privkey-bytes holder)
                                              (env2-h/v2-cmd-opts (:privkey-bytes holder)))
            r-s2 (hub-dispatch/handle-command (:state r-s1) {"cmd" "spend-dac-spend" "dac_id" "vdac-1" "vault_id" vid "to" (:pubkey-hex recv) "amount" 50} (:privkey-bytes holder)
                                              (env2-h/v2-cmd-opts (:privkey-bytes holder)))
            id1 (:receipt-id (:event (core-mesh/unwrap-authenticated-agent-event-detailed (first (hub-common/fx-envelopes r-s1)))))
            id2 (:receipt-id (:event (core-mesh/unwrap-authenticated-agent-event-detailed (first (hub-common/fx-envelopes r-s2)))))]
        (is (not= id1 id2))))))

(deftest bip038-gate4-n4-fail-closed-voucher-defaults-prop-test
  (testing "N4: valid-rpc-voucher? fails closed when :current-epoch or :trusted-dac-anchors are omitted"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          dac (spend-dac/issue-spend-dac (:pubkey-hex issuer) (:privkey-bytes issuer)
                                         {:dac-id "dac-n4-1" :holder (:pubkey-hex holder) :cap 1000 :issued-epoch 1 :expiry-epoch 100})]
      ;; Omitting opts / current-epoch / trusted-dac-anchors MUST fail closed
      (is (and (false? (rpc/valid-rpc-voucher? dac))
               (false? (rpc/valid-rpc-voucher? dac {:current-epoch 50}))
               (false? (rpc/valid-rpc-voucher? dac {:current-epoch 50 :trusted-dac-anchors #{}}))
               (false? (rpc/valid-rpc-voucher? dac {:trusted-dac-anchors #{(:pubkey-hex issuer)}}))))
      ;; Providing both valid epoch and trusted anchor succeeds
      (is (true? (rpc/valid-rpc-voucher? dac {:current-epoch 50 :trusted-dac-anchors #{(:pubkey-hex issuer)}})))))

  (testing "Lumen M2: enforce-rpc-voucher-policy enforces :allowed-ops and wires :voucher-ledger-atom replay protection"
    (let [issuer (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          scoped-dac (spend-dac/issue-spend-dac (:pubkey-hex issuer) (:privkey-bytes issuer)
                                                {:dac-id "dac-m2-1"
                                                 :holder (:pubkey-hex holder)
                                                 :cap 100
                                                 :issued-epoch 1
                                                 :expiry-epoch 100
                                                 :allowed-ops #{:blob-get-chunk}})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          opts {:paid-reads-enabled? true
                :current-epoch 50
                :trusted-dac-anchors #{(:pubkey-hex issuer)}
                :voucher-ledger-read-fn #(deref ledger-atom)
                :voucher-charge-fn (fn [reduce-fn]
                                     (let [box (volatile! nil)]
                                       (swap! ledger-atom
                                              (fn [st]
                                                (let [[st' r] (reduce-fn st)]
                                                  (vreset! box r)
                                                  st')))
                                       @box))
                :charge-amount 20}
          req-ok (rpc/make-rpc-req "m2-1" :blob-get-chunk {:cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :offset 0 :length 1024} scoped-dac)
          req-wrong-op (rpc/make-rpc-req "m2-2" :datalog-query {:query []} scoped-dac)
          r1 (rpc/enforce-rpc-voucher-policy :http req-ok opts)
          r-replay (rpc/enforce-rpc-voucher-policy :http req-ok opts)
          r-wrong-op (rpc/enforce-rpc-voucher-policy :http req-wrong-op opts)]
      (is (and (true? (:ok? r1))
               (false? (:ok? r-replay))
               (= :voucher-replay (:error r-replay))))
      (is (false? (:ok? r-wrong-op))))))

(defspec ^{:doc "L3: pure reduce-rpc-voucher-charge rejects replayed nullifiers and over-cap spends with counted :diagnose"}
  bip038-gate4-l3-server-side-voucher-nullifier-and-cap-prop-test
  30
  (let [issuer (env2-h/gen-kp-hex)
        holder (env2-h/gen-kp-hex)]
    (prop/for-all
     [cap (gen/choose 100 500)
      charge1 (gen/choose 10 80)]
     (let [dac (spend-dac/issue-spend-dac (:pubkey-hex issuer) (:privkey-bytes issuer)
                                          {:dac-id (str "dac-l3-" cap "-" charge1)
                                           :holder (:pubkey-hex holder)
                                           :cap cap
                                           :issued-epoch 1
                                           :expiry-epoch 100})
           opts {:current-epoch 50
                 :trusted-dac-anchors #{(:pubkey-hex issuer)}
                 :revocations #{}
                 :charge-amount charge1}
           req1 (rpc/make-rpc-req "req-1" :blob-get-chunk {:cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :offset 0 :length 1024} dac)
           l0 (server-ctx/init-payment-ledger)
           [l1 r1] (server-ctx/reduce-rpc-voucher-charge l0 req1 opts)
                      ;; Replaying the exact same req-id / nullifier MUST fail closed
           [l2 r-replay] (server-ctx/reduce-rpc-voucher-charge l1 req1 opts)
                      ;; Spending more than remaining cap MUST fail closed
           req-over (rpc/make-rpc-req "req-over" :blob-get-chunk {:cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :offset 0 :length 1024} dac)
           [_ r-over] (server-ctx/reduce-rpc-voucher-charge l2 req-over (assoc opts :charge-amount (inc (- cap charge1))))]
       (and (true? (:ok? r1))
            (= charge1 (get-in l1 [:channel-hwm (:dac-id dac) :spent]))
            (false? (:ok? r-replay))
            (= :voucher-replay (:error r-replay))
            (= :fx/diagnose (get-in r-replay [:diagnose :fx/type]))
            (false? (:ok? r-over))
            (= :voucher-cap-exceeded (:error r-over))
            (= :fx/diagnose (get-in r-over [:diagnose :fx/type])))))))

(deftest bip038-gate3-vault-create-cli-and-validator-wiring-test
  (testing "Gate 3: :vault-create is wired through CLI, light-node, core-mesh allowlists, and sm/handle-event"
    (is (contains? core-mesh/allowed-agent-events :vault-create))
    (is (contains? core-mesh/allowed-network-events :vault-create))
    (let [cli-res (cli/build-cmd-map "lock" ["--vault" "--vault-id" "v-gate3" "--amount" "10000"])]
      (is (and (= "vault-create" (get cli-res "cmd"))
               (= "v-gate3" (get cli-res "vault_id"))
               (= 10000 (get cli-res "amount")))))
    (let [owner (env2-h/gen-kp-hex)
          st0 (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                             {:epoch 100
                                              :network-uri "devnet.bitecho.org"
                                              :network-genesis-cid "gen-gate3"})
                  (assoc :epoch 100
                         :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}
                         :network-uri "devnet.bitecho.org"
                         :network-genesis-cid "gen-gate3"))
          hres (hub-dispatch/handle-command st0 {"cmd" "vault-create"
                                                 "vault_id" "v-gate3"
                                                 "amount" 10000}
                                            (:privkey-bytes owner))
          st1 (:state hres)
          envs (hub-common/fx-envelopes hres)
          res (hub-common/fx-reply hres)
          create-env (some #(when (= :vault-create (get-in % [:event :type]))
                              (:event %))
                           envs)]
      (is (true? (get res "ok")) (pr-str res))
      (is (and (= "consensus-vault" (get res "mode"))
               (= "submitted" (get res "status"))
               (some? create-env)
               (= "v-gate3" (:vault-id create-env))
               (map? st1)))
      ;; Feed into sm/handle-event (non-consensus mode) -> vault created & payer debited
      (let [sm0 {:epoch 100
                 :network-uri "devnet.bitecho.org"
                 :network-genesis-cid "gen-gate3"
                 :ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                 :vaults {}
                 :vault-spend-dacs {}}
            sm1 (:state (sm/handle-event sm0 create-env))
            ;; Bounded epoch skew check: created-epoch 100 rejected at validator epoch 120
            sm-skew (:state (sm/handle-event (assoc sm0 :epoch 120) create-env))]
        (is (and (= 10000 (:balance (cell-shadow/get-vault sm1 "v-gate3")))
                 (= 40000 (get-in sm1 [:ledger (:pubkey-hex owner) :balance]))
                 (nil? (cell-shadow/get-vault sm-skew "v-gate3"))))
        (is (pos? (long (or (get-in sm-skew [:diagnostics :vault-create-epoch-skew-rejected]) 0))))))))

(deftest bip038-gate3-snapshot-sync-vault-spend-dacs-test
  (testing "Gate 3 (L1): signed chain-state-snapshot carries :vault-spend-dacs into holder list --dacs & fails closed on tampering"
    (let [val1 (env2-h/gen-kp-hex)
          val2 (env2-h/gen-kp-hex)
          owner (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          val-id-1 {:pubkey-hex (:pubkey-hex val1) :privkey-bytes (:privkey-bytes val1)}
          val-id-2 {:pubkey-hex (:pubkey-hex val2) :privkey-bytes (:privkey-bytes val2)}
          vdac {:dac-id "vdac-sync-1"
                :vault-id "v-sync-1"
                :holder-pubkey (:pubkey-hex holder)
                :max-per-epoch-bps 500
                :issued-epoch 10
                :expires-epoch 200
                :revoked? false}
          val-st {:node-pubkey (:pubkey-hex val1)
                  :last-executed-finalized-epoch 42
                  :ledger {(:pubkey-hex holder) {:balance 1000 :seq 1 :deps []}}
                  :vaults {"v-sync-1" {:vault-id "v-sync-1" :payer (:pubkey-hex owner) :balance 10000 :status :active}}
                  :vault-spend-dacs {"vdac-sync-1" vdac}}
          ;; 0-DAC snapshot stays backwards-compatible (no |vdacs: suffix)
          snap-empty (core-mesh/build-validator-chain-state-snapshot (assoc val-st :vault-spend-dacs {}) val-id-1 (:pubkey-hex holder) "n0")
          _ (is (not (str/includes? (hub-sync/canonical-chain-state-snapshot-str snap-empty) "|vdacs:")))
          ;; Signed snapshots from 2 validators carrying :vault-spend-dacs
          snap1 (core-mesh/build-validator-chain-state-snapshot val-st val-id-1 (:pubkey-hex holder) "n1")
          snap2 (core-mesh/build-validator-chain-state-snapshot (assoc val-st :node-pubkey (:pubkey-hex val2)) val-id-2 (:pubkey-hex holder) "n1")
          opts {:trusted-validators #{(:pubkey-hex val1) (:pubkey-hex val2)}
                :expected-pubkey (:pubkey-hex holder)
                :expected-nonce "n1"
                :quorum-size 2}
          v1 (hub-sync/verify-chain-state-snapshot snap1 opts)
          ;; Tampering with :vault-spend-dacs after signing MUST fail signature verification
          tampered (assoc-in snap1 [:vault-spend-dacs 0 :max-per-epoch-bps] 9999)
          v-tampered (hub-sync/verify-chain-state-snapshot tampered opts)
          q-res (hub-sync/verify-chain-state-quorum [snap1 snap2] opts)
          holder-st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {})
          holder-st1 (hub-sync/apply-verified-chain-state-snapshot holder-st0 (:snapshot q-res))
          list-res (hub-common/fx-reply (hub-dispatch/handle-command holder-st1 {"cmd" "spend-dac-list"} (:privkey-bytes holder)))]
      (is (and (true? (:ok? v1)) (pr-str v1)
               (= 1 (count (get-in v1 [:snapshot :vault-spend-dacs])))
               (false? (:ok? v-tampered))
               (true? (:ok? q-res)) (pr-str q-res)))
      (is (and (= 1 (count (get list-res "vault_spend_dacs")))
               (= "vdac-sync-1" (get-in list-res ["vault_spend_dacs" 0 "dac_id"]))
               (false? (get-in list-res ["vault_spend_dacs" 0 "revoked"]))))
      ;; Revocation on validator propagates to holder on next snapshot
      (let [rev-st (-> val-st
                       (assoc-in [:vault-spend-dacs "vdac-sync-1" :revoked?] true)
                       (assoc :last-executed-finalized-epoch 43))
            snap1-r (core-mesh/build-validator-chain-state-snapshot rev-st val-id-1 (:pubkey-hex holder) "n2")
            snap2-r (core-mesh/build-validator-chain-state-snapshot (assoc rev-st :node-pubkey (:pubkey-hex val2)) val-id-2 (:pubkey-hex holder) "n2")
            q-rev (hub-sync/verify-chain-state-quorum [snap1-r snap2-r] (assoc opts :expected-nonce "n2"))
            holder-st2 (hub-sync/apply-verified-chain-state-snapshot holder-st1 (:snapshot q-rev))
            list-rev (hub-common/fx-reply (hub-dispatch/handle-command holder-st2 {"cmd" "spend-dac-list"} (:privkey-bytes holder)))]
        (is (true? (:ok? q-rev)))
        (is (true? (get-in list-rev ["vault_spend_dacs" 0 "revoked"])))))))

(deftest bip038-gate3-consensus-vault-receipts-strip-unserializable-shell-keys-test
  (testing "Gate 3 live bugfix: staged :vault-create and :vault-spend-dac-* receipts strip :rng/:sender-pubkey-bytes so Fressian & streamlet/hash-block succeed"
    (let [owner (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          recip (env2-h/gen-kp-hex)
          v1 (crypto/generate-keypair)
          v1p (basalt/bytes->hex (:public v1))
          v2 (crypto/generate-keypair)
          v2p (basalt/bytes->hex (:public v2))
          fake-rng #?(:clj (java.util.Random. 42) :cljs #js {:nextInt (fn [] 1)})
          fake-pub-bytes (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
          owner-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                                  {:subnet-id "devnet.bitecho.org"})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}))
          holder-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)}
                                                   {:subnet-id "devnet.bitecho.org"})
                        (assoc :account {:balance 0 :spendable 0 :seq 0 :deps [] :finalized-epoch 100}))
          sm0 (-> (sm/init-state [v1p v2p] v1p
                                 (assoc config/devnet-config
                                        :keypair v1
                                        :network :devnet
                                        :network-uri "devnet.bitecho.org"
                                        :genesis-ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                                        :peers-map {v1p (:public v1) v2p (:public v2)}))
                  (assoc :epoch 101))
          ;; 1. :vault-create with injected :rng and :sender-pubkey-bytes
          c-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "vault-create" "vault_id" "v-fres" "amount" 10000} (:privkey-bytes owner)))))
          r-c (sm/handle-event sm0 (assoc c-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-c (:state r-c)
          c-rcpt (first (:pending-receipts sm-c))
          _ (is (some? c-rcpt))
          _ (is (not (contains? c-rcpt :rng)))
          _ (is (not (contains? c-rcpt :sender-pubkey-bytes)))
          _ (is (fressian/bytes? (fressian/encode-wire c-rcpt)))
          blk-c {:epoch 101 :parent-hash "genesis" :payload (:pending-receipts sm-c)}
          bh-c (streamlet/hash-block blk-c)
          sm-after-c (-> sm-c (assoc-in [:blocks bh-c] blk-c) (assoc :latest-finalized-block-hash bh-c :finalized-blocks #{bh-c}) sm/execute-finalized-blocks)
          ;; 2. :vault-spend-dac-issue with injected :rng
          i-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-issue" "dac_id" "vd-fres" "vault_id" "v-fres" "holder" (:pubkey-hex holder) "max_per_epoch_bps" 500 "ttl_epochs" 50} (:privkey-bytes owner)))))
          r-i (sm/handle-event sm-after-c (assoc i-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-i (:state r-i)
          i-rcpt (first (:pending-receipts sm-i))
          _ (is (some? i-rcpt))
          _ (is (not (contains? i-rcpt :rng)))
          _ (is (fressian/bytes? (fressian/encode-wire i-rcpt)))
          blk-i {:epoch 102 :parent-hash bh-c :payload (:pending-receipts sm-i)}
          bh-i (streamlet/hash-block blk-i)
          sm-after-i (-> sm-i (assoc :epoch 102) (assoc-in [:blocks bh-i] blk-i) (assoc :latest-finalized-block-hash bh-i :finalized-blocks #{bh-c bh-i}) sm/execute-finalized-blocks)
          ;; 3. :vault-spend-dac-spend with injected :rng
          s-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command holder-st {"cmd" "spend-dac-spend" "dac_id" "vd-fres" "vault_id" "v-fres" "to" (:pubkey-hex recip) "amount" 200} (:privkey-bytes holder)))))
          r-s (sm/handle-event sm-after-i (assoc s-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-s (:state r-s)
          s-rcpt (first (:pending-receipts sm-s))
          _ (is (some? s-rcpt))
          _ (is (not (contains? s-rcpt :rng)))
          _ (is (fressian/bytes? (fressian/encode-wire s-rcpt)))
          blk-s {:epoch 103 :parent-hash bh-i :payload (:pending-receipts sm-s)}
          bh-s (streamlet/hash-block blk-s)
          sm-after-s (-> sm-s (assoc :epoch 103) (assoc-in [:blocks bh-s] blk-s) (assoc :latest-finalized-block-hash bh-s :finalized-blocks #{bh-c bh-i bh-s}) sm/execute-finalized-blocks)
          ;; 4. :vault-spend-dac-revoke with injected :rng
          v-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-revoke" "dac_id" "vd-fres" "vault_id" "v-fres"} (:privkey-bytes owner)))))
          r-v (sm/handle-event sm-after-s (assoc v-env :rng fake-rng :sender-pubkey-bytes fake-pub-bytes))
          sm-v (:state r-v)
          v-rcpt (first (:pending-receipts sm-v))
          _ (is (some? v-rcpt))
          _ (is (not (contains? v-rcpt :rng)))
          _ (is (fressian/bytes? (fressian/encode-wire v-rcpt)))
          blk-v {:epoch 104 :parent-hash bh-s :payload (:pending-receipts sm-v)}
          bh-v (streamlet/hash-block blk-v)
          sm-after-v (-> sm-v (assoc :epoch 104) (assoc-in [:blocks bh-v] blk-v) (assoc :latest-finalized-block-hash bh-v :finalized-blocks #{bh-c bh-i bh-s bh-v}) sm/execute-finalized-blocks)]
      (is (and (= 9800 (:balance (cell-shadow/get-vault sm-after-v "v-fres")))
               (= 199 (get-in sm-after-v [:ledger (:pubkey-hex recip) :balance]))
               (true? (get-in sm-after-v [:vault-spend-dacs "vd-fres" :revoked?])))))))

(deftest bip038-gate3-vault-resolves-network-uri-from-config-network-keyword-test
  (testing "Gate 3 live bugfix: vault.cljc resolves :network-uri from [:config :network :devnet] when :network-uri is absent on persisted validator state (ns1..ns3)"
    (let [owner (env2-h/gen-kp-hex)
          holder (env2-h/gen-kp-hex)
          recip (env2-h/gen-kp-hex)
          owner-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                                  {:subnet-id "devnet.bitecho.org"})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}))
          holder-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)}
                                                   {:subnet-id "devnet.bitecho.org"})
                        (assoc :account {:balance 0 :spendable 0 :seq 0 :deps [] :finalized-epoch 100}))
          ;; Persisted ns1..ns3 state: :network-uri nil, :config {:network :devnet}
          v-st0 {:epoch 100
                 :config {:network :devnet}
                 :ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                 :vaults {}
                 :vault-spend-dacs {}}
          c-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "vault-create" "vault_id" "v-ns1" "amount" 10000} (:privkey-bytes owner)))))
          r-c (vault/create-vault v-st0 c-env)
          i-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-issue" "dac_id" "vd-ns1" "vault_id" "v-ns1" "holder" (:pubkey-hex holder) "max_per_epoch_bps" 500 "ttl_epochs" 50} (:privkey-bytes owner)))))
          r-i (when (:ok? r-c) (vault/issue-vault-spend-dac (:state r-c) i-env))
          s-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command holder-st {"cmd" "spend-dac-spend" "dac_id" "vd-ns1" "vault_id" "v-ns1" "to" (:pubkey-hex recip) "amount" 200} (:privkey-bytes holder)))))
          r-s (when (:ok? r-i) (vault/spend-via-vault-dac (:state r-i) s-env))
          v-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "spend-dac-revoke" "dac_id" "vd-ns1" "vault_id" "v-ns1"} (:privkey-bytes owner)))))
          r-v (when (:ok? r-s) (vault/revoke-vault-spend-dac (:state r-s) v-env))]
      (is (and (true? (:ok? r-c)) (pr-str (dissoc r-c :state))
               (true? (:ok? r-i)) (pr-str (dissoc r-i :state))
               (true? (:ok? r-s)) (pr-str (dissoc r-s :state))))
      (is (true? (:ok? r-v)) (pr-str (dissoc r-v :state))))))

(deftest bip038-gate3-sm-passes-state-network-uri-on-legacy-snapshot-test
  (testing "Gate 3 live bugfix (Axiom L4): sm/handle-event aligns vault.cljc with state-network-uri ('devnet.bitecho.org') even when persisted snapshot has :subnet-id 'global' and no :network-uri/:config"
    (let [owner (env2-h/gen-kp-hex)
          owner-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex owner)}
                                                  {:subnet-id "devnet.bitecho.org"})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0 :deps [] :finalized-epoch 100}))
          c-env (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command owner-st {"cmd" "vault-create" "vault_id" "v-legacy-snap" "amount" 10000} (:privkey-bytes owner)))))
          ;; Exact persisted node1/ns1 snapshot shape: :subnet-id "global", :network-uri nil, :config nil
          legacy-sm {:epoch 100
                     :subnet-id "global"
                     :ledger {(:pubkey-hex owner) {:balance 50000 :seq 0 :deps []}}
                     :vaults {}
                     :vault-spend-dacs {}}
          res (sm/handle-event legacy-sm c-env)]
      (is (= 10000 (:balance (cell-shadow/get-vault (:state res) "v-legacy-snap"))) (pr-str (:commands res)))
      (is (= 40000 (get-in (:state res) [:ledger (:pubkey-hex owner) :balance]))))))

(deftest gate-hh2a-vault-dac-pre-unlock-hardening-test
  (let [prov (pqc/default-mldsa65-provider)
        owner (env2-h/gen-kp-hex)
        holder (env2-h/gen-kp-hex)
        recip (env2-h/gen-kp-hex)
        net "devnet.bitecho.org"
        ph "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        make-pqc (fn [label]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes label)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:pid pid :pk (:public-key kp) :sk (:private-key kp)
                      :signer {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)}}))
        pqc-owner (make-pqc "hh2a-owner")
        pqc-holder (make-pqc "hh2a-holder")
        pqc-m2 (make-pqc "hh2a-m2")
        ms-desc {:version 1 :threshold 2 :members (vec (sort [(:pid pqc-owner) (:pid pqc-m2)]))}
        ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))
        base-st (account/init-vaults-state
                 {:network-uri net
                  :total-minted 100000
                  :ledger {(:pubkey-hex owner) {:balance 100000 :seq 0 :deps []}}})
        c-tup (account/vault-create-signing-tuple
               {:network-uri net :network-genesis-cid "" :vault-id "v-hh2a" :entity-uri "ent/1"
                :custody-bucket nil :puzzle-hash ph :payer (:pubkey-hex owner) :balance 50000 :created-epoch 1})
        c-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) c-tup))
        st1 (:state (vault/create-vault base-st {:vault-id "v-hh2a" :entity-uri "ent/1" :custody-bucket nil
                                                 :puzzle-hash ph :balance 50000 :created-epoch 1
                                                 :payer (:pubkey-hex owner) :signature c-sig}))]

    (testing "Item 2a: issue-vault-spend-dac validates non-blank dac-id and expires-epoch > issued-epoch"
      (let [res (tc/quick-check
                 20
                 (prop/for-all [bad-id (gen/elements [nil "" "   "])
                                iss-ep (gen/choose 5 50)
                                delta (gen/choose 0 10)]
                               (let [exp-ep (- iss-ep delta)
                                     i-tup (account/dac-issue-signing-tuple
                                            {:network-uri net :network-genesis-cid "" :dac-id "dac-bad-exp" :vault-id "v-hh2a"
                                             :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500
                                             :issued-epoch iss-ep :expires-epoch exp-ep})
                                     i-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup))
                                     r-id (vault/issue-vault-spend-dac
                                           st1 {:dac-id bad-id :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                                                :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 50
                                                :signer-pubkey (:pubkey-hex owner) :signature i-sig})
                                     r-exp (vault/issue-vault-spend-dac
                                            st1 {:dac-id "dac-bad-exp" :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                                                 :max-per-epoch-bps 500 :issued-epoch iss-ep :expires-epoch exp-ep
                                                 :signer-pubkey (:pubkey-hex owner) :signature i-sig})]
                                 (and (false? (:ok? r-id)) (= :invalid-dac-id (:error r-id)) (seq (:effects r-id))
                                      (false? (:ok? r-exp)) (= :invalid-dac-expiry (:error r-exp)) (seq (:effects r-exp))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Item 2b: same-epoch nonce replay guard in dac-spend-signing-tuple & spend-via-vault-dac"
      (let [i-tup (account/dac-issue-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-nonce" :vault-id "v-hh2a"
                    :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100})
            i-sig (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup))
            st2 (:state (vault/issue-vault-spend-dac
                         st1 {:dac-id "dac-nonce" :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                              :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100
                              :signer-pubkey (:pubkey-hex owner) :signature i-sig}))
            res (tc/quick-check
                 15
                 (prop/for-all [n1 (gen/fmap #(str "n-" %) (gen/choose 1 1000))
                                n2 (gen/fmap #(str "m-" %) (gen/choose 1 1000))]
                               (let [t1 (account/dac-spend-signing-tuple
                                         {:network-uri net :network-genesis-cid "" :dac-id "dac-nonce" :vault-id "v-hh2a"
                                          :receiver (:pubkey-hex recip) :amount 100 :epoch 10 :nonce n1})
                                     s1 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) t1))
                                     r1 (vault/spend-via-vault-dac
                                         st2 {:dac-id "dac-nonce" :receiver (:pubkey-hex recip) :amount 100
                                              :epoch 10 :nonce n1 :signature s1})
                                     r-rep (vault/spend-via-vault-dac
                                            (:state r1) {:dac-id "dac-nonce" :receiver (:pubkey-hex recip) :amount 100
                                                         :epoch 10 :nonce n1 :signature s1})
                                     t2 (account/dac-spend-signing-tuple
                                         {:network-uri net :network-genesis-cid "" :dac-id "dac-nonce" :vault-id "v-hh2a"
                                          :receiver (:pubkey-hex recip) :amount 100 :epoch 10 :nonce n2})
                                     s2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) t2))
                                     r2 (vault/spend-via-vault-dac
                                         (:state r1) {:dac-id "dac-nonce" :receiver (:pubkey-hex recip) :amount 100
                                                      :epoch 10 :nonce n2 :signature s2})]
                                 (and (true? (:ok? r1))
                                      (contains? (get-in (:state r1) [:vault-spend-dacs "dac-nonce" :used-nonces]) n1)
                                      (false? (:ok? r-rep))
                                      (= :vault-dac-nonce-replay (:error r-rep))
                                      (seq (:effects r-rep))
                                      (true? (:ok? r2))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Item 3a: :rotation-registry allows rotated v0->v1 0x03/0x04 owner & holder proofs under :require-pqc-identity?"
      (let [rot-reg {:prev->new {(:pubkey-hex owner) {:v1-id (:pid pqc-owner) :epoch 2}
                                 (:pubkey-hex holder) {:v1-id (:pid pqc-holder) :epoch 2}}
                     :new->prev {(:pid pqc-owner) {:prev-id (:pubkey-hex owner) :epoch 2}
                                 (:pid pqc-holder) {:prev-id (:pubkey-hex holder) :epoch 2}}}
            st-rot (assoc st1 :rotation-registry rot-reg :require-pqc-identity? true)
            i-tup (account/dac-issue-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-rot" :vault-id "v-hh2a"
                    :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500 :issued-epoch 2 :expires-epoch 100})
            i-proof (:proof (principal/sign-principal-proof (assoc (:signer pqc-owner) :context :tx)
                                                            (crypto/canonical-signing-bytes i-tup) prov))
            r-iss (vault/issue-vault-spend-dac
                   st-rot {:dac-id "dac-rot" :vault-id "v-hh2a" :holder-pubkey (:pubkey-hex holder)
                           :max-per-epoch-bps 500 :issued-epoch 2 :expires-epoch 100 :principal-proof i-proof})
            _ (is (true? (:ok? r-iss)) (pr-str (dissoc r-iss :state)))
            s-tup (account/dac-spend-signing-tuple
                   {:network-uri net :network-genesis-cid "" :dac-id "dac-rot" :vault-id "v-hh2a"
                    :receiver (:pubkey-hex recip) :amount 100 :epoch 5 :nonce "rot-n1"})
            s-proof (:proof (principal/sign-principal-proof (assoc (:signer pqc-holder) :context :tx)
                                                            (crypto/canonical-signing-bytes s-tup) prov))
            r-sp (vault/spend-via-vault-dac
                  (:state r-iss) {:dac-id "dac-rot" :receiver (:pubkey-hex recip) :amount 100
                                  :epoch 5 :nonce "rot-n1" :principal-proof s-proof})
            _ (is (true? (:ok? r-sp)) (pr-str (dissoc r-sp :state)))
            v-tup (account/dac-revoke-signing-tuple {:network-uri net :network-genesis-cid "" :dac-id "dac-rot" :vault-id "v-hh2a"})
            v-proof (:proof (principal/sign-principal-proof (assoc (:signer pqc-owner) :context :tx)
                                                            (crypto/canonical-signing-bytes v-tup) prov))
            r-rev (vault/revoke-vault-spend-dac (:state r-sp) {:dac-id "dac-rot" :principal-proof v-proof})]
        (is (true? (:ok? r-rev)) (pr-str (dissoc r-rev :state)))))

    (testing "Item 3c: hub/economy hex-normalizes :principal-proof for :mldsa65, :hybrid, and :multisig-mldsa65 on draw/issue/revoke"
      (let [h-st (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex holder)} {:subnet-id net})
                     (assoc :principal-id (:pid pqc-holder)))
            draw-mldsa (env2/fulfill-deferred-value
                        (:privkey-bytes holder)
                        (hub-econ/build-faucet-vault-draw
                         h-st {:dac-id "dac-p1" :vault-id "v-hh2a" :recip-pk (:pubkey-hex recip) :amount 50
                               :nonce "draw-1" :opts {:pqc-signer (:signer pqc-holder) :dsa-provider prov}})
                        {:pqc-signer (:signer pqc-holder) :dsa-provider prov})
            hyb-signer {:signer-alg :hybrid-ed25519-mldsa65
                        :signer-pk {:ed25519-pk (:pubkey-hex holder) :mldsa65-pk (:pk pqc-holder)}
                        :signer-sk {:ed25519-sk (:privkey-bytes holder) :mldsa65-sk (:sk pqc-holder)}}
            draw-hyb (env2/fulfill-deferred-value
                      (:privkey-bytes holder)
                      (hub-econ/build-faucet-vault-draw
                       h-st {:dac-id "dac-p2" :vault-id "v-hh2a" :recip-pk (:pubkey-hex recip) :amount 50
                             :nonce "draw-2" :opts {:pqc-signer hyb-signer :dsa-provider prov}})
                      {:pqc-signer hyb-signer :dsa-provider prov})
            ms-signer {:signer-alg :multisig-mldsa65 :principal-id ms-pid
                       :multisig-descriptor ms-desc :member-signers [(:signer pqc-owner) (:signer pqc-m2)]}
            draw-ms (env2/fulfill-deferred-value
                     (:privkey-bytes holder)
                     (hub-econ/build-faucet-vault-draw
                      h-st {:dac-id "dac-p3" :vault-id "v-hh2a" :recip-pk (:pubkey-hex recip) :amount 50
                            :nonce "draw-3" :opts {:pqc-signer ms-signer :dsa-provider prov}})
                     {:pqc-signer ms-signer :dsa-provider prov})
            iss-res (env2/fulfill-deferred-value
                     (:privkey-bytes owner)
                     (hub-econ/exec-spend-dac-issue
                      h-st {"cmd" "spend-dac-issue" "dac_id" "dac-p4" "vault_id" "v-hh2a"
                            "holder" (:pubkey-hex holder) "max_per_epoch_bps" 500 "ttl_epochs" 20}
                      :defer-crypto {:pqc-signer (:signer pqc-owner) :dsa-provider prov})
                     {:pqc-signer (:signer pqc-owner) :dsa-provider prov})
            rev-res (env2/fulfill-deferred-value
                     (:privkey-bytes owner)
                     (hub-econ/exec-spend-dac-revoke
                      h-st {"cmd" "spend-dac-revoke" "dac_id" "dac-p4" "vault_id" "v-hh2a"}
                      :defer-crypto {:pqc-signer (:signer pqc-owner) :dsa-provider prov})
                     {:pqc-signer (:signer pqc-owner) :dsa-provider prov})]
        (doseq [p [(get-in draw-mldsa [:payload :principal-proof])
                   (get-in draw-hyb [:payload :principal-proof])
                   (get-in draw-ms [:payload :principal-proof])
                   (get-in (some :envelope (second iss-res)) [:event :principal-proof])
                   (get-in (some :envelope (second rev-res)) [:event :principal-proof])]]
          (is (map? p))
          (is (not (str/includes? (pr-str p) "#object")) (str "Hex-normalized proof must not have #object: " (pr-str p))))))

    #?(:clj
       (testing "Item 1: Schema v3 :active-cutover fails closed with :diagnose and preserves INV-C1 when cell ops fail"
         (let [st-cut (assoc base-st :cell-shadow-mode :active-cutover :cells {} :cell-by-origin {})
               ;; 1a: direct-lock-cell failure in create-vault must NOT debit payer or violate INV-C1
               r-lock-fail (with-redefs [cell-shadow/direct-lock-cell (fn [_ _] {:ok? false :error :injected-lock-fail})]
                             (vault/create-vault st-cut {:vault-id "v-cut-1" :entity-uri "ent/1" :custody-bucket nil
                                                         :puzzle-hash ph :balance 50000 :created-epoch 1
                                                         :payer (:pubkey-hex owner) :signature c-sig}))
               ;; Create vault normally in :active-cutover
               c-tup2 (account/vault-create-signing-tuple
                       {:network-uri net :network-genesis-cid "" :vault-id "v-cut-ok" :entity-uri "ent/1"
                        :custody-bucket nil :puzzle-hash ph :payer (:pubkey-hex owner) :balance 50000 :created-epoch 1})
               c-sig2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) c-tup2))
               st-cut1 (:state (vault/create-vault st-cut {:vault-id "v-cut-ok" :entity-uri "ent/1" :custody-bucket nil
                                                           :puzzle-hash ph :balance 50000 :created-epoch 1
                                                           :payer (:pubkey-hex owner) :signature c-sig2}))
               i-tup2 (account/dac-issue-signing-tuple
                       {:network-uri net :network-genesis-cid "" :dac-id "dac-cut" :vault-id "v-cut-ok"
                        :holder-pubkey (:pubkey-hex holder) :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100})
               i-sig2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes owner) i-tup2))
               st-cut2 (:state (vault/issue-vault-spend-dac
                                st-cut1 {:dac-id "dac-cut" :vault-id "v-cut-ok" :holder-pubkey (:pubkey-hex holder)
                                         :max-per-epoch-bps 500 :issued-epoch 1 :expires-epoch 100
                                         :signer-pubkey (:pubkey-hex owner) :signature i-sig2}))
               s-tup2 (account/dac-spend-signing-tuple
                       {:network-uri net :network-genesis-cid "" :dac-id "dac-cut" :vault-id "v-cut-ok"
                        :receiver (:pubkey-hex recip) :amount 100 :epoch 10 :nonce "cut-n1"})
               s-sig2 (basalt/bytes->hex (crypto/sign-canonical (:privkey-bytes holder) s-tup2))
               ;; 1b: direct-relock-cell failure in spend-via-vault-dac must fail closed & preserve INV-C1
               r-relock-fail (with-redefs [cell-shadow/direct-relock-cell (fn [_ _] {:ok? false :error :injected-relock-fail})]
                               (vault/spend-via-vault-dac
                                st-cut2 {:dac-id "dac-cut" :receiver (:pubkey-hex recip) :amount 100
                                         :epoch 10 :nonce "cut-n1" :signature s-sig2}))]
           (is (and (false? (:ok? r-lock-fail))
                    (seq (:effects r-lock-fail))
                    (= 100000 (get-in (:state r-lock-fail) [:ledger (:pubkey-hex owner) :balance]))
                    (true? (:ok? (vault/verify-8-bucket-conservation (:state r-lock-fail))))
                    (false? (:ok? r-relock-fail))
                    (seq (:effects r-relock-fail))
                    (nil? (get-in (:state r-relock-fail) [:ledger (:pubkey-hex recip) :balance]))))
           (is (true? (:ok? (vault/verify-8-bucket-conservation (:state r-relock-fail))))))))))

;; Graduated from test/bitecho/bip058_w3_faucet_split_and_genesis_test.cljc (Wave 9B)

(defn- valid-direct-claim!
  [state seed now-ms epoch-opt]
  (let [net-uri (:network-uri state)
        hw-kp (crypto/generate-keypair (str "w3-hw-" seed))
        cl-kp (crypto/generate-keypair (str "w3-cl-" seed))
        hw-pk (env2-h/kp->pk-hex hw-kp)
        cl-pk (env2-h/kp->pk-hex cl-kp)
        ch-res (faucet/issue-faucet-challenge state {:network-uri net-uri :nonce (str "n-" seed)} now-ms)
        nonce (get-in ch-res [:challenge :nonce])
        att-bundle (faucet/build-test-hardware-attestation
                    {:network-uri net-uri
                     :nonce nonce
                     :claimant-pubkey cl-pk
                     :claimant-privkey (:private cl-kp)
                     :hw-pubkey hw-pk
                     :hw-privkey (:private hw-kp)
                     :cred-id (fressian/utf8->bytes (str "w3-cred-" seed))})
        st-ready (update (:state ch-res) :trusted-root-fingerprints (fnil conj #{}) (:trusted-root-fingerprint att-bundle))
        req (cond-> {:nonce nonce
                     :network-uri net-uri
                     :claimant-pubkey cl-pk
                     :attestation (:attestation att-bundle)}
              (some? epoch-opt) (assoc :epoch epoch-opt))]
    (faucet/reduce-faucet-claim st-ready req (+ (long now-ms) 100))))

(defn- valid-blinded-claim!
  [state seed now-ms epoch-opt]
  (let [net-uri (:network-uri state)
        hw-kp (crypto/generate-keypair (str "w3-bhw-" seed))
        cl-kp (crypto/generate-keypair (str "w3-bcl-" seed))
        hw-pk (env2-h/kp->pk-hex hw-kp)
        cl-pk (env2-h/kp->pk-hex cl-kp)
        vcomm (faucet/blind-voucher-commitment (str "secret-" seed) cl-pk)
        ch-res (faucet/issue-faucet-challenge state {:network-uri net-uri :nonce (str "bn-" seed)} now-ms)
        nonce (get-in ch-res [:challenge :nonce])
        att-bundle (faucet/build-test-hardware-attestation
                    {:network-uri net-uri
                     :nonce nonce
                     :voucher-commitment vcomm
                     :hw-pubkey hw-pk
                     :hw-privkey (:private hw-kp)
                     :cred-id (fressian/utf8->bytes (str "w3-bcred-" seed))})
        st-ready (update (:state ch-res) :trusted-root-fingerprints (fnil conj #{}) (:trusted-root-fingerprint att-bundle))
        req (cond-> {:nonce nonce
                     :network-uri net-uri
                     :voucher-commitment vcomm
                     :attestation (:attestation att-bundle)}
              (some? epoch-opt) (assoc :epoch epoch-opt))]
    (faucet/reduce-faucet-claim st-ready req (+ (long now-ms) 100))))

(defn- valid-spend-dac-claim!
  [state seed now-ms epoch-opt cap-opt]
  (let [net-uri (:network-uri state)
        holder-kp (crypto/generate-keypair (str "w3-sd-holder-" seed))
        holder-pk (env2-h/kp->pk-hex holder-kp)
        inv-code (str "W3-INV-" seed)
        reg-res (faucet/register-faucet-invite state {:invite-code inv-code})
        ch-res (faucet/issue-faucet-challenge (:state reg-res) {:network-uri net-uri :nonce (str "sdn-" seed)} now-ms)
        nonce (get-in ch-res [:challenge :nonce])
        pop-sig (hub-sync/sign-holder-spend-dac-pop (:private holder-kp) net-uri nonce holder-pk)
        req (cond-> {:nonce nonce
                     :network-uri net-uri
                     :holder-pubkey holder-pk
                     :holder-pop-sig pop-sig
                     :invite-code inv-code}
              (some? epoch-opt) (assoc :epoch epoch-opt)
              (some? cap-opt) (assoc :cap cap-opt))]
    (faucet/reduce-faucet-spend-dac-issue (:state ch-res) req (+ (long now-ms) 100))))

(deftest bip058-faucet-constants-and-defaults-test
  (testing "Normative BIP-058 §5/§8 faucet constants and init-faucet-state defaults"
    (is (and (= 10000 faucet/bip058-faucet-min-claim-ech)
             (= 25000 faucet/bip058-faucet-default-claim-ech)
             (= 50000 faucet/bip058-faucet-max-claim-ech)
             (= 2500000 faucet/bip058-faucet-default-daily-cap-ech)
             (= 24 faucet/bip058-faucet-default-epochs-per-day)))
    (let [st (faucet/init-faucet-state)]
      (is (and (= 25000 (:drip-amount-ech st))
               (= 2500000 (:daily-drip-cap-ech st))
               (= 2500000 (:daily-spend-dac-cap-ech st))
               (= 24 (:epochs-per-day st))
               (= 0 (:total-issued-ech st))
               (= {} (:daily-dripped st))))
      (is (= {} (:daily-spend-dac-issued st))))
    (let [custom (faucet/init-faucet-state {:drip-amount-ech 40000
                                            :daily-drip-cap-ech 1000000
                                            :daily-spend-dac-cap-ech 500000
                                            :epochs-per-day 12})]
      (is (and (= 40000 (:drip-amount-ech custom))
               (= 1000000 (:daily-drip-cap-ech custom))
               (= 500000 (:daily-spend-dac-cap-ech custom))))
      (is (= 12 (:epochs-per-day custom))))))

(deftest bip058-faucet-exact-rollover-boundary-vectors-test
  (testing "Prism seq 125: Exact deterministic day-bucket rollover boundaries (epoch mode & ms fallback)"
    ;; Epoch mode (24 epochs/day):
    (is (and (= 0 (faucet/compute-faucet-day-bucket 0 0 24))
             (= 0 (faucet/compute-faucet-day-bucket 23 999999999 24))
             (= 1 (faucet/compute-faucet-day-bucket 24 0 24))
             (= 1 (faucet/compute-faucet-day-bucket 47 0 24))
             (= 2 (faucet/compute-faucet-day-bucket 48 0 24))))
    ;; Fallback now-ms mode (86,400,000 ms/day when epoch is nil):
    (is (and (= 0 (faucet/compute-faucet-day-bucket nil 0 24))
             (= 0 (faucet/compute-faucet-day-bucket nil 86399999 24))
             (= 1 (faucet/compute-faucet-day-bucket nil 86400000 24))
             (= 1 (faucet/compute-faucet-day-bucket nil 172799999 24))))
    (is (= 2 (faucet/compute-faucet-day-bucket nil 172800000 24))))

  (testing "Liquid drip (direct & blinded): daily cap enforces fail-closed at epoch 23 and resets at exact epoch 24"
    (let [t-kp (crypto/generate-keypair "w3-roll-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st0 (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                         :network-genesis-cid "1111"
                                         :treasury-pubkey t-pk
                                         :treasury-privkey (:private t-kp)
                                         :drip-amount-ech 25000
                                         :daily-drip-cap-ech 50000
                                         :faucet-balance 10000000
                                         :epochs-per-day 24})
          ;; Day 0 (epoch 23): claim 1 (direct, 25k) + claim 2 (blinded, 25k) = 50k (exact cap)
          r1 (valid-direct-claim! st0 "e23-1" 10000 23)
          r2 (valid-blinded-claim! (:state r1) "e23-2" 11000 23)
          ;; Day 0 (epoch 23): claim 3 MUST fail closed with :faucet-daily-cap-exceeded + :diagnose
          r3 (valid-direct-claim! (:state r2) "e23-3" 12000 23)
          ;; Day 1 (exact boundary epoch 24): daily counter resets cleanly -> claim 4 succeeds!
          r4 (valid-direct-claim! (:state r3) "e24-1" 13000 24)]
      (is (and (and (true? (:ok? r1))
                    (true? (:ok? r2))
                    (= 50000 (get-in r2 [:state :daily-dripped 0]))
                    (= 50000 (get-in r2 [:state :total-issued-ech]))
                    (false? (:ok? r3))
                    (= :faucet-daily-cap-exceeded (:error r3))
                    (= 1 (get-in r3 [:state :diagnostics :faucet-daily-cap-exceeded])))
               (some #(and (= :fx/diagnose (:fx/type %))
                           (= :faucet-daily-cap-exceeded (:reason %)))
                     (:effects r3))
               (and (= 50000 (get-in r3 [:state :total-issued-ech]))
                    (true? (:ok? r4))
                    (= 25000 (get-in r4 [:state :daily-dripped 1])))
               (= 75000 (get-in r4 [:state :total-issued-ech]))))))

  (testing "Liquid drip fallback now-ms rollover boundary (epoch absent): rejects at 86399999ms, resets at 86400000ms"
    (let [t-kp (crypto/generate-keypair "w3-ms-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st0 (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                         :treasury-pubkey t-pk
                                         :treasury-privkey (:private t-kp)
                                         :drip-amount-ech 25000
                                         :daily-drip-cap-ech 25000})
          ;; Day 0 at 86,399,000 + 100 = 86,399,100 (< 86,400,000)
          r1 (valid-direct-claim! st0 "ms-1" 86399000 nil)
          ;; Still Day 0 at 86,399,899 + 100 = 86,399,999 (exact last ms of day 0) -> rejected
          r2 (valid-direct-claim! (:state r1) "ms-2" 86399899 nil)
          ;; Exact Day 1 boundary at 86,399,900 + 100 = 86,400,000 -> accepted!
          r3 (valid-direct-claim! (:state r2) "ms-3" 86399900 nil)]
      (is (and (true? (:ok? r1))
               (= 25000 (get-in r1 [:state :daily-dripped 0]))
               (false? (:ok? r2))
               (= :faucet-daily-cap-exceeded (:error r2))
               (true? (:ok? r3))
               (= 25000 (get-in r3 [:state :daily-dripped 1]))))
      (is (= 50000 (get-in r3 [:state :total-issued-ech])))))

  (testing "Spend-DAC faucet claim: enforces daily cap at epoch 23, resets at epoch 24, tracks total-issued-ech"
    (let [t-kp (crypto/generate-keypair "w3-sd-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st0 (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                         :network-genesis-cid "2222"
                                         :spend-dac-endpoint-enabled? true
                                         :faucet-vault-id "v-faucet-w3"
                                         :treasury-pubkey t-pk
                                         :treasury-privkey (:private t-kp)
                                         :spend-dac-max-cap-ech 50000
                                         :daily-spend-dac-cap-ech 50000
                                         :epochs-per-day 24})
          r1 (valid-spend-dac-claim! st0 "sd-1" 10000 23 25000)
          r2 (valid-spend-dac-claim! (:state r1) "sd-2" 11000 23 25000)
          r3 (valid-spend-dac-claim! (:state r2) "sd-3" 12000 23 25000)
          r4 (valid-spend-dac-claim! (:state r3) "sd-4" 13000 24 25000)]
      (is (and (and (true? (:ok? r1))
                    (true? (:ok? r2))
                    (= 50000 (get-in r2 [:state :daily-spend-dac-issued 0]))
                    (= 50000 (get-in r2 [:state :total-issued-ech]))
                    (false? (:ok? r3))
                    (= :faucet-daily-cap-exceeded (:error r3))
                    (= 1 (get-in r3 [:state :diagnostics :faucet-daily-cap-exceeded])))
               (some #(and (= :fx/diagnose (:fx/type %))
                           (= :faucet-daily-cap-exceeded (:reason %)))
                     (:effects r3))
               (and (= 50000 (get-in r3 [:state :total-issued-ech]))
                    (true? (:ok? r4))
                    (= 25000 (get-in r4 [:state :daily-spend-dac-issued 1])))
               (= 75000 (get-in r4 [:state :total-issued-ech]))))))

  (testing "Enforcing BIP-058 [10k..50k] bounds fail-closed on liquid and Spend-DAC claims"
    (let [t-kp (crypto/generate-keypair "w3-bounds-treasury")
          t-pk (env2-h/kp->pk-hex t-kp)
          st-low (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                            :treasury-pubkey t-pk
                                            :treasury-privkey (:private t-kp)
                                            :drip-amount-ech 9999
                                            :enforce-bip058-bounds? true})
          st-high (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                             :treasury-pubkey t-pk
                                             :treasury-privkey (:private t-kp)
                                             :drip-amount-ech 50001
                                             :enforce-bip058-bounds? true})
          st-sd (faucet/init-faucet-state {:network-uri "testnet.bitecho.org"
                                           :network-genesis-cid "3333"
                                           :spend-dac-endpoint-enabled? true
                                           :faucet-vault-id "v-faucet-bounds"
                                           :treasury-pubkey t-pk
                                           :treasury-privkey (:private t-kp)
                                           :spend-dac-max-cap-ech 100000
                                           :enforce-bip058-bounds? true})
          rl (valid-direct-claim! st-low "b-low" 10000 1)
          rh (valid-direct-claim! st-high "b-high" 10000 1)
          rsd-low (valid-spend-dac-claim! st-sd "bsd-low" 10000 1 9999)
          rsd-high (valid-spend-dac-claim! st-sd "bsd-high" 11000 1 50001)
          rsd-ok (valid-spend-dac-claim! (:state rsd-high) "bsd-ok" 12000 1 25000)]
      (is (and (false? (:ok? rl))
               (= :faucet-bip058-claim-out-of-bounds (:error rl))
               (= 1 (get-in rl [:state :diagnostics :faucet-bip058-claim-out-of-bounds]))
               (false? (:ok? rh))
               (= :faucet-bip058-claim-out-of-bounds (:error rh))
               (false? (:ok? rsd-low))
               (= :faucet-bip058-claim-out-of-bounds (:error rsd-low))
               (false? (:ok? rsd-high))
               (= :faucet-bip058-claim-out-of-bounds (:error rsd-high))))
      (is (true? (:ok? rsd-ok))))))

(defspec ^{:doc "BIP-058 §5: validate-bip058-faucet-policy accepts iff claim in [10k..50k], daily-cap >= claim, and epochs-per-day >= 1; failures emit :diagnose."}
  prop-bip058-faucet-policy-validation 35
  (prop/for-all [claim (gen/one-of [(gen/choose 0 9999)
                                    (gen/choose 10000 50000)
                                    (gen/choose 50001 1000000)])
                 daily-cap (gen/one-of [(gen/choose 0 9999)
                                        (gen/choose 10000 5000000)])
                 epd (gen/one-of [(gen/return 0) (gen/choose 1 48)])]
                (let [res (faucet/validate-bip058-faucet-policy
                           {:drip-amount-ech claim
                            :daily-drip-cap-ech daily-cap
                            :epochs-per-day epd})
                      valid? (and (<= 10000 claim 50000)
                                  (>= daily-cap claim)
                                  (<= daily-cap 4200000000)
                                  (pos? epd))]
                  (if valid?
                    (and (true? (:ok? res)) (empty? (:effects res)))
                    (and (false? (:ok? res))
                         (= :faucet-bip058-policy-out-of-bounds (:error res))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :faucet-bip058-policy-out-of-bounds (:reason %)))
                               (:effects res)))))))

(defspec ^{:doc "BIP-058 §5: Daily bucket history stays strictly bounded <= max-daily-bucket-history, daily caps are never exceeded, and :total-issued-ech conserves all accepted liquid + Spend-DAC claims."}
  prop-faucet-daily-cap-bounded-buckets-and-issuance-accounting 25
  (prop/for-all [max-hist (gen/choose 2 6)
                 daily-cap-mult (gen/choose 1 3)
                 ops (gen/vector
                      (gen/tuple (gen/elements [:direct :spend-dac])
                                 (gen/choose 0 240))
                      6 14)]
                (let [t-kp (crypto/generate-keypair "w3-prop-treasury")
                      t-pk (env2-h/kp->pk-hex t-kp)
                      claim-amt 25000
                      daily-cap (* daily-cap-mult claim-amt)
                      st0 (faucet/init-faucet-state
                           {:network-uri "testnet.bitecho.org"
                            :network-genesis-cid "4444"
                            :spend-dac-endpoint-enabled? true
                            :faucet-vault-id "v-faucet-prop"
                            :treasury-pubkey t-pk
                            :treasury-privkey (:private t-kp)
                            :drip-amount-ech claim-amt
                            :spend-dac-max-cap-ech claim-amt
                            :daily-drip-cap-ech daily-cap
                            :daily-spend-dac-cap-ech daily-cap
                            :epochs-per-day 24
                            :max-daily-bucket-history max-hist
                            :enforce-bip058-bounds? true})
                      final
                      (reduce
                       (fn [{:keys [st expected-total expected-rejects idx ok-all?]} [kind ep]]
                         (let [now-ms (+ 100000 (* idx 1000))
                               res (if (= kind :direct)
                                     (valid-direct-claim! st (str "p-" idx "-" ep) now-ms ep)
                                     (valid-spend-dac-claim! st (str "p-" idx "-" ep) now-ms ep claim-amt))
                               st' (:state res)
                               b-drip-ok? (<= (count (:daily-dripped st')) max-hist)
                               b-sd-ok? (<= (count (:daily-spend-dac-issued st')) max-hist)
                               caps-ok? (and (every? #(<= % daily-cap) (vals (:daily-dripped st')))
                                             (every? #(<= % daily-cap) (vals (:daily-spend-dac-issued st'))))]
                           (if (:ok? res)
                             {:st st'
                              :expected-total (+ expected-total claim-amt)
                              :expected-rejects expected-rejects
                              :idx (inc idx)
                              :ok-all? (and ok-all? b-drip-ok? b-sd-ok? caps-ok?)}
                             {:st st'
                              :expected-total expected-total
                              :expected-rejects (inc expected-rejects)
                              :idx (inc idx)
                              :ok-all? (and ok-all?
                                            (= :faucet-daily-cap-exceeded (:error res))
                                            (some #(and (= :fx/diagnose (:fx/type %))
                                                        (= :faucet-daily-cap-exceeded (:reason %)))
                                                  (:effects res))
                                            b-drip-ok? b-sd-ok? caps-ok?)})))
                       {:st st0 :expected-total 0 :expected-rejects 0 :idx 0 :ok-all? true}
                       ops)]
                  (and (:ok-all? final)
                       (= (:expected-total final) (get-in final [:st :total-issued-ech]))
                       (= (:expected-rejects final)
                          (get-in final [:st :diagnostics :faucet-daily-cap-exceeded] 0))))))

(def ^:private gen-gross-ech
  (gen/one-of
   [(gen/choose 0 100000)
    (gen/choose 1000000000 4200000000000000)
    (gen/elements [0 1 3 4 9999 10000 10001
                   4200000000000000 9007199254740991])]))

(def ^:private gen-valid-paid-rpc-policy
  (gen/bind
   (gen/choose 2500 10000)
   (fn [burn-bps]
     (let [max-op (min 7500 (- 10000 burn-bps))]
       (gen/fmap
        (fn [op-bps]
          {:burn-bps burn-bps
           :validator-bps 0
           :operator-bps op-bps
           :subnet-bps 0})
        (gen/choose 0 max-op))))))

(defspec ^{:doc "BIP-058 §4: split-paid-rpc-charge guarantees burn + operator == gross, validator == 0, burn >= ceil(gross * 2500 / 10000), operator <= floor(gross * 7500 / 10000) up to MAX_SAFE_INTEGER."}
  prop-paid-rpc-25-0-split-conservation 40
  (prop/for-all [gross gen-gross-ech
                 policy gen-valid-paid-rpc-policy]
                (let [res (receipt/split-paid-rpc-charge gross policy)
                      q (quot gross 10000)
                      r (rem gross 10000)
                      min-burn (+ (* q 2500) (quot (+ (* r 2500) 9999) 10000))
                      max-op (+ (* q 7500) (quot (* r 7500) 10000))]
                  (and (true? (:ok? res))
                       (empty? (:effects res))
                       (= 0 (:validator-credit res))
                       (= 0 (:subnet-credit res))
                       (= gross (+ (:burned res) (:validator-credit res) (:operator-credit res)))
                       (>= (:burned res) min-burn)
                       (<= (:operator-credit res) max-op)
                       (>= (:operator-credit res) 0)))))

(defspec ^{:doc "BIP-058 §4: Any non-zero :validator-bps (including 20/5) fails closed with :paid-rpc-validator-diversion-forbidden + :diagnose; burn < 2500 bps fails closed with :invalid-burn-floor-bps + :diagnose."}
  prop-paid-rpc-validator-diversion-and-low-burn-rejected 35
  (prop/for-all [gross (gen/choose 1 10000000)
                 bad-v-bps (gen/one-of [(gen/choose 1 5000) (gen/return -100)])
                 low-burn (gen/choose 0 2499)]
                (let [res-20-5 (receipt/split-paid-rpc-charge gross {:burn-bps 2000 :validator-bps 500 :operator-bps 7500})
                      res-v (receipt/split-paid-rpc-charge gross {:burn-bps 2500 :validator-bps bad-v-bps :operator-bps 7500})
                      res-rollup-v (receipt/split-rollup-charge gross {:burn-bps 2500 :validator-bps bad-v-bps :operator-bps 7500 :subnet-bps 0})
                      res-low (receipt/split-paid-rpc-charge gross {:burn-bps low-burn :validator-bps 0 :operator-bps (- 10000 low-burn)})]
                  (and (false? (:ok? res-20-5))
                       (= :paid-rpc-validator-diversion-forbidden (:error res-20-5))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :paid-rpc-validator-diversion-forbidden (:reason %)))
                             (:effects res-20-5))
                       (false? (:ok? res-v))
                       (= :paid-rpc-validator-diversion-forbidden (:error res-v))
                       (false? (:ok? res-rollup-v))
                       (= :paid-rpc-validator-diversion-forbidden (:error res-rollup-v))
                       (false? (:ok? res-low))
                       (= :invalid-burn-floor-bps (:error res-low))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :invalid-burn-floor-bps (:reason %)))
                             (:effects res-low))))))

(deftest service-gateway-rejects-validator-diversion-20-5-fail-closed-test
  (testing "rpc/pipeline register-service rejects 20/5 validator diversion with counted :fx/diagnose"
    (let [prov-kp (crypto/generate-keypair "w3-gw-prov")
          prov-pk (env2-h/kp->pk-hex prov-kp)
          gw0 (pipeline/init-pipeline-state {:provider-principal prov-pk
                                             :signing-configured? true})
          [gw1 fx1] (pipeline/register-service
                     gw0
                     {:service-id "paid-20-5"
                      :ops #{:call}
                      :price-ech 1000
                      :settlement-mode :escrow
                      :pricing-model :flat
                      :recipient-principal prov-pk
                      :split-policy {:burn-bps 2000 :validator-bps 500 :operator-bps 7500 :subnet-bps 0}})
          [gw2 fx2] (pipeline/register-service
                     gw1
                     {:service-id "paid-25-0"
                      :ops #{:call}
                      :price-ech 1000
                      :settlement-mode :escrow
                      :pricing-model :flat
                      :recipient-principal prov-pk
                      :split-policy receipt/default-paid-rpc-split-policy})]
      (is (and (nil? (get-in gw1 [:registry :services "paid-20-5"]))
               (some #(and (= :fx/diagnose (:fx/type %))
                           (= :paid-rpc-validator-diversion-forbidden (:code %)))
                     fx1)
               (some? (get-in gw2 [:registry :services "paid-25-0"]))
               (some #(and (= :fx/diagnose (:fx/type %))
                           (= :rpc-service-registered (:code %)))
                     fx2))))))

;; =============================================================================
;; Graduated from d81_escrow_canonical_and_refund_guard_test.cljc (BIP-071 Wave 1)
;; =============================================================================

(defn- d81-test-id []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(defn- d81-jsonize-escrow [esc]
  (cond-> {"escrow_id" (:escrow-id esc)
           "payer" (:payer esc)
           "receiver" (:receiver esc)
           "amount" (:amount esc)
           "deliverable_hash" (:deliverable-hash esc)
           "created_epoch" (:created-epoch esc)
           "expires_epoch" (:expires-epoch esc)
           "status" (name (:status esc))}
    (some? (:settled-epoch esc)) (assoc "settled_epoch" (:settled-epoch esc))
    (some? (:net-amount esc)) (assoc "net_amount" (:net-amount esc))
    (some? (:refund-reason esc)) (assoc "refund_reason" (if (keyword? (:refund-reason esc))
                                                          (name (:refund-reason esc))
                                                          (str (:refund-reason esc))))))

(defspec ^{:doc "relay and light-node canonical escrow strings agree for keyword vs string :refund-reason."}
  prop-canonical-escrow-refund-reason-wire-parity 50
  (prop/for-all
   [eid (gen/fmap #(str "esc-" %) gen/nat)
    amt (gen/choose 1 100000)
    cr-ep (gen/choose 1 500)
    delta (gen/choose 1 200)
    settled-delta (gen/choose 0 50)
    reason-kw (gen/elements [:timeout :receiver-voluntary])]
   (let [val-id (d81-test-id)
         payer-id (d81-test-id)
         recv-id (d81-test-id)
         exp-ep (+ cr-ep delta)
         settled-ep (+ exp-ep settled-delta)
         kw-escrow {:escrow-id eid :payer (:pubkey-hex payer-id) :receiver (:pubkey-hex recv-id)
                    :amount amt :deliverable-hash "deadbeef" :created-epoch cr-ep :expires-epoch exp-ep
                    :status :refunded :settled-epoch settled-ep :refund-reason reason-kw}
         str-escrow (d81-jsonize-escrow kw-escrow)
         base-snap {:validator-pubkey (:pubkey-hex val-id) :pubkey (:pubkey-hex payer-id)
                    :finalized-epoch settled-ep :balance 10000 :spendable 10000 :seq 1 :deps []
                    :escrows [kw-escrow] :nonce "n-1"}
         relay-kw-str (relay/canonical-chain-state-snapshot-str base-snap)
         relay-json-str (relay/canonical-chain-state-snapshot-str (assoc base-snap :escrows [str-escrow]))
         light-kw-str (hub-sync/canonical-chain-state-snapshot-str base-snap)
         light-json-str (hub-sync/canonical-chain-state-snapshot-str (assoc base-snap :escrows [str-escrow]))
         sig (basalt/bytes->hex (crypto/sign (:privkey-bytes val-id) (fressian/utf8->bytes relay-kw-str)))
         signed-json-snap (assoc base-snap :escrows [str-escrow] :signature sig)]
     (and (= relay-kw-str relay-json-str)
          (= relay-kw-str light-kw-str)
          (= relay-kw-str light-json-str)
          (= (name reason-kw) (last (str/split (relay/canonical-escrow-entry-str kw-escrow) #":" -1)))
          (not (str/includes? relay-kw-str (str ":::" (name reason-kw))))
          (true? (:ok? (hub-sync/verify-chain-state-snapshot signed-json-snap {:trusted-validators [(:pubkey-hex val-id)]})))))))

(defspec ^{:doc "payer refund-intent fails closed before expires-epoch, succeeds after; receiver voluntary refund always succeeds."}
  prop-refund-intent-expiry-guard 50
  (prop/for-all
   [created-ep (gen/choose 1 500)
    ttl (gen/choose 1 200)
    offset (gen/choose -50 50)]
   (let [payer-id (d81-test-id)
         recv-id (d81-test-id)
         expires-ep (+ created-ep ttl)
         current-ep (max 1 (+ expires-ep offset))
         eid (str "esc-" created-ep "-" expires-ep)
         escrow {:escrow-id eid :payer (:pubkey-hex payer-id) :receiver (:pubkey-hex recv-id)
                 :amount 250 :deliverable-hash "abcd" :created-epoch created-ep :expires-epoch expires-ep :status :locked}
         payer-state (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex payer-id)} {:epoch current-ep})
                         (assoc :finalized-epoch current-ep :escrows {eid escrow}))
         recv-state (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex recv-id)} {:epoch current-ep})
                        (assoc :finalized-epoch current-ep :escrows {eid escrow}))
         payer-res (hub-dispatch/handle-command payer-state {"cmd" "refund-intent" "escrow_id" eid} (:privkey-bytes payer-id))
         recv-res (hub-dispatch/handle-command recv-state {"cmd" "refund-intent" "escrow_id" eid} (:privkey-bytes recv-id))]
     (and (true? (hub-common/fx-reply recv-res "ok"))
          (= "refund-submitted" (hub-common/fx-reply recv-res "status"))
          (= 1 (count (hub-common/fx-envelopes recv-res)))
          (if (> current-ep expires-ep)
            (and (true? (hub-common/fx-reply payer-res "ok"))
                 (= "refund-submitted" (hub-common/fx-reply payer-res "status"))
                 (= 1 (count (hub-common/fx-envelopes payer-res)))
                 (= :refund-submitted (get-in payer-res [:state :escrows eid :status])))
            (and (false? (hub-common/fx-reply payer-res "ok"))
                 (= "escrow-not-expired" (hub-common/fx-reply payer-res "error"))
                 (= current-ep (hub-common/fx-reply payer-res "current_epoch"))
                 (= expires-ep (hub-common/fx-reply payer-res "expires_epoch"))
                 (empty? (hub-common/fx-envelopes payer-res))
                 (= :locked (get-in payer-res [:state :escrows eid :status]))))))))

(deftest blind-refund-intent-unknown-local-escrow-test
  (testing "blind refund-intent for escrow not present in local :escrows still emits envelope"
    (let [payer-id (d81-test-id)
          st (hub-pers/init-light-state {:pubkey (:pubkey-hex payer-id)} {:epoch 10})
          res (hub-dispatch/handle-command st {"cmd" "refund-intent" "escrow_id" "esc-unknown-1"} (:privkey-bytes payer-id))]
      (is (and (true? (hub-common/fx-reply res "ok"))
               (= "refund-submitted" (hub-common/fx-reply res "status"))
               (= 1 (count (hub-common/fx-envelopes res))))))))
