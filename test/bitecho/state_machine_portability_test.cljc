(ns bitecho.state-machine-portability-test
  "Cross-runtime portability tests verifying that Bitecho's pure state machine
   initializes, transitions, and preserves invariants identically on both JVM and Node/CLJS."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.attestation :as attestation]
            [bitecho.economy.burn :as burn]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            #?(:cljs [bitecho.light-node.conn :as conn-core])
            #?(:cljs [bitecho.node-main :as node-main])
            [bitecho.primitive.envelope :as envelope]
            [bitecho.primitive.grant :as grant]
            [bitecho.primitive.principal :as principal]
            [bitecho.sieve.core :as sieve]
            [bitecho.state-machine :as sm]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.streamlet.core :as streamlet]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datachannel.api :as dc-api]
            [datachannel.buffer :as dc-buf]
            [datachannel.core :as dc-core]
            [datachannel.dcep :as dc-dcep]
            [datachannel.dtls :as dc-dtls]
            [datachannel.sctp :as dc-sctp]
            [datachannel.sdp :as dc-sdp]
            [datachannel.stun :as dc-stun]
            [datachannel.tcp :as dc-tcp]
            [datachannel.turn :as dc-turn]))

(defn- make-peer [i]
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))]
    {:ip (str "127.0.0." i)
     :port (+ 8000 i)
     :pubkey (:public kp)
     :hash (str "hash-" i)
     :node-id pub-hex}))

(deftest state-machine-init-portability-test
  (testing "State machine initializes identically across runtimes"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          peers [(make-peer 1) (make-peer 2) (make-peer 3)]
          cfg (assoc config/default-config
                     :genesis-ledger {pub-hex {:balance 1000 :seq 0 :deps []}}
                     :epoch-entropy "genesis-entropy-test")
          state (sm/init-state peers pub-hex cfg)]
      (is (and (some? state)
               (= pub-hex (:node-pubkey state))
               (= 0 (:epoch state))
               (= "genesis-entropy-test" (:epoch-entropy state))
               (= 1000 (:balance (get-in state [:ledger pub-hex])))
               (record? (get-in state [:ledger pub-hex]))
               (vector? (:basalt-view state))
               (map? (:murmur-cache state))))
      (is (set? (:contagion-known-ids state))))))

(deftest state-machine-tick-portability-test
  (testing "handle-tick executes deterministic transitions and command generation"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          state (sm/init-state [] pub-hex config/default-config)
          res (sm/handle-event state {:type :tick})]
      (is (and (map? res)
               (contains? res :state)
               (contains? res :commands)
               (vector? (:commands res))))
      (is (= 1 (:epoch (:state res)))))))

(deftest state-machine-transfer-event-portability-test
  (testing "Pure state machine validates and applies canonical transfers"
    (let [alice-kp (crypto/generate-keypair)
          bob-kp (crypto/generate-keypair)
          alice-pub (basalt/bytes->hex (:public alice-kp))
          bob-pub (basalt/bytes->hex (:public bob-kp))
          alice-priv (:private alice-kp)
          cfg (assoc config/default-config
                     :genesis-ledger {alice-pub {:balance 500 :seq 0 :deps []}
                                      bob-pub   {:balance 100 :seq 0 :deps []}})
          state (sm/init-state [] alice-pub cfg)
          unsigned-tx {:sender alice-pub
                       :receiver bob-pub
                       :amount 150
                       :seq 1
                       :deps []}
          tx (account/create-transfer alice-priv unsigned-tx)
          expected-hash (account/transfer-hash tx)
          transfer-event {:type :on-deliver
                          :sender alice-pub
                          :payload (fressian/encode-canonical {:transfer (into {} tx)})}
          res (sm/handle-event state transfer-event)
          new-state (:state res)]
      (is (and (some? new-state)
               (= 350 (:balance (get-in new-state [:ledger alice-pub])))
               (= 250 (:balance (get-in new-state [:ledger bob-pub])))
               (= 1 (:seq (get-in new-state [:ledger alice-pub])))))
      (is (= [expected-hash] (:deps (get-in new-state [:ledger alice-pub])))))))

(defspec ^{:doc "Property: State machine balance conservation under arbitrary sequence of valid transfers"}
  prop-state-machine-transfer-balance-conservation 50
  (prop/for-all [amount-1 (gen/choose 1 100)
                 amount-2 (gen/choose 1 100)]
                (let [alice-kp (crypto/generate-keypair)
                      bob-kp (crypto/generate-keypair)
                      alice-pub (basalt/bytes->hex (:public alice-kp))
                      bob-pub (basalt/bytes->hex (:public bob-kp))
                      alice-priv (:private alice-kp)
                      initial-alice 500
                      initial-bob 200
                      total-initial (+ initial-alice initial-bob)
                      cfg (assoc config/default-config
                                 :genesis-ledger {alice-pub {:balance initial-alice :seq 0 :deps []}
                                                  bob-pub   {:balance initial-bob :seq 0 :deps []}})
                      state0 (sm/init-state [] alice-pub cfg)
                      ;; Transfer 1: Alice -> Bob
                      tx1 (account/create-transfer alice-priv {:sender alice-pub :receiver bob-pub :amount amount-1 :seq 1 :deps []})
                      p1 (fressian/encode-canonical {:transfer (into {} tx1)})
                      res1 (sm/handle-event state0 {:type :on-deliver :sender alice-pub :payload p1})
                      state1 (:state res1)
                      ;; Transfer 2: Alice -> Bob
                      tx2 (account/create-transfer alice-priv {:sender alice-pub :receiver bob-pub :amount amount-2 :seq 2 :deps [(account/transfer-hash tx1)]})
                      p2 (fressian/encode-canonical {:transfer (into {} tx2)})
                      res2 (sm/handle-event state1 {:type :on-deliver :sender alice-pub :payload p2})
                      state2 (:state res2)
                      final-alice (:balance (get-in state2 [:ledger alice-pub]))
                      final-bob   (:balance (get-in state2 [:ledger bob-pub]))]
                  (and (= total-initial (+ final-alice final-bob))
                       (= (- initial-alice amount-1 amount-2) final-alice)
                       (= (+ initial-bob amount-1 amount-2) final-bob)
                       (= 2 (:seq (get-in state2 [:ledger alice-pub])))
                       (= 0 (:seq (get-in state2 [:ledger bob-pub])))))))

(deftest shell-boundary-crypto-portability-test
  (testing "Decision A(i): shell-boundary pre-verify-envelope, sign-and-emit, and seal-and-emit work across JVM and CLJS"
    (let [boundary (crypto/make-crypto-boundary)
          kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          priv (:private kp)
          ;; 1. Deferred signing from light-node.core (no private key inside reducer)
          deferred-env (hub-sync/build-chain-state-query-envelope pub-hex :defer-crypto {:epoch 7 :nonce "n-7"})
          _ (is (= :sign-and-emit (get-in deferred-env [:crypto-effect :mode])))
          _ (is (nil? (:signature deferred-env)))
          ;; Fulfill :sign-and-emit at the shell boundary
          signed-env (crypto/sign-and-emit boundary (assoc deferred-env :private-key priv))
          _ (is (string? (:signature signed-env)))
          _ (is (nil? (:crypto-effect signed-env)))
          ;; 2. Pre-verify at the shell boundary before passing to pure reducer
          verified-env (crypto/pre-verify-envelope boundary signed-env)
          _ (is (true? (:crypto/verified? verified-env)))
          ;; 3. Sieve message pre-verification + validation
          sieve-msg (sieve/wrap-message (fressian/utf8->bytes "hello-boundary") priv (:public kp) 100)
          pre-verified-sieve (crypto/pre-verify-envelope boundary sieve-msg)
          _ (is (true? (:crypto/verified? pre-verified-sieve)))
          _ (is (some? (sieve/validate-message pre-verified-sieve)))
          ;; 4. seal-and-emit boundary effect
          sealed-atom (atom nil)
          sealed-out (crypto/seal-and-emit boundary {:plaintext "secret-data"
                                                     :seal-fn #(str "sealed:" %)
                                                     :on-sealed #(reset! sealed-atom %)})]
      (is (= "sealed:secret-data" sealed-out))
      (is (= "sealed:secret-data" @sealed-atom)))))

(deftest light-node-core-signing-paths-portability-test
  (testing "light-node.core signing, attestation, DAC, and command paths run identically on JVM and CLJS without .getBytes errors"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          priv (:private kp)
          dir-kp (crypto/generate-keypair)
          dir-pub-hex (basalt/bytes->hex (:public dir-kp))
          dir-priv (:private dir-kp)
          anc-kp (crypto/generate-keypair)
          anc-pub-hex (basalt/bytes->hex (:public anc-kp))
          anc-priv (:private anc-kp)
          peer-kp (crypto/generate-keypair)
          peer-pub-hex (basalt/bytes->hex (:public peer-kp))

          ;; 1. Directory PoP
          pop-map (hub-identity/create-directory-pop priv {:domain "bitecho.org"
                                                           :nickname "alice"
                                                           :pubkey pub-hex
                                                           :epoch 10})
          _ (is (some? pop-map))
          _ (is (true? (hub-identity/verify-directory-pop pop-map)))

          ;; 2. Directory Attestation Descriptor
          desc (hub-identity/sign-directory-descriptor dir-priv dir-pub-hex pop-map
                                                       {:issued-epoch 10
                                                        :expires-epoch 25
                                                        :mailbox "mb-alice"})
          _ (is (some? desc))
          desc-res (hub-identity/verify-directory-descriptor desc dir-pub-hex 15)
          _ (is (true? (:ok? desc-res)))
          _ (is (true? (:valid? desc-res)))

          ;; 3. DAC creation and verification
          dac (grant/create-dac anc-priv {:anchor-pubkey anc-pub-hex
                                          :agent-pubkey pub-hex
                                          :issued-epoch 10
                                          :expires-epoch 30
                                          :max-spend-per-epoch 1000
                                          :scopes ["transfer" "lock-intent" "offer"]})
          _ (is (some? dac))
          dac-res (hub-econ/verify-dac dac {:expected-agent-pubkey pub-hex
                                            :current-epoch 15
                                            :required-scope "transfer"})
          _ (is (true? (:ok? dac-res)))
          _ (is (true? (:valid? dac-res)))

          ;; 4. hub-dispatch/handle-command execution
          st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex
                                              :fingerprint "fp-alice"
                                              :ice-creds {:u "u" :p "p"}}
                                             {:epoch 10})
                  (assoc :account {:balance 5000 :spendable 5000 :seq 0}))

          ;; 4a. directory-register
          reg-res (hub-dispatch/handle-command st0 {"cmd" "directory-register"
                                                    "nickname" "alice"
                                                    "domain" "bitecho.org"} priv)
          _ (is (= true (hub-common/fx-reply reg-res "ok")))
          _ (is (= "alice" (hub-common/fx-reply reg-res "nickname")))

          ;; 4b. transfer
          tf-res (hub-dispatch/handle-command st0 {"cmd" "transfer"
                                                   "receiver" peer-pub-hex
                                                   "amount" 250} priv)
          _ (is (= true (hub-common/fx-reply tf-res "ok")))
          _ (is (pos? (count (hub-common/fx-envelopes tf-res))))

          ;; 4c. lock-intent
          d-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "secret-deliverable")))
          lock-res (hub-dispatch/handle-command st0 {"cmd" "lock-intent"
                                                     "receiver" peer-pub-hex
                                                     "amount" 300
                                                     "deliverable_hash" d-hash
                                                     "expires_epoch" 25} priv)
          _ (is (= true (hub-common/fx-reply lock-res "ok")))
          eid (hub-common/fx-reply lock-res "escrow_id")
          _ (is (string? eid))
          st-locked (:state lock-res)

          ;; 4d. release-intent
          rel-res (hub-dispatch/handle-command st-locked {"cmd" "release-intent"
                                                          "escrow_id" eid} priv)
          _ (is (= true (hub-common/fx-reply rel-res "ok")))
          _ (is (= "release-submitted" (hub-common/fx-reply rel-res "status")))

          ;; 4e. refund-intent (after expires_epoch 25)
          ref-res (hub-dispatch/handle-command (assoc st-locked :epoch 26) {"cmd" "refund-intent"
                                                                            "escrow_id" eid} priv)
          _ (is (= true (hub-common/fx-reply ref-res "ok")))
          _ (is (= "refund-submitted" (hub-common/fx-reply ref-res "status")))

          ;; 4f. rendezvous-offer
          rdv-res (hub-dispatch/handle-command st0 {"cmd" "rendezvous-offer"
                                                    "callee" peer-pub-hex
                                                    "burn" 150
                                                    "topic" "chat"} priv)
          _ (is (= true (hub-common/fx-reply rdv-res "ok")))
          _ (is (= 1 (count (hub-common/fx-envelopes rdv-res))))

          ;; 5. verify-chain-state-quorum
          val-kps [(crypto/generate-keypair) (crypto/generate-keypair) (crypto/generate-keypair)]
          val-pubs (mapv #(basalt/bytes->hex (:public %)) val-kps)
          base-snap {:pubkey pub-hex
                     :balance 2000
                     :spendable 2000
                     :finalized-epoch 10
                     :seq 1
                     :deps []
                     :escrows {}
                     :nonce "quorum-nonce-1"}
          signed-snaps (mapv (fn [i]
                               (hub-sync/sign-chain-state-snapshot
                                (assoc base-snap :validator-pubkey (nth val-pubs i))
                                (:private (nth val-kps i))))
                             (range 3))
          q-res (hub-sync/verify-chain-state-quorum signed-snaps
                                                    {:expected-pubkey pub-hex
                                                     :trusted-validators (set val-pubs)
                                                     :min-finalized-epoch 5})]
      (is (true? (:ok? q-res)))
      (is (= 3 (:quorum-count q-res))))))

(deftest test-crypto-verified-bypass-rejected-across-all-validators
  (testing "Forged incoming envelopes/messages carrying :crypto/verified? true and garbage signatures are rejected across all core validators"
    (let [kp (crypto/generate-keypair)
          pub-hex (basalt/bytes->hex (:public kp))
          other-kp (crypto/generate-keypair)
          other-pub-hex (basalt/bytes->hex (:public other-kp))
          garbage-sig "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

          ;; 1. sieve/validate-message
          bad-sieve-msg {:payload (fressian/utf8->bytes "tampered-gossip")
                         :sender pub-hex
                         :signature garbage-sig
                         :crypto/verified? true
                         :crypto/verified-a? true}
          _ (is (nil? (sieve/validate-message bad-sieve-msg)))

          ;; 2. sieve/validate-control-frame
          bad-control-frame {:sender pub-hex
                             :message-id "mid-bad"
                             :signature garbage-sig
                             :crypto/verified? true
                             :crypto/verified-a? true}
          _ (is (false? (sieve/validate-control-frame bad-control-frame :subscribe)))

          ;; 3. streamlet/verify-block-signature
          bad-block {:epoch 1
                     :parent-hash "genesis"
                     :payload []
                     :proposer pub-hex
                     :signature garbage-sig
                     :crypto/verified? true
                     :crypto/verified-a? true}
          _ (is (false? (streamlet/verify-block-signature bad-block (:public kp))))

          ;; 4. streamlet/verify-vote-signature
          bad-vote {:epoch 1
                    :block-hash "blk-1"
                    :voter pub-hex
                    :voter-signature garbage-sig
                    :crypto/verified? true
                    :crypto/verified-a? true}
          _ (is (false? (streamlet/verify-vote-signature bad-vote (:public kp))))

          ;; 5. account/validate-transfer
          account-st {:balance 1000 :seq 0 :deps []}
          bad-transfer {:sender pub-hex
                        :receiver other-pub-hex
                        :amount 100
                        :seq 1
                        :deps []
                        :signature garbage-sig
                        :crypto/verified? true
                        :crypto/verified-a? true}
          _ (is (false? (account/validate-transfer account-st bad-transfer)))

          ;; 6. treasury/apply-epoch-mint
          treasury-st {:treasury-pubkey pub-hex
                       :total-minted 0
                       :minted-epochs #{}
                       :ledger {}}
          bad-mint {:epoch 1
                    :allocations {other-pub-hex 500}
                    :treasury-pubkey pub-hex
                    :signature garbage-sig
                    :crypto/verified? true
                    :crypto/verified-a? true}
          minted-st (treasury/apply-epoch-mint treasury-st bad-mint)
          _ (is (= treasury-st minted-st))

          ;; 7. attestation/verify-transcript
          transcript-digest (attestation/compute-exchange-digest 1 pub-hex other-pub-hex [{:role :alice :message-id "m-1"}])
          bad-transcript {:epoch 1
                          :peer-a pub-hex
                          :peer-b other-pub-hex
                          :digest transcript-digest
                          :message-roles [{:role :alice :message-id "m-1"}]
                          :sig-a garbage-sig
                          :crypto/verified? true
                          :crypto/verified-a? true}
          _ (is (false? (attestation/verify-transcript bad-transcript)))

          ;; 8. attestation/verify-frozen-log
          bad-frozen-log {:epoch 1
                          :peer pub-hex
                          :frozen-ids ["m-1"]
                          :signature garbage-sig
                          :crypto/verified? true
                          :crypto/verified-a? true}
          _ (is (false? (attestation/verify-frozen-log bad-frozen-log)))

          ;; 9. rendezvous/verify-delivery-ack
          bad-ack {:epoch 1
                   :caller pub-hex
                   :callee other-pub-hex
                   :offer-hash "oh-1"
                   :home-node "node1"
                   :signature garbage-sig
                   :crypto/verified? true
                   :crypto/verified-a? true}
          _ (is (false? (envelope/verify-delivery-ack bad-ack)))

          ;; 10. crypto/pre-verify-envelope
          bad-envelope {:bitecho/type :light-node-query
                        :sender pub-hex
                        :signature garbage-sig
                        :crypto/verified? true
                        :crypto/verified-a? true}
          pre-res (crypto/pre-verify-envelope (crypto/make-crypto-boundary) bad-envelope)
          _ (is (false? (:crypto/verified? pre-res)))
          _ (is (= :failed (:crypto/verification-status pre-res)))
          _ (is (= :pre-verify-failed (get-in pre-res [:diagnose :reason])))

          ;; 11. state-machine/handle-event rejects forged gossip
          sm-st (sm/init-state [] pub-hex config/default-config)
          gossip-event {:type :receive-gossip
                        :message {:payload (fressian/utf8->bytes "forged-gossip")
                                  :sender pub-hex
                                  :burn-amount burn/min-signaling-burn
                                  :signature garbage-sig
                                  :crypto/verified? true
                                  :crypto/verified-a? true}}
          sm-res (sm/handle-event sm-st gossip-event)]
      (is (empty? (:commands sm-res))))))

(deftest shell-boundary-crypto-fail-closed-test
  (testing "Shell boundary crypto primitives fail closed with :diagnose effect on invalid inputs"
    (let [boundary (crypto/make-crypto-boundary)]
      ;; 1. sign-and-emit missing private key
      (let [res (crypto/sign-and-emit boundary {:payload {:data 123}})]
        (is (and (false? (:ok? res))
                 (= :missing-private-key-or-payload (:error res))
                 (= :sign-and-emit-invalid-input (get-in res [:diagnose :reason])))))

      ;; 2. seal-and-emit missing seal-fn
      (let [res (crypto/seal-and-emit boundary {:plaintext "secret"})]
        (is (and (false? (:ok? res))
                 (= :missing-seal-fn (:error res))
                 (= :seal-and-emit-missing-seal-fn (get-in res [:diagnose :reason])))))

      ;; 3. seal-and-emit missing plaintext/data
      (let [res (crypto/seal-and-emit boundary {:seal-fn #(str "sealed:" %)})]
        (is (and (false? (:ok? res))
                 (= :missing-seal-fn (:error res))
                 (= :seal-and-emit-missing-seal-fn (get-in res [:diagnose :reason]))))))))

(defspec ^{:doc "Property: M2a state.fressian encode-light-state / decode-light-state round-trips cleanly across JVM and CLJS while stripping sensitive/transient keys."}
  prop-light-state-fressian-persistence-roundtrip 30
  (prop/for-all [epoch (gen/choose 1 10000)
                 bal (gen/choose 0 1000000)
                 burned (gen/choose 0 50000)
                 autonomous? gen/boolean
                 session-id (gen/fmap #(str "sess-" %) (gen/choose 1 9999))]
                (let [kp (crypto/generate-keypair)
                      pub-hex (basalt/bytes->hex (:public kp))
                      base-st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex
                                                              :fingerprint "AA:BB:CC"}
                                                             {:epoch epoch
                                                              :autonomous? autonomous?})
                                  (assoc :account {:balance bal :spendable bal :seq 3 :finalized-epoch epoch})
                                  (assoc-in [:local-accounting :burned-ech] burned)
                                  (assoc-in [:sessions session-id] {:session-id session-id
                                                                    :peer pub-hex
                                                                    :state :established
                                                                    :ephemeral-priv (:private kp)})
                                  (assoc :connected? true
                                         :connection-error "transient-err"
                                         :conn-diagnostics {:phase :live :generation 4}))
                      encoded (hub-pers/encode-light-state base-st)
                      decoded (hub-pers/decode-light-state encoded)]
                  (and (= pub-hex (:pubkey decoded))
                       (= epoch (:epoch decoded))
                       (= autonomous? (:autonomous? decoded))
                       (= bal (get-in decoded [:account :balance]))
                       (= burned (get-in decoded [:local-accounting :burned-ech]))
                       (= :established (get-in decoded [:sessions session-id :state]))
                       (nil? (get-in decoded [:sessions session-id :ephemeral-priv]))
                       (not (contains? decoded :connected?))
                       (not (contains? decoded :connection-error))
                       (not (contains? decoded :conn-diagnostics))))))

(deftest m2a-datachannel-cljc-portability-test
  (testing "M2a: clj-datachannel .cljc Sans-IO core and IDtlsEngine run identically on JVM and Node.js inside Bitecho"
    (let [fp-b "FF:EE:DD:CC:BB:AA:00:99:88:77:66:55:44:33:22:11:FF:EE:DD:CC:BB:AA:00:99:88:77:66:55:44:33:22:11"
          mock-engine (reify dc-dtls/IDtlsEngine
                        (begin-handshake! [_] nil)
                        (handshake-finished? [_] true)
                        (handshake-step [_ _] {:status :finished :finished? true :packets [] :app-data dc-buf/empty-bytes})
                        (wrap-app-data [_ plain] {:status :ok :bytes (dc-buf/to-bytes plain)})
                        (unwrap-packet [_ net] {:status :ok :bytes (dc-buf/to-bytes net)})
                        (peer-fingerprint [_] fp-b))
          conn (dc-core/create-connection {:ice-ufrag "u1"
                                           :ice-pwd "p1234567890123456789012"
                                           :remote-fingerprint fp-b
                                           :dtls/engine mock-engine}
                                          true)
          cand (dc-sdp/format-candidate {:foundation "1" :component 1 :transport "UDP" :ip "127.0.0.1" :port 5010 :type "host"})
          parsed-cand (dc-sdp/parse-candidate cand)
          dcep-bytes (dc-dcep/encode-message {:type :open :label "bitecho" :protocol "fressian-v1" :ordered true})
          dcep-msg (dc-dcep/decode-message dcep-bytes)
          sctp-buf (dc-buf/allocate-buffer 256)
          _ (dc-sctp/encode-packet {:src-port 5000 :dst-port 5000 :verification-tag 42
                                    :chunks [{:type :cookie-ack}]}
                                   sctp-buf {:zero-checksum? false})
          _ (dc-buf/buf-flip! sctp-buf)
          decoded-sctp (dc-sctp/decode-packet sctp-buf)
          stun-req (dc-stun/make-binding-request "u1" "u2" "secretPassword1234567890")
          turn-tc (dc-turn/init-turn-client {:username "u" :password "p"})
          framed (dc-tcp/encode-rfc4571-frame (dc-buf/utf8->bytes "hello-rfc4571"))
          deframed (dc-tcp/decode-rfc4571-stream dc-buf/empty-bytes framed)]
      (is (and (true? (dc-dtls/verify-peer-fingerprint mock-engine fp-b))
               (= "u1" (:ice-ufrag conn))
               (= 5010 (:port parsed-cand))
               (= "bitecho" (:label dcep-msg))
               (= 42 (:verification-tag decoded-sctp))
               (pos? (dc-buf/buf-remaining stun-req))
               (= :idle (:state turn-tc))))
      (is (= "hello-rfc4571" (dc-buf/bytes->utf8 (first (:frames deframed))))))))

(deftest m2b-real-dtls-engine-and-node-main-lifecycle-test
  (testing "M2b: Real DTLS 1.2 IDtlsEngine handshake + AEAD roundtrip + datachannel.api node creation + Node.js light-node CLI/lifecycle"
    (let [cert-a (dc-dtls/generate-cert)
          cert-b (dc-dtls/generate-cert)
          ctx-a (dc-dtls/create-ssl-context (:cert cert-a) (:key cert-a))
          ctx-b (dc-dtls/create-ssl-context (:cert cert-b) (:key cert-b))
          eng-a (dc-dtls/create-engine ctx-a true)
          eng-b (dc-dtls/create-engine ctx-b false)]
      (dc-dtls/begin-handshake! eng-a)
      (dc-dtls/begin-handshake! eng-b)
      (loop [step 0
             to-b (:packets (dc-dtls/handshake-step eng-a nil))
             to-a []]
        (when (and (< step 24)
                   (or (seq to-b) (seq to-a)
                       (not (and (dc-dtls/handshake-finished? eng-a)
                                 (dc-dtls/handshake-finished? eng-b)))))
          (let [out-b (mapcat #(:packets (dc-dtls/handshake-step eng-b %))
                              (if (seq to-b) to-b [nil]))
                out-a (mapcat #(:packets (dc-dtls/handshake-step eng-a %))
                              (if (seq out-b) out-b (if (seq to-a) to-a [nil])))]
            (recur (inc step) (vec out-a) []))))
      (is (and (true? (dc-dtls/handshake-finished? eng-a))
               (true? (dc-dtls/handshake-finished? eng-b))
               (true? (dc-dtls/verify-peer-fingerprint eng-a (:fingerprint cert-b)))
               (true? (dc-dtls/verify-peer-fingerprint eng-b (:fingerprint cert-a)))))
      (let [plain (dc-buf/utf8->bytes "m2b-dtls-payload")
            wrapped (:bytes (dc-dtls/wrap-app-data eng-a plain))
            unwrapped (:bytes (dc-dtls/unwrap-packet eng-b wrapped))
            node (dc-api/create-node {:port 0 :cert-data cert-a :setup "active"})]
        (is (= "m2b-dtls-payload" (dc-buf/bytes->utf8 unwrapped)))
        (is (string? (get-in node [:cert-data :fingerprint])))
        (dc-api/close! node)))
    #?(:cljs
       (let [c0 (node-main/init-conn-state)
             [c1 eff1] (conn-core/transition-conn c0 {:type :dial-started})
             [c2 _] (conn-core/transition-conn c1 {:type :dial-ok :generation 1 :validator-id :ns1})
             [c3 eff3] (conn-core/transition-conn c2 {:type :on-close :generation 0})
             parsed-serve (node-main/parse-light-node-args ["serve" "--autonomous" "--transport" "connect" "--proxy" "http://127.0.0.1:8888"])
             parsed-send (node-main/parse-light-node-args ["send" "--session-id" "s-1" "--text" "hi" "--burn" "500"])]
         (is (and (empty? eff1)
                  (= :open (:phase c2))
                  (= 1 (:ignored-stale c3))
                  (= :ignore-stale (:code (first eff3)))
                  (= :serve (:mode parsed-serve))
                  (= :connect (:transport parsed-serve))
                  (= "http://127.0.0.1:8888" (:proxy parsed-serve))))
         (is (= {"cmd" "send" "session_id" "s-1" "text" "hi" "burn" 500} (:cmd-map parsed-send)))))))

;; Graduated from test/bitecho/wave16a_bip058_bft_config_cutover_test.cljc (Wave 9B)

(def ^:private mldsa-prov (pqc/default-mldsa65-provider))

(def ^:private w4-fixture
  (delay
    (let [make-steward (fn [label]
                         (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes label)))
                               pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                           {:public-key (:public-key kp)
                            :private-key (:private-key kp)
                            :principal-id pid}))
          k1 (make-steward "wave16a-steward-1")
          k2 (make-steward "wave16a-steward-2")
          k3 (make-steward "wave16a-steward-3")
          k4 (make-steward "wave16a-rogue-4")
          desc (:descriptor (principal/build-mldsa65-multisig-descriptor
                             2 [(:public-key k1) (:public-key k2) (:public-key k3)]))
          ms-id (:principal-id (principal/derive-principal-id :multisig-mldsa65 desc))]
      {:k1 k1 :k2 k2 :k3 k3 :k4 k4
       :id1 (:principal-id k1)
       :id2 (:principal-id k2)
       :id3 (:principal-id k3)
       :id4 (:principal-id k4)
       :desc desc
       :ms-id ms-id})))

(defn- sign-w4-config-pointer
  "Builds a canonical config pointer signed by `signer-keys` under 2-of-3 `:multisig-mldsa65`."
  [fields signer-keys]
  (let [{:keys [desc ms-id]} @w4-fixture
        draft (merge {:network "devnet"
                      :seq 10
                      :activate-at-epoch 120
                      :code-target-cid (deploy/sha256-hex "dist/bitecho-full-node.cjs")
                      :author-pubkey ms-id}
                     fields)
        canon (app-rel/canonical-config-pointer-map draft)
        cfg-hash (deploy/sha256-hex canon)
        base (assoc canon :config-hash cfg-hash)
        payload-bytes (crypto/canonical-signing-bytes (app-rel/canonical-config-pointer-signing-payload base))
        proofs (mapv (fn [kp]
                       (let [r (principal/sign-principal-proof
                                {:signer-alg :mldsa65
                                 :signer-pk (:public-key kp)
                                 :signer-sk (:private-key kp)
                                 :context :pointer}
                                payload-bytes mldsa-prov)]
                         (-> (:proof r)
                             (update :signer-pk fressian/bytes->hex)
                             (update :sig fressian/bytes->hex))))
                     signer-keys)]
    (assoc base :principal-proof
           {:signer-alg :multisig-mldsa65
            :multisig-descriptor desc
            :member-proofs proofs})))

(defn- make-bft-node-state
  "Builds a minimal consensus-mode state with deterministic accounts, escrows, and W4_MS authority."
  [epoch finalized-epoch balances-map]
  (let [{:keys [ms-id]} @w4-fixture
        val-kp (crypto/generate-keypair "wave16a-val-1")
        val-pk (fressian/bytes->hex (:public val-kp))
        val2-kp (crypto/generate-keypair "wave16a-val-2")
        val2-pk (fressian/bytes->hex (:public val2-kp))
        peers-map {val-pk {:host "127.0.0.1" :port 5010}
                   val2-pk {:host "127.0.0.1" :port 5011}}
        cfg (assoc (config/devnet-6-config)
                   :trusted-deploy-authorities #{ms-id}
                   :require-pqc-identity? true
                   :enforce-deploy-quorum? true
                   :peers-map peers-map)
        ledger (into {}
                     (map (fn [[k bal]]
                            [k (account/map->AccountState {:balance (long bal) :seq 1 :deps []})]))
                     balances-map)
        escrows {"esc-1" {:escrow-id "esc-1" :payer "acct-a" :payee "acct-b" :amount 50000 :status :locked}}]
    (-> (sm/init-state [] val-pk cfg)
        (assoc :epoch (long epoch)
               :last-executed-finalized-epoch (long finalized-epoch)
               :keypair val-kp
               :node-private-key (:private val-kp)
               :peers-map peers-map
               :trusted-deploy-authorities #{ms-id}
               :require-pqc-identity? true
               :enforce-deploy-quorum? true
               :active-config-seq 5
               :ledger ledger
               :escrows escrows
               :total-supply (reduce + 0 (vals balances-map))))))

(defn- make-finalized-block
  [b-epoch b-hash receipts]
  {:epoch (long b-epoch)
   :hash b-hash
   :prev-hash (str "prev-" b-epoch)
   :proposer "val-1"
   :receipts (vec receipts)
   :transactions []})

(defspec ^{:doc "Wave 16A: build-bip058-devnet-cutover-domains maps exact ratified BIP-058 §3-§5 equilibrium parameters into :domains :economy without widening hard holds or resetting genesis supply."}
  prop-bip058-devnet-cutover-domains-exact-and-non-destructive 60
  (prop/for-all [override-min-burn (gen/elements [nil 100 250 500])]
                (let [opts (when override-min-burn {:min-signaling-burn override-min-burn})
                      dom (deploy/build-bip058-devnet-cutover-domains opts)
                      econ (:economy dom)
                      defs config/bip058-testnet-genesis-defaults]
                  (and (map? dom)
                       (= #{:economy} (set (keys dom)))
                       (= :v3 (:tokenomics-version econ))
                       (= (:k-base-bps defs) (:k-base-bps econ))
                       (= (:k-max-bps defs) (:k-max-bps econ))
                       (= (:supply-floor-ech defs) (:supply-floor-ech econ))
                       (= (:supply-ramp-upper-ech defs) (:supply-ramp-upper-ech econ))
                       (= (:treasury-trailing-epochs defs) (:treasury-trailing-epochs econ))
                       (= (:exclude-custody-from-s-circ? defs) (:exclude-custody-from-s-circ? econ))
                       (= (:fee-controller-target-annual-bps defs) (:fee-controller-target-annual-bps econ))
                       (= (:fee-controller-max-step-bps defs) (:fee-controller-max-step-bps econ))
                       (= (:fee-controller-deadband-bps defs) (:fee-controller-deadband-bps econ))
                       (= (:active-duty-only? defs) (:active-duty-only? econ))
                       (= (:active-duty-weight-fn defs) (:active-duty-weight-fn econ))
                       (= (:validator-stake-saturation-bps defs) (:validator-stake-saturation-bps econ))
                       (= (:paid-rpc-split defs) (:paid-rpc-split econ))
                       (= (:faucet-min-claim-ech defs) (:faucet-min-claim-ech econ))
                       (= (:faucet-default-claim-ech defs) (:faucet-default-claim-ech econ))
                       (= (:faucet-max-claim-ech defs) (:faucet-max-claim-ech econ))
                       (= (:faucet-daily-cap-ech defs) (:faucet-daily-cap-ech econ))
                       (= (:faucet-epochs-per-day defs) (:faucet-epochs-per-day econ))
                       ;; Never widens hard holds or resets genesis custody/hard-cap
                       (not (contains? econ :envelope-v2-emit?))
                       (not (contains? econ :envelope-v2-pin-enforce?))
                       (not (contains? econ :envelope-v2-pin-persist?))
                       (not (contains? econ :pre-auth-cookie-enforce?))
                       (not (contains? econ :hard-cap-ech))
                       (not (contains? econ :genesis-custody-ech))
                       (if override-min-burn
                         (= override-min-burn (:min-signaling-burn econ))
                         (not (contains? econ :min-signaling-burn)))))))

(defspec ^{:doc "Wave 16A: stage-config-pointer accepts valid 2-of-3 W4_MS pointers, is idempotent on exact duplicates, rejects stale/equal seq against BOTH active and staged pointers, rejects past/current epoch vs max(epoch, finalized-epoch), and rejects 1-of-3 / tampered / unauthorized pointers."}
  prop-stage-config-pointer-monotonic-idempotent-and-fail-closed 40
  (prop/for-all [cur-ep (gen/choose 100 500)
                 fin-offset (gen/choose -5 10)
                 lead-margin (gen/choose 2 30)
                 seq1 (gen/choose 6 50)
                 stale-delta (gen/choose 0 5)]
                (let [{:keys [k1 k2 k4]} @w4-fixture
                      fin-ep (max 0 (+ cur-ep fin-offset))
                      base-ep (max cur-ep fin-ep)
                      act-ep (+ base-ep lead-margin)
                      st0 (make-bft-node-state cur-ep fin-ep {"acct-a" 1000000})
                      dom (deploy/build-bip058-devnet-cutover-domains)
                      ptr1 (sign-w4-config-pointer {:seq seq1 :activate-at-epoch act-ep :domains dom} [k1 k2])
                      ;; 1. Valid 2-of-3 W4_MS stage succeeds
                      r1 (deploy/stage-config-pointer st0 ptr1 {:bft? true})
                      st1 (:state r1)
                      ;; 2. Exact duplicate is idempotent (no state change, no extra audit record)
                      r-dup (deploy/stage-config-pointer st1 ptr1 {:bft? true})
                      ;; 3. Stale or equal seq against already-staged pointer (different payload/epoch) fails closed
                      stale-seq (max 1 (- seq1 stale-delta))
                      ptr-stale (sign-w4-config-pointer {:seq stale-seq :activate-at-epoch (+ act-ep 5) :domains dom} [k1 k2])
                      r-stale (deploy/stage-config-pointer st1 ptr-stale {:bft? true})
                      ;; 4. Past or equal activate-at-epoch <= max(epoch, finalized-epoch) fails closed
                      ptr-past (sign-w4-config-pointer {:seq (+ seq1 1) :activate-at-epoch base-ep :domains dom} [k1 k2])
                      r-past (deploy/stage-config-pointer st1 ptr-past {:bft? true})
                      ;; 5. Insufficient quorum (1-of-3) fails closed
                      ptr-1of3 (sign-w4-config-pointer {:seq (+ seq1 2) :activate-at-epoch (+ act-ep 10) :domains dom} [k1])
                      r-1of3 (deploy/stage-config-pointer st1 ptr-1of3 {:bft? true})
                      ;; 6. Rogue signer fails closed
                      ptr-rogue (sign-w4-config-pointer {:seq (+ seq1 3) :activate-at-epoch (+ act-ep 10) :domains dom} [k1 k4])
                      r-rogue (deploy/stage-config-pointer st1 ptr-rogue {:bft? true})]
                  (and (true? (:ok? r1))
                       (true? (get-in st1 [:staged-config-pointers act-ep :staged-by-bft?]))
                       (true? (:ok? r-dup))
                       (true? (:idempotent? r-dup))
                       (= st1 (:state r-dup))
                       (empty? (:effects r-dup))
                       (false? (:ok? r-stale))
                       (= :stale-config-pointer-seq (:error r-stale))
                       (false? (:ok? r-past))
                       (= :config-pointer-past-epoch (:error r-past))
                       (false? (:ok? r-1of3))
                       (false? (:ok? r-rogue))))))

(defspec ^{:doc "Wave 16A: In-band BFT :config-pointer-stage receipt converges identically across live and lagged/replaying nodes (including skipped-round jumps), preserves 100% of balances/escrows/supply, and prevents premature local-tick activation."}
  prop-bft-finalized-config-cutover-convergence-and-conservation 30
  (prop/for-all [bal-a (gen/choose 100000 50000000)
                 bal-b (gen/choose 100000 50000000)
                 e0 (gen/choose 200 400)
                 lead (gen/choose 3 12)
                 skip-round? gen/boolean]
                (let [{:keys [k1 k2]} @w4-fixture
                      e1 (+ e0 lead)
                      balances {"acct-a" bal-a "acct-b" bal-b}
                      st-init (make-bft-node-state e0 e0 balances)
                      dom (deploy/build-bip058-devnet-cutover-domains)
                      ptr (sign-w4-config-pointer {:seq 42 :activate-at-epoch e1 :domains dom} [k1 k2])
                      ;; Step 1: Submit :stage-config-pointer into consensus-mode state machine -> stages BFT receipt + gossip
                      sub-res (sm/handle-event st-init {:type :stage-config-pointer :pointer ptr})
                      staged-rcpts (:pending-receipts (:state sub-res))
                      rcpt (first (filter #(= :config-pointer-stage (:type %)) staged-rcpts))
                      ;; Verify peer ingress :receive-receipt admits valid receipt into peer mempool
                      peer-ing-res (sm/handle-event st-init {:type :receive-receipt :receipt rcpt})
                      rcpt-valid? (boolean (some #(= (:receipt-id rcpt) (:receipt-id %))
                                                 (:pending-receipts (:state peer-ing-res))))
                      ;; Step 2: Finalize block at e0+1 containing the receipt (plus duplicate receipt to prove idempotency!)
                      b-stage (make-finalized-block (inc e0) (str "blk-stage-" (inc e0)) [rcpt rcpt])
                      b-pre (make-finalized-block (dec e1) (str "blk-pre-" (dec e1)) [])
                      final-ep (if skip-round? (inc e1) e1)
                      b-act (make-finalized-block final-ep (str "blk-act-" final-ep) [])
                      ;; Live node: executes b-stage, ticks locally past e1 BEFORE b-act (MUST NOT prematurely activate!), then executes b-pre + b-act
                      live-1 (sm/execute-finalized-blocks st-init [b-stage])
                      live-ticked-premature (:state (sm/handle-event (assoc live-1 :epoch (dec e1))
                                                                     {:type :tick :rng (crypto/make-random 7)}))
                      premature-activated? (= :v3 (get-in live-ticked-premature [:config :tokenomics-version]))
                      live-pre (sm/execute-finalized-blocks live-1 [b-pre])
                      pre-activated? (= :v3 (get-in live-pre [:config :tokenomics-version]))
                      live-final (sm/execute-finalized-blocks live-pre [b-act])
                      ;; Lagged/replaying node: local wall-clock :epoch AND chain-tip [:streamlet :finalized-epoch]
                      ;; are already (+ e1 50) BEFORE replaying [b-stage b-pre b-act] (Vector 1666 H1 replay-fork proof!).
                      st-lagged (-> st-init
                                    (assoc :epoch (+ e1 50))
                                    (assoc-in [:streamlet :finalized-epoch] (+ e1 50)))
                      lagged-final (sm/execute-finalized-blocks st-lagged [b-stage b-pre b-act])]
                  (and (some? rcpt)
                       (true? rcpt-valid?)
                       (false? premature-activated?)
                       (false? pre-activated?)
                       ;; Both live & lagged nodes activated exact BIP-058 v3 params at finalized boundary
                       (= :v3 (get-in live-final [:config :tokenomics-version]))
                       (= :v3 (get-in lagged-final [:config :tokenomics-version]))
                       (= (:config-hash ptr) (:active-config-hash live-final))
                       (= (:active-config-hash live-final) (:active-config-hash lagged-final))
                       (= 42 (:active-config-seq live-final))
                       (= (:active-config-seq live-final) (:active-config-seq lagged-final))
                       ;; Exact hash-chained audit-trail & head convergence despite (+ e1 50) local clock/tip skew
                       (some? (:record-hash (peek (:audit-trail live-final))))
                       (= (:audit-trail live-final) (:audit-trail lagged-final))
                       (= (:record-hash (peek (:audit-trail live-final)))
                          (:record-hash (peek (:audit-trail lagged-final))))
                       (= 0 (long (or (:failed-receipts-count lagged-final) 0)))
                       (= 9900 (get-in live-final [:config :k-max-bps]))
                       (= 3300 (get-in live-final [:config :validator-stake-saturation-bps]))
                       (= {:burn-bps 2500 :validator-bps 0 :operator-bps 7500 :subnet-bps 0}
                          (get-in live-final [:config :paid-rpc-split]))
                       ;; Strict conservation: balances, escrows, and supply 100% unchanged
                       (= (:ledger st-init) (:ledger live-final))
                       (= (:ledger live-final) (:ledger lagged-final))
                       (= (:escrows st-init) (:escrows live-final))
                       (= (:escrows live-final) (:escrows lagged-final))
                       (= (:total-supply st-init) (:total-supply live-final))
                       (= (:total-supply live-final) (:total-supply lagged-final))
                       ;; Staged map cleaned after activation
                       (empty? (:staged-config-pointers live-final))
                       (empty? (:staged-config-pointers lagged-final))))))

(defspec ^{:doc "Wave 16A: statusz-config-pointer-summary produces order-independent trusted authority digest and leaks zero raw authority pubkeys, signatures, or full pointer blobs."}
  prop-statusz-config-pointer-summary-zero-raw-keys 50
  (prop/for-all [ep (gen/choose 100 500)]
                (let [{:keys [id1 id2 id3 ms-id k1 k2]} @w4-fixture
                      dom (deploy/build-bip058-devnet-cutover-domains)
                      ptr (sign-w4-config-pointer {:seq 77 :activate-at-epoch (+ ep 20) :domains dom} [k1 k2])
                      st-a (-> (make-bft-node-state ep ep {"acct-a" 1000})
                               (assoc :trusted-deploy-authorities #{id1 id2 id3 ms-id}))
                      st-b (-> (make-bft-node-state ep ep {"acct-a" 1000})
                               (assoc :trusted-deploy-authorities #{ms-id id3 id1 id2}))
                      st-a1 (:state (deploy/stage-config-pointer st-a ptr {:bft? true}))
                      st-b1 (:state (deploy/stage-config-pointer st-b ptr {:bft? true}))
                      sum-a (deploy/statusz-config-pointer-summary st-a1)
                      sum-b (deploy/statusz-config-pointer-summary st-b1)
                      serialized (pr-str sum-a)]
                  (and (= sum-a sum-b)
                       (= 4 (:trusted-deploy-authorities-count sum-a))
                       (string? (:trusted-deploy-authorities-digest sum-a))
                       (= 64 (count (:trusted-deploy-authorities-digest sum-a)))
                       (= 1 (:staged-count sum-a))
                       (= [(+ ep 20)] (:staged-epochs sum-a))
                       ;; Zero raw authority keys/IDs or signatures leaked in /statusz summary
                       (not (str/includes? serialized id1))
                       (not (str/includes? serialized id2))
                       (not (str/includes? serialized id3))
                       (not (str/includes? serialized ms-id))
                       (not (str/includes? serialized "member-proofs"))
                       (not (str/includes? serialized "principal-proof"))))))

(deftest receive-receipt-rejects-unverified-config-pointer-stage-test
  (testing "Peer gossip :receive-receipt rejects 1-of-3 / rogue :config-pointer-stage before mempool admission"
    (let [{:keys [k1 k4]} @w4-fixture
          st0 (make-bft-node-state 200 200 {"acct-a" 100000})
          dom (deploy/build-bip058-devnet-cutover-domains)
          bad-ptr (sign-w4-config-pointer {:seq 99 :activate-at-epoch 250 :domains dom} [k1 k4])
          bad-rcpt {:type :config-pointer-stage
                    :receipt-id "bad-cfg-rcpt-1"
                    :pointer bad-ptr}
          res (sm/handle-event st0 {:type :receive-receipt :receipt bad-rcpt})]
      (is (not-any? #(= "bad-cfg-rcpt-1" (:receipt-id %)) (:pending-receipts (:state res)))))))
